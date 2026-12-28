//! Google OAuth callback
//! GET /auth/oauth/google/callback
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use nanoid::nanoid;
use redis_kiss::{get_connection, redis, AsyncCommands};
use revolt_config::config;
use revolt_database::util::email::{is_invalid_tld_address, names_the_same_mailbox};
use revolt_database::{Account, Database, DeletionInfo, EmailVerification, MFATicket};
use revolt_models::v0;
use revolt_result::ErrorType;
use rocket::response::Redirect;
use rocket::State;

#[derive(serde::Deserialize)]
struct TokenResponse {
    id_token: String,
}

#[derive(serde::Deserialize)]
struct IdTokenClaims {
    iss: String,
    aud: String,
    exp: i64,
    sub: String,
    email: Option<String>,
    #[serde(default)]
    email_verified: bool,
}

/// # Google OAuth Callback
///
/// Completes the code exchange with Google, finds or creates the
/// matching account and redirects to the frontend with a one-time
/// handoff code the client swaps for the session.
#[openapi(skip)]
#[get("/google/callback?<code>&<state>&<error>")]
pub async fn google_callback(
    db: &State<Database>,
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
) -> Redirect {
    match callback_inner(db, code, state, error).await {
        Ok(redirect) => redirect,
        Err(code) => error_redirect(code).await,
    }
}

async fn error_redirect(code: &str) -> Redirect {
    let config = config().await;
    Redirect::to(format!("{}/login/oauth?error={}", config.hosts.app, code))
}

async fn callback_inner(
    db: &State<Database>,
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
) -> std::result::Result<Redirect, &'static str> {
    let config = config().await;
    let google = &config.api.oauth.google;

    if !google.enabled {
        return Err("disabled");
    }

    if error.is_some() {
        // User cancelled at the consent screen or Google reported failure
        return Err("cancelled");
    }

    let (code, state) = match (code, state) {
        (Some(code), Some(state)) => (code, state),
        _ => return Err("invalid_request"),
    };

    // Retrieve + consume the PKCE verifier; missing means forged or expired state
    let mut conn = get_connection()
        .await
        .map_err(|_| "internal")?
        .into_inner();

    let verifier: Option<String> = redis::cmd("GETDEL")
        .arg(super::state_key("google", &state))
        .query_async(&mut conn)
        .await
        .map_err(|_| "internal")?;

    let verifier = verifier.ok_or("invalid_state")?;

    // Exchange the authorisation code for tokens
    let response = reqwest::Client::new()
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            ("code", code.as_str()),
            ("client_id", google.client_id.as_str()),
            ("client_secret", google.client_secret.as_str()),
            (
                "redirect_uri",
                &super::google_authorise::redirect_uri(google, &config.hosts.api),
            ),
            ("grant_type", "authorization_code"),
            ("code_verifier", verifier.as_str()),
        ])
        .send()
        .await
        .map_err(|_| "exchange_failed")?;

    if !response.status().is_success() {
        return Err("exchange_failed");
    }

    let tokens: TokenResponse = response.json().await.map_err(|_| "exchange_failed")?;

    // The id_token comes directly from Google over TLS on an
    // authenticated (client_secret) exchange, so validating claims is
    // sufficient without a JWKS signature check (OIDC Core 3.1.3.7).
    let claims = decode_claims(&tokens.id_token).ok_or("invalid_token")?;

    if claims.iss != "https://accounts.google.com" && claims.iss != "accounts.google.com" {
        return Err("invalid_token");
    }

    if claims.aud != google.client_id {
        return Err("invalid_token");
    }

    if claims.exp
        < std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time went backwards")
            .as_secs() as i64
    {
        return Err("invalid_token");
    }

    if !claims.email_verified {
        return Err("email_unverified");
    }
    let email = claims.email.clone().ok_or("email_unverified")?;

    // Google has verified ownership of this email. Which account that signs
    // in, and whether it may, is decided in one place for both providers.
    let account = resolve_oauth_account(db, OauthProvider::Google, &claims.sub, &email).await?;

    // Never bypass a second factor: mirror the password login flow
    let response_login = if account.mfa.is_active() {
        let mut ticket = MFATicket::new(account.id.clone(), false);
        ticket.populate(&account.mfa).await;
        ticket.save(db).await.map_err(|_| "internal")?;

        v0::ResponseLogin::MFA {
            ticket: ticket.token,
            allowed_methods: account.mfa.get_methods().into_iter().map(Into::into).collect(),
        }
    } else {
        let session = account
            .create_session(db, "Google OAuth".to_string())
            .await
            .map_err(|_| "internal")?;

        // Written here, by the server, so the first-passkey rule can tell a
        // session Google just signed in from any other session of a linked
        // account. Best effort: a failure costs the shortcut, not the login.
        crate::util::passkey::mark_oauth_session(&session.id).await;

        v0::ResponseLogin::Success(session.into())
    };

    // Hand the login response to the client via a one-time code so the
    // session token never appears in a URL.
    let handoff = nanoid!(43);
    let payload = serde_json::to_string(&response_login).map_err(|_| "internal")?;

    let set: Option<String> = conn
        .set_options(
            super::handoff_key("google", &handoff),
            payload,
            redis::SetOptions::default()
                .conditional_set(redis::ExistenceCheck::NX)
                .with_expiration(redis::SetExpiry::EX(60)),
        )
        .await
        .map_err(|_| "internal")?;

    if set.is_none() {
        return Err("internal");
    }

    Ok(Redirect::to(format!(
        "{}/login/oauth?code={}",
        config.hosts.app, handoff
    )))
}

fn decode_claims(id_token: &str) -> Option<IdTokenClaims> {
    let payload = id_token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// The sign-in providers `resolve_oauth_account` serves, and the account
/// writes that differ between them only in the id they store
#[derive(Clone, Copy, Debug)]
pub(super) enum OauthProvider {
    Google,
    Apple,
}

impl OauthProvider {
    /// The account this provider id is linked to
    async fn find(
        self,
        db: &Database,
        sub: &str,
    ) -> std::result::Result<Option<Account>, &'static str> {
        let found = match self {
            OauthProvider::Google => db.fetch_account_by_google_id(sub).await,
            OauthProvider::Apple => db.fetch_account_by_apple_id(sub).await,
        };

        found.map_err(|_| "internal")
    }

    /// The id of this provider that is stored on `account`
    fn linked_id(self, account: &Account) -> Option<&str> {
        match self {
            OauthProvider::Google => account.google_id.as_deref(),
            OauthProvider::Apple => account.apple_id.as_deref(),
        }
    }

    /// Store the provider id on the account a verified email found, and
    /// return the account as it is stored after that write.
    ///
    /// Only the id is written. The copy passed in may have been read before a
    /// password change or a suspension, so nothing else of it is stored, and
    /// the caller goes on with the returned account: its `disabled` and
    /// second factor are the stored ones.
    async fn link(
        self,
        db: &Database,
        account: &Account,
        sub: &str,
    ) -> std::result::Result<Account, &'static str> {
        let linked = match self {
            OauthProvider::Google => db.link_account_google(&account.id, sub).await,
            OauthProvider::Apple => db.link_account_apple(&account.id, sub).await,
        };

        linked.map_err(|_| "internal")
    }

    /// Verify a pending account, link it and replace its password, in one
    /// write. `UnknownUser` if that did not apply.
    async fn claim(
        self,
        db: &Database,
        id: &str,
        sub: &str,
        random_hash: &str,
    ) -> revolt_result::Result<Account> {
        match self {
            OauthProvider::Google => db.claim_pending_account_google(id, sub, random_hash).await,
            OauthProvider::Apple => db.claim_pending_account_apple(id, sub, random_hash).await,
        }
    }

    /// Store a brand new account for this provider id
    async fn create(
        self,
        db: &Database,
        email: &str,
        sub: &str,
    ) -> std::result::Result<Account, &'static str> {
        let (email, sub) = (email.to_string(), sub.to_string());
        let created = match self {
            OauthProvider::Google => Account::new_from_google(db, email, sub).await,
            OauthProvider::Apple => Account::new_from_apple(db, email, sub).await,
        };

        created.map_err(|_| "internal")
    }
}

/// The account a completed provider sign-in belongs to: `sub` is the
/// provider's id for the person, `email` the address it has verified.
///
/// Shared by the Google and Apple callbacks, which decide nothing about the
/// account themselves. Finds or creates it: by provider id, then by verified
/// email (auto-link), then a brand new account. The auto-link never picks an
/// account that has no email (see `account_for_verified_email`).
///
/// An account that still waits for its first verification, however it was
/// found, is only handed out through `claim_pending`. Any other account keeps
/// its password and sessions, and one that is moving to a new address keeps
/// the move open. A disabled account is refused, also when a suspension of it
/// has run out: only the password and passkey sign-ins lift one.
pub(super) async fn resolve_oauth_account(
    db: &Database,
    provider: OauthProvider,
    sub: &str,
    email: &str,
) -> std::result::Result<Account, &'static str> {
    let account = if let Some(account) = provider.find(db, sub).await? {
        if is_pending(&account) {
            claim_pending(db, provider, &account, sub, email).await?
        } else {
            account
        }
    } else if let Some(account) = account_for_verified_email(db, email).await? {
        if is_pending(&account) {
            claim_pending(db, provider, &account, sub, email).await?
        } else {
            provider.link(db, &account, sub).await?
        }
    } else {
        provider.create(db, email, sub).await?
    };

    if account.disabled {
        return Err("disabled_account");
    }

    Ok(account)
}

/// Whether the account waits for its first email verification
fn is_pending(account: &Account) -> bool {
    matches!(account.verification, EmailVerification::Pending { .. })
}

/// Give an account that waits for its first verification to the person the
/// provider has verified the address for.
///
/// Nobody has shown yet that they read the address of such an account, so
/// the password it was made with is not kept: one write verifies it, links
/// the provider id and stores the hash of a random string. Everything that
/// could already be signed in to the account goes before it is returned, and
/// if that fails, so does the sign-in. The owner sets a password through a
/// password reset.
///
/// An account that is disabled or being deleted, or whose address is not the
/// one the provider has verified, is refused before the write and stays as it
/// is. So does one the write does not apply to: it has a second factor, or is
/// linked to another id. If it was verified since `account` was read, it is
/// an ordinary account by now and is linked as one.
async fn claim_pending(
    db: &Database,
    provider: OauthProvider,
    account: &Account,
    sub: &str,
    email: &str,
) -> std::result::Result<Account, &'static str> {
    if account.disabled {
        return Err("disabled_account");
    }

    // The answer such an account gets from `create_session` as well
    if matches!(
        account.deletion,
        Some(DeletionInfo::Scheduled { .. } | DeletionInfo::Deleted)
    ) {
        return Err("internal");
    }

    // The claim marks the stored address verified, and `email` is the only
    // address the provider has verified. An account found by its provider id
    // may hold another one.
    if !account
        .real_email()
        .is_some_and(|address| names_the_same_mailbox(address, email))
    {
        return Err("email_mismatch");
    }

    let random_hash = Account::unusable_password_hash()
        .await
        .map_err(|_| "internal")?;

    match provider.claim(db, &account.id, sub, &random_hash).await {
        Ok(claimed) => {
            claimed
                .clear_sign_in_state(db)
                .await
                .map_err(|_| "internal")?;
            return Ok(claimed);
        }
        // Not applied: the stored account decides below
        Err(error) if matches!(error.error_type, ErrorType::UnknownUser) => {}
        Err(_) => return Err("internal"),
    }

    let stored = db
        .fetch_account(&account.id)
        .await
        .map_err(|_| "internal")?;

    if is_pending(&stored) {
        return Err("account_unverified");
    }

    // Linked to this id by now, say by the same sign-in sent twice
    if provider.linked_id(&stored) == Some(sub) {
        return Ok(stored);
    }

    // The address may have changed as well, so it is compared again
    if !stored
        .real_email()
        .is_some_and(|address| names_the_same_mailbox(address, email))
    {
        return Err("email_mismatch");
    }

    provider.link(db, &stored, sub).await
}

/// The existing account a sign-in with this provider-verified email is
/// linked to, if there is one. `Ok(None)` means: create a new account.
///
/// The same for every provider. An account that has no email is never the
/// answer: the lookup goes through `Account::fetch_by_email`, which cannot
/// match one, and what it returns is checked again here. `.invalid`
/// is where such accounts keep their stand-in, and no provider can have
/// verified an address there, so a sign-in that claims any `.invalid` address
/// is refused outright (`email_unverified`) and neither links nor creates
/// anything.
///
/// The lookup matches loosely: it ignores dots and `+tags` before the `@`,
/// at every mail host. That is right for refusing a second sign-up and not
/// enough to hand an account over, so the account it finds is only the
/// answer when the provider's address names the same mailbox
/// (`names_the_same_mailbox`). Otherwise the sign-in is refused
/// (`email_mismatch`) and neither links nor creates anything.
async fn account_for_verified_email(
    db: &Database,
    email: &str,
) -> std::result::Result<Option<Account>, &'static str> {
    if is_invalid_tld_address(email) {
        return Err("email_unverified");
    }

    let Some(account) = Account::fetch_by_email(db, email)
        .await
        .map_err(|_| "internal")?
        .filter(|account| !account.email_absent && account.real_email().is_some())
    else {
        return Ok(None);
    };

    if !names_the_same_mailbox(&account.email, email) {
        return Err("email_mismatch");
    }

    Ok(Some(account))
}

#[cfg(test)]
mod tests {
    //! The callbacks cannot be driven here: they exchange a code with Google
    //! or Apple. So the marker is pinned on the source of every file in this
    //! directory instead. The account they sign in comes from
    //! `resolve_oauth_account`, which is driven directly.
    use std::path::Path;

    use iso8601_timestamp::Timestamp;
    use revolt_database::{
        mongodb::bson::{doc, Document},
        Account, Database, DeletionInfo, EmailVerification, MFATicket, PartialUser, Passkey,
        PasswordReset, Totp,
    };

    use super::{resolve_oauth_account, OauthProvider};
    use crate::util::test::{statement_at, without_comments, without_whitespace, TestHarness};

    const CREATE: &str = ".create_session(";
    const BOUND: &str = "letsession=account";
    const MARK: &str = "crate::util::passkey::mark_oauth_session(&session.id).await;";

    /// The code that ships in `source`: everything above its test module,
    /// without comments or whitespace
    fn shipping(source: &str) -> String {
        let shipping = source.find("#[cfg(test)]").map_or(source, |end| &source[..end]);
        without_whitespace(&without_comments(shipping))
    }

    /// How many sessions `code` creates, and how many of them are bound to
    /// `session` and marked in the very next statement
    fn created_and_marked(code: &str) -> (usize, usize) {
        let mut created = 0;
        let mut marked = 0;

        for (at, _) in code.match_indices(CREATE) {
            created += 1;

            let after = &code[at..];
            let next_statement = after.find(';').map_or("", |end| &after[end + 1..]);
            if code[..at].ends_with(BOUND) && next_statement.starts_with(MARK) {
                marked += 1;
            }
        }

        (created, marked)
    }

    /// Fails if: a callback creates a session and does not call
    /// `mark_oauth_session` on it straight away, or a new `create_session`
    /// appears anywhere under `routes/oauth/` without the marker.
    #[test]
    fn every_oauth_session_is_marked() {
        let dir = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/routes/oauth"));
        let mut per_file = Vec::new();

        for entry in std::fs::read_dir(dir).expect("routes/oauth") {
            let path = entry.expect("a directory entry").path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
                continue;
            }

            let source = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {}: {}", path.display(), error));
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .expect("a file name")
                .to_string();
            let (created, marked) = created_and_marked(&shipping(&source));

            assert_eq!(
                created, marked,
                "{name}: a session is created without the OAuth marker"
            );
            if created > 0 {
                per_file.push((name, created));
            }
        }

        // The control: the scan saw the two callbacks, one session each
        per_file.sort();
        assert_eq!(
            per_file,
            vec![
                ("apple_callback.rs".to_string(), 1),
                ("google_callback.rs".to_string(), 1),
            ]
        );
    }

    /// The scan itself: it counts a marked session, and tells apart one
    /// that is not marked, marked late, or marked only in a comment
    #[test]
    fn the_scan_tells_marked_from_unmarked() {
        let good = shipping(
            "let session = account\n    .create_session(db, name)\n    .await?;\n\n\
             // why\ncrate::util::passkey::mark_oauth_session(&session.id).await;\n\
             #[cfg(test)]\nmod tests { a.create_session(db, name); }",
        );
        assert_eq!(created_and_marked(&good), (1, 1));

        for bad in [
            "let session = account.create_session(db, name).await?;\nOk(session)",
            "let session = account.create_session(db, name).await?;\n\
             // crate::util::passkey::mark_oauth_session(&session.id).await;\nOk(session)",
            "let session = account.create_session(db, name).await?;\nsave(&session).await?;\n\
             crate::util::passkey::mark_oauth_session(&session.id).await;",
            "let session = account.create_session(db, name).await?;\n\
             let _ = crate::util::passkey::mark_oauth_session(&other.id);",
            "respond(account.create_session(db, name).await?.into());\n\
             crate::util::passkey::mark_oauth_session(&session.id).await;",
        ] {
            assert_eq!(created_and_marked(&shipping(bad)), (1, 0), "{bad}");
        }
    }

    /// A stored account with no email
    async fn no_email_account(harness: &TestHarness) -> Account {
        let account = Account::new_passkey_signup(None).expect("a no-email account");
        account.save(&harness.db).await.unwrap();

        let stored = harness.db.fetch_account(&account.id).await.unwrap();
        assert!(stored.email_absent, "the seed must be stored");
        assert!(stored.email.ends_with("@noemail.invalid"), "{}", stored.email);
        stored
    }

    /// Fails if: a Google or Apple sign-in whose verified address equals an
    /// account's stand-in address (as stored, in another case, or padded)
    /// is given that account to link, or is told to create a new account
    /// under a `.invalid` address, instead of being refused.
    #[test]
    fn a_placeholder_address_links_and_creates_nothing() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let account = no_email_account(&harness).await;

            for claimed in [
                account.email.clone(),
                account.email.to_uppercase(),
                format!(" {}\n", account.email),
                format!("{}.", account.email),
                // A stand-in nobody holds: the same answer, so nothing is
                // learned about which ones exist
                format!("{}@noemail.invalid", TestHarness::rand_string()),
                format!("{}@elsewhere.invalid", TestHarness::rand_string()),
                format!("{}@sloga.invalid", TestHarness::rand_string()),
            ] {
                let answer = super::account_for_verified_email(&harness.db, &claimed).await;
                assert!(
                    matches!(answer, Err("email_unverified")),
                    "{:?}: expected the refusal, got {:?}",
                    claimed,
                    answer.map(|found| found.map(|account| account.id))
                );
            }

            let after = harness.db.fetch_account(&account.id).await.unwrap();
            assert_eq!(after.google_id, None);
            assert_eq!(after.apple_id, None);
            assert!(after.email_absent);
            assert_eq!(after.email, account.email);
        })
    }

    /// Fails if: the auto-link stops finding an ordinary account by its
    /// address (every returning sign-in would then try to create a second
    /// account), invents a match for an address nobody has, or returns an
    /// account that is flagged as having no email.
    #[test]
    fn the_auto_link_finds_only_accounts_with_an_email() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let (ordinary, _, _) = harness.new_user().await;

            for claimed in [ordinary.email.clone(), ordinary.email.to_uppercase()] {
                let found = super::account_for_verified_email(&harness.db, &claimed)
                    .await
                    .expect("no refusal")
                    .expect("the account that holds the address");
                assert_eq!(found.id, ordinary.id, "{claimed}");
            }

            let nobody = format!("{}@stoat.chat", TestHarness::rand_string());
            assert!(super::account_for_verified_email(&harness.db, &nobody)
                .await
                .expect("no refusal")
                .is_none());

            // Flagged as having no email while an ordinary-looking address
            // is stored: never linked. Seeded as a new row: saving cannot
            // set the flag on an account that is already stored.
            let address = format!("{}@stoat.chat", TestHarness::rand_string());
            let mut flagged =
                Account::new_passkey_signup(Some(address.clone())).expect("`Account`");
            flagged.email_absent = true;
            flagged.save(&harness.db).await.unwrap();

            let seeded = harness.db.fetch_account(&flagged.id).await.unwrap();
            assert!(seeded.email_absent, "the seed must be stored");
            assert_eq!(seeded.email, address, "the seed must be stored");
            assert_eq!(
                harness
                    .db
                    .fetch_account_by_normalised_email(&seeded.email_normalised)
                    .await
                    .unwrap()
                    .map(|found| found.id),
                Some(flagged.id.clone()),
                "the control: the stored address does find the row"
            );
            assert!(super::account_for_verified_email(&harness.db, &flagged.email)
                .await
                .expect("no refusal")
                .is_none());
        })
    }

    /// An account that is stored under exactly `address`
    async fn account_at(harness: &TestHarness, address: &str) -> Account {
        let account = Account::new(
            &harness.db,
            address.to_string(),
            "not a password anyone uses".to_string(),
            false,
        )
        .await
        .expect("`Account`");
        assert_eq!(account.email, address, "the seed must be stored as given");
        account
    }

    /// Fails if: a sign-in whose verified address only resembles a stored
    /// one (a dot or a `+tag` more or less before the `@`, at a mail host
    /// where those are different mailboxes) is given that account to link,
    /// or is told to create a new account, instead of being refused.
    #[test]
    fn a_lookalike_address_is_not_linked() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;

            let name = TestHarness::rand_string();
            let (head, tail) = name.split_at(4);
            let plain = account_at(&harness, &format!("{name}@lookalike.example")).await;

            let other = TestHarness::rand_string();
            let (other_head, other_tail) = other.split_at(4);
            let dotted = account_at(
                &harness,
                &format!("{other_head}.{other_tail}@lookalike.example"),
            )
            .await;

            for (claimed, holder) in [
                (format!("{head}.{tail}@lookalike.example"), &plain),
                (format!("{name}+tag@lookalike.example"), &plain),
                (format!("{other}@lookalike.example"), &dotted),
                (format!("{other_head}.{other_tail}+tag@lookalike.example"), &dotted),
            ] {
                // The control: the loose lookup does find the account, so
                // the refusal below is the comparison's and not a miss
                assert_eq!(
                    Account::fetch_by_email(&harness.db, &claimed)
                        .await
                        .unwrap()
                        .map(|found| found.id),
                    Some(holder.id.clone()),
                    "{claimed}"
                );

                let answer = super::account_for_verified_email(&harness.db, &claimed).await;
                assert!(
                    matches!(answer, Err("email_mismatch")),
                    "{:?}: expected the refusal, got {:?}",
                    claimed,
                    answer.map(|found| found.map(|account| account.id))
                );
            }

            // The same address in another case is still the same mailbox
            for (claimed, holder) in [
                (plain.email.to_uppercase(), &plain),
                (dotted.email.to_uppercase(), &dotted),
            ] {
                let found = super::account_for_verified_email(&harness.db, &claimed)
                    .await
                    .expect("no refusal")
                    .expect("the account that holds the address");
                assert_eq!(found.id, holder.id, "{claimed}");
            }
        })
    }

    /// Fails if: a Gmail address stops finding its account when it is
    /// spelled with other dots or a `+tag` (Gmail delivers all of them to
    /// one mailbox), or the Gmail rule is applied across two hosts.
    #[test]
    fn a_gmail_address_is_matched_whatever_its_dots() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;

            let name = TestHarness::rand_string();
            let (head, tail) = name.split_at(4);
            let account = account_at(&harness, &format!("{name}@gmail.com")).await;

            for claimed in [
                format!("{head}.{tail}@gmail.com"),
                format!("{name}+tag@gmail.com"),
                format!("{head}.{tail}+tag@GMAIL.COM"),
            ] {
                let found = super::account_for_verified_email(&harness.db, &claimed)
                    .await
                    .expect("no refusal")
                    .expect("the account that holds the mailbox");
                assert_eq!(found.id, account.id, "{claimed}");
            }
        })
    }

    const PROVIDERS: [OauthProvider; 2] = [OauthProvider::Google, OauthProvider::Apple];

    /// The password `TestHarness` gives every account
    const PASSWORD: &str = "password_insecure";

    fn pending() -> EmailVerification {
        EmailVerification::Pending {
            token: TestHarness::rand_string(),
            expiry: Timestamp::now_utc(),
        }
    }

    /// `account`, linked to this id of the provider
    fn linked(provider: OauthProvider, mut account: Account, sub: &str) -> Account {
        match provider {
            OauthProvider::Google => account.google_id = Some(sub.to_string()),
            OauthProvider::Apple => account.apple_id = Some(sub.to_string()),
        }
        account
    }

    /// An account with a password, a user and one session, stored after
    /// `change`, as it reads back
    async fn stored_account(harness: &TestHarness, change: impl FnOnce(&mut Account)) -> Account {
        let (mut account, _, _) = harness.new_user().await;
        change(&mut account);
        account.save(&harness.db).await.unwrap();
        harness.db.fetch_account(&account.id).await.unwrap()
    }

    /// Store a passkey and an MFA ticket for the account, next to the session
    /// it has. Returns the token of the ticket.
    async fn attach(harness: &TestHarness, account: &Account) -> String {
        harness
            .db
            .insert_passkey(&Passkey::new(
                account.id.clone(),
                format!("credential-{}", TestHarness::rand_string()),
                format!("handle-{}", account.id),
                "{}".to_string(),
                "Phone".to_string(),
            ))
            .await
            .unwrap();

        let ticket = MFATicket::new(account.id.clone(), true);
        ticket.save(&harness.db).await.unwrap();

        assert_eq!(
            attached(harness, account, &ticket.token).await,
            (1, 1, true),
            "the control: a session, a passkey and a ticket are stored"
        );
        ticket.token
    }

    /// How many sessions and passkeys the account has, and whether the ticket
    /// is still there
    async fn attached(
        harness: &TestHarness,
        account: &Account,
        ticket: &str,
    ) -> (usize, u64, bool) {
        (
            harness.db.fetch_sessions(&account.id).await.unwrap().len(),
            harness.db.count_passkeys(&account.id).await.unwrap(),
            harness.db.fetch_ticket_by_token(ticket).await.is_ok(),
        )
    }

    /// Resolve `before`, a pending account with nothing in the way, and check
    /// what is returned and what is stored
    async fn assert_claimed(
        harness: &TestHarness,
        provider: OauthProvider,
        before: Account,
        sub: &str,
    ) {
        assert!(super::is_pending(&before), "the seed must be stored");
        assert!(
            before.verify_password(PASSWORD).is_ok(),
            "the control: the password of the seed is known"
        );

        let found = resolve_oauth_account(&harness.db, provider, sub, &before.email)
            .await
            .expect("no refusal");
        assert!(
            found.verify_password(PASSWORD).is_err(),
            "{:?}: the old password must stop working",
            provider
        );
        assert_ne!(found.password, before.password, "{provider:?}");

        let stored = harness.db.fetch_account(&before.id).await.unwrap();
        assert_eq!(
            stored, found,
            "{provider:?}: the stored account is returned"
        );

        let expected = Account {
            verification: EmailVerification::Verified,
            password: found.password.clone(),
            password_absent: true,
            password_reset: None,
            ..linked(provider, before, sub)
        };
        assert_eq!(found, expected, "{provider:?}: nothing else changes");

        // The callback creates its session from this copy
        found
            .create_session(&harness.db, "OAuth".to_string())
            .await
            .expect("the sign-in goes on");
    }

    /// Resolving `before` with its own address is refused with `refusal`, and
    /// changes neither the account nor what is attached to it
    async fn assert_refused(
        harness: &TestHarness,
        provider: OauthProvider,
        before: Account,
        sub: &str,
        refusal: &'static str,
    ) {
        let email = before.email.clone();
        assert_refused_for(harness, provider, before, sub, &email, refusal).await;
    }

    /// The same, with `email` as the address the provider has verified
    async fn assert_refused_for(
        harness: &TestHarness,
        provider: OauthProvider,
        before: Account,
        sub: &str,
        email: &str,
        refusal: &'static str,
    ) {
        assert!(super::is_pending(&before), "the seed must be stored");
        let ticket = attach(harness, &before).await;

        let answer = resolve_oauth_account(&harness.db, provider, sub, email).await;
        assert_eq!(
            answer.map(|account| account.id),
            Err(refusal),
            "{provider:?}"
        );

        let stored = harness.db.fetch_account(&before.id).await.unwrap();
        assert_eq!(stored, before, "{provider:?}: a refusal changes nothing");
        assert_eq!(
            attached(harness, &before, &ticket).await,
            (1, 1, true),
            "{provider:?}: a refusal removes nothing"
        );
    }

    /// Fails if: a pending account found by its address keeps the password it
    /// was made with, is not verified or linked, is not marked as having no
    /// password, or keeps an open password reset.
    #[test]
    fn a_pending_account_found_by_its_address_gets_a_new_password() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;

            for provider in PROVIDERS {
                let before = stored_account(&harness, |account| {
                    account.verification = pending();
                    account.password_reset = Some(PasswordReset {
                        token: TestHarness::rand_string(),
                        expiry: Timestamp::now_utc(),
                    });
                })
                .await;

                assert_claimed(&harness, provider, before, &TestHarness::rand_string()).await;
            }
        })
    }

    /// Fails if: a pending account that is linked to this provider id already
    /// keeps the password it was made with.
    #[test]
    fn a_pending_account_found_by_provider_id_gets_a_new_password() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;

            for provider in PROVIDERS {
                let sub = TestHarness::rand_string();
                let before = stored_account(&harness, |account| {
                    account.verification = pending();
                    *account = linked(provider, account.clone(), &sub);
                })
                .await;

                assert_eq!(
                    provider
                        .find(&harness.db, &sub)
                        .await
                        .unwrap()
                        .map(|found| found.id),
                    Some(before.id.clone()),
                    "the control: the id finds the account"
                );

                assert_claimed(&harness, provider, before, &sub).await;
            }
        })
    }

    /// Fails if: a session, a passkey or an MFA ticket made before the first
    /// verification still works after a provider sign-in, or those of another
    /// account go with them.
    #[test]
    fn a_claimed_account_keeps_no_earlier_sign_in() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let other = stored_account(&harness, |_| {}).await;
            let other_ticket = attach(&harness, &other).await;

            for provider in PROVIDERS {
                let by_address =
                    stored_account(&harness, |account| account.verification = pending()).await;
                let sub = TestHarness::rand_string();
                let by_id = stored_account(&harness, |account| {
                    account.verification = pending();
                    *account = linked(provider, account.clone(), &sub);
                })
                .await;

                for (before, sub) in [(by_address, TestHarness::rand_string()), (by_id, sub)] {
                    let ticket = attach(&harness, &before).await;

                    let found = resolve_oauth_account(&harness.db, provider, &sub, &before.email)
                        .await
                        .expect("no refusal");
                    assert_eq!(found.id, before.id, "{provider:?}");
                    assert_eq!(
                        attached(&harness, &before, &ticket).await,
                        (0, 0, false),
                        "{provider:?}"
                    );
                }
            }

            assert_eq!(
                attached(&harness, &other, &other_ticket).await,
                (1, 1, true),
                "another account is left alone"
            );
        })
    }

    /// Fails if: the sign-in goes on although what was signed in to the
    /// account could not be removed. MONGODB only: the reference store cannot
    /// fail a write.
    #[test]
    fn a_claim_that_cannot_clear_the_account_is_refused() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let Database::MongoDb(mongo) = &harness.db else {
                return;
            };

            // Nothing can be deleted from a view
            mongo
                .db()
                .collection::<Document>("mfa_tickets")
                .drop()
                .await
                .expect("drop mfa_tickets");
            mongo
                .db()
                .run_command(doc! {
                    "create": "mfa_tickets",
                    "viewOn": "accounts",
                    "pipeline": []
                })
                .await
                .expect("a view in its place");

            for provider in PROVIDERS {
                let before =
                    stored_account(&harness, |account| account.verification = pending()).await;
                assert!(
                    harness
                        .db
                        .delete_mfa_tickets_for_account(&before.id)
                        .await
                        .is_err(),
                    "the control: the tickets cannot be removed"
                );

                let sub = TestHarness::rand_string();
                let answer =
                    resolve_oauth_account(&harness.db, provider, &sub, &before.email).await;
                assert_eq!(
                    answer.map(|account| account.id),
                    Err("internal"),
                    "{provider:?}"
                );
            }
        })
    }

    /// Fails if: a pending account with TOTP on is verified, linked or handed
    /// out, whether its address or its provider id found it.
    #[test]
    fn a_pending_account_with_totp_is_refused_and_unchanged() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;

            for provider in PROVIDERS {
                let totp = |account: &mut Account| {
                    account.verification = pending();
                    account.mfa.totp_token = Totp::Enabled {
                        secret: "secret".to_string(),
                    };
                };

                let by_address = stored_account(&harness, totp).await;
                let sub = TestHarness::rand_string();
                assert_refused(&harness, provider, by_address, &sub, "account_unverified").await;

                let sub = TestHarness::rand_string();
                let by_id = stored_account(&harness, |account| {
                    totp(account);
                    *account = linked(provider, account.clone(), &sub);
                })
                .await;
                assert_refused(&harness, provider, by_id, &sub, "account_unverified").await;
            }
        })
    }

    /// Fails if: a pending account that is linked to the other provider, or
    /// to another id of this one, is verified, linked or handed out.
    #[test]
    fn a_pending_account_linked_to_another_id_is_refused_and_unchanged() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;

            for (provider, other) in [
                (OauthProvider::Google, OauthProvider::Apple),
                (OauthProvider::Apple, OauthProvider::Google),
            ] {
                for holder in [other, provider] {
                    let before = stored_account(&harness, |account| {
                        account.verification = pending();
                        *account = linked(holder, account.clone(), &TestHarness::rand_string());
                    })
                    .await;

                    let sub = TestHarness::rand_string();
                    assert_refused(&harness, provider, before, &sub, "account_unverified").await;
                }
            }
        })
    }

    /// Fails if: a pending account linked to this provider id is verified
    /// while the provider has verified another address than the stored one.
    #[test]
    fn a_pending_account_is_only_claimed_for_its_own_address() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;

            for provider in PROVIDERS {
                let sub = TestHarness::rand_string();
                let before = stored_account(&harness, |account| {
                    account.verification = pending();
                    *account = linked(provider, account.clone(), &sub);
                })
                .await;

                let other = format!("{}@example.test", TestHarness::rand_string());
                assert_refused_for(&harness, provider, before, &sub, &other, "email_mismatch")
                    .await;
            }
        })
    }

    /// Fails if: a suspended pending account, or one whose deletion is
    /// scheduled, is verified, linked or handed out, or a suspension that has
    /// run out is lifted here.
    #[test]
    fn a_suspended_pending_account_is_refused_and_unchanged() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;

            for provider in PROVIDERS {
                let suspended = |account: &mut Account| {
                    account.verification = pending();
                    account.disabled = true;
                };

                let by_address = stored_account(&harness, suspended).await;
                let sub = TestHarness::rand_string();
                assert_refused(&harness, provider, by_address, &sub, "disabled_account").await;

                let sub = TestHarness::rand_string();
                let by_id = stored_account(&harness, |account| {
                    suspended(account);
                    *account = linked(provider, account.clone(), &sub);
                })
                .await;
                assert_refused(&harness, provider, by_id, &sub, "disabled_account").await;

                let run_out = stored_account(&harness, suspended).await;
                harness
                    .db
                    .fetch_user(&run_out.id)
                    .await
                    .unwrap()
                    .update(
                        &harness.db,
                        PartialUser {
                            suspended_until: Some(Timestamp::UNIX_EPOCH),
                            ..Default::default()
                        },
                        vec![],
                    )
                    .await
                    .unwrap();
                let sub = TestHarness::rand_string();
                assert_refused(&harness, provider, run_out, &sub, "disabled_account").await;

                let deleting =
                    stored_account(&harness, |account| account.verification = pending()).await;
                harness
                    .db
                    .set_account_deletion(
                        &deleting.id,
                        Some(DeletionInfo::Scheduled {
                            after: Timestamp::now_utc(),
                        }),
                    )
                    .await
                    .unwrap();
                let deleting = harness.db.fetch_account(&deleting.id).await.unwrap();
                let sub = TestHarness::rand_string();
                assert_refused(&harness, provider, deleting, &sub, "internal").await;
            }
        })
    }

    /// Fails if: a sign-in that read the account while it was pending removes
    /// the password or the sessions of an account verified since then, does
    /// not go on when the same sign-in has linked it already, or links it
    /// although it is at another address by now.
    #[test]
    fn an_account_verified_meanwhile_is_not_claimed() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let db = &harness.db;

            for provider in PROVIDERS {
                let stale =
                    stored_account(&harness, |account| account.verification = pending()).await;
                let ticket = attach(&harness, &stale).await;
                db.set_email_verification(&stale.id, &EmailVerification::Verified)
                    .await
                    .unwrap();

                // The second round finds the id stored by the first
                let sub = TestHarness::rand_string();
                let expected = Account {
                    verification: EmailVerification::Verified,
                    ..linked(provider, stale.clone(), &sub)
                };
                for round in ["linked", "linked already"] {
                    let found = super::claim_pending(db, provider, &stale, &sub, &stale.email)
                        .await
                        .expect("no refusal");
                    assert_eq!(found, expected, "{provider:?}: {round}");
                    let stored = db.fetch_account(&stale.id).await.unwrap();
                    assert_eq!(stored, expected, "{provider:?}: {round}");
                    assert_eq!(
                        attached(&harness, &stale, &ticket).await,
                        (1, 1, true),
                        "{provider:?}: {round}"
                    );
                }

                // Verified, and moved to a new address after that
                let stale =
                    stored_account(&harness, |account| account.verification = pending()).await;
                db.set_email_verification(&stale.id, &EmailVerification::Verified)
                    .await
                    .unwrap();
                let address = format!("{}@stoat.chat", TestHarness::rand_string());
                assert!(db
                    .set_account_email(&stale.id, &address, &address)
                    .await
                    .unwrap());
                let before = db.fetch_account(&stale.id).await.unwrap();

                let sub = TestHarness::rand_string();
                let answer = super::claim_pending(db, provider, &stale, &sub, &stale.email).await;
                assert_eq!(
                    answer.map(|account| account.id),
                    Err("email_mismatch"),
                    "{provider:?}"
                );
                let stored = db.fetch_account(&stale.id).await.unwrap();
                assert_eq!(stored, before, "{provider:?}: a refusal changes nothing");
            }
        })
    }

    /// Fails if: a sign-in to an account that is not pending writes anything
    /// but the provider id, or removes a session, passkey or ticket; a move to
    /// a new address is closed; a suspended account is handed out; or a
    /// person nobody knows does not get one new account.
    #[test]
    fn an_ordinary_sign_in_only_links_or_creates() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;
            let db = &harness.db;

            for provider in PROVIDERS {
                let verified = stored_account(&harness, |_| {}).await;
                let moving = stored_account(&harness, |account| {
                    account.verification = EmailVerification::Moving {
                        new_email: format!("{}@stoat.chat", TestHarness::rand_string()),
                        token: TestHarness::rand_string(),
                        expiry: Timestamp::now_utc(),
                    };
                })
                .await;

                for before in [verified, moving] {
                    let ticket = attach(&harness, &before).await;
                    let sub = TestHarness::rand_string();
                    let expected = linked(provider, before.clone(), &sub);

                    // First by the address, then by the id that stored, with
                    // an address the provider has changed since
                    let changed = format!("{}@stoat.chat", TestHarness::rand_string());
                    for email in [&before.email, &changed] {
                        let found = resolve_oauth_account(db, provider, &sub, email)
                            .await
                            .expect("no refusal");
                        assert_eq!(found, expected, "{provider:?}");
                        assert!(
                            found.verify_password(PASSWORD).is_ok(),
                            "{:?}: the password is kept",
                            provider
                        );
                        let stored = db.fetch_account(&before.id).await.unwrap();
                        assert_eq!(stored, expected, "{provider:?}");
                        assert_eq!(
                            attached(&harness, &before, &ticket).await,
                            (1, 1, true),
                            "{provider:?}"
                        );
                    }
                }

                let suspended = stored_account(&harness, |account| account.disabled = true).await;
                let sub = TestHarness::rand_string();
                let answer = resolve_oauth_account(db, provider, &sub, &suspended.email).await;
                assert_eq!(
                    answer.map(|account| account.id),
                    Err("disabled_account"),
                    "{provider:?}"
                );

                let sub = TestHarness::rand_string();
                let email = format!("{}@stoat.chat", TestHarness::rand_string());
                let created = resolve_oauth_account(db, provider, &sub, &email)
                    .await
                    .expect("a new account");
                assert_eq!(created.email, email, "{provider:?}");
                assert_eq!(created.verification, EmailVerification::Verified);
                assert_eq!(provider.linked_id(&created), Some(sub.as_str()));
                assert!(created.password_absent, "a new account has no password");

                let again = resolve_oauth_account(db, provider, &sub, &email)
                    .await
                    .expect("the same account");
                assert_eq!(again.id, created.id, "{provider:?}");
            }
        })
    }

    /// The part of `code` from `from` up to the next `to`
    fn between<'a>(code: &'a str, from: &str, to: &str) -> &'a str {
        let start = code
            .find(from)
            .unwrap_or_else(|| panic!("no `{}` in the code", from));
        let length = code[start..]
            .find(to)
            .unwrap_or_else(|| panic!("no `{}` after `{}`", to, from));
        &code[start..start + length]
    }

    /// Fails if: either callback finds, creates, links or verifies an account
    /// itself instead of taking the one `resolve_oauth_account` answers with,
    /// or hands out a session or an MFA ticket before that.
    #[test]
    fn both_callbacks_only_resolve_the_account() {
        let google = shipping(include_str!("google_callback.rs"));
        let apple = shipping(include_str!("apple_callback.rs"));

        for (file, code, provider) in [
            (
                "google_callback.rs",
                between(&google, "asyncfncallback_inner(", "fndecode_claims("),
                "Google",
            ),
            ("apple_callback.rs", apple.as_str(), "Apple"),
        ] {
            let resolved = statement_at(
                code,
                &format!(
                    "letaccount=resolve_oauth_account(db,OauthProvider::{provider},&claims.sub,&email).await?;"
                ),
            );
            for hand_out in [CREATE, "MFATicket::new("] {
                let at = code
                    .find(hand_out)
                    .unwrap_or_else(|| panic!("{}: no `{}`", file, hand_out));
                assert!(resolved < at, "{}: `{}` comes too early", file, hand_out);
            }

            assert_eq!(code.matches("resolve_oauth_account(").count(), 1, "{file}");
            assert_eq!(code.matches("letaccount=").count(), 1, "{file}");
            // No other read or write of the database, and no other source of
            // an account
            for other in [
                "db.",
                "Account::",
                "OauthProvider::Google.",
                "OauthProvider::Apple.",
                "mutaccount",
                "claim_pending(",
                "account_for_verified_email(",
            ] {
                assert!(!code.contains(other), "{}: `{}`", file, other);
            }
        }
    }

    /// Fails if: the shared code looks an address up without
    /// `Account::fetch_by_email`, writes a whole account, verifies an account
    /// outside the claim, links in a third place, or goes on when what was
    /// signed in to a claimed account could not be removed.
    #[test]
    fn the_shared_code_claims_and_links_through_the_helpers() {
        let google = shipping(include_str!("google_callback.rs"));

        assert_eq!(
            google.matches("Account::fetch_by_email(db,email)").count(),
            1
        );
        for other in [
            "fetch_account_by_normalised_email",
            "normalise_email",
            "account.save(",
            "save_account(",
            "verify_account_email_if_pending",
            "set_email_verification",
            "EmailVerification::Verified",
        ] {
            assert!(!google.contains(other), "`{}`", other);
        }

        for (once, count) in [
            ("db.link_account_google(&account.id,sub)", 1),
            ("db.link_account_apple(&account.id,sub)", 1),
            ("db.claim_pending_account_google(id,sub,random_hash)", 1),
            ("db.claim_pending_account_apple(id,sub,random_hash)", 1),
            ("db.link_account_", 2),
            ("db.claim_pending_account_", 2),
            ("provider.claim(", 1),
            ("provider.link(", 2),
        ] {
            assert_eq!(google.matches(once).count(), count, "`{once}`");
        }

        statement_at(
            &google,
            "claimed.clear_sign_in_state(db).await.map_err(|_|\"internal\")?;",
        );
    }

    /// Fails if: linking writes more of the copy it was given than the
    /// provider id (a copy read before a password change or a suspension
    /// would put the old values back), or answers with that copy instead of
    /// the stored account.
    #[test]
    fn linking_writes_only_the_provider_id() {
        crate::util::test::rt().block_on(async {
            let harness = TestHarness::new().await;

            for provider in PROVIDERS {
                let (stale, _, _) = harness.new_user().await;

                // The row changes after the copy was read
                assert!(harness
                    .db
                    .replace_account_password(&stale.id, &stale.password, "newer-hash")
                    .await
                    .unwrap());
                assert!(harness
                    .db
                    .set_account_disabled(&stale.id, true)
                    .await
                    .unwrap());

                let sub = TestHarness::rand_string();
                let linked = provider
                    .link(&harness.db, &stale, &sub)
                    .await
                    .expect("the stored account");
                assert_eq!(provider.linked_id(&linked), Some(sub.as_str()));
                assert_eq!(linked.password, "newer-hash");
                assert!(linked.disabled, "the callback must see the stored flag");

                let stored = harness.db.fetch_account(&stale.id).await.unwrap();
                assert_eq!(stored, linked);
            }
        })
    }
}
