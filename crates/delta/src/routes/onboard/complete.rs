use once_cell::sync::Lazy;
use regex::Regex;
use revolt_config::config;
use revolt_database::{
    is_invalid_session, Database, Invite, Member, PartialUser, Referral, ReferralSource, Session,
    User,
};
use revolt_models::v0::{self, UserFlags};
use revolt_result::{create_error, Error, ErrorType, Result};

use rocket::{serde::json::Json, State};
use serde::{Deserialize, Serialize};
use validator::Validate;

/// Regex for valid usernames
///
/// Block zero width space
/// Block lookalike characters
pub static RE_USERNAME: Lazy<Regex> = Lazy::new(|| Regex::new(r"^(\p{L}|[\d_.-])+$").unwrap());

/// # New User Data
#[derive(Validate, Serialize, Deserialize, JsonSchema)]
pub struct DataOnboard {
    /// New username which will be used to identify the user on the platform
    #[validate(length(min = 2, max = 32), regex = "RE_USERNAME")]
    pub(crate) username: String,
    /// Referral code of the user who invited this one
    #[validate(length(min = 1, max = 32))]
    pub(crate) referral_code: Option<String>,
    /// Server invite code this user signed up through
    #[validate(length(min = 1, max = 128))]
    pub(crate) invite_code: Option<String>,
}

/// Whether a user can be credited with a referral
fn can_refer(user: &User) -> bool {
    user.bot.is_none() && user.flags.unwrap_or_default() & UserFlags::Deleted as i32 == 0
}

/// Creator of a server invite, if they can be credited with a referral
///
/// Any failure gives no referrer; an invite code never blocks signup.
async fn referrer_from_invite(db: &Database, input: &str) -> Option<(String, ReferralSource)> {
    let Ok(Invite::Server { creator, code, .. }) = db.fetch_invite(input).await else {
        return None;
    };

    let creator = db.fetch_user(&creator).await.ok()?;
    if !can_refer(&creator) {
        return None;
    }

    Some((creator.id, ReferralSource::ServerInvite { code }))
}

/// Onboarding that passed every check and has written nothing yet
pub(crate) struct ValidOnboarding {
    username: String,
    /// Who gets the referral, and how they were found
    referral: Option<(String, ReferralSource)>,
}

/// A user that was just created, with the follow-up writes still to run
pub(crate) struct OnboardedUser {
    pub(crate) user: User,
    referral: Option<(String, ReferralSource)>,
}

/// Check everything onboarding asks for. Writes nothing, so it can run more
/// than once for one sign-up (passkey sign-up runs it at start and again at
/// finish).
///
/// `FailedValidation` for a bad username or code shape, `InvalidReferralCode`
/// for a referral code that names nobody who can be credited, `UsernameTaken`
/// when the name has no discriminator left. A server invite code never
/// refuses: it only finds a referrer, or none.
///
/// The name filter and the homoglyph clean-up run here and again inside
/// `User::create` (which also picks the discriminator) in
/// `create_onboarded_user`.
pub(crate) async fn validate_onboarding(
    db: &Database,
    data: DataOnboard,
) -> Result<ValidOnboarding> {
    data.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;

    let DataOnboard {
        username,
        referral_code,
        invite_code,
    } = data;

    // Resolve the referrer before the user exists, so an unknown referral
    // code is rejected without creating anything
    let referral = if let Some(input) = referral_code {
        let referrer_id = Referral::resolve_code(db, &input)
            .await?
            .ok_or_else(|| create_error!(InvalidReferralCode))?;

        let referrer = match db.fetch_user(&referrer_id).await {
            Ok(referrer) => referrer,
            Err(error) if matches!(error.error_type, ErrorType::NotFound) => {
                return Err(create_error!(InvalidReferralCode))
            }
            Err(error) => return Err(error),
        };

        if !can_refer(&referrer) {
            return Err(create_error!(InvalidReferralCode));
        }

        Some((referrer.id, ReferralSource::Code))
    } else if let Some(input) = invite_code {
        referrer_from_invite(db, &input).await
    } else {
        None
    };

    // The name passes the filter, and its cleaned-up form still has a
    // discriminator free. `User::create` runs both again, and its answer is
    // the one that counts
    let cleaned = User::check_new_username(&username).await?;
    User::find_discriminator(db, &cleaned, None).await?;

    Ok(ValidOnboarding { username, referral })
}

/// Create the user of account `account_id` (the two share one id): name
/// filter, discriminator and policy stamp through `User::create`.
///
/// This is the one write here that can fail. The follow-up writes wait in
/// the answer: run `OnboardedUser::settle` once nothing can undo the user.
pub(crate) async fn create_onboarded_user(
    db: &Database,
    account_id: String,
    valid: ValidOnboarding,
) -> Result<OnboardedUser> {
    let ValidOnboarding { username, referral } = valid;

    let user = User::create(
        db,
        username,
        account_id,
        referral.as_ref().map(|_| PartialUser {
            referral_pending: Some(true),
            ..Default::default()
        }),
    )
    .await?;

    Ok(OnboardedUser { user, referral })
}

impl OnboardedUser {
    /// The writes that follow a new user: the referral row and the
    /// welcome-server join. Both are best-effort and never fail onboarding.
    ///
    /// The welcome-server join runs only when `has_confirmed_email` is true
    /// (`Account::has_confirmed_email` of the account this user belongs to).
    /// An account without one joins once it confirms an email
    /// (`email_add_finish`). A guest is never joined, whatever is passed.
    pub(crate) async fn settle(self, db: &Database, has_confirmed_email: bool) -> User {
        let OnboardedUser { user, referral } = self;

        // Best-effort: a pending flag left without a referral is cleared by
        // the qualification sweep
        if let Some((referrer, source)) = referral {
            if let Err(err) = Referral::create_for_invitee(db, &user.id, &referrer, source).await {
                log::warn!(
                    "Failed to record referral of {} by {referrer}: {err:?}",
                    user.id
                );
            }
        }

        // Auto-join the configured welcome / landing-spot server, if one is set
        // and the account has a confirmed email (no join without one). A guest
        // never joins it; no route hands one in, and this does not rely on that.
        // Best-effort: onboarding must never fail because of this. We ignore a
        // missing/misconfigured server id, an existing membership, a ban, etc.
        let welcome_server = if has_confirmed_email && !user.is_guest() {
            config().await.features.welcome_server
        } else {
            None
        };
        if let Some(welcome_id) = welcome_server.as_deref().filter(|id| !id.is_empty()) {
            match db.fetch_server(welcome_id).await {
                Ok(server) => {
                    if let Err(err) = Member::create(db, &server, &user, None).await {
                        log::warn!(
                            "Failed to auto-join user {} to welcome server {welcome_id}: {err:?}",
                            user.id
                        );
                    }
                }
                Err(err) => {
                    log::warn!(
                        "welcome_server {welcome_id} is set but could not be fetched: {err:?}"
                    )
                }
            }
        }

        user
    }
}

/// # Complete Onboarding
///
/// This sets a new username, completes onboarding and allows a user to start using Sloga.
///
/// Closed to guests: `Session` refuses a guest's session, and `User` a
/// guest's row behind any other session.
#[openapi(tag = "Onboarding")]
#[post("/complete", data = "<data>")]
pub async fn complete(
    db: &State<Database>,
    session: Session,
    user: std::result::Result<User, Error>,
    data: Json<DataOnboard>,
) -> Result<Json<v0::User>> {
    match user {
        Ok(_) => return Err(create_error!(AlreadyOnboarded)),
        // No user yet: the session exists but onboarding has not run
        Err(error) if is_invalid_session(&error) => {}
        // A failed lookup is not "no user yet": going on would create a user over an existing one
        Err(error) => return Err(error),
    }

    // The same three steps a passkey sign-up runs (`routes/passkey/signup.rs`)
    let valid = validate_onboarding(db, data.into_inner()).await?;
    let onboarded = create_onboarded_user(db, session.user_id, valid).await?;

    // The welcome-server join needs a confirmed email. A failed read counts
    // as none: the join is best effort and onboarding never fails on it
    let has_confirmed_email = match db.fetch_account(&onboarded.user.id).await {
        Ok(account) => account.has_confirmed_email(),
        Err(err) => {
            log::warn!(
                "Could not read the account of {} at onboarding; skipping the welcome-server join: {:?}",
                onboarded.user.id,
                err.error_type
            );
            false
        }
    };
    let user = onboarded.settle(db, has_confirmed_email).await;

    Ok(Json(user.into_self(false).await))
}

/// The welcome server in the route tests (`features.welcome_server`).
///
/// The config can be set once per process, before the harness exists, so
/// the test picks the welcome id first (`new_welcome_id`), puts it in the
/// config, and stores a server under it once the harness is up
/// (`store_server_as`).
#[cfg(test)]
pub(crate) mod welcome_fixtures {
    use revolt_database::{Server, User};
    use revolt_models::v0;
    use rocket::http::Status;
    use serde_json::Value;

    use crate::util::test::TestHarness;

    /// An id for a server that does not exist yet
    pub fn new_welcome_id() -> String {
        ulid::Ulid::new().to_string()
    }

    /// A server owned by `owner`, stored under `id`, with no channels and no
    /// members (`Server::create` picks its own id, so its row is copied)
    pub async fn store_server_as(
        harness: &TestHarness,
        owner: &User,
        id: &str,
        discoverable: bool,
    ) -> Server {
        let (server, _) = Server::create(
            &harness.db,
            v0::DataCreateServer {
                name: "Welcome".to_string(),
                ..Default::default()
            },
            owner,
            false,
        )
        .await
        .expect("`Server`");

        let stored = Server {
            id: id.to_string(),
            channels: vec![],
            discoverable,
            ..server
        };
        harness
            .db
            .insert_server(&stored)
            .await
            .expect("the server under its chosen id");
        stored
    }

    pub async fn is_member(harness: &TestHarness, server_id: &str, user_id: &str) -> bool {
        harness.db.fetch_member(server_id, user_id).await.is_ok()
    }

    /// The refusal for an account without a confirmed email: 403, type
    /// `EmailRequired` and this `action`
    pub fn assert_email_required(status: Status, body: &Value, action: &str) {
        assert_eq!(status, Status::Forbidden, "{body}");
        assert_eq!(body["type"], "EmailRequired", "{body}");
        assert_eq!(body["action"], action, "{body}");
    }
}

#[cfg(test)]
mod test {
    use super::welcome_fixtures::{is_member, new_welcome_id, store_server_as};
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::{
        Account, Bot, Invite, PartialUser, Referral, ReferralSource, ReferralStatus, User,
    };
    use revolt_models::v0::UserFlags;
    use revolt_result::{Error, ErrorType};
    use rocket::http::{ContentType, Header, Status};
    use rocket::local::asynchronous::LocalResponse;
    use serde_json::json;

    /// Account and session with no user yet, as right after signup
    async fn signed_up(harness: &TestHarness) -> (String, String) {
        let id = ulid::Ulid::new().to_string();
        let (_, session) = harness.account_from_user(id.clone()).await;
        (id, session.token)
    }

    async fn onboard<'a>(
        harness: &'a TestHarness,
        token: &str,
        body: serde_json::Value,
    ) -> LocalResponse<'a> {
        harness
            .client
            .post("/onboard/complete")
            .header(Header::new("x-session-token", token.to_string()))
            .header(ContentType::JSON)
            .body(body.to_string())
            .dispatch()
            .await
    }

    #[test]
    fn referral_code_records_pending_referral() {
        crate::util::test::rt().block_on(referral_code_records_pending_referral_case())
    }

    async fn referral_code_records_pending_referral_case() {
        let harness = TestHarness::new().await;
        let (_, _, referrer) = harness.new_user().await;
        let code = Referral::code_for_user(&harness.db, &referrer.id)
            .await
            .expect("code");

        let (id, token) = signed_up(&harness).await;
        let response = onboard(
            &harness,
            &token,
            json!({
                "username": TestHarness::rand_string(),
                "referral_code": format!("sloga-{}", code.to_lowercase())
            }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);

        let user = harness.db.fetch_user(&id).await.expect("user");
        assert_eq!(user.referral_pending, Some(true));

        let referral = harness
            .db
            .fetch_referral(&id)
            .await
            .expect("fetch")
            .expect("referral");
        assert_eq!(referral.referrer, referrer.id);
        assert_eq!(referral.status, ReferralStatus::Pending);
        assert!(matches!(referral.source, ReferralSource::Code));
    }

    #[test]
    fn unknown_referral_code_is_rejected_before_signup() {
        crate::util::test::rt().block_on(unknown_referral_code_is_rejected_before_signup_case())
    }

    async fn unknown_referral_code_is_rejected_before_signup_case() {
        let harness = TestHarness::new().await;
        let (id, token) = signed_up(&harness).await;

        for code in ["ZZZZ", "not a code"] {
            let response = onboard(
                &harness,
                &token,
                json!({ "username": TestHarness::rand_string(), "referral_code": code }),
            )
            .await;
            assert_eq!(response.status(), Status::BadRequest);
            let error: Error = response.into_json().await.expect("error");
            assert!(matches!(error.error_type, ErrorType::InvalidReferralCode));
        }

        assert!(harness.db.fetch_user(&id).await.is_err());
    }

    #[test]
    fn deleted_or_bot_referrer_is_rejected() {
        crate::util::test::rt().block_on(deleted_or_bot_referrer_is_rejected_case())
    }

    async fn deleted_or_bot_referrer_is_rejected_case() {
        let harness = TestHarness::new().await;
        let deleted = User::create(
            &harness.db,
            TestHarness::rand_string(),
            None,
            PartialUser {
                flags: Some(UserFlags::Deleted as i32),
                ..Default::default()
            },
        )
        .await
        .expect("user");
        let (_, _, owner) = harness.new_user().await;
        let (_, bot) = Bot::create(&harness.db, TestHarness::rand_string(), &owner, None)
            .await
            .expect("bot");

        let (id, token) = signed_up(&harness).await;
        for referrer in [&deleted, &bot] {
            let code = Referral::code_for_user(&harness.db, &referrer.id)
                .await
                .expect("code");
            let response = onboard(
                &harness,
                &token,
                json!({ "username": TestHarness::rand_string(), "referral_code": code }),
            )
            .await;
            assert_eq!(response.status(), Status::BadRequest);
            let error: Error = response.into_json().await.expect("error");
            assert!(matches!(error.error_type, ErrorType::InvalidReferralCode));
        }

        assert!(harness.db.fetch_user(&id).await.is_err());
    }

    #[test]
    fn server_invite_credits_its_creator() {
        crate::util::test::rt().block_on(server_invite_credits_its_creator_case())
    }

    async fn server_invite_credits_its_creator_case() {
        let harness = TestHarness::new().await;
        let (_, _, creator) = harness.new_user().await;
        harness
            .db
            .insert_invite(&Invite::Server {
                code: "referralinvite".to_string(),
                server: "server".to_string(),
                creator: creator.id.clone(),
                channel: "channel".to_string(),
            })
            .await
            .expect("invite");

        let (id, token) = signed_up(&harness).await;
        let response = onboard(
            &harness,
            &token,
            json!({ "username": TestHarness::rand_string(), "invite_code": "referralinvite" }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);

        let referral = harness
            .db
            .fetch_referral(&id)
            .await
            .expect("fetch")
            .expect("referral");
        assert_eq!(referral.referrer, creator.id);
        assert!(matches!(
            referral.source,
            ReferralSource::ServerInvite { ref code } if code == "referralinvite"
        ));
    }

    #[test]
    fn unusable_invite_is_ignored() {
        crate::util::test::rt().block_on(unusable_invite_is_ignored_case())
    }

    async fn unusable_invite_is_ignored_case() {
        let harness = TestHarness::new().await;
        let (id, token) = signed_up(&harness).await;
        let response = onboard(
            &harness,
            &token,
            json!({ "username": TestHarness::rand_string(), "invite_code": "missing" }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);

        let user = harness.db.fetch_user(&id).await.expect("user");
        assert_eq!(user.referral_pending, None);
        assert!(harness
            .db
            .fetch_referral(&id)
            .await
            .expect("fetch")
            .is_none());
    }

    #[test]
    fn complete_already_onboarded() {
        crate::util::test::rt().block_on(complete_already_onboarded_case())
    }

    async fn complete_already_onboarded_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let response = onboard(
            &harness,
            &session.token,
            json!({ "username": TestHarness::rand_string() }),
        )
        .await;
        assert_eq!(response.status(), Status::Forbidden);
        let error: Error = response.into_json().await.expect("error");
        assert!(matches!(error.error_type, ErrorType::AlreadyOnboarded));

        let unchanged = harness.db.fetch_user(&user.id).await.expect("user");
        assert_eq!(unchanged.username, user.username);
    }

    /// The config with `welcome_id` as the welcome server, then a harness
    /// (nextest only: the override is per process)
    async fn harness_with_welcome(welcome_id: &str) -> TestHarness {
        let welcome_id = welcome_id.to_string();
        revolt_config::overwrite_config(move |settings| {
            settings.features.welcome_server = Some(welcome_id);
        })
        .await;

        TestHarness::new().await
    }

    #[test]
    fn onboarding_with_a_confirmed_email_joins_the_welcome_server() {
        crate::util::test::rt()
            .block_on(onboarding_with_a_confirmed_email_joins_the_welcome_server_case())
    }

    /// Fails if: onboarding an account with a confirmed email stops joining
    /// the welcome server (the control for the test below).
    async fn onboarding_with_a_confirmed_email_joins_the_welcome_server_case() {
        let welcome_id = new_welcome_id();
        let harness = harness_with_welcome(&welcome_id).await;
        let (_, _, owner) = harness.new_user().await;
        store_server_as(&harness, &owner, &welcome_id, false).await;

        let (id, token) = signed_up(&harness).await;
        let response = onboard(
            &harness,
            &token,
            json!({ "username": TestHarness::rand_string() }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);

        assert!(is_member(&harness, &welcome_id, &id).await);
    }

    #[test]
    fn onboarding_without_a_confirmed_email_skips_the_welcome_server() {
        crate::util::test::rt()
            .block_on(onboarding_without_a_confirmed_email_skips_the_welcome_server_case())
    }

    /// Fails if: `complete` joins the welcome server for an account that has
    /// no email, or refuses its onboarding.
    async fn onboarding_without_a_confirmed_email_skips_the_welcome_server_case() {
        let welcome_id = new_welcome_id();
        let harness = harness_with_welcome(&welcome_id).await;
        let (_, _, owner) = harness.new_user().await;
        store_server_as(&harness, &owner, &welcome_id, false).await;

        // An account with no email and a session, no user yet
        let account = Account::new_passkey_signup(None).expect("`Account`");
        harness.db.save_account(&account).await.expect("`Account`");
        let session = account
            .create_session(&harness.db, String::new())
            .await
            .expect("`Session`");
        assert!(!account.has_confirmed_email(), "the control: no email");

        let response = onboard(
            &harness,
            &session.token,
            json!({ "username": TestHarness::rand_string() }),
        )
        .await;
        assert_eq!(response.status(), Status::Ok);

        harness.db.fetch_user(&account.id).await.expect("user");
        assert!(harness.db.fetch_server(&welcome_id).await.is_ok());
        assert!(!is_member(&harness, &welcome_id, &account.id).await);
    }
}

#[cfg(test)]
mod guest_test {
    use super::welcome_fixtures::{is_member, new_welcome_id, store_server_as};
    use super::OnboardedUser;
    use crate::util::test::{guests_on_with, new_guest, TestHarness};
    use rocket::http::{ContentType, Header, Status};
    use serde_json::json;

    /// Guest access on and `welcome_id` as the welcome server, then a
    /// harness (nextest only: the override is per process)
    async fn harness_with_guests_and_welcome(welcome_id: &str) -> TestHarness {
        let welcome_id = welcome_id.to_string();
        guests_on_with(move |settings| {
            settings.features.welcome_server = Some(welcome_id);
        })
        .await;

        TestHarness::new().await
    }

    async fn onboard(harness: &TestHarness, token: &str) -> Status {
        harness
            .client
            .post("/onboard/complete")
            .header(Header::new("x-session-token", token.to_string()))
            .header(ContentType::JSON)
            .body(json!({ "username": TestHarness::rand_string() }).to_string())
            .dispatch()
            .await
            .status()
    }

    #[test]
    fn a_guest_cannot_complete_onboarding() {
        crate::util::test::rt().block_on(a_guest_cannot_complete_onboarding_case())
    }

    /// A guest is refused onboarding: its user is left as it was and it is
    /// not in the welcome server afterwards.
    ///
    /// Control, same config: a new ordinary account onboards and joins it.
    async fn a_guest_cannot_complete_onboarding_case() {
        let welcome_id = new_welcome_id();
        let harness = harness_with_guests_and_welcome(&welcome_id).await;
        let (_, _, owner) = harness.new_user().await;
        store_server_as(&harness, &owner, &welcome_id, false).await;
        let (server, _) = harness.new_server(&owner).await;
        let (guest, session) = new_guest(&harness.db, &server).await;

        assert_eq!(onboard(&harness, &session.token).await, Status::Forbidden);

        let stored = harness.db.fetch_user(&guest.id).await.expect("the guest");
        assert_eq!(stored.username, guest.username);
        assert!(stored.is_guest());
        assert!(!is_member(&harness, &welcome_id, &guest.id).await);
        assert!(is_member(&harness, &server.id, &guest.id).await);

        let id = ulid::Ulid::new().to_string();
        let (_, pending) = harness.account_from_user(id.clone()).await;
        assert_eq!(onboard(&harness, &pending.token).await, Status::Ok);
        assert!(is_member(&harness, &welcome_id, &id).await);
    }

    #[test]
    fn settling_a_guest_never_joins_the_welcome_server() {
        crate::util::test::rt().block_on(settling_a_guest_never_joins_the_welcome_server_case())
    }

    /// The follow-up writes handed a guest, with "has a confirmed email"
    /// claimed, leave the guest out of the welcome server. (`Member::create`
    /// refuses it as well; the text pin below holds the check made here.)
    async fn settling_a_guest_never_joins_the_welcome_server_case() {
        let welcome_id = new_welcome_id();
        let harness = harness_with_guests_and_welcome(&welcome_id).await;
        let (_, _, owner) = harness.new_user().await;
        store_server_as(&harness, &owner, &welcome_id, false).await;
        let (server, _) = harness.new_server(&owner).await;
        let (guest, _) = new_guest(&harness.db, &server).await;

        let settled = OnboardedUser {
            user: guest.clone(),
            referral: None,
        }
        .settle(&harness.db, true)
        .await;

        assert_eq!(settled.id, guest.id);
        assert!(!is_member(&harness, &welcome_id, &guest.id).await);
    }

    /// `settle` skips the welcome join for a guest before it reads the
    /// config or fetches the server. Pinned on the source because the join
    /// itself refuses a guest too, so no test can tell the two apart.
    #[test]
    fn the_welcome_join_is_skipped_for_a_guest() {
        const SOURCE: &str = include_str!("complete.rs");
        let start = SOURCE
            .find("pub(crate) async fn settle(")
            .expect("`settle`");
        let end = start
            + SOURCE[start..]
                .find("pub async fn complete(")
                .expect("the route");
        let body = &SOURCE[start..end];

        assert!(
            body.contains("let welcome_server = if has_confirmed_email && !user.is_guest()"),
            "`settle` must skip the welcome server for a guest"
        );
    }
}
