use iso8601_timestamp::{Duration, Timestamp};

use nanoid::nanoid;
use revolt_config::config;
use revolt_result::Result;
use serde_json::json;

use crate::{
    events::client::EventV1,
    util::{
        email::{
            email_templates, generate_placeholder_email, is_invalid_tld_address,
            is_no_email_address, normalise_email, send_email,
        },
        password::hash_password,
    },
    Database, MFATicket, Session, User, MFA_TICKET_MAX_ATTEMPTS,
};
use revolt_models::v0;

auto_derived_partial!(
    /// Account model
    pub struct Account {
        /// Unique Id
        #[serde(rename = "_id")]
        pub id: String,

        /// User's email
        pub email: String,

        /// Normalised email
        ///
        /// (see https://github.com/insertish/authifier/#how-does-authifier-work)
        pub email_normalised: String,

        /// Argon2 hashed password
        pub password: String,

        /// Whether the account is disabled
        #[serde(default)]
        pub disabled: bool,

        /// Email verification status
        pub verification: EmailVerification,

        /// Password reset information
        pub password_reset: Option<PasswordReset>,

        /// Account deletion information
        pub deletion: Option<DeletionInfo>,

        /// Account lockout
        ///
        /// Written only by the lockout ops, never by `save_account`
        #[serde(default)]
        pub lockout: Option<Lockout>,

        /// Multi-factor authentication information
        pub mfa: MultiFactorAuthentication,

        /// Google account id, if this account is linked to Google OAuth
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub google_id: Option<String>,

        /// Apple user id (id_token `sub`), if linked to Sign in with Apple
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub apple_id: Option<String>,

        /// Whether the account has no usable password: it holds the hash of a
        /// random string (made by a passkey sign-up or for a guest, made or
        /// claimed through Google or Apple, or started over by another
        /// sign-up) and none has been set since
        ///
        /// Always serialised: `save_account` writes a `$set`, which can only
        /// turn this off again if `false` is part of the document
        #[serde(default)]
        pub password_absent: bool,

        /// Whether the account has no email address
        ///
        /// `email` and `email_normalised` then hold a random stand-in at
        /// `noemail.invalid` (the unique indexes need a value), and the
        /// account is stored `Verified`. Read the address through
        /// [`Account::real_email`], never from the fields.
        ///
        /// Always serialised, for the same reason as `password_absent`
        #[serde(default)]
        pub email_absent: bool,
    },
    "PartialAccount"
);

auto_derived!(
    /// Email verification status
    #[serde(tag = "status")]
    pub enum EmailVerification {
        /// Account is verified
        Verified,
        /// Pending email verification
        Pending { token: String, expiry: Timestamp },
        /// Moving to a new email
        Moving {
            new_email: String,
            token: String,
            expiry: Timestamp,
        },
    }

    /// Password reset information
    pub struct PasswordReset {
        /// Token required to change password
        pub token: String,
        /// Time at which this token expires
        pub expiry: Timestamp,
    }

    /// Account deletion information
    #[serde(tag = "status")]
    pub enum DeletionInfo {
        /// The user must confirm deletion by email
        WaitingForVerification { token: String, expiry: Timestamp },
        /// The account is scheduled for deletion
        Scheduled { after: Timestamp },
        /// This account was deleted
        Deleted,
    }

    /// Lockout information
    pub struct Lockout {
        /// Attempt counter
        pub attempts: i32,
        /// Time at which this lockout expires
        pub expiry: Option<Timestamp>,
    }

    /// MFA configuration
    #[derive(Default)]
    pub struct MultiFactorAuthentication {
        /// Allow password-less email OTP login
        /// (1-Factor)
        // #[serde(skip_serializing_if = "is_false", default)]
        // pub enable_email_otp: bool,

        /// Allow trusted handover
        /// (1-Factor)
        // #[serde(skip_serializing_if = "is_false", default)]
        // pub enable_trusted_handover: bool,

        /// Allow email MFA
        /// (2-Factor)
        // #[serde(skip_serializing_if = "is_false", default)]
        // pub enable_email_mfa: bool,

        /// TOTP MFA token, enabled if present
        /// (2-Factor)
        #[serde(skip_serializing_if = "Totp::is_empty", default)]
        pub totp_token: Totp,

        /// Security Key MFA token, enabled if present
        /// (2-Factor)
        // #[serde(skip_serializing_if = "Option::is_none")]
        // pub security_key_token: Option<String>,

        /// Recovery codes
        #[serde(skip_serializing_if = "Vec::is_empty", default)]
        pub recovery_codes: Vec<String>,
    }

    /// MFA method
    #[derive(Hash)]
    pub enum MFAMethod {
        Password,
        Recovery,
        Totp,
        // Never returned by `get_methods`, so the login MFA step never offers it
        Passkey,
    }

    #[derive(Default)]
    #[serde(tag = "status")]
    pub enum Totp {
        /// Disabled
        #[default]
        Disabled,
        /// Waiting for user activation
        Pending { secret: String },
        /// Required on account
        Enabled { secret: String },
    }
);

/// What an MFA response is being checked for
///
/// Every caller of [`Account::consume_mfa_response`] names one of these, and
/// the allowed methods follow from it. There is no default: a new caller has
/// to choose.
#[derive(Clone, Copy)]
pub enum MfaPurpose<'a> {
    /// The second step of a login, authorising this login ticket
    /// (`routes/session/login.rs`). Allowed methods are
    /// `account.mfa.get_methods()`, which never offers a passkey. One
    /// attempt is counted against the ticket, the code stored on it at
    /// creation is accepted, and a success claims it (single use).
    LoginStep(&'a MFATicket),
    /// Minting a validated ticket from a signed-in session, to confirm a
    /// sensitive action (`PUT /auth/mfa/ticket`,
    /// `routes/mfa/create_ticket.rs`). Allowed methods are
    /// [`Account::ticket_methods`]. No ticket exists yet, so none is
    /// counted or claimed.
    MintTicket,
}

impl MultiFactorAuthentication {
    // Check whether MFA is in-use
    pub fn is_active(&self) -> bool {
        matches!(self.totp_token, Totp::Enabled { .. })
    }

    // Check whether there are still usable recovery codes
    pub fn has_recovery(&self) -> bool {
        !self.recovery_codes.is_empty()
    }

    // Get available MFA methods
    pub fn get_methods(&self) -> Vec<MFAMethod> {
        if let Totp::Enabled { .. } = self.totp_token {
            let mut methods = vec![MFAMethod::Totp];

            if self.has_recovery() {
                methods.push(MFAMethod::Recovery);
            }

            methods
        } else {
            vec![MFAMethod::Password]
        }
    }

    // Generate new recovery codes
    pub fn generate_recovery_codes(&mut self) {
        static ALPHABET: [char; 32] = [
            '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', 'a', 'b', 'c', 'd', 'e', 'f', 'g',
            'h', 'j', 'k', 'm', 'n', 'p', 'q', 'r', 's', 't', 'v', 'w', 'x', 'y', 'z',
        ];

        let mut codes = vec![];
        for _ in 1..=10 {
            codes.push(format!(
                "{}-{}",
                nanoid!(5, &ALPHABET),
                nanoid!(5, &ALPHABET)
            ));
        }

        self.recovery_codes = codes;
    }

    // Generate new TOTP secret
    pub fn generate_new_totp_secret(&mut self) -> Result<String> {
        if let Totp::Enabled { .. } = self.totp_token {
            return Err(create_error!(OperationFailed));
        }

        let secret: [u8; 10] = rand::random();
        let secret = base32::encode(base32::Alphabet::RFC4648 { padding: false }, &secret);

        self.totp_token = Totp::Pending {
            secret: secret.clone(),
        };

        Ok(secret)
    }

    /// Enable TOTP using a given MFA response
    pub fn enable_totp(&mut self, response: v0::MFAResponse) -> Result<()> {
        if let v0::MFAResponse::Totp { totp_code } = response {
            let code = self.totp_token.generate_code()?;

            if code == totp_code {
                let mut totp = Totp::Disabled;
                std::mem::swap(&mut totp, &mut self.totp_token);

                if let Totp::Pending { secret } = totp {
                    self.totp_token = Totp::Enabled { secret };

                    Ok(())
                } else {
                    Err(create_error!(OperationFailed))
                }
            } else {
                Err(create_error!(InvalidToken))
            }
        } else {
            Err(create_error!(InvalidToken))
        }
    }
}

impl Totp {
    /// Whether TOTP information is empty
    pub fn is_empty(&self) -> bool {
        matches!(self, Totp::Disabled)
    }

    /// Whether TOTP is disabled
    pub fn is_disabled(&self) -> bool {
        !matches!(self, Totp::Enabled { .. })
    }

    // Generate a TOTP code from secret
    pub fn generate_code(&self) -> Result<String> {
        if let Totp::Enabled { secret } | Totp::Pending { secret } = &self {
            let seconds: u64 = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();

            Ok(totp_lite::totp_custom::<totp_lite::Sha1>(
                totp_lite::DEFAULT_STEP,
                6,
                &base32::decode(base32::Alphabet::RFC4648 { padding: false }, secret)
                    .expect("valid base32 secret"),
                seconds,
            ))
        } else {
            Err(create_error!(OperationFailed))
        }
    }
}

impl Account {
    /// Save model
    #[cfg(any(test, feature = "test-fixtures"))]
    pub async fn save(&self, db: &Database) -> Result<()> {
        db.save_account(self).await
    }

    /// The account's email address, if it has one
    ///
    /// `None` when the account has no email (`email_absent`), when it was
    /// deleted, or when the stored address is a stand-in at
    /// `noemail.invalid`. Any other stored address is the account's own,
    /// another `.invalid` one included: accounts older than the stand-in
    /// hold such addresses and sign in with them. Together with
    /// `EmailVerification::Verified` this is the only test for "has a
    /// confirmed email". Nothing may be mailed to, shown from or looked up by
    /// the `email` field directly.
    pub fn real_email(&self) -> Option<&str> {
        if self.email_absent
            || matches!(self.deletion, Some(DeletionInfo::Deleted))
            || is_no_email_address(&self.email)
        {
            None
        } else {
            Some(&self.email)
        }
    }

    /// Whether the account has an email address its owner has confirmed
    ///
    /// A real address (never the stand-in of an account with no email, and
    /// never a deleted account's) that is not waiting for its first
    /// verification. `Moving` passes: `start_email_move` refuses a `Pending`
    /// account and one with no email, so an account in `Moving` confirmed
    /// the address still in `email` before the move began.
    pub fn has_confirmed_email(&self) -> bool {
        self.real_email().is_some()
            && matches!(
                self.verification,
                EmailVerification::Verified | EmailVerification::Moving { .. }
            )
    }

    /// Whether the account can sign in with something other than a passkey:
    /// a usable password, or a linked Google or Apple sign-in
    ///
    /// A password only counts together with an email address: the password
    /// login finds the account by email, so an account with no email cannot
    /// use one.
    ///
    /// The rule `delete_passkey_unless_last_way_in` applies, together with
    /// the count of the account's other passkeys.
    pub fn can_sign_in_without_passkey(&self) -> bool {
        (!self.password_absent && self.real_email().is_some())
            || self.google_id.is_some()
            || self.apple_id.is_some()
    }

    /// Find the account that holds this email address
    ///
    /// The one lookup by email: it normalises the address itself, and it
    /// never matches an account that has no email. An address at
    /// `noemail.invalid` finds nothing without a query; any other address,
    /// another `.invalid` one included, is looked up as usual.
    pub async fn fetch_by_email(db: &Database, email: &str) -> Result<Option<Account>> {
        if is_no_email_address(email) {
            return Ok(None);
        }

        let normalised = normalise_email(email.to_string());
        if is_no_email_address(&normalised) {
            return Ok(None);
        }

        Ok(db
            .fetch_account_by_normalised_email(&normalised)
            .await?
            .filter(|account| account.real_email().is_some()))
    }

    /// Build the account of a brand-new passkey sign-up. Nothing is stored
    /// and no event is sent: the caller decides when to insert it.
    ///
    /// `confirmed_email` is an address the person has already proved they
    /// read (the code typed into the app), or `None` for an account with no
    /// email, which gets a stand-in address and `email_absent`. Either way
    /// the account is `Verified` and has no usable password. A `.invalid`
    /// address is refused with `IncorrectData`.
    pub fn new_passkey_signup(confirmed_email: Option<String>) -> Result<Account> {
        let (email, email_absent) = match confirmed_email {
            Some(email) if is_invalid_tld_address(&email) => {
                return Err(create_error!(IncorrectData {
                    with: "email".to_string()
                }));
            }
            Some(email) => (email, false),
            None => (generate_placeholder_email(), true),
        };

        let email_normalised = normalise_email(email.clone());

        // As for an OAuth account: the hash of a random string nobody knows
        let password = hash_password(nanoid!(64))?;

        Ok(Account {
            id: ulid::Ulid::new().to_string(),

            email,
            email_normalised,
            password,

            disabled: false,
            verification: EmailVerification::Verified,
            password_reset: None,
            deletion: None,
            lockout: None,

            mfa: Default::default(),
            google_id: None,
            apple_id: None,
            password_absent: true,
            email_absent,
        })
    }

    /// Build the account of a new guest. Nothing is stored and no event is
    /// sent.
    ///
    /// The account a passkey sign-up with no email gets: a stand-in
    /// address, `email_absent`, and no usable password. A guest has nothing
    /// to sign in with; its one session comes from `create_guest_session`.
    pub fn new_guest() -> Result<Account> {
        Account::new_passkey_signup(None)
    }

    /// Give an account that has no email its first address
    ///
    /// Call only after the person typed the code mailed to `email`. One
    /// conditional write (see `set_account_email_if_absent`): `Ok(true)`
    /// and this copy updated if it applied, `Ok(false)` and nothing changed
    /// if the account already has an email, was deleted, or another account
    /// holds the address. A `.invalid` address is `Ok(false)` as well.
    pub async fn set_first_email(&mut self, db: &Database, email: String) -> Result<bool> {
        if is_invalid_tld_address(&email) {
            return Ok(false);
        }

        let email_normalised = normalise_email(email.clone());
        if is_invalid_tld_address(&email_normalised) {
            return Ok(false);
        }

        if !db
            .set_account_email_if_absent(&self.id, &email, &email_normalised)
            .await?
        {
            return Ok(false);
        }

        self.email = email;
        self.email_normalised = email_normalised;
        self.email_absent = false;
        Ok(true)
    }

    /// Create a new account
    pub async fn new(
        db: &Database,
        email: String,
        plaintext_password: String,
        verify_email: bool,
    ) -> Result<Account> {
        Account::new_with_id(
            db,
            ulid::Ulid::new().to_string(),
            email,
            plaintext_password,
            verify_email,
        )
        .await
    }

    /// Create a new account under an id the caller made beforehand
    ///
    /// As [`Account::new`]. For a caller that had to name the account
    /// before it exists (password sign-up claims its invite under the id
    /// first). When the address already has an account, that account is
    /// returned and `id` is not used: compare the ids to tell.
    pub async fn new_with_id(
        db: &Database,
        id: String,
        email: String,
        plaintext_password: String,
        verify_email: bool,
    ) -> Result<Account> {
        // No new address under `.invalid`: the stand-in of an account with
        // no email lives there
        if is_invalid_tld_address(&email) {
            return Err(create_error!(IncorrectData {
                with: "email".to_string()
            }));
        }

        // The mail library refuses a few addresses `validate_email` lets
        // through (two dots in a row, say). Refused before the lookup, so the
        // answer is the same whether or not the address has an account.
        if email.parse::<lettre::Address>().is_err() {
            return Err(create_error!(IncorrectData {
                with: "email".to_string()
            }));
        }

        // Get a normalised representation of the user's email
        let email_normalised = normalise_email(email.clone());

        // Hash the user's password before the lookup, so every sign-up
        // costs a hash, whether or not the address has an account
        let password = hash_password(plaintext_password.clone())?;

        // With no mail server there is no link to send
        let mail_configured = !config().await.api.smtp.host.is_empty();

        // Try to find an existing account
        if let Some(existing) = Account::fetch_by_email(db, &email).await? {
            let answered =
                Account::sign_up_over(db, existing, &email, &plaintext_password, mail_configured)
                    .await?;

            if let Some(account) = answered {
                return Ok(account);
            }
        }

        // Create a new account
        let mut account = Account {
            id,

            email,
            email_normalised,
            password,

            disabled: false,
            verification: EmailVerification::Verified,
            password_reset: None,
            deletion: None,
            lockout: None,

            mfa: Default::default(),
            google_id: None,
            apple_id: None,
            password_absent: false,
            email_absent: false,
        };

        // Send email verification, then insert the account with the
        // pending state already on it: an account whose link could not be
        // mailed is not stored. An insert, so an id that is taken is
        // refused, never overwritten
        if verify_email && mail_configured {
            let (token, verification) = Account::mint_email_verification().await;
            Account::send_verification_email(account.email.clone(), &token).await?;
            account.verification = verification;
        }

        match db.insert_account(&account).await {
            Ok(()) => Ok(account),
            Err(error) => {
                Account::sign_up_not_stored(
                    db,
                    &account.email,
                    &plaintext_password,
                    mail_configured,
                    error,
                )
                .await
            }
        }
    }

    /// Answer a sign-up whose new account was refused by the insert
    ///
    /// If another sign-up took the address after this one looked it up, the
    /// answer is the one that a lookup a moment later would have led to. If
    /// nothing holds the address, or that cannot be read, it is `error`, the
    /// one the insert gave.
    async fn sign_up_not_stored(
        db: &Database,
        email: &str,
        plaintext_password: &str,
        mail_configured: bool,
        error: revolt_result::Error,
    ) -> Result<Account> {
        let Ok(Some(existing)) = Account::fetch_by_email(db, email).await else {
            return Err(error);
        };

        Account::sign_up_over(db, existing, email, plaintext_password, mail_configured)
            .await?
            .ok_or(error)
    }

    /// Answer a sign-up for an address that already has an account
    ///
    /// `account` is the copy the lookup returned. While it waits for its
    /// first verification it gets a new link; if the password typed is not
    /// the one it has, it is also left with no usable password, because
    /// either of the two people may be the one who reads the address. The
    /// link signs its reader in, and a password reset sets a password. A
    /// waiting account that has a sign-in or an authenticator attached is
    /// not started over like that. It gets the password reset mail and keeps
    /// its password, as does every account that is not waiting.
    ///
    /// `None` if the account was removed since it was read: nothing holds
    /// the address then. With no mail server a waiting account is left as it
    /// is.
    async fn sign_up_over(
        db: &Database,
        mut account: Account,
        email: &str,
        plaintext_password: &str,
        mail_configured: bool,
    ) -> Result<Option<Account>> {
        if let EmailVerification::Pending { .. } = &account.verification {
            if !mail_configured {
                return Ok(Some(account));
            }

            let same_password =
                !account.password_absent && account.verify_password(plaintext_password).is_ok();

            let mailed = if same_password {
                account.renew_email_verification(db).await?
            } else {
                account.restart_sign_up(db).await?
            };

            if mailed {
                return Ok(Some(account));
            }

            // Nothing was written or mailed: the account was verified since
            // it was read, or is not one that can be started over
            account = match Account::fetch_by_email(db, email).await? {
                Some(stored) => stored,
                None => return Ok(None),
            };
        }

        account.start_password_reset(db, true).await?;

        Ok(Some(account))
    }

    /// The hash of a random string nobody knows, for an account with no
    /// usable password
    ///
    /// Store it together with `password_absent`.
    pub async fn unusable_password_hash() -> Result<String> {
        hash_password(nanoid!(64))
    }

    /// Create a new account from a verified Google OAuth identity
    ///
    /// Unlike [`Account::new`], this never sends emails and never touches
    /// existing accounts — callers must have already checked for a match.
    /// The password is random and unusable; the password reset flow can
    /// set a real one later.
    pub async fn new_from_google(
        db: &Database,
        email: String,
        google_id: String,
    ) -> Result<Account> {
        Account::new_from_oauth(db, email, Some(google_id), None).await
    }

    /// Create a new account from a verified Sign in with Apple identity
    ///
    /// Same contract as [`Account::new_from_google`].
    pub async fn new_from_apple(
        db: &Database,
        email: String,
        apple_id: String,
    ) -> Result<Account> {
        Account::new_from_oauth(db, email, None, Some(apple_id)).await
    }

    /// Shared OAuth account construction
    ///
    /// A `.invalid` address is refused with `IncorrectData` and nothing is
    /// stored, whatever the caller checked beforehand.
    async fn new_from_oauth(
        db: &Database,
        email: String,
        google_id: Option<String>,
        apple_id: Option<String>,
    ) -> Result<Account> {
        // No new address under `.invalid`, as in `new_with_id`
        if is_invalid_tld_address(&email) {
            return Err(create_error!(IncorrectData {
                with: "email".to_string()
            }));
        }

        let email_normalised = normalise_email(email.clone());
        let password = Account::unusable_password_hash().await?;

        let account = Account {
            id: ulid::Ulid::new().to_string(),

            email,
            email_normalised,
            password,

            disabled: false,
            verification: EmailVerification::Verified,
            password_reset: None,
            deletion: None,
            lockout: None,

            mfa: Default::default(),
            google_id,
            apple_id,
            // The hash above is of a random string nobody knows
            password_absent: true,
            email_absent: false,
        };

        db.insert_account(&account).await?;

        Ok(account)
    }

    /// Create a new session
    ///
    /// Signing in cancels a pending account deletion. If the account's
    /// deletion has been confirmed (or the account deleted) by the time the
    /// session is stored, the session is removed again and the login fails
    /// with `InvalidSession`. The same if the account's password was changed
    /// since this copy of the account was read.
    ///
    /// A guest account is refused with `GuestNotAllowed`, whichever way it
    /// signed in: the sessions made here are ordinary ones, and a guest's
    /// only session is the marked one written when the guest is created.
    pub async fn create_session(&self, db: &Database, name: String) -> Result<Session> {
        let config = config().await;

        // Before anything is written, so a refused guest changes nothing.
        // An account that has not picked a username yet has no user, and
        // that is not a guest; any other failure to read the user fails the
        // login rather than letting a guest through unchecked.
        match db.fetch_user(&self.id).await {
            Ok(user) if user.is_guest() => return Err(create_error!(GuestNotAllowed)),
            Ok(_) => {}
            Err(error) if matches!(error.error_type, revolt_result::ErrorType::NotFound) => {}
            Err(error) => return Err(error),
        }

        // Cancel before any session exists; if this fails, so does the login.
        // An expired request was dead already, so only a live one is worth
        // telling the user about. The email waits until the login is known
        // to succeed.
        let cancelled = db.cancel_account_deletion(&self.id).await?;
        let notify_cancelled = matches!(
            &cancelled,
            Some(DeletionInfo::WaitingForVerification { expiry, .. })
                if *expiry >= Timestamp::now_utc()
        );

        let session = Session {
            id: ulid::Ulid::new().to_string(),
            token: nanoid!(64),

            user_id: self.id.clone(),
            name,

            last_seen: Timestamp::now_utc(),

            origin: Some(config.environment),
            subscription: None,
            guest: false,
        };

        // A new row: an insert never writes over a session that exists
        db.insert_session(&session).await?;

        // A confirm that claimed the deletion before the cancel above leaves
        // the account Scheduled (and disabled in the same write). Read it
        // again now that the session exists, so a login racing a confirm
        // can never keep a session. The same for a password that is no
        // longer the one this sign-in was checked against: a reset that
        // signs out everywhere stores the new hash first and removes the
        // sessions after, so either this read sees the new hash or the reset
        // removes this session. `disabled` alone is not checked here:
        // suspension is handled by the callers
        let stored = match db.fetch_account(&self.id).await {
            Ok(account) => account,
            Err(error) => {
                Account::discard_session(db, &session.id).await;
                return Err(error);
            }
        };

        if stored.password != self.password
            || matches!(
                stored.deletion,
                Some(DeletionInfo::Scheduled { .. } | DeletionInfo::Deleted)
            )
        {
            Account::discard_session(db, &session.id).await;
            return Err(create_error!(InvalidSession));
        }

        // Only now, with the session stored and the re-check passed, so a
        // refused login never tells the user their account was restored
        if notify_cancelled {
            self.send_deletion_cancelled_email().await;
        }

        Ok(session)
    }

    /// Create the session of a guest
    ///
    /// The one way a guest gets a session, called only when the guest is
    /// created. The session carries the guest mark, so the ordinary guards
    /// refuse it and only the routes that accept guests take its token.
    ///
    /// `GuestsDisabled` while guest access is off. `GuestNotAllowed` unless
    /// this is the account of `user`, the account has no email and no
    /// password, is not disabled and has no deletion, and the user, both
    /// the copy given and the stored row, is a guest whose time has not run
    /// out and who is not being turned into a full account. So it can never
    /// mark a session of an ordinary account, and is no way around signing
    /// in. A refusal writes nothing.
    ///
    /// Unlike `create_session` it cancels no deletion: a guest is not a
    /// sign-in.
    pub async fn create_guest_session(
        &self,
        db: &Database,
        user: &User,
        name: String,
    ) -> Result<Session> {
        let config = config().await;

        self.create_guest_session_with(
            db,
            user,
            name,
            config.features.guests.enabled,
            Some(config.environment),
        )
        .await
    }

    /// `create_guest_session`, with the switch and the origin passed in
    async fn create_guest_session_with(
        &self,
        db: &Database,
        user: &User,
        name: String,
        guests_enabled: bool,
        origin: Option<String>,
    ) -> Result<Session> {
        if !guests_enabled {
            return Err(create_error!(GuestsDisabled));
        }

        // A guest's account has nothing to sign in with and is not on its
        // way out
        if !self.email_absent || !self.password_absent || self.disabled || self.deletion.is_some() {
            return Err(create_error!(GuestNotAllowed));
        }

        if user.id != self.id || !is_live_guest(user) {
            return Err(create_error!(GuestNotAllowed));
        }

        // The stored row decides, not the copy the caller holds. No user is
        // a refusal too: a guest's user is stored before its session.
        let stored = match db.fetch_user(&self.id).await {
            Ok(stored) => stored,
            Err(error) if matches!(error.error_type, revolt_result::ErrorType::NotFound) => {
                return Err(create_error!(GuestNotAllowed));
            }
            Err(error) => return Err(error),
        };

        if !is_live_guest(&stored) {
            return Err(create_error!(GuestNotAllowed));
        }

        let session = Session {
            id: ulid::Ulid::new().to_string(),
            token: nanoid!(64),

            user_id: self.id.clone(),
            name,

            last_seen: Timestamp::now_utc(),

            origin,
            subscription: None,
            guest: true,
        };

        // A new row, as in `create_session`
        db.insert_session(&session).await?;

        Ok(session)
    }

    /// Remove a session a refused login stored, best-effort
    ///
    /// Its token was never handed out and no event announced it.
    async fn discard_session(db: &Database, session_id: &str) {
        if let Err(error) = db.delete_session(session_id).await {
            error!("Failed to remove session {session_id} after a refused login: {error:?}");
        }
    }

    /// Email the user that signing in cancelled their deletion request
    ///
    /// Best-effort and detached: the caller never waits on SMTP, and a
    /// failure is only logged. `send_email` blocks and can panic, so it runs
    /// on the blocking pool and its handle is awaited in a spawned task.
    async fn send_deletion_cancelled_email(&self) {
        let config = config().await;
        if config.api.smtp.host.is_empty() {
            return;
        }

        // An account with no email gets no mail
        let Some(email) = self.real_email().map(str::to_string) else {
            return;
        };

        let template = email_templates().await.deletion_cancelled;
        let smtp = config.api.smtp;
        let account_id = self.id.clone();

        tokio::spawn(async move {
            let variables = json!({
                "email": email.clone(),
                "url": template.url.clone()
            });

            let sent =
                tokio::task::spawn_blocking(move || send_email(&smtp, email, &template, variables))
                    .await;

            match sent {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    error!(
                        "Failed to send the deletion cancelled email for {account_id}: {error:?}"
                    )
                }
                Err(error) => {
                    error!("The deletion cancelled email for {account_id} did not finish: {error}")
                }
            }
        });
    }

    /// Mail a new verification link to an account that waits for its first
    /// verification
    ///
    /// The link is stored before it is mailed, and only while the stored
    /// account is still waiting. Writes only `verification`, so a stale copy
    /// can neither revert other fields nor undo a verification.
    ///
    /// `Ok(true)` once the link is stored and mailed; older links stop
    /// working. `Ok(false)`, with nothing written or mailed, if the stored
    /// account is not waiting any more or is gone (read it again to tell),
    /// if this account has no email, or if the server sends no mail.
    pub async fn renew_email_verification(&mut self, db: &Database) -> Result<bool> {
        let Some(email) = self.real_email().map(str::to_string) else {
            return Ok(false);
        };

        if config().await.api.smtp.host.is_empty() {
            return Ok(false);
        }

        let (token, verification) = Account::mint_email_verification().await;

        if !db
            .renew_pending_verification(&self.id, &verification)
            .await?
        {
            return Ok(false);
        }

        self.verification = verification;

        Account::send_verification_email(email, &token).await?;
        Ok(true)
    }

    /// Leave an account that waits for its first verification with no usable
    /// password, and mail it a new link
    ///
    /// One conditional write (see `reset_pending_signup`), then the mail.
    /// The result reads as that of `renew_email_verification`; `Ok(false)`
    /// also for an account with a sign-in or an authenticator attached.
    async fn restart_sign_up(&mut self, db: &Database) -> Result<bool> {
        let Some(email) = self.real_email().map(str::to_string) else {
            return Ok(false);
        };

        let password = Account::unusable_password_hash().await?;
        let (token, verification) = Account::mint_email_verification().await;

        if !db
            .reset_pending_signup(&self.id, &password, &verification)
            .await?
        {
            return Ok(false);
        }

        self.password = password;
        self.password_absent = true;
        self.password_reset = None;
        self.verification = verification;

        Account::send_verification_email(email, &token).await?;
        Ok(true)
    }

    /// Make a new verification token, and the pending state that holds it
    ///
    /// Stores nothing and mails nothing.
    async fn mint_email_verification() -> (String, EmailVerification) {
        let token = nanoid!(32);
        let verification = EmailVerification::Pending {
            token: token.clone(),
            expiry: Timestamp::now_utc()
                .checked_add(Duration::seconds(
                    config().await.api.smtp.expiry.expire_verification,
                ))
                .unwrap(),
        };

        (token, verification)
    }

    /// Mail the verification link that carries `token`
    ///
    /// Only for a server that sends mail: the caller checks.
    async fn send_verification_email(email: String, token: &str) -> Result<()> {
        let config = config().await;
        let templates = email_templates().await;
        let url = format!("{}{}", templates.verify.url, token);

        send_email(
            &config.api.smtp,
            email.clone(),
            &templates.verify,
            json!({
                "email": email,
                "url": url
            }),
        )
    }

    /// Send account verification to new email
    pub async fn start_email_move(&mut self, db: &Database, new_email: String) -> Result<()> {
        let mail_configured = !config().await.api.smtp.host.is_empty();

        self.start_email_move_with(db, new_email, mail_configured)
            .await
    }

    /// `start_email_move`, with whether the server sends mail passed in
    ///
    /// With no mail there is no link to confirm: the new address is stored
    /// at once.
    async fn start_email_move_with(
        &mut self,
        db: &Database,
        new_email: String,
        mail_configured: bool,
    ) -> Result<()> {
        // This method should and will never be called on an unverified account,
        // but just validate this just in case.
        if let EmailVerification::Pending { .. } = self.verification {
            return Err(create_error!(UnverifiedAccount));
        }

        // An account with no email gets its first address through the code
        // flow (`Account::set_first_email`), never through a link. Refused
        // before anything is mailed or written, on the no-SMTP branch too.
        if self.real_email().is_none() {
            return Err(create_error!(InvalidOperation));
        }

        // Nobody moves to a `.invalid` address
        if is_invalid_tld_address(&new_email) {
            return Err(create_error!(IncorrectData {
                with: "email".to_string()
            }));
        }

        let config = config().await;

        if mail_configured {
            let templates = email_templates().await;

            let token = nanoid!(32);
            let url = format!("{}{}", templates.verify.url, token);

            // "This email is intended for" names the mailbox it is sent to
            send_email(
                &config.api.smtp,
                new_email.clone(),
                &templates.verify,
                json!({
                    "email": new_email.clone(),
                    "url": url
                }),
            )?;

            self.verification = EmailVerification::Moving {
                new_email,
                token,
                expiry: Timestamp::now_utc()
                    .checked_add(Duration::seconds(
                        config.api.smtp.expiry.expire_verification,
                    ))
                    .unwrap(),
            };

            // Write only `verification`, so a stale copy held across the
            // SMTP round trip cannot revert other fields
            db.set_email_verification(&self.id, &self.verification).await
        } else {
            self.email_normalised = normalise_email(new_email.clone());
            self.email = new_email;

            // Write only the two email fields, so a stale copy cannot
            // revert the rest of the account
            let applied = db
                .set_account_email(&self.id, &self.email, &self.email_normalised)
                .await?;

            // Not applied: the account is gone. A copy with no email never
            // gets here, it is refused above
            if applied {
                Ok(())
            } else {
                Err(create_error!(UnknownUser))
            }
        }
    }

    /// Send password reset email
    pub async fn start_password_reset(
        &mut self,
        db: &Database,
        existing_account: bool,
    ) -> Result<()> {
        // An account with no email has nowhere to receive the link, so no
        // token is stored either. Not an error.
        let Some(email) = self.real_email().map(str::to_string) else {
            return Ok(());
        };

        let config = config().await;

        if !config.api.smtp.host.is_empty() {
            let templates = email_templates().await;

            let template = if existing_account {
                &templates.reset_existing
            } else {
                &templates.reset
            };

            let token = nanoid!(32);
            let url = format!("{}{}", template.url, token);

            send_email(
                &config.api.smtp,
                email.clone(),
                template,
                json!({
                    "email": email,
                    "url": url
                }),
            )?;

            self.password_reset = Some(PasswordReset {
                token,
                expiry: Timestamp::now_utc()
                    .checked_add(Duration::seconds(
                        config.api.smtp.expiry.expire_password_reset,
                    ))
                    .unwrap(),
            });
        } else {
            return Err(create_error!(OperationFailed));
        }

        // Write only `password_reset`, so a stale copy held across the SMTP
        // round trip cannot revert the password, MFA or lockout
        db.set_password_reset(&self.id, self.password_reset.clone()).await
    }

    /// Begin account deletion process by sending confirmation email
    ///
    /// If email verification is not on, the account will be marked for deletion instantly
    ///
    /// An account with no email cannot confirm by link: for it this stores
    /// nothing, mails nothing and returns `Ok`. Its deletion goes through
    /// `schedule_deletion`, behind the checks the route makes.
    pub async fn start_account_deletion(&mut self, db: &Database) -> Result<()> {
        let Some(email) = self.real_email().map(str::to_string) else {
            return Ok(());
        };

        let config = config().await;

        if !config.api.smtp.host.is_empty() {
            let templates = email_templates().await;

            let token = nanoid!(32);
            let url = format!("{}{}", templates.deletion.url, token);

            let deletion = DeletionInfo::WaitingForVerification {
                token,
                expiry: Timestamp::now_utc()
                    .checked_add(Duration::seconds(
                        config.api.smtp.expiry.expire_account_deletion,
                    ))
                    .unwrap(),
            };

            // Store the pending state before mailing the link, so a failed
            // write never leaves the user holding a link that cannot work.
            // The write is conditional: if a confirm claimed the deletion
            // since this copy was read (Scheduled and disabled), it is
            // refused with `InvalidOperation` and no email goes out, rather
            // than reviving a pending state that could never be confirmed
            // or purged.
            db.request_account_deletion(&self.id, deletion.clone())
                .await?;
            self.deletion = Some(deletion);

            send_email(
                &config.api.smtp,
                email.clone(),
                &templates.deletion,
                json!({
                    "email": email,
                    "url": url
                }),
            )
        } else {
            self.schedule_deletion(db).await
        }
    }

    /// Verify a user's password is correct
    pub fn verify_password(&self, plaintext_password: &str) -> Result<()> {
        argon2::verify_encoded(&self.password, plaintext_password.as_bytes())
            .map(|v| {
                if v {
                    Ok(())
                } else {
                    Err(create_error!(InvalidCredentials))
                }
            })
            // To prevent user enumeration, we should ignore
            // the error and pretend the password is wrong.
            .map_err(|_| create_error!(InvalidCredentials))?
    }

    /// The factors that may mint a ticket for this account, that is, confirm
    /// a sensitive action from a signed-in session
    ///
    /// Not the login second step: that keeps `self.mfa.get_methods()`, which
    /// never offers a passkey (old apps would render a blank row for it).
    ///
    /// | account                          | result                          |
    /// |----------------------------------|---------------------------------|
    /// | password                         | `[Password]`                    |
    /// | password + passkey               | `[Password, Passkey]`           |
    /// | TOTP (+ recovery codes)          | `[Totp, Recovery?]`             |
    /// | TOTP (+ recovery codes) + passkey| `[Totp, Recovery?, Passkey]`    |
    /// | no password, no passkey          | `[]`                            |
    /// | no password + passkey            | `[Passkey]`                     |
    ///
    /// A passkey may stand in for the authenticator code. `Passkey` is always
    /// last. The result MAY BE EMPTY (an account created through OAuth that
    /// has no passkey): such an account cannot mint a ticket at all.
    ///
    /// While passkeys are not usable (`PasskeyFeatures::usable`: switched
    /// off, or switched on with an invalid relying party or origin list) a
    /// stored passkey counts for nothing: each "+ passkey" row reads as the
    /// row without one. The passkey routes refuse on the same predicate.
    pub async fn ticket_methods(&self, db: &Database) -> Result<Vec<MFAMethod>> {
        let passkeys_available = config().await.features.passkeys.usable();

        self.ticket_methods_with(db, passkeys_available).await
    }

    /// [`Account::ticket_methods`] for a given state of the passkey switch.
    ///
    /// With the switch off nothing verifies a passkey, so listing one would
    /// offer a method that can never mint a ticket.
    async fn ticket_methods_with(
        &self,
        db: &Database,
        passkeys_available: bool,
    ) -> Result<Vec<MFAMethod>> {
        let mut methods = self.mfa.get_methods();

        if self.password_absent {
            methods.retain(|method| method != &MFAMethod::Password);
        }

        if passkeys_available && db.count_passkeys(&self.id).await? > 0 {
            methods.push(MFAMethod::Passkey);
        }

        Ok(methods)
    }

    /// The methods `verify_mfa_attempt` accepts for this call
    ///
    /// The caller states the purpose; nothing is inferred from what else it
    /// passes. See [`MfaPurpose`].
    async fn allowed_mfa_methods(
        &self,
        db: &Database,
        purpose: MfaPurpose<'_>,
    ) -> Result<Vec<MFAMethod>> {
        match purpose {
            // Login second step: unchanged, and never a passkey
            MfaPurpose::LoginStep(_) => Ok(self.mfa.get_methods()),
            MfaPurpose::MintTicket => self.ticket_methods(db).await,
        }
    }

    /// Validate an MFA response
    ///
    /// `purpose` says what the response is for, and with it which methods
    /// are allowed: `self.mfa.get_methods()` for the login second step,
    /// `ticket_methods` for minting a ticket (see [`MfaPurpose`]).
    ///
    /// One ticket attempt (for the login step) and one account lockout
    /// attempt are counted atomically BEFORE the response is verified, so
    /// concurrent guesses never share a stale counter. A response that is
    /// refused outright (see `verify_mfa_attempt`) counts the ticket attempt
    /// but no lockout attempt. A failure deletes a
    /// ticket that has used its last attempt. A success claims the ticket
    /// (single use), consumes the recovery code if one was used and clears
    /// the lockout. The account document is never saved whole here.
    pub async fn consume_mfa_response(
        &mut self,
        db: &Database,
        response: v0::MFAResponse,
        purpose: MfaPurpose<'_>,
    ) -> Result<()> {
        // Count one attempt against the ticket, and check that the driver
        // returned this ticket and that it belongs to this account. From
        // here on the login step works on the ticket as the driver returned
        // it
        let reserved;
        let purpose = match purpose {
            MfaPurpose::LoginStep(ticket) => {
                reserved = db.reserve_ticket_attempt(&ticket.id).await?;
                if reserved.id != ticket.id || reserved.account_id != self.id {
                    return Err(create_error!(InvalidToken));
                }

                MfaPurpose::LoginStep(&reserved)
            }
            MfaPurpose::MintTicket => MfaPurpose::MintTicket,
        };

        let recovery_code = match self.verify_mfa_attempt(db, response, purpose).await {
            Ok(recovery_code) => recovery_code,
            Err(error) => {
                // Burn a ticket that has no attempts left
                if let MfaPurpose::LoginStep(ticket) = purpose {
                    if ticket.attempts >= MFA_TICKET_MAX_ATTEMPTS {
                        let _ = db.delete_ticket(&ticket.id).await;
                    }
                }

                return Err(error);
            }
        };

        // Single use: a request that loses the race for the ticket fails here
        if let MfaPurpose::LoginStep(ticket) = purpose {
            ticket.claim(db).await?;
        }

        // Atomic, so two requests cannot both spend the same recovery code
        if let Some(code) = recovery_code {
            db.consume_recovery_code(&self.id, &code).await?;
            self.mfa.recovery_codes.retain(|x| x != &code);
        }

        db.set_lockout(&self.id, None).await?;
        self.lockout = None;

        Ok(())
    }

    /// Count one lockout attempt, then verify an MFA response
    ///
    /// Returns the recovery code to consume if the response used one. Writes
    /// nothing besides the lockout attempt; the caller handles the rest.
    ///
    /// Two responses are refused before the lockout attempt is counted, so
    /// they write nothing at all: a password on an account that has none
    /// (there is nothing to guess, and counting it would let anyone lock the
    /// owner out), and a passkey, which is never verified here.
    async fn verify_mfa_attempt(
        &self,
        db: &Database,
        response: v0::MFAResponse,
        purpose: MfaPurpose<'_>,
    ) -> Result<Option<String>> {
        match &response {
            v0::MFAResponse::Password { .. } if self.password_absent => {
                return Err(create_error!(DisallowedMFAMethod));
            }
            // Refused for both purposes, for good. A passkey that mints a
            // ticket is verified in delta (`routes/mfa/create_ticket.rs`),
            // which takes that response itself and never passes it here.
            // What does arrive here is a passkey offered to the login second
            // step, and that step must never accept one. No lockout attempt
            // is counted for it.
            v0::MFAResponse::Passkey { .. } => {
                return Err(create_error!(DisallowedMFAMethod));
            }
            v0::MFAResponse::Password { .. }
            | v0::MFAResponse::Totp { .. }
            | v0::MFAResponse::Recovery { .. } => {}
        }

        // Read before the attempt is counted: if the passkey count cannot be
        // read, the request fails without costing the account an attempt
        let allowed_methods = self.allowed_mfa_methods(db, purpose).await?;

        db.reserve_lockout_attempt(&self.id).await?;

        match response {
            v0::MFAResponse::Password { password } => {
                if allowed_methods.contains(&MFAMethod::Password) {
                    self.verify_password(&password).map(|_| None)
                } else {
                    Err(create_error!(DisallowedMFAMethod))
                }
            }
            v0::MFAResponse::Totp { totp_code } => {
                // `get_methods` only offers TOTP while it is enabled
                if !allowed_methods.contains(&MFAMethod::Totp)
                    || self.mfa.totp_token.is_disabled()
                {
                    return Err(create_error!(DisallowedMFAMethod));
                }

                // Use TOTP code at generation if applicable
                if let MfaPurpose::LoginStep(ticket) = purpose {
                    if ticket.last_totp_code.as_ref() == Some(&totp_code) {
                        return Ok(None);
                    }
                }

                // Otherwise read current TOTP token
                if self.mfa.totp_token.generate_code()? == totp_code {
                    Ok(None)
                } else {
                    Err(create_error!(InvalidToken))
                }
            }
            v0::MFAResponse::Recovery { recovery_code } => {
                if allowed_methods.contains(&MFAMethod::Recovery) {
                    // Membership only; the code is consumed on success
                    if self.mfa.recovery_codes.contains(&recovery_code) {
                        Ok(Some(recovery_code))
                    } else {
                        Err(create_error!(InvalidToken))
                    }
                } else {
                    Err(create_error!(DisallowedMFAMethod))
                }
            }
            // Refused above, before the lockout attempt was counted
            v0::MFAResponse::Passkey { .. } => Err(create_error!(DisallowedMFAMethod)),
        }
    }

    /// Delete all sessions for an account
    ///
    /// Every device is tried even after one fails to revoke (a failed
    /// pending pass leaves that device intact, 6.3 "Device revocation"):
    /// one failure must not keep the others alive. The sessions are gone
    /// either way, so the event is sent; then the first error is returned.
    pub async fn delete_all_sessions(
        &self,
        db: &Database,
        exclude_session_id: Option<String>,
    ) -> Result<()> {
        db.delete_all_sessions(&self.id, exclude_session_id.clone())
            .await?;

        // E2EE devices die with their sessions: revoke every device except
        // those bound to the surviving session
        let mut first_error = None;
        match db.fetch_e2ee_identities(&self.id).await {
            Ok(identities) => {
                for identity in identities {
                    if exclude_session_id.as_deref() == Some(identity.last_session_id.as_str()) {
                        continue;
                    }
                    if let Err(error) =
                        crate::E2EEIdentity::revoke_device(db, &self.id, &identity.device_id).await
                    {
                        error!(
                            "device revocation failed: user={} device={}: {error:?}",
                            self.id, identity.device_id
                        );
                        first_error.get_or_insert(error);
                    }
                }
            }
            Err(error) => {
                error!(
                    "device revocation failed: user={}: listing: {error:?}",
                    self.id
                );
                first_error = Some(error);
            }
        }

        // Create and push event
        EventV1::DeleteAllSessions {
            user_id: self.id.clone(),
            exclude_session_id,
        }
        .private(self.id.clone())
        .await;

        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Remove everything that could sign in to the account, or act for it,
    /// without its password: sessions, passkeys and MFA tickets
    ///
    /// For the first verification of an account, before anything is handed
    /// to the person who made it. Not for a move to a new address, whose
    /// owner stays signed in.
    ///
    /// All three are tried even when one fails, so one failure does not
    /// spare the others; then the first error is returned. The passkeys go
    /// first and the sessions last, so a sign-in that races this finds no
    /// passkey and cannot put a ticket or a session back.
    pub async fn clear_sign_in_state(&self, db: &Database) -> Result<()> {
        let passkeys_removed = db.delete_passkeys_for_user(&self.id).await;
        let tickets_removed = db.delete_mfa_tickets_for_account(&self.id).await;
        let sessions_removed = self.delete_all_sessions(db, None).await;

        passkeys_removed.and(tickets_removed).and(sessions_removed)
    }

    /// Disable an account
    ///
    /// `disabled` is stored BEFORE the sessions and devices go: a failed
    /// revocation then answers its error with the account already disabled,
    /// never a user logged out who can sign straight back in
    ///
    /// Only `disabled` is written, so a copy read before another change
    /// cannot revert it. `UnknownUser` if the account is gone, and then no
    /// row is made for it.
    pub async fn disable(&mut self, db: &Database) -> Result<()> {
        if !db.set_account_disabled(&self.id, true).await? {
            return Err(create_error!(UnknownUser));
        }

        self.disabled = true;
        self.delete_all_sessions(db, None).await
    }

    /// Schedule an account for deletion
    pub async fn schedule_deletion(&mut self, db: &Database) -> Result<()> {
        let deletion = Some(DeletionInfo::Scheduled {
            after: Timestamp::now_utc()
                .checked_add(Duration::weeks(1))
                .unwrap(),
        });

        // Two targeted writes: `deletion` here, then `disabled` in
        // `disable`. Nothing else on the account is written
        db.set_account_deletion(&self.id, deletion.clone()).await?;
        self.deletion = deletion;

        self.disable(db).await
    }

    /// Removes all information from the account and marks it as fully deleted
    pub async fn mark_deleted(&mut self, db: &Database) -> Result<()> {
        // Only the two email fields are written, so a copy read before
        // another change cannot revert the rest. The write is tried whatever
        // this copy says about having an email, and it is the stored row
        // that decides: an account stored with no email never matches, and
        // keeps its stand-in there and in this copy. A write that matched
        // nothing is not an error here: for an account that is gone, the
        // next write answers `UnknownUser`
        let tombstone = format!("Deleted User {}", &self.id);
        if db
            .set_account_email(&self.id, &tombstone, &tombstone)
            .await?
        {
            self.email = tombstone.clone();
            self.email_normalised = tombstone;
        }

        // The Google and Apple ids go too, or a returning user's OAuth
        // sign-in finds this dead account forever. `save_account` cannot
        // clear them (it leaves a `None` id out), so this is a targeted
        // write. Before `Deleted` is stored: if it fails, the account stays
        // due and the next sweep runs all of this again.
        db.unlink_account_oauth(&self.id).await?;
        self.google_id = None;
        self.apple_id = None;

        // A deleted account keeps no credential. `User::delete` removes the
        // passkeys too; this covers an account that reaches here another
        // way. Before `Deleted` is stored, for the same reason as above.
        // `password_absent` is left as it is: the password hash is not
        // touched here either, and the flag only describes that hash.
        db.delete_passkeys_for_user(&self.id).await?;

        // `save_account` never writes `deletion`
        db.set_account_deletion(&self.id, Some(DeletionInfo::Deleted))
            .await?;
        self.deletion = Some(DeletionInfo::Deleted);

        Ok(())
    }
}

/// Whether `user` is a guest who may be given its session: its time has not
/// run out, and it is not being turned into a full account
fn is_live_guest(user: &User) -> bool {
    user.is_guest() && !user.guest_expired() && !user.guest_upgrading()
}

#[cfg(test)]
mod tests {
    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_models::v0;
    use revolt_result::ErrorType;

    use crate::{
        util::password::hash_password, Account, DeletionInfo, E2EEIdentity, E2EESignedKey,
        EmailVerification, GuestInfo, MFAMethod, MFATicket, MfaPurpose, Passkey, PasswordReset,
        Totp, User,
    };

    /// An identity row for the session bookkeeping below; the keys are never
    /// verified on this path
    fn identity(user_id: &str, fill: &str, session_id: &str) -> E2EEIdentity {
        let device_id = fill.repeat(32);
        E2EEIdentity {
            id: E2EEIdentity::composite_id(user_id, &device_id),
            user_id: user_id.to_string(),
            device_id,
            protocol_version: 1,
            ed25519_key: "ZWQ".to_string(),
            curve25519_key: "Y3Vy".to_string(),
            signature: "c2ln".to_string(),
            fallback_key: E2EESignedKey {
                key_id: "f0".to_string(),
                key: "a2V5".to_string(),
                signature: "c2ln".to_string(),
            },
            previous_fallback_key: None,
            created_at: Timestamp::now_utc(),
            last_seen_at: Timestamp::now_utc(),
            last_session_id: session_id.to_string(),
            features: 0,
            features_signature: None,
        }
    }

    /// Multi-device D5 (audit M3), deliberate: a device a split left bound
    /// to `""` is still revoked by "log out other sessions" from the
    /// surviving session, so an injected device cannot split itself out of
    /// a log-out-everyone. The device bound to the surviving session stays
    #[tokio::test]
    async fn delete_all_sessions_still_revokes_an_unbound_device() {
        database_test!(|db| async move {
            let account = Account {
                id: "01JA00000000000000000ACCNT".to_string(),
                email: "unbound@example.com".to_string(),
                email_normalised: "unbound@example.com".to_string(),
                password: String::new(),
                disabled: false,
                verification: EmailVerification::Verified,
                password_reset: None,
                deletion: None,
                lockout: None,
                mfa: Default::default(),
                google_id: None,
                apple_id: None,
                password_absent: false,
                email_absent: false,
            };

            let kept = identity(&account.id, "a", "S_current");
            let split_from = identity(&account.id, "b", "S_current");
            let elsewhere = identity(&account.id, "c", "S_other");
            for row in [&kept, &split_from, &elsewhere] {
                db.insert_e2ee_identity(row).await.unwrap();
            }

            assert!(E2EEIdentity::unbind_session_if(
                &db,
                &account.id,
                &split_from.device_id,
                "S_current"
            )
            .await
            .unwrap());

            account
                .delete_all_sessions(&db, Some("S_current".to_string()))
                .await
                .unwrap();

            let left: Vec<String> = db
                .fetch_e2ee_identities(&account.id)
                .await
                .unwrap()
                .into_iter()
                .map(|row| row.device_id)
                .collect();
            assert_eq!(
                left,
                vec![kept.device_id.clone()],
                "only the device bound to the surviving session may remain"
            );
        });
    }

    fn account(id: &str) -> Account {
        Account {
            id: id.to_string(),
            email: format!("{id}@example.test"),
            email_normalised: format!("{id}@example.test"),
            password: "hash-original".to_string(),
            disabled: false,
            verification: EmailVerification::Verified,
            password_reset: None,
            deletion: None,
            lockout: None,
            mfa: Default::default(),
            google_id: None,
            apple_id: None,
            password_absent: false,
            email_absent: false,
        }
    }

    /// Millisecond-exact, so it survives the ISO string round trip
    fn far_future() -> Timestamp {
        Timestamp::parse("2099-01-01T00:00:00.000Z").expect("valid timestamp")
    }

    fn long_ago() -> Timestamp {
        Timestamp::parse("2000-01-01T00:00:00.000Z").expect("valid timestamp")
    }

    fn waiting(expiry: Timestamp) -> Option<DeletionInfo> {
        Some(DeletionInfo::WaitingForVerification {
            token: "pending-token".to_string(),
            expiry,
        })
    }

    /// Store an account with no deletion, then give it `deletion` through
    /// the targeted write, never through `save_account`
    async fn seed(db: &crate::Database, id: &str, deletion: Option<DeletionInfo>) -> Account {
        db.save_account(&account(id)).await.unwrap();
        db.set_account_deletion(id, deletion.clone()).await.unwrap();

        let stored = db.fetch_account(id).await.unwrap();
        assert_eq!(stored.deletion, deletion, "the control: the seed is stored");
        stored
    }

    async fn session_ids(db: &crate::Database, account_id: &str) -> Vec<String> {
        db.fetch_sessions(account_id)
            .await
            .unwrap()
            .into_iter()
            .map(|session| session.id)
            .collect()
    }

    /// Assert `actual` is `offset` after a moment between `before` and
    /// `after`. The slack covers the millisecond truncation of the stored
    /// ISO string.
    fn assert_offset_near(
        actual: Timestamp,
        before: Timestamp,
        after: Timestamp,
        offset: Duration,
    ) {
        let slack = Duration::seconds(1);
        assert!(
            actual >= before + offset - slack && actual <= after + offset + slack,
            "{actual:?} is not {offset:?} after [{before:?}, {after:?}]"
        );
    }

    #[tokio::test]
    async fn create_session_cancels_a_pending_deletion() {
        database_test!(|db| async move {
            let acct = seed(&db, "01ACCOUNTSIGNINPENDING0000", waiting(far_future())).await;

            let session = acct.create_session(&db, "web".to_string()).await.unwrap();

            assert_eq!(
                db.fetch_account(&acct.id).await.unwrap().deletion,
                None,
                "signing in must cancel a pending deletion"
            );
            assert_eq!(session.user_id, acct.id);
            assert_eq!(session_ids(&db, &acct.id).await, vec![session.id.clone()]);
            assert!(
                db.claim_account_deletion("pending-token").await.is_err(),
                "the emailed link must stop working"
            );
        });
    }

    /// Fails if: a copy of the account read before its password changed can
    /// still get a session, or the refusal leaves the session stored. The
    /// control: the copy read after the change gets one.
    #[tokio::test]
    async fn create_session_needs_the_stored_password_hash() {
        database_test!(|db| async move {
            let id = "01ACCOUNTSIGNINNEWHASH0000";
            let stale = seed(&db, id, None).await;
            assert!(db
                .replace_account_password(id, "hash-original", "hash-newer")
                .await
                .unwrap());
            assert_eq!(stale.password, "hash-original", "the control: a stale copy");

            let error = stale
                .create_session(&db, "web".to_string())
                .await
                .expect_err("a stale copy must get no session");
            assert!(
                matches!(error.error_type, ErrorType::InvalidSession),
                "expected InvalidSession, got {:?}",
                error.error_type
            );
            assert!(
                session_ids(&db, id).await.is_empty(),
                "a refused login must leave no session"
            );

            let fresh = db.fetch_account(id).await.unwrap();
            let session = fresh.create_session(&db, "web".to_string()).await.unwrap();
            assert_eq!(session_ids(&db, id).await, vec![session.id]);
        });
    }

    #[tokio::test]
    async fn create_session_clears_an_expired_pending_deletion() {
        database_test!(|db| async move {
            let acct = seed(&db, "01ACCOUNTSIGNINEXPIRED0000", waiting(long_ago())).await;

            let session = acct.create_session(&db, "web".to_string()).await.unwrap();

            assert_eq!(db.fetch_account(&acct.id).await.unwrap().deletion, None);
            assert_eq!(session_ids(&db, &acct.id).await, vec![session.id.clone()]);
        });
    }

    /// A confirm that claimed the deletion first wins: the login is refused
    /// and the session it stored is gone again
    #[tokio::test]
    async fn create_session_refuses_a_confirmed_deletion() {
        database_test!(|db| async move {
            for (id, deletion) in [
                (
                    "01ACCOUNTSIGNINSCHEDULED00",
                    DeletionInfo::Scheduled {
                        after: far_future(),
                    },
                ),
                ("01ACCOUNTSIGNINDELETED0000", DeletionInfo::Deleted),
            ] {
                let acct = seed(&db, id, Some(deletion.clone())).await;

                let error = acct
                    .create_session(&db, "web".to_string())
                    .await
                    .expect_err("a confirmed deletion must refuse the login");
                assert!(
                    matches!(error.error_type, ErrorType::InvalidSession),
                    "{id}: expected InvalidSession, got {:?}",
                    error.error_type
                );
                assert!(
                    session_ids(&db, id).await.is_empty(),
                    "{id}: a refused login must leave no session"
                );
                assert_eq!(
                    db.fetch_account(id).await.unwrap().deletion,
                    Some(deletion),
                    "{id}: a refused login changes nothing"
                );
            }
        });
    }

    /// The re-check looks at the deletion and the password hash only;
    /// refusing suspended accounts is the callers' job
    #[tokio::test]
    async fn create_session_does_not_check_disabled() {
        database_test!(|db| async move {
            let mut acct = account("01ACCOUNTSIGNINDISABLED000");
            acct.disabled = true;
            db.save_account(&acct).await.unwrap();

            let session = acct.create_session(&db, "web".to_string()).await.unwrap();
            assert_eq!(session_ids(&db, &acct.id).await, vec![session.id]);
        });
    }

    /// The re-read fails for an account that is not stored, and the session
    /// is removed rather than left behind
    #[tokio::test]
    async fn create_session_for_a_missing_account_leaves_no_session() {
        database_test!(|db| async move {
            let acct = account("01ACCOUNTSIGNINMISSING0000");

            let error = acct
                .create_session(&db, "web".to_string())
                .await
                .expect_err("a missing account must refuse the login");
            assert!(
                matches!(error.error_type, ErrorType::UnknownUser),
                "expected UnknownUser, got {:?}",
                error.error_type
            );
            assert!(session_ids(&db, &acct.id).await.is_empty());
        });
    }

    /// The user that belongs to an account, a guest if `guest` is given
    fn user_of(account_id: &str, guest: Option<GuestInfo>) -> User {
        User {
            id: account_id.to_string(),
            username: format!("u{account_id}"),
            discriminator: "0001".to_string(),
            guest,
            ..Default::default()
        }
    }

    /// Fails if: signing in to a guest account, by any route that ends in
    /// `create_session`, hands out an ordinary session, or leaves anything
    /// behind when it is refused. An expired guest is refused the same way.
    #[tokio::test]
    async fn create_session_refuses_a_guest_account() {
        database_test!(|db| async move {
            for (id, expires_at) in [
                ("01ACCOUNTSIGNINGUEST000000", far_future()),
                ("01ACCOUNTSIGNINGUESTDEAD00", long_ago()),
            ] {
                // Pending, to show the refusal comes before the cancel
                let acct = seed(&db, id, waiting(far_future())).await;
                db.insert_user(&user_of(
                    id,
                    Some(GuestInfo {
                        expires_at,
                        server: "01SERVERSIGNINGUEST0000000".to_string(),
                        upgrading: None,
                    }),
                ))
                .await
                .unwrap();
                assert!(
                    db.fetch_user(id).await.unwrap().is_guest(),
                    "{id}: the control: the stored user is a guest"
                );

                let error = acct
                    .create_session(&db, "web".to_string())
                    .await
                    .expect_err("a guest account must not be given a session");
                assert!(
                    matches!(error.error_type, ErrorType::GuestNotAllowed),
                    "{id}: expected GuestNotAllowed, got {:?}",
                    error.error_type
                );
                assert!(
                    session_ids(&db, id).await.is_empty(),
                    "{id}: a refused guest must leave no session"
                );
                assert_eq!(
                    db.fetch_account(id).await.unwrap().deletion,
                    waiting(far_future()),
                    "{id}: a refused guest changes nothing"
                );
            }
        });
    }

    /// Fails if: the guest check gets in the way of an account that is not
    /// a guest, with or without a user.
    #[tokio::test]
    async fn create_session_still_works_for_accounts_that_are_not_guests() {
        database_test!(|db| async move {
            // No user yet: the account has not finished onboarding
            let bare = seed(&db, "01ACCOUNTSIGNINNOUSER00000", waiting(long_ago())).await;
            let missing = db
                .fetch_user(&bare.id)
                .await
                .expect_err("the control: this account has no user");
            assert!(
                matches!(missing.error_type, ErrorType::NotFound),
                "expected NotFound, got {:?}",
                missing.error_type
            );

            let session = bare.create_session(&db, "web".to_string()).await.unwrap();
            assert!(!session.guest);
            assert_eq!(session.user_id, bare.id);
            assert_eq!(db.fetch_account(&bare.id).await.unwrap().deletion, None);
            assert_eq!(session_ids(&db, &bare.id).await, vec![session.id]);

            let ordinary = seed(&db, "01ACCOUNTSIGNINORDINARY000", waiting(long_ago())).await;
            db.insert_user(&user_of(&ordinary.id, None)).await.unwrap();

            let session = ordinary.create_session(&db, "web".to_string()).await.unwrap();
            assert!(!session.guest);
            assert_eq!(session.user_id, ordinary.id);
            assert_eq!(
                db.fetch_account(&ordinary.id).await.unwrap().deletion,
                None,
                "signing in must still cancel a pending deletion"
            );
            assert_eq!(session_ids(&db, &ordinary.id).await, vec![session.id]);
        });
    }

    fn guest_info(expires_at: Timestamp) -> GuestInfo {
        GuestInfo {
            expires_at,
            server: "01SERVERGUESTSESSION000000".to_string(),
            upgrading: None,
        }
    }

    /// A guest's account as it is stored: no email, no usable password
    fn guest_account(id: &str) -> Account {
        let placeholder = crate::util::email::generate_placeholder_email();
        Account {
            email: placeholder.clone(),
            email_normalised: placeholder,
            password_absent: true,
            email_absent: true,
            ..account(id)
        }
    }

    /// Store a guest's account and its user
    async fn seed_guest(db: &crate::Database, id: &str, expires_at: Timestamp) -> (Account, User) {
        let acct = guest_account(id);
        db.save_account(&acct).await.unwrap();

        let user = user_of(id, Some(guest_info(expires_at)));
        db.insert_user(&user).await.unwrap();

        (acct, user)
    }

    /// Why a guest session was refused, after checking that the refusal
    /// left no session behind
    async fn guest_session_refusal(
        db: &crate::Database,
        acct: &Account,
        user: &User,
        guests_enabled: bool,
        why: &str,
    ) -> ErrorType {
        let error = acct
            .create_guest_session_with(db, user, "Guest".to_string(), guests_enabled, None)
            .await
            .expect_err(why);
        assert!(
            session_ids(db, &acct.id).await.is_empty(),
            "{why}: a refusal must leave no session"
        );
        error.error_type
    }

    /// Fails if: the account built for a guest has an email, a usable
    /// password or any other way to sign in.
    #[test]
    fn new_guest_builds_an_account_with_nothing_to_sign_in_with() {
        let acct = Account::new_guest().expect("an account");

        assert!(acct.email_absent);
        assert!(acct.password_absent);
        assert_eq!(acct.real_email(), None);
        assert!(!acct.has_confirmed_email());
        assert!(!acct.can_sign_in_without_passkey());
        assert_eq!(acct.verification, EmailVerification::Verified);
        assert!(!acct.disabled);
        assert_eq!(acct.deletion, None);
        assert_ne!(
            Account::new_guest().expect("an account").id,
            acct.id,
            "each guest gets its own id"
        );
    }

    /// Fails if: a guest's session is made without the mark, is stored
    /// without it, or `create_session` gives the same guest an ordinary
    /// session afterwards.
    #[tokio::test]
    async fn create_guest_session_mints_a_marked_session_for_a_guest() {
        database_test!(|db| async move {
            let id = "01ACCOUNTGUESTMINT00000000";
            let (acct, user) = seed_guest(&db, id, far_future()).await;

            let session = acct
                .create_guest_session_with(
                    &db,
                    &user,
                    "Guest".to_string(),
                    true,
                    Some("test".to_string()),
                )
                .await
                .unwrap();
            assert!(session.guest);
            assert_eq!(session.user_id, id);
            assert_eq!(session.name, "Guest");
            assert_eq!(session.token.len(), 64);
            assert_eq!(session.origin.as_deref(), Some("test"));
            assert!(session.subscription.is_none());

            let stored = db.fetch_session(&session.id).await.unwrap();
            assert!(stored.guest, "the stored session carries the mark");
            assert_eq!(stored.token, session.token);
            assert_eq!(session_ids(&db, id).await, vec![session.id.clone()]);

            // The ordinary way in stays shut, and takes nothing away
            let error = acct
                .create_session(&db, "web".to_string())
                .await
                .expect_err("a guest must not be given an ordinary session");
            assert!(
                matches!(error.error_type, ErrorType::GuestNotAllowed),
                "expected GuestNotAllowed, got {:?}",
                error.error_type
            );
            assert_eq!(session_ids(&db, id).await, vec![session.id]);
        });
    }

    /// Fails if: a guest session can be made while guest access is off; for
    /// an ordinary account; for an account with no email whose user is not
    /// a guest, even when the caller passes a copy that says it is; for a
    /// guest that expired, is being upgraded, belongs to another account or
    /// has no stored user; or for an account that has a password, an email,
    /// is disabled or has a deletion.
    #[tokio::test]
    async fn create_guest_session_refuses_everything_but_a_live_guest() {
        database_test!(|db| async move {
            let (acct, user) = seed_guest(&db, "01ACCOUNTGUESTMINTOFF00000", far_future()).await;
            let refusal = guest_session_refusal(&db, &acct, &user, false, "guest access off").await;
            assert!(
                matches!(refusal, ErrorType::GuestsDisabled),
                "guest access off: got {refusal:?}"
            );

            // The control: the same guest gets its session with the switch on
            let session = acct
                .create_guest_session_with(&db, &user, "Guest".to_string(), true, None)
                .await
                .unwrap();
            assert!(session.guest);

            let mut refused: Vec<(&str, Account, User)> = Vec::new();

            let id = "01ACCOUNTGUESTMINTPLAIN000";
            let acct = account(id);
            db.save_account(&acct).await.unwrap();
            let user = user_of(id, None);
            db.insert_user(&user).await.unwrap();
            refused.push(("an ordinary account", acct, user));

            // A passkey account with no email looks like a guest's account;
            // its user is what tells them apart
            let id = "01ACCOUNTGUESTMINTNOEMAIL0";
            let acct = guest_account(id);
            db.save_account(&acct).await.unwrap();
            let user = user_of(id, None);
            db.insert_user(&user).await.unwrap();
            refused.push(("a user that is not a guest", acct.clone(), user));
            refused.push((
                "a guest mark on the copy passed in only",
                acct,
                user_of(id, Some(guest_info(far_future()))),
            ));

            let (acct, user) = seed_guest(&db, "01ACCOUNTGUESTMINTDEAD0000", long_ago()).await;
            refused.push(("an expired guest", acct, user));

            let id = "01ACCOUNTGUESTMINTUPGRADE0";
            let acct = guest_account(id);
            db.save_account(&acct).await.unwrap();
            let user = user_of(
                id,
                Some(GuestInfo {
                    upgrading: Some(long_ago()),
                    ..guest_info(far_future())
                }),
            );
            db.insert_user(&user).await.unwrap();
            refused.push(("a guest being upgraded", acct, user));

            let (acct, _) = seed_guest(&db, "01ACCOUNTGUESTMINTMINE0000", far_future()).await;
            let (_, other) = seed_guest(&db, "01ACCOUNTGUESTMINTOTHER000", far_future()).await;
            refused.push(("another guest's user", acct, other));

            let id = "01ACCOUNTGUESTMINTNOUSER00";
            let acct = guest_account(id);
            db.save_account(&acct).await.unwrap();
            refused.push((
                "a guest with no stored user",
                acct,
                user_of(id, Some(guest_info(far_future()))),
            ));

            let (acct, user) = seed_guest(&db, "01ACCOUNTGUESTMINTPASSWORD", far_future()).await;
            refused.push((
                "an account with a password",
                Account {
                    password_absent: false,
                    ..acct
                },
                user,
            ));

            let (acct, user) = seed_guest(&db, "01ACCOUNTGUESTMINTEMAIL000", far_future()).await;
            refused.push((
                "an account with an email",
                Account {
                    email_absent: false,
                    ..acct
                },
                user,
            ));

            let (acct, user) = seed_guest(&db, "01ACCOUNTGUESTMINTDISABLED", far_future()).await;
            refused.push((
                "a disabled account",
                Account {
                    disabled: true,
                    ..acct
                },
                user,
            ));

            let (acct, user) = seed_guest(&db, "01ACCOUNTGUESTMINTDELETION", far_future()).await;
            refused.push((
                "an account with a deletion",
                Account {
                    deletion: waiting(far_future()),
                    ..acct
                },
                user,
            ));

            for (why, acct, user) in &refused {
                let refusal = guest_session_refusal(&db, acct, user, true, why).await;
                assert!(
                    matches!(refusal, ErrorType::GuestNotAllowed),
                    "{why}: got {refusal:?}"
                );
                assert!(
                    session_ids(&db, &user.id).await.is_empty(),
                    "{why}: a refusal must leave the user no session"
                );
            }
        });
    }

    #[tokio::test]
    async fn start_account_deletion_stores_the_pending_state() {
        database_test!(|db| async move {
            let id = "01ACCOUNTSTARTDELETION0000";
            let mut stale = seed(&db, id, None).await;

            // Another write lands after this copy was read
            let mut newer = stale.clone();
            newer.password = "hash-newer".to_string();
            db.save_account(&newer).await.unwrap();

            let before = Timestamp::now_utc();
            let sent = stale.start_account_deletion(&db).await;
            let after = Timestamp::now_utc();

            let stored = db.fetch_account(id).await.unwrap();
            let Some(DeletionInfo::WaitingForVerification { token, expiry }) =
                stored.deletion.clone()
            else {
                panic!("expected a pending deletion, got {:?}", stored.deletion);
            };
            // MongoDB keeps milliseconds only, so compare the token
            let Some(DeletionInfo::WaitingForVerification {
                token: memory_token,
                ..
            }) = &stale.deletion
            else {
                panic!(
                    "expected a pending deletion in memory, got {:?}",
                    stale.deletion
                );
            };
            assert_eq!(memory_token, &token, "memory and storage must agree");

            let lifetime = revolt_config::config()
                .await
                .api
                .smtp
                .expiry
                .expire_account_deletion;
            assert_offset_near(expiry, before, after, Duration::seconds(lifetime));

            assert_eq!(
                db.fetch_account_with_deletion_token(&token)
                    .await
                    .unwrap()
                    .id,
                id
            );
            assert_eq!(
                stored.password, "hash-newer",
                "a deletion request must not revert other fields"
            );
            assert!(!stored.disabled);

            sent.expect("maildev on localhost:14025 must accept the deletion email");
        });
    }

    #[tokio::test]
    async fn schedule_deletion_stores_the_schedule() {
        database_test!(|db| async move {
            let id = "01ACCOUNTSCHEDULEDELETION0";
            let mut acct = seed(&db, id, None).await;
            acct.create_session(&db, "web".to_string()).await.unwrap();

            let before = Timestamp::now_utc();
            acct.schedule_deletion(&db).await.unwrap();
            let after = Timestamp::now_utc();

            let stored = db.fetch_account(id).await.unwrap();
            let Some(DeletionInfo::Scheduled { after: due }) = stored.deletion.clone() else {
                panic!("expected a scheduled deletion, got {:?}", stored.deletion);
            };
            assert_offset_near(due, before, after, Duration::weeks(1));
            assert!(
                matches!(acct.deletion, Some(DeletionInfo::Scheduled { .. })),
                "memory and storage must agree, got {:?}",
                acct.deletion
            );
            assert!(stored.disabled, "a scheduled account is disabled");
            assert!(session_ids(&db, id).await.is_empty());
        });
    }

    #[tokio::test]
    async fn mark_deleted_stores_deleted() {
        database_test!(|db| async move {
            let id = "01ACCOUNTMARKDELETED000000";
            let mut acct = seed(&db, id, Some(DeletionInfo::Scheduled { after: long_ago() })).await;

            acct.mark_deleted(&db).await.unwrap();

            let stored = db.fetch_account(id).await.unwrap();
            assert_eq!(stored.deletion, Some(DeletionInfo::Deleted));
            assert_eq!(stored.email, format!("Deleted User {id}"));
            assert_eq!(stored.email_normalised, format!("Deleted User {id}"));
            assert_eq!(acct.deletion, Some(DeletionInfo::Deleted));
        });
    }

    /// Final audit MAJOR (Amendment 9): a purged account must not keep its
    /// Google and Apple ids, or a returning user's OAuth sign-in finds the
    /// dead account (`disabled_account`) forever
    #[tokio::test]
    async fn mark_deleted_unlinks_oauth() {
        database_test!(|db| async move {
            let id = "01ACCOUNTMARKDELETEDOAUTH0";
            let google_id = "google-sub-mark-deleted";
            let apple_id = "apple-sub-mark-deleted";

            let mut linked = account(id);
            linked.google_id = Some(google_id.to_string());
            linked.apple_id = Some(apple_id.to_string());
            db.save_account(&linked).await.unwrap();
            db.set_account_deletion(id, Some(DeletionInfo::Scheduled { after: long_ago() }))
                .await
                .unwrap();

            // The control: both lookups find the account before the purge
            let mut acct = db
                .fetch_account_by_google_id(google_id)
                .await
                .unwrap()
                .expect("the control: the Google id is stored");
            assert_eq!(acct.id, id);
            assert_eq!(
                db.fetch_account_by_apple_id(apple_id)
                    .await
                    .unwrap()
                    .expect("the control: the Apple id is stored")
                    .id,
                id
            );

            acct.mark_deleted(&db).await.unwrap();

            let stored = db.fetch_account(id).await.unwrap();
            assert_eq!(stored.deletion, Some(DeletionInfo::Deleted));
            assert_eq!(stored.email, format!("Deleted User {id}"));
            assert_eq!(stored.email_normalised, format!("Deleted User {id}"));
            assert_eq!(stored.google_id, None);
            assert_eq!(stored.apple_id, None);
            assert!(
                db.fetch_account_by_google_id(google_id)
                    .await
                    .unwrap()
                    .is_none(),
                "the Google sign-in must not find the deleted account"
            );
            assert!(
                db.fetch_account_by_apple_id(apple_id)
                    .await
                    .unwrap()
                    .is_none(),
                "the Apple sign-in must not find the deleted account"
            );

            // Memory agrees, so a later save of this copy cannot relink them
            assert_eq!(acct.google_id, None);
            assert_eq!(acct.apple_id, None);
            assert_eq!(acct.deletion, Some(DeletionInfo::Deleted));
        });
    }

    /// Wave-2 audit MINOR 1: the request route loaded its copy before a
    /// confirm claimed the deletion. The request must be refused and must
    /// not turn Scheduled back into a pending deletion on a disabled
    /// account, which could then be neither confirmed nor purged.
    #[tokio::test]
    async fn start_account_deletion_refuses_a_claimed_deletion() {
        database_test!(|db| async move {
            assert!(
                !revolt_config::config().await.api.smtp.host.is_empty(),
                "the control: SMTP is configured, so the request takes the email branch"
            );

            let id = "01ACCOUNTSTARTCLAIMED00000";
            let mut stale = seed(&db, id, waiting(far_future())).await;

            // The confirm lands after the request route read its copy
            let claimed = db.claim_account_deletion("pending-token").await.unwrap();
            assert!(
                claimed.disabled,
                "the control: the claim disabled the account"
            );
            assert!(!stale.disabled, "the control: the copy predates the claim");

            let error = stale
                .start_account_deletion(&db)
                .await
                .expect_err("a request after a claim must be refused");
            assert!(
                matches!(error.error_type, ErrorType::InvalidOperation),
                "expected InvalidOperation, got {:?}",
                error.error_type
            );

            let stored = db.fetch_account(id).await.unwrap();
            assert!(
                matches!(stored.deletion, Some(DeletionInfo::Scheduled { .. })),
                "the account must stay Scheduled, got {:?}",
                stored.deletion
            );
            assert_eq!(stored.deletion, claimed.deletion);
            assert!(stored.disabled, "the account must stay disabled");
            assert_eq!(
                stale.deletion,
                waiting(far_future()),
                "a refused request must not change the copy in memory"
            );

            let due = db.fetch_accounts_due_for_deletion().await.unwrap();
            assert!(
                due.iter().any(|due| due.id == id),
                "the purge must still find the account"
            );
        });
    }

    fn password_response(password: &str) -> v0::MFAResponse {
        v0::MFAResponse::Password {
            password: password.to_string(),
        }
    }

    fn passkey_response() -> v0::MFAResponse {
        v0::MFAResponse::Passkey {
            passkey_response: v0::PasskeyTicketResponse {
                challenge_id: "01CHALLENGE".to_string(),
                credential: serde_json::json!({ "id": "abc", "type": "public-key" }),
            },
        }
    }

    async fn lockout_attempts(db: &crate::Database, id: &str) -> Option<i32> {
        db.fetch_account(id)
            .await
            .unwrap()
            .lockout
            .map(|lockout| lockout.attempts)
    }

    /// The control for the two tests below: a wrong password on an account
    /// that has one IS counted, so the lockout read can see a write
    #[tokio::test]
    async fn a_wrong_password_response_counts_a_lockout_attempt() {
        database_test!(|db| async move {
            let id = "01ACCOUNTMFAPASSWORDWRONG0";
            let mut acct = account(id);
            db.save_account(&acct).await.unwrap();
            assert_eq!(lockout_attempts(&db, id).await, None);

            let error = acct
                .consume_mfa_response(&db, password_response("guess"), MfaPurpose::MintTicket)
                .await
                .expect_err("a wrong password must be refused");
            assert!(
                matches!(error.error_type, ErrorType::InvalidCredentials),
                "expected InvalidCredentials, got {:?}",
                error.error_type
            );
            assert_eq!(lockout_attempts(&db, id).await, Some(1));
        });
    }

    /// R9: an account without a password refuses a password response
    /// before anything is counted, however often it is tried
    #[tokio::test]
    async fn a_password_response_without_a_password_writes_no_lockout() {
        database_test!(|db| async move {
            let id = "01ACCOUNTMFAPASSWORDABSENT";
            let mut acct = account(id);
            acct.password_absent = true;
            db.save_account(&acct).await.unwrap();

            for _ in 0..5 {
                let error = acct
                    .consume_mfa_response(&db, password_response("guess"), MfaPurpose::MintTicket)
                    .await
                    .expect_err("an account without a password must refuse one");
                assert!(
                    matches!(error.error_type, ErrorType::DisallowedMFAMethod),
                    "expected DisallowedMFAMethod, got {:?}",
                    error.error_type
                );
            }

            assert_eq!(lockout_attempts(&db, id).await, None);
        });
    }

    /// A passkey response is always refused here, like any method the
    /// account does not have, and counts nothing. The passkey ticket factor
    /// is verified in delta's `mfa/create_ticket.rs`, never by this function
    #[tokio::test]
    async fn a_passkey_response_is_refused_and_writes_no_lockout() {
        database_test!(|db| async move {
            for (id, password_absent) in [
                ("01ACCOUNTMFAPASSKEYPASSWD0", false),
                ("01ACCOUNTMFAPASSKEYABSENT0", true),
            ] {
                let mut acct = account(id);
                acct.password_absent = password_absent;
                db.save_account(&acct).await.unwrap();

                let error = acct
                    .consume_mfa_response(&db, passkey_response(), MfaPurpose::MintTicket)
                    .await
                    .expect_err("a passkey response is never verified here");
                assert!(
                    matches!(error.error_type, ErrorType::DisallowedMFAMethod),
                    "{id}: expected DisallowedMFAMethod, got {:?}",
                    error.error_type
                );
                assert_eq!(lockout_attempts(&db, id).await, None, "{id}");
            }
        });
    }

    /// The login MFA step keeps offering what it offered before (R8)
    #[test]
    fn get_methods_never_offers_a_passkey() {
        let mut acct = account("01ACCOUNTMFAGETMETHODS0000");
        acct.password_absent = true;
        assert_eq!(acct.mfa.get_methods(), vec![crate::MFAMethod::Password]);

        acct.mfa.totp_token = crate::Totp::Enabled {
            secret: "secret".to_string(),
        };
        acct.mfa.recovery_codes = vec!["abcde-fghjk".to_string()];
        assert_eq!(
            acct.mfa.get_methods(),
            vec![crate::MFAMethod::Totp, crate::MFAMethod::Recovery]
        );
    }

    /// Only the OAuth constructors store a password nobody knows
    #[tokio::test]
    async fn only_oauth_accounts_start_without_a_password() {
        database_test!(|db| async move {
            let google = Account::new_from_google(
                &db,
                "pk-google@example.test".to_string(),
                "google-sub-password-absent".to_string(),
            )
            .await
            .unwrap();
            let apple = Account::new_from_apple(
                &db,
                "pk-apple@example.test".to_string(),
                "apple-sub-password-absent".to_string(),
            )
            .await
            .unwrap();
            let plain = Account::new(
                &db,
                "pk-plain@example.test".to_string(),
                "password_insecure".to_string(),
                false,
            )
            .await
            .unwrap();

            for (acct, expected) in [(&google, true), (&apple, true), (&plain, false)] {
                assert_eq!(acct.password_absent, expected, "{}: in memory", acct.email);
                assert_eq!(
                    db.fetch_account(&acct.id).await.unwrap().password_absent,
                    expected,
                    "{}: stored",
                    acct.email
                );
            }
        });
    }

    /// An account document written before the field existed has a password
    #[test]
    fn a_stored_account_without_the_field_has_a_password() {
        let acct: Account = serde_json::from_value(serde_json::json!({
            "_id": "01ACCOUNTOLDDOCUMENT000000",
            "email": "old@example.test",
            "email_normalised": "old@example.test",
            "password": "hash",
            "verification": { "status": "Verified" },
            "mfa": {}
        }))
        .expect("an account document that predates the field");
        assert!(!acct.password_absent);

        // Written out as `false`, so a `$set` can turn the flag off again
        assert_eq!(
            serde_json::to_value(&acct).unwrap()["password_absent"],
            serde_json::Value::Bool(false)
        );
    }

    /// Store passkey `n` of `user_id`; the credential is never verified here
    async fn add_passkey(db: &crate::Database, user_id: &str, n: u32) {
        db.insert_passkey(&Passkey::new(
            user_id.to_string(),
            format!("credential-{user_id}-{n}"),
            format!("handle-{user_id}"),
            "{}".to_string(),
            format!("Passkey {n}"),
        ))
        .await
        .unwrap();
    }

    fn with_totp(mut acct: Account, recovery: bool) -> Account {
        acct.mfa.totp_token = Totp::Enabled {
            secret: "secret".to_string(),
        };
        if recovery {
            acct.mfa.recovery_codes = vec!["abcde-fghjk".to_string()];
        }
        acct
    }

    fn without_password(mut acct: Account) -> Account {
        acct.password_absent = true;
        acct
    }

    /// The table in the `ticket_methods` doc comment, row by row, for both
    /// states of the passkey switch. The switch is passed in: this crate's
    /// tests cannot overwrite the config.
    ///
    /// Fails if: `ticket_methods_with` lists a passkey without
    /// `passkeys_available` (the second assertion of every "+ passkey" row).
    #[tokio::test]
    async fn ticket_methods_follow_the_table() {
        use MFAMethod::{Passkey as PasskeyMethod, Password, Recovery, Totp as TotpMethod};

        database_test!(|db| async move {
            // Somebody else's passkey, present throughout: it must never
            // show up in another account's list
            add_passkey(&db, "01ACCOUNTTICKETOTHER000000", 1).await;

            let cases: Vec<(Account, u32, Vec<MFAMethod>)> = vec![
                (account("01ACCOUNTTICKETPLAIN00000"), 0, vec![Password]),
                (
                    account("01ACCOUNTTICKETPLAINPK000"),
                    1,
                    vec![Password, PasskeyMethod],
                ),
                // Two passkeys are still one method
                (
                    account("01ACCOUNTTICKETPLAINPK2X0"),
                    2,
                    vec![Password, PasskeyMethod],
                ),
                (
                    with_totp(account("01ACCOUNTTICKETTOTP000000"), false),
                    0,
                    vec![TotpMethod],
                ),
                (
                    with_totp(account("01ACCOUNTTICKETTOTPREC000"), true),
                    0,
                    vec![TotpMethod, Recovery],
                ),
                (
                    with_totp(account("01ACCOUNTTICKETTOTPPK0000"), false),
                    1,
                    vec![TotpMethod, PasskeyMethod],
                ),
                (
                    with_totp(account("01ACCOUNTTICKETTOTPRECPK0"), true),
                    1,
                    vec![TotpMethod, Recovery, PasskeyMethod],
                ),
                (
                    without_password(account("01ACCOUNTTICKETABSENT0000")),
                    0,
                    vec![],
                ),
                (
                    without_password(account("01ACCOUNTTICKETABSENTPK00")),
                    1,
                    vec![PasskeyMethod],
                ),
                // TOTP does not depend on the password
                (
                    without_password(with_totp(account("01ACCOUNTTICKETABSENTTOTP"), true)),
                    1,
                    vec![TotpMethod, Recovery, PasskeyMethod],
                ),
            ];

            for (acct, passkeys, expected) in cases {
                for n in 0..passkeys {
                    add_passkey(&db, &acct.id, n).await;
                }

                assert_eq!(
                    acct.ticket_methods_with(&db, true).await.unwrap(),
                    expected,
                    "{}: passkeys on",
                    acct.id
                );

                // Switched off, a stored passkey is not a method, and
                // nothing else changes
                let without_passkey: Vec<MFAMethod> = expected
                    .iter()
                    .filter(|method| **method != PasskeyMethod)
                    .cloned()
                    .collect();
                assert_eq!(
                    acct.ticket_methods_with(&db, false).await.unwrap(),
                    without_passkey,
                    "{}: passkeys off",
                    acct.id
                );
            }
        });
    }

    /// `ticket_methods` takes the switch from `PasskeyFeatures::usable`.
    ///
    /// Fails if: `ticket_methods` passes a constant instead of the config
    /// value. (Seen only while the two states differ from that constant:
    /// the test config ships with passkeys off, so a hard-coded `true` fails
    /// here.)
    #[tokio::test]
    async fn ticket_methods_read_the_passkey_switch() {
        database_test!(|db| async move {
            let acct = account("01ACCOUNTTICKETSWITCH0000");
            add_passkey(&db, &acct.id, 1).await;

            // The control: for this account the two states differ
            assert_eq!(
                acct.ticket_methods_with(&db, true).await.unwrap(),
                vec![MFAMethod::Password, MFAMethod::Passkey]
            );
            assert_eq!(
                acct.ticket_methods_with(&db, false).await.unwrap(),
                vec![MFAMethod::Password]
            );

            let available = revolt_config::config().await.features.passkeys.usable();
            assert_eq!(
                acct.ticket_methods(&db).await.unwrap(),
                acct.ticket_methods_with(&db, available).await.unwrap(),
                "passkeys available: {available}"
            );
            assert_eq!(
                acct.allowed_mfa_methods(&db, MfaPurpose::MintTicket)
                    .await
                    .unwrap(),
                acct.ticket_methods_with(&db, available).await.unwrap(),
                "minting a ticket follows the switch too"
            );
        });
    }

    /// R8: the login second step's allowed methods are `get_methods()`
    /// whatever passkeys exist. The same account minting a ticket is offered
    /// the passkey, which is the control that the passkey is really stored.
    #[tokio::test]
    async fn the_login_step_allows_what_get_methods_offers() {
        database_test!(|db| async move {
            let totp = with_totp(account("01ACCOUNTLOGINSTEPTOTPPK0"), true);
            let absent = without_password(account("01ACCOUNTLOGINSTEPABSENTPK"));

            for acct in [&totp, &absent] {
                add_passkey(&db, &acct.id, 1).await;
                let ticket = MFATicket::new(acct.id.clone(), false);

                assert_eq!(
                    acct.allowed_mfa_methods(&db, MfaPurpose::LoginStep(&ticket))
                        .await
                        .unwrap(),
                    acct.mfa.get_methods(),
                    "{}: the login step",
                    acct.id
                );
                assert_eq!(
                    acct.allowed_mfa_methods(&db, MfaPurpose::MintTicket)
                        .await
                        .unwrap(),
                    acct.ticket_methods(&db).await.unwrap(),
                    "{}: minting a ticket",
                    acct.id
                );
            }

            // The control, with the switch passed in: minting a ticket now
            // follows `features.passkeys.available`, which is off in this
            // crate's test config
            assert_eq!(
                totp.ticket_methods_with(&db, true).await.unwrap(),
                vec![MFAMethod::Totp, MFAMethod::Recovery, MFAMethod::Passkey]
            );
            assert_eq!(
                absent.ticket_methods_with(&db, true).await.unwrap(),
                vec![MFAMethod::Passkey]
            );
        });
    }

    /// The login second step of a TOTP account that also has a passkey
    /// still passes on the authenticator code, and claims its ticket
    #[tokio::test]
    async fn the_login_step_still_verifies_totp_with_a_passkey_stored() {
        database_test!(|db| async move {
            let id = "01ACCOUNTLOGINSTEPTOTPOK00";
            let mut acct = with_totp(account(id), true);
            db.save_account(&acct).await.unwrap();
            add_passkey(&db, id, 1).await;

            // As the login route builds it. The code sent is the one stored
            // on the ticket, so a 30-second boundary cannot fail the test
            let mut ticket = MFATicket::new(id.to_string(), false);
            ticket.populate(&acct.mfa).await;
            ticket.save(&db).await.unwrap();
            let totp_code = ticket.last_totp_code.clone().expect("a TOTP code");

            // A passkey is not a login second step, and costs the account
            // nothing
            let error = acct
                .consume_mfa_response(&db, passkey_response(), MfaPurpose::LoginStep(&ticket))
                .await
                .expect_err("the login step takes no passkey");
            assert!(
                matches!(error.error_type, ErrorType::DisallowedMFAMethod),
                "expected DisallowedMFAMethod, got {:?}",
                error.error_type
            );
            assert_eq!(lockout_attempts(&db, id).await, None);

            acct.consume_mfa_response(
                &db,
                v0::MFAResponse::Totp { totp_code },
                MfaPurpose::LoginStep(&ticket),
            )
            .await
            .expect("the authenticator code must pass");

            assert!(
                db.fetch_ticket_by_token(&ticket.token).await.is_err(),
                "the login ticket is single use"
            );
            assert_eq!(lockout_attempts(&db, id).await, None);
            assert_eq!(
                db.count_passkeys(id).await.unwrap(),
                1,
                "the control: the passkey was stored all along"
            );
        });
    }

    /// Adding a passkey takes nothing away: the password still mints a
    /// ticket on an account without TOTP
    #[tokio::test]
    async fn a_password_still_mints_a_ticket_with_a_passkey_stored() {
        database_test!(|db| async move {
            let id = "01ACCOUNTMINTPASSWORDPK000";
            let mut acct = account(id);
            acct.password = hash_password("password_insecure".to_string()).unwrap();
            db.save_account(&acct).await.unwrap();
            add_passkey(&db, id, 1).await;
            assert_eq!(
                acct.ticket_methods_with(&db, true).await.unwrap(),
                vec![MFAMethod::Password, MFAMethod::Passkey]
            );

            // The control: the password is really checked
            let error = acct
                .consume_mfa_response(&db, password_response("guess"), MfaPurpose::MintTicket)
                .await
                .expect_err("a wrong password must be refused");
            assert!(
                matches!(error.error_type, ErrorType::InvalidCredentials),
                "expected InvalidCredentials, got {:?}",
                error.error_type
            );
            assert_eq!(lockout_attempts(&db, id).await, Some(1));

            acct.consume_mfa_response(
                &db,
                password_response("password_insecure"),
                MfaPurpose::MintTicket,
            )
            .await
            .expect("the password must still be allowed");
            assert_eq!(lockout_attempts(&db, id).await, None);
        });
    }

    /// A passkey does not bring the password back on a TOTP account
    #[tokio::test]
    async fn a_password_mints_no_ticket_on_a_totp_account_with_a_passkey() {
        database_test!(|db| async move {
            let id = "01ACCOUNTMINTTOTPPASSWORD0";
            let mut acct = with_totp(account(id), false);
            acct.password = hash_password("password_insecure".to_string()).unwrap();
            db.save_account(&acct).await.unwrap();
            add_passkey(&db, id, 1).await;

            let error = acct
                .consume_mfa_response(
                    &db,
                    password_response("password_insecure"),
                    MfaPurpose::MintTicket,
                )
                .await
                .expect_err("TOTP is on, so the password is not a ticket method");
            assert!(
                matches!(error.error_type, ErrorType::DisallowedMFAMethod),
                "expected DisallowedMFAMethod, got {:?}",
                error.error_type
            );
        });
    }

    /// A deleted account keeps no credential, and nobody else loses theirs
    #[tokio::test]
    async fn mark_deleted_removes_the_accounts_passkeys() {
        database_test!(|db| async move {
            let id = "01ACCOUNTMARKDELETEDPK0000";
            let other = "01ACCOUNTMARKDELETEDPKOTHR";

            let mut oauth = without_password(account(id));
            oauth.google_id = Some("google-sub-mark-deleted-pk".to_string());
            db.save_account(&oauth).await.unwrap();
            db.set_account_deletion(id, Some(DeletionInfo::Scheduled { after: long_ago() }))
                .await
                .unwrap();

            add_passkey(&db, id, 1).await;
            add_passkey(&db, id, 2).await;
            add_passkey(&db, other, 1).await;
            assert_eq!(
                db.count_passkeys(id).await.unwrap(),
                2,
                "the control: the passkeys are stored"
            );

            let mut acct = db.fetch_account(id).await.unwrap();
            acct.mark_deleted(&db).await.unwrap();

            assert_eq!(db.count_passkeys(id).await.unwrap(), 0);
            assert!(db.fetch_passkeys(id).await.unwrap().is_empty());
            assert!(
                db.fetch_passkey_by_credential_id(&format!("credential-{id}-1"))
                    .await
                    .unwrap()
                    .is_none(),
                "a passkey login must not resolve to the deleted account"
            );
            assert_eq!(
                db.count_passkeys(other).await.unwrap(),
                1,
                "another account's passkey was removed"
            );

            let stored = db.fetch_account(id).await.unwrap();
            assert_eq!(stored.deletion, Some(DeletionInfo::Deleted));
            // The password hash is left alone, and so is the flag about it
            assert_eq!(stored.password, "hash-original");
            assert!(stored.password_absent);
            assert!(acct.ticket_methods(&db).await.unwrap().is_empty());
        });
    }

    /// Fails if: `disable` writes back anything but `disabled` from the copy
    /// it is called on. The copy here was read before a password change.
    #[tokio::test]
    async fn disable_with_a_stale_copy_keeps_a_newer_password() {
        database_test!(|db| async move {
            let id = "01ACCOUNTDISABLESTALE00000";
            let mut stale = seed(&db, id, None).await;
            stale.create_session(&db, "web".to_string()).await.unwrap();

            // The password changes after this copy was read
            assert!(db
                .replace_account_password(id, "hash-original", "hash-newer")
                .await
                .unwrap());
            assert_eq!(stale.password, "hash-original", "the control: a stale copy");

            stale.disable(&db).await.unwrap();

            let stored = db.fetch_account(id).await.unwrap();
            assert_eq!(
                stored.password, "hash-newer",
                "disabling must not put an older password back"
            );
            assert!(stored.disabled, "the account must be stored disabled");
            assert!(stale.disabled, "memory and storage must agree");
            assert!(
                session_ids(&db, id).await.is_empty(),
                "a disabled account keeps no session"
            );
        });
    }

    /// Fails if: `mark_deleted` writes back the password or the MFA state of
    /// the copy it is called on. The copy here was read before both changed.
    #[tokio::test]
    async fn mark_deleted_with_a_stale_copy_keeps_a_newer_password_and_totp() {
        database_test!(|db| async move {
            let id = "01ACCOUNTMARKDELETEDSTALE0";
            let scheduled = DeletionInfo::Scheduled { after: long_ago() };
            let mut stale = seed(&db, id, Some(scheduled)).await;

            // Both change after this copy was read
            assert!(db
                .replace_account_password(id, "hash-original", "hash-newer")
                .await
                .unwrap());
            assert!(db.begin_totp_setup(id, "secret-newer").await.unwrap());
            assert!(db.enable_totp(id, "secret-newer").await.unwrap());
            assert_eq!(stale.password, "hash-original", "the control: a stale copy");
            assert_eq!(stale.mfa.totp_token, Totp::Disabled, "the control: a stale copy");

            stale.mark_deleted(&db).await.unwrap();

            let enabled = Totp::Enabled {
                secret: "secret-newer".to_string(),
            };
            let stored = db.fetch_account(id).await.unwrap();
            assert_eq!(
                stored.password, "hash-newer",
                "deleting must not put an older password back"
            );
            assert_eq!(
                stored.mfa.totp_token, enabled,
                "deleting must not turn a newer authenticator off"
            );
            assert_eq!(stored.deletion, Some(DeletionInfo::Deleted));
            assert_eq!(stored.email, format!("Deleted User {id}"));
            assert_eq!(stored.email_normalised, format!("Deleted User {id}"));
            assert_eq!(stale.email, stored.email, "memory and storage must agree");
        });
    }

    /// Fails if: an email move on a server that sends no mail writes back
    /// anything but the address from the copy it is called on. The copy here
    /// was read before the account was disabled.
    ///
    /// The switch is passed in: the test config has mail on, and this
    /// crate's tests cannot overwrite the config.
    #[tokio::test]
    async fn an_email_move_without_mail_writes_only_the_address() {
        database_test!(|db| async move {
            let id = "01ACCOUNTMOVENOMAILSTALE00";
            let mut stale = seed(&db, id, None).await;

            // The account is disabled after this copy was read
            assert!(db.set_account_disabled(id, true).await.unwrap());
            assert!(!stale.disabled, "the control: a stale copy");

            stale
                .start_email_move_with(&db, "Moved.Address@example.test".to_string(), false)
                .await
                .unwrap();

            let stored = db.fetch_account(id).await.unwrap();
            assert_eq!(stored.email, "Moved.Address@example.test");
            assert_eq!(stored.email_normalised, "movedaddress@example.test");
            assert!(stored.disabled, "moving the address must not enable the account");
            assert_eq!(stored.verification, EmailVerification::Verified);
            assert_eq!(stored.password, "hash-original");

            // Memory agrees with what was stored
            assert_eq!(stale.email, stored.email);
            assert_eq!(stale.email_normalised, stored.email_normalised);
        });
    }

    /// Each sign-in stores a session of its own and leaves the earlier ones
    /// as they were
    #[tokio::test]
    async fn create_session_twice_stores_two_sessions() {
        database_test!(|db| async move {
            let id = "01ACCOUNTSIGNINTWICE000000";
            let acct = seed(&db, id, None).await;

            let first = acct.create_session(&db, "web".to_string()).await.unwrap();
            let second = acct.create_session(&db, "phone".to_string()).await.unwrap();
            assert_ne!(first.id, second.id);
            assert_ne!(first.token, second.token);

            let mut stored = session_ids(&db, id).await;
            stored.sort();
            let mut expected = vec![first.id.clone(), second.id.clone()];
            expected.sort();
            assert_eq!(stored, expected);

            // The second sign-in left the first session as it was
            let kept = db.fetch_session(&first.id).await.unwrap();
            assert_eq!(kept.name, "web");
            assert_eq!(kept.token, first.token);

            let found = db.fetch_session_by_token(&second.token).await.unwrap();
            assert_eq!(found.id, second.id);
            assert_eq!(found.name, "phone");
        });
    }

    /// Assert that a write for an account with no stored row was refused
    /// with `UnknownUser`, and that it stored no row
    async fn assert_gone_stays_gone(
        db: &crate::Database,
        id: &str,
        result: revolt_result::Result<()>,
    ) {
        let error = result.expect_err("a write for an account that is gone must be refused");
        assert!(
            matches!(error.error_type, ErrorType::UnknownUser),
            "{id}: expected UnknownUser, got {:?}",
            error.error_type
        );
        assert!(db.fetch_account(id).await.is_err(), "{id}: no row may be stored");
    }

    /// Fails if: disabling, moving the address of or deleting an account
    /// whose row is gone stores a row for it out of the copy in hand.
    #[tokio::test]
    async fn a_write_for_an_account_that_is_gone_stores_no_row() {
        database_test!(|db| async move {
            let mut gone = account("01ACCOUNTGONEDISABLE000000");
            let result = gone.disable(&db).await;
            assert_gone_stays_gone(&db, &gone.id, result).await;

            let mut gone = account("01ACCOUNTGONEEMAILMOVE0000");
            let result = gone
                .start_email_move_with(&db, "gone@example.test".to_string(), false)
                .await;
            assert_gone_stays_gone(&db, &gone.id, result).await;

            let mut gone = account("01ACCOUNTGONEMARKDELETED00");
            let result = gone.mark_deleted(&db).await;
            assert_gone_stays_gone(&db, &gone.id, result).await;
        });
    }

    /// Fails if: an address no mail can be sent to is answered differently
    /// when another spelling of it has an account, or either answer is not a
    /// refusal.
    #[tokio::test]
    async fn new_with_id_refuses_an_address_no_mail_can_reach() {
        database_test!(|db| async move {
            let sign_up = |id: &'static str, email: &'static str| {
                let db = db.clone();
                async move {
                    Account::new_with_id(
                        &db,
                        id.to_string(),
                        email.to_string(),
                        "password_insecure".to_string(),
                        false,
                    )
                    .await
                }
            };
            let refused = |answer: revolt_result::Result<Account>, row: &str| {
                let error = answer.expect_err(row);
                assert!(
                    matches!(error.error_type, ErrorType::IncorrectData { .. }),
                    "{row}: {:?}",
                    error.error_type
                );
            };

            let typed = "two..dots@example.test";
            refused(sign_up("01ACCOUNTNOMAILFREE0000000", typed).await, "free");

            let holder = sign_up("01ACCOUNTNOMAILTAKEN000000", "two.dots@example.test")
                .await
                .expect("an ordinary address");
            refused(sign_up("01ACCOUNTNOMAILAGAIN000000", typed).await, "taken");

            let stored = db.fetch_account(&holder.id).await.unwrap();
            assert_eq!(stored, holder, "the account must be left as it was");
        });
    }

    /// Fails if: creating an account under an id that is taken writes over
    /// the account that holds it.
    #[tokio::test]
    async fn new_with_id_refuses_an_id_that_is_taken() {
        database_test!(|db| async move {
            let id = "01ACCOUNTNEWIDTAKEN0000000";
            let holder = seed(&db, id, None).await;

            let error = Account::new_with_id(
                &db,
                id.to_string(),
                "newcomer@example.test".to_string(),
                "password_insecure".to_string(),
                false,
            )
            .await
            .expect_err("an id that is taken must be refused");
            assert!(
                matches!(error.error_type, ErrorType::DatabaseError { .. }),
                "expected DatabaseError, got {:?}",
                error.error_type
            );

            let stored = db.fetch_account(id).await.unwrap();
            assert_eq!(stored, holder, "the holder of the id must be left as it was");

            let newcomer = Account::fetch_by_email(&db, "newcomer@example.test").await;
            assert_eq!(newcomer.unwrap(), None, "no account for the refused address");
        });
    }

    /// The password a waiting account was signed up with
    const FIRST_PASSWORD: &str = "the first password typed";
    /// The password of a later sign-up for the same address
    const OTHER_PASSWORD: &str = "another password typed later";

    fn old_token(id: &str) -> String {
        format!("old-{id}")
    }

    /// An account that signed up with `FIRST_PASSWORD` and has not opened
    /// its link, with a password reset under way
    fn waiting_account(id: &str) -> Account {
        let email = format!("{}@example.test", id.to_lowercase());
        Account {
            email: email.clone(),
            email_normalised: email,
            password: hash_password(FIRST_PASSWORD.to_string()).unwrap(),
            verification: EmailVerification::Pending {
                token: old_token(id),
                expiry: far_future(),
            },
            password_reset: Some(PasswordReset {
                token: format!("reset-{id}"),
                expiry: far_future(),
            }),
            ..account(id)
        }
    }

    /// Store `acct` and read it back
    async fn stored_copy(db: &crate::Database, acct: &Account) -> Account {
        db.save_account(acct).await.unwrap();
        let stored = db.fetch_account(&acct.id).await.unwrap();
        assert_eq!(&stored, acct, "the control: the seed is stored");
        stored
    }

    /// The token of a pending verification
    fn pending_token(acct: &Account) -> &str {
        match &acct.verification {
            EmailVerification::Pending { token, .. } => token,
            other => panic!("{}: expected Pending, got {other:?}", acct.id),
        }
    }

    /// Fails if: a sign-up over an account that waits for its verification
    /// leaves a password on it that one of the two people typed, whichever
    /// of them signs up last; keeps an older link or reset alive; makes a
    /// second account; or changes anything else.
    #[tokio::test]
    async fn a_sign_up_with_another_password_leaves_no_usable_password() {
        database_test!(|db| async move {
            let id = "01ACCOUNTSIGNUPOTHERPW0000";
            let mut before = stored_copy(&db, &waiting_account(id)).await;
            assert!(
                before.verify_password(FIRST_PASSWORD).is_ok(),
                "the control: the first password is the stored one"
            );

            for typed in [OTHER_PASSWORD, OTHER_PASSWORD, FIRST_PASSWORD] {
                let returned = Account::new(&db, before.email.clone(), typed.to_string(), true)
                    .await
                    .unwrap();
                assert_eq!(returned.id, id, "no second account");

                let stored = db.fetch_account(id).await.unwrap();
                for known in [FIRST_PASSWORD, OTHER_PASSWORD] {
                    assert!(
                        stored.verify_password(known).is_err(),
                        "{known:?} still opens the account after a sign-up with {typed:?}"
                    );
                }
                assert!(stored.password_absent);
                assert_ne!(stored.password, before.password, "a hash of its own");

                let replaced = pending_token(&before);
                assert_ne!(pending_token(&stored), replaced);
                assert!(
                    db.fetch_account_with_email_verification(replaced)
                        .await
                        .is_err(),
                    "the replaced link must stop working"
                );

                assert_eq!(returned.password, stored.password, "memory and storage");
                assert_eq!(pending_token(&returned), pending_token(&stored));
                assert_eq!(
                    stored,
                    Account {
                        password: stored.password.clone(),
                        password_absent: true,
                        password_reset: None,
                        verification: stored.verification.clone(),
                        ..before
                    },
                    "nothing else changes"
                );

                before = stored;
            }
        });
    }

    /// Fails if: signing up again with the password the account already has
    /// takes that password away, sends no new link, or changes anything but
    /// the verification.
    #[tokio::test]
    async fn a_sign_up_with_the_same_password_only_renews_the_link() {
        database_test!(|db| async move {
            let id = "01ACCOUNTSIGNUPSAMEPW00000";
            let before = stored_copy(&db, &waiting_account(id)).await;

            let returned =
                Account::new(&db, before.email.clone(), FIRST_PASSWORD.to_string(), true)
                    .await
                    .unwrap();
            assert_eq!(returned.id, id);

            let stored = db.fetch_account(id).await.unwrap();
            assert_ne!(pending_token(&stored), old_token(id));
            assert_eq!(pending_token(&returned), pending_token(&stored));
            assert!(stored.verify_password(FIRST_PASSWORD).is_ok());
            assert_eq!(
                stored,
                Account {
                    verification: stored.verification.clone(),
                    ..before
                },
                "only the verification changes"
            );
        });
    }

    /// Fails if: a stored hash counts as the account's password although the
    /// account is marked as having none.
    #[tokio::test]
    async fn a_sign_up_never_matches_a_password_marked_absent() {
        database_test!(|db| async move {
            let id = "01ACCOUNTSIGNUPABSENTPW000";
            let before = stored_copy(
                &db,
                &Account {
                    password_absent: true,
                    ..waiting_account(id)
                },
            )
            .await;
            assert!(
                before.verify_password(FIRST_PASSWORD).is_ok(),
                "the control: the hash alone would match"
            );

            Account::new(&db, before.email.clone(), FIRST_PASSWORD.to_string(), true)
                .await
                .unwrap();

            let stored = db.fetch_account(id).await.unwrap();
            assert!(stored.password_absent);
            assert!(stored.verify_password(FIRST_PASSWORD).is_err());
            assert_ne!(pending_token(&stored), old_token(id));
        });
    }

    /// Fails if: a sign-up that read the account before it was verified puts
    /// it back to pending or touches its password, instead of answering as
    /// for any verified account.
    #[tokio::test]
    async fn a_sign_up_over_an_account_verified_meanwhile_starts_a_reset() {
        database_test!(|db| async move {
            for (id, typed) in [
                ("01ACCOUNTSIGNUPLATESAME000", FIRST_PASSWORD),
                ("01ACCOUNTSIGNUPLATEOTHER00", OTHER_PASSWORD),
            ] {
                let stale = stored_copy(&db, &waiting_account(id)).await;

                // Verified after this copy was read
                assert!(db
                    .confirm_email_verification(id, &old_token(id))
                    .await
                    .unwrap());
                let verified = db.fetch_account(id).await.unwrap();

                let email = stale.email.clone();
                let returned = Account::sign_up_over(&db, stale, &email, typed, true)
                    .await
                    .unwrap()
                    .expect("the account is still there");
                assert_eq!(returned.id, id);
                assert_eq!(returned.verification, EmailVerification::Verified, "{id}");

                let stored = db.fetch_account(id).await.unwrap();
                assert_eq!(stored.verification, EmailVerification::Verified, "{id}");
                assert!(stored.verify_password(FIRST_PASSWORD).is_ok(), "{id}");
                assert!(stored.password_reset.is_some(), "{id}: a reset was started");
                assert_ne!(stored.password_reset, verified.password_reset, "{id}");
                assert_eq!(
                    stored,
                    Account {
                        password_reset: stored.password_reset.clone(),
                        ..verified
                    },
                    "{id}: nothing else changes"
                );
            }
        });
    }

    /// Fails if: a sign-up with another password takes the password from, or
    /// replaces the link of, an account that already has a sign-in or an
    /// authenticator attached. Such an account gets a password reset.
    #[tokio::test]
    async fn a_sign_up_over_an_account_with_something_attached_starts_a_reset() {
        database_test!(|db| async move {
            let google = Account {
                google_id: Some("google-sub-sign-up".to_string()),
                ..waiting_account("01ACCOUNTSIGNUPGOOGLE00000")
            };
            let apple = Account {
                apple_id: Some("apple-sub-sign-up".to_string()),
                ..waiting_account("01ACCOUNTSIGNUPAPPLE000000")
            };
            let totp = with_totp(waiting_account("01ACCOUNTSIGNUPTOTP0000000"), true);

            for acct in [google, apple, totp] {
                let id = &acct.id;
                let before = stored_copy(&db, &acct).await;

                Account::new(&db, before.email.clone(), OTHER_PASSWORD.to_string(), true)
                    .await
                    .unwrap();

                let stored = db.fetch_account(id).await.unwrap();
                assert!(stored.password_reset.is_some(), "{id}: a reset was started");
                assert_ne!(stored.password_reset, before.password_reset, "{id}");
                assert_eq!(
                    stored,
                    Account {
                        password_reset: stored.password_reset.clone(),
                        ..before
                    },
                    "{id}: nothing else changes"
                );
            }
        });
    }

    /// Fails if: a sign-up mistakes an account stored before the newer
    /// fields existed (MongoDB: the keys removed from the stored document)
    /// for one with no password or with something attached.
    #[tokio::test]
    async fn a_sign_up_over_an_older_row_goes_by_its_password() {
        database_test!(|db| async move {
            for (id, typed) in [
                ("01ACCOUNTSIGNUPOLDSAME0000", FIRST_PASSWORD),
                ("01ACCOUNTSIGNUPOLDOTHER000", OTHER_PASSWORD),
            ] {
                let before = stored_copy(
                    &db,
                    &Account {
                        password_reset: None,
                        ..waiting_account(id)
                    },
                )
                .await;

                #[cfg(feature = "mongodb")]
                {
                    if let crate::Database::MongoDb(mongo) = &db {
                        let accounts = mongo.col::<bson::Document>("accounts");
                        accounts
                            .update_one(
                                bson::doc! { "_id": id },
                                bson::doc! { "$unset": {
                                    "disabled": "",
                                    "password_reset": "",
                                    "deletion": "",
                                    "lockout": "",
                                    "google_id": "",
                                    "apple_id": "",
                                    "password_absent": "",
                                    "email_absent": ""
                                } },
                            )
                            .await
                            .unwrap();

                        // Prove the control: the keys are gone
                        let raw = accounts
                            .find_one(bson::doc! { "_id": id })
                            .await
                            .unwrap()
                            .expect("account exists");
                        assert!(raw.get("password_absent").is_none());
                        assert!(raw.get("google_id").is_none());
                    }
                }

                Account::new(&db, before.email.clone(), typed.to_string(), true)
                    .await
                    .unwrap();

                let same = typed == FIRST_PASSWORD;
                let stored = db.fetch_account(id).await.unwrap();
                assert_ne!(pending_token(&stored), old_token(id), "{id}");
                assert_eq!(stored.password_absent, !same, "{id}");
                assert_eq!(stored.password == before.password, same, "{id}");
                assert!(stored.verify_password(OTHER_PASSWORD).is_err(), "{id}");
                assert_eq!(stored.password_reset, None, "{id}: no reset was started");
            }
        });
    }

    /// Fails if: a server that sends no mail verifies a waiting account, or
    /// changes it in any other way, because its address signed up again.
    ///
    /// The switch is passed in: the test config has mail on, and this
    /// crate's tests cannot overwrite the config.
    #[tokio::test]
    async fn a_sign_up_without_mail_leaves_a_waiting_account_alone() {
        database_test!(|db| async move {
            let id = "01ACCOUNTSIGNUPNOMAIL00000";
            let before = stored_copy(&db, &waiting_account(id)).await;

            for typed in [FIRST_PASSWORD, OTHER_PASSWORD] {
                let returned =
                    Account::sign_up_over(&db, before.clone(), &before.email, typed, false)
                        .await
                        .unwrap();
                assert_eq!(returned.as_ref(), Some(&before), "{typed:?}");
                assert_eq!(db.fetch_account(id).await.unwrap(), before, "{typed:?}");
            }
        });
    }

    /// Fails if: a sign-up over an account that was removed since it was
    /// read stores a row out of the copy, or does not say that the address
    /// is free.
    #[tokio::test]
    async fn a_sign_up_over_a_removed_account_finds_the_address_free() {
        database_test!(|db| async move {
            for (id, typed) in [
                ("01ACCOUNTSIGNUPGONESAME000", FIRST_PASSWORD),
                ("01ACCOUNTSIGNUPGONEOTHER00", OTHER_PASSWORD),
            ] {
                // Never stored
                let gone = waiting_account(id);
                let email = gone.email.clone();

                let answered = Account::sign_up_over(&db, gone, &email, typed, true)
                    .await
                    .unwrap();
                assert_eq!(answered, None, "{id}");
                assert!(db.fetch_account(id).await.is_err(), "{id}: no row");
            }
        });
    }

    /// Fails if: a sign-up that lost the address to another one while its
    /// mail was sent leaves the other password on the account, makes a second
    /// account, or fails; takes away the password when both typed the same;
    /// or hides why the insert failed when nothing holds the address.
    #[tokio::test]
    async fn a_sign_up_that_loses_the_address_is_answered_like_a_later_one() {
        database_test!(|db| async move {
            let refused = || create_database_error!("insert_one", "accounts");

            let id = "01ACCOUNTSIGNUPLOSTOTHER00";
            let first = stored_copy(&db, &waiting_account(id)).await;
            let returned =
                Account::sign_up_not_stored(&db, &first.email, OTHER_PASSWORD, true, refused())
                    .await
                    .unwrap();
            assert_eq!(returned.id, id, "no second account");

            let stored = db.fetch_account(id).await.unwrap();
            assert!(stored.password_absent);
            for known in [FIRST_PASSWORD, OTHER_PASSWORD] {
                assert!(stored.verify_password(known).is_err(), "{known:?}");
            }
            assert_ne!(pending_token(&stored), old_token(id), "a new link");

            let id = "01ACCOUNTSIGNUPLOSTSAME000";
            let first = stored_copy(&db, &waiting_account(id)).await;
            Account::sign_up_not_stored(&db, &first.email, FIRST_PASSWORD, true, refused())
                .await
                .unwrap();
            let stored = db.fetch_account(id).await.unwrap();
            assert!(stored.verify_password(FIRST_PASSWORD).is_ok());
            assert_ne!(pending_token(&stored), old_token(id), "a new link");

            let error = Account::sign_up_not_stored(
                &db,
                "nobody.signed.up@example.test",
                FIRST_PASSWORD,
                true,
                refused(),
            )
            .await
            .expect_err("nothing holds the address");
            assert!(
                matches!(error.error_type, ErrorType::DatabaseError { .. }),
                "{:?}",
                error.error_type
            );
        });

        let code = method_code("pub async fn new_with_id(");
        let stored = only_at(&code, "db.insert_account(");
        let lost = only_at(&code, "Account::sign_up_not_stored(");
        assert!(stored < lost, "{code}");
    }

    /// Fails if: renewing the link of an account verified since it was read
    /// puts it back to pending, renewing stores a row for an account that is
    /// gone, or either is reported as done. The control: an account still
    /// waiting is renewed, and nothing else on it changes.
    #[tokio::test]
    async fn a_link_is_renewed_only_while_the_account_waits() {
        database_test!(|db| async move {
            let id = "01ACCOUNTRENEWLATE00000000";
            let mut stale = stored_copy(&db, &waiting_account(id)).await;
            assert!(db
                .confirm_email_verification(id, &old_token(id))
                .await
                .unwrap());
            let verified = db.fetch_account(id).await.unwrap();

            assert!(!stale.renew_email_verification(&db).await.unwrap());
            assert_eq!(db.fetch_account(id).await.unwrap(), verified);
            assert_eq!(verified.verification, EmailVerification::Verified);
            assert_eq!(
                pending_token(&stale),
                old_token(id),
                "the copy is as it was"
            );

            let mut gone = waiting_account("01ACCOUNTRENEWGONE00000000");
            assert!(!gone.renew_email_verification(&db).await.unwrap());
            assert!(db.fetch_account(&gone.id).await.is_err(), "no row");

            let id = "01ACCOUNTRENEWWAITING00000";
            let mut waits = stored_copy(&db, &waiting_account(id)).await;
            let before = waits.clone();
            assert!(waits.renew_email_verification(&db).await.unwrap());

            let stored = db.fetch_account(id).await.unwrap();
            assert_ne!(pending_token(&stored), old_token(id));
            assert_eq!(pending_token(&stored), pending_token(&waits));
            assert_eq!(
                stored,
                Account {
                    verification: stored.verification.clone(),
                    ..before
                }
            );
        });
    }

    /// The code of one method of this file, without comment lines and
    /// whitespace
    fn method_code(signature: &str) -> String {
        const SOURCE: &str = include_str!("model.rs");

        let (_, rest) = SOURCE.split_once(signature).expect("the method");
        let (method, _) = rest.split_once("\n    \u{7d}\n").expect("the end of the method");
        method
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .flat_map(|line| line.split_whitespace())
            .collect()
    }

    /// Where `needle` stands in `code`; it must appear exactly once
    fn only_at(code: &str, needle: &str) -> usize {
        assert_eq!(code.matches(needle).count(), 1, "`{needle}` in {code}");
        code.find(needle).expect("counted above")
    }

    /// Fails if: a sign-up hashes its password only for some addresses, so
    /// that the time it takes tells whether the address has an account.
    #[test]
    fn a_sign_up_hashes_the_password_before_the_lookup() {
        let code = method_code("pub async fn new_with_id(");

        let hashed = only_at(&code, "hash_password(");
        let looked_up = only_at(&code, "Account::fetch_by_email(");
        assert!(hashed < looked_up, "{code}");
    }

    /// Fails if: a link is mailed before the write that stores it applied,
    /// or, for a fresh address, an account is stored whose link could not be
    /// mailed.
    #[test]
    fn a_link_is_stored_before_it_is_mailed_except_for_a_new_account() {
        for (signature, write) in [
            (
                "pub async fn renew_email_verification(",
                ".renew_pending_verification(",
            ),
            ("async fn restart_sign_up(", ".reset_pending_signup("),
        ] {
            let code = method_code(signature);
            let stored = only_at(&code, write);
            let mailed = only_at(&code, "Account::send_verification_email(");
            assert!(stored < mailed, "{signature}");
            assert!(
                code[stored..mailed].contains(".await?{returnOk(false);}"),
                "{signature}: a write that did not apply must end here"
            );
        }

        let code = method_code("pub async fn new_with_id(");
        let mailed = only_at(&code, "Account::send_verification_email(");
        let stored = only_at(&code, "db.insert_account(");
        assert!(mailed < stored, "{code}");
    }

    /// Fails if: a session, a device, a passkey or an MFA ticket of the
    /// account is left, or one of another account is removed.
    #[tokio::test]
    async fn clear_sign_in_state_leaves_no_way_in() {
        database_test!(|db| async move {
            let acct = seed(&db, "01ACCOUNTCLEARSIGNIN000000", None).await;
            let other = seed(&db, "01ACCOUNTCLEAROTHER0000000", None).await;

            let mut tickets = Vec::new();
            for (n, owner) in [&acct, &other].into_iter().enumerate() {
                let session = owner.create_session(&db, "web".to_string()).await.unwrap();
                owner
                    .create_session(&db, "phone".to_string())
                    .await
                    .unwrap();
                add_passkey(&db, &owner.id, 1).await;
                add_passkey(&db, &owner.id, 2).await;
                db.insert_e2ee_identity(&identity(&owner.id, &n.to_string(), &session.id))
                    .await
                    .unwrap();

                for validated in [true, false] {
                    let ticket = MFATicket::new(owner.id.clone(), validated);
                    ticket.save(&db).await.unwrap();
                    db.fetch_ticket_by_token(&ticket.token)
                        .await
                        .expect("the control: the ticket is stored");
                    tickets.push(ticket);
                }
            }
            assert_eq!(session_ids(&db, &acct.id).await.len(), 2, "the control");
            assert_eq!(db.count_passkeys(&acct.id).await.unwrap(), 2, "the control");

            acct.clear_sign_in_state(&db).await.unwrap();

            for (owner, left) in [(&acct, 0), (&other, 2)] {
                let id = &owner.id;
                assert_eq!(session_ids(&db, id).await.len(), left, "{id}: sessions");
                assert_eq!(
                    db.fetch_passkeys(id).await.unwrap().len(),
                    left,
                    "{id}: passkeys"
                );
                assert_eq!(
                    db.fetch_e2ee_identities(id).await.unwrap().len(),
                    left / 2,
                    "{id}: devices"
                );
                for ticket in tickets.iter().filter(|ticket| &ticket.account_id == id) {
                    assert_eq!(
                        db.fetch_ticket_by_token(&ticket.token).await.is_ok(),
                        left > 0,
                        "{id}: tickets"
                    );
                }
            }

            // Nothing left to remove is not an error
            acct.clear_sign_in_state(&db).await.unwrap();
        });
    }

    /// Fails if: `clear_sign_in_state` returns after a failed step, which
    /// would leave the steps after it undone; or removes the sessions before
    /// a passkey or a ticket that could still make one.
    #[test]
    fn clear_sign_in_state_tries_every_step() {
        let code = method_code("pub async fn clear_sign_in_state(");

        let steps = [
            "db.delete_passkeys_for_user(&self.id).await;",
            "db.delete_mfa_tickets_for_account(&self.id).await;",
            "self.delete_all_sessions(db,None).await;",
        ]
        .map(|step| only_at(&code, step));
        assert!(steps[0] < steps[1] && steps[1] < steps[2], "{code}");
        assert!(!code.contains('?') && !code.contains("return"), "{code}");
        assert!(
            code.ends_with("passkeys_removed.and(tickets_removed).and(sessions_removed)"),
            "the first error is the answer: {code}"
        );
    }

    /// Fails if: two accounts could share a hash, or a password a person
    /// could type opens one.
    #[tokio::test]
    async fn an_unusable_password_hash_is_random() {
        let mut acct = account("01ACCOUNTUNUSABLEHASH00000");
        acct.password = Account::unusable_password_hash().await.unwrap();
        assert_ne!(
            acct.password,
            Account::unusable_password_hash().await.unwrap()
        );

        assert!(acct.password.starts_with("$argon2"), "{}", acct.password);
        for guess in ["", "password", acct.password.as_str(), acct.id.as_str()] {
            assert!(acct.verify_password(guess).is_err(), "{guess:?}");
        }

        // Two hashes of one string differ too, so the string is checked here
        let code = method_code("pub async fn unusable_password_hash(");
        assert!(code.ends_with("{hash_password(nanoid!(64))"), "{code}");
    }
}

#[cfg(test)]
mod no_email_tests {
    use revolt_result::ErrorType;
    use serde_json::json;

    use crate::{util::email::is_no_email_address, Account, DeletionInfo, EmailVerification};

    fn account(id: &str, email: &str, email_normalised: &str) -> Account {
        Account {
            id: id.to_string(),
            email: email.to_string(),
            email_normalised: email_normalised.to_string(),
            password: "hash-original".to_string(),
            disabled: false,
            verification: EmailVerification::Verified,
            password_reset: None,
            deletion: None,
            lockout: None,
            mfa: Default::default(),
            google_id: None,
            apple_id: None,
            password_absent: false,
            email_absent: false,
        }
    }

    /// A stored account with no email, as passkey sign-up builds it
    fn no_email_account(id: &str) -> Account {
        let mut account = Account::new_passkey_signup(None).expect("an account");
        account.id = id.to_string();
        account
    }

    /// Fails if: `real_email` hands out a stand-in, the address of an account
    /// flagged as having none, or the tombstone of a deleted account; or
    /// stops returning the address of an ordinary or deletion-pending one.
    #[test]
    fn real_email_is_none_without_an_email_and_after_deletion() {
        let normal = account(
            "01ACCOUNTREALEMAIL00000000",
            "A.b@example.test",
            "ab@example.test",
        );
        assert_eq!(normal.real_email(), Some("A.b@example.test"));

        // Still mailable while a deletion is only requested or scheduled
        let mut scheduled = normal.clone();
        scheduled.deletion = Some(DeletionInfo::Scheduled {
            after: iso8601_timestamp::Timestamp::now_utc(),
        });
        assert_eq!(scheduled.real_email(), Some("A.b@example.test"));

        let absent = no_email_account("01ACCOUNTREALEMAIL00000001");
        assert!(absent.email_absent, "the control: the flag is set");
        assert_eq!(absent.real_email(), None);

        // The flag alone decides, whatever the fields hold
        let mut flagged = normal.clone();
        flagged.email_absent = true;
        assert_eq!(flagged.real_email(), None);

        // A stand-in is never handed out, flag or no flag
        let mut unflagged = absent.clone();
        unflagged.email_absent = false;
        assert_eq!(unflagged.real_email(), None);

        // Only the stand-in domain: another `.invalid` address stored on an
        // account is that account's address
        for stored in ["tester@sloga.invalid", "Someone@Other.INVALID"] {
            let ordinary = account("01ACCOUNTREALEMAIL00000002", stored, &stored.to_lowercase());
            assert_eq!(ordinary.real_email(), Some(stored));
            assert!(ordinary.has_confirmed_email(), "{stored}");
            assert!(ordinary.can_sign_in_without_passkey(), "{stored}");
        }

        // Deleted: as `mark_deleted` leaves it, and with the address intact
        let mut deleted = normal.clone();
        deleted.deletion = Some(DeletionInfo::Deleted);
        assert_eq!(deleted.real_email(), None);
        deleted.email = format!("Deleted User {}", deleted.id);
        deleted.email_normalised = deleted.email.clone();
        assert_eq!(deleted.real_email(), None);
    }

    /// Fails if: a password counts as a way in for an account that has no
    /// email to sign in with (or a deleted one); a password with an email,
    /// or a Google or Apple link, stops counting; or an account with none of
    /// them counts.
    #[test]
    fn a_password_is_a_way_in_only_with_an_email() {
        let with_email = account(
            "01ACCOUNTWAYIN000000000000",
            "way.in@example.test",
            "wayin@example.test",
        );
        assert!(!with_email.password_absent, "the control: a password");
        assert!(with_email.can_sign_in_without_passkey());

        // No usable password and nothing linked
        let mut no_password = with_email.clone();
        no_password.password_absent = true;
        assert!(!no_password.can_sign_in_without_passkey());

        // A password, but no email to sign in with
        let mut no_email = no_email_account("01ACCOUNTWAYIN000000000001");
        no_email.password_absent = false;
        assert!(!no_email.can_sign_in_without_passkey());

        // The flag alone decides, whatever the fields hold
        let mut flagged = with_email.clone();
        flagged.email_absent = true;
        assert!(!flagged.can_sign_in_without_passkey());

        // A stand-in is no email, flag or no flag
        let mut unflagged = no_email.clone();
        unflagged.email_absent = false;
        assert!(!unflagged.can_sign_in_without_passkey());

        let mut deleted = with_email.clone();
        deleted.deletion = Some(DeletionInfo::Deleted);
        assert!(!deleted.can_sign_in_without_passkey());

        // A linked sign-in counts with or without an email or a password
        for base in [&no_password, &no_email, &flagged] {
            let mut google = base.clone();
            google.google_id = Some("google-sub".to_string());
            assert!(google.can_sign_in_without_passkey(), "{}", base.id);

            let mut apple = base.clone();
            apple.apple_id = Some("apple-sub".to_string());
            assert!(apple.can_sign_in_without_passkey(), "{}", base.id);
        }

        // As passkey sign-up builds it: nothing but passkeys
        assert!(!no_email_account("01ACCOUNTWAYIN000000000002").can_sign_in_without_passkey());
    }

    /// Fails if: an account with no email, a stand-in address, a deleted
    /// account or one still waiting for its first verification counts as
    /// having a confirmed email; or `Verified` or `Moving` with a real
    /// address stops counting.
    #[test]
    fn has_confirmed_email_needs_a_real_address_that_was_verified() {
        let expiry = iso8601_timestamp::Timestamp::now_utc();
        let pending = || EmailVerification::Pending {
            token: "token".to_string(),
            expiry,
        };
        let moving = || EmailVerification::Moving {
            new_email: "new@example.test".to_string(),
            token: "token".to_string(),
            expiry,
        };

        let with_email = account(
            "01ACCOUNTCONFIRMED00000000",
            "confirmed@example.test",
            "confirmed@example.test",
        );
        let no_email = no_email_account("01ACCOUNTCONFIRMED00000001");

        let mut flagged = with_email.clone();
        flagged.email_absent = true;

        let mut unflagged = no_email.clone();
        unflagged.email_absent = false;

        let mut deleted = with_email.clone();
        deleted.deletion = Some(DeletionInfo::Deleted);

        for (base, what, verified, moved) in [
            (&with_email, "an email", true, true),
            (&no_email, "no email", false, false),
            (&flagged, "flagged as no email", false, false),
            (&unflagged, "a stand-in without the flag", false, false),
            (&deleted, "deleted", false, false),
        ] {
            let mut acct = base.clone();
            assert_eq!(acct.verification, EmailVerification::Verified);
            assert_eq!(acct.has_confirmed_email(), verified, "{what}, Verified");

            acct.verification = moving();
            assert_eq!(acct.has_confirmed_email(), moved, "{what}, Moving");

            acct.verification = pending();
            assert!(!acct.has_confirmed_email(), "{what}, Pending");
        }
    }

    /// Fails if: `email_absent` stops defaulting to false for a document
    /// written before the field existed, or stops being written when false
    /// (`save_account` is a `$set`: a key left out could never be cleared).
    #[test]
    fn an_account_stored_before_the_field_existed_still_loads() {
        let old: Account = serde_json::from_value(json!({
            "_id": "01ACCOUNTOLDDOCUMENT000000",
            "email": "Old@example.test",
            "email_normalised": "old@example.test",
            "password": "hash-original",
            "verification": { "status": "Verified" },
            "password_reset": null,
            "deletion": null,
            "mfa": {}
        }))
        .expect("a document from before the field existed");

        assert!(!old.email_absent);
        assert!(!old.password_absent);
        assert_eq!(old.real_email(), Some("Old@example.test"));

        let stored = serde_json::to_value(&old).unwrap();
        assert_eq!(stored.get("email_absent"), Some(&json!(false)), "{stored}");

        let absent = no_email_account("01ACCOUNTOLDDOCUMENT000001");
        let stored = serde_json::to_value(&absent).unwrap();
        assert_eq!(stored.get("email_absent"), Some(&json!(true)), "{stored}");
        assert_eq!(serde_json::from_value::<Account>(stored).unwrap(), absent);
    }

    /// The same through the database: a row saved before the field existed
    /// (MongoDB: the key removed from the stored document) reads as having
    /// an email, and the lookup still finds it.
    ///
    /// Fails if: a missing key reads as `true`, or fails to deserialize.
    #[tokio::test]
    async fn a_stored_row_without_the_key_reads_as_having_an_email() {
        database_test!(|db| async move {
            let id = "01ACCOUNTOLDROW00000000000";
            let acct = account(id, "old.row@example.test", "oldrow@example.test");
            db.save_account(&acct).await.unwrap();

            #[cfg(feature = "mongodb")]
            {
                if let crate::Database::MongoDb(mongo) = &db {
                    let accounts = mongo.col::<bson::Document>("accounts");
                    accounts
                        .update_one(
                            bson::doc! { "_id": id },
                            bson::doc! { "$unset": { "email_absent": "" } },
                        )
                        .await
                        .unwrap();

                    // Prove the control: the key is gone
                    let raw = accounts
                        .find_one(bson::doc! { "_id": id })
                        .await
                        .unwrap()
                        .expect("account exists");
                    assert!(raw.get("email_absent").is_none());
                }
            }

            let stored = db.fetch_account(id).await.unwrap();
            assert!(!stored.email_absent);
            assert_eq!(stored.real_email(), Some("old.row@example.test"));
            assert_eq!(
                Account::fetch_by_email(&db, "Old.Row@example.test")
                    .await
                    .unwrap()
                    .map(|found| found.id),
                Some(id.to_string())
            );
        });
    }

    /// Fails if: the constructor stores anything other than a `Verified`
    /// account with no usable password; gives a no-email account a real or
    /// repeated address; alters a confirmed address; or accepts `.invalid`.
    #[test]
    fn new_passkey_signup_builds_a_verified_account_with_no_usable_password() {
        let first = Account::new_passkey_signup(None).unwrap();
        let second = Account::new_passkey_signup(None).unwrap();

        for account in [&first, &second] {
            assert!(account.email_absent);
            assert!(account.password_absent);
            assert_eq!(account.verification, EmailVerification::Verified);
            assert!(!account.disabled);
            assert_eq!(account.deletion, None);
            assert_eq!(account.password_reset, None);
            assert_eq!(account.lockout, None);
            assert_eq!(account.google_id, None);
            assert_eq!(account.apple_id, None);
            assert!(!account.mfa.is_active());
            assert!(ulid::Ulid::from_string(&account.id).is_ok());

            // The stand-in fills both fields, unchanged by normalisation
            assert_eq!(account.email, account.email_normalised);
            assert!(is_no_email_address(&account.email));
            assert!(account.email.ends_with("@noemail.invalid"));
            assert_eq!(account.email.len(), 32 + "@noemail.invalid".len());
            assert!(!account.email.contains(&account.id.to_lowercase()));
            assert_eq!(account.real_email(), None);

            // No password a person could know opens it
            for guess in ["", "password", account.email.as_str(), account.id.as_str()] {
                assert!(account.verify_password(guess).is_err(), "{guess:?}");
            }
        }

        assert_ne!(first.id, second.id);
        assert_ne!(first.email, second.email);
        assert_ne!(first.password, second.password);

        let with_email =
            Account::new_passkey_signup(Some("Some.One+tag@Example.test".to_string())).unwrap();
        assert!(!with_email.email_absent);
        assert!(with_email.password_absent);
        assert_eq!(with_email.verification, EmailVerification::Verified);
        assert_eq!(with_email.email, "Some.One+tag@Example.test");
        assert_eq!(with_email.email_normalised, "someone@example.test");
        assert_eq!(with_email.real_email(), Some("Some.One+tag@Example.test"));

        for refused in [
            "someone@noemail.invalid",
            "someone@Other.INVALID",
            "new@sloga.invalid",
        ] {
            let error = Account::new_passkey_signup(Some(refused.to_string()))
                .expect_err("a .invalid address must be refused");
            assert!(
                matches!(error.error_type, ErrorType::IncorrectData { .. }),
                "{refused}: {:?}",
                error.error_type
            );
        }
    }

    /// Fails if: the lookup finds an account by its stand-in address (typed
    /// in full, or reached through the flag being ignored), or stops finding
    /// an ordinary account by any spelling of its address, an account that
    /// stores a `.invalid` address outside the stand-in domain included.
    #[tokio::test]
    async fn fetch_by_email_never_matches_an_account_with_no_email() {
        database_test!(|db| async move {
            let absent = no_email_account("01ACCOUNTLOOKUPABSENT00000");
            db.save_account(&absent).await.unwrap();

            // Flagged, but its fields hold an ordinary-looking address
            let mut flagged = account(
                "01ACCOUNTLOOKUPFLAGGED0000",
                "flagged@example.test",
                "flagged@example.test",
            );
            flagged.email_absent = true;
            db.save_account(&flagged).await.unwrap();

            let real = account(
                "01ACCOUNTLOOKUPREAL0000000",
                "Real.Person@example.test",
                "realperson@example.test",
            );
            db.save_account(&real).await.unwrap();

            // Older than the stand-in: an ordinary account at `.invalid`
            let legacy = account(
                "01ACCOUNTLOOKUPLEGACY00000",
                "Tester@sloga.invalid",
                "tester@sloga.invalid",
            );
            db.save_account(&legacy).await.unwrap();

            // The control: the plain op does find both, so it is the wrapper
            // that refuses
            assert_eq!(
                db.fetch_account_by_normalised_email(&absent.email_normalised)
                    .await
                    .unwrap()
                    .map(|found| found.id),
                Some(absent.id.clone())
            );
            assert_eq!(
                db.fetch_account_by_normalised_email("flagged@example.test")
                    .await
                    .unwrap()
                    .map(|found| found.id),
                Some(flagged.id.clone())
            );

            for typed in [
                absent.email.clone(),
                absent.email.to_uppercase(),
                format!(" {} ", absent.email),
                "flagged@example.test".to_string(),
                "nobody@noemail.invalid".to_string(),
            ] {
                assert_eq!(
                    Account::fetch_by_email(&db, &typed).await.unwrap(),
                    None,
                    "{typed:?}"
                );
            }

            for typed in [
                "Real.Person@example.test",
                "realperson@example.test",
                "real.person+tag@EXAMPLE.test",
            ] {
                assert_eq!(
                    Account::fetch_by_email(&db, typed)
                        .await
                        .unwrap()
                        .map(|found| found.id),
                    Some(real.id.clone()),
                    "{typed}"
                );
            }

            for typed in [
                "Tester@sloga.invalid",
                "tester@sloga.invalid",
                "t.ester+tag@SLOGA.invalid",
            ] {
                assert_eq!(
                    Account::fetch_by_email(&db, typed)
                        .await
                        .unwrap()
                        .map(|found| found.id),
                    Some(legacy.id.clone()),
                    "{typed}"
                );
            }

            // A `.invalid` address nobody stores finds nothing
            for typed in ["unknown@sloga.invalid", "tester@noemail.invalid"] {
                assert_eq!(
                    Account::fetch_by_email(&db, typed).await.unwrap(),
                    None,
                    "{typed}"
                );
            }

            assert_eq!(
                Account::fetch_by_email(&db, "unknown@example.test")
                    .await
                    .unwrap(),
                None
            );
        });
    }

    /// Fails if: a mail flow fails, stores a token, or leaves `Verified` for
    /// an account with no email; or the link-based email change accepts one.
    #[tokio::test]
    async fn an_account_with_no_email_gets_no_mail_and_no_token() {
        database_test!(|db| async move {
            let id = "01ACCOUNTNOMAIL00000000000";
            let mut acct = no_email_account(id);
            db.save_account(&acct).await.unwrap();
            let before = db.fetch_account(id).await.unwrap();

            acct.start_password_reset(&db, true).await.unwrap();
            acct.start_password_reset(&db, false).await.unwrap();
            assert!(!acct.renew_email_verification(&db).await.unwrap());
            acct.start_account_deletion(&db).await.unwrap();

            let error = acct
                .start_email_move(&db, "new@example.test".to_string())
                .await
                .expect_err("the link flow must refuse an account with no email");
            assert!(
                matches!(error.error_type, ErrorType::InvalidOperation),
                "{:?}",
                error.error_type
            );

            assert_eq!(acct.password_reset, None);
            assert_eq!(acct.verification, EmailVerification::Verified);
            assert_eq!(acct.deletion, None);
            assert_eq!(
                db.fetch_account(id).await.unwrap(),
                before,
                "nothing may be written"
            );
        });
    }

    /// Fails if: an account with an email can start a move to a `.invalid`
    /// address.
    #[tokio::test]
    async fn an_email_move_to_a_placeholder_is_refused() {
        database_test!(|db| async move {
            let id = "01ACCOUNTMOVEINVALID000000";
            let mut acct = account(id, "mover@example.test", "mover@example.test");
            db.save_account(&acct).await.unwrap();

            let error = acct
                .start_email_move(&db, "someone@noemail.invalid".to_string())
                .await
                .expect_err("a .invalid address must be refused");
            assert!(
                matches!(error.error_type, ErrorType::IncorrectData { .. }),
                "{:?}",
                error.error_type
            );
            assert_eq!(db.fetch_account(id).await.unwrap(), acct);
        });
    }

    /// Fails if: an account made from a Google or Apple sign-in can be
    /// stored with a `.invalid` address (the constructor leans on its
    /// callers to have refused it), in any spelling; or an ordinary address
    /// is refused.
    #[tokio::test]
    async fn an_oauth_account_is_never_made_with_an_invalid_address() {
        database_test!(|db| async move {
            for (n, refused) in [
                "oauth@sloga.invalid",
                "oauth@noemail.invalid",
                "oauth@Other.INVALID",
                "oauth@sloga.\u{FF49}\u{FF4E}\u{FF56}\u{FF41}\u{FF4C}\u{FF49}\u{FF44}",
                "oauth@noemail\u{3002}invalid",
            ]
            .into_iter()
            .enumerate()
            {
                let google_id = format!("google-invalid-{n}");
                let error = Account::new_from_google(&db, refused.to_string(), google_id.clone())
                    .await
                    .expect_err("a .invalid address must be refused");
                assert!(
                    matches!(error.error_type, ErrorType::IncorrectData { .. }),
                    "{refused}: {:?}",
                    error.error_type
                );
                assert!(
                    db.fetch_account_by_google_id(&google_id)
                        .await
                        .unwrap()
                        .is_none(),
                    "{refused}: no account may be stored"
                );

                let apple_id = format!("apple-invalid-{n}");
                let error = Account::new_from_apple(&db, refused.to_string(), apple_id.clone())
                    .await
                    .expect_err("a .invalid address must be refused");
                assert!(
                    matches!(error.error_type, ErrorType::IncorrectData { .. }),
                    "{refused}: {:?}",
                    error.error_type
                );
                assert!(
                    db.fetch_account_by_apple_id(&apple_id)
                        .await
                        .unwrap()
                        .is_none(),
                    "{refused}: no account may be stored"
                );
            }

            // The control: an ordinary address still makes the account
            let made = Account::new_from_google(
                &db,
                "oauth-control@example.test".to_string(),
                "google-invalid-control".to_string(),
            )
            .await
            .expect("an ordinary address");
            assert_eq!(
                db.fetch_account_by_google_id("google-invalid-control")
                    .await
                    .unwrap()
                    .map(|account| account.id),
                Some(made.id)
            );
        });
    }

    /// Fails if: `set_first_email` writes a `.invalid` address, leaves this
    /// copy stale after a write, or changes it after a refusal.
    #[tokio::test]
    async fn set_first_email_updates_this_copy_only_when_it_applied() {
        database_test!(|db| async move {
            let id = "01ACCOUNTFIRSTEMAIL0000000";
            let mut acct = no_email_account(id);
            db.save_account(&acct).await.unwrap();
            let placeholder = acct.email.clone();

            assert!(!acct
                .set_first_email(&db, "someone@other.invalid".to_string())
                .await
                .unwrap());
            assert!(acct.email_absent);
            assert_eq!(acct.email, placeholder);
            assert_eq!(db.fetch_account(id).await.unwrap(), acct);

            assert!(acct
                .set_first_email(&db, "First.Email@example.test".to_string())
                .await
                .unwrap());
            assert!(!acct.email_absent);
            assert_eq!(acct.email, "First.Email@example.test");
            assert_eq!(acct.email_normalised, "firstemail@example.test");
            assert_eq!(acct.real_email(), Some("First.Email@example.test"));
            assert_eq!(db.fetch_account(id).await.unwrap(), acct);

            // Once only: the account has an email now
            assert!(!acct
                .set_first_email(&db, "second@example.test".to_string())
                .await
                .unwrap());
            assert_eq!(acct.email, "First.Email@example.test");
            assert_eq!(db.fetch_account(id).await.unwrap(), acct);
        });
    }

    /// Fails if: `mark_deleted` on an account with no email fails, leaves
    /// the row not `Deleted`, overwrites the stored stand-in (the row keeps
    /// it: no email write is made for such an account, and the copy in hand
    /// keeps it too), clears `email_absent`, or the deleted row hands out an
    /// address.
    #[tokio::test]
    async fn mark_deleted_keeps_the_stand_in_of_a_no_email_account() {
        database_test!(|db| async move {
            let id = "01ACCOUNTNOEMAILDELETED000";
            let mut acct = no_email_account(id);
            db.save_account(&acct).await.unwrap();
            let placeholder = acct.email.clone();
            let placeholder_normalised = acct.email_normalised.clone();
            assert!(
                is_no_email_address(&placeholder),
                "the control: a stand-in is stored"
            );

            acct.mark_deleted(&db).await.unwrap();

            let stored = db.fetch_account(id).await.unwrap();
            assert_eq!(stored.deletion, Some(DeletionInfo::Deleted));
            assert!(stored.email_absent);
            assert_eq!(stored.email, placeholder);
            assert_eq!(stored.email_normalised, placeholder_normalised);
            assert_eq!(stored.real_email(), None);

            // The copy in hand is deleted too, and has no address either
            assert_eq!(acct.deletion, Some(DeletionInfo::Deleted));
            assert_eq!(acct.real_email(), None);
            assert_eq!(acct.email, stored.email, "memory and storage must agree");
        });
    }
}
