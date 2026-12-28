use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::{Account, DeletionInfo, EmailVerification, Lockout, PasswordReset};

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

#[async_trait]
pub trait AbstractAccounts: Sync + Send {
    /// Find account by id
    async fn fetch_account(&self, id: &str) -> Result<Account>;

    /// Find account by normalised email
    async fn fetch_account_by_normalised_email(
        &self,
        normalised_email: &str,
    ) -> Result<Option<Account>>;

    /// Find account by linked Google account id
    async fn fetch_account_by_google_id(&self, google_id: &str) -> Result<Option<Account>>;

    /// Find account by linked Apple user id
    async fn fetch_account_by_apple_id(&self, apple_id: &str) -> Result<Option<Account>>;

    /// Find account with active pending email verification
    async fn fetch_account_with_email_verification(&self, token: &str) -> Result<Account>;

    /// Find account with active password reset
    async fn fetch_account_with_password_reset(&self, token: &str) -> Result<Account>;

    /// Find account with active deletion token
    ///
    /// The token must be pending and unexpired, else `InvalidToken`.
    async fn fetch_account_with_deletion_token(&self, token: &str) -> Result<Account>;

    /// Find accounts which are due to be deleted
    async fn fetch_accounts_due_for_deletion(&self) -> Result<Vec<Account>>;

    // Save account
    //
    // Never writes `lockout` or `deletion`: an update keeps the stored values
    // and an insert stores none. Lockout is written only through the lockout
    // ops below, and deletion only through the deletion ops, so a stale
    // whole-document save can neither reset a lockout nor cancel, revive or
    // un-schedule a deletion. Every other field, `disabled` included, is
    // still written.
    //
    // A copy with `email_absent` set never writes `email`,
    // `email_normalised` or `email_absent` of a row that exists (an insert
    // stores them): the address of such an account arrives only through
    // `set_account_email_if_absent`, and a copy loaded before that write
    // must not put the stand-in back. So a save can clear `email_absent`
    // but never set it on a stored row.
    //
    // A save that would leave two accounts with one address, in `email` or
    // in `email_normalised` and without regard to letter case, fails with a
    // database error and stores nothing: the unique indexes on MongoDB, the
    // same check in the reference driver.
    //
    // Compiled for tests only, where fixtures store rows through it. Code
    // that ships uses `insert_account` and the single-purpose writes below.
    #[cfg(any(test, feature = "test-fixtures"))]
    async fn save_account(&self, account: &Account) -> Result<()>;

    /// Overwrite the deletion state, and nothing else
    ///
    /// `None` removes it. `UnknownUser` if there is no such account.
    async fn set_account_deletion(&self, id: &str, deletion: Option<DeletionInfo>) -> Result<()>;

    /// Atomically store a new deletion request
    ///
    /// Writes `deletion` only if the account is not disabled and has no
    /// deletion or a `WaitingForVerification` one (which it replaces). A
    /// `Scheduled` or `Deleted` account, a disabled one, or no such account
    /// is `InvalidOperation` and changes nothing, so a request racing a
    /// confirm can never turn a claimed deletion back into a pending one
    /// that could then be neither confirmed nor purged.
    async fn request_account_deletion(&self, id: &str, deletion: DeletionInfo) -> Result<()>;

    /// Atomically confirm a pending deletion
    ///
    /// Matches only an account that is not disabled and whose deletion is
    /// `WaitingForVerification` with this token and an expiry not yet
    /// passed. It becomes `Scheduled { after: now }` and disabled in the same
    /// write, and the updated account is returned. Anything else is
    /// `InvalidToken` and changes nothing, so of any number of racing claims
    /// (or a claim racing `cancel_account_deletion`) exactly one wins.
    async fn claim_account_deletion(&self, token: &str) -> Result<Account>;

    /// Atomically cancel a pending deletion
    ///
    /// If the account's deletion is `WaitingForVerification`, expired or
    /// not, it is removed and the previous value returned. Otherwise
    /// (`Scheduled`, `Deleted`, none, or no such account) nothing changes
    /// and the result is `None`.
    async fn cancel_account_deletion(&self, account_id: &str) -> Result<Option<DeletionInfo>>;

    /// Remove the linked Google and Apple ids, and nothing else
    ///
    /// Both are removed from storage, so neither `fetch_account_by_google_id`
    /// nor `fetch_account_by_apple_id` finds the account afterwards.
    /// `save_account` cannot do this: it leaves a `None` id out of its
    /// write. An account with neither id is `Ok`. `UnknownUser` if there is
    /// no such account.
    async fn unlink_account_oauth(&self, id: &str) -> Result<()>;

    /// Atomically count one failed attempt, with no lock check
    ///
    /// The expiry follows the new count `n`: `n >= 5` locks for 1 hour,
    /// `n == 4` for 5 minutes, `n == 3` for 1 minute, and any other count
    /// leaves the expiry unchanged. Returns the updated account, or
    /// `UnknownUser` if there is none.
    async fn bump_lockout_count(&self, id: &str) -> Result<Account>;

    /// Atomically reserve one attempt on an account that is not locked
    ///
    /// `LockedOut` if the lockout expiry is in the future, and then nothing
    /// changes (the lockout is not extended). Otherwise exactly like
    /// `bump_lockout_count`.
    async fn reserve_lockout_attempt(&self, id: &str) -> Result<Account>;

    /// Overwrite the lockout, and nothing else
    async fn set_lockout(&self, id: &str, lockout: Option<Lockout>) -> Result<()>;

    /// Atomically remove one recovery code
    ///
    /// `InvalidToken` if the account does not hold that code, so a code can
    /// be spent once however many requests race for it.
    async fn consume_recovery_code(&self, id: &str, code: &str) -> Result<()>;

    /// Overwrite the password reset, and nothing else
    async fn set_password_reset(&self, id: &str, reset: Option<PasswordReset>) -> Result<()>;

    /// Overwrite the email verification, and nothing else
    async fn set_email_verification(
        &self,
        id: &str,
        verification: &EmailVerification,
    ) -> Result<()>;

    /// Atomically give an account that has no email its first address
    ///
    /// Sets `email` and `email_normalised` and clears `email_absent`, only
    /// if the account still has `email_absent` set, was not deleted, and no
    /// other account holds the address in either field (compared without
    /// regard to case, as the unique indexes do). `Ok(true)` if it applied.
    /// Otherwise `Ok(false)` and nothing changed; a missing account is
    /// `Ok(false)` too. The caller normalises: use
    /// `Account::set_first_email`.
    async fn set_account_email_if_absent(
        &self,
        id: &str,
        email: &str,
        email_normalised: &str,
    ) -> Result<bool>;

    /// Undo a failed sign-up: remove the account row it just inserted
    ///
    /// This is NOT how a user's account is deleted (that is
    /// `Account::schedule_deletion`, then the purge). It removes one row and
    /// nothing that hangs off it, and exists only so a sign-up that failed
    /// after its first write leaves no half-made account behind. It only
    /// removes a row that has no usable password (`password_absent`), which
    /// every passkey sign-up row has. `Ok(true)` if a row was removed.
    async fn rollback_signup_account(&self, id: &str) -> Result<bool>;

    /// Atomically turn a guest's account into a full one: its first email
    /// and its first password in one conditional write
    ///
    /// Sets `email`, `email_normalised` and `password`, clears
    /// `email_absent` and `password_absent`, and stores the account
    /// `Verified`: the caller has checked the code mailed to the address.
    /// Applies only while the account still has neither an email nor a
    /// password, is not disabled, has no deletion of any kind, and no other
    /// account holds the address in either field (compared without regard
    /// to case, as the unique indexes do). `Ok(true)` if it applied.
    /// Otherwise `Ok(false)` and nothing changed; a taken address is
    /// `Ok(false)` like every other refusal, never an error, and so is a
    /// missing account. The caller normalises the address, refuses one
    /// under `.invalid`, and hashes the password.
    async fn upgrade_guest_account(
        &self,
        id: &str,
        email: &str,
        email_normalised: &str,
        password_hash: &str,
    ) -> Result<bool>;

    /// Remove a guest's account row
    ///
    /// Removes only a row that has no password AND no email, so an account
    /// that was upgraded can never be removed here. One row, and nothing
    /// that hangs off it. `Ok(true)` if a row was removed.
    async fn delete_guest_account(&self, id: &str) -> Result<bool>;

    /// Insert a new account
    ///
    /// Stores what `save_account` stores for an account that is not there
    /// yet: every field but `lockout` and `deletion`. It never overwrites:
    /// an id that exists, or an address another account holds, is a
    /// database error and nothing is stored or changed.
    async fn insert_account(&self, account: &Account) -> Result<()>;

    // The writes below each change the named fields of one stored row and
    // nothing else, and none of them can create a row. Those that return
    // `bool` answer `Ok(true)` if the write applied, and `Ok(false)` with
    // nothing changed if its condition did not hold; a missing account is
    // `Ok(false)` too.

    /// Replace the password of an account that has one
    ///
    /// Applies only while the stored hash is still `expected_hash`, the one
    /// the caller checked the current password against. A request that read
    /// the account before another password change is refused, so it cannot
    /// put its own hash over the newer one. Also refused for an account
    /// with no usable password (`password_absent`).
    async fn replace_account_password(
        &self,
        id: &str,
        expected_hash: &str,
        new_hash: &str,
    ) -> Result<bool>;

    /// Give an account that has no usable password its first one
    ///
    /// Applies only while `password_absent` is set, and clears it.
    async fn set_first_account_password(&self, id: &str, new_hash: &str) -> Result<bool>;

    /// Spend a password reset token
    ///
    /// Sets the password, clears `password_absent` and removes the reset in
    /// one write. Applies only while the account holds this token with an
    /// expiry at or after `now`, so a token works once however many
    /// requests race for it. Both drivers check the expiry.
    async fn complete_password_reset(
        &self,
        id: &str,
        token: &str,
        new_hash: &str,
        now: Timestamp,
    ) -> Result<bool>;

    /// Mark the email verified, if a verification is pending
    ///
    /// For a caller that has proof the person reads the address (a reset
    /// link). A move in progress is left alone.
    async fn verify_account_email_if_pending(&self, id: &str) -> Result<bool>;

    /// Replace a pending email verification with a new one
    ///
    /// Writes `verification` only, and only while the stored one is still
    /// `Pending`: an account verified since the caller read it stays
    /// verified, and a move in progress keeps its token. Older links stop
    /// working. The caller sends the new link only if the write applied.
    async fn renew_pending_verification(
        &self,
        id: &str,
        verification: &EmailVerification,
    ) -> Result<bool>;

    /// Start the sign-up of an unverified account over, with no usable
    /// password
    ///
    /// Stores `random_hash`, sets `password_absent`, replaces the
    /// verification and clears the password reset in one write. Applies
    /// only while the verification is `Pending`, neither a Google nor an
    /// Apple id is linked and TOTP is not enabled. The lockout, a pending
    /// TOTP setup and the recovery codes are left as they are.
    async fn reset_pending_signup(
        &self,
        id: &str,
        random_hash: &str,
        verification: &EmailVerification,
    ) -> Result<bool>;

    /// Spend a pending email verification token
    ///
    /// Applies only while the verification is `Pending` with this token,
    /// and stores `Verified`, so a token works once. The expiry is not
    /// checked here: `fetch_account_with_email_verification` is how the
    /// caller finds the account.
    async fn confirm_email_verification(&self, id: &str, token: &str) -> Result<bool>;

    /// Spend an email move token
    ///
    /// Applies only while the verification is `Moving` with this token and
    /// the account has an email. Stores the new address in both fields and
    /// `Verified`, so a token works once. An address another account holds
    /// is `Ok(false)` as well and leaves the move as it was. The expiry is
    /// not checked here, as in `confirm_email_verification`.
    async fn confirm_email_move(
        &self,
        id: &str,
        token: &str,
        email: &str,
        email_normalised: &str,
    ) -> Result<bool>;

    /// Overwrite the email of an account that has one
    ///
    /// Writes `email` and `email_normalised` only. An account with
    /// `email_absent` set is `Ok(false)` and keeps its stand-in: its first
    /// address arrives through `set_account_email_if_absent`. An address
    /// another account holds is a database error, as it is from
    /// `save_account`, and changes nothing. The caller normalises.
    async fn set_account_email(
        &self,
        id: &str,
        email: &str,
        email_normalised: &str,
    ) -> Result<bool>;

    /// Store a new pending TOTP secret
    ///
    /// Refused while TOTP is enabled, so a request that read the account
    /// before it was enabled cannot put it back to pending. A pending
    /// secret is replaced.
    async fn begin_totp_setup(&self, id: &str, secret: &str) -> Result<bool>;

    /// Turn the pending TOTP secret into the enabled one
    ///
    /// Applies only while TOTP is pending with this secret, the one the
    /// caller checked the code against.
    async fn enable_totp(&self, id: &str, secret: &str) -> Result<bool>;

    /// Remove TOTP, pending or enabled, and nothing else
    ///
    /// `Ok(true)` for any account that exists, whatever its TOTP state.
    async fn disable_totp(&self, id: &str) -> Result<bool>;

    /// Overwrite the recovery codes, and nothing else
    ///
    /// `Ok(true)` for any account that exists.
    async fn set_recovery_codes(&self, id: &str, codes: &[String]) -> Result<bool>;

    /// Overwrite `disabled`, and nothing else
    ///
    /// Disabling applies to any account that exists. Enabling is refused
    /// while the deletion is `Scheduled` or `Deleted`: such an account
    /// stays disabled until it is purged.
    async fn set_account_disabled(&self, id: &str, disabled: bool) -> Result<bool>;

    /// Store the linked Google account id, and nothing else
    ///
    /// An id already stored is replaced. Returns the account as stored
    /// after the write, or `UnknownUser` if there is none. A deleted account
    /// counts as none: it has no way to sign in, and is given none.
    async fn link_account_google(&self, id: &str, google_id: &str) -> Result<Account>;

    /// Store the linked Apple user id, and nothing else
    ///
    /// As `link_account_google`.
    async fn link_account_apple(&self, id: &str, apple_id: &str) -> Result<Account>;

    /// Give an unverified account to the person Google verified its address
    /// for
    ///
    /// Stores the Google id and `Verified`, puts `random_hash` in place of
    /// the password, sets `password_absent` and clears the password reset in
    /// one write. Applies only while the verification is `Pending`, TOTP is
    /// not enabled, no Apple id is linked and the stored Google id is none
    /// or this one. The lockout, a pending TOTP setup and the recovery codes
    /// are left as they are.
    ///
    /// Returns the account as stored after the write. `UnknownUser` if it
    /// did not apply, whichever condition failed, and nothing changed; a
    /// missing account and a deleted one are `UnknownUser` too, as for
    /// `link_account_google`.
    async fn claim_pending_account_google(
        &self,
        id: &str,
        google_id: &str,
        random_hash: &str,
    ) -> Result<Account>;

    /// Give an unverified account to the person Apple verified its address
    /// for
    ///
    /// As `claim_pending_account_google`, with the two ids the other way
    /// round.
    async fn claim_pending_account_apple(
        &self,
        id: &str,
        apple_id: &str,
        random_hash: &str,
    ) -> Result<Account>;
}

#[cfg(test)]
mod tests {
    use crate::{Account, DeletionInfo, EmailVerification, Lockout, PasswordReset, Totp};
    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_result::ErrorType;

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

    /// An account with no email: the flag, and a stand-in in both fields
    fn no_email_account(id: &str) -> Account {
        let placeholder = crate::util::email::generate_placeholder_email();
        Account {
            email: placeholder.clone(),
            email_normalised: placeholder,
            password_absent: true,
            email_absent: true,
            ..account(id)
        }
    }

    /// Assert an expiry of `offset` from a moment between `before` and
    /// `after`. The slack covers the millisecond truncation of the stored
    /// ISO string.
    fn assert_expiry_near(
        expiry: Option<Timestamp>,
        before: Timestamp,
        after: Timestamp,
        offset: Duration,
    ) {
        let expiry = expiry.expect("the lockout must have an expiry");
        let slack = Duration::seconds(1);
        assert!(
            expiry >= before + offset - slack && expiry <= after + offset + slack,
            "expiry {expiry:?} is not {offset:?} after [{before:?}, {after:?}]"
        );
    }

    /// MongoDB only: the stored expiry must be an ISO string, the type the
    /// lock filter compares against. A BSON date never compares to a string
    /// and would lock the account forever.
    async fn assert_stored_expiry_is_string(db: &crate::Database, id: &str) {
        match db {
            crate::Database::Reference(_) => {}
            #[cfg(feature = "mongodb")]
            crate::Database::MongoDb(mongo) => {
                let raw = mongo
                    .col::<bson::Document>("accounts")
                    .find_one(bson::doc! { "_id": id })
                    .await
                    .unwrap()
                    .expect("account exists");
                let lockout = raw.get_document("lockout").expect("lockout is a document");
                assert!(
                    matches!(lockout.get("expiry"), Some(bson::Bson::String(_))),
                    "stored expiry must be a string, got {:?}",
                    lockout.get("expiry")
                );
            }
        }
    }

    #[tokio::test]
    async fn bump_from_missing() {
        database_test!(|db| async move {
            let acct = account("01ACCOUNTBUMP0000000000000");
            db.save_account(&acct).await.unwrap();

            // Prove the starting state: the key is absent, not null
            #[cfg(feature = "mongodb")]
            {
                if let crate::Database::MongoDb(mongo) = &db {
                    let raw = mongo
                        .col::<bson::Document>("accounts")
                        .find_one(bson::doc! { "_id": &acct.id })
                        .await
                        .unwrap()
                        .expect("account exists");
                    assert!(raw.get("lockout").is_none(), "lockout key must be absent");
                }
            }

            let bumped = db.bump_lockout_count(&acct.id).await.unwrap();
            assert_eq!(
                bumped.lockout,
                Some(Lockout {
                    attempts: 1,
                    expiry: None
                })
            );

            db.bump_lockout_count(&acct.id).await.unwrap();
            let before = Timestamp::now_utc();
            let bumped = db.bump_lockout_count(&acct.id).await.unwrap();
            let after = Timestamp::now_utc();
            let lockout = bumped.lockout.expect("lockout set");
            assert_eq!(lockout.attempts, 3);
            assert_expiry_near(lockout.expiry, before, after, Duration::minutes(1));

            // The returned document is the stored one
            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.lockout, Some(lockout));
            assert_stored_expiry_is_string(&db, &acct.id).await;

            let missing = db
                .bump_lockout_count("01ACCOUNTMISSING0000000000")
                .await
                .expect_err("a missing account must fail");
            assert!(
                matches!(missing.error_type, ErrorType::UnknownUser),
                "expected UnknownUser, got {:?}",
                missing.error_type
            );
        });
    }

    /// MongoDB only: the reference driver has no raw document to hold a null.
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn reserve_from_null() {
        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };

            let acct = account("01ACCOUNTNULL0000000000000");
            db.save_account(&acct).await.unwrap();

            let accounts = mongo.col::<bson::Document>("accounts");
            accounts
                .update_one(
                    bson::doc! { "_id": &acct.id },
                    bson::doc! { "$set": { "lockout": bson::Bson::Null } },
                )
                .await
                .unwrap();

            // Prove the control: the field is stored as an explicit null
            let raw = accounts
                .find_one(bson::doc! { "_id": &acct.id })
                .await
                .unwrap()
                .expect("account exists");
            assert_eq!(raw.get("lockout"), Some(&bson::Bson::Null));

            let reserved = db.reserve_lockout_attempt(&acct.id).await.unwrap();
            assert_eq!(
                reserved.lockout,
                Some(Lockout {
                    attempts: 1,
                    expiry: None
                })
            );

            let bumped = db.bump_lockout_count(&acct.id).await.unwrap();
            assert_eq!(bumped.lockout.map(|lockout| lockout.attempts), Some(2));
        });
    }

    #[tokio::test]
    async fn reserve_then_locked() {
        database_test!(|db| async move {
            let acct = account("01ACCOUNTLOCK0000000000000");
            db.save_account(&acct).await.unwrap();
            db.set_lockout(
                &acct.id,
                Some(Lockout {
                    attempts: 2,
                    expiry: None,
                }),
            )
            .await
            .unwrap();

            let before = Timestamp::now_utc();
            let reserved = db.reserve_lockout_attempt(&acct.id).await.unwrap();
            let after = Timestamp::now_utc();
            let lockout = reserved.lockout.expect("lockout set");
            assert_eq!(lockout.attempts, 3);
            assert_expiry_near(lockout.expiry, before, after, Duration::minutes(1));
            assert_stored_expiry_is_string(&db, &acct.id).await;

            let locked = db
                .reserve_lockout_attempt(&acct.id)
                .await
                .expect_err("a locked account must refuse the reserve");
            assert!(
                matches!(locked.error_type, ErrorType::LockedOut),
                "expected LockedOut, got {:?}",
                locked.error_type
            );

            // Refused, so nothing changed: no count, no extension
            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.lockout, Some(lockout));
        });
    }

    #[tokio::test]
    async fn reserve_expired() {
        database_test!(|db| async move {
            let acct = account("01ACCOUNTEXPIRED00000000000");
            db.save_account(&acct).await.unwrap();
            db.set_lockout(
                &acct.id,
                Some(Lockout {
                    attempts: 5,
                    expiry: Some(Timestamp::now_utc() - Duration::minutes(1)),
                }),
            )
            .await
            .unwrap();

            let reserved = db.reserve_lockout_attempt(&acct.id).await.unwrap();
            let lockout = reserved.lockout.expect("lockout set");
            assert_eq!(lockout.attempts, 6);
            assert!(
                lockout.expiry.expect("expiry set") > Timestamp::now_utc() + Duration::minutes(59),
                "the sixth attempt must lock for an hour"
            );
            assert_stored_expiry_is_string(&db, &acct.id).await;
        });
    }

    #[tokio::test]
    async fn reserve_concurrent() {
        database_test!(|db| async move {
            let acct = account("01ACCOUNTRACE0000000000000");
            db.save_account(&acct).await.unwrap();

            // All twenty are in flight at once on one task
            let attempts = (0..20).map(|_| db.reserve_lockout_attempt(&acct.id));
            let results = futures::future::join_all(attempts).await;

            let ok = results.iter().filter(|result| result.is_ok()).count();
            assert_eq!(ok, 3, "exactly three reserves may pass before the lock");
            for result in &results {
                if let Err(error) = result {
                    assert!(
                        matches!(error.error_type, ErrorType::LockedOut),
                        "expected LockedOut, got {:?}",
                        error.error_type
                    );
                }
            }

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.lockout.map(|lockout| lockout.attempts), Some(3));
        });
    }

    #[tokio::test]
    async fn stale_save() {
        database_test!(|db| async move {
            let acct = account("01ACCOUNTSTALE000000000000");
            db.save_account(&acct).await.unwrap();

            let mut stale = db.fetch_account(&acct.id).await.unwrap();
            db.bump_lockout_count(&acct.id).await.unwrap();
            db.bump_lockout_count(&acct.id).await.unwrap();

            stale.password = "hash-changed".to_string();
            db.save_account(&stale).await.unwrap();

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(
                fetched.lockout.map(|lockout| lockout.attempts),
                Some(2),
                "a stale save must not reset the lockout"
            );
            assert_eq!(
                fetched.password, "hash-changed",
                "the save still writes every other field"
            );
        });
    }

    /// Fails if: a copy loaded while the account had no email, saved after
    /// the first-email op landed, puts the stand-in or the flag back; or
    /// that save stops writing the other fields.
    #[tokio::test]
    async fn stale_save_keeps_an_added_email() {
        database_test!(|db| async move {
            let acct = no_email_account("01ACCOUNTSTALEEMAIL0000000");
            db.save_account(&acct).await.unwrap();

            let mut stale = db.fetch_account(&acct.id).await.unwrap();
            assert!(stale.email_absent, "the control: loaded with no email");

            assert!(db
                .set_account_email_if_absent(&acct.id, "Ad.ded@example.test", "added@example.test")
                .await
                .unwrap());

            stale.password = "hash-changed".to_string();
            db.save_account(&stale).await.unwrap();

            let stored = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(
                stored,
                Account {
                    email: "Ad.ded@example.test".to_string(),
                    email_normalised: "added@example.test".to_string(),
                    email_absent: false,
                    password: "hash-changed".to_string(),
                    ..acct.clone()
                },
                "the added email stays, and the save still writes the rest"
            );
            assert_eq!(stored.real_email(), Some("Ad.ded@example.test"));

            // The same copy saved again changes nothing either
            db.save_account(&stale).await.unwrap();
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), stored);
        });
    }

    /// Fails if: the first save of an account with no email stops storing
    /// the stand-in and the flag; a later save of such a copy rewrites the
    /// email fields of the stored row; or a copy that has an email stops
    /// writing them.
    #[tokio::test]
    async fn save_writes_email_fields_on_insert_and_for_a_copy_with_an_email() {
        database_test!(|db| async move {
            // Insert: all three are stored
            let absent = no_email_account("01ACCOUNTSAVEEMAILABSENT00");
            db.save_account(&absent).await.unwrap();
            let stored = db.fetch_account(&absent.id).await.unwrap();
            assert_eq!(stored, absent);
            assert!(stored.email_absent);

            // A copy that says "no email" cannot change the stored fields
            let mut edited = absent.clone();
            edited.email = "typed@example.test".to_string();
            edited.email_normalised = "typed@example.test".to_string();
            edited.disabled = true;
            db.save_account(&edited).await.unwrap();
            assert_eq!(
                db.fetch_account(&absent.id).await.unwrap(),
                Account {
                    disabled: true,
                    ..absent.clone()
                }
            );

            // Nor can it set the flag on a row that has an email
            let with_email = account("01ACCOUNTSAVEEMAILHASONE00");
            db.save_account(&with_email).await.unwrap();
            let mut flagged = with_email.clone();
            flagged.email_absent = true;
            flagged.email = "other@example.test".to_string();
            db.save_account(&flagged).await.unwrap();
            assert_eq!(db.fetch_account(&with_email.id).await.unwrap(), with_email);

            // The control: a copy that has an email saves as before
            let mut moved = with_email.clone();
            moved.email = "Mo.ved@example.test".to_string();
            moved.email_normalised = "moved@example.test".to_string();
            db.save_account(&moved).await.unwrap();
            assert_eq!(db.fetch_account(&with_email.id).await.unwrap(), moved);
        });
    }

    #[tokio::test]
    async fn insert_no_lockout() {
        database_test!(|db| async move {
            let mut acct = account("01ACCOUNTINSERT00000000000");
            acct.lockout = Some(Lockout {
                attempts: 4,
                expiry: Some(Timestamp::now_utc() + Duration::hours(1)),
            });
            db.save_account(&acct).await.unwrap();

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.lockout, None, "an insert must not store a lockout");
        });
    }

    #[tokio::test]
    async fn recovery_consume() {
        database_test!(|db| async move {
            let mut acct = account("01ACCOUNTRECOVERY000000000");
            acct.mfa.recovery_codes = vec!["aaaa".to_string(), "bbbb".to_string()];
            db.save_account(&acct).await.unwrap();

            db.consume_recovery_code(&acct.id, "aaaa").await.unwrap();

            let again = db
                .consume_recovery_code(&acct.id, "aaaa")
                .await
                .expect_err("a spent code must be refused");
            assert!(
                matches!(again.error_type, ErrorType::InvalidToken),
                "expected InvalidToken, got {:?}",
                again.error_type
            );

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.mfa.recovery_codes, vec!["bbbb".to_string()]);

            assert!(db
                .consume_recovery_code("01ACCOUNTMISSING0000000000", "bbbb")
                .await
                .is_err());
        });
    }

    #[tokio::test]
    async fn recovery_race() {
        database_test!(|db| async move {
            let mut acct = account("01ACCOUNTRECRACE0000000000");
            acct.mfa.recovery_codes = vec!["cccc".to_string(), "dddd".to_string()];
            db.save_account(&acct).await.unwrap();

            let attempts = (0..5).map(|_| db.consume_recovery_code(&acct.id, "cccc"));
            let results = futures::future::join_all(attempts).await;
            let ok = results.iter().filter(|result| result.is_ok()).count();
            assert_eq!(ok, 1, "a recovery code may be spent once");

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.mfa.recovery_codes, vec!["dddd".to_string()]);
        });
    }

    #[tokio::test]
    async fn targeted_writes() {
        database_test!(|db| async move {
            let acct = account("01ACCOUNTTARGET00000000000");
            db.save_account(&acct).await.unwrap();

            // A copy taken before any of the changes below
            let mut stale = db.fetch_account(&acct.id).await.unwrap();

            let mut fresh = db.fetch_account(&acct.id).await.unwrap();
            fresh.password = "hash-rotated".to_string();
            fresh.mfa.recovery_codes = vec!["eeee".to_string()];
            db.save_account(&fresh).await.unwrap();
            let lockout = db.bump_lockout_count(&acct.id).await.unwrap().lockout;
            assert!(lockout.is_some());

            // Millisecond-exact, so it survives the ISO string round trip
            // and the equality checks below hold on MongoDB too
            let expiry = Timestamp::parse("2099-01-01T00:00:00.000Z").expect("valid timestamp");
            stale.password_reset = Some(PasswordReset {
                token: "reset-token".to_string(),
                expiry,
            });
            db.set_password_reset(&stale.id, stale.password_reset.clone())
                .await
                .unwrap();

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.password_reset, stale.password_reset);
            assert_eq!(fetched.lockout, lockout);
            assert_eq!(fetched.mfa, fresh.mfa);
            assert_eq!(fetched.password, "hash-rotated");
            assert_eq!(fetched.verification, EmailVerification::Verified);

            stale.verification = EmailVerification::Pending {
                token: "verify-token".to_string(),
                expiry,
            };
            db.set_email_verification(&stale.id, &stale.verification)
                .await
                .unwrap();

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.verification, stale.verification);
            assert_eq!(fetched.password_reset, stale.password_reset);
            assert_eq!(fetched.lockout, lockout);
            assert_eq!(fetched.mfa, fresh.mfa);
            assert_eq!(fetched.password, "hash-rotated");

            // None clears only its own field
            db.set_password_reset(&acct.id, None).await.unwrap();
            db.set_lockout(&acct.id, None).await.unwrap();
            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.password_reset, None);
            assert_eq!(fetched.lockout, None);
            assert_eq!(fetched.verification, stale.verification);
            assert_eq!(fetched.mfa, fresh.mfa);

            // A missing account is an error, never a silent no-op
            assert!(db
                .set_lockout("01ACCOUNTMISSING0000000000", None)
                .await
                .is_err());
            assert!(db
                .set_password_reset("01ACCOUNTMISSING0000000000", None)
                .await
                .is_err());
            assert!(db
                .set_email_verification(
                    "01ACCOUNTMISSING0000000000",
                    &EmailVerification::Verified
                )
                .await
                .is_err());
        });
    }

    /// Millisecond-exact, so it survives the ISO string round trip
    fn far_future() -> Timestamp {
        Timestamp::parse("2099-01-01T00:00:00.000Z").expect("valid timestamp")
    }

    fn waiting(token: &str, expiry: Timestamp) -> Option<DeletionInfo> {
        Some(DeletionInfo::WaitingForVerification {
            token: token.to_string(),
            expiry,
        })
    }

    /// Insert an account and give it a pending deletion through the
    /// targeted write, never through `save_account`
    async fn request_deletion(
        db: &crate::Database,
        mut acct: Account,
        token: &str,
        expiry: Timestamp,
    ) -> Account {
        acct.deletion = None;
        db.save_account(&acct).await.unwrap();
        db.set_account_deletion(&acct.id, waiting(token, expiry))
            .await
            .unwrap();
        db.fetch_account(&acct.id).await.unwrap()
    }

    fn assert_invalid_token(result: revolt_result::Result<Account>, why: &str) {
        let error = result.expect_err(why);
        assert!(
            matches!(error.error_type, ErrorType::InvalidToken),
            "{why}: expected InvalidToken, got {:?}",
            error.error_type
        );
    }

    #[tokio::test]
    async fn deletion_claim() {
        database_test!(|db| async move {
            let acct = request_deletion(
                &db,
                account("01ACCOUNTDELCLAIM000000000"),
                "claim-token",
                far_future(),
            )
            .await;
            assert!(db
                .fetch_account_with_deletion_token("claim-token")
                .await
                .is_ok());

            let claimed = db.claim_account_deletion("claim-token").await.unwrap();
            assert_eq!(claimed.id, acct.id);
            assert!(claimed.disabled, "a claim must disable the account");
            assert!(
                matches!(claimed.deletion, Some(DeletionInfo::Scheduled { .. })),
                "a claim must schedule the deletion, got {:?}",
                claimed.deletion
            );

            // The returned document is the stored one
            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert!(fetched.disabled);
            assert_eq!(fetched.deletion, claimed.deletion);

            // A token is spent once
            assert_invalid_token(
                db.claim_account_deletion("claim-token").await,
                "a second claim must be refused",
            );
            assert_invalid_token(
                db.fetch_account_with_deletion_token("claim-token").await,
                "a claimed token no longer finds the account",
            );

            // A claimed deletion cannot be cancelled
            assert_eq!(db.cancel_account_deletion(&acct.id).await.unwrap(), None);
            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.deletion, claimed.deletion);
            assert!(fetched.disabled);

            // `after` is now, so the purge picks it up at once
            let due = db.fetch_accounts_due_for_deletion().await.unwrap();
            assert_eq!(
                due.iter().map(|due| due.id.as_str()).collect::<Vec<_>>(),
                vec![acct.id.as_str()]
            );
        });
    }

    #[tokio::test]
    async fn deletion_claim_expired() {
        database_test!(|db| async move {
            let acct = request_deletion(
                &db,
                account("01ACCOUNTDELEXPIRED0000000"),
                "expired-token",
                Timestamp::now_utc() - Duration::minutes(1),
            )
            .await;

            assert_invalid_token(
                db.claim_account_deletion("expired-token").await,
                "an expired token must be refused",
            );
            assert_invalid_token(
                db.fetch_account_with_deletion_token("expired-token").await,
                "an expired token must not find the account",
            );

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.deletion, acct.deletion, "a refused claim changes nothing");
            assert!(!fetched.disabled);
        });
    }

    #[tokio::test]
    async fn deletion_claim_wrong_token() {
        database_test!(|db| async move {
            let acct = request_deletion(
                &db,
                account("01ACCOUNTDELWRONG000000000"),
                "right-token",
                far_future(),
            )
            .await;

            assert_invalid_token(
                db.claim_account_deletion("wrong-token").await,
                "a wrong token must be refused",
            );

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.deletion, waiting("right-token", far_future()));
            assert!(!fetched.disabled);
        });
    }

    #[tokio::test]
    async fn deletion_claim_disabled() {
        database_test!(|db| async move {
            let mut acct = account("01ACCOUNTDELDISABLED000000");
            acct.disabled = true;
            let acct = request_deletion(&db, acct, "disabled-token", far_future()).await;
            assert!(acct.disabled, "the control: the account is stored disabled");

            assert_invalid_token(
                db.claim_account_deletion("disabled-token").await,
                "a disabled account must be refused",
            );

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.deletion, waiting("disabled-token", far_future()));
        });
    }

    #[tokio::test]
    async fn deletion_cancel() {
        database_test!(|db| async move {
            let acct = request_deletion(
                &db,
                account("01ACCOUNTDELCANCEL00000000"),
                "cancel-token",
                far_future(),
            )
            .await;

            let previous = db.cancel_account_deletion(&acct.id).await.unwrap();
            assert_eq!(previous, waiting("cancel-token", far_future()));

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.deletion, None);
            assert!(!fetched.disabled);

            assert_invalid_token(
                db.claim_account_deletion("cancel-token").await,
                "a cancelled token must be refused",
            );
            assert_eq!(db.cancel_account_deletion(&acct.id).await.unwrap(), None);
            assert_eq!(
                db.cancel_account_deletion("01ACCOUNTMISSING0000000000")
                    .await
                    .unwrap(),
                None
            );
        });
    }

    #[tokio::test]
    async fn deletion_cancel_expired() {
        database_test!(|db| async move {
            let expiry = Timestamp::parse("2000-01-01T00:00:00.000Z").expect("valid timestamp");
            let acct = request_deletion(
                &db,
                account("01ACCOUNTDELCANCELEXP00000"),
                "old-token",
                expiry,
            )
            .await;

            // An expired request is still cleared, and the caller sees it
            // was expired
            let previous = db.cancel_account_deletion(&acct.id).await.unwrap();
            assert_eq!(previous, waiting("old-token", expiry));
            assert_eq!(db.fetch_account(&acct.id).await.unwrap().deletion, None);
        });
    }

    #[tokio::test]
    async fn deletion_cancel_scheduled() {
        database_test!(|db| async move {
            let acct = account("01ACCOUNTDELSCHEDULED00000");
            db.save_account(&acct).await.unwrap();

            let scheduled = Some(DeletionInfo::Scheduled {
                after: far_future(),
            });
            db.set_account_deletion(&acct.id, scheduled.clone())
                .await
                .unwrap();
            assert_eq!(db.cancel_account_deletion(&acct.id).await.unwrap(), None);
            assert_eq!(db.fetch_account(&acct.id).await.unwrap().deletion, scheduled);

            db.set_account_deletion(&acct.id, Some(DeletionInfo::Deleted))
                .await
                .unwrap();
            assert_eq!(db.cancel_account_deletion(&acct.id).await.unwrap(), None);
            assert_eq!(
                db.fetch_account(&acct.id).await.unwrap().deletion,
                Some(DeletionInfo::Deleted)
            );
        });
    }

    #[tokio::test]
    async fn deletion_race() {
        database_test!(|db| async move {
            // Racing claims: exactly one wins
            let acct = request_deletion(
                &db,
                account("01ACCOUNTDELRACE0000000000"),
                "race-token",
                far_future(),
            )
            .await;
            let claims = (0..5).map(|_| db.claim_account_deletion("race-token"));
            let results = futures::future::join_all(claims).await;
            assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
            for result in results.into_iter().filter(|result| result.is_err()) {
                assert_invalid_token(result, "a losing claim");
            }
            assert!(matches!(
                db.fetch_account(&acct.id).await.unwrap().deletion,
                Some(DeletionInfo::Scheduled { .. })
            ));

            // A claim racing a cancel: exactly one of them takes effect
            let other = request_deletion(
                &db,
                account("01ACCOUNTDELRACE2000000000"),
                "race-token-2",
                far_future(),
            )
            .await;
            let (claim, cancel) = futures::join!(
                db.claim_account_deletion("race-token-2"),
                db.cancel_account_deletion(&other.id)
            );
            let cancel = cancel.unwrap();
            let fetched = db.fetch_account(&other.id).await.unwrap();
            match claim {
                Ok(_) => {
                    assert_eq!(cancel, None, "both the claim and the cancel won");
                    assert!(matches!(
                        fetched.deletion,
                        Some(DeletionInfo::Scheduled { .. })
                    ));
                    assert!(fetched.disabled);
                }
                Err(error) => {
                    assert!(matches!(error.error_type, ErrorType::InvalidToken));
                    assert_eq!(cancel, waiting("race-token-2", far_future()));
                    assert_eq!(fetched.deletion, None);
                    assert!(!fetched.disabled);
                }
            }
        });
    }

    #[tokio::test]
    async fn deletion_stale_save() {
        database_test!(|db| async move {
            let acct = account("01ACCOUNTDELSTALE000000000");
            db.save_account(&acct).await.unwrap();

            // A copy taken before the deletion was requested and claimed
            let mut stale = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(stale.deletion, None);
            assert!(!stale.disabled);

            db.set_account_deletion(&acct.id, waiting("stale-token", far_future()))
                .await
                .unwrap();
            let claimed = db.claim_account_deletion("stale-token").await.unwrap();

            stale.password = "hash-changed".to_string();
            db.save_account(&stale).await.unwrap();

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(
                fetched.deletion, claimed.deletion,
                "a stale save must not clear a scheduled deletion"
            );
            assert_eq!(
                fetched.password, "hash-changed",
                "the save still writes every other field"
            );
            // `disabled` is NOT protected: the stale save wrote it back
            assert!(!fetched.disabled);
            assert_eq!(
                db.fetch_accounts_due_for_deletion().await.unwrap().len(),
                1,
                "the purge still finds the account"
            );

            // A save never writes a deletion of its own either
            stale.deletion = Some(DeletionInfo::Deleted);
            db.save_account(&stale).await.unwrap();
            assert_eq!(
                db.fetch_account(&acct.id).await.unwrap().deletion,
                claimed.deletion
            );

            // Nor does an insert
            let mut fresh = account("01ACCOUNTDELINSERT00000000");
            fresh.deletion = waiting("insert-token", far_future());
            db.save_account(&fresh).await.unwrap();
            assert_eq!(
                db.fetch_account(&fresh.id).await.unwrap().deletion,
                None,
                "an insert must not store a deletion"
            );
        });
    }

    #[tokio::test]
    async fn deletion_set() {
        database_test!(|db| async move {
            let acct = account("01ACCOUNTDELSET00000000000");
            db.save_account(&acct).await.unwrap();

            let scheduled = Some(DeletionInfo::Scheduled {
                after: far_future(),
            });
            db.set_account_deletion(&acct.id, scheduled.clone())
                .await
                .unwrap();
            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.deletion, scheduled);
            assert_eq!(fetched.password, acct.password, "nothing else changes");

            db.set_account_deletion(&acct.id, None).await.unwrap();
            assert_eq!(db.fetch_account(&acct.id).await.unwrap().deletion, None);

            // MongoDB: `None` removes the key, it does not store a null
            #[cfg(feature = "mongodb")]
            {
                if let crate::Database::MongoDb(mongo) = &db {
                    let raw = mongo
                        .col::<bson::Document>("accounts")
                        .find_one(bson::doc! { "_id": &acct.id })
                        .await
                        .unwrap()
                        .expect("account exists");
                    assert!(raw.get("deletion").is_none(), "deletion key must be absent");
                }
            }

            let missing = db
                .set_account_deletion("01ACCOUNTMISSING0000000000", None)
                .await
                .expect_err("a missing account must fail");
            assert!(
                matches!(missing.error_type, ErrorType::UnknownUser),
                "expected UnknownUser, got {:?}",
                missing.error_type
            );
        });
    }

    /// The pending state a deletion request stores
    fn pending(token: &str) -> DeletionInfo {
        DeletionInfo::WaitingForVerification {
            token: token.to_string(),
            expiry: far_future(),
        }
    }

    fn assert_invalid_operation(result: revolt_result::Result<()>, why: &str) {
        let error = result.expect_err(why);
        assert!(
            matches!(error.error_type, ErrorType::InvalidOperation),
            "{why}: expected InvalidOperation, got {:?}",
            error.error_type
        );
    }

    /// Store `deletion` on a fresh account, then show a request is refused
    /// and leaves it as it was
    async fn assert_request_refused(db: &crate::Database, id: &str, deletion: DeletionInfo) {
        db.save_account(&account(id)).await.unwrap();
        db.set_account_deletion(id, Some(deletion.clone()))
            .await
            .unwrap();

        assert_invalid_operation(
            db.request_account_deletion(id, pending("refused-token"))
                .await,
            &format!("{id}: a request over {deletion:?} must be refused"),
        );

        let fetched = db.fetch_account(id).await.unwrap();
        assert_eq!(
            fetched.deletion,
            Some(deletion),
            "{id}: a refused request changes nothing"
        );
        assert!(!fetched.disabled);
        assert_invalid_token(
            db.fetch_account_with_deletion_token("refused-token").await,
            "a refused request must not store its token",
        );
    }

    #[tokio::test]
    async fn deletion_request_stores() {
        database_test!(|db| async move {
            let acct = account("01ACCOUNTDELREQUEST0000000");
            db.save_account(&acct).await.unwrap();

            db.request_account_deletion(&acct.id, pending("request-token"))
                .await
                .unwrap();

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.deletion, Some(pending("request-token")));
            assert!(!fetched.disabled, "a request does not disable");
            assert_eq!(fetched.password, acct.password, "nothing else changes");
            assert_eq!(
                db.fetch_account_with_deletion_token("request-token")
                    .await
                    .unwrap()
                    .id,
                acct.id
            );

            // A missing account is refused, never a silent no-op
            assert_invalid_operation(
                db.request_account_deletion("01ACCOUNTMISSING0000000000", pending("missing-token"))
                    .await,
                "a missing account must be refused",
            );
        });
    }

    #[tokio::test]
    async fn deletion_request_replaces_pending() {
        database_test!(|db| async move {
            let acct = request_deletion(
                &db,
                account("01ACCOUNTDELREQREPLACE0000"),
                "first-token",
                far_future(),
            )
            .await;

            db.request_account_deletion(&acct.id, pending("second-token"))
                .await
                .unwrap();
            assert_eq!(
                db.fetch_account(&acct.id).await.unwrap().deletion,
                Some(pending("second-token"))
            );
            assert_invalid_token(
                db.claim_account_deletion("first-token").await,
                "a replaced token must be refused",
            );

            // An expired pending request is replaced the same way
            let expired = Timestamp::parse("2000-01-01T00:00:00.000Z").expect("valid timestamp");
            db.set_account_deletion(&acct.id, waiting("expired-token", expired))
                .await
                .unwrap();
            db.request_account_deletion(&acct.id, pending("third-token"))
                .await
                .unwrap();

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.deletion, Some(pending("third-token")));
            assert!(!fetched.disabled);
        });
    }

    #[tokio::test]
    async fn deletion_request_refuses_scheduled() {
        database_test!(|db| async move {
            assert_request_refused(
                &db,
                "01ACCOUNTDELREQSCHEDULED00",
                DeletionInfo::Scheduled {
                    after: far_future(),
                },
            )
            .await;
        });
    }

    #[tokio::test]
    async fn deletion_request_refuses_deleted() {
        database_test!(|db| async move {
            assert_request_refused(&db, "01ACCOUNTDELREQDELETED0000", DeletionInfo::Deleted).await;
        });
    }

    #[tokio::test]
    async fn deletion_request_refuses_disabled() {
        database_test!(|db| async move {
            let mut acct = account("01ACCOUNTDELREQDISABLED000");
            acct.disabled = true;
            db.save_account(&acct).await.unwrap();
            assert!(
                db.fetch_account(&acct.id).await.unwrap().disabled,
                "the control: the account is stored disabled"
            );

            assert_invalid_operation(
                db.request_account_deletion(&acct.id, pending("disabled-token"))
                    .await,
                "a disabled account with no deletion must be refused",
            );
            assert_eq!(db.fetch_account(&acct.id).await.unwrap().deletion, None);

            // Disabled with a pending deletion: still refused, still unchanged
            db.set_account_deletion(&acct.id, waiting("old-token", far_future()))
                .await
                .unwrap();
            assert_invalid_operation(
                db.request_account_deletion(&acct.id, pending("disabled-token"))
                    .await,
                "a disabled account with a pending deletion must be refused",
            );

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.deletion, waiting("old-token", far_future()));
            assert!(fetched.disabled);
        });
    }

    /// Wave-2 audit MINOR 1: a request landing after a confirm's claim must
    /// not turn Scheduled back into a pending deletion on a disabled
    /// account, which could then be neither confirmed nor purged
    #[tokio::test]
    async fn deletion_request_after_claim() {
        database_test!(|db| async move {
            let acct = request_deletion(
                &db,
                account("01ACCOUNTDELREQCLAIM000000"),
                "claim-token",
                far_future(),
            )
            .await;
            let claimed = db.claim_account_deletion("claim-token").await.unwrap();

            assert_invalid_operation(
                db.request_account_deletion(&acct.id, pending("late-token"))
                    .await,
                "a request after a claim must be refused",
            );

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert!(
                matches!(fetched.deletion, Some(DeletionInfo::Scheduled { .. })),
                "the account must stay Scheduled, got {:?}",
                fetched.deletion
            );
            assert_eq!(fetched.deletion, claimed.deletion);
            assert!(fetched.disabled, "the account must stay disabled");
            assert_invalid_token(
                db.fetch_account_with_deletion_token("late-token").await,
                "the refused request must not store its token",
            );

            // The purge still finds it
            let due = db.fetch_accounts_due_for_deletion().await.unwrap();
            assert_eq!(
                due.iter().map(|due| due.id.as_str()).collect::<Vec<_>>(),
                vec![acct.id.as_str()]
            );

            // A request racing a claim: exactly one takes effect, and the
            // account is never left pending and disabled at once
            let other = request_deletion(
                &db,
                account("01ACCOUNTDELREQCLAIM200000"),
                "race-token",
                far_future(),
            )
            .await;
            let (claim, request) = futures::join!(
                db.claim_account_deletion("race-token"),
                db.request_account_deletion(&other.id, pending("racing-token"))
            );
            let fetched = db.fetch_account(&other.id).await.unwrap();
            match claim {
                Ok(_) => {
                    assert_invalid_operation(request, "both the claim and the request won");
                    assert!(matches!(
                        fetched.deletion,
                        Some(DeletionInfo::Scheduled { .. })
                    ));
                    assert!(fetched.disabled);
                }
                Err(error) => {
                    assert!(matches!(error.error_type, ErrorType::InvalidToken));
                    request.expect("the claim lost, so the request must have won");
                    assert_eq!(fetched.deletion, Some(pending("racing-token")));
                    assert!(!fetched.disabled);
                }
            }
        });
    }

    /// MongoDB only: whole-document saves stored `deletion: null` before
    /// `save_account` stopped writing it, and such an account must still be
    /// able to ask. The reference driver has no raw document to hold a null.
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn deletion_request_over_null() {
        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };

            let acct = account("01ACCOUNTDELREQNULL0000000");
            db.save_account(&acct).await.unwrap();

            let accounts = mongo.col::<bson::Document>("accounts");
            accounts
                .update_one(
                    bson::doc! { "_id": &acct.id },
                    bson::doc! { "$set": { "deletion": bson::Bson::Null } },
                )
                .await
                .unwrap();

            // Prove the control: the field is stored as an explicit null
            let raw = accounts
                .find_one(bson::doc! { "_id": &acct.id })
                .await
                .unwrap()
                .expect("account exists");
            assert_eq!(raw.get("deletion"), Some(&bson::Bson::Null));

            db.request_account_deletion(&acct.id, pending("null-token"))
                .await
                .unwrap();
            assert_eq!(
                db.fetch_account(&acct.id).await.unwrap().deletion,
                Some(pending("null-token"))
            );
        });
    }

    /// Amendment 9: a purged account must not keep its OAuth ids, so the
    /// unlink removes both and leaves every other field as it was
    #[tokio::test]
    async fn oauth_unlink() {
        database_test!(|db| async move {
            let mut acct = account("01ACCOUNTOAUTHUNLINK000000");
            acct.google_id = Some("google-sub-unlink".to_string());
            acct.apple_id = Some("apple-sub-unlink".to_string());
            acct.password_reset = Some(PasswordReset {
                token: "reset-token".to_string(),
                expiry: far_future(),
            });
            db.save_account(&acct).await.unwrap();
            let scheduled = Some(DeletionInfo::Scheduled {
                after: far_future(),
            });
            db.set_account_deletion(&acct.id, scheduled.clone())
                .await
                .unwrap();
            let lockout = db.bump_lockout_count(&acct.id).await.unwrap().lockout;

            // The control: both lookups find the account before the unlink
            assert_eq!(
                db.fetch_account_by_google_id("google-sub-unlink")
                    .await
                    .unwrap()
                    .expect("the control: the Google id is stored")
                    .id,
                acct.id
            );
            assert_eq!(
                db.fetch_account_by_apple_id("apple-sub-unlink")
                    .await
                    .unwrap()
                    .expect("the control: the Apple id is stored")
                    .id,
                acct.id
            );

            db.unlink_account_oauth(&acct.id).await.unwrap();

            assert!(db
                .fetch_account_by_google_id("google-sub-unlink")
                .await
                .unwrap()
                .is_none());
            assert!(db
                .fetch_account_by_apple_id("apple-sub-unlink")
                .await
                .unwrap()
                .is_none());

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.google_id, None);
            assert_eq!(fetched.apple_id, None);

            // Nothing else changes
            assert_eq!(fetched.email, acct.email);
            assert_eq!(fetched.email_normalised, acct.email_normalised);
            assert_eq!(fetched.password, acct.password);
            assert_eq!(fetched.disabled, acct.disabled);
            assert_eq!(fetched.verification, acct.verification);
            assert_eq!(fetched.password_reset, acct.password_reset);
            assert_eq!(fetched.mfa, acct.mfa);
            assert_eq!(fetched.deletion, scheduled);
            assert_eq!(fetched.lockout, lockout);

            // MongoDB: both keys are removed, not stored as nulls
            #[cfg(feature = "mongodb")]
            {
                if let crate::Database::MongoDb(mongo) = &db {
                    let raw = mongo
                        .col::<bson::Document>("accounts")
                        .find_one(bson::doc! { "_id": &acct.id })
                        .await
                        .unwrap()
                        .expect("account exists");
                    assert!(
                        raw.get("google_id").is_none(),
                        "google_id key must be absent"
                    );
                    assert!(raw.get("apple_id").is_none(), "apple_id key must be absent");
                }
            }
        });
    }

    /// Only one id linked: the unlink still clears it
    #[tokio::test]
    async fn oauth_unlink_one_id() {
        database_test!(|db| async move {
            let mut acct = account("01ACCOUNTOAUTHUNLINKONE000");
            acct.apple_id = Some("apple-sub-only".to_string());
            db.save_account(&acct).await.unwrap();

            db.unlink_account_oauth(&acct.id).await.unwrap();

            assert!(db
                .fetch_account_by_apple_id("apple-sub-only")
                .await
                .unwrap()
                .is_none());
            assert_eq!(db.fetch_account(&acct.id).await.unwrap().apple_id, None);
        });
    }

    /// An account with no ids (and a second unlink, as a retried purge
    /// runs) is `Ok` and changes nothing
    #[tokio::test]
    async fn oauth_unlink_none() {
        database_test!(|db| async move {
            let acct = account("01ACCOUNTOAUTHUNLINKNONE00");
            db.save_account(&acct).await.unwrap();

            db.unlink_account_oauth(&acct.id).await.unwrap();
            db.unlink_account_oauth(&acct.id).await.unwrap();

            let fetched = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(fetched.google_id, None);
            assert_eq!(fetched.apple_id, None);
            assert_eq!(fetched.email, acct.email);
            assert_eq!(fetched.password, acct.password);
        });
    }

    #[tokio::test]
    async fn oauth_unlink_missing() {
        database_test!(|db| async move {
            let missing = db
                .unlink_account_oauth("01ACCOUNTMISSING0000000000")
                .await
                .expect_err("a missing account must fail");
            assert!(
                matches!(missing.error_type, ErrorType::UnknownUser),
                "expected UnknownUser, got {:?}",
                missing.error_type
            );
        });
    }

    /// Fails if: the first-email write does not store both fields and clear
    /// the flag, touches anything else, or applies a second time.
    #[tokio::test]
    async fn first_email_applies_once() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");

            let acct = no_email_account("01ACCOUNTFIRSTEMAILONCE000");
            db.save_account(&acct).await.unwrap();

            assert!(db
                .set_account_email_if_absent(&acct.id, "Fi.rst@example.test", "first@example.test")
                .await
                .unwrap());

            let stored = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(
                stored,
                Account {
                    email: "Fi.rst@example.test".to_string(),
                    email_normalised: "first@example.test".to_string(),
                    email_absent: false,
                    ..acct.clone()
                },
                "only the two email fields and the flag change"
            );

            // The account has an email now, so the write is spent
            assert!(!db
                .set_account_email_if_absent(&acct.id, "second@example.test", "second@example.test")
                .await
                .unwrap());
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), stored);
        });
    }

    /// Fails if: an address another account holds, in either field or in
    /// another letter case, can be written; or a refusal changes anything.
    #[tokio::test]
    async fn first_email_is_refused_when_another_account_holds_it() {
        database_test!(|db| async move {
            // On MongoDB the unique indexes are what settle a race
            db.migrate_database().await.expect("schema");

            let holder = Account {
                email: "Ta.ken@example.test".to_string(),
                email_normalised: "taken@example.test".to_string(),
                ..account("01ACCOUNTFIRSTEMAILHOLDER0")
            };
            db.save_account(&holder).await.unwrap();

            let acct = no_email_account("01ACCOUNTFIRSTEMAILDUP0000");
            db.save_account(&acct).await.unwrap();

            for (email, email_normalised) in [
                // The same normalised address behind another spelling
                ("taken+alias@example.test", "taken@example.test"),
                ("T.aken@example.test", "TAKEN@EXAMPLE.TEST"),
                // The same typed address
                ("Ta.ken@example.test", "other@example.test"),
                ("ta.KEN@example.test", "other@example.test"),
            ] {
                assert!(
                    !db.set_account_email_if_absent(&acct.id, email, email_normalised)
                        .await
                        .unwrap(),
                    "{email} / {email_normalised}"
                );
                assert_eq!(
                    db.fetch_account(&acct.id).await.unwrap(),
                    acct,
                    "{email} / {email_normalised}: a refusal changes nothing"
                );
            }
            assert_eq!(db.fetch_account(&holder.id).await.unwrap(), holder);

            // The control: an address nobody holds is written
            assert!(db
                .set_account_email_if_absent(&acct.id, "free@example.test", "free@example.test")
                .await
                .unwrap());
            assert!(!db.fetch_account(&acct.id).await.unwrap().email_absent);
        });
    }

    /// Fails if: a save stores a second account under an address another
    /// account holds, in either field or in another letter case (the
    /// reference driver without its check, or MongoDB without its unique
    /// indexes); or the refused save changes the holder or an account that
    /// tried to move onto the address.
    #[tokio::test]
    async fn save_refuses_an_address_another_account_holds() {
        database_test!(|db| async move {
            // On MongoDB the unique indexes are what refuse
            db.migrate_database().await.expect("schema");

            let holder = Account {
                email: "Ta.ken@example.test".to_string(),
                email_normalised: "taken@example.test".to_string(),
                ..account("01ACCOUNTSAVEDUPHOLDER0000")
            };
            db.save_account(&holder).await.unwrap();

            for (row, (email, email_normalised)) in [
                // The same address in both fields
                ("Ta.ken@example.test", "taken@example.test"),
                // The same normalised address behind another spelling
                ("taken+alias@example.test", "taken@example.test"),
                ("T.aken@example.test", "TAKEN@EXAMPLE.TEST"),
                // The same typed address, in the same and in another case
                ("Ta.ken@example.test", "other@example.test"),
                ("ta.KEN@example.test", "other@example.test"),
            ]
            .into_iter()
            .enumerate()
            {
                let id = format!("01ACCOUNTSAVEDUPSECOND000{row}");
                let second = Account {
                    email: email.to_string(),
                    email_normalised: email_normalised.to_string(),
                    ..account(&id)
                };

                let error = db
                    .save_account(&second)
                    .await
                    .expect_err("a second account under one address");
                assert!(
                    matches!(error.error_type, ErrorType::DatabaseError { .. }),
                    "{email} / {email_normalised}: {:?}",
                    error.error_type
                );
                assert!(
                    db.fetch_account(&id).await.is_err(),
                    "{email} / {email_normalised}: the refused account is stored"
                );
            }

            // An account that exists cannot be moved onto the address either,
            // and keeps what it had
            let mover = account("01ACCOUNTSAVEDUPMOVER00000");
            db.save_account(&mover).await.unwrap();
            let mut moved = mover.clone();
            moved.email = "TA.KEN@example.test".to_string();
            moved.password = "hash-changed".to_string();
            db.save_account(&moved)
                .await
                .expect_err("a move onto a held address");
            assert_eq!(db.fetch_account(&mover.id).await.unwrap(), mover);

            assert_eq!(db.fetch_account(&holder.id).await.unwrap(), holder);
            assert_eq!(
                db.fetch_account_by_normalised_email("taken@example.test")
                    .await
                    .unwrap()
                    .map(|found| found.id),
                Some(holder.id.clone())
            );
        });
    }

    /// Fails if: the duplicate check refuses an account its own address
    /// when it is saved again, refuses two accounts with no email (each has
    /// its own stand-in), or refuses a stale no-email copy whose address
    /// fields are not written anyway.
    #[tokio::test]
    async fn save_accepts_a_resave_and_accounts_with_no_email() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");

            let mut acct = Account {
                email: "Re.Save@example.test".to_string(),
                email_normalised: "resave@example.test".to_string(),
                ..account("01ACCOUNTSAVEDUPRESAVE0000")
            };
            db.save_account(&acct).await.unwrap();

            // Unchanged, then with another field changed, then with its own
            // address in another letter case
            db.save_account(&acct).await.unwrap();
            acct.password = "hash-changed".to_string();
            db.save_account(&acct).await.unwrap();
            acct.email = "RE.SAVE@example.test".to_string();
            db.save_account(&acct).await.unwrap();
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), acct);

            let first = no_email_account("01ACCOUNTSAVEDUPNOEMAIL001");
            let second = no_email_account("01ACCOUNTSAVEDUPNOEMAIL002");
            assert_ne!(first.email, second.email, "the control: two stand-ins");
            db.save_account(&first).await.unwrap();
            db.save_account(&second).await.unwrap();
            assert_eq!(db.fetch_account(&first.id).await.unwrap(), first);
            assert_eq!(db.fetch_account(&second.id).await.unwrap(), second);

            // A no-email copy that carries a held address in its fields: the
            // fields of a stored row are not written, so nothing clashes
            let mut stale = second.clone();
            stale.email = acct.email.clone();
            stale.email_normalised = acct.email_normalised.clone();
            stale.disabled = true;
            db.save_account(&stale).await.unwrap();
            assert_eq!(
                db.fetch_account(&second.id).await.unwrap(),
                Account {
                    disabled: true,
                    ..second.clone()
                }
            );
        });
    }

    /// Fails if: the write applies to an account that already has an email,
    /// to a deleted one, or reports success for an account that is not there.
    #[tokio::test]
    async fn first_email_is_refused_unless_the_account_has_none() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");

            let with_email = account("01ACCOUNTFIRSTEMAILHASONE0");
            db.save_account(&with_email).await.unwrap();

            let deleted = no_email_account("01ACCOUNTFIRSTEMAILDELETED");
            db.save_account(&deleted).await.unwrap();
            db.set_account_deletion(&deleted.id, Some(DeletionInfo::Deleted))
                .await
                .unwrap();
            let deleted = db.fetch_account(&deleted.id).await.unwrap();

            for acct in [&with_email, &deleted] {
                let applied = db
                    .set_account_email_if_absent(&acct.id, "new@example.test", "new@example.test")
                    .await
                    .unwrap();
                assert!(!applied, "{}", acct.id);
                assert_eq!(&db.fetch_account(&acct.id).await.unwrap(), acct);
            }

            assert!(!db
                .set_account_email_if_absent(
                    "01ACCOUNTMISSING0000000000",
                    "new@example.test",
                    "new@example.test"
                )
                .await
                .unwrap());
            assert!(db
                .fetch_account_by_normalised_email("new@example.test")
                .await
                .unwrap()
                .is_none());

            // The control: the same address goes to an account with none
            let absent = no_email_account("01ACCOUNTFIRSTEMAILABSENT0");
            db.save_account(&absent).await.unwrap();
            assert!(db
                .set_account_email_if_absent(&absent.id, "new@example.test", "new@example.test")
                .await
                .unwrap());
        });
    }

    /// Fails if: the sign-up rollback leaves the row, removes another
    /// account, or removes an account that has a password.
    #[tokio::test]
    async fn signup_rollback_removes_only_the_passkey_signup_row() {
        database_test!(|db| async move {
            let fresh = no_email_account("01ACCOUNTROLLBACKFRESH0000");
            let other = no_email_account("01ACCOUNTROLLBACKOTHER0000");
            let with_password = account("01ACCOUNTROLLBACKPASSWORD0");
            for acct in [&fresh, &other, &with_password] {
                db.save_account(acct).await.unwrap();
            }

            assert!(db.rollback_signup_account(&fresh.id).await.unwrap());
            let gone = db
                .fetch_account(&fresh.id)
                .await
                .expect_err("the row must be gone");
            assert!(
                matches!(gone.error_type, ErrorType::UnknownUser),
                "expected UnknownUser, got {:?}",
                gone.error_type
            );
            assert!(db
                .fetch_account_by_normalised_email(&fresh.email_normalised)
                .await
                .unwrap()
                .is_none());

            // Again, and for an id that never existed: nothing to remove
            assert!(!db.rollback_signup_account(&fresh.id).await.unwrap());
            assert!(!db
                .rollback_signup_account("01ACCOUNTMISSING0000000000")
                .await
                .unwrap());

            // An account with a password is never a sign-up to roll back
            assert!(!db.rollback_signup_account(&with_password.id).await.unwrap());
            assert_eq!(
                db.fetch_account(&with_password.id).await.unwrap(),
                with_password
            );
            assert_eq!(db.fetch_account(&other.id).await.unwrap(), other);
        });
    }

    /// Fails if: the guest upgrade does not store the address, the password
    /// and both cleared flags in one write, leaves the account unverified,
    /// touches anything else, or applies a second time.
    #[tokio::test]
    async fn guest_upgrade_applies_once() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");

            let acct = no_email_account("01ACCOUNTGUESTUPGRADEONCE0");
            db.save_account(&acct).await.unwrap();

            assert!(db
                .upgrade_guest_account(
                    &acct.id,
                    "Gu.est@example.test",
                    "guest@example.test",
                    "hash-new",
                )
                .await
                .unwrap());

            let stored = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(
                stored,
                Account {
                    email: "Gu.est@example.test".to_string(),
                    email_normalised: "guest@example.test".to_string(),
                    email_absent: false,
                    password: "hash-new".to_string(),
                    password_absent: false,
                    ..acct.clone()
                },
                "only the address, the password and the two flags change"
            );
            assert_eq!(stored.real_email(), Some("Gu.est@example.test"));
            assert!(stored.has_confirmed_email());
            assert!(stored.can_sign_in_without_passkey());
            assert_eq!(
                db.fetch_account_by_normalised_email("guest@example.test")
                    .await
                    .unwrap()
                    .map(|found| found.id),
                Some(acct.id.clone())
            );

            // The account has an email and a password now, so the write is
            // spent
            assert!(!db
                .upgrade_guest_account(
                    &acct.id,
                    "second@example.test",
                    "second@example.test",
                    "hash-second",
                )
                .await
                .unwrap());
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), stored);

            // The write itself is what leaves the address verified
            let unverified = Account {
                verification: EmailVerification::Pending {
                    token: "guest-upgrade-pending".to_string(),
                    expiry: far_future(),
                },
                ..no_email_account("01ACCOUNTGUESTUPGRADEPEND0")
            };
            db.save_account(&unverified).await.unwrap();
            assert!(db
                .upgrade_guest_account(
                    &unverified.id,
                    "pending@example.test",
                    "pending@example.test",
                    "hash-new",
                )
                .await
                .unwrap());
            assert_eq!(
                db.fetch_account(&unverified.id).await.unwrap().verification,
                EmailVerification::Verified
            );
        });
    }

    /// Fails if: the guest upgrade applies to an account that already has
    /// an email or a password, to a disabled one, to one with a deletion in
    /// any state, or reports success for an account that is not there; or
    /// a refusal changes anything.
    #[tokio::test]
    async fn guest_upgrade_is_refused_unless_the_account_has_neither_email_nor_password() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");

            let with_email = Account {
                password_absent: true,
                ..account("01ACCOUNTGUESTUPHASEMAIL00")
            };
            let with_password = Account {
                password_absent: false,
                ..no_email_account("01ACCOUNTGUESTUPHASPASS000")
            };
            let disabled = Account {
                disabled: true,
                ..no_email_account("01ACCOUNTGUESTUPDISABLED00")
            };

            let mut refused = Vec::new();
            for acct in [with_email, with_password, disabled] {
                db.save_account(&acct).await.unwrap();
                refused.push(db.fetch_account(&acct.id).await.unwrap());
            }

            for (row, deletion) in [
                pending("guest-upgrade-deletion"),
                DeletionInfo::Scheduled {
                    after: far_future(),
                },
                DeletionInfo::Deleted,
            ]
            .into_iter()
            .enumerate()
            {
                let acct = no_email_account(&format!("01ACCOUNTGUESTUPDELETION0{row}"));
                db.save_account(&acct).await.unwrap();
                db.set_account_deletion(&acct.id, Some(deletion.clone()))
                    .await
                    .unwrap();

                let stored = db.fetch_account(&acct.id).await.unwrap();
                assert_eq!(stored.deletion, Some(deletion), "the control: it is stored");
                refused.push(stored);
            }

            for acct in &refused {
                let applied = db
                    .upgrade_guest_account(
                        &acct.id,
                        "new@example.test",
                        "new@example.test",
                        "hash-new",
                    )
                    .await
                    .unwrap();
                assert!(!applied, "{}", acct.id);
                assert_eq!(
                    &db.fetch_account(&acct.id).await.unwrap(),
                    acct,
                    "{}: a refusal changes nothing",
                    acct.id
                );
            }

            assert!(!db
                .upgrade_guest_account(
                    "01ACCOUNTMISSING0000000000",
                    "new@example.test",
                    "new@example.test",
                    "hash-new",
                )
                .await
                .unwrap());
            assert!(db
                .fetch_account_by_normalised_email("new@example.test")
                .await
                .unwrap()
                .is_none());

            // The control: the same address goes to an account with neither
            let bare = no_email_account("01ACCOUNTGUESTUPBARE000000");
            db.save_account(&bare).await.unwrap();
            assert!(db
                .upgrade_guest_account(
                    &bare.id,
                    "new@example.test",
                    "new@example.test",
                    "hash-new",
                )
                .await
                .unwrap());
        });
    }

    /// Fails if: the guest upgrade writes an address another account holds,
    /// in either field or in another letter case; answers that with an
    /// error instead of `Ok(false)`; or a refusal changes anything.
    #[tokio::test]
    async fn guest_upgrade_is_refused_when_another_account_holds_the_address() {
        database_test!(|db| async move {
            // On MongoDB the unique indexes are what settle a race
            db.migrate_database().await.expect("schema");

            let holder = Account {
                email: "Ta.ken@example.test".to_string(),
                email_normalised: "taken@example.test".to_string(),
                ..account("01ACCOUNTGUESTUPHOLDER0000")
            };
            db.save_account(&holder).await.unwrap();

            let acct = no_email_account("01ACCOUNTGUESTUPDUP0000000");
            db.save_account(&acct).await.unwrap();

            for (email, email_normalised) in [
                // The same address in both fields
                ("Ta.ken@example.test", "taken@example.test"),
                // The same normalised address behind another spelling
                ("taken+alias@example.test", "taken@example.test"),
                ("T.aken@example.test", "TAKEN@EXAMPLE.TEST"),
                // The same typed address, in the same and in another case
                ("Ta.ken@example.test", "other@example.test"),
                ("ta.KEN@example.test", "other@example.test"),
            ] {
                let applied = db
                    .upgrade_guest_account(&acct.id, email, email_normalised, "hash-new")
                    .await
                    .expect("a taken address is a refusal, never an error");
                assert!(!applied, "{email} / {email_normalised}");
                assert_eq!(
                    db.fetch_account(&acct.id).await.unwrap(),
                    acct,
                    "{email} / {email_normalised}: a refusal changes nothing"
                );
            }
            assert_eq!(db.fetch_account(&holder.id).await.unwrap(), holder);

            // The control: an address nobody holds is written
            assert!(db
                .upgrade_guest_account(
                    &acct.id,
                    "free@example.test",
                    "free@example.test",
                    "hash-new",
                )
                .await
                .unwrap());
            assert!(!db.fetch_account(&acct.id).await.unwrap().email_absent);
        });
    }

    /// Fails if: two guest upgrades racing for one address both apply, or
    /// the loser gets an error instead of `Ok(false)`, or the loser's
    /// account is changed.
    #[tokio::test]
    async fn guest_upgrades_racing_for_one_address_give_it_to_one() {
        database_test!(|db| async move {
            db.migrate_database().await.expect("schema");

            let first = no_email_account("01ACCOUNTGUESTUPRACE000001");
            let second = no_email_account("01ACCOUNTGUESTUPRACE000002");
            db.save_account(&first).await.unwrap();
            db.save_account(&second).await.unwrap();

            let (a, b) = tokio::join!(
                db.upgrade_guest_account(
                    &first.id,
                    "Ra.ce@example.test",
                    "race@example.test",
                    "hash-first",
                ),
                db.upgrade_guest_account(
                    &second.id,
                    "ra.CE@example.test",
                    "race@example.test",
                    "hash-second",
                ),
            );
            let a = a.expect("losing the race is a refusal, never an error");
            let b = b.expect("losing the race is a refusal, never an error");
            assert!(a != b, "exactly one upgrade applies: {a} / {b}");

            let (winner, loser) = if a {
                (&first, &second)
            } else {
                (&second, &first)
            };
            assert!(!db.fetch_account(&winner.id).await.unwrap().email_absent);
            assert_eq!(&db.fetch_account(&loser.id).await.unwrap(), loser);
            assert_eq!(
                db.fetch_account_by_normalised_email("race@example.test")
                    .await
                    .unwrap()
                    .map(|found| found.id),
                Some(winner.id.clone())
            );
        });
    }

    /// Fails if: the guest account delete leaves the row, removes another
    /// account, or removes an account that has a password or an email.
    #[tokio::test]
    async fn guest_account_delete_removes_only_an_account_with_no_email_and_no_password() {
        database_test!(|db| async move {
            let guest = no_email_account("01ACCOUNTGUESTDELETE000000");
            let other = no_email_account("01ACCOUNTGUESTDELETEOTHER0");
            let with_both = account("01ACCOUNTGUESTDELETEBOTH00");
            let with_password = Account {
                password_absent: false,
                ..no_email_account("01ACCOUNTGUESTDELETEPASS00")
            };
            let with_email = Account {
                password_absent: true,
                ..account("01ACCOUNTGUESTDELETEEMAIL0")
            };
            for acct in [&guest, &other, &with_both, &with_password, &with_email] {
                db.save_account(acct).await.unwrap();
            }

            assert!(db.delete_guest_account(&guest.id).await.unwrap());
            let gone = db
                .fetch_account(&guest.id)
                .await
                .expect_err("the row must be gone");
            assert!(
                matches!(gone.error_type, ErrorType::UnknownUser),
                "expected UnknownUser, got {:?}",
                gone.error_type
            );

            // Again, and for an id that never existed: nothing to remove
            assert!(!db.delete_guest_account(&guest.id).await.unwrap());
            assert!(!db
                .delete_guest_account("01ACCOUNTMISSING0000000000")
                .await
                .unwrap());

            // An account with a password, an email or both is never a
            // guest's to remove
            for acct in [&with_both, &with_password, &with_email] {
                assert!(
                    !db.delete_guest_account(&acct.id).await.unwrap(),
                    "{}",
                    acct.id
                );
                assert_eq!(&db.fetch_account(&acct.id).await.unwrap(), acct);
            }
            assert_eq!(db.fetch_account(&other.id).await.unwrap(), other);

            // An upgraded guest's account is out of reach as well
            assert!(db
                .upgrade_guest_account(
                    &other.id,
                    "kept@example.test",
                    "kept@example.test",
                    "hash-new",
                )
                .await
                .unwrap());
            assert!(!db.delete_guest_account(&other.id).await.unwrap());
            assert!(db.fetch_account(&other.id).await.is_ok());
        });
    }

    /// MongoDB only: the stored document, for checks on its exact shape
    #[cfg(feature = "mongodb")]
    async fn raw_account(mongo: &crate::MongoDb, id: &str) -> bson::Document {
        mongo
            .col::<bson::Document>("accounts")
            .find_one(bson::doc! { "_id": id })
            .await
            .unwrap()
            .expect("account exists")
    }

    fn reset(token: &str, expiry: Timestamp) -> Option<PasswordReset> {
        Some(PasswordReset {
            token: token.to_string(),
            expiry,
        })
    }

    fn verification_pending(token: &str) -> EmailVerification {
        EmailVerification::Pending {
            token: token.to_string(),
            expiry: far_future(),
        }
    }

    fn verification_moving(token: &str, new_email: &str) -> EmailVerification {
        EmailVerification::Moving {
            new_email: new_email.to_string(),
            token: token.to_string(),
            expiry: far_future(),
        }
    }

    fn totp_pending(secret: &str) -> Totp {
        Totp::Pending {
            secret: secret.to_string(),
        }
    }

    fn totp_enabled(secret: &str) -> Totp {
        Totp::Enabled {
            secret: secret.to_string(),
        }
    }

    async fn stored_totp(db: &crate::Database, id: &str) -> Totp {
        db.fetch_account(id).await.unwrap().mfa.totp_token
    }

    /// Fails if: a password write applies when the stored hash is not the
    /// one the caller checked, so a request holding an older copy puts its
    /// hash over a newer one; or the write changes any other field.
    #[tokio::test]
    async fn password_replace_needs_the_stored_hash() {
        database_test!(|db| async move {
            let acct = account("01ACCOUNTPWREPLACE00000000");
            db.save_account(&acct).await.unwrap();

            assert!(db
                .replace_account_password(&acct.id, "hash-original", "hash-second")
                .await
                .unwrap());

            // A request that still holds the first hash
            assert!(!db
                .replace_account_password(&acct.id, "hash-original", "hash-stale")
                .await
                .unwrap());

            let stored = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(
                stored,
                Account {
                    password: "hash-second".to_string(),
                    ..acct.clone()
                },
                "the newer hash stays, and nothing else changes"
            );

            #[cfg(feature = "mongodb")]
            {
                if let crate::Database::MongoDb(mongo) = &db {
                    let raw = raw_account(mongo, &acct.id).await;
                    assert_eq!(
                        raw.get("password"),
                        Some(&bson::Bson::String("hash-second".to_string()))
                    );
                    assert_eq!(
                        raw.get("password_absent"),
                        Some(&bson::Bson::Boolean(false))
                    );
                }
            }

            // An account with no usable password is not replaced here, even
            // with the hash that is stored
            let absent = Account {
                password_absent: true,
                ..account("01ACCOUNTPWREPLACEABSENT0")
            };
            db.save_account(&absent).await.unwrap();
            assert!(!db
                .replace_account_password(&absent.id, "hash-original", "hash-new")
                .await
                .unwrap());
            assert_eq!(db.fetch_account(&absent.id).await.unwrap(), absent);
        });
    }

    /// Fails if: the first-password write applies to an account that has a
    /// password, applies a second time, or leaves the flag set.
    #[tokio::test]
    async fn first_password_applies_only_without_one() {
        database_test!(|db| async move {
            let absent = Account {
                password_absent: true,
                ..account("01ACCOUNTPWFIRST0000000000")
            };
            db.save_account(&absent).await.unwrap();

            assert!(db
                .set_first_account_password(&absent.id, "hash-first")
                .await
                .unwrap());
            let stored = db.fetch_account(&absent.id).await.unwrap();
            assert_eq!(
                stored,
                Account {
                    password: "hash-first".to_string(),
                    password_absent: false,
                    ..absent.clone()
                },
                "only the password and its flag change"
            );

            // The account has a password now, so the write is spent
            assert!(!db
                .set_first_account_password(&absent.id, "hash-again")
                .await
                .unwrap());
            assert_eq!(db.fetch_account(&absent.id).await.unwrap(), stored);

            // The control: an account that was created with a password
            let with_password = account("01ACCOUNTPWFIRSTHASONE0000");
            db.save_account(&with_password).await.unwrap();
            assert!(!db
                .set_first_account_password(&with_password.id, "hash-first")
                .await
                .unwrap());
            assert_eq!(
                db.fetch_account(&with_password.id).await.unwrap(),
                with_password
            );
        });
    }

    /// Fails if: a reset token works twice, a wrong token works, or the
    /// write leaves the reset or the no-password flag in place.
    #[tokio::test]
    async fn password_reset_token_is_spent_once() {
        database_test!(|db| async move {
            let now = Timestamp::now_utc();
            let acct = Account {
                password_absent: true,
                password_reset: reset("reset-token", far_future()),
                ..account("01ACCOUNTPWRESET0000000000")
            };
            db.save_account(&acct).await.unwrap();

            // A wrong token changes nothing while the right one is live
            assert!(!db
                .complete_password_reset(&acct.id, "other-token", "hash-wrong", now)
                .await
                .unwrap());
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), acct);

            assert!(db
                .complete_password_reset(&acct.id, "reset-token", "hash-reset", now)
                .await
                .unwrap());
            let stored = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(
                stored,
                Account {
                    password: "hash-reset".to_string(),
                    password_absent: false,
                    password_reset: None,
                    ..acct.clone()
                },
                "the password is set and the reset is gone"
            );

            // MongoDB: the cleared reset is a null, as `set_password_reset`
            // stores `None`
            #[cfg(feature = "mongodb")]
            {
                if let crate::Database::MongoDb(mongo) = &db {
                    let raw = raw_account(mongo, &acct.id).await;
                    assert_eq!(raw.get("password_reset"), Some(&bson::Bson::Null));
                }
            }

            // The token is spent
            assert!(!db
                .complete_password_reset(&acct.id, "reset-token", "hash-second", now)
                .await
                .unwrap());
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), stored);
        });
    }

    /// Fails if: a reset token works after its expiry. The reference
    /// driver's lookup by token does not look at the expiry; this write
    /// does, on both drivers.
    #[tokio::test]
    async fn password_reset_token_is_refused_after_its_expiry() {
        database_test!(|db| async move {
            let acct = Account {
                password_reset: reset("reset-token", far_future()),
                ..account("01ACCOUNTPWRESETEXPIRED000")
            };
            db.save_account(&acct).await.unwrap();

            // One second late
            let late = far_future() + Duration::seconds(1);
            assert!(!db
                .complete_password_reset(&acct.id, "reset-token", "hash-late", late)
                .await
                .unwrap());
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), acct);

            // The control: the same token at the expiry itself is in time
            assert!(db
                .complete_password_reset(&acct.id, "reset-token", "hash-reset", far_future())
                .await
                .unwrap());
            assert_eq!(
                db.fetch_account(&acct.id).await.unwrap().password,
                "hash-reset"
            );
        });
    }

    /// Fails if: requests in flight together with one reset token can both
    /// apply.
    #[tokio::test]
    async fn password_reset_race_spends_the_token_once() {
        database_test!(|db| async move {
            let acct = Account {
                password_reset: reset("race-token", far_future()),
                ..account("01ACCOUNTPWRESETRACE000000")
            };
            db.save_account(&acct).await.unwrap();

            // All five are in flight at once on one task
            let now = Timestamp::now_utc();
            let attempts = (0..5)
                .map(|_| db.complete_password_reset(&acct.id, "race-token", "hash-raced", now));
            let results = futures::future::join_all(attempts).await;

            let applied = results
                .iter()
                .filter(|result| matches!(result, Ok(true)))
                .count();
            assert_eq!(applied, 1, "a reset token may be spent once");
            assert!(results.iter().all(|result| result.is_ok()));

            let stored = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(stored.password, "hash-raced");
            assert_eq!(stored.password_reset, None);
        });
    }

    /// Fails if: a pending verification is not marked verified, the write
    /// applies to an account with nothing pending, or it changes any other
    /// field.
    #[tokio::test]
    async fn pending_verification_is_marked_verified_once() {
        database_test!(|db| async move {
            let acct = Account {
                verification: verification_pending("verify-token"),
                ..account("01ACCOUNTVERIFYPENDING0000")
            };
            db.save_account(&acct).await.unwrap();

            assert!(db.verify_account_email_if_pending(&acct.id).await.unwrap());
            let stored = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(
                stored,
                Account {
                    verification: EmailVerification::Verified,
                    ..acct.clone()
                },
                "only the verification changes"
            );

            // Nothing is pending any more
            assert!(!db.verify_account_email_if_pending(&acct.id).await.unwrap());
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), stored);

            // A move in progress keeps its token
            let moving = Account {
                verification: verification_moving("move-token", "new@example.test"),
                ..account("01ACCOUNTVERIFYPENDINGMOVE")
            };
            db.save_account(&moving).await.unwrap();
            assert!(!db
                .verify_account_email_if_pending(&moving.id)
                .await
                .unwrap());
            assert_eq!(db.fetch_account(&moving.id).await.unwrap(), moving);
        });
    }

    /// Fails if: a verification is confirmed with a token that is not the
    /// stored one, a token works twice, or the write changes any other
    /// field.
    #[tokio::test]
    async fn email_verification_token_is_spent_once() {
        database_test!(|db| async move {
            let acct = Account {
                verification: verification_pending("verify-token"),
                ..account("01ACCOUNTVERIFYTOKEN000000")
            };
            db.save_account(&acct).await.unwrap();

            assert!(!db
                .confirm_email_verification(&acct.id, "other-token")
                .await
                .unwrap());

            // A pending verification is not a move, whatever the token
            assert!(!db
                .confirm_email_move(
                    &acct.id,
                    "verify-token",
                    "new@example.test",
                    "new@example.test",
                )
                .await
                .unwrap());
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), acct);

            assert!(db
                .confirm_email_verification(&acct.id, "verify-token")
                .await
                .unwrap());
            let stored = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(
                stored,
                Account {
                    verification: EmailVerification::Verified,
                    ..acct.clone()
                },
                "only the verification changes"
            );

            // MongoDB: stored as a whole-document save stores `Verified`
            #[cfg(feature = "mongodb")]
            {
                if let crate::Database::MongoDb(mongo) = &db {
                    let raw = raw_account(mongo, &acct.id).await;
                    assert_eq!(
                        raw.get("verification"),
                        Some(&bson::Bson::Document(bson::doc! { "status": "Verified" }))
                    );
                }
            }

            // The token is spent
            assert!(!db
                .confirm_email_verification(&acct.id, "verify-token")
                .await
                .unwrap());
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), stored);
        });
    }

    /// Fails if: a move is confirmed with a token that is not the stored
    /// one, a token works twice, the new address is not stored in both
    /// fields, an address another account holds is written, or an account
    /// with no email is moved.
    #[tokio::test]
    async fn email_move_token_is_spent_once() {
        database_test!(|db| async move {
            // On MongoDB the unique indexes are what refuse a held address
            db.migrate_database().await.expect("schema");

            let acct = Account {
                verification: verification_moving("move-token", "Mo.ved@example.test"),
                ..account("01ACCOUNTMOVETOKEN00000000")
            };
            db.save_account(&acct).await.unwrap();

            assert!(!db
                .confirm_email_move(
                    &acct.id,
                    "other-token",
                    "Mo.ved@example.test",
                    "moved@example.test",
                )
                .await
                .unwrap());

            // A move is not a pending verification, whatever the token
            assert!(!db
                .confirm_email_verification(&acct.id, "move-token")
                .await
                .unwrap());
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), acct);

            assert!(db
                .confirm_email_move(
                    &acct.id,
                    "move-token",
                    "Mo.ved@example.test",
                    "moved@example.test",
                )
                .await
                .unwrap());
            let stored = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(
                stored,
                Account {
                    email: "Mo.ved@example.test".to_string(),
                    email_normalised: "moved@example.test".to_string(),
                    verification: EmailVerification::Verified,
                    ..acct.clone()
                },
                "the address and the verification change, and nothing else"
            );

            // The token is spent
            assert!(!db
                .confirm_email_move(
                    &acct.id,
                    "move-token",
                    "again@example.test",
                    "again@example.test",
                )
                .await
                .unwrap());
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), stored);

            // An address another account holds, in either field or in
            // another letter case: refused, and the move stays open
            let mover = Account {
                verification: verification_moving("held-token", "Mo.ved@example.test"),
                ..account("01ACCOUNTMOVETOKENHELD0000")
            };
            db.save_account(&mover).await.unwrap();
            for (email, email_normalised) in [
                ("Mo.ved@example.test", "other@example.test"),
                ("mo.VED@example.test", "other@example.test"),
                ("alias@example.test", "MOVED@example.test"),
            ] {
                assert!(
                    !db.confirm_email_move(&mover.id, "held-token", email, email_normalised)
                        .await
                        .unwrap(),
                    "{email} / {email_normalised}"
                );
                assert_eq!(
                    db.fetch_account(&mover.id).await.unwrap(),
                    mover,
                    "{email} / {email_normalised}: a refusal changes nothing"
                );
            }
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), stored);

            // The control: the same token moves to an address nobody holds
            assert!(db
                .confirm_email_move(
                    &mover.id,
                    "held-token",
                    "free@example.test",
                    "free@example.test",
                )
                .await
                .unwrap());

            // An account with no email never moves one
            let absent = Account {
                verification: verification_moving("absent-token", "new@example.test"),
                ..no_email_account("01ACCOUNTMOVETOKENNOEMAIL0")
            };
            db.save_account(&absent).await.unwrap();
            assert!(!db
                .confirm_email_move(
                    &absent.id,
                    "absent-token",
                    "new@example.test",
                    "new@example.test",
                )
                .await
                .unwrap());
            assert_eq!(db.fetch_account(&absent.id).await.unwrap(), absent);
        });
    }

    /// Fails if: the email write gives an account with no email an address
    /// in place of its stand-in, stores an address another account holds,
    /// reports a held address as anything but an error, or changes any
    /// other field.
    #[tokio::test]
    async fn email_write_needs_an_account_that_has_an_email() {
        database_test!(|db| async move {
            // On MongoDB the unique indexes are what refuse a held address
            db.migrate_database().await.expect("schema");

            let acct = account("01ACCOUNTSETEMAIL000000000");
            db.save_account(&acct).await.unwrap();

            assert!(db
                .set_account_email(&acct.id, "Ne.w@example.test", "new@example.test")
                .await
                .unwrap());
            assert_eq!(
                db.fetch_account(&acct.id).await.unwrap(),
                Account {
                    email: "Ne.w@example.test".to_string(),
                    email_normalised: "new@example.test".to_string(),
                    ..acct.clone()
                },
                "only the two email fields change"
            );

            // Its own address in another letter case is not a clash
            assert!(db
                .set_account_email(&acct.id, "NE.W@example.test", "new@example.test")
                .await
                .unwrap());
            let stored = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(stored.email, "NE.W@example.test");

            // An account with no email keeps its stand-in and its flag
            let absent = no_email_account("01ACCOUNTSETEMAILNOEMAIL00");
            db.save_account(&absent).await.unwrap();
            assert!(!db
                .set_account_email(&absent.id, "typed@example.test", "typed@example.test")
                .await
                .unwrap());
            assert_eq!(db.fetch_account(&absent.id).await.unwrap(), absent);

            // An address another account holds is an error, not `false`:
            // `false` is the answer for a row that cannot be written
            let mover = account("01ACCOUNTSETEMAILMOVER0000");
            db.save_account(&mover).await.unwrap();
            for (email, email_normalised) in [
                ("ne.w@example.test", "other@example.test"),
                ("alias@example.test", "NEW@example.test"),
            ] {
                let error = db
                    .set_account_email(&mover.id, email, email_normalised)
                    .await
                    .expect_err("a held address must be refused");
                assert!(
                    matches!(error.error_type, ErrorType::DatabaseError { .. }),
                    "{email} / {email_normalised}: {:?}",
                    error.error_type
                );
                assert_eq!(
                    db.fetch_account(&mover.id).await.unwrap(),
                    mover,
                    "{email} / {email_normalised}: a refusal changes nothing"
                );
            }
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), stored);
        });
    }

    /// Fails if: a TOTP setup can begin while TOTP is enabled (a request
    /// that read the account earlier turns it back to pending), TOTP is
    /// enabled from anything but the pending state with the same secret, a
    /// removal leaves it behind, or any of these changes another field.
    #[tokio::test]
    async fn totp_setup_follows_the_stored_state() {
        database_test!(|db| async move {
            let mut acct = account("01ACCOUNTTOTPSETUP00000000");
            acct.mfa.recovery_codes = vec!["aaaa".to_string()];
            db.save_account(&acct).await.unwrap();

            // Nothing is pending yet, so there is nothing to enable
            assert!(!db.enable_totp(&acct.id, "secret-one").await.unwrap());
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), acct);

            assert!(db.begin_totp_setup(&acct.id, "secret-one").await.unwrap());
            assert_eq!(
                stored_totp(&db, &acct.id).await,
                totp_pending("secret-one")
            );

            // A setup started again replaces the pending secret
            assert!(db.begin_totp_setup(&acct.id, "secret-two").await.unwrap());
            assert_eq!(
                stored_totp(&db, &acct.id).await,
                totp_pending("secret-two")
            );

            // The first secret is no longer the pending one
            assert!(!db.enable_totp(&acct.id, "secret-one").await.unwrap());
            assert_eq!(
                stored_totp(&db, &acct.id).await,
                totp_pending("secret-two")
            );

            assert!(db.enable_totp(&acct.id, "secret-two").await.unwrap());
            let mut enabled = acct.clone();
            enabled.mfa.totp_token = totp_enabled("secret-two");
            assert_eq!(
                db.fetch_account(&acct.id).await.unwrap(),
                enabled,
                "only the TOTP state changes"
            );

            // MongoDB: stored as a whole-document save stores it
            #[cfg(feature = "mongodb")]
            {
                if let crate::Database::MongoDb(mongo) = &db {
                    let raw = raw_account(mongo, &acct.id).await;
                    let mfa = raw.get_document("mfa").expect("mfa is a document");
                    assert_eq!(
                        mfa.get("totp_token"),
                        Some(&bson::Bson::Document(bson::doc! {
                            "status": "Enabled",
                            "secret": "secret-two"
                        }))
                    );
                }
            }

            // Enabled is not pending: the same call does not apply again
            assert!(!db.enable_totp(&acct.id, "secret-two").await.unwrap());

            // A setup begun by a request that read the account before TOTP
            // was enabled must not turn it back to pending
            assert!(!db.begin_totp_setup(&acct.id, "secret-three").await.unwrap());
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), enabled);

            assert!(db.disable_totp(&acct.id).await.unwrap());
            assert_eq!(
                db.fetch_account(&acct.id).await.unwrap(),
                acct,
                "TOTP is gone, and the recovery codes stay"
            );

            // MongoDB: a disabled TOTP is no key at all
            #[cfg(feature = "mongodb")]
            {
                if let crate::Database::MongoDb(mongo) = &db {
                    let raw = raw_account(mongo, &acct.id).await;
                    let mfa = raw.get_document("mfa").expect("mfa is a document");
                    assert!(
                        mfa.get("totp_token").is_none(),
                        "totp_token key must be absent"
                    );
                }
            }

            // Removing it again is fine, and a new setup can begin
            assert!(db.disable_totp(&acct.id).await.unwrap());
            assert!(db.begin_totp_setup(&acct.id, "secret-four").await.unwrap());
            assert_eq!(
                stored_totp(&db, &acct.id).await,
                totp_pending("secret-four")
            );

            // A pending setup can be removed as well
            assert!(db.disable_totp(&acct.id).await.unwrap());
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), acct);
        });
    }

    /// Fails if: the recovery code write changes the TOTP state or any
    /// other field, or an empty list is stored as anything but no codes.
    #[tokio::test]
    async fn recovery_codes_are_overwritten_alone() {
        database_test!(|db| async move {
            let mut acct = account("01ACCOUNTRECOVERYSET000000");
            acct.mfa.totp_token = totp_enabled("secret-one");
            acct.mfa.recovery_codes = vec!["aaaa".to_string()];
            db.save_account(&acct).await.unwrap();

            let codes = vec!["bbbb".to_string(), "cccc".to_string()];
            assert!(db.set_recovery_codes(&acct.id, &codes).await.unwrap());
            let mut expected = acct.clone();
            expected.mfa.recovery_codes = codes.clone();
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), expected);

            assert!(db.set_recovery_codes(&acct.id, &[]).await.unwrap());
            expected.mfa.recovery_codes = vec![];
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), expected);

            // MongoDB: an empty list is no key at all, as a whole-document
            // save stores it
            #[cfg(feature = "mongodb")]
            {
                if let crate::Database::MongoDb(mongo) = &db {
                    let raw = raw_account(mongo, &acct.id).await;
                    let mfa = raw.get_document("mfa").expect("mfa is a document");
                    assert!(
                        mfa.get("recovery_codes").is_none(),
                        "recovery_codes key must be absent"
                    );
                    assert!(mfa.get("totp_token").is_some(), "the TOTP state stays");
                }
            }
        });
    }

    /// Fails if: an account whose deletion is confirmed or done can be
    /// enabled again; enabling stops applying to an account with no
    /// deletion or one still waiting for its confirmation; disabling is
    /// refused in any state; or either write changes another field.
    #[tokio::test]
    async fn enabling_is_refused_once_deletion_is_confirmed() {
        database_test!(|db| async move {
            for (row, (deletion, may_enable)) in [
                (None, true),
                (waiting("enable-token", far_future()), true),
                (
                    Some(DeletionInfo::Scheduled {
                        after: far_future(),
                    }),
                    false,
                ),
                (Some(DeletionInfo::Deleted), false),
            ]
            .into_iter()
            .enumerate()
            {
                let acct = Account {
                    disabled: true,
                    ..account(&format!("01ACCOUNTENABLE0000000000{row}"))
                };
                db.save_account(&acct).await.unwrap();
                db.set_account_deletion(&acct.id, deletion.clone())
                    .await
                    .unwrap();

                // The control: disabled, in this deletion state
                let disabled = Account {
                    deletion: deletion.clone(),
                    ..acct.clone()
                };
                assert_eq!(
                    db.fetch_account(&acct.id).await.unwrap(),
                    disabled,
                    "row {row}"
                );

                assert_eq!(
                    db.set_account_disabled(&acct.id, false).await.unwrap(),
                    may_enable,
                    "row {row}"
                );
                assert_eq!(
                    db.fetch_account(&acct.id).await.unwrap(),
                    Account {
                        disabled: !may_enable,
                        ..disabled.clone()
                    },
                    "row {row}: only `disabled` may change"
                );

                // Disabling applies in every state, and to an account that
                // is disabled already
                assert!(
                    db.set_account_disabled(&acct.id, true).await.unwrap(),
                    "row {row}"
                );
                assert!(
                    db.set_account_disabled(&acct.id, true).await.unwrap(),
                    "row {row}"
                );
                assert_eq!(
                    db.fetch_account(&acct.id).await.unwrap(),
                    disabled,
                    "row {row}"
                );
            }
        });
    }

    /// Fails if: an insert overwrites a row that exists, stores a lockout
    /// or a deletion, or stores anything but what the account holds.
    #[tokio::test]
    async fn insert_stores_a_new_account_and_refuses_an_id_that_exists() {
        database_test!(|db| async move {
            let mut acct = account("01ACCOUNTINSERTNEW00000000");
            acct.google_id = Some("google-sub-insert".to_string());
            acct.mfa.recovery_codes = vec!["aaaa".to_string()];
            acct.password_reset = reset("reset-token", far_future());
            acct.lockout = Some(Lockout {
                attempts: 4,
                expiry: Some(far_future()),
            });
            acct.deletion = waiting("insert-token", far_future());
            db.insert_account(&acct).await.unwrap();

            let stored = db.fetch_account(&acct.id).await.unwrap();
            assert_eq!(
                stored,
                Account {
                    lockout: None,
                    deletion: None,
                    ..acct.clone()
                },
                "everything but the lockout and the deletion is stored"
            );

            // The same id again, with other contents
            let second = Account {
                email: "second@example.test".to_string(),
                email_normalised: "second@example.test".to_string(),
                password: "hash-second".to_string(),
                ..account(&acct.id)
            };
            let error = db
                .insert_account(&second)
                .await
                .expect_err("an id that exists must be refused");
            assert!(
                matches!(error.error_type, ErrorType::DatabaseError { .. }),
                "expected DatabaseError, got {:?}",
                error.error_type
            );
            assert_eq!(
                db.fetch_account(&acct.id).await.unwrap(),
                stored,
                "the stored row is untouched"
            );

            // An account with no email is stored with its stand-in and flag
            let absent = no_email_account("01ACCOUNTINSERTNOEMAIL0000");
            db.insert_account(&absent).await.unwrap();
            assert_eq!(db.fetch_account(&absent.id).await.unwrap(), absent);
        });
    }

    /// Fails if: an insert stores a second account under an address another
    /// account holds, in either field or in another letter case.
    #[tokio::test]
    async fn insert_refuses_an_address_another_account_holds() {
        database_test!(|db| async move {
            // On MongoDB the unique indexes are what refuse
            db.migrate_database().await.expect("schema");

            let holder = Account {
                email: "Ta.ken@example.test".to_string(),
                email_normalised: "taken@example.test".to_string(),
                ..account("01ACCOUNTINSERTDUPHOLDER00")
            };
            db.insert_account(&holder).await.unwrap();

            for (row, (email, email_normalised)) in [
                ("taken+alias@example.test", "taken@example.test"),
                ("ta.KEN@example.test", "other@example.test"),
            ]
            .into_iter()
            .enumerate()
            {
                let id = format!("01ACCOUNTINSERTDUPSECOND0{row}");
                let second = Account {
                    email: email.to_string(),
                    email_normalised: email_normalised.to_string(),
                    ..account(&id)
                };

                let error = db
                    .insert_account(&second)
                    .await
                    .expect_err("a second account under one address");
                assert!(
                    matches!(error.error_type, ErrorType::DatabaseError { .. }),
                    "{email} / {email_normalised}: {:?}",
                    error.error_type
                );
                assert!(
                    db.fetch_account(&id).await.is_err(),
                    "{email} / {email_normalised}: the refused account is stored"
                );
            }

            assert_eq!(db.fetch_account(&holder.id).await.unwrap(), holder);
        });
    }

    /// MongoDB only: an insert stores the document a first `save_account`
    /// stores for the same account, key for key, for an account with an
    /// email and for one without. The reference driver has no raw document
    /// to compare.
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn insert_stores_the_document_a_first_save_stores() {
        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };
            let accounts = mongo.col::<bson::Document>("accounts");

            let mut full = account("01ACCOUNTINSERTSHAPE000000");
            full.apple_id = Some("apple-sub-shape".to_string());
            full.verification = verification_pending("verify-token");
            full.password_reset = reset("reset-token", far_future());
            full.mfa.totp_token = totp_enabled("secret-one");
            full.mfa.recovery_codes = vec!["aaaa".to_string()];
            full.lockout = Some(Lockout {
                attempts: 4,
                expiry: Some(far_future()),
            });
            full.deletion = waiting("shape-token", far_future());

            let plain = account("01ACCOUNTINSERTSHAPEPLAIN0");
            let guest = no_email_account("01ACCOUNTINSERTSHAPEGUEST0");

            for acct in [&full, &plain, &guest] {
                db.save_account(acct).await.unwrap();
                let saved = raw_account(mongo, &acct.id).await;
                accounts
                    .delete_one(bson::doc! { "_id": &acct.id })
                    .await
                    .unwrap();
                assert!(
                    db.fetch_account(&acct.id).await.is_err(),
                    "{}: the control: the saved row is gone",
                    acct.id
                );

                db.insert_account(acct).await.unwrap();
                let inserted = raw_account(mongo, &acct.id).await;
                assert_eq!(inserted, saved, "{}", acct.id);
                assert!(
                    inserted.get("lockout").is_none(),
                    "{}: lockout key must be absent",
                    acct.id
                );
                assert!(
                    inserted.get("deletion").is_none(),
                    "{}: deletion key must be absent",
                    acct.id
                );
            }
        });
    }

    /// Fails if: a targeted write creates a row for an id that has none,
    /// reports that it applied, or touches another account.
    #[tokio::test]
    async fn targeted_writes_never_create_a_row() {
        database_test!(|db| async move {
            let other = account("01ACCOUNTNOCREATEOTHER0000");
            db.save_account(&other).await.unwrap();

            let id = "01ACCOUNTMISSING0000000000";
            let now = Timestamp::now_utc();
            let codes = vec!["aaaa".to_string()];

            assert!(!db
                .replace_account_password(id, "hash-original", "hash-new")
                .await
                .unwrap());
            assert!(!db
                .set_first_account_password(id, "hash-new")
                .await
                .unwrap());
            assert!(!db
                .complete_password_reset(id, "reset-token", "hash-new", now)
                .await
                .unwrap());
            assert!(!db.verify_account_email_if_pending(id).await.unwrap());
            assert!(!db
                .renew_pending_verification(id, &verification_pending("new-token"))
                .await
                .unwrap());
            assert!(!db
                .reset_pending_signup(id, "hash-new", &verification_pending("new-token"))
                .await
                .unwrap());
            assert!(!db
                .confirm_email_verification(id, "verify-token")
                .await
                .unwrap());
            assert!(!db
                .confirm_email_move(id, "move-token", "new@example.test", "new@example.test")
                .await
                .unwrap());
            assert!(!db
                .set_account_email(id, "new@example.test", "new@example.test")
                .await
                .unwrap());
            assert!(!db.begin_totp_setup(id, "secret-one").await.unwrap());
            assert!(!db.enable_totp(id, "secret-one").await.unwrap());
            assert!(!db.disable_totp(id).await.unwrap());
            assert!(!db.set_recovery_codes(id, &codes).await.unwrap());
            assert!(!db.set_recovery_codes(id, &[]).await.unwrap());
            assert!(!db.set_account_disabled(id, true).await.unwrap());
            assert!(!db.set_account_disabled(id, false).await.unwrap());

            // Those that return the account fail as `fetch_account` does
            for result in [
                db.link_account_google(id, "google-sub-missing").await,
                db.link_account_apple(id, "apple-sub-missing").await,
                db.claim_pending_account_google(id, "google-sub-missing", "hash-new")
                    .await,
                db.claim_pending_account_apple(id, "apple-sub-missing", "hash-new")
                    .await,
            ] {
                let error = result.expect_err("a missing account must fail");
                assert!(
                    matches!(error.error_type, ErrorType::UnknownUser),
                    "expected UnknownUser, got {:?}",
                    error.error_type
                );
            }

            let missing = db
                .fetch_account(id)
                .await
                .expect_err("no row may have been created");
            assert!(
                matches!(missing.error_type, ErrorType::UnknownUser),
                "expected UnknownUser, got {:?}",
                missing.error_type
            );
            assert!(db
                .fetch_account_by_google_id("google-sub-missing")
                .await
                .unwrap()
                .is_none());
            assert!(db
                .fetch_account_by_apple_id("apple-sub-missing")
                .await
                .unwrap()
                .is_none());
            assert_eq!(db.fetch_account(&other.id).await.unwrap(), other);

            // MongoDB: the one account saved above is the only document
            #[cfg(feature = "mongodb")]
            {
                if let crate::Database::MongoDb(mongo) = &db {
                    let count = mongo
                        .col::<bson::Document>("accounts")
                        .count_documents(bson::doc! {})
                        .await
                        .unwrap();
                    assert_eq!(count, 1, "no document may have been created");
                }
            }
        });
    }

    /// Fails if: a deleted account can be linked again. The control: an
    /// account whose deletion is only requested or scheduled still can.
    #[tokio::test]
    async fn oauth_link_refuses_a_deleted_account() {
        database_test!(|db| async move {
            for (id, deletion, linked) in [
                (
                    "01ACCOUNTOAUTHLINKDELETED0",
                    DeletionInfo::Deleted,
                    false,
                ),
                (
                    "01ACCOUNTOAUTHLINKSCHEDULE",
                    DeletionInfo::Scheduled {
                        after: far_future(),
                    },
                    true,
                ),
            ] {
                let acct = account(id);
                db.save_account(&acct).await.unwrap();
                db.set_account_deletion(id, Some(deletion)).await.unwrap();

                let google_id = format!("google-{id}");
                let apple_id = format!("apple-{id}");
                for result in [
                    db.link_account_google(id, &google_id).await,
                    db.link_account_apple(id, &apple_id).await,
                ] {
                    match result {
                        Ok(_) => assert!(linked, "{id}: must not be linked"),
                        Err(error) => {
                            assert!(!linked, "{id}: must be linked");
                            assert!(
                                matches!(error.error_type, ErrorType::UnknownUser),
                                "expected UnknownUser, got {:?}",
                                error.error_type
                            );
                        }
                    }
                }

                let stored = db.fetch_account(id).await.unwrap();
                assert_eq!(stored.google_id, linked.then_some(google_id), "{id}");
                assert_eq!(stored.apple_id, linked.then_some(apple_id), "{id}");
            }
        });
    }

    /// Fails if: a link write does not return the row as it is stored
    /// after the write, or changes any other field.
    #[tokio::test]
    async fn oauth_link_returns_the_stored_account() {
        database_test!(|db| async move {
            let mut acct = account("01ACCOUNTOAUTHLINK00000000");
            acct.mfa.recovery_codes = vec!["aaaa".to_string()];
            acct.password_reset = reset("reset-token", far_future());
            db.save_account(&acct).await.unwrap();

            // A field no save writes, so the returned row can only have it
            // from storage
            let lockout = db.bump_lockout_count(&acct.id).await.unwrap().lockout;
            assert!(lockout.is_some());

            let linked = db
                .link_account_google(&acct.id, "google-sub-link")
                .await
                .unwrap();
            let with_google = Account {
                google_id: Some("google-sub-link".to_string()),
                lockout: lockout.clone(),
                ..acct.clone()
            };
            assert_eq!(linked, with_google);
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), with_google);

            let linked = db
                .link_account_apple(&acct.id, "apple-sub-link")
                .await
                .unwrap();
            let with_both = Account {
                apple_id: Some("apple-sub-link".to_string()),
                ..with_google.clone()
            };
            assert_eq!(linked, with_both);
            assert_eq!(db.fetch_account(&acct.id).await.unwrap(), with_both);

            // Both lookups find the account
            assert_eq!(
                db.fetch_account_by_google_id("google-sub-link")
                    .await
                    .unwrap()
                    .map(|found| found.id),
                Some(acct.id.clone())
            );
            assert_eq!(
                db.fetch_account_by_apple_id("apple-sub-link")
                    .await
                    .unwrap()
                    .map(|found| found.id),
                Some(acct.id.clone())
            );

            // An id that is stored already is replaced
            let relinked = db
                .link_account_google(&acct.id, "google-sub-other")
                .await
                .unwrap();
            assert_eq!(
                relinked,
                Account {
                    google_id: Some("google-sub-other".to_string()),
                    ..with_both.clone()
                }
            );
            assert!(db
                .fetch_account_by_google_id("google-sub-link")
                .await
                .unwrap()
                .is_none());
        });
    }

    /// MongoDB only: a row stored before the `disabled`, `password_absent`
    /// and `email_absent` keys existed, with an empty `mfa` and a null
    /// `deletion`, must still be matched by every write that filters on
    /// them. The reference driver has no raw document to leave keys out of.
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn legacy_row_without_the_flags_is_matched() {
        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };

            let id = "01ACCOUNTLEGACYROW00000000";
            mongo
                .col::<bson::Document>("accounts")
                .insert_one(bson::doc! {
                    "_id": id,
                    "email": "Le.gacy@example.test",
                    "email_normalised": "legacy@example.test",
                    "password": "hash-original",
                    "verification": { "status": "Verified" },
                    "password_reset": bson::Bson::Null,
                    "deletion": bson::Bson::Null,
                    "mfa": {}
                })
                .await
                .unwrap();

            // Prove the control: the keys are absent, and the row reads
            // back with every flag off
            let raw = raw_account(mongo, id).await;
            for key in ["disabled", "password_absent", "email_absent"] {
                assert!(raw.get(key).is_none(), "{key} key must be absent");
            }
            let loaded = db.fetch_account(id).await.unwrap();
            assert!(!loaded.disabled && !loaded.password_absent && !loaded.email_absent);
            assert_eq!(loaded.deletion, None);
            assert_eq!(loaded.mfa.totp_token, Totp::Disabled);

            assert!(db
                .replace_account_password(id, "hash-original", "hash-new")
                .await
                .unwrap());
            assert!(db.begin_totp_setup(id, "secret-one").await.unwrap());
            assert!(db
                .set_account_email(id, "Mo.ved@example.test", "moved@example.test")
                .await
                .unwrap());
            assert!(db.set_account_disabled(id, false).await.unwrap());

            let stored = db.fetch_account(id).await.unwrap();
            assert_eq!(stored.password, "hash-new");
            assert_eq!(stored.mfa.totp_token, totp_pending("secret-one"));
            assert_eq!(stored.email, "Mo.ved@example.test");
            assert_eq!(stored.email_normalised, "moved@example.test");
            assert!(!stored.disabled);

            // The move to a new address, confirmed with its token
            db.set_email_verification(
                id,
                &verification_moving("move-token", "again@example.test"),
            )
            .await
            .unwrap();
            assert!(db
                .confirm_email_move(
                    id,
                    "move-token",
                    "again@example.test",
                    "again@example.test"
                )
                .await
                .unwrap());
            let linked = db.link_account_google(id, "google-legacy").await.unwrap();
            assert_eq!(linked.email, "again@example.test");
            assert_eq!(linked.verification, EmailVerification::Verified);
            assert_eq!(linked.google_id.as_deref(), Some("google-legacy"));
        });
    }

    /// Fails if: a conditional write lands on an account other than the one
    /// it names. The other account here meets every condition but the id,
    /// and the named one meets none.
    #[tokio::test]
    async fn conditional_writes_touch_only_the_named_account() {
        database_test!(|db| async move {
            let named = account("01ACCOUNTNAMEDONE000000000");
            db.save_account(&named).await.unwrap();
            let named = db.fetch_account(&named.id).await.unwrap();

            for (id, verification) in [
                (
                    "01ACCOUNTOTHERPENDING00000",
                    verification_pending("verify-token"),
                ),
                (
                    "01ACCOUNTOTHERMOVING000000",
                    verification_moving("move-token", "next@example.test"),
                ),
            ] {
                let mut other = Account {
                    password_absent: true,
                    password_reset: reset("reset-token", far_future()),
                    verification,
                    ..account(id)
                };
                other.mfa.totp_token = totp_pending("secret-other");
                db.save_account(&other).await.unwrap();
                let other = db.fetch_account(id).await.unwrap();
                assert!(other.password_absent, "the control: no password yet");
                assert_eq!(other.mfa.totp_token, totp_pending("secret-other"));

                let now = Timestamp::now_utc();
                for (write, applied) in [
                    (
                        "set_first_account_password",
                        db.set_first_account_password(&named.id, "hash-new").await,
                    ),
                    (
                        "complete_password_reset",
                        db.complete_password_reset(&named.id, "reset-token", "hash-new", now)
                            .await,
                    ),
                    (
                        "verify_account_email_if_pending",
                        db.verify_account_email_if_pending(&named.id).await,
                    ),
                    (
                        "confirm_email_verification",
                        db.confirm_email_verification(&named.id, "verify-token")
                            .await,
                    ),
                    (
                        "confirm_email_move",
                        db.confirm_email_move(
                            &named.id,
                            "move-token",
                            "next@example.test",
                            "next@example.test",
                        )
                        .await,
                    ),
                    (
                        "enable_totp",
                        db.enable_totp(&named.id, "secret-other").await,
                    ),
                ] {
                    assert!(!applied.unwrap(), "{write} must not apply");
                }

                assert_eq!(db.fetch_account(id).await.unwrap(), other);
                assert_eq!(db.fetch_account(&named.id).await.unwrap(), named);
            }
        });
    }

    /// One account as it is stored: the model, and on MongoDB the raw
    /// document as well, which also shows a key the model does not read
    #[derive(Debug, PartialEq)]
    struct Stored {
        account: Account,
        #[cfg(feature = "mongodb")]
        raw: Option<bson::Document>,
    }

    async fn stored(db: &crate::Database, id: &str) -> Stored {
        Stored {
            account: db.fetch_account(id).await.unwrap(),
            #[cfg(feature = "mongodb")]
            raw: match db {
                crate::Database::Reference(_) => None,
                crate::Database::MongoDb(mongo) => Some(raw_account(mongo, id).await),
            },
        }
    }

    /// `before` once it reads as `account`, with only `keys` of the raw
    /// document replaced
    fn changed(before: &Stored, account: Account, keys: &[&str]) -> Stored {
        #[cfg(feature = "mongodb")]
        let raw = before.raw.clone().map(|mut raw| {
            let document = bson::to_document(&account).expect("a document");
            for key in keys {
                let value = document.get(*key).expect("a stored key").clone();
                raw.insert(*key, value);
            }
            raw
        });

        Stored {
            account,
            #[cfg(feature = "mongodb")]
            raw,
        }
    }

    /// An account that waits for its first verification, with something in
    /// every field a write could clear by mistake
    fn unverified_account(id: &str) -> Account {
        let mut acct = Account {
            verification: verification_pending(&format!("old-{id}")),
            password_reset: reset(&format!("reset-{id}"), far_future()),
            deletion: waiting(&format!("delete-{id}"), far_future()),
            lockout: Some(Lockout {
                attempts: 4,
                expiry: Some(far_future()),
            }),
            ..account(id)
        };
        acct.mfa.totp_token = totp_pending("secret-pending");
        acct.mfa.recovery_codes = vec!["aaaa".to_string()];
        acct
    }

    /// Store an account with its lockout and deletion, which `save_account`
    /// leaves out
    async fn store(db: &crate::Database, acct: &Account) -> Stored {
        db.save_account(acct).await.unwrap();
        db.set_lockout(&acct.id, acct.lockout.clone())
            .await
            .unwrap();
        db.set_account_deletion(&acct.id, acct.deletion.clone())
            .await
            .unwrap();

        let stored = stored(db, &acct.id).await;
        assert_eq!(&stored.account, acct, "the control: stored as given");
        stored
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Provider {
        Google,
        Apple,
    }

    impl Provider {
        const BOTH: [Provider; 2] = [Provider::Google, Provider::Apple];

        fn other(self) -> Provider {
            match self {
                Provider::Google => Provider::Apple,
                Provider::Apple => Provider::Google,
            }
        }

        /// The key the id is stored under
        fn key(self) -> &'static str {
            match self {
                Provider::Google => "google_id",
                Provider::Apple => "apple_id",
            }
        }

        fn link(self, mut acct: Account, provider_id: &str) -> Account {
            match self {
                Provider::Google => acct.google_id = Some(provider_id.to_string()),
                Provider::Apple => acct.apple_id = Some(provider_id.to_string()),
            }
            acct
        }

        async fn claim(
            self,
            db: &crate::Database,
            id: &str,
            provider_id: &str,
        ) -> revolt_result::Result<Account> {
            match self {
                Provider::Google => {
                    db.claim_pending_account_google(id, provider_id, "hash-random")
                        .await
                }
                Provider::Apple => {
                    db.claim_pending_account_apple(id, provider_id, "hash-random")
                        .await
                }
            }
        }

        /// The account a claim leaves
        fn claimed(self, acct: Account, provider_id: &str) -> Account {
            self.link(
                Account {
                    verification: EmailVerification::Verified,
                    password: "hash-random".to_string(),
                    password_absent: true,
                    password_reset: None,
                    ..acct
                },
                provider_id,
            )
        }

        /// The keys a claim writes
        fn claimed_keys(self) -> [&'static str; 5] {
            [
                "verification",
                "password",
                "password_absent",
                "password_reset",
                self.key(),
            ]
        }
    }

    fn assert_unknown_user(result: revolt_result::Result<Account>, why: &str) {
        let error = result.expect_err(why);
        assert!(
            matches!(error.error_type, ErrorType::UnknownUser),
            "{why}: expected UnknownUser, got {:?}",
            error.error_type
        );
    }

    /// Fails if: a pending verification is not replaced, the link it
    /// replaces still works, or the write changes any other field or
    /// another account.
    #[tokio::test]
    async fn pending_verification_is_renewed_alone() {
        database_test!(|db| async move {
            // Stored first, so a write that does not name its account would
            // land here
            let other = store(&db, &unverified_account("01ACCOUNTRENEWOTHER0000000")).await;

            // Only the status decides: a linked account with TOTP on is
            // renewed as well
            let plain = unverified_account("01ACCOUNTRENEWPLAIN0000000");
            let mut linked = Provider::Google.link(
                unverified_account("01ACCOUNTRENEWLINKED000000"),
                "google-sub-renew",
            );
            linked.mfa.totp_token = totp_enabled("secret-on");

            for acct in [plain, linked] {
                let id = &acct.id;
                let before = store(&db, &acct).await;

                let token = format!("new-{id}");
                let renewed = verification_pending(&token);
                assert!(
                    db.renew_pending_verification(id, &renewed).await.unwrap(),
                    "{id}"
                );

                let expected = Account {
                    verification: renewed,
                    ..acct.clone()
                };
                assert_eq!(
                    stored(&db, id).await,
                    changed(&before, expected, &["verification"]),
                    "{id}: only the verification changes"
                );

                assert_invalid_token(
                    db.fetch_account_with_email_verification(&format!("old-{id}"))
                        .await,
                    "a replaced link must be refused",
                );
                assert_eq!(
                    &db.fetch_account_with_email_verification(&token)
                        .await
                        .unwrap()
                        .id,
                    id
                );
            }

            assert_eq!(stored(&db, &other.account.id).await, other);
        });
    }

    /// Fails if: a request that read the account while it was pending puts
    /// an account verified since then back to pending, or replaces the token
    /// of a move in progress.
    #[tokio::test]
    async fn verification_is_renewed_only_while_pending() {
        database_test!(|db| async move {
            let other = store(&db, &unverified_account("01ACCOUNTRENEWREFOTHER0000")).await;

            let verified = Account {
                verification: EmailVerification::Verified,
                ..unverified_account("01ACCOUNTRENEWREFVERIFIED0")
            };
            let moving = Account {
                verification: verification_moving("move-token", "next@example.test"),
                ..unverified_account("01ACCOUNTRENEWREFMOVING000")
            };

            for acct in [verified, moving] {
                let id = &acct.id;
                let before = store(&db, &acct).await;

                assert!(
                    !db.renew_pending_verification(id, &verification_pending("new-token"))
                        .await
                        .unwrap(),
                    "{id}"
                );
                assert_eq!(
                    stored(&db, id).await,
                    before,
                    "{id}: a refusal changes nothing"
                );
            }

            assert_eq!(stored(&db, &other.account.id).await, other);
        });
    }

    /// Fails if: starting a sign-up over leaves the old password, the old
    /// link or the password reset in place, does not mark the account as
    /// having no password, or changes any other field or another account.
    #[tokio::test]
    async fn pending_signup_is_reset_with_no_usable_password() {
        database_test!(|db| async move {
            // Stored first, so a write that does not name its account would
            // land here
            let other = store(&db, &unverified_account("01ACCOUNTSIGNUPOTHER000000")).await;

            let acct = unverified_account("01ACCOUNTSIGNUPRESET000000");
            let id = &acct.id;
            let before = store(&db, &acct).await;

            let renewed = verification_pending("new-token");
            assert!(db
                .reset_pending_signup(id, "hash-random", &renewed)
                .await
                .unwrap());

            let expected = Account {
                password: "hash-random".to_string(),
                password_absent: true,
                verification: renewed,
                password_reset: None,
                ..acct.clone()
            };
            assert_eq!(
                stored(&db, id).await,
                changed(
                    &before,
                    expected,
                    &[
                        "password",
                        "password_absent",
                        "verification",
                        "password_reset"
                    ],
                ),
                "the password, its flag, the verification and the reset change, and nothing else"
            );

            assert_invalid_token(
                db.fetch_account_with_email_verification(&format!("old-{id}"))
                    .await,
                "a replaced link must be refused",
            );
            assert_invalid_token(
                db.fetch_account_with_password_reset(&format!("reset-{id}"))
                    .await,
                "a cleared reset must be refused",
            );
            assert_eq!(
                &db.fetch_account_with_email_verification("new-token")
                    .await
                    .unwrap()
                    .id,
                id
            );

            assert_eq!(stored(&db, &other.account.id).await, other);
        });
    }

    /// Fails if: a sign-up is started over on an account that is verified or
    /// moving, that Google or Apple is linked to, or that has TOTP on; or a
    /// refusal changes anything.
    #[tokio::test]
    async fn pending_signup_is_reset_only_with_nothing_attached() {
        database_test!(|db| async move {
            let other = store(&db, &unverified_account("01ACCOUNTSIGNUPREFOTHER000")).await;

            let verified = Account {
                verification: EmailVerification::Verified,
                ..unverified_account("01ACCOUNTSIGNUPREFVERIFIED")
            };
            let moving = Account {
                verification: verification_moving("move-token", "next@example.test"),
                ..unverified_account("01ACCOUNTSIGNUPREFMOVING00")
            };
            let google = Provider::Google.link(
                unverified_account("01ACCOUNTSIGNUPREFGOOGLE00"),
                "google-sub-signup",
            );
            let apple = Provider::Apple.link(
                unverified_account("01ACCOUNTSIGNUPREFAPPLE000"),
                "apple-sub-signup",
            );
            let mut totp = unverified_account("01ACCOUNTSIGNUPREFTOTP0000");
            totp.mfa.totp_token = totp_enabled("secret-on");

            for acct in [verified, moving, google, apple, totp] {
                let id = &acct.id;
                let before = store(&db, &acct).await;

                assert!(
                    !db.reset_pending_signup(id, "hash-random", &verification_pending("new-token"))
                        .await
                        .unwrap(),
                    "{id}"
                );
                assert_eq!(
                    stored(&db, id).await,
                    before,
                    "{id}: a refusal changes nothing"
                );
            }

            assert_eq!(stored(&db, &other.account.id).await, other);
        });
    }

    /// Fails if: a claim leaves the old password, the open verification or
    /// the password reset in place, does not mark the account as having no
    /// password, does not store the provider id, refuses an account that
    /// holds this same id already, returns anything but the stored row, or
    /// changes any other field or another account.
    #[tokio::test]
    async fn pending_account_is_claimed_with_no_usable_password() {
        database_test!(|db| async move {
            // Stored first, so a write that does not name its account would
            // land here
            let other = store(&db, &unverified_account("01ACCOUNTCLAIMOTHER0000000")).await;

            for provider in Provider::BOTH {
                let fresh = unverified_account(&format!("01ACCOUNTCLAIMFRESH{provider:?}"));
                let linked = provider.link(
                    unverified_account(&format!("01ACCOUNTCLAIMLINKED{provider:?}")),
                    &format!("sub-01ACCOUNTCLAIMLINKED{provider:?}"),
                );

                for acct in [fresh, linked] {
                    let id = &acct.id;
                    let provider_id = format!("sub-{id}");
                    let before = store(&db, &acct).await;

                    let returned = provider.claim(&db, id, &provider_id).await.unwrap();

                    let expected = provider.claimed(acct.clone(), &provider_id);
                    assert_eq!(returned, expected, "{id}");
                    assert_eq!(
                        stored(&db, id).await,
                        changed(&before, expected, &provider.claimed_keys()),
                        "{id}: nothing else changes"
                    );

                    assert_invalid_token(
                        db.fetch_account_with_email_verification(&format!("old-{id}"))
                            .await,
                        "the open link must be refused",
                    );
                    assert_invalid_token(
                        db.fetch_account_with_password_reset(&format!("reset-{id}"))
                            .await,
                        "a cleared reset must be refused",
                    );
                }
            }

            assert_eq!(stored(&db, &other.account.id).await, other);
        });
    }

    /// Fails if: a claim applies to an account that is verified or moving,
    /// has TOTP on, holds another id of this provider or any id of the other
    /// one, or was deleted; answers that with anything but `UnknownUser`; or
    /// a refusal changes anything.
    #[tokio::test]
    async fn pending_account_is_claimed_only_with_nothing_else_attached() {
        database_test!(|db| async move {
            let other = store(&db, &unverified_account("01ACCOUNTCLAIMREFOTHER0000")).await;

            for provider in Provider::BOTH {
                let row =
                    |state: &str| unverified_account(&format!("01CLAIMREF{state}{provider:?}"));

                let verified = Account {
                    verification: EmailVerification::Verified,
                    ..row("VERIFIED")
                };
                let moving = Account {
                    verification: verification_moving("move-token", "next@example.test"),
                    ..row("MOVING")
                };
                let mut totp = row("TOTP");
                totp.mfa.totp_token = totp_enabled("secret-on");
                let another_id = provider.link(row("ANOTHERID"), "sub-another");
                // The same id under the other provider's key is not this id
                let other_provider = provider.other().link(row("OTHERPROVIDER"), "sub-claim");
                let deleted = Account {
                    deletion: Some(DeletionInfo::Deleted),
                    ..row("DELETED")
                };

                for acct in [verified, moving, totp, another_id, other_provider, deleted] {
                    let id = &acct.id;
                    let before = store(&db, &acct).await;

                    assert_unknown_user(provider.claim(&db, id, "sub-claim").await, id);
                    assert_eq!(
                        stored(&db, id).await,
                        before,
                        "{id}: a refusal changes nothing"
                    );
                }
            }

            assert_eq!(stored(&db, &other.account.id).await, other);
        });
    }

    /// Fails if: a Google and an Apple claim racing for one account both
    /// apply, or a claimed account can still be renewed, reset or claimed.
    #[tokio::test]
    async fn pending_account_is_claimed_once() {
        database_test!(|db| async move {
            let acct = unverified_account("01ACCOUNTCLAIMRACE00000000");
            let id = &acct.id;
            store(&db, &acct).await;

            let (google, apple) = tokio::join!(
                Provider::Google.claim(&db, id, "google-sub-race"),
                Provider::Apple.claim(&db, id, "apple-sub-race"),
            );
            let (winner, provider_id, loser) = if google.is_ok() {
                (Provider::Google, "google-sub-race", apple)
            } else {
                apple.expect("one of the two claims must apply");
                (Provider::Apple, "apple-sub-race", google)
            };
            assert_unknown_user(loser, "only one claim may apply");

            let claimed = stored(&db, id).await;
            assert_eq!(claimed.account, winner.claimed(acct.clone(), provider_id));

            // Nothing is pending any more
            let renewed = verification_pending("new-token");
            assert!(!db.renew_pending_verification(id, &renewed).await.unwrap());
            assert!(!db
                .reset_pending_signup(id, "hash-late", &renewed)
                .await
                .unwrap());
            assert_unknown_user(
                winner.claim(&db, id, provider_id).await,
                "a second claim must be refused",
            );
            assert_eq!(stored(&db, id).await, claimed);
        });
    }

    /// MongoDB only: an unverified row with no `totp_token`, `google_id`,
    /// `apple_id`, `deletion` or flags, and one that stores nulls instead,
    /// must be matched by every write that filters on them. The reference
    /// driver has no raw document to leave keys out of.
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn legacy_unverified_row_is_matched() {
        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };

            for nulls in [false, true] {
                for write in ["renew", "reset", "google", "apple"] {
                    let id = format!("01LEGACYUNVERIFIED{write}{nulls}");
                    let mut row = bson::doc! {
                        "_id": &id,
                        "email": format!("{id}@example.test"),
                        "email_normalised": format!("{id}@example.test"),
                        "password": "hash-original",
                        "verification": bson::to_bson(&verification_pending("old-token")).unwrap(),
                        "mfa": {}
                    };
                    let optional = [
                        "password_reset",
                        "deletion",
                        "lockout",
                        "google_id",
                        "apple_id",
                    ];
                    if nulls {
                        for key in optional {
                            row.insert(key, bson::Bson::Null);
                        }
                    }
                    mongo
                        .col::<bson::Document>("accounts")
                        .insert_one(row.clone())
                        .await
                        .unwrap();

                    // Prove the control: the row is stored in this shape
                    let before = stored(&db, &id).await;
                    assert_eq!(before.raw.as_ref(), Some(&row), "{id}");
                    for key in optional {
                        assert_eq!(row.contains_key(key), nulls, "{id}: {key}");
                    }

                    let acct = before.account.clone();
                    let renewed = verification_pending("new-token");
                    let expected = match write {
                        "renew" => {
                            assert!(
                                db.renew_pending_verification(&id, &renewed).await.unwrap(),
                                "{id}"
                            );
                            changed(
                                &before,
                                Account {
                                    verification: renewed,
                                    ..acct
                                },
                                &["verification"],
                            )
                        }
                        "reset" => {
                            assert!(
                                db.reset_pending_signup(&id, "hash-random", &renewed)
                                    .await
                                    .unwrap(),
                                "{id}"
                            );
                            changed(
                                &before,
                                Account {
                                    password: "hash-random".to_string(),
                                    password_absent: true,
                                    verification: renewed,
                                    ..acct
                                },
                                &[
                                    "password",
                                    "password_absent",
                                    "verification",
                                    "password_reset",
                                ],
                            )
                        }
                        _ => {
                            let provider = if write == "google" {
                                Provider::Google
                            } else {
                                Provider::Apple
                            };
                            let claimed = provider.claimed(acct, "sub-legacy");
                            assert_eq!(
                                provider.claim(&db, &id, "sub-legacy").await.unwrap(),
                                claimed,
                                "{id}"
                            );
                            changed(&before, claimed, &provider.claimed_keys())
                        }
                    };
                    assert_eq!(stored(&db, &id).await, expected, "{id}");
                }
            }
        });
    }
}
