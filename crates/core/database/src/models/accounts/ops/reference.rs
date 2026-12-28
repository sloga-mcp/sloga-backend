use crate::{
    AbstractAccounts, Account, DeletionInfo, EmailVerification, Lockout, PasswordReset,
    ReferenceDb, Totp,
};
use iso8601_timestamp::{Duration, Timestamp};
use revolt_result::Result;
use std::collections::HashMap;

#[async_trait]
impl AbstractAccounts for ReferenceDb {
    /// Find account by id
    async fn fetch_account(&self, id: &str) -> Result<Account> {
        let accounts = self.accounts.lock().await;
        accounts
            .get(id)
            .cloned()
            .ok_or_else(|| create_error!(UnknownUser))
    }

    /// Find account by normalised email
    async fn fetch_account_by_normalised_email(
        &self,
        normalised_email: &str,
    ) -> Result<Option<Account>> {
        let accounts = self.accounts.lock().await;
        Ok(accounts
            .values()
            .find(|account| account.email_normalised == normalised_email)
            .cloned())
    }

    /// Find account by linked Google account id
    async fn fetch_account_by_google_id(&self, google_id: &str) -> Result<Option<Account>> {
        let accounts = self.accounts.lock().await;
        Ok(accounts
            .values()
            .find(|account| account.google_id.as_deref() == Some(google_id))
            .cloned())
    }

    /// Find account by linked Apple user id
    async fn fetch_account_by_apple_id(&self, apple_id: &str) -> Result<Option<Account>> {
        let accounts = self.accounts.lock().await;
        Ok(accounts
            .values()
            .find(|account| account.apple_id.as_deref() == Some(apple_id))
            .cloned())
    }

    /// Find account with active pending email verification
    async fn fetch_account_with_email_verification(&self, token_to_match: &str) -> Result<Account> {
        let accounts = self.accounts.lock().await;
        accounts
            .values()
            .find(|account| match &account.verification {
                EmailVerification::Pending { token, .. }
                | EmailVerification::Moving { token, .. } => token == token_to_match,
                _ => false,
            })
            .cloned()
            .ok_or_else(|| create_error!(InvalidToken))
    }

    /// Find account with active password reset
    async fn fetch_account_with_password_reset(&self, token: &str) -> Result<Account> {
        let accounts = self.accounts.lock().await;
        accounts
            .values()
            .find(|account| {
                if let Some(reset) = &account.password_reset {
                    reset.token == token
                } else {
                    false
                }
            })
            .cloned()
            .ok_or_else(|| create_error!(InvalidToken))
    }

    /// Find account with active deletion token
    async fn fetch_account_with_deletion_token(&self, token_to_match: &str) -> Result<Account> {
        let now = Timestamp::now_utc();
        let accounts = self.accounts.lock().await;
        accounts
            .values()
            .find(|account| pending_deletion_matches(account, token_to_match, now))
            .cloned()
            .ok_or_else(|| create_error!(InvalidToken))
    }

    /// Find accounts which are due to be deleted
    async fn fetch_accounts_due_for_deletion(&self) -> Result<Vec<Account>> {
        let now = Timestamp::now_utc();
        let accounts = self.accounts.lock().await;

        Ok(accounts
            .values()
            .filter(|account| {
                if let Some(DeletionInfo::Scheduled { after }) = &account.deletion {
                    after <= &now
                } else {
                    false
                }
            })
            .cloned()
            .collect())
    }

    // Save account
    #[cfg(any(test, feature = "test-fixtures"))]
    async fn save_account(&self, account: &Account) -> Result<()> {
        let mut accounts = self.accounts.lock().await;
        let mut account = account.clone();

        // Lockout and deletion are written only through their own ops, so a
        // stale whole-document save can neither reset the counter nor
        // cancel or revive a deletion. An update keeps the stored values; an
        // insert stores none, as the MongoDB driver (which leaves both out of
        // its upsert `$set`) does.
        let stored = accounts.get(&account.id);
        account.lockout = stored.and_then(|stored| stored.lockout.clone());
        account.deletion = stored.and_then(|stored| stored.deletion.clone());

        // A copy that says "no email" never writes the email fields of a row
        // that exists: it may have been loaded before the first-email op
        // gave the account its address, and would put the stand-in back. An
        // insert still stores them, as the MongoDB driver's `$setOnInsert`
        // does.
        if account.email_absent {
            if let Some(stored) = stored {
                account.email = stored.email.clone();
                account.email_normalised = stored.email_normalised.clone();
                account.email_absent = stored.email_absent;
            }
        }

        // The MongoDB driver's two unique email indexes: a save that would
        // give this account an address another account holds, in either
        // field, fails with the error that driver's write gives, and stores
        // nothing.
        let taken = accounts.values().any(|other| {
            other.id != account.id
                && (same_address(&other.email, &account.email)
                    || same_address(&other.email_normalised, &account.email_normalised))
        });
        if taken {
            return Err(create_database_error!("find_one", "accounts"));
        }

        accounts.insert(account.id.to_string(), account);
        Ok(())
    }

    /// Overwrite the deletion state, and nothing else
    async fn set_account_deletion(&self, id: &str, deletion: Option<DeletionInfo>) -> Result<()> {
        let mut accounts = self.accounts.lock().await;
        let account = accounts
            .get_mut(id)
            .ok_or_else(|| create_error!(UnknownUser))?;

        account.deletion = deletion;
        Ok(())
    }

    /// Atomically store a new deletion request
    async fn request_account_deletion(&self, id: &str, deletion: DeletionInfo) -> Result<()> {
        let mut accounts = self.accounts.lock().await;

        // A missing account is `InvalidOperation` too, not `UnknownUser`: the
        // MongoDB filter cannot tell it apart from a refused one, and the
        // drivers must agree. The caller has loaded the account already.
        let account = accounts
            .get_mut(id)
            .ok_or_else(|| create_error!(InvalidOperation))?;

        // The same conditions as the MongoDB filter, checked and applied
        // under one lock
        let open = matches!(
            account.deletion,
            None | Some(DeletionInfo::WaitingForVerification { .. })
        );

        if account.disabled || !open {
            return Err(create_error!(InvalidOperation));
        }

        account.deletion = Some(deletion);
        Ok(())
    }

    /// Atomically confirm a pending deletion
    async fn claim_account_deletion(&self, token: &str) -> Result<Account> {
        let now = Timestamp::now_utc();
        let mut accounts = self.accounts.lock().await;

        // The same conditions as the MongoDB filter, checked and applied
        // under one lock
        let account = accounts
            .values_mut()
            .find(|account| !account.disabled && pending_deletion_matches(account, token, now))
            .ok_or_else(|| create_error!(InvalidToken))?;

        account.deletion = Some(DeletionInfo::Scheduled { after: now });
        account.disabled = true;
        Ok(account.clone())
    }

    /// Atomically cancel a pending deletion
    async fn cancel_account_deletion(&self, account_id: &str) -> Result<Option<DeletionInfo>> {
        let mut accounts = self.accounts.lock().await;
        let Some(account) = accounts.get_mut(account_id) else {
            return Ok(None);
        };

        // Only a pending deletion is cancelled; Scheduled and Deleted stay
        if matches!(
            account.deletion,
            Some(DeletionInfo::WaitingForVerification { .. })
        ) {
            Ok(account.deletion.take())
        } else {
            Ok(None)
        }
    }

    /// Remove the linked Google and Apple ids, and nothing else
    async fn unlink_account_oauth(&self, id: &str) -> Result<()> {
        let mut accounts = self.accounts.lock().await;
        let account = accounts
            .get_mut(id)
            .ok_or_else(|| create_error!(UnknownUser))?;

        account.google_id = None;
        account.apple_id = None;
        Ok(())
    }

    /// Atomically count one failed attempt, with no lock check
    async fn bump_lockout_count(&self, id: &str) -> Result<Account> {
        let mut accounts = self.accounts.lock().await;
        let account = accounts
            .get_mut(id)
            .ok_or_else(|| create_error!(UnknownUser))?;

        count_lockout_attempt(account, Timestamp::now_utc());
        Ok(account.clone())
    }

    /// Atomically reserve one attempt on an account that is not locked
    async fn reserve_lockout_attempt(&self, id: &str) -> Result<Account> {
        let now = Timestamp::now_utc();
        let mut accounts = self.accounts.lock().await;

        // A missing account is `LockedOut` too: the MongoDB filter cannot
        // tell it apart from a locked one, and the drivers must agree
        let account = accounts
            .get_mut(id)
            .ok_or_else(|| create_error!(LockedOut))?;

        // Refuse without any change, so a refused attempt never extends the
        // lockout
        if let Some(Lockout {
            expiry: Some(expiry),
            ..
        }) = &account.lockout
        {
            if *expiry > now {
                return Err(create_error!(LockedOut));
            }
        }

        count_lockout_attempt(account, now);
        Ok(account.clone())
    }

    /// Overwrite the lockout, and nothing else
    async fn set_lockout(&self, id: &str, lockout: Option<Lockout>) -> Result<()> {
        let mut accounts = self.accounts.lock().await;
        let account = accounts
            .get_mut(id)
            .ok_or_else(|| create_error!(UnknownUser))?;

        account.lockout = lockout;
        Ok(())
    }

    /// Atomically remove one recovery code
    async fn consume_recovery_code(&self, id: &str, code: &str) -> Result<()> {
        let mut accounts = self.accounts.lock().await;
        let account = accounts
            .get_mut(id)
            .ok_or_else(|| create_error!(InvalidToken))?;

        if !account.mfa.recovery_codes.iter().any(|stored| stored == code) {
            return Err(create_error!(InvalidToken));
        }

        // Every copy goes, as with MongoDB's `$pull`
        account.mfa.recovery_codes.retain(|stored| stored != code);
        Ok(())
    }

    /// Overwrite the password reset, and nothing else
    async fn set_password_reset(&self, id: &str, reset: Option<PasswordReset>) -> Result<()> {
        let mut accounts = self.accounts.lock().await;
        let account = accounts
            .get_mut(id)
            .ok_or_else(|| create_error!(UnknownUser))?;

        account.password_reset = reset;
        Ok(())
    }

    /// Overwrite the email verification, and nothing else
    async fn set_email_verification(
        &self,
        id: &str,
        verification: &EmailVerification,
    ) -> Result<()> {
        let mut accounts = self.accounts.lock().await;
        let account = accounts
            .get_mut(id)
            .ok_or_else(|| create_error!(UnknownUser))?;

        account.verification = verification.clone();
        Ok(())
    }

    /// Atomically give an account that has no email its first address
    async fn set_account_email_if_absent(
        &self,
        id: &str,
        email: &str,
        email_normalised: &str,
    ) -> Result<bool> {
        // The same conditions as the MongoDB filter and its two unique
        // indexes, checked and applied under one lock
        let mut accounts = self.accounts.lock().await;

        let taken = accounts.values().any(|other| {
            other.id != id
                && (same_address(&other.email, email)
                    || same_address(&other.email_normalised, email_normalised))
        });
        if taken {
            return Ok(false);
        }

        match accounts.get_mut(id) {
            Some(account)
                if account.email_absent
                    && !matches!(account.deletion, Some(DeletionInfo::Deleted)) =>
            {
                account.email = email.to_string();
                account.email_normalised = email_normalised.to_string();
                account.email_absent = false;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Undo a failed sign-up: remove the account row it just inserted
    async fn rollback_signup_account(&self, id: &str) -> Result<bool> {
        let mut accounts = self.accounts.lock().await;

        // As the MongoDB filter: never an account that has a password
        if accounts.get(id).is_some_and(|account| account.password_absent) {
            accounts.remove(id);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Atomically turn a guest's account into a full one
    async fn upgrade_guest_account(
        &self,
        id: &str,
        email: &str,
        email_normalised: &str,
        password_hash: &str,
    ) -> Result<bool> {
        // The same conditions as the MongoDB filter and its two unique
        // indexes, checked and applied under one lock
        let mut accounts = self.accounts.lock().await;

        let taken = accounts.values().any(|other| {
            other.id != id
                && (same_address(&other.email, email)
                    || same_address(&other.email_normalised, email_normalised))
        });
        if taken {
            return Ok(false);
        }

        match accounts.get_mut(id) {
            Some(account)
                if account.email_absent
                    && account.password_absent
                    && !account.disabled
                    && account.deletion.is_none() =>
            {
                account.email = email.to_string();
                account.email_normalised = email_normalised.to_string();
                account.email_absent = false;
                account.password = password_hash.to_string();
                account.password_absent = false;
                account.verification = EmailVerification::Verified;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Remove a guest's account row
    async fn delete_guest_account(&self, id: &str) -> Result<bool> {
        let mut accounts = self.accounts.lock().await;

        // As the MongoDB filter: never an account that has a password or an
        // email
        if accounts
            .get(id)
            .is_some_and(|account| account.password_absent && account.email_absent)
        {
            accounts.remove(id);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Insert a new account; an id or an address that is taken is an error
    async fn insert_account(&self, account: &Account) -> Result<()> {
        let mut accounts = self.accounts.lock().await;

        // The MongoDB driver's `_id` index and its two unique email
        // indexes: either refusal is the error that driver's insert gives,
        // and stores nothing
        if accounts.contains_key(&account.id)
            || address_taken(
                &accounts,
                &account.id,
                &account.email,
                &account.email_normalised,
            )
        {
            return Err(create_database_error!("insert_one", "accounts"));
        }

        // As an insert through `save_account`: a new row stores no lockout
        // and no deletion
        let mut account = account.clone();
        account.lockout = None;
        account.deletion = None;

        accounts.insert(account.id.to_string(), account);
        Ok(())
    }

    /// Replace the password, if the stored hash is still the expected one
    async fn replace_account_password(
        &self,
        id: &str,
        expected_hash: &str,
        new_hash: &str,
    ) -> Result<bool> {
        // The same conditions as the MongoDB filter, checked and applied
        // under one lock
        let mut accounts = self.accounts.lock().await;

        match accounts.get_mut(id) {
            Some(account) if account.password == expected_hash && !account.password_absent => {
                account.password = new_hash.to_string();
                account.password_absent = false;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Give an account that has no usable password its first one
    async fn set_first_account_password(&self, id: &str, new_hash: &str) -> Result<bool> {
        let mut accounts = self.accounts.lock().await;

        // As the MongoDB filter: only while the flag is still set
        match accounts.get_mut(id) {
            Some(account) if account.password_absent => {
                account.password = new_hash.to_string();
                account.password_absent = false;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Spend a password reset token: set the password and clear the reset
    async fn complete_password_reset(
        &self,
        id: &str,
        token: &str,
        new_hash: &str,
        now: Timestamp,
    ) -> Result<bool> {
        let mut accounts = self.accounts.lock().await;
        let Some(account) = accounts.get_mut(id) else {
            return Ok(false);
        };

        // The same conditions as the MongoDB filter: this token, and an
        // expiry not yet passed (inclusive, as `$gte` is). The expiry is
        // checked here although `fetch_account_with_password_reset` in this
        // driver does not look at it.
        let live = matches!(
            &account.password_reset,
            Some(reset) if reset.token == token && reset.expiry >= now
        );
        if !live {
            return Ok(false);
        }

        account.password = new_hash.to_string();
        account.password_absent = false;
        account.password_reset = None;
        Ok(true)
    }

    /// Mark the email verified, if a verification is pending
    async fn verify_account_email_if_pending(&self, id: &str) -> Result<bool> {
        let mut accounts = self.accounts.lock().await;

        // As the MongoDB filter: only `Pending`, never a move in progress
        match accounts.get_mut(id) {
            Some(account) if matches!(account.verification, EmailVerification::Pending { .. }) => {
                account.verification = EmailVerification::Verified;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Replace a pending email verification with a new one
    async fn renew_pending_verification(
        &self,
        id: &str,
        verification: &EmailVerification,
    ) -> Result<bool> {
        let mut accounts = self.accounts.lock().await;

        // As the MongoDB filter: only while the stored one is `Pending`
        match accounts.get_mut(id) {
            Some(account) if matches!(account.verification, EmailVerification::Pending { .. }) => {
                account.verification = verification.clone();
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Start the sign-up of an unverified account over
    async fn reset_pending_signup(
        &self,
        id: &str,
        random_hash: &str,
        verification: &EmailVerification,
    ) -> Result<bool> {
        // The same conditions as the MongoDB filter, checked and applied
        // under one lock
        let mut accounts = self.accounts.lock().await;

        match accounts.get_mut(id) {
            Some(account)
                if pending_without_totp(account)
                    && account.google_id.is_none()
                    && account.apple_id.is_none() =>
            {
                account.password = random_hash.to_string();
                account.password_absent = true;
                account.verification = verification.clone();
                account.password_reset = None;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Spend a pending email verification token
    async fn confirm_email_verification(&self, id: &str, token: &str) -> Result<bool> {
        let mut accounts = self.accounts.lock().await;
        let Some(account) = accounts.get_mut(id) else {
            return Ok(false);
        };

        // The same conditions as the MongoDB filter, checked and applied
        // under one lock
        let pending = matches!(
            &account.verification,
            EmailVerification::Pending { token: stored, .. } if stored == token
        );
        if !pending {
            return Ok(false);
        }

        account.verification = EmailVerification::Verified;
        Ok(true)
    }

    /// Spend an email move token: store the new address, verified
    async fn confirm_email_move(
        &self,
        id: &str,
        token: &str,
        email: &str,
        email_normalised: &str,
    ) -> Result<bool> {
        // The same conditions as the MongoDB filter and its two unique
        // indexes, checked and applied under one lock
        let mut accounts = self.accounts.lock().await;

        let moving = accounts.get(id).is_some_and(|account| {
            !account.email_absent
                && matches!(
                    &account.verification,
                    EmailVerification::Moving { token: stored, .. } if stored == token
                )
        });
        if !moving || address_taken(&accounts, id, email, email_normalised) {
            return Ok(false);
        }

        let Some(account) = accounts.get_mut(id) else {
            return Ok(false);
        };

        account.email = email.to_string();
        account.email_normalised = email_normalised.to_string();
        account.verification = EmailVerification::Verified;
        Ok(true)
    }

    /// Overwrite the email of an account that has one
    async fn set_account_email(
        &self,
        id: &str,
        email: &str,
        email_normalised: &str,
    ) -> Result<bool> {
        let mut accounts = self.accounts.lock().await;

        // As the MongoDB filter: a row that exists and has an email. The
        // filter is looked at before the indexes, so a missing row is
        // `Ok(false)` whatever the address.
        let has_email = accounts
            .get(id)
            .is_some_and(|account| !account.email_absent);
        if !has_email {
            return Ok(false);
        }

        // The unique indexes: an address another account holds fails with
        // the error that driver's write gives, and stores nothing
        if address_taken(&accounts, id, email, email_normalised) {
            return Err(create_database_error!("update_one", "accounts"));
        }

        let Some(account) = accounts.get_mut(id) else {
            return Ok(false);
        };

        account.email = email.to_string();
        account.email_normalised = email_normalised.to_string();
        Ok(true)
    }

    /// Store a new pending TOTP secret, unless TOTP is enabled
    async fn begin_totp_setup(&self, id: &str, secret: &str) -> Result<bool> {
        let mut accounts = self.accounts.lock().await;

        // As the MongoDB filter: refused once TOTP is on
        match accounts.get_mut(id) {
            Some(account) if !matches!(account.mfa.totp_token, Totp::Enabled { .. }) => {
                account.mfa.totp_token = Totp::Pending {
                    secret: secret.to_string(),
                };
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Turn the pending TOTP secret into the enabled one
    async fn enable_totp(&self, id: &str, secret: &str) -> Result<bool> {
        let mut accounts = self.accounts.lock().await;
        let Some(account) = accounts.get_mut(id) else {
            return Ok(false);
        };

        // As the MongoDB filter: pending, with the secret the code was
        // checked against
        let pending = matches!(
            &account.mfa.totp_token,
            Totp::Pending { secret: stored } if stored == secret
        );
        if !pending {
            return Ok(false);
        }

        account.mfa.totp_token = Totp::Enabled {
            secret: secret.to_string(),
        };
        Ok(true)
    }

    /// Remove TOTP, and nothing else
    async fn disable_totp(&self, id: &str) -> Result<bool> {
        let mut accounts = self.accounts.lock().await;
        let Some(account) = accounts.get_mut(id) else {
            return Ok(false);
        };

        account.mfa.totp_token = Totp::Disabled;
        Ok(true)
    }

    /// Overwrite the recovery codes, and nothing else
    async fn set_recovery_codes(&self, id: &str, codes: &[String]) -> Result<bool> {
        let mut accounts = self.accounts.lock().await;
        let Some(account) = accounts.get_mut(id) else {
            return Ok(false);
        };

        account.mfa.recovery_codes = codes.to_vec();
        Ok(true)
    }

    /// Overwrite `disabled`; enabling is refused once deletion is confirmed
    async fn set_account_disabled(&self, id: &str, disabled: bool) -> Result<bool> {
        let mut accounts = self.accounts.lock().await;
        let Some(account) = accounts.get_mut(id) else {
            return Ok(false);
        };

        // As the MongoDB filter: an account whose deletion is confirmed or
        // done stays disabled until it is purged
        let held = matches!(
            account.deletion,
            Some(DeletionInfo::Scheduled { .. } | DeletionInfo::Deleted)
        );
        if !disabled && held {
            return Ok(false);
        }

        account.disabled = disabled;
        Ok(true)
    }

    /// Store the linked Google account id, and return the stored account
    async fn link_account_google(&self, id: &str, google_id: &str) -> Result<Account> {
        let mut accounts = self.accounts.lock().await;
        let account = accounts
            .get_mut(id)
            .filter(|account| account.deletion != Some(DeletionInfo::Deleted))
            .ok_or_else(|| create_error!(UnknownUser))?;

        account.google_id = Some(google_id.to_string());
        Ok(account.clone())
    }

    /// Store the linked Apple user id, and return the stored account
    async fn link_account_apple(&self, id: &str, apple_id: &str) -> Result<Account> {
        let mut accounts = self.accounts.lock().await;
        let account = accounts
            .get_mut(id)
            .filter(|account| account.deletion != Some(DeletionInfo::Deleted))
            .ok_or_else(|| create_error!(UnknownUser))?;

        account.apple_id = Some(apple_id.to_string());
        Ok(account.clone())
    }

    /// Give an unverified account to a Google sign-in
    async fn claim_pending_account_google(
        &self,
        id: &str,
        google_id: &str,
        random_hash: &str,
    ) -> Result<Account> {
        // The same conditions as the MongoDB filter, checked and applied
        // under one lock
        let mut accounts = self.accounts.lock().await;
        let account = accounts
            .get_mut(id)
            .filter(|account| {
                pending_without_totp(account)
                    && account.deletion != Some(DeletionInfo::Deleted)
                    && account.apple_id.is_none()
                    && none_or_this_id(&account.google_id, google_id)
            })
            .ok_or_else(|| create_error!(UnknownUser))?;

        account.google_id = Some(google_id.to_string());
        verify_without_password(account, random_hash);
        Ok(account.clone())
    }

    /// Give an unverified account to a Sign in with Apple
    async fn claim_pending_account_apple(
        &self,
        id: &str,
        apple_id: &str,
        random_hash: &str,
    ) -> Result<Account> {
        // The same conditions as the MongoDB filter, checked and applied
        // under one lock
        let mut accounts = self.accounts.lock().await;
        let account = accounts
            .get_mut(id)
            .filter(|account| {
                pending_without_totp(account)
                    && account.deletion != Some(DeletionInfo::Deleted)
                    && account.google_id.is_none()
                    && none_or_this_id(&account.apple_id, apple_id)
            })
            .ok_or_else(|| create_error!(UnknownUser))?;

        account.apple_id = Some(apple_id.to_string());
        verify_without_password(account, random_hash);
        Ok(account.clone())
    }
}

/// Whether the account waits for its first verification and TOTP is not on
fn pending_without_totp(account: &Account) -> bool {
    matches!(account.verification, EmailVerification::Pending { .. })
        && !matches!(account.mfa.totp_token, Totp::Enabled { .. })
}

/// Whether no provider id is stored, or the one that is stored is this one
fn none_or_this_id(stored: &Option<String>, provider_id: &str) -> bool {
    stored.as_deref().is_none_or(|stored| stored == provider_id)
}

/// Mark the account verified and leave it with no usable password and no
/// password reset
fn verify_without_password(account: &mut Account, random_hash: &str) {
    account.verification = EmailVerification::Verified;
    account.password = random_hash.to_string();
    account.password_absent = true;
    account.password_reset = None;
}

/// Whether two addresses are the same to the unique email indexes, which
/// ignore letter case (collation strength 2)
fn same_address(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Whether an account other than `id` holds the address, in either field
fn address_taken(
    accounts: &HashMap<String, Account>,
    id: &str,
    email: &str,
    email_normalised: &str,
) -> bool {
    accounts.values().any(|other| {
        other.id != id
            && (same_address(&other.email, email)
                || same_address(&other.email_normalised, email_normalised))
    })
}

/// Whether the account holds a pending deletion with this token that has not
/// expired. The expiry is inclusive, as MongoDB's `$gte` is.
fn pending_deletion_matches(account: &Account, token_to_match: &str, now: Timestamp) -> bool {
    matches!(
        &account.deletion,
        Some(DeletionInfo::WaitingForVerification { token, expiry })
            if token == token_to_match && *expiry >= now
    )
}

/// Count one failed attempt and set the expiry from the new count `n`:
/// `n >= 5` locks for 1 hour, `n == 4` for 5 minutes, `n == 3` for 1 minute,
/// and any other count keeps the current expiry
fn count_lockout_attempt(account: &mut Account, now: Timestamp) {
    let attempts = account
        .lockout
        .as_ref()
        .map(|lockout| lockout.attempts)
        .unwrap_or(0)
        .saturating_add(1);

    let expiry = if attempts >= 5 {
        Some(now + Duration::hours(1))
    } else if attempts == 4 {
        Some(now + Duration::minutes(5))
    } else if attempts == 3 {
        Some(now + Duration::minutes(1))
    } else {
        account.lockout.as_ref().and_then(|lockout| lockout.expiry)
    };

    account.lockout = Some(Lockout { attempts, expiry });
}
