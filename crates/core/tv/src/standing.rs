//! Whether a person's account is in use, suspended or leaving
//!
//! Always read from the account itself and never stored, so a lifted
//! suspension puts everything back by itself.

use revolt_database::{Database, DeletionInfo, User};
use revolt_models::v0::UserFlags;
use revolt_result::{ErrorType, Result};

/// State of the account behind a server or a share
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TvStanding {
    Ok,
    /// Suspended, banned or disabled: may come back
    Suspended,
    /// Deleted, or about to be
    Leaving,
}

/// Standing of the account `user_id`
///
/// An account that does not exist is `Leaving`. A database error is returned,
/// never read as good standing.
pub async fn standing(db: &Database, user_id: &str) -> Result<TvStanding> {
    match db.fetch_user(user_id).await {
        Ok(user) => standing_of(db, &user).await,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(TvStanding::Leaving),
        Err(error) => Err(error),
    }
}

/// As [`standing`], for a user that was already read
pub async fn standing_of(db: &Database, user: &User) -> Result<TvStanding> {
    if is_gone(user) {
        return Ok(TvStanding::Leaving);
    }

    let account = match db.fetch_account(&user.id).await {
        Ok(account) => account,
        Err(error) if matches!(error.error_type, ErrorType::UnknownUser) => {
            return Ok(TvStanding::Leaving)
        }
        Err(error) => return Err(error),
    };

    // First: scheduling a deletion disables the account as well
    if matches!(
        account.deletion,
        Some(DeletionInfo::Scheduled { .. } | DeletionInfo::Deleted)
    ) {
        return Ok(TvStanding::Leaving);
    }

    // The end of a timed suspension is not read here: the account stays
    // disabled until its owner signs in again
    let barred =
        UserFlags::SuspendedUntil as i32 | UserFlags::Banned as i32 | UserFlags::Spam as i32;
    if account.disabled || user.flags.unwrap_or_default() & barred != 0 {
        return Ok(TvStanding::Suspended);
    }

    Ok(TvStanding::Ok)
}

/// Whether only the empty shell of a deleted account is left
pub(crate) fn is_gone(user: &User) -> bool {
    user.flags.unwrap_or_default() & UserFlags::Deleted as i32 != 0
}

#[cfg(test)]
mod tests {
    use iso8601_timestamp::Timestamp;

    use super::*;
    use crate::testing::{test_db, OWNER};

    /// Fails if: any state of an account gives another standing than listed.
    #[tokio::test]
    async fn standing_follows_the_account() {
        let db = test_db().await;
        let after = Timestamp::now_utc();

        for (what, flags, disabled, deletion, expected) in [
            ("in use", None, false, None, TvStanding::Ok),
            ("no flags set", Some(0), false, None, TvStanding::Ok),
            (
                "deletion asked for, not confirmed",
                None,
                false,
                Some(DeletionInfo::WaitingForVerification {
                    token: "token".to_string(),
                    expiry: after,
                }),
                TvStanding::Ok,
            ),
            ("disabled", None, true, None, TvStanding::Suspended),
            (
                "suspended",
                Some(UserFlags::SuspendedUntil as i32),
                false,
                None,
                TvStanding::Suspended,
            ),
            (
                "banned",
                Some(UserFlags::Banned as i32),
                false,
                None,
                TvStanding::Suspended,
            ),
            (
                "removed as spam",
                Some(UserFlags::Spam as i32),
                false,
                None,
                TvStanding::Suspended,
            ),
            (
                "deletion scheduled",
                None,
                true,
                Some(DeletionInfo::Scheduled { after }),
                TvStanding::Leaving,
            ),
            (
                "suspended, then deletion scheduled",
                Some(UserFlags::SuspendedUntil as i32),
                true,
                Some(DeletionInfo::Scheduled { after }),
                TvStanding::Leaving,
            ),
            (
                "account deleted",
                None,
                false,
                Some(DeletionInfo::Deleted),
                TvStanding::Leaving,
            ),
            (
                "user deleted",
                Some(UserFlags::Deleted as i32),
                false,
                None,
                TvStanding::Leaving,
            ),
        ] {
            db.person_with(OWNER, |user| user.flags = flags, disabled, deletion)
                .await;
            assert_eq!(standing(&db, OWNER).await.unwrap(), expected, "{what}");
            db.forget(OWNER).await;
        }
    }

    /// Fails if: a missing user or a user with no account counts as in use.
    #[tokio::test]
    async fn a_missing_row_is_leaving() {
        let db = test_db().await;
        assert_eq!(standing(&db, OWNER).await.unwrap(), TvStanding::Leaving);

        db.insert_user(&crate::testing::user(OWNER)).await.unwrap();
        assert_eq!(standing(&db, OWNER).await.unwrap(), TvStanding::Leaving);

        db.insert_account(OWNER, false, None).await;
        assert_eq!(standing(&db, OWNER).await.unwrap(), TvStanding::Ok);
    }
}
