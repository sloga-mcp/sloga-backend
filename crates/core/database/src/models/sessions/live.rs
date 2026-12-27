//! A session is only as good as the account behind it. A token that still
//! has its session row is refused here once the account is disabled, gone,
//! or confirmed for deletion.
use revolt_result::{ErrorType, Result};

use crate::{Account, Database, DeletionInfo, Session};

/// What the account behind a session says about it
#[derive(Debug, Clone)]
pub enum SessionGate {
    /// The session may be used
    Live(Session, Account),
    /// The session exists but its account is gone, disabled, or its
    /// deletion is confirmed or finished
    Refused(Session),
}

/// Whether an account still lets its sessions in
///
/// False for a disabled account and for a deletion that is `Scheduled` or
/// `Deleted`. A deletion still waiting for its email confirmation passes:
/// the account is in use until the owner confirms. Nothing else is read,
/// so an unverified email or an email move in progress changes nothing.
pub fn account_admits_session(account: &Account) -> bool {
    // Every state is named, so a new one has to be placed here before it compiles
    let deletion_refuses = match &account.deletion {
        None | Some(DeletionInfo::WaitingForVerification { .. }) => false,
        Some(DeletionInfo::Scheduled { .. }) | Some(DeletionInfo::Deleted) => true,
    };

    !account.disabled && !deletion_refuses
}

/// Find the session a token belongs to, and what its account says about it
///
/// An error means the token is not a session (`InvalidSession`, as
/// `fetch_session_by_token` gives it) or a read failed. Neither error is
/// mapped here. A session that was found is never an error: when its
/// account is missing or refuses it, that is `SessionGate::Refused`.
pub async fn fetch_session_gate(db: &Database, token: &str) -> Result<SessionGate> {
    let session = db.fetch_session_by_token(token).await?;
    let account = db.fetch_account(&session.user_id).await;

    gate_verdict(session, account)
}

/// What the read of the account behind a found session decides
///
/// Any failed read other than a missing row stays an error: a database
/// that cannot answer signs nobody out.
fn gate_verdict(session: Session, account: Result<Account>) -> Result<SessionGate> {
    match account {
        Ok(account) if account_admits_session(&account) => Ok(SessionGate::Live(session, account)),
        Ok(_) => Ok(SessionGate::Refused(session)),
        Err(error) => match error.error_type {
            // No account row. Passed on as an error it would be answered as
            // a failed read, not as a session that no longer works.
            ErrorType::UnknownUser => Ok(SessionGate::Refused(session)),
            _ => Err(error),
        },
    }
}

/// Find the session a token belongs to, only if its account lets it in
///
/// A refused session is `InvalidSession`, the answer an unknown token gets.
/// Errors are not mapped: apply `credential_lookup_error` where it was
/// applied to `fetch_session_by_token`.
pub async fn fetch_live_session_by_token(db: &Database, token: &str) -> Result<(Session, Account)> {
    match fetch_session_gate(db, token).await? {
        SessionGate::Live(session, account) => Ok((session, account)),
        SessionGate::Refused(_) => Err(create_error!(InvalidSession)),
    }
}

#[cfg(test)]
mod tests {
    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_result::ErrorType;

    use super::{
        account_admits_session, fetch_live_session_by_token, fetch_session_gate, gate_verdict,
        SessionGate,
    };
    use crate::{Account, Database, DeletionInfo, EmailVerification, Session};

    /// 2100-01-01
    fn far_future() -> Timestamp {
        Timestamp::UNIX_EPOCH
            .checked_add(Duration::milliseconds(4_102_444_800_000))
            .unwrap()
    }

    /// An account in good standing
    fn account(id: &str) -> Account {
        Account {
            id: id.to_string(),
            email: format!("{id}@example.test"),
            email_normalised: format!("{id}@example.test"),
            password: "hash".to_string(),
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

    /// A guest's account: no email and no password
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

    fn session(id: &str, user_id: &str, guest: bool) -> Session {
        Session {
            id: id.to_string(),
            user_id: user_id.to_string(),
            token: format!("token-{id}"),
            name: "test".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: None,
            guest,
        }
    }

    /// A deletion the owner asked for and has not confirmed yet
    fn waiting() -> DeletionInfo {
        DeletionInfo::WaitingForVerification {
            token: "deletion-token".to_string(),
            expiry: far_future(),
        }
    }

    /// A deletion the owner confirmed
    fn scheduled() -> DeletionInfo {
        DeletionInfo::Scheduled {
            after: far_future(),
        }
    }

    /// Store an account in the given deletion state, and a session of it.
    /// An insert stores no deletion, so that is written by its own op.
    async fn plant(db: &Database, account: &Account, session: &Session) {
        db.insert_account(account).await.unwrap();
        if account.deletion.is_some() {
            db.set_account_deletion(&account.id, account.deletion.clone())
                .await
                .unwrap();
        }
        db.insert_session(session).await.unwrap();

        // Prove the fixture: the row reads back in the state asked for
        let stored = db.fetch_account(&account.id).await.unwrap();
        assert_eq!(stored.disabled, account.disabled);
        assert_eq!(stored.deletion, account.deletion);
    }

    /// The gate lets the session in with its own account, and so does the wrapper
    async fn assert_live(db: &Database, session: &Session, case: &str) {
        match fetch_session_gate(db, &session.token).await {
            Ok(SessionGate::Live(found, account)) => {
                assert_eq!(found.id, session.id, "{case}");
                assert_eq!(found.guest, session.guest, "{case}");
                assert_eq!(account.id, session.user_id, "{case}");
            }
            Ok(SessionGate::Refused(_)) => panic!("{case}: the session was refused"),
            Err(error) => panic!("{case}: the lookup failed with {:?}", error.error_type),
        }

        match fetch_live_session_by_token(db, &session.token).await {
            Ok((found, account)) => {
                assert_eq!(found.id, session.id, "{case}");
                assert_eq!(account.id, session.user_id, "{case}");
            }
            Err(error) => panic!("{case}: refused with {:?}", error.error_type),
        }
    }

    /// The gate refuses the session it found, and the wrapper answers as
    /// it does for a token nobody holds
    async fn assert_refused(db: &Database, session: &Session, case: &str) {
        match fetch_session_gate(db, &session.token).await {
            Ok(SessionGate::Refused(found)) => assert_eq!(found.id, session.id, "{case}"),
            Ok(SessionGate::Live(..)) => panic!("{case}: the session was let in"),
            Err(error) => panic!(
                "{case}: a refusal must not be an error, got {:?}",
                error.error_type
            ),
        }

        match fetch_live_session_by_token(db, &session.token).await {
            Err(error) => assert!(
                matches!(error.error_type, ErrorType::InvalidSession),
                "{case}: expected InvalidSession, got {:?}",
                error.error_type
            ),
            Ok(_) => panic!("{case}: the session was let in"),
        }
    }

    #[test]
    fn only_a_disabled_account_or_a_confirmed_deletion_refuses() {
        let plain = account("01GATETABLE000000000000000");

        let cases = [
            ("no deletion", plain.clone(), true),
            (
                "disabled",
                Account {
                    disabled: true,
                    ..plain.clone()
                },
                false,
            ),
            (
                "deletion scheduled",
                Account {
                    deletion: Some(scheduled()),
                    ..plain.clone()
                },
                false,
            ),
            (
                "deleted",
                Account {
                    deletion: Some(DeletionInfo::Deleted),
                    ..plain.clone()
                },
                false,
            ),
            (
                "deletion waiting for its confirmation",
                Account {
                    deletion: Some(waiting()),
                    ..plain.clone()
                },
                true,
            ),
            (
                "email not verified yet",
                Account {
                    verification: EmailVerification::Pending {
                        token: "verify-token".to_string(),
                        expiry: far_future(),
                    },
                    ..plain.clone()
                },
                true,
            ),
            (
                "email move in progress",
                Account {
                    verification: EmailVerification::Moving {
                        new_email: "new@example.test".to_string(),
                        token: "move-token".to_string(),
                        expiry: far_future(),
                    },
                    ..plain.clone()
                },
                true,
            ),
            (
                "guest account",
                guest_account("01GATETABLEGUEST0000000000"),
                true,
            ),
            // What a confirmed deletion stores: both at once
            (
                "disabled and deletion scheduled",
                Account {
                    disabled: true,
                    deletion: Some(scheduled()),
                    ..plain.clone()
                },
                false,
            ),
            (
                "disabled with a deletion waiting for its confirmation",
                Account {
                    disabled: true,
                    deletion: Some(waiting()),
                    ..plain.clone()
                },
                false,
            ),
        ];

        for (case, account, admitted) in cases {
            assert_eq!(account_admits_session(&account), admitted, "{case}");
        }
    }

    /// A read that failed is passed on as it is. Turned into a refusal it
    /// would sign everyone out whenever the database cannot answer. No
    /// driver fails on demand, so the verdict is driven directly.
    #[test]
    fn a_failed_account_read_is_an_error_and_never_a_refusal() {
        let held = session("01GATEVERDICTSESSION000000", "01GATEVERDICTACCOUNT000000", false);

        let failed = gate_verdict(
            held.clone(),
            Err(create_database_error!("find_one", "accounts")),
        );
        assert!(
            matches!(&failed, Err(error) if matches!(error.error_type, ErrorType::DatabaseError { .. })),
            "{failed:?}"
        );

        // The controls: a missing row refuses, a good account admits
        let missing = gate_verdict(held.clone(), Err(create_error!(UnknownUser)));
        assert!(
            matches!(missing, Ok(SessionGate::Refused(_))),
            "{missing:?}"
        );

        let found = gate_verdict(held, Ok(account("01GATEVERDICTACCOUNT000000")));
        assert!(matches!(found, Ok(SessionGate::Live(..))), "{found:?}");
    }

    #[tokio::test]
    async fn unknown_token_is_an_invalid_session() {
        database_test!(|db| async move {
            // Something is stored, so the token is not refused for want of rows
            let acct = account("01GATEUNKNOWNACCOUNT000000");
            let held = session("01GATEUNKNOWNSESSION000000", &acct.id, false);
            plant(&db, &acct, &held).await;

            match fetch_session_gate(&db, "token-nobody-holds").await {
                Err(error) => assert!(
                    matches!(error.error_type, ErrorType::InvalidSession),
                    "expected InvalidSession, got {:?}",
                    error.error_type
                ),
                Ok(gate) => panic!("an unknown token found {gate:?}"),
            }

            match fetch_live_session_by_token(&db, "token-nobody-holds").await {
                Err(error) => assert!(
                    matches!(error.error_type, ErrorType::InvalidSession),
                    "expected InvalidSession, got {:?}",
                    error.error_type
                ),
                Ok((found, _)) => panic!("an unknown token found session {}", found.id),
            }
        });
    }

    #[tokio::test]
    async fn session_of_an_account_in_good_standing_is_live() {
        database_test!(|db| async move {
            // No user row is stored: the gate reads the account only, as
            // for an account that has not picked a username yet
            let acct = account("01GATELIVEACCOUNT000000000");
            let held = session("01GATELIVESESSION000000000", &acct.id, false);
            plant(&db, &acct, &held).await;

            assert_live(&db, &held, "account in good standing").await;
        });
    }

    #[tokio::test]
    async fn session_without_an_account_row_is_refused() {
        database_test!(|db| async move {
            let orphan = session(
                "01GATEORPHANSESSION0000000",
                "01GATEORPHANNOACCOUNT00000",
                false,
            );
            db.insert_session(&orphan).await.unwrap();

            // Another account exists: the gate reads the session's own
            let bystander = account("01GATEORPHANBYSTANDER00000");
            let bystander_session = session("01GATEORPHANBYSTANDERSESSN", &bystander.id, false);
            plant(&db, &bystander, &bystander_session).await;

            assert_refused(&db, &orphan, "no account row").await;
            assert_live(&db, &bystander_session, "bystander").await;
        });
    }

    #[tokio::test]
    async fn session_of_a_disabled_account_is_refused() {
        database_test!(|db| async move {
            let acct = Account {
                disabled: true,
                ..account("01GATEDISABLEDACCOUNT00000")
            };
            let held = session("01GATEDISABLEDSESSION00000", &acct.id, false);
            plant(&db, &acct, &held).await;

            let bystander = account("01GATEDISABLEDBYSTANDER000");
            let bystander_session = session("01GATEDISABLEDBYSTANDERSSN", &bystander.id, false);
            plant(&db, &bystander, &bystander_session).await;

            assert_refused(&db, &held, "disabled").await;
            assert_live(&db, &bystander_session, "bystander").await;
        });
    }

    #[tokio::test]
    async fn session_of_an_account_with_a_confirmed_deletion_is_refused() {
        database_test!(|db| async move {
            // Neither account is disabled, so it is the deletion that refuses
            let confirmed = Account {
                deletion: Some(scheduled()),
                ..account("01GATESCHEDULEDACCOUNT0000")
            };
            let confirmed_session = session("01GATESCHEDULEDSESSION0000", &confirmed.id, false);
            plant(&db, &confirmed, &confirmed_session).await;

            let deleted = Account {
                deletion: Some(DeletionInfo::Deleted),
                ..account("01GATEDELETEDACCOUNT000000")
            };
            let deleted_session = session("01GATEDELETEDSESSION000000", &deleted.id, false);
            plant(&db, &deleted, &deleted_session).await;

            assert_refused(&db, &confirmed_session, "deletion scheduled").await;
            assert_refused(&db, &deleted_session, "deleted").await;
        });
    }

    #[tokio::test]
    async fn session_of_an_account_with_an_unconfirmed_deletion_is_live() {
        database_test!(|db| async move {
            let acct = Account {
                deletion: Some(waiting()),
                ..account("01GATEWAITINGACCOUNT000000")
            };
            let held = session("01GATEWAITINGSESSION000000", &acct.id, false);
            plant(&db, &acct, &held).await;

            assert_live(&db, &held, "deletion waiting for its confirmation").await;
        });
    }

    #[tokio::test]
    async fn guest_session_with_its_guest_account_is_live() {
        database_test!(|db| async move {
            // The gate has no guest rule: that is the guards' business
            let acct = guest_account("01GATEGUESTACCOUNT00000000");
            let held = session("01GATEGUESTSESSION00000000", &acct.id, true);
            plant(&db, &acct, &held).await;

            assert_live(&db, &held, "guest").await;
        });
    }

    /// MongoDB only: older rows store `deletion: null` and others have no
    /// such key. Both mean no deletion. The reference driver has no raw
    /// document to hold a null.
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn stored_null_deletion_and_missing_key_are_both_live() {
        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };
            let accounts = mongo.col::<bson::Document>("accounts");

            let null = account("01GATENULLACCOUNT000000000");
            let null_session = session("01GATENULLSESSION000000000", &null.id, false);
            plant(&db, &null, &null_session).await;
            accounts
                .update_one(
                    bson::doc! { "_id": &null.id },
                    bson::doc! { "$set": { "deletion": bson::Bson::Null } },
                )
                .await
                .unwrap();

            let missing = account("01GATENOKEYACCOUNT00000000");
            let missing_session = session("01GATENOKEYSESSION00000000", &missing.id, false);
            plant(&db, &missing, &missing_session).await;

            // Prove the control: one explicit null, one absent key
            let raw = accounts
                .find_one(bson::doc! { "_id": &null.id })
                .await
                .unwrap()
                .expect("account exists");
            assert_eq!(raw.get("deletion"), Some(&bson::Bson::Null));
            let raw = accounts
                .find_one(bson::doc! { "_id": &missing.id })
                .await
                .unwrap()
                .expect("account exists");
            assert!(raw.get("deletion").is_none(), "deletion key must be absent");

            assert_live(&db, &null_session, "deletion stored as null").await;
            assert_live(&db, &missing_session, "no deletion key").await;
        });
    }
}
