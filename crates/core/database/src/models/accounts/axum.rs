use axum::{extract::{FromRef, FromRequestParts}, http::request::Parts};

use revolt_result::{create_error, Error, Result};

use crate::{models::sessions::live_session_from_parts, Account, Database};

#[async_trait]
impl<S> FromRequestParts<S> for Account
where
    Database: FromRef<S>,
    S: Send + Sync
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self> {
        let db = Database::from_ref(state);

        // The session lookup reads the account too, so that copy is
        // returned and the account is not read a second time
        let Some((session, account)) = live_session_from_parts(parts, &db).await? else {
            return Err(create_error!(MissingHeaders));
        };

        // The refusal the `Session` extractor gives a guest, returned as it
        // is, a 403: a 401 would sign the guest out
        if session.guest {
            return Err(create_error!(GuestNotAllowed));
        }

        Ok(account)
    }
}

#[cfg(test)]
mod tests {
    use axum::{
        extract::FromRequestParts,
        http::{request::Parts, Request, StatusCode},
        response::IntoResponse,
    };
    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_result::ErrorType;

    use crate::{Account, Database, DeletionInfo, EmailVerification, Session};

    /// 2100-01-01
    fn far_future() -> Timestamp {
        Timestamp::UNIX_EPOCH
            .checked_add(Duration::milliseconds(4_102_444_800_000))
            .unwrap()
    }

    /// An account that lets its sessions through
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

    /// The head of a request that carries `token` as its session token
    fn request(token: &str) -> Parts {
        Request::builder()
            .header("x-session-token", token)
            .body(())
            .unwrap()
            .into_parts()
            .0
    }

    /// A stored account behind a stored session that carries the guest
    /// mark it is given
    async fn pair(db: &Database, tag: &str, guest: bool) -> (Account, Session) {
        let holder = account(&format!("01ACCOUNTAXUM{tag}"));
        db.insert_account(&holder).await.unwrap();
        let held = session(&format!("01SESSIONACCOUNTAXUM{tag}"), &holder.id, guest);
        db.save_session(&held).await.unwrap();

        (holder, held)
    }

    /// The session token is refused exactly as a token nobody holds is:
    /// `InvalidSession`, with the same status
    async fn assert_refused_as_an_unknown_token(db: &Database, token: &str, case: &str) {
        let mut parts = request("token-nobody-holds");
        let unknown = match Account::from_request_parts(&mut parts, db).await {
            Err(error) => {
                assert!(
                    matches!(error.error_type, ErrorType::InvalidSession),
                    "{case}: the control: expected InvalidSession, got {:?}",
                    error.error_type
                );
                error.into_response().status()
            }
            Ok(account) => panic!("{case}: an unknown token found account {}", account.id),
        };
        assert_eq!(unknown, StatusCode::UNAUTHORIZED, "{case}: the control");

        let mut parts = request(token);
        match Account::from_request_parts(&mut parts, db).await {
            Err(error) => {
                assert!(
                    matches!(error.error_type, ErrorType::InvalidSession),
                    "{case}: expected InvalidSession, got {:?}",
                    error.error_type
                );
                assert_eq!(error.into_response().status(), unknown, "{case}");
            }
            Ok(account) => panic!("{case}: account {} was let through", account.id),
        }
    }

    /// Fails if: the extractor stops returning the account behind an
    /// ordinary session, or returns another one.
    #[tokio::test]
    async fn account_behind_an_ordinary_session_is_returned() {
        database_test!(|db| async move {
            let (holder, held) = pair(&db, "ORDINARY", false).await;
            let (other, _) = pair(&db, "OTHER", false).await;
            assert_ne!(holder.id, other.id, "the control: two accounts are stored");

            let mut parts = request(&held.token);
            let found = Account::from_request_parts(&mut parts, &db)
                .await
                .expect("an ordinary session is accepted");
            assert_eq!(found.id, holder.id);
            assert_eq!(found.email, holder.email);
        });
    }

    /// Fails if: asking for an account's deletion, without confirming it,
    /// signs its sessions out.
    #[tokio::test]
    async fn account_is_returned_while_deletion_is_unconfirmed() {
        database_test!(|db| async move {
            let (holder, held) = pair(&db, "UNCONFIRMED", false).await;
            db.set_account_deletion(
                &holder.id,
                Some(DeletionInfo::WaitingForVerification {
                    token: "unconfirmed".to_string(),
                    expiry: far_future(),
                }),
            )
            .await
            .unwrap();

            let mut parts = request(&held.token);
            let found = Account::from_request_parts(&mut parts, &db)
                .await
                .expect("a session is accepted while the deletion is unconfirmed");
            assert_eq!(found.id, holder.id);
            assert!(
                matches!(
                    found.deletion,
                    Some(DeletionInfo::WaitingForVerification { .. })
                ),
                "the control: the deletion request is stored"
            );
        });
    }

    /// Fails if: a session is let through after its account is disabled,
    /// or once the account's deletion is confirmed or finished, or is
    /// answered differently from a token nobody holds.
    #[tokio::test]
    async fn session_refused_by_its_account_answers_as_an_unknown_token() {
        database_test!(|db| async move {
            for (tag, disabled, deletion) in [
                ("DISABLED", true, None),
                (
                    "SCHEDULED",
                    false,
                    Some(DeletionInfo::Scheduled {
                        after: far_future(),
                    }),
                ),
                ("DELETED", false, Some(DeletionInfo::Deleted)),
            ] {
                let (holder, held) = pair(&db, tag, false).await;

                let mut parts = request(&held.token);
                let found = Account::from_request_parts(&mut parts, &db)
                    .await
                    .unwrap_or_else(|error| {
                        panic!("{tag}: the control: refused: {:?}", error.error_type)
                    });
                assert_eq!(found.id, holder.id, "{tag}");

                if disabled {
                    assert!(
                        db.set_account_disabled(&holder.id, true).await.unwrap(),
                        "{tag}: the control: there is an account to disable"
                    );
                }
                let deleting = deletion.is_some();
                if deleting {
                    db.set_account_deletion(&holder.id, deletion).await.unwrap();
                }
                let stored = db.fetch_account(&holder.id).await.unwrap();
                assert_eq!(stored.disabled, disabled, "{tag}: the control: `disabled`");
                assert_eq!(
                    stored.deletion.is_some(),
                    deleting,
                    "{tag}: the control: the deletion state is stored"
                );

                assert_refused_as_an_unknown_token(&db, &held.token, tag).await;
            }
        });
    }

    /// Fails if: a session with no account row is answered differently
    /// from a token nobody holds (the account read's own `UnknownUser`
    /// would not be a 401).
    #[tokio::test]
    async fn session_with_no_account_row_answers_as_an_unknown_token() {
        database_test!(|db| async move {
            let held = session(
                "01SESSIONACCOUNTAXUMNOROW0",
                "01ACCOUNTAXUMNOROW00000000",
                false,
            );
            db.save_session(&held).await.unwrap();
            assert_eq!(
                db.fetch_session_by_token(&held.token).await.unwrap().id,
                held.id,
                "the control: the session is stored"
            );
            assert!(
                db.fetch_account(&held.user_id).await.is_err(),
                "the control: there is no account row"
            );

            assert_refused_as_an_unknown_token(&db, &held.token, "no account row").await;
        });
    }

    /// Fails if: a guest session reaches the account, or the refusal stops
    /// being `GuestNotAllowed` with a 403. The guest's account lets its
    /// sessions through, so the refusal is the guest rule's.
    #[tokio::test]
    async fn guest_session_is_refused_with_a_403() {
        database_test!(|db| async move {
            let (holder, held) = pair(&db, "GUEST", true).await;
            assert!(
                db.fetch_session_by_token(&held.token).await.unwrap().guest,
                "the control: the guest mark is stored"
            );
            assert_eq!(
                db.fetch_account(&holder.id).await.unwrap().id,
                holder.id,
                "the control: the account is stored"
            );

            let mut parts = request(&held.token);
            match Account::from_request_parts(&mut parts, &db).await {
                Err(error) => {
                    assert!(
                        matches!(error.error_type, ErrorType::GuestNotAllowed),
                        "expected GuestNotAllowed, got {:?}",
                        error.error_type
                    );
                    assert_eq!(error.into_response().status(), StatusCode::FORBIDDEN);
                }
                Ok(account) => panic!("guest account {} was let through", account.id),
            }
        });
    }

    /// Fails if: a request with no session token is answered with anything
    /// but `MissingHeaders`. A bot token is not a session token.
    #[tokio::test]
    async fn request_without_a_session_token_is_missing_headers() {
        database_test!(|db| async move {
            let bare = Request::builder().body(()).unwrap().into_parts().0;
            let bot = Request::builder()
                .header("x-bot-token", "token-of-a-bot")
                .body(())
                .unwrap()
                .into_parts()
                .0;

            for (case, mut parts) in [("no token", bare), ("bot token", bot)] {
                match Account::from_request_parts(&mut parts, &db).await {
                    Err(error) => assert!(
                        matches!(error.error_type, ErrorType::MissingHeaders),
                        "{case}: expected MissingHeaders, got {:?}",
                        error.error_type
                    ),
                    Ok(account) => panic!("{case}: found account {}", account.id),
                }
            }
        });
    }
}
