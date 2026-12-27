use axum::{extract::{FromRef, FromRequestParts}, http::request::Parts};

use revolt_result::{create_error, Error, Result};

use crate::{credential_lookup_error, fetch_live_session_by_token, Account, Database, Session};

/// The session lookup of one request, kept in the request's extensions
///
/// Extensions are keyed by type. This one is private to the module, so
/// nothing else can store a session and account under it.
#[derive(Clone)]
struct LiveSession(Session, Account);

/// Reads the `x-session-token` header. `Ok(None)` when the header is absent
/// or not valid text.
///
/// Otherwise the live session and its account, looked up once per request:
/// the pair is kept in `parts.extensions` and reused, so the extractors of
/// one request share a single lookup. Errors are already passed through
/// `credential_lookup_error`, so a database failure is a 500 and a dead or
/// refused session is `InvalidSession`.
///
/// Applies no guest rule: callers keep their own guest checks.
pub(crate) async fn live_session_from_parts(
    parts: &mut Parts,
    db: &Database,
) -> Result<Option<(Session, Account)>> {
    let Some(Ok(token)) = parts.headers.get("x-session-token").map(|v| v.to_str()) else {
        return Ok(None);
    };

    // Only a pair that was found for this same token is reused
    if let Some(LiveSession(session, account)) = parts.extensions.get::<LiveSession>() {
        if session.token == token {
            return Ok(Some((session.clone(), account.clone())));
        }
    }

    let (session, account) = fetch_live_session_by_token(db, token)
        .await
        .map_err(credential_lookup_error)?;

    parts
        .extensions
        .insert(LiveSession(session.clone(), account.clone()));

    Ok(Some((session, account)))
}

#[async_trait]
impl<S> FromRequestParts<S> for Session
where
    Database: FromRef<S>,
    S: Send + Sync
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self> {
        let db = Database::from_ref(state);

        if let Some((session, _)) = live_session_from_parts(parts, &db).await? {
            // A guest session is refused by every service that signs its
            // callers in through this guard, and by the `Account` guard,
            // which applies the same refusal. The refusal is returned as it
            // is, a 403: sent through `credential_lookup_error` it would
            // turn into a 500, and a 401 would sign the guest out.
            if session.guest {
                return Err(create_error!(GuestNotAllowed));
            }

            Ok(session)
        } else {
            Err(create_error!(MissingHeaders))
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::{
        extract::FromRequestParts,
        http::{request::Parts, HeaderValue, Request, StatusCode},
        response::IntoResponse,
    };
    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_result::{Error, ErrorType, Result};

    use super::live_session_from_parts;
    use crate::{Account, Database, DeletionInfo, EmailVerification, Session};

    fn session(id: &str, guest: bool) -> Session {
        Session {
            id: id.to_string(),
            user_id: "01USER000000000000000000000".to_string(),
            token: format!("token-{id}"),
            name: "test".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: None,
            guest,
        }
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

    /// 2100-01-01
    fn far_future() -> Timestamp {
        Timestamp::UNIX_EPOCH
            .checked_add(Duration::milliseconds(4_102_444_800_000))
            .unwrap()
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

    /// The refusal is `GuestNotAllowed` and reaches the client as a 403
    fn assert_guest_refused<T>(result: Result<T>, case: &str) {
        match result {
            Err(error) => {
                assert!(
                    matches!(error.error_type, ErrorType::GuestNotAllowed),
                    "{case}: expected GuestNotAllowed, got {:?}",
                    error.error_type
                );
                assert_eq!(
                    error.into_response().status(),
                    StatusCode::FORBIDDEN,
                    "{case}"
                );
            }
            Ok(_) => panic!("{case}: a guest session was let through"),
        }
    }

    /// The error is `InvalidSession`; its status is returned
    fn invalid_session_status(error: Error, case: &str) -> StatusCode {
        assert!(
            matches!(error.error_type, ErrorType::InvalidSession),
            "{case}: expected InvalidSession, got {:?}",
            error.error_type
        );
        error.into_response().status()
    }

    /// The session behind `token` gets the answer a token nobody holds
    /// gets, from the extractor and from the lookup the extractors share
    async fn assert_refused_as_an_unknown_token_is(db: &Database, token: &str, case: &str) {
        let mut parts = request("token-nobody-holds");
        let unknown = match Session::from_request_parts(&mut parts, db).await {
            Err(error) => invalid_session_status(error, "the control"),
            Ok(session) => panic!("an unknown token found session {}", session.id),
        };
        assert_eq!(unknown, StatusCode::UNAUTHORIZED, "the control");

        let mut parts = request(token);
        match Session::from_request_parts(&mut parts, db).await {
            Err(error) => assert_eq!(invalid_session_status(error, case), unknown, "{case}"),
            Ok(session) => panic!("{case}: session {} was let in", session.id),
        }

        let mut parts = request(token);
        match live_session_from_parts(&mut parts, db).await {
            Err(error) => assert_eq!(invalid_session_status(error, case), unknown, "{case}"),
            Ok(found) => panic!("{case}: the lookup answered, found: {}", found.is_some()),
        }
    }

    #[tokio::test]
    async fn guest_session_is_refused() {
        database_test!(|db| async move {
            let guest = session("01SESSIONAXUMGUEST00000000", true);
            // The account is in good standing, so it is the guest mark that refuses
            db.insert_account(&guest_account(&guest.user_id))
                .await
                .unwrap();
            db.save_session(&guest).await.unwrap();
            assert!(
                db.fetch_session_by_token(&guest.token).await.unwrap().guest,
                "the control: the guest mark is stored"
            );

            let mut parts = request(&guest.token);
            assert_guest_refused(
                Session::from_request_parts(&mut parts, &db).await,
                "Session",
            );

            // `Account` applies the same refusal to the same lookup
            let mut parts = request(&guest.token);
            assert_guest_refused(
                Account::from_request_parts(&mut parts, &db).await,
                "Account",
            );
        });
    }

    #[tokio::test]
    async fn ordinary_session_is_accepted() {
        database_test!(|db| async move {
            let ordinary = session("01SESSIONAXUMORDINARY00000", false);
            db.insert_account(&account(&ordinary.user_id))
                .await
                .unwrap();
            db.save_session(&ordinary).await.unwrap();

            let mut parts = request(&ordinary.token);
            let found = Session::from_request_parts(&mut parts, &db)
                .await
                .expect("an ordinary session is accepted");
            assert_eq!(found.id, ordinary.id);
            assert_eq!(found.user_id, ordinary.user_id);
            assert!(!found.guest);
        });
    }

    #[tokio::test]
    async fn unknown_token_is_still_an_invalid_session() {
        database_test!(|db| async move {
            let mut parts = request("token-nobody-holds");
            match Session::from_request_parts(&mut parts, &db).await {
                Err(error) => assert!(
                    matches!(error.error_type, ErrorType::InvalidSession),
                    "expected InvalidSession, got {:?}",
                    error.error_type
                ),
                Ok(session) => panic!("an unknown token found session {}", session.id),
            }
        });
    }

    #[tokio::test]
    async fn session_of_a_disabled_account_is_refused_as_an_unknown_token_is() {
        database_test!(|db| async move {
            let held = session("01SESSIONAXUMDISABLED00000", false);
            let disabled = Account {
                disabled: true,
                ..account(&held.user_id)
            };
            db.insert_account(&disabled).await.unwrap();
            db.insert_session(&held).await.unwrap();
            assert!(
                db.fetch_account(&held.user_id).await.unwrap().disabled,
                "the control: the account is stored disabled"
            );

            assert_refused_as_an_unknown_token_is(&db, &held.token, "disabled").await;
        });
    }

    #[tokio::test]
    async fn session_without_an_account_row_is_refused_as_an_unknown_token_is() {
        database_test!(|db| async move {
            let held = session("01SESSIONAXUMNOACCOUNT0000", false);
            db.insert_session(&held).await.unwrap();
            assert!(
                db.fetch_account(&held.user_id).await.is_err(),
                "the control: there is no account row"
            );

            assert_refused_as_an_unknown_token_is(&db, &held.token, "no account row").await;
        });
    }

    #[tokio::test]
    async fn session_of_a_confirmed_deletion_is_refused_as_an_unknown_token_is() {
        database_test!(|db| async move {
            let held = session("01SESSIONAXUMSCHEDULED0000", false);
            let scheduled = DeletionInfo::Scheduled {
                after: far_future(),
            };
            // The account is not disabled, so it is the deletion that
            // refuses. An insert stores no deletion: it has its own write.
            db.insert_account(&account(&held.user_id)).await.unwrap();
            db.set_account_deletion(&held.user_id, Some(scheduled.clone()))
                .await
                .unwrap();
            db.insert_session(&held).await.unwrap();
            assert_eq!(
                db.fetch_account(&held.user_id).await.unwrap().deletion,
                Some(scheduled),
                "the control: the deletion is stored"
            );

            assert_refused_as_an_unknown_token_is(&db, &held.token, "deletion scheduled").await;
        });
    }

    #[tokio::test]
    async fn session_of_an_unconfirmed_deletion_is_accepted() {
        database_test!(|db| async move {
            let held = session("01SESSIONAXUMWAITING000000", false);
            let waiting = DeletionInfo::WaitingForVerification {
                token: "deletion-token".to_string(),
                expiry: far_future(),
            };
            db.insert_account(&account(&held.user_id)).await.unwrap();
            db.set_account_deletion(&held.user_id, Some(waiting.clone()))
                .await
                .unwrap();
            db.insert_session(&held).await.unwrap();
            assert_eq!(
                db.fetch_account(&held.user_id).await.unwrap().deletion,
                Some(waiting),
                "the control: the deletion is stored"
            );

            let mut parts = request(&held.token);
            let found = Session::from_request_parts(&mut parts, &db)
                .await
                .expect("a deletion that was not confirmed leaves the session in use");
            assert_eq!(found.id, held.id);
        });
    }

    #[tokio::test]
    async fn guest_session_of_a_disabled_account_is_refused_as_an_unknown_token_is() {
        database_test!(|db| async move {
            // The account is checked before the guest mark: a session that
            // no longer works is told so, not that guests are not allowed
            let held = session("01SESSIONAXUMGUESTDISABLED", true);
            let disabled = Account {
                disabled: true,
                ..guest_account(&held.user_id)
            };
            db.insert_account(&disabled).await.unwrap();
            db.insert_session(&held).await.unwrap();

            assert_refused_as_an_unknown_token_is(&db, &held.token, "disabled guest").await;
        });
    }

    #[tokio::test]
    async fn second_lookup_in_a_request_reads_nothing() {
        database_test!(|db| async move {
            let held = session("01SESSIONAXUMONELOOKUP0000", false);
            db.insert_account(&account(&held.user_id)).await.unwrap();
            db.insert_session(&held).await.unwrap();

            let mut parts = request(&held.token);
            let (found, found_account) = live_session_from_parts(&mut parts, &db)
                .await
                .expect("the session is live")
                .expect("the header is there");
            assert_eq!(found.id, held.id);
            assert_eq!(found_account.id, held.user_id);

            // With the row gone, a second read would find nothing
            db.delete_session(&held.id).await.unwrap();

            let (again, again_account) = live_session_from_parts(&mut parts, &db)
                .await
                .expect("the pair found first is reused")
                .expect("the header is there");
            assert_eq!(again.id, held.id);
            assert_eq!(again_account.id, held.user_id);

            // The extractor takes the same pair
            let again = Session::from_request_parts(&mut parts, &db)
                .await
                .expect("the extractor reuses the pair found first");
            assert_eq!(again.id, held.id);

            // The control: a request that has not looked yet finds no session
            let mut fresh = request(&held.token);
            match live_session_from_parts(&mut fresh, &db).await {
                Err(error) => assert_eq!(
                    invalid_session_status(error, "deleted row"),
                    StatusCode::UNAUTHORIZED
                ),
                Ok(found) => panic!("a deleted session was found: {}", found.is_some()),
            }
        });
    }

    #[tokio::test]
    async fn extractor_lookup_is_reused_by_the_next_reader() {
        database_test!(|db| async move {
            // The order a request runs them in: `Session` first, then
            // whatever reads the account
            let held = session("01SESSIONAXUMSHARED0000000", false);
            db.insert_account(&account(&held.user_id)).await.unwrap();
            db.insert_session(&held).await.unwrap();

            let mut parts = request(&held.token);
            let found = Session::from_request_parts(&mut parts, &db)
                .await
                .expect("an ordinary session is accepted");
            assert_eq!(found.id, held.id);

            db.delete_session(&held.id).await.unwrap();

            let (again, again_account) = live_session_from_parts(&mut parts, &db)
                .await
                .expect("the pair the extractor found is reused")
                .expect("the header is there");
            assert_eq!(again.id, held.id);
            assert_eq!(again_account.id, held.user_id);
        });
    }

    #[tokio::test]
    async fn kept_pair_is_only_reused_for_its_own_token() {
        database_test!(|db| async move {
            let held = session("01SESSIONAXUMOWNTOKEN00000", false);
            db.insert_account(&account(&held.user_id)).await.unwrap();
            db.insert_session(&held).await.unwrap();

            let mut parts = request(&held.token);
            assert!(live_session_from_parts(&mut parts, &db)
                .await
                .expect("the session is live")
                .is_some());

            let previous = parts.headers.insert(
                "x-session-token",
                HeaderValue::from_static("token-nobody-holds"),
            );
            assert!(previous.is_some(), "the control: the header was replaced");

            match live_session_from_parts(&mut parts, &db).await {
                Err(error) => assert_eq!(
                    invalid_session_status(error, "another token"),
                    StatusCode::UNAUTHORIZED
                ),
                Ok(found) => panic!("another token was answered: {}", found.is_some()),
            }
        });
    }

    #[tokio::test]
    async fn missing_or_unreadable_header_is_no_session() {
        database_test!(|db| async move {
            let absent = Request::builder().body(()).unwrap().into_parts().0;
            let unreadable = Request::builder()
                .header("x-session-token", HeaderValue::from_bytes(&[0xff]).unwrap())
                .body(())
                .unwrap()
                .into_parts()
                .0;

            for (case, mut parts) in [("absent", absent), ("not text", unreadable)] {
                assert!(
                    live_session_from_parts(&mut parts, &db)
                        .await
                        .expect("no header is not an error")
                        .is_none(),
                    "{case}"
                );

                match Session::from_request_parts(&mut parts, &db).await {
                    Err(error) => assert!(
                        matches!(error.error_type, ErrorType::MissingHeaders),
                        "{case}: expected MissingHeaders, got {:?}",
                        error.error_type
                    ),
                    Ok(session) => panic!("{case}: found session {}", session.id),
                }
            }
        });
    }
}
