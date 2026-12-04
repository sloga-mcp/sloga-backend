use axum::{extract::{FromRef, FromRequestParts}, http::request::Parts};

use revolt_result::{create_error, Error, Result};

use crate::{credential_lookup_error, Database, Session};

#[async_trait]
impl<S> FromRequestParts<S> for Session
where
    Database: FromRef<S>,
    S: Send + Sync
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self> {
        let db = Database::from_ref(state);

        if let Some(Ok(token)) = parts.headers.get("x-session-token").map(|v| v.to_str()) {
            let session = db
                .fetch_session_by_token(token)
                .await
                .map_err(credential_lookup_error)?;

            // A guest session is refused by every service that signs its
            // callers in through this guard, and by the `Account` guard,
            // which is built on it. The refusal is returned as it is, a 403:
            // sent through `credential_lookup_error` it would turn into a
            // 500, and a 401 would sign the guest out.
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
        http::{request::Parts, Request, StatusCode},
        response::IntoResponse,
    };
    use iso8601_timestamp::Timestamp;
    use revolt_result::{ErrorType, Result};

    use crate::{Account, Session};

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

    #[tokio::test]
    async fn guest_session_is_refused() {
        database_test!(|db| async move {
            let guest = session("01SESSIONAXUMGUEST00000000", true);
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

            // `Account` reads the session through the guard above, so it
            // refuses before it looks for an account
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
}
