use axum::{extract::{FromRef, FromRequestParts}, http::request::Parts};

use revolt_result::{create_error, Error, Result};

use crate::{credential_lookup_error, Database, User};

#[async_trait::async_trait]
impl<S> FromRequestParts<S> for User
where
    Database: FromRef<S>,
    S: Send + Sync
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<User> {
        let db = Database::from_ref(state);

        // No guest gets through this guard, whichever way it signs in. Each
        // refusal below is returned as it is, a 403: sent through
        // `credential_lookup_error` it would turn into a 500, and a 401
        // would sign the guest out.
        if let Some(Ok(bot_token)) = parts.headers.get("x-bot-token").map(|v| v.to_str()) {
            let bot = db
                .fetch_bot_by_token(bot_token)
                .await
                .map_err(credential_lookup_error)?;
            let user = db
                .fetch_user(&bot.id)
                .await
                .map_err(credential_lookup_error)?;

            // A bot is never a guest. Should the two ever meet on one row,
            // the guest rule wins.
            if user.is_guest() {
                return Err(create_error!(GuestNotAllowed));
            }

            Ok(user)
        } else if let Some(Ok(session_token)) =
            parts.headers.get("x-session-token").map(|v| v.to_str())
        {
            let session = db
                .fetch_session_by_token(session_token)
                .await
                .map_err(credential_lookup_error)?;

            // The mark on the session and the mark on the user are each
            // enough to refuse, so a guest account behind an unmarked
            // session is refused too.
            if session.guest {
                return Err(create_error!(GuestNotAllowed));
            }

            let user = db
                .fetch_user(&session.user_id)
                .await
                .map_err(credential_lookup_error)?;

            if user.is_guest() {
                return Err(create_error!(GuestNotAllowed));
            }

            Ok(user)
        } else {
            Err(create_error!(NotAuthenticated))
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
    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_result::{ErrorType, Result};

    use crate::{Bot, GuestInfo, PartialBot, PartialUser, Session, User};

    /// Guest details that run out on 2100-01-01
    fn guest_info() -> GuestInfo {
        GuestInfo {
            expires_at: Timestamp::UNIX_EPOCH
                .checked_add(Duration::milliseconds(4_102_444_800_000))
                .unwrap(),
            server: "01JA0000000000000000000GSV".to_string(),
            upgrading: None,
        }
    }

    fn user(id: &str, guest: Option<GuestInfo>) -> User {
        User {
            id: id.to_string(),
            username: id.to_string(),
            discriminator: "0001".to_string(),
            guest,
            ..Default::default()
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

    /// The head of a request that carries `token` in the header `name`
    fn request(name: &str, token: &str) -> Parts {
        Request::builder()
            .header(name, token)
            .body(())
            .unwrap()
            .into_parts()
            .0
    }

    /// The refusal is `GuestNotAllowed` and reaches the client as a 403
    fn assert_guest_refused(result: Result<User>, case: &str) {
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
            Ok(user) => panic!("{case}: guest {} was let through", user.id),
        }
    }

    #[tokio::test]
    async fn guest_is_refused_on_a_session_token() {
        database_test!(|db| async move {
            let cases = [
                ("marked session, ordinary user", true, false),
                ("unmarked session, guest user", false, true),
                ("marked session, guest user", true, true),
            ];

            for (index, (case, session_guest, user_guest)) in cases.into_iter().enumerate() {
                let account = user(
                    &format!("01USERAXUMGUEST0000000000{index}"),
                    user_guest.then(guest_info),
                );
                db.insert_user(&account).await.unwrap();
                assert_eq!(
                    db.fetch_user(&account.id).await.unwrap().is_guest(),
                    user_guest,
                    "{case}: the control: the user is stored as described"
                );

                let held = session(
                    &format!("01SESSIONAXUMGUEST0000000{index}"),
                    &account.id,
                    session_guest,
                );
                db.save_session(&held).await.unwrap();
                assert_eq!(
                    db.fetch_session_by_token(&held.token).await.unwrap().guest,
                    session_guest,
                    "{case}: the control: the session is stored as described"
                );

                let mut parts = request("x-session-token", &held.token);
                assert_guest_refused(User::from_request_parts(&mut parts, &db).await, case);
            }
        });
    }

    #[tokio::test]
    async fn bot_whose_user_is_a_guest_is_refused() {
        database_test!(|db| async move {
            let owner = User::create(&db, "Owner".to_string(), None, None)
                .await
                .unwrap();
            let (bot, _) = Bot::create(&db, "Bot".to_string(), &owner, None::<PartialBot>)
                .await
                .unwrap();

            let mut parts = request("x-bot-token", &bot.token);
            let found = User::from_request_parts(&mut parts, &db)
                .await
                .expect("the control: the bot token works before the mark");
            assert_eq!(found.id, bot.id);

            // Nothing writes this today; the row is forced into the state
            db.update_user(
                &bot.id,
                &PartialUser {
                    guest: Some(guest_info()),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .unwrap();

            let mut parts = request("x-bot-token", &bot.token);
            assert_guest_refused(User::from_request_parts(&mut parts, &db).await, "Bot");
        });
    }

    #[tokio::test]
    async fn ordinary_session_is_accepted() {
        database_test!(|db| async move {
            let account = user("01USERAXUMORDINARY00000000", None);
            db.insert_user(&account).await.unwrap();
            let held = session("01SESSIONAXUMORDINARYUSER0", &account.id, false);
            db.save_session(&held).await.unwrap();

            let mut parts = request("x-session-token", &held.token);
            let found = User::from_request_parts(&mut parts, &db)
                .await
                .expect("an ordinary session is accepted");
            assert_eq!(found.id, account.id);
            assert!(!found.is_guest());
        });
    }

    #[tokio::test]
    async fn missing_and_unknown_tokens_answer_as_before() {
        database_test!(|db| async move {
            let mut parts = Request::builder().body(()).unwrap().into_parts().0;
            match User::from_request_parts(&mut parts, &db).await {
                Err(error) => assert!(
                    matches!(error.error_type, ErrorType::NotAuthenticated),
                    "no token: expected NotAuthenticated, got {:?}",
                    error.error_type
                ),
                Ok(user) => panic!("no token found user {}", user.id),
            }

            for name in ["x-session-token", "x-bot-token"] {
                let mut parts = request(name, "token-nobody-holds");
                match User::from_request_parts(&mut parts, &db).await {
                    Err(error) => assert!(
                        matches!(error.error_type, ErrorType::InvalidSession),
                        "{name}: expected InvalidSession, got {:?}",
                        error.error_type
                    ),
                    Ok(user) => panic!("{name}: an unknown token found user {}", user.id),
                }
            }
        });
    }
}
