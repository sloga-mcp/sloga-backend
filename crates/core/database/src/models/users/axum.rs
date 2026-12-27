use axum::{extract::{FromRef, FromRequestParts}, http::request::Parts};

use revolt_result::{create_error, Error, Result};

use crate::{credential_lookup_error, models::sessions::live_session_from_parts, Database, User};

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
        } else {
            // The session is live and its account admits it, or the lookup
            // has already answered: a dead or refused session as
            // `InvalidSession`, a database failure as a 500. No session
            // token at all is the only case left to answer here.
            let Some((session, _)) = live_session_from_parts(parts, &db).await? else {
                return Err(create_error!(NotAuthenticated));
            };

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

    use crate::{
        Account, Bot, Database, DeletionInfo, EmailVerification, GuestInfo, PartialBot,
        PartialUser, Session, User,
    };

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

    /// An account that lets its sessions through
    fn account_row(id: &str) -> Account {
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

    /// An ordinary user with an account row, behind a session the guard is
    /// checked to accept
    async fn holder(db: &Database, tag: &str) -> (User, Session) {
        let ordinary = user(&format!("01USERAXUM{tag}"), None);
        db.insert_user(&ordinary).await.unwrap();
        db.insert_account(&account_row(&ordinary.id)).await.unwrap();
        let held = session(&format!("01SESSIONAXUM{tag}"), &ordinary.id, false);
        db.save_session(&held).await.unwrap();

        let mut parts = request("x-session-token", &held.token);
        let found = User::from_request_parts(&mut parts, db)
            .await
            .unwrap_or_else(|error| panic!("{tag}: the control: refused: {:?}", error.error_type));
        assert_eq!(found.id, ordinary.id, "{tag}");

        (ordinary, held)
    }

    /// The session token is refused exactly as a token nobody holds is:
    /// `InvalidSession`, with the same status
    async fn assert_refused_as_an_unknown_token(db: &Database, token: &str, case: &str) {
        let mut parts = request("x-session-token", "token-nobody-holds");
        let unknown = match User::from_request_parts(&mut parts, db).await {
            Err(error) => {
                assert!(
                    matches!(error.error_type, ErrorType::InvalidSession),
                    "{case}: the control: expected InvalidSession, got {:?}",
                    error.error_type
                );
                error.into_response().status()
            }
            Ok(user) => panic!("{case}: an unknown token found user {}", user.id),
        };
        assert_eq!(unknown, StatusCode::UNAUTHORIZED, "{case}: the control");

        let mut parts = request("x-session-token", token);
        match User::from_request_parts(&mut parts, db).await {
            Err(error) => {
                assert!(
                    matches!(error.error_type, ErrorType::InvalidSession),
                    "{case}: expected InvalidSession, got {:?}",
                    error.error_type
                );
                assert_eq!(error.into_response().status(), unknown, "{case}");
            }
            Ok(user) => panic!("{case}: user {} was let through", user.id),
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
                // The account row lets the session through, so the refusal
                // below is the guest rule's
                db.insert_account(&account_row(&account.id)).await.unwrap();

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
            db.insert_account(&account_row(&account.id)).await.unwrap();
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
                        after: guest_info().expires_at,
                    }),
                ),
                ("DELETED", false, Some(DeletionInfo::Deleted)),
            ] {
                let (ordinary, held) = holder(&db, tag).await;

                if disabled {
                    assert!(
                        db.set_account_disabled(&ordinary.id, true).await.unwrap(),
                        "{tag}: the control: there is an account to disable"
                    );
                }
                let deleting = deletion.is_some();
                if deleting {
                    db.set_account_deletion(&ordinary.id, deletion)
                        .await
                        .unwrap();
                }
                let stored = db.fetch_account(&ordinary.id).await.unwrap();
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

    /// Fails if: a session with no account row is let through, or is
    /// answered differently from a token nobody holds (the account read's
    /// own `UnknownUser` would not be a 401).
    #[tokio::test]
    async fn session_with_no_account_row_answers_as_an_unknown_token() {
        database_test!(|db| async move {
            let ordinary = user("01USERAXUMNOACCOUNT0000000", None);
            db.insert_user(&ordinary).await.unwrap();
            let held = session("01SESSIONAXUMNOACCOUNT0000", &ordinary.id, false);
            db.save_session(&held).await.unwrap();
            assert_eq!(
                db.fetch_session_by_token(&held.token).await.unwrap().id,
                held.id,
                "the control: the session is stored"
            );
            match db.fetch_account(&ordinary.id).await {
                Err(error) => assert!(
                    matches!(error.error_type, ErrorType::UnknownUser),
                    "the control: expected UnknownUser, got {:?}",
                    error.error_type
                ),
                Ok(_) => panic!("the control: there is an account row"),
            }

            assert_refused_as_an_unknown_token(&db, &held.token, "no account row").await;
        });
    }

    /// Fails if: asking for an account's deletion, without confirming it,
    /// signs its sessions out.
    #[tokio::test]
    async fn session_is_accepted_while_deletion_is_unconfirmed() {
        database_test!(|db| async move {
            let (ordinary, held) = holder(&db, "UNCONFIRMED").await;

            db.set_account_deletion(
                &ordinary.id,
                Some(DeletionInfo::WaitingForVerification {
                    token: "unconfirmed".to_string(),
                    expiry: guest_info().expires_at,
                }),
            )
            .await
            .unwrap();
            assert!(
                matches!(
                    db.fetch_account(&ordinary.id).await.unwrap().deletion,
                    Some(DeletionInfo::WaitingForVerification { .. })
                ),
                "the control: the deletion request is stored"
            );

            let mut parts = request("x-session-token", &held.token);
            let found = User::from_request_parts(&mut parts, &db)
                .await
                .expect("a session is accepted while the deletion is unconfirmed");
            assert_eq!(found.id, ordinary.id);
        });
    }

    /// Fails if: a bot token starts to need an account row. A bot has none.
    #[tokio::test]
    async fn bot_token_is_accepted_with_no_account_row() {
        database_test!(|db| async move {
            let owner = User::create(&db, "Owner".to_string(), None, None)
                .await
                .unwrap();
            let (bot, _) = Bot::create(&db, "Bot".to_string(), &owner, None::<PartialBot>)
                .await
                .unwrap();
            match db.fetch_account(&bot.id).await {
                Err(error) => assert!(
                    matches!(error.error_type, ErrorType::UnknownUser),
                    "the control: expected UnknownUser, got {:?}",
                    error.error_type
                ),
                Ok(_) => panic!("the control: the bot has an account row"),
            }

            let mut parts = request("x-bot-token", &bot.token);
            let found = User::from_request_parts(&mut parts, &db)
                .await
                .expect("a bot token needs no account row");
            assert_eq!(found.id, bot.id);
        });
    }
}
