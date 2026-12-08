//! Logout of current session
//! POST /session/logout
use iso8601_timestamp::Timestamp;
use revolt_database::{
    events::client::EventV1,
    util::guest_teardown::{finish_guest_removal, GuestRemovalCause, GuestScope},
    voice::VoiceClient,
    Database, GuestOrUser, Session,
};
use revolt_result::{create_error, Error, ErrorType, Result};
use rocket::State;
use rocket_empty::EmptyResponse;

/// What a request without a usable session is answered: a missing header
/// reads as a dead session (401), the way the guards answer it
fn no_session(error: Error) -> Error {
    if matches!(error.error_type, ErrorType::MissingHeaders) {
        create_error!(InvalidSession)
    } else {
        error
    }
}

/// Log a guest out, which removes it: a guest has nothing to sign back in
/// with, so it would only sit in the member list until its time ran out
async fn logout_guest(
    db: &Database,
    voice_client: &VoiceClient,
    user_id: &str,
    server_id: &str,
) -> Result<()> {
    // From this write on the token is refused, and the purge task removes
    // the guest should the removal below stop short
    db.expire_guest_in_server(user_id, server_id, Timestamp::now_utc())
        .await?;

    // The guest's own doing, so no server is named
    finish_guest_removal(
        db,
        voice_client,
        user_id,
        GuestScope::Own,
        GuestRemovalCause::Left,
        None,
    )
    .await;

    // The removal leaves a guest alone that is not its to remove right now
    // (another worker holds it, or it is being turned into a full account).
    // Logging out still ends its sessions.
    match db.fetch_user(user_id).await {
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(()),
        Err(error) => Err(error),
        Ok(_) => {
            db.delete_all_sessions(user_id, None).await?;
            EventV1::DeleteAllSessions {
                user_id: user_id.to_string(),
                exclude_session_id: None,
            }
            .private(user_id.to_string())
            .await;

            Ok(())
        }
    }
}

/// # Logout
///
/// Delete current session.
///
/// A guest that logs out is removed, with everything it posted.
#[openapi(tag = "Session")]
#[post("/logout")]
pub async fn logout(
    db: &State<Database>,
    voice_client: &State<VoiceClient>,
    session: std::result::Result<Session, Error>,
    caller: std::result::Result<GuestOrUser, Error>,
) -> Result<EmptyResponse> {
    // Everyone but a guest: `Session` refuses a guest's session. A session
    // with no user yet still logs out here.
    let refused = match session {
        Ok(session) => return session.delete(db).await.map(|_| EmptyResponse),
        Err(refused) => refused,
    };

    match caller {
        Ok(GuestOrUser(user)) => match &user.guest {
            Some(guest) => logout_guest(db, voice_client, &user.id, &guest.server)
                .await
                .map(|_| EmptyResponse),
            // Not a guest, and no session of its own to end (a bot token)
            None => Err(no_session(refused)),
        },
        // No session, a guest whose time is up (401), or guest access
        // switched off (403)
        Err(error) => Err(no_session(error)),
    }
}

#[cfg(test)]
mod tests {
    use crate::{rocket, util::test::TestHarness};
    use revolt_database::events::client::EventV1;
    use revolt_result::ErrorType;
    use rocket::http::{Header, Status};

    #[test]
    fn success() {
        crate::util::test::rt().block_on(success_case())
    }

    async fn success_case() {
        let mut harness = TestHarness::new().await;
        let (_, session, _) = harness.new_user().await;

        let res = harness.client
            .post("/auth/session/logout")
            .header(Header::new("X-Session-Token", session.token))
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::NoContent);
        drop(res);
        assert!(matches!(
            harness.db
                .fetch_session(&session.id)
                .await
                .unwrap_err().error_type,
            ErrorType::UnknownUser
        ));

        let event = harness.wait_for_event(&format!("{}!", &session.user_id), |evt| matches!(evt, EventV1::DeleteSession { .. })).await;
        if let EventV1::DeleteSession {
            user_id,
            session_id,
        } = event
        {
            assert_eq!(user_id, session.user_id);
            assert_eq!(session_id, session.id);
        } else {
            panic!("Received incorrect event type. {:?}", event);
        }
    }

    #[test]
    fn fail_invalid_session() {
        crate::util::test::rt().block_on(fail_invalid_session_case())
    }

    async fn fail_invalid_session_case() {
        let harness = TestHarness::new().await;

        let res = harness.client
            .post("/auth/session/logout")
            .header(Header::new("X-Session-Token", "invalid"))
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::Unauthorized);
    }

    #[test]
    fn fail_no_session() {
        crate::util::test::rt().block_on(fail_no_session_case())
    }

    async fn fail_no_session_case() {
        let harness = TestHarness::new().await;

        let res = harness.client.post("/auth/session/logout").dispatch().await;

        assert_eq!(res.status(), Status::Unauthorized);
    }
}

#[cfg(test)]
mod guest_tests {
    use crate::util::test::{guests_on, new_guest, new_guest_expiring, TestHarness};
    use iso8601_timestamp::Timestamp;
    use revolt_database::{Message, User};
    use revolt_result::ErrorType;
    use rocket::http::{Header, Status};
    use serde_json::Value;
    use ulid::Ulid;

    /// The status and the error `type` ("" when the body has none)
    async fn logout(harness: &TestHarness, token: &str) -> (Status, String) {
        let response = harness
            .client
            .post("/auth/session/logout")
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await;
        let status = response.status();
        let kind = response
            .into_json::<Value>()
            .await
            .and_then(|body| body["type"].as_str().map(str::to_string))
            .unwrap_or_default();
        (status, kind)
    }

    async fn fetch_self(harness: &TestHarness, token: &str) -> Status {
        harness
            .client
            .get("/users/@me")
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await
            .status()
    }

    /// A plain message row from `author` in `channel`
    #[allow(clippy::disallowed_methods)] // fixtures are stored directly
    async fn stored_message(harness: &TestHarness, channel: &str, author: &User) -> Message {
        let message = Message {
            id: Ulid::new().to_string(),
            channel: channel.to_string(),
            author: author.id.clone(),
            content: Some("stored message".to_string()),
            ..Default::default()
        };
        harness.db.insert_message(&message).await.expect("message");
        message
    }

    #[test]
    fn a_guest_that_logs_out_is_removed() {
        crate::util::test::rt().block_on(a_guest_that_logs_out_is_removed_case())
    }

    /// A guest's logout removes the guest: user, account, session, member
    /// row and its messages are gone, and its token is dead. Everyone else
    /// in the server keeps what they have.
    async fn a_guest_that_logs_out_is_removed_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, channels) = harness.new_server(&owner).await;
        let (guest, session) = new_guest(&harness.db, &server).await;

        let theirs = stored_message(&harness, channels[0].id(), &guest).await;
        let kept = stored_message(&harness, channels[0].id(), &owner).await;
        assert_eq!(fetch_self(&harness, &session.token).await, Status::Ok);

        let (status, kind) = logout(&harness, &session.token).await;
        assert_eq!(status, Status::NoContent, "{kind}");

        assert!(matches!(
            harness
                .db
                .fetch_user(&guest.id)
                .await
                .expect_err("the user row is gone")
                .error_type,
            ErrorType::NotFound
        ));
        assert!(harness.db.fetch_account(&guest.id).await.is_err());
        assert!(harness.db.fetch_session(&session.id).await.is_err());
        assert!(harness
            .db
            .fetch_member(&server.id, &guest.id)
            .await
            .is_err());
        assert!(harness.db.fetch_message(&theirs.id).await.is_err());

        // The token is dead on every route, this one included
        assert_eq!(
            fetch_self(&harness, &session.token).await,
            Status::Unauthorized
        );
        let (status, kind) = logout(&harness, &session.token).await;
        assert_eq!(status, Status::Unauthorized, "{kind}");

        // Nobody else lost anything
        assert!(harness.db.fetch_message(&kept.id).await.is_ok());
        assert!(harness.db.fetch_server(&server.id).await.is_ok());
        assert!(harness.db.fetch_user(&owner.id).await.is_ok());
        assert_eq!(fetch_self(&harness, &owner_session.token).await, Status::Ok);
    }

    #[test]
    fn a_guest_being_upgraded_still_logs_out() {
        crate::util::test::rt().block_on(a_guest_being_upgraded_still_logs_out_case())
    }

    /// A guest that is being turned into a full account is not removed (the
    /// upgrade decides what becomes of it), but its logout still ends its
    /// session and stops its token.
    ///
    /// Control: the session delete after the removal dropped -> the session
    /// row is still there.
    async fn a_guest_being_upgraded_still_logs_out_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let (guest, session) = new_guest(&harness.db, &server).await;
        assert!(harness
            .db
            .claim_guest_upgrade(&guest.id, Timestamp::now_utc())
            .await
            .expect("the upgrade mark"));

        let (status, kind) = logout(&harness, &session.token).await;
        assert_eq!(status, Status::NoContent, "{kind}");

        let stored = harness
            .db
            .fetch_user(&guest.id)
            .await
            .expect("a guest being upgraded is not removed");
        assert!(stored.guest_upgrading());
        assert!(stored.guest_expired(), "its time is up from the logout on");
        assert!(harness.db.fetch_session(&session.id).await.is_err());
        assert_eq!(
            fetch_self(&harness, &session.token).await,
            Status::Unauthorized
        );
    }

    #[test]
    fn an_expired_guest_is_told_its_session_is_over() {
        crate::util::test::rt().block_on(an_expired_guest_is_told_its_session_is_over_case())
    }

    /// A guest whose time is up gets the 401 that signs a client out, and
    /// the route removes nothing itself (the purge task does).
    async fn an_expired_guest_is_told_its_session_is_over_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let (guest, session) =
            new_guest_expiring(&harness.db, &server, Timestamp::UNIX_EPOCH).await;

        let (status, kind) = logout(&harness, &session.token).await;
        assert_eq!(status, Status::Unauthorized);
        assert_eq!(kind, "InvalidSession");
        assert!(harness.db.fetch_user(&guest.id).await.is_ok());
    }

    #[test]
    fn logout_is_unchanged_for_everyone_else() {
        crate::util::test::rt().block_on(logout_is_unchanged_for_everyone_else_case())
    }

    /// With guest access on: an ordinary account's logout ends that one
    /// session and nothing else, and a session with no user yet (right
    /// after sign-up) still logs out.
    async fn logout_is_unchanged_for_everyone_else_case() {
        guests_on().await;
        let harness = TestHarness::new().await;

        let (account, session, user) = harness.new_user().await;
        let other = account
            .create_session(&harness.db, String::new())
            .await
            .expect("a second session");

        let (status, kind) = logout(&harness, &session.token).await;
        assert_eq!(status, Status::NoContent, "{kind}");
        assert!(harness.db.fetch_session(&session.id).await.is_err());
        assert!(harness.db.fetch_session(&other.id).await.is_ok());
        assert!(harness.db.fetch_user(&user.id).await.is_ok());
        assert!(harness.db.fetch_account(&account.id).await.is_ok());
        assert_eq!(fetch_self(&harness, &other.token).await, Status::Ok);
        assert_eq!(
            fetch_self(&harness, &session.token).await,
            Status::Unauthorized
        );

        // No user row yet
        let id = Ulid::new().to_string();
        let (_, pending) = harness.account_from_user(id.clone()).await;
        assert!(harness.db.fetch_user(&id).await.is_err());
        let (status, kind) = logout(&harness, &pending.token).await;
        assert_eq!(status, Status::NoContent, "{kind}");
        assert!(harness.db.fetch_session(&pending.id).await.is_err());
    }
}

#[cfg(test)]
mod guests_off_tests {
    use crate::util::test::TestHarness;
    use iso8601_timestamp::{Duration, Timestamp};
    use revolt_database::{Account, GuestInfo, PartialUser, Session, User};
    use rocket::http::{Header, Status};
    use serde_json::Value;
    use ulid::Ulid;

    #[test]
    fn a_guest_logout_does_nothing_while_guest_access_is_off() {
        crate::util::test::rt()
            .block_on(a_guest_logout_does_nothing_while_guest_access_is_off_case())
    }

    /// The shipped config has guest access off: a guest (stored by hand,
    /// since nothing makes one then) is refused with `GuestsDisabled` and
    /// nothing of it is removed by the route.
    async fn a_guest_logout_does_nothing_while_guest_access_is_off_case() {
        let harness = TestHarness::new().await;

        let account = Account::new_guest().expect("`Account`");
        harness.db.save_account(&account).await.expect("`Account`");
        let user = User::create(
            &harness.db,
            format!("guest_{}", &TestHarness::rand_string()[..6]),
            Some(account.id.clone()),
            Some(PartialUser {
                guest: Some(GuestInfo {
                    expires_at: Timestamp::now_utc()
                        .checked_add(Duration::days(1))
                        .expect("a timestamp"),
                    server: Ulid::new().to_string(),
                    upgrading: None,
                }),
                ..Default::default()
            }),
        )
        .await
        .expect("`User`");
        let session = Session {
            id: Ulid::new().to_string(),
            user_id: user.id.clone(),
            token: format!(
                "{}{}{}",
                TestHarness::rand_string(),
                TestHarness::rand_string(),
                TestHarness::rand_string()
            ),
            name: "Guest".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: None,
            guest: true,
        };
        harness.db.save_session(&session).await.expect("`Session`");

        let response = harness
            .client
            .post("/auth/session/logout")
            .header(Header::new("x-session-token", session.token.to_string()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Forbidden);
        let body: Value = response.into_json().await.expect("an error body");
        assert_eq!(body["type"], "GuestsDisabled", "{body}");

        assert!(harness.db.fetch_user(&user.id).await.is_ok());
        assert!(harness.db.fetch_account(&account.id).await.is_ok());
        assert!(harness.db.fetch_session(&session.id).await.is_ok());
    }
}
