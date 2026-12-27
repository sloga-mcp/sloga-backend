use revolt_database::{Database, Session};
use revolt_result::{create_error, Result};
use rocket_empty::EmptyResponse;

use rocket::State;

/// # Unsubscribe
///
/// Remove the Web Push subscription associated with the current session.
#[openapi(tag = "Web Push")]
#[post("/unsubscribe")]
pub async fn unsubscribe(db: &State<Database>, session: Session) -> Result<EmptyResponse> {
    // Only the subscription is taken off, and only from a session that is
    // still stored: the copy in hand may be older than the row, and the
    // session may have been signed out since it was read
    if !db.remove_push_subscription_by_session_id(&session.id).await? {
        return Err(create_error!(InvalidSession));
    }

    Ok(EmptyResponse)
}

#[cfg(test)]
mod tests {
    use revolt_database::WebPushSubscription;
    use rocket::http::{Header, Status};

    use crate::util::test::TestHarness;

    fn subscription() -> WebPushSubscription {
        WebPushSubscription {
            endpoint: "https://fcm.googleapis.com/fcm/send/abc:def".to_string(),
            p256dh: "p256dh".to_string(),
            auth: "auth".to_string(),
            kind: None,
            chats_only: None,
            no_ring: None,
        }
    }

    /// The type of the error, or "ok"
    fn outcome<T>(result: revolt_result::Result<T>) -> String {
        match result {
            Ok(_) => "ok".to_string(),
            Err(error) => format!("{:?}", error.error_type),
        }
    }

    #[test]
    fn unsubscribe_removes_the_stored_subscription() {
        crate::util::test::rt().block_on(unsubscribe_removes_the_stored_subscription_case())
    }

    /// Fails if: the route answers 204 and the session row still holds its
    /// subscription, another session loses its subscription with it, or
    /// the session comes back with another user, token or name.
    async fn unsubscribe_removes_the_stored_subscription_case() {
        let harness = TestHarness::new().await;
        let db = &harness.db;
        let (_, session, _) = harness.new_user().await;
        let (_, bystander, _) = harness.new_user().await;

        for id in [&session.id, &bystander.id] {
            assert!(
                db.set_session_subscription(id, &subscription())
                    .await
                    .expect("the subscription"),
                "the control: the session takes a subscription"
            );
        }
        let before = db.fetch_session(&session.id).await.expect("the session");
        assert_eq!(
            before.subscription,
            Some(subscription()),
            "the control: the subscription is stored"
        );

        let status = harness
            .client
            .post("/push/unsubscribe")
            .header(Header::new("X-Session-Token", session.token.to_string()))
            .dispatch()
            .await
            .status();
        assert_eq!(status, Status::NoContent);

        let after = db.fetch_session(&session.id).await.expect("the session");
        assert_eq!(after.subscription, None, "the subscription is still stored");
        assert_eq!(
            (after.user_id, after.token, after.name),
            (before.user_id, before.token, before.name)
        );

        assert_eq!(
            db.fetch_session(&bystander.id)
                .await
                .expect("the other session")
                .subscription,
            Some(subscription())
        );
    }

    #[test]
    fn an_unsubscribe_writes_nothing_but_the_removal() {
        crate::util::test::rt().block_on(an_unsubscribe_writes_nothing_but_the_removal_case())
    }

    /// The session is renamed, and subscribed, after the guard read it. No
    /// request can time that, so the handler is called with the copy the
    /// guard had read.
    ///
    /// Fails if: the unsubscribe writes back the name of the copy it was
    /// handed, or leaves the subscription stored.
    async fn an_unsubscribe_writes_nothing_but_the_removal_case() {
        let harness = TestHarness::new().await;
        let db = &harness.db;
        let (_, session, _) = harness.new_user().await;

        assert!(
            db.rename_session(&session.id, &session.user_id, "Renamed since")
                .await
                .expect("the rename"),
            "the control: the session is renamed"
        );
        assert!(
            db.set_session_subscription(&session.id, &subscription())
                .await
                .expect("the subscription"),
            "the control: the session takes a subscription"
        );
        assert_ne!(session.name, "Renamed since", "the copy is the older one");

        let answer = super::unsubscribe(rocket::State::from(db), session.clone()).await;
        assert_eq!(outcome(answer), "ok");

        let stored = db.fetch_session(&session.id).await.expect("the session");
        assert_eq!(stored.subscription, None, "the subscription is still stored");
        assert_eq!(stored.name, "Renamed since");
        assert_eq!(stored.token, session.token);
    }

    #[test]
    fn a_session_deleted_before_the_write_is_not_stored_again() {
        crate::util::test::rt()
            .block_on(a_session_deleted_before_the_write_is_not_stored_again_case())
    }

    /// The session is deleted (a sign-out) after the guard read it and
    /// before the handler writes.
    ///
    /// Fails if: the unsubscribe answers anything but `InvalidSession`, or a
    /// session is stored afterwards under the id, the token or the user.
    async fn a_session_deleted_before_the_write_is_not_stored_again_case() {
        let harness = TestHarness::new().await;
        let db = &harness.db;
        let (_, session, _) = harness.new_user().await;

        db.delete_session(&session.id)
            .await
            .expect("the session removed");
        assert!(
            db.fetch_session(&session.id).await.is_err(),
            "the control: the row is gone"
        );

        let answer = super::unsubscribe(rocket::State::from(db), session.clone()).await;
        assert_eq!(outcome(answer), "InvalidSession");

        assert!(
            db.fetch_session(&session.id).await.is_err(),
            "a session is stored under the id again"
        );
        assert!(
            db.fetch_session_by_token(&session.token).await.is_err(),
            "a session is stored under the token again"
        );
        assert!(db
            .fetch_sessions(&session.user_id)
            .await
            .expect("the sessions")
            .is_empty());
    }
}
