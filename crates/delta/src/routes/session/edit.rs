//! Edit a session
//! PATCH /session/:id
use revolt_database::{Database, Session};
use revolt_models::v0;
use revolt_result::{Result, create_error};
use rocket::serde::json::Json;
use rocket::State;


/// # Edit Session
///
/// Edit current session information.
#[openapi(tag = "Session")]
#[patch("/<id>", data = "<data>")]
pub async fn edit(
    db: &State<Database>,
    user: Session,
    id: String,
    data: Json<v0::DataEditSession>,
) -> Result<Json<v0::SessionInfo>> {
    let session = db.fetch_session(&id).await?;

    rename(db, &user, session, data.into_inner().friendly_name)
        .await
        .map(Json)
}

/// Rename `session`, as it was read a moment ago, for the session `user`
/// that asked.
///
/// On its own so a test can hand it a copy that is older than the row.
async fn rename(
    db: &Database,
    user: &Session,
    mut session: Session,
    name: String,
) -> Result<v0::SessionInfo> {
    // Make sure we own this session
    if user.user_id != session.user_id {
        return Err(create_error!(InvalidSession));
    }

    // Rename the session: only the name is written, and only to a session
    // this user still has. One that was deleted since it was read is
    // answered as the read answers a missing one, and is not stored again.
    if !db.rename_session(&session.id, &user.user_id, &name).await? {
        return Err(create_error!(UnknownUser));
    }

    session.name = name;

    Ok(session.into())
}

#[cfg(test)]
mod tests {
    use crate::{rocket, util::test::TestHarness};
    use rocket::http::{ContentType, Status};
    use revolt_models::v0;
    use serde_json::Value;

    #[test]
    fn success() {
        crate::util::test::rt().block_on(success_case())
    }

    async fn success_case() {
        use rocket::http::Header;

        let harness = TestHarness::new().await;
        let (_, session, _) = harness.new_user().await;

        let res = harness.client
            .patch(format!("/auth/session/{}", session.id))
            .header(ContentType::JSON)
            .header(Header::new("X-Session-Token", session.token))
            .body(
                json!({
                    "friendly_name": "test name"
                })
                .to_string(),
            )
            .dispatch()
            .await;

        assert_eq!(res.status(), Status::Ok);

        assert_eq!(res.into_json::<v0::SessionInfo>().await.unwrap().name, "test name");
    }

    const OLD_ENDPOINT: &str = "https://fcm.googleapis.com/fcm/send/old";
    const NEW_ENDPOINT: &str = "https://fcm.googleapis.com/fcm/send/new";

    fn subscription(endpoint: &str) -> revolt_database::WebPushSubscription {
        revolt_database::WebPushSubscription {
            endpoint: endpoint.to_string(),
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

    /// Status and parsed body of a rename of session `id` sent with `token`
    async fn patch_name(
        harness: &TestHarness,
        token: &str,
        id: &str,
        name: &str,
    ) -> (Status, Value) {
        let res = harness
            .client
            .patch(format!("/auth/session/{}", id))
            .header(ContentType::JSON)
            .header(rocket::http::Header::new("X-Session-Token", token.to_string()))
            .body(json!({ "friendly_name": name }).to_string())
            .dispatch()
            .await;
        let status = res.status();
        let body = res.into_string().await.unwrap_or_default();

        (status, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    #[test]
    fn a_rename_keeps_a_subscription_stored_after_the_session_was_read() {
        crate::util::test::rt()
            .block_on(a_rename_keeps_a_subscription_stored_after_the_session_was_read_case())
    }

    /// A subscription is stored between the route's read of the session and
    /// its write. No request can time that, so the part of the route after
    /// the read is called with the copy that was read.
    ///
    /// Fails if: the rename writes back the subscription of the copy it
    /// read (none at first, then an older one), or does not store the name.
    async fn a_rename_keeps_a_subscription_stored_after_the_session_was_read_case() {
        let harness = TestHarness::new().await;
        let db = &harness.db;
        let (_, session, _) = harness.new_user().await;

        // Read with no subscription, then one is stored
        let read = db.fetch_session(&session.id).await.expect("the session");
        assert!(read.subscription.is_none(), "the control: none yet");
        assert!(
            db.set_session_subscription(&session.id, &subscription(OLD_ENDPOINT))
                .await
                .expect("the subscription"),
            "the control: the session takes a subscription"
        );

        let info = super::rename(db, &session, read, "First".to_string())
            .await
            .expect("the rename");
        assert_eq!(info.name, "First");
        let stored = db.fetch_session(&session.id).await.expect("the session");
        assert_eq!(stored.name, "First");
        assert_eq!(stored.subscription, Some(subscription(OLD_ENDPOINT)));

        // Read with that one, then a newer one is stored
        let read = stored;
        assert!(
            db.set_session_subscription(&session.id, &subscription(NEW_ENDPOINT))
                .await
                .expect("the subscription"),
            "the control: the session takes a newer subscription"
        );

        let info = super::rename(db, &session, read, "Second".to_string())
            .await
            .expect("the rename");
        assert_eq!(info.name, "Second");
        let stored = db.fetch_session(&session.id).await.expect("the session");
        assert_eq!(stored.name, "Second");
        assert_eq!(stored.subscription, Some(subscription(NEW_ENDPOINT)));
        assert_eq!(stored.token, session.token);
    }

    #[test]
    fn renaming_a_deleted_session_does_not_store_it_again() {
        crate::util::test::rt().block_on(renaming_a_deleted_session_does_not_store_it_again_case())
    }

    /// The session is deleted (a sign-out) between the route's read and its
    /// write.
    ///
    /// Fails if: the rename answers anything but what the route answers for
    /// a session that is not stored (`UnknownUser`), or the session is
    /// stored afterwards under the id, the token or the user.
    async fn renaming_a_deleted_session_does_not_store_it_again_case() {
        let harness = TestHarness::new().await;
        let db = &harness.db;
        let (account, session, _) = harness.new_user().await;
        let other = account
            .create_session(db, "Other".to_string())
            .await
            .expect("a second session");

        let read = db.fetch_session(&session.id).await.expect("the session");
        db.delete_session(&session.id)
            .await
            .expect("the session removed");

        let answer = super::rename(db, &other, read, "Back again".to_string()).await;
        assert_eq!(outcome(answer), "UnknownUser");

        assert!(
            db.fetch_session(&session.id).await.is_err(),
            "a session is stored under the id again"
        );
        assert!(
            db.fetch_session_by_token(&session.token).await.is_err(),
            "a session is stored under the token again"
        );
        let left = db
            .fetch_sessions(&session.user_id)
            .await
            .expect("the sessions");
        assert_eq!(left.len(), 1, "only the second session is left");
        assert_eq!(left[0].id, other.id);

        // The control: the route answers a session that is not stored the
        // same way
        let (status, body) = patch_name(&harness, &other.token, &session.id, "Back again").await;
        assert_eq!(status, Status::NotFound, "{}", body);
        assert_eq!(body["type"], "UnknownUser", "{}", body);
    }

    #[test]
    fn a_session_of_another_account_is_not_renamed() {
        crate::util::test::rt().block_on(a_session_of_another_account_is_not_renamed_case())
    }

    /// Fails if: the route renames a session of another account, or
    /// refuses with anything but `InvalidSession`. The control: the same
    /// request for the caller's own session renames it.
    async fn a_session_of_another_account_is_not_renamed_case() {
        let harness = TestHarness::new().await;
        let db = &harness.db;
        let (_, session, _) = harness.new_user().await;
        let (_, theirs, _) = harness.new_user().await;

        let (status, body) = patch_name(&harness, &session.token, &theirs.id, "Not mine").await;
        assert_eq!(status, Status::Unauthorized, "{}", body);
        assert_eq!(body["type"], "InvalidSession", "{}", body);
        assert_eq!(
            db.fetch_session(&theirs.id)
                .await
                .expect("their session")
                .name,
            theirs.name
        );

        let (status, body) = patch_name(&harness, &session.token, &session.id, "Mine").await;
        assert_eq!(status, Status::Ok, "{}", body);
        assert_eq!(body["name"], "Mine", "{}", body);
        assert_eq!(
            db.fetch_session(&session.id)
                .await
                .expect("the session")
                .name,
            "Mine"
        );
    }
}
