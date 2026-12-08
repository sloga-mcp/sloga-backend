use revolt_database::{
    util::{permissions::DatabasePermissionQuery, reference::Reference},
    Database, GuestOrUser,
};
use revolt_models::v0;
use revolt_permissions::PermissionQuery;
use revolt_result::{create_error, Result};
use rocket::{serde::json::Json, State};

/// # Fetch Server Emoji
///
/// Fetch all emoji on a server.
#[openapi(tag = "Server Customisation")]
#[get("/<target>/emojis")]
pub async fn list_emoji(
    db: &State<Database>,
    user: GuestOrUser,
    target: Reference<'_>,
) -> Result<Json<Vec<v0::Emoji>>> {
    let GuestOrUser(user) = user;
    let server = target.as_server(db).await?;
    let mut query = DatabasePermissionQuery::new(db, &user).server(&server);
    if !query.are_we_a_member().await {
        return Err(create_error!(NotFound));
    }

    // A guest is answered only while the server takes guests
    if user.is_guest() && query.is_server_closed_to_guests().await {
        return Err(create_error!(NotFound));
    }

    // Fetch all emoji from server if we can view it
    db.fetch_emoji_by_parent_id(&server.id)
        .await
        .map(|v| v.into_iter().map(Into::into).collect())
        .map(Json)
}

#[cfg(test)]
mod guest_test {
    use revolt_database::{Emoji, EmojiParent, PartialServer, Server, Session, User};
    use rocket::http::{Header, Status};
    use serde_json::Value;
    use ulid::Ulid;

    use crate::util::test::{guests_on, new_guest, TestHarness};

    /// Status and JSON body (`Null` when there is none) of a GET as `token`
    async fn get(harness: &TestHarness, token: &str, path: String) -> (Status, Value) {
        let response = harness
            .client
            .get(path)
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await;
        let status = response.status();
        let body = response.into_json::<Value>().await.unwrap_or(Value::Null);
        (status, body)
    }

    #[track_caller]
    fn assert_refused(answer: &(Status, Value), status: Status, kind: &str, case: &str) {
        assert_eq!(answer.0, status, "{case}: {}", answer.1);
        assert_eq!(answer.1["type"], kind, "{case}: {}", answer.1);
    }

    /// Set `allow_guests` in the stored row
    async fn set_allow_guests(harness: &TestHarness, server_id: &str, value: bool) {
        harness
            .db
            .update_server(
                server_id,
                &PartialServer {
                    allow_guests: Some(value),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("allow_guests");
        let stored = harness.db.fetch_server(server_id).await.expect("the server");
        assert_eq!(stored.allow_guests, value, "the fixture: allow_guests is stored");
    }

    /// A server, its owner (a member, with a session) and a live guest of
    /// it. `guests_on` must have run first.
    async fn world(harness: &TestHarness) -> (User, Session, Server, User, Session) {
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        harness.join_server(&server, &owner).await;
        let (guest, session) = new_guest(&harness.db, &server).await;

        // The fixture turned `allow_guests` on in the stored row only
        let server = harness.db.fetch_server(&server.id).await.expect("the server");
        assert!(server.allow_guests, "the fixture: the server takes guests");
        (owner, owner_session, server, guest, session)
    }

    /// Another server that takes guests too (its owner a member), so a
    /// refusal there is about membership and nothing else
    async fn elsewhere(harness: &TestHarness) -> Server {
        let (_, _, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        harness.join_server(&server, &owner).await;
        set_allow_guests(harness, &server.id, true).await;
        harness
            .db
            .fetch_server(&server.id)
            .await
            .expect("the other server")
    }

    /// An emoji of `server`, stored directly
    async fn new_emoji(harness: &TestHarness, server: &Server) -> Emoji {
        let emoji = Emoji {
            id: Ulid::new().to_string(),
            parent: EmojiParent::Server {
                id: server.id.clone(),
            },
            creator_id: server.owner.clone(),
            name: "guest_test".to_string(),
            animated: false,
            nsfw: false,
        };
        harness.db.insert_emoji(&emoji).await.expect("emoji");
        emoji
    }

    #[test]
    fn a_guest_lists_the_emoji_of_its_own_server_only() {
        crate::util::test::rt().block_on(a_guest_lists_the_emoji_of_its_own_server_only_case())
    }

    /// A guest lists the emoji of its server. Another server answers as one
    /// that does not exist, and so does its own once it stops taking guests,
    /// while the owner is answered as before.
    async fn a_guest_lists_the_emoji_of_its_own_server_only_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_owner, owner_session, server, _guest, session) = world(&harness).await;
        let emoji = new_emoji(&harness, &server).await;

        let path = format!("/servers/{}/emojis", server.id);
        let answer = get(&harness, &session.token, path.clone()).await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        let ids: Vec<&str> = answer
            .1
            .as_array()
            .expect("a list of emoji")
            .iter()
            .filter_map(|emoji| emoji["_id"].as_str())
            .collect();
        assert_eq!(ids, vec![emoji.id.as_str()]);

        let other = elsewhere(&harness).await;
        new_emoji(&harness, &other).await;
        let answer = get(
            &harness,
            &session.token,
            format!("/servers/{}/emojis", other.id),
        )
        .await;
        assert_refused(&answer, Status::NotFound, "NotFound", "another server");

        set_allow_guests(&harness, &server.id, false).await;
        let answer = get(&harness, &session.token, path.clone()).await;
        assert_refused(&answer, Status::NotFound, "NotFound", "closed to guests");
        let owner_answer = get(&harness, &owner_session.token, path).await;
        assert_eq!(owner_answer.0, Status::Ok, "{}", owner_answer.1);
    }
}
