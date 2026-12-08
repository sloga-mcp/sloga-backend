use revolt_database::util::unreads::fetch_unreads_with_summary;
use revolt_database::{Database, GuestOrUser};
use revolt_models::v0;
use revolt_result::Result;
use rocket::serde::json::Json;
use rocket::State;

/// # Fetch Unreads
///
/// Fetch information about unread state on channels.
#[openapi(tag = "Sync")]
#[get("/unreads")]
pub async fn unreads(
    db: &State<Database>,
    user: GuestOrUser,
) -> Result<Json<Vec<v0::ChannelUnread>>> {
    let GuestOrUser(user) = user;
    fetch_unreads_with_summary(db, &user.id).await.map(Json)
}

#[cfg(test)]
mod guest_test {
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

    #[test]
    fn a_guest_fetches_its_own_unreads_only() {
        crate::util::test::rt().block_on(a_guest_fetches_its_own_unreads_only_case())
    }

    /// A guest and a member each hold an unread row for the same channel.
    /// Each is given their own row and nobody else's.
    async fn a_guest_fetches_its_own_unreads_only_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, channel) = harness.new_protectable_channel(&owner).await;
        let (guest, session) = new_guest(&harness.db, &server).await;

        let message = Ulid::new().to_string();
        for user in [&guest, &owner] {
            harness
                .db
                .acknowledge_message(channel.id(), &user.id, &message)
                .await
                .expect("the unread row")
                .expect("the channel exists");
        }

        for (case, token, id) in [
            ("guest", &session.token, &guest.id),
            ("ordinary", &owner_session.token, &owner.id),
        ] {
            let answer = get(&harness, token, "/sync/unreads".to_string()).await;
            assert_eq!(answer.0, Status::Ok, "{case}: {}", answer.1);
            let rows = answer.1.as_array().expect("a list of unreads");
            assert!(
                rows.iter().all(|row| row["_id"]["user"] == id.as_str()),
                "{case}: {rows:?}"
            );
            assert!(
                rows.iter().any(|row| row["_id"]["channel"] == channel.id()),
                "{case}: {rows:?}"
            );
        }
    }
}
