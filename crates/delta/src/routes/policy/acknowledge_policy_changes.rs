use revolt_database::{Database, GuestOrUser};
use revolt_result::Result;

use rocket::State;
use rocket_empty::EmptyResponse;

/// # Acknowledge Policy Changes
///
/// Accept/acknowledge changes to platform policy.
#[openapi(tag = "Policy")]
#[post("/acknowledge")]
pub async fn acknowledge_policy_changes(
    db: &State<Database>,
    user: GuestOrUser,
) -> Result<EmptyResponse> {
    let GuestOrUser(user) = user;
    db.acknowledge_policy_changes(&user.id).await?;
    Ok(EmptyResponse)
}

#[cfg(test)]
mod guest_test {
    use iso8601_timestamp::Timestamp;
    use rocket::http::{Header, Status};

    use crate::util::test::{guests_on, new_guest, TestHarness};

    #[test]
    fn a_guest_acknowledges_for_itself_only() {
        crate::util::test::rt().block_on(a_guest_acknowledges_for_itself_only_case())
    }

    /// A guest acknowledges the policy changes: its own row moves to the
    /// newest change and nobody else's row is written. An ordinary user is
    /// answered as before.
    async fn a_guest_acknowledges_for_itself_only_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let (guest, session) = new_guest(&harness.db, &server).await;
        let before = harness.db.fetch_user(&owner.id).await.expect("the owner");

        let response = harness
            .client
            .post("/policy/acknowledge")
            .header(Header::new("x-session-token", session.token.to_string()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NoContent);
        drop(response);

        let newest = harness
            .db
            .fetch_policy_changes()
            .await
            .expect("the policy changes")
            .into_iter()
            .map(|policy| policy.created_time)
            .max()
            .unwrap_or(Timestamp::UNIX_EPOCH);
        let stored = harness.db.fetch_user(&guest.id).await.expect("the guest");
        assert_eq!(stored.last_acknowledged_policy_change, newest);
        assert!(stored.is_guest(), "still a guest");

        let after = harness.db.fetch_user(&owner.id).await.expect("the owner");
        assert_eq!(
            after.last_acknowledged_policy_change,
            before.last_acknowledged_policy_change,
            "nobody else's row is written"
        );

        let response = harness
            .client
            .post("/policy/acknowledge")
            .header(Header::new(
                "x-session-token",
                owner_session.token.to_string(),
            ))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NoContent);
    }
}
