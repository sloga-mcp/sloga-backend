use revolt_database::{
    util::{permissions::DatabasePermissionQuery, reference::Reference},
    Database, GuestOrUser, User,
};
use revolt_models::v0;
use revolt_permissions::PermissionQuery;
use revolt_result::{create_error, Result};
use rocket::{serde::json::Json, State};

/// # Fetch Members
///
/// Fetch all server members.
#[openapi(tag = "Server Members")]
#[get("/<target>/members?<options..>")]
pub async fn fetch_all(
    db: &State<Database>,
    user: GuestOrUser,
    target: Reference<'_>,
    options: v0::OptionsFetchAllMembers,
) -> Result<Json<v0::AllMemberResponse>> {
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

    let mut members = db.fetch_all_members(&server.id).await?;

    let user_ids: Vec<String> = members
        .iter()
        .map(|member| member.id.user.clone())
        .collect();

    let mut users = User::fetch_many_ids_as_mutuals(db, &user, &user_ids).await?;

    // Ensure the lists match up exactly.
    members.sort_by(|a, b| a.id.user.cmp(&b.id.user));
    users.sort_by(|a, b| a.id.cmp(&b.id));

    // Optionally, remove all offline user entries.
    if let Some(true) = options.exclude_offline {
        let mut iter = users.iter();
        members.retain(|_| iter.next().unwrap().online);
        users.retain(|user| user.online);
    }

    Ok(Json(v0::AllMemberResponse {
        members: members.into_iter().map(Into::into).collect(),
        users,
    }))
}

#[cfg(test)]
mod guest_test {
    use revolt_database::{PartialServer, Server, Session, User};
    use rocket::http::{Header, Status};
    use serde_json::Value;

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

    /// User ids of the members in a member list answer
    fn member_ids(answer: &(Status, Value)) -> Vec<String> {
        answer.1["members"]
            .as_array()
            .expect("the members")
            .iter()
            .filter_map(|member| member["_id"]["user"].as_str())
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn a_guest_lists_the_members_of_its_own_server_only() {
        crate::util::test::rt().block_on(a_guest_lists_the_members_of_its_own_server_only_case())
    }

    /// A guest lists the members of its server (the owner and itself, a user
    /// for each). Another server answers as one that does not exist, and so
    /// does its own once it stops taking guests, while the owner is answered
    /// as before.
    async fn a_guest_lists_the_members_of_its_own_server_only_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (owner, owner_session, server, guest, session) = world(&harness).await;

        let path = format!("/servers/{}/members", server.id);
        let answer = get(&harness, &session.token, path.clone()).await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        let mut members = member_ids(&answer);
        members.sort();
        let mut expected = vec![owner.id.clone(), guest.id.clone()];
        expected.sort();
        assert_eq!(members, expected);
        assert_eq!(answer.1["users"].as_array().map(Vec::len), Some(2));

        let owner_answer = get(&harness, &owner_session.token, path.clone()).await;
        assert_eq!(owner_answer.0, Status::Ok, "{}", owner_answer.1);
        assert_eq!(member_ids(&owner_answer).len(), 2);

        let other = elsewhere(&harness).await;
        let answer = get(
            &harness,
            &session.token,
            format!("/servers/{}/members", other.id),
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
