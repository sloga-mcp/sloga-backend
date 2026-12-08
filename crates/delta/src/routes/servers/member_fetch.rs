use revolt_database::{
    util::{permissions::DatabasePermissionQuery, reference::Reference},
    Database, GuestOrUser,
};
use revolt_models::v0;
use revolt_permissions::PermissionQuery;
use revolt_result::{create_error, Result};
use rocket::{serde::json::Json, State};

/// # Fetch Member
///
/// Retrieve a member.
#[openapi(tag = "Server Members")]
#[get("/<server_id>/members/<member_id>?<roles>")]
pub async fn fetch(
    db: &State<Database>,
    user: GuestOrUser,
    server_id: Reference<'_>,
    member_id: Reference<'_>,
    roles: Option<bool>,
) -> Result<Json<v0::MemberResponse>> {
    let GuestOrUser(user) = user;
    let server = server_id.as_server(db).await?;
    let mut query = DatabasePermissionQuery::new(db, &user).server(&server);
    if !query.are_we_a_member().await {
        return Err(create_error!(NotFound));
    }

    // A guest is answered only while the server takes guests
    if user.is_guest() && query.is_server_closed_to_guests().await {
        return Err(create_error!(NotFound));
    }

    let member = member_id.as_member(db, &server.id).await?;
    if let Some(true) = roles {
        Ok(Json(v0::MemberResponse::MemberWithRoles {
            roles: server
                .roles
                .into_iter()
                .filter(|(k, _)| member.roles.contains(k))
                .map(|(k, v)| (k, v.into()))
                .collect(),
            member: member.into(),
        }))
    } else {
        Ok(Json(v0::MemberResponse::Member(member.into())))
    }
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

    #[test]
    fn a_guest_fetches_members_of_its_own_server_only() {
        crate::util::test::rt().block_on(a_guest_fetches_members_of_its_own_server_only_case())
    }

    /// A guest fetches a member of its server, and itself, with or without
    /// the roles. A member of another server answers as one that does not
    /// exist, and so does its own server once it stops taking guests, while
    /// the owner is answered as before.
    async fn a_guest_fetches_members_of_its_own_server_only_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (owner, owner_session, server, guest, session) = world(&harness).await;

        for (case, id) in [("another member", &owner.id), ("itself", &guest.id)] {
            let path = format!("/servers/{}/members/{}", server.id, id);
            let answer = get(&harness, &session.token, path.clone()).await;
            assert_eq!(answer.0, Status::Ok, "{case}: {}", answer.1);
            assert_eq!(answer.1["_id"]["user"], id.as_str(), "{case}");

            let answer = get(&harness, &session.token, format!("{path}?roles=true")).await;
            assert_eq!(answer.0, Status::Ok, "{case}: {}", answer.1);
            assert_eq!(answer.1["member"]["_id"]["user"], id.as_str(), "{case}");
        }

        let other = elsewhere(&harness).await;
        let answer = get(
            &harness,
            &session.token,
            format!("/servers/{}/members/{}", other.id, other.owner),
        )
        .await;
        assert_refused(&answer, Status::NotFound, "NotFound", "another server");

        set_allow_guests(&harness, &server.id, false).await;
        let path = format!("/servers/{}/members/{}", server.id, owner.id);
        let answer = get(&harness, &session.token, path.clone()).await;
        assert_refused(&answer, Status::NotFound, "NotFound", "closed to guests");
        let owner_answer = get(&harness, &owner_session.token, path).await;
        assert_eq!(owner_answer.0, Status::Ok, "{}", owner_answer.1);
    }
}
