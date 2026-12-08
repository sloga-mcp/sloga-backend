use revolt_database::{
    util::{permissions::DatabasePermissionQuery, reference::Reference},
    Database, GuestOrUser,
};
use revolt_models::v0;

use revolt_permissions::{calculate_user_permissions, UserPermission};
use revolt_result::Result;
use rocket::{serde::json::Json, State};

/// # Fetch User
///
/// Retrieve a user's information.
#[openapi(tag = "User Information")]
#[get("/<target>")]
pub async fn fetch(
    db: &State<Database>,
    user: GuestOrUser,
    target: Reference<'_>,
) -> Result<Json<v0::User>> {
    let GuestOrUser(user) = user;
    if user.id == target.id {
        return Ok(Json(user.into_self(false).await));
    }

    let target = target.as_user(db).await?;

    let mut query = DatabasePermissionQuery::new(db, &user).user(&target);
    calculate_user_permissions(&mut query)
        .await
        .throw_if_lacking_user_permission(UserPermission::Access)?;

    Ok(Json(target.into(db, &user).await))
}

#[cfg(test)]
mod guest_test {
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

    #[test]
    fn a_guest_resolves_itself_and_nobody_else() {
        crate::util::test::rt().block_on(a_guest_resolves_itself_and_nobody_else_case())
    }

    /// A guest fetches its own id. Any other user is refused by the user
    /// permission check, a member of the guest's own server included. An
    /// ordinary user fetches themselves as before.
    async fn a_guest_resolves_itself_and_nobody_else_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, _, stranger) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        harness.join_server(&server, &owner).await;
        let (guest, session) = new_guest(&harness.db, &server).await;

        let own = get(&harness, &session.token, format!("/users/{}", guest.id)).await;
        assert_eq!(own.0, Status::Ok, "{}", own.1);
        assert_eq!(own.1["_id"], guest.id.as_str());
        assert_eq!(own.1["guest"]["server"], server.id.as_str(), "{}", own.1);

        for (case, other) in [("a member of its server", &owner), ("a stranger", &stranger)] {
            let answer = get(&harness, &session.token, format!("/users/{}", other.id)).await;
            assert_refused(&answer, Status::Forbidden, "MissingPermission", case);
        }

        let ordinary = get(
            &harness,
            &owner_session.token,
            format!("/users/{}", owner.id),
        )
        .await;
        assert_eq!(ordinary.0, Status::Ok, "{}", ordinary.1);
        assert_eq!(ordinary.1["_id"], owner.id.as_str());
    }
}
