use revolt_database::GuestOrUser;
use revolt_models::v0;
use revolt_result::Result;
use rocket::serde::json::Json;

/// # Fetch Self
///
/// Retrieve your user information.
#[openapi(tag = "User Information")]
#[get("/@me")]
pub async fn fetch(user: GuestOrUser) -> Result<Json<v0::User>> {
    let GuestOrUser(user) = user;
    Ok(Json(user.into_self(false).await))
}

#[cfg(test)]
mod guest_test {
    use rocket::http::{Header, Status};
    use serde_json::Value;

    use crate::util::test::{guests_on, new_guest, TestHarness};

    #[test]
    fn a_guest_fetches_its_own_user() {
        crate::util::test::rt().block_on(a_guest_fetches_its_own_user_case())
    }

    /// A guest gets its own user, with the guest details on it. An ordinary
    /// user gets theirs as before, with none.
    async fn a_guest_fetches_its_own_user_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let (guest, session) = new_guest(&harness.db, &server).await;

        for (case, token, id) in [
            ("guest", &session.token, &guest.id),
            ("ordinary", &owner_session.token, &owner.id),
        ] {
            let response = harness
                .client
                .get("/users/@me")
                .header(Header::new("x-session-token", token.to_string()))
                .dispatch()
                .await;
            assert_eq!(response.status(), Status::Ok, "{case}");
            let user: Value = response.into_json().await.expect("a user");
            assert_eq!(user["_id"], id.as_str(), "{case}: {user}");

            if case == "guest" {
                assert_eq!(user["guest"]["server"], server.id.as_str(), "{user}");
            } else {
                assert!(user.get("guest").is_none(), "{user}");
            }
        }
    }
}
