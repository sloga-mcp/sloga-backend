use revolt_database::{is_invalid_session, GuestOrUser, Session};
use revolt_result::{create_error, Error, ErrorType, Result};

use rocket::serde::json::Json;
use serde::Serialize;

/// # Onboarding Status
#[derive(Serialize, JsonSchema)]
pub struct DataHello {
    /// Whether onboarding is required
    onboarding: bool,
}

/// What a request without a usable session is answered: a missing header
/// reads as a dead session (401), the way the guards answer it
fn no_session(error: Error) -> Error {
    if matches!(error.error_type, ErrorType::MissingHeaders) {
        create_error!(InvalidSession)
    } else {
        error
    }
}

/// # Check Onboarding Status
///
/// This will tell you whether the current account requires onboarding or whether you can continue to send requests as usual. You may skip calling this if you're restoring an existing session.
#[openapi(tag = "Onboarding")]
#[get("/hello")]
pub async fn hello(
    session: std::result::Result<Session, Error>,
    user: std::result::Result<GuestOrUser, Error>,
) -> Result<Json<DataHello>> {
    let onboarding = match (user, session) {
        // A guest has its user from the start and never needs onboarding.
        // `Session` refuses a guest's session, so only an account that is
        // not a guest has to show a session of its own here.
        (Ok(GuestOrUser(user)), session) => {
            if !user.is_guest() {
                session.map_err(no_session)?;
            }

            false
        }
        // An ordinary session with no user yet. A guest's session never
        // reads as this: with its guest expired or removed the answer is
        // the 401 below, so the client signs out instead of opening the
        // username picker.
        (Err(e), Ok(_)) if is_invalid_session(&e) => true,
        // A lookup failure must not read as "needs onboarding", or the client
        // would send an existing user to the username picker. A guest
        // refusal (guest access switched off) is passed on as it is.
        (Err(e), _) => return Err(no_session(e)),
    };

    Ok(Json(DataHello { onboarding }))
}

#[cfg(test)]
mod test {
    use crate::{rocket, util::test::TestHarness};
    use rocket::http::{Header, Status};
    use serde_json::{json, Value};

    async fn hello_status(harness: &TestHarness, token: &str) -> (Status, Value) {
        let response = harness
            .client
            .get("/onboard/hello")
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await;
        let status = response.status();
        let body: Value = response.into_json().await.expect("json body");
        (status, body)
    }

    #[test]
    fn hello_session_without_user_needs_onboarding() {
        crate::util::test::rt().block_on(hello_session_without_user_needs_onboarding_case())
    }

    async fn hello_session_without_user_needs_onboarding_case() {
        let harness = TestHarness::new().await;
        let id = ulid::Ulid::new().to_string();
        let (_, session) = harness.account_from_user(id.clone()).await;
        assert!(harness.db.fetch_user(&id).await.is_err());

        let (status, body) = hello_status(&harness, &session.token).await;
        assert_eq!(status, Status::Ok);
        assert_eq!(body, json!({ "onboarding": true }));
    }

    #[test]
    fn hello_onboarded_user_needs_no_onboarding() {
        crate::util::test::rt().block_on(hello_onboarded_user_needs_no_onboarding_case())
    }

    async fn hello_onboarded_user_needs_no_onboarding_case() {
        let harness = TestHarness::new().await;
        let (_, session, _) = harness.new_user().await;

        let (status, body) = hello_status(&harness, &session.token).await;
        assert_eq!(status, Status::Ok);
        assert_eq!(body, json!({ "onboarding": false }));
    }
}

#[cfg(test)]
mod guest_test {
    use crate::util::test::{guests_on, new_guest, new_guest_expiring, TestHarness};
    use iso8601_timestamp::Timestamp;
    use rocket::http::{Header, Status};
    use serde_json::{json, Value};

    async fn hello_status(harness: &TestHarness, token: &str) -> (Status, Value) {
        let response = harness
            .client
            .get("/onboard/hello")
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await;
        let status = response.status();
        let body: Value = response.into_json().await.expect("json body");
        (status, body)
    }

    #[test]
    fn hello_guest_needs_no_onboarding() {
        crate::util::test::rt().block_on(hello_guest_needs_no_onboarding_case())
    }

    /// A guest is told it needs no onboarding. With guest access on, an
    /// ordinary user and a session with no user yet are answered as before.
    async fn hello_guest_needs_no_onboarding_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, owner_session, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        let (_, session) = new_guest(&harness.db, &server).await;

        let (status, body) = hello_status(&harness, &session.token).await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(body, json!({ "onboarding": false }));

        let (status, body) = hello_status(&harness, &owner_session.token).await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(body, json!({ "onboarding": false }));

        let id = ulid::Ulid::new().to_string();
        let (_, pending) = harness.account_from_user(id.clone()).await;
        assert!(harness.db.fetch_user(&id).await.is_err());
        let (status, body) = hello_status(&harness, &pending.token).await;
        assert_eq!(status, Status::Ok, "{body}");
        assert_eq!(body, json!({ "onboarding": true }));
    }

    #[test]
    fn hello_expired_or_removed_guest_is_signed_out() {
        crate::util::test::rt().block_on(hello_expired_or_removed_guest_is_signed_out_case())
    }

    /// A guest whose time is up, one that is being removed and one whose
    /// user row is already gone all get 401 `InvalidSession`. None is told
    /// it needs onboarding: that would send it to the username picker.
    async fn hello_expired_or_removed_guest_is_signed_out_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;

        // Time is up
        let (_, expired) = new_guest_expiring(&harness.db, &server, Timestamp::UNIX_EPOCH).await;
        // Claimed for removal while it still had time left
        let (claimed_guest, claimed) = new_guest(&harness.db, &server).await;
        assert!(harness
            .db
            .claim_guest_purge(&claimed_guest.id, None, Timestamp::now_utc(), "left", None)
            .await
            .expect("the claim")
            .is_some());
        // The user row is gone and the session is not (a removal part way)
        let (gone_guest, gone) = new_guest(&harness.db, &server).await;
        let stamp = harness
            .db
            .claim_guest_purge(&gone_guest.id, None, Timestamp::now_utc(), "left", None)
            .await
            .expect("the claim")
            .and_then(|user| user.guest_purge)
            .expect("a claimed guest")
            .claimed_at;
        assert!(harness
            .db
            .delete_guest_user(&gone_guest.id, stamp)
            .await
            .expect("the user row deleted"));

        for (case, session) in [("expired", &expired), ("claimed", &claimed), ("gone", &gone)] {
            let (status, body) = hello_status(&harness, &session.token).await;
            assert_eq!(status, Status::Unauthorized, "{case}: {body}");
            assert_eq!(body["type"], "InvalidSession", "{case}: {body}");
            assert!(body.get("onboarding").is_none(), "{case}: {body}");
        }
    }
}
