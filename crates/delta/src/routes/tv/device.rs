//! What a TV may do with its own credential.

use revolt_database::{now_ms, Database, TvRequestKind};
use revolt_models::v0;
use revolt_result::Result;
use rocket::serde::json::Json;
use rocket::State;
use rocket_empty::EmptyResponse;

use crate::util::tv::{
    access, checked, count_sign_in, gate, notify_user, read_request, request_state, servers_for,
    start_sign_in, TvBody, TvDeviceAuth,
};

/// # Fetch Home Servers for a TV
///
/// Fetch the servers the TV's account owns, then the ones shared with it.
#[openapi(tag = "Sloga TV")]
#[get("/device/servers")]
pub async fn device_servers(
    db: &State<Database>,
    auth: TvDeviceAuth,
) -> Result<Json<v0::TvDeviceServers>> {
    let cfg = gate(&auth.user).await?;
    let (mut servers, shared) = servers_for(db, &cfg, &auth.user, now_ms()).await?;
    servers.extend(shared);

    Ok(Json(v0::TvDeviceServers { servers }))
}

/// # Sign a TV In
///
/// Ask a home server to approve the sign-in the TV started there. Repeating
/// the same request returns the same progress.
#[openapi(tag = "Sloga TV")]
#[post("/device/servers/<id>/sign_in", data = "<data>")]
pub async fn device_sign_in(
    db: &State<Database>,
    auth: TvDeviceAuth,
    id: String,
    data: TvBody<v0::DataTvSignIn>,
) -> Result<Json<v0::TvSignIn>> {
    let TvBody(data) = data;
    checked(&data)?;
    count_sign_in(&auth.user.id, &id, &auth.device.id).await?;

    let access = access(db, &id, &auth.user).await?;
    start_sign_in(db, &access, &auth.user.id, &auth.device, &data, now_ms())
        .await
        .map(Json)
}

/// # Fetch Sign-In of a TV
///
/// Fetch the progress of a sign-in this TV asked for.
#[openapi(tag = "Sloga TV")]
#[get("/device/servers/<id>/sign_in/<request>")]
pub async fn device_sign_in_status(
    db: &State<Database>,
    auth: TvDeviceAuth,
    id: String,
    request: String,
) -> Result<Json<v0::TvSignIn>> {
    let now = now_ms();
    let access = access(db, &id, &auth.user).await?;
    let request = read_request(
        db,
        &access.server,
        &request,
        &auth.user.id,
        Some(&auth.device.id),
        TvRequestKind::ApproveCode,
        now,
    )
    .await?;

    Ok(Json(v0::TvSignIn {
        state: request_state(&request, &access.server, now),
        request_id: request.id,
    }))
}

/// # Sign a TV Out
///
/// The TV's credential stops working at once. Each home server signs the TV
/// out at its next check-in.
#[openapi(tag = "Sloga TV")]
#[delete("/device")]
pub async fn device_sign_out(db: &State<Database>, auth: TvDeviceAuth) -> Result<EmptyResponse> {
    db.delete_tv_device(&auth.device.id, &auth.user.id).await?;
    db.delete_tv_requests_for_device(&auth.device.id).await?;
    notify_user(&auth.user.id, v0::TvUpdateKind::Devices, None).await;

    Ok(EmptyResponse)
}

#[cfg(test)]
mod tests {
    use revolt_database::{RelationshipStatus, TvRequestOutcome, TvShareState};
    use revolt_models::v0;
    use rocket::http::{ContentType, Header, Method};
    use serde_json::{json, Value};

    use crate::util::test::{rt, TestHarness};
    use crate::util::tv::testing::*;

    /// Ask as a TV; the status and the JSON answered, `Null` for none
    async fn ask(
        harness: &TestHarness,
        method: Method,
        path: &str,
        credential: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut request = harness
            .client
            .req(method, format!("/tv/device{path}"))
            .header(Header::new("x-tv-device-token", credential.to_string()));
        if let Some(body) = body {
            request = request.header(ContentType::JSON).body(body.to_string());
        }
        let response = request.dispatch().await;
        let status = response.status().code;
        let text = response.into_string().await.unwrap_or_default();
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    fn sign_in(code: &str) -> Option<Value> {
        Some(json!({ "code": code, "secret_hash": "0e".repeat(32) }))
    }

    /// Fails if: a TV does not get the servers of its account, own ones
    /// first, or gets one more.
    #[test]
    fn a_tv_lists_the_servers_of_its_account() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let user = person(db).await;
            let friend = person(db).await;
            let given = stored_server(db, &friend.id, |_| {}).await;
            let invited = stored_server(db, &friend.id, |_| {}).await;
            stored_server(db, &friend.id, |_| {}).await;
            let own = stored_server(db, &user.id, |_| {}).await;
            share(db, &given.id, &user.id, TvShareState::Accepted).await;
            share(db, &invited.id, &user.id, TvShareState::Pending).await;
            let (_, credential) = tv(db, &user.id).await;

            let (status, answer) = ask(&harness, Method::Get, "/servers", &credential, None).await;
            assert_eq!(status, 200);
            let servers = answer["servers"].as_array().unwrap();
            assert_eq!(servers.len(), 2, "{answer}");
            assert_eq!(servers[0]["id"], own.id.as_str());
            assert_eq!(servers[0]["mine"], true);
            assert_eq!(servers[1]["id"], given.id.as_str());
            assert_eq!(servers[1]["mine"], false);
        })
    }

    /// Fails if: a TV cannot follow its own sign-in to the end, another TV of
    /// the same person can read it, or it works on a server the person has no
    /// access to (any more).
    #[test]
    fn a_tv_signs_in_on_a_shared_server() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let user = person(db).await;
            let owner = person(db).await;
            let server = stored_server(db, &owner.id, |_| {}).await;
            let closed = stored_server(db, &owner.id, |_| {}).await;
            share(db, &server.id, &user.id, TvShareState::Accepted).await;
            let (_, credential) = tv(db, &user.id).await;
            let (_, other_tv) = tv(db, &user.id).await;

            let start = format!("/servers/{}/sign_in", server.id);
            let (status, first) = ask(
                &harness,
                Method::Post,
                &start,
                &credential,
                sign_in("123456"),
            )
            .await;
            assert_eq!((status, &first["state"]), (200, &json!("waiting")));
            assert_eq!(
                ask(
                    &harness,
                    Method::Post,
                    &start,
                    &credential,
                    sign_in("123456")
                )
                .await,
                (200, first.clone())
            );

            let request = first["request_id"].as_str().unwrap();
            let progress = format!("{start}/{request}");
            assert_eq!(
                ask(&harness, Method::Get, &progress, &credential, None).await,
                (200, first.clone())
            );
            let not_found = (404, json!({ "type": "NotFound" }));
            assert_eq!(
                ask(&harness, Method::Get, &progress, &other_tv, None).await,
                not_found
            );

            assert!(db
                .finish_tv_request(&server.id, request, TvRequestOutcome::Approved, None, None)
                .await
                .unwrap());
            assert_eq!(
                ask(&harness, Method::Get, &progress, &credential, None).await,
                (200, json!({ "request_id": request, "state": "ready" }))
            );

            // No share, and none that counts after a block
            let elsewhere = format!("/servers/{}/sign_in", closed.id);
            assert_eq!(
                ask(
                    &harness,
                    Method::Post,
                    &elsewhere,
                    &credential,
                    sign_in("123456")
                )
                .await,
                not_found
            );
            relate(db, &owner.id, &user.id, RelationshipStatus::Blocked).await;
            assert_eq!(
                ask(
                    &harness,
                    Method::Post,
                    &start,
                    &credential,
                    sign_in("123457")
                )
                .await,
                not_found
            );
            assert_eq!(
                ask(&harness, Method::Get, &progress, &credential, None).await,
                not_found
            );
        })
    }

    /// Fails if: a body that is wrong is accepted, counted or repeated in the
    /// answer, or the eleventh sign-in within ten minutes gets through.
    #[test]
    fn sign_ins_are_checked_and_counted() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let user = person(db).await;
            let server = stored_server(db, &user.id, |_| {}).await;
            let (_, credential) = tv(db, &user.id).await;
            let start = format!("/servers/{}/sign_in", server.id);

            assert_eq!(
                ask(
                    &harness,
                    Method::Post,
                    &start,
                    &credential,
                    sign_in("12345x")
                )
                .await,
                (400, json!({ "type": "FailedValidation", "error": "code" }))
            );

            for n in 0..10 {
                let code = format!("{n:06}");
                let answer = ask(&harness, Method::Post, &start, &credential, sign_in(&code)).await;
                assert_eq!(answer.0, 200, "{n} {}", answer.1);
            }
            let (status, answer) = ask(
                &harness,
                Method::Post,
                &start,
                &credential,
                sign_in("000010"),
            )
            .await;
            assert_eq!(
                (status, &answer["type"]),
                (429, &json!("TvTooManyAttempts"))
            );
            assert!((500..=600).contains(&answer["retry_after"].as_u64().unwrap()));
            let open = db
                .fetch_open_tv_requests(&server.id, revolt_database::now_ms())
                .await
                .unwrap();
            assert_eq!(open.len(), 10);
        })
    }

    /// Fails if: a TV that signs out keeps working, leaves a sign-in behind
    /// that a server could still approve, takes another TV with it, or the
    /// person's apps are not told.
    #[test]
    fn a_tv_signs_itself_out() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            let mut harness = TestHarness::new().await;
            let db = harness.db.clone();
            let user = person(&db).await;
            let server = stored_server(&db, &user.id, |_| {}).await;
            let (device, credential) = tv(&db, &user.id).await;
            let (other, other_credential) = tv(&db, &user.id).await;
            let start = format!("/servers/{}/sign_in", server.id);
            for credential in [&credential, &other_credential] {
                let answer = ask(
                    &harness,
                    Method::Post,
                    &start,
                    credential,
                    sign_in("123456"),
                )
                .await;
                assert_eq!(answer.0, 200);
            }

            assert_eq!(
                ask(&harness, Method::Delete, "", &credential, None).await.0,
                204
            );
            assert_eq!(
                ask(&harness, Method::Get, "/servers", &credential, None)
                    .await
                    .0,
                401
            );
            assert!(db.fetch_tv_device(&device.id).await.unwrap().is_none());
            let open = db
                .fetch_open_tv_requests(&server.id, revolt_database::now_ms())
                .await
                .unwrap();
            assert_eq!(open.len(), 1);
            assert_eq!(open[0].device_id, other.id);
            assert_eq!(
                ask(&harness, Method::Get, "/servers", &other_credential, None)
                    .await
                    .0,
                200
            );

            harness
                .wait_for_event(&format!("{}!", user.id), |event| {
                    matches!(
                        event,
                        revolt_database::events::client::EventV1::TvUpdate {
                            kind: v0::TvUpdateKind::Devices,
                            ..
                        }
                    )
                })
                .await;
        })
    }

    /// Fails if: a route for TVs answers without a TV's credential, or while
    /// Sloga TV is off.
    #[test]
    fn the_routes_need_a_tv_and_the_switch() {
        rt().block_on(async {
            tv_off().await;
            let harness = TestHarness::new().await;
            let user = person(&harness.db).await;
            let (_, credential) = tv(&harness.db, &user.id).await;

            for (method, path, body) in [
                (Method::Get, "/servers", None),
                (Method::Post, "/servers/x/sign_in", sign_in("123456")),
                (Method::Get, "/servers/x/sign_in/y", None),
                (Method::Delete, "", None),
            ] {
                let answer = ask(&harness, method, path, "", body.clone()).await;
                assert_eq!(answer.0, 401, "{method} {path}");
                let answer = ask(&harness, method, path, &credential, body).await;
                assert_eq!(answer.0, 403, "{method} {path}");
            }
        })
    }
}
