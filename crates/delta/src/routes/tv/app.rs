use std::collections::{HashMap, HashSet};

use revolt_database::{
    now_ms, tv_unlink_server, util::name_filter::contains_blocked_slur, Database, Session,
    TvCertState, TvCertificate, TvCertificateRequest, TvDevice, TvDeviceKind, TvRequest,
    TvRequestKind, TvServer, TvServerState, TvShareState, User,
};
use revolt_models::v0;
use revolt_result::{create_error, ErrorType, Result};
use revolt_tv::limits::limits_for;
use rocket::serde::json::Json;
use rocket::State;
use rocket_empty::EmptyResponse;
use ulid::Ulid;

use super::shares::open_invite;
use crate::util::tv::{self, TvBody};

/// Longest device name a home server is given
const DEVICE_NAME_LENGTH: usize = 64;

/// Name of an app whose session has none
const UNNAMED_APP: &str = "Sloga";

/// # Fetch Sloga TV
///
/// The caller's own home servers, those shared with them, unanswered invites, and
/// the TVs and apps they are signed in on.
#[openapi(tag = "Sloga TV")]
#[get("/")]
pub async fn overview(
    db: &State<Database>,
    user: User,
    session: Option<Session>,
) -> Result<Json<v0::TvOverview>> {
    let cfg = tv::gate(&user).await?;
    let (servers, shared) = tv::servers_for(db, &cfg, &user, now_ms()).await?;

    let mut invites = vec![];
    for share in db.fetch_tv_shares_by_user(&user.id).await? {
        if share.state != TvShareState::Pending {
            continue;
        }
        if let Some((server, owner)) = open_invite(db, &share.id.server, &user).await? {
            invites.push(v0::TvInviteView {
                id: server.id,
                name: server.name,
                owner: v0::TvOwner {
                    id: owner.id,
                    username: owner.username,
                },
            });
        }
    }

    Ok(Json(v0::TvOverview {
        servers,
        shared,
        invites,
        devices: device_views(db, &user, session.as_ref()).await?,
        limits: limits_for(&user),
    }))
}

/// # Fetch Home Server
///
/// A home server the caller owns or was given access to.
#[openapi(tag = "Sloga TV")]
#[get("/servers/<id>")]
pub async fn fetch_server(
    db: &State<Database>,
    user: User,
    id: String,
) -> Result<Json<v0::TvServerView>> {
    let cfg = tv::gate(&user).await?;
    let access = tv::access(db, &id, &user).await?;
    tv::server_view(db, &cfg, &access, now_ms()).await.map(Json)
}

/// # Rename Home Server
///
/// Only for the owner of the server.
#[openapi(tag = "Sloga TV")]
#[patch("/servers/<id>", data = "<data>")]
pub async fn edit_server(
    db: &State<Database>,
    user: User,
    id: String,
    data: TvBody<v0::DataTvEditServer>,
) -> Result<Json<v0::TvServerView>> {
    let cfg = tv::gate(&user).await?;
    let TvBody(data) = data;
    tv::checked(&data)?;

    let server = tv::own_server(db, &id, &user).await?;
    if contains_blocked_slur(&data.name) {
        return Err(create_error!(DisallowedName));
    }

    db.set_tv_server_name(&server.id, &data.name).await?;
    tv::notify_server(db, &server, v0::TvUpdateKind::Servers).await;

    // Read again, so that the answer is what is stored
    let access = tv::access(db, &server.id, &user).await?;
    tv::server_view(db, &cfg, &access, now_ms()).await.map(Json)
}

/// # Unlink Home Server
///
/// Only for the owner of the server. Everyone loses access at once; the server
/// itself signs them out the next time it checks in.
#[openapi(tag = "Sloga TV")]
#[delete("/servers/<id>")]
pub async fn unlink_server(db: &State<Database>, user: User, id: String) -> Result<EmptyResponse> {
    tv::gate(&user).await?;
    let server = tv::own_server(db, &id, &user).await?;

    // False means another request got there first, which is what was asked for
    tv_unlink_server(db, &server.id).await?;

    tv::notify_server(db, &server, v0::TvUpdateKind::Servers).await;
    // Unanswered invites went with it. The server is unlinked already, so a
    // failed read costs these people an event and nothing else
    for share in db
        .fetch_tv_shares_by_server(&server.id)
        .await
        .unwrap_or_default()
    {
        if share.state == TvShareState::Pending {
            tv::notify_user(&share.id.user, v0::TvUpdateKind::Shares, Some(&server.id)).await;
        }
    }

    Ok(EmptyResponse)
}

/// # Clear Notices
///
/// Only for the owner of the server.
#[openapi(tag = "Sloga TV")]
#[delete("/servers/<id>/notices")]
pub async fn clear_notices(db: &State<Database>, user: User, id: String) -> Result<EmptyResponse> {
    tv::gate(&user).await?;
    let server = tv::own_server(db, &id, &user).await?;

    db.clear_tv_notices(&server.id).await?;
    tv::notify_user(&user.id, v0::TvUpdateKind::Servers, Some(&server.id)).await;
    Ok(EmptyResponse)
}

/// # Decide New Server Key
///
/// Accept or refuse a new key a home server asks a certificate for. Only for the
/// owner of the server. A key that a replaced computer had asked for is gone, and
/// one the server has already can only be accepted.
#[openapi(tag = "Sloga TV")]
#[post("/servers/<id>/key", data = "<data>")]
pub async fn decide_key(
    db: &State<Database>,
    user: User,
    id: String,
    data: TvBody<v0::DataTvDecideKey>,
) -> Result<EmptyResponse> {
    tv::gate(&user).await?;
    let TvBody(data) = data;
    tv::checked(&data)?;

    let server = tv::own_server(db, &id, &user).await?;
    let Some(certificate) = db.fetch_tv_certificate(&server.id).await? else {
        return Err(create_error!(NotFound));
    };

    if tv::waiting_key(&server, &certificate) == Some(data.fingerprint.as_str()) {
        if data.approve {
            approve_key(db, &server, &certificate, &data.fingerprint).await?;
        } else {
            decline_key(db, &server, &certificate, &data.fingerprint).await?;
        }
    } else if !(data.approve
        && certificate.pending_fingerprint.is_none()
        && certificate.key_fingerprint == data.fingerprint
        && server.key_fingerprint == data.fingerprint)
    {
        // Anything but this very approval, sent again after it was done
        return Err(create_error!(NotFound));
    }

    tv::notify_user(&user.id, v0::TvUpdateKind::Servers, Some(&server.id)).await;
    Ok(EmptyResponse)
}

/// The server's row first, then the certificate. The key keeps waiting until the
/// second step is done, so an approval that was cut short can be sent again. The
/// home server can do that step too, by asking for its certificate in between.
async fn approve_key(
    db: &Database,
    server: &TvServer,
    certificate: &TvCertificate,
    fingerprint: &str,
) -> Result<()> {
    let (Some(csr), Some(key)) = (&certificate.pending_csr, &certificate.pending_key) else {
        return Err(create_error!(InternalError));
    };

    if server.key_fingerprint != fingerprint {
        replace_key(db, server, key, fingerprint).await?;
    }

    let request = TvCertificateRequest {
        state: TvCertState::Queued,
        csr: csr.clone(),
        key_fingerprint: fingerprint.to_string(),
        pending_csr: None,
        pending_key: None,
        pending_fingerprint: None,
        attempts: 0,
        next_attempt_at: now_ms(),
    };
    if let Err(error) = request_certificate(db, certificate, request).await {
        let done = matches!(error.error_type, ErrorType::NotFound)
            && db
                .fetch_tv_certificate(&server.id)
                .await?
                .is_some_and(|stored| stored.key_fingerprint == fingerprint);
        if !done {
            return Err(error);
        }
    }
    Ok(())
}

/// NotFound for a key the server has already: a computer that has just taken it
/// over has that key, or an accepted key is on its way. Neither can do without it.
async fn decline_key(
    db: &Database,
    server: &TvServer,
    certificate: &TvCertificate,
    fingerprint: &str,
) -> Result<()> {
    if server.key_fingerprint == fingerprint {
        return Err(create_error!(NotFound));
    }

    request_certificate(
        db,
        certificate,
        TvCertificateRequest {
            state: if certificate.chain_pem.is_some() {
                TvCertState::Issued
            } else {
                TvCertState::Queued
            },
            csr: certificate.csr.clone(),
            key_fingerprint: certificate.key_fingerprint.clone(),
            pending_csr: None,
            pending_key: None,
            pending_fingerprint: None,
            attempts: certificate.attempts,
            next_attempt_at: certificate.next_attempt_at,
        },
    )
    .await
}

/// NotFound when the key changed after `server` was read, unless it is this one
/// by now
async fn replace_key(db: &Database, server: &TvServer, key: &str, fingerprint: &str) -> Result<()> {
    if !db
        .set_tv_server_key(&server.id, &server.key_fingerprint, key, fingerprint)
        .await?
        && db.fetch_tv_server(&server.id).await?.key_fingerprint != fingerprint
    {
        return Err(create_error!(NotFound));
    }
    Ok(())
}

/// NotFound when another decision came first
async fn request_certificate(
    db: &Database,
    certificate: &TvCertificate,
    request: TvCertificateRequest,
) -> Result<()> {
    if !db
        .request_tv_certificate(&certificate.id, &certificate.key_fingerprint, &request)
        .await?
    {
        return Err(create_error!(NotFound));
    }
    Ok(())
}

/// # Sign In on a Home Server
///
/// Ask a home server to approve the sign-in this app started there.
#[openapi(tag = "Sloga TV")]
#[post("/servers/<id>/sign_in", data = "<data>")]
pub async fn sign_in(
    db: &State<Database>,
    user: User,
    session: Option<Session>,
    id: String,
    data: TvBody<v0::DataTvSignIn>,
) -> Result<Json<v0::TvSignIn>> {
    tv::gate(&user).await?;
    let session = session.ok_or_else(|| create_error!(InvalidSession))?;
    let TvBody(data) = data;
    tv::checked(&data)?;

    let access = tv::access(db, &id, &user).await?;
    let now = now_ms();
    let device = app_device(db, &user, &session, now).await?;
    tv::count_sign_in(&user.id, &access.server.id, &device.id).await?;
    tv::start_sign_in(db, &access, &user.id, &device, &data, now)
        .await
        .map(Json)
}

/// # Fetch Sign-In
///
/// Only for the app that started it.
#[openapi(tag = "Sloga TV")]
#[get("/servers/<id>/sign_in/<request>")]
pub async fn sign_in_status(
    db: &State<Database>,
    user: User,
    session: Option<Session>,
    id: String,
    request: String,
) -> Result<Json<v0::TvSignIn>> {
    tv::gate(&user).await?;
    let session = session.ok_or_else(|| create_error!(InvalidSession))?;

    let access = tv::access(db, &id, &user).await?;
    let Some(device) = db.fetch_tv_device_by_session(&session.id).await? else {
        return Err(create_error!(NotFound));
    };

    let now = now_ms();
    let request = tv::read_request(
        db,
        &access.server,
        &request,
        &user.id,
        Some(&device.id),
        TvRequestKind::ApproveCode,
        now,
    )
    .await?;

    Ok(Json(v0::TvSignIn {
        state: tv::request_state(&request, &access.server, now),
        request_id: request.id,
    }))
}

/// # Ask Who Is Signed In
///
/// Ask a home server which devices are signed in on it. Only for the owner of the
/// server.
#[openapi(tag = "Sloga TV")]
#[post("/servers/<id>/sessions")]
pub async fn list_sessions(
    db: &State<Database>,
    user: User,
    id: String,
) -> Result<Json<v0::TvSessions>> {
    tv::gate(&user).await?;
    let server = tv::own_server(db, &id, &user).await?;
    let now = now_ms();
    let request = ask_server(db, &server, TvRequestKind::ListSessions, now).await?;
    sessions_view(db, &server, request, now).await.map(Json)
}

/// # Fetch Who Is Signed In
///
/// Only for the owner of the server.
#[openapi(tag = "Sloga TV")]
#[get("/servers/<id>/sessions/<request>")]
pub async fn sessions_status(
    db: &State<Database>,
    user: User,
    id: String,
    request: String,
) -> Result<Json<v0::TvSessions>> {
    tv::gate(&user).await?;
    let server = tv::own_server(db, &id, &user).await?;
    let now = now_ms();
    let kind = TvRequestKind::ListSessions;
    let request = tv::read_request(db, &server, &request, &user.id, None, kind, now).await?;
    sessions_view(db, &server, request, now).await.map(Json)
}

/// # Ask for Libraries
///
/// Ask a home server for the names of its libraries, to choose from when sharing.
/// Only for the owner of the server.
#[openapi(tag = "Sloga TV")]
#[post("/servers/<id>/libraries")]
pub async fn list_libraries(
    db: &State<Database>,
    user: User,
    id: String,
) -> Result<Json<v0::TvLibraries>> {
    tv::gate(&user).await?;
    let server = tv::own_server(db, &id, &user).await?;
    let now = now_ms();
    let request = ask_server(db, &server, TvRequestKind::ListLibraries, now).await?;
    Ok(Json(libraries_view(&server, request, now)))
}

/// # Fetch Libraries
///
/// Only for the owner of the server.
#[openapi(tag = "Sloga TV")]
#[get("/servers/<id>/libraries/<request>")]
pub async fn libraries_status(
    db: &State<Database>,
    user: User,
    id: String,
    request: String,
) -> Result<Json<v0::TvLibraries>> {
    tv::gate(&user).await?;
    let server = tv::own_server(db, &id, &user).await?;
    let now = now_ms();
    let kind = TvRequestKind::ListLibraries;
    let request = tv::read_request(db, &server, &request, &user.id, None, kind, now).await?;
    Ok(Json(libraries_view(&server, request, now)))
}

/// # Sign Device Out
///
/// Sign one of the caller's TVs or apps out of every home server.
#[openapi(tag = "Sloga TV")]
#[delete("/devices/<id>")]
pub async fn remove_device(db: &State<Database>, user: User, id: String) -> Result<EmptyResponse> {
    tv::gate(&user).await?;

    if !db.delete_tv_device(&id, &user.id).await? {
        return Err(create_error!(NotFound));
    }
    db.delete_tv_requests_for_device(&id).await?;

    tv::notify_user(&user.id, v0::TvUpdateKind::Devices, None).await;
    Ok(EmptyResponse)
}

/// # Suspend Home Server
///
/// Switch a home server off, or back on. Staff only.
#[openapi(tag = "Sloga TV")]
#[put("/servers/<id>/suspended", data = "<data>")]
pub async fn suspend_server(
    db: &State<Database>,
    user: User,
    id: String,
    data: TvBody<v0::DataTvSuspend>,
) -> Result<EmptyResponse> {
    let TvBody(data) = data;
    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }
    if !user.privileged {
        return Err(create_error!(NotPrivileged));
    }
    tv::gate_open().await?;

    let server = db.fetch_tv_server(&id).await?;
    if server.state == TvServerState::Deleting {
        return Err(create_error!(NotFound));
    }

    log::info!(
        "AUDIT tv_server_suspend: actor={} server={} suspended={}",
        user.id,
        server.id,
        data.suspended
    );

    let (from, to): (&[TvServerState], _) = if data.suspended {
        (
            &[TvServerState::Pending, TvServerState::Active],
            TvServerState::Suspended,
        )
    } else if server.last_seen.is_some() {
        (&[TvServerState::Suspended], TvServerState::Active)
    } else {
        (&[TvServerState::Suspended], TvServerState::Pending)
    };

    if db
        .set_tv_server_state(&server.id, from, to)
        .await?
        .is_none()
    {
        // Either it is that way already, or it was unlinked just now
        let state = db.fetch_tv_server(&server.id).await?.state;
        if state == TvServerState::Deleting || (state == TvServerState::Suspended) != data.suspended
        {
            return Err(create_error!(NotFound));
        }
        return Ok(EmptyResponse);
    }

    tv::notify_server(db, &server, v0::TvUpdateKind::Servers).await;
    Ok(EmptyResponse)
}

/// The row that stands for this app, made the first time it is needed. It belongs
/// to the session: once that is gone, so is the sign-in.
async fn app_device(db: &Database, user: &User, session: &Session, now: i64) -> Result<TvDevice> {
    if let Some(device) = db.fetch_tv_device_by_session(&session.id).await? {
        db.touch_tv_device(&device.id, now).await?;
        return Ok(device);
    }

    let device = TvDevice {
        id: Ulid::new().to_string(),
        user_id: user.id.clone(),
        kind: TvDeviceKind::App,
        credential_hash: None,
        session_id: Some(session.id.clone()),
        name: app_name(&session.name),
        created_at: now,
        last_seen: now,
    };
    if db.insert_tv_device(&device).await? {
        tv::notify_user(&user.id, v0::TvUpdateKind::Devices, None).await;
        return Ok(device);
    }

    // Two requests of the same app at once
    db.fetch_tv_device_by_session(&session.id)
        .await?
        .ok_or_else(|| create_error!(InternalError))
}

/// Name of a session, made fit to be shown on a home server
fn app_name(session: &str) -> String {
    let name: String = session
        .chars()
        .filter(|c| !c.is_control() && *c != '\u{200B}')
        .take(DEVICE_NAME_LENGTH)
        .collect();
    match name.trim() {
        "" => UNNAMED_APP.to_string(),
        name => name.to_string(),
    }
}

/// Whether reading a session says that it is over. A read that failed does not.
fn session_ended(read: Result<Session>) -> bool {
    matches!(read, Err(error) if matches!(error.error_type, ErrorType::UnknownUser))
}

/// The caller's TVs and apps, without the apps whose session has ended. Their rows
/// are deleted on the way.
async fn device_views(
    db: &Database,
    user: &User,
    session: Option<&Session>,
) -> Result<Vec<v0::TvDeviceView>> {
    let devices = db.fetch_tv_devices_by_user(&user.id).await?;
    let sessions: HashSet<String> = if devices.iter().any(|device| device.session_id.is_some()) {
        db.fetch_sessions(&user.id)
            .await?
            .into_iter()
            .map(|session| session.id)
            .collect()
    } else {
        HashSet::new()
    };

    for device in &devices {
        let session = match (&device.kind, &device.session_id) {
            (TvDeviceKind::App, Some(session)) if !sessions.contains(session) => session,
            _ => continue,
        };
        // The list above leaves out what it could not read, so each is asked for
        if session_ended(db.fetch_session(session).await) {
            if let Err(error) = db.delete_tv_device(&device.id, &user.id).await {
                log::error!("tv: the row of an app that is signed out was kept: {error:?}");
            }
        }
    }

    Ok(devices
        .into_iter()
        .filter(|device| match (&device.kind, &device.session_id) {
            (TvDeviceKind::Tv, _) => true,
            (TvDeviceKind::App, Some(session)) => sessions.contains(session),
            (TvDeviceKind::App, None) => false,
        })
        .map(|device| v0::TvDeviceView {
            current: device.session_id.is_some()
                && device.session_id.as_ref() == session.map(|session| &session.id),
            kind: match device.kind {
                TvDeviceKind::Tv => v0::TvDeviceKind::Tv,
                TvDeviceKind::App => v0::TvDeviceKind::App,
            },
            id: device.id,
            name: device.name,
            created_at: device.created_at,
            last_seen: device.last_seen,
        })
        .collect())
}

/// Put a question of the owner to a server, or find the one still waiting there
async fn ask_server(
    db: &Database,
    server: &TvServer,
    kind: TvRequestKind,
    now: i64,
) -> Result<TvRequest> {
    if let Some(open) = db
        .fetch_open_tv_requests(&server.id, now)
        .await?
        .into_iter()
        .find(|request| request.kind == kind && request.user_id == server.owner_id)
    {
        return Ok(open);
    }

    db.insert_tv_request(&TvRequest {
        id: Ulid::new().to_string(),
        server_id: server.id.clone(),
        kind,
        user_id: server.owner_id.clone(),
        // The owner's grant is the server itself
        grant_id: server.id.clone(),
        device_id: String::new(),
        device_name: String::new(),
        code: String::new(),
        secret_hash: String::new(),
        outcome: None,
        sessions: None,
        libraries: None,
        created_at: now,
        expires_at: now + tv::REQUEST_TTL_MS,
    })
    .await
}

/// Say whose each session is. One that belongs to no share of this server any more
/// is left out, and a device Sloga does not know as that person's is not named.
async fn sessions_view(
    db: &Database,
    server: &TvServer,
    request: TvRequest,
    now: i64,
) -> Result<v0::TvSessions> {
    let state = tv::request_state(&request, server, now);
    if state != v0::TvRequestState::Ready {
        return Ok(v0::TvSessions {
            request_id: request.id,
            state,
            sessions: None,
        });
    }

    let reported = request.sessions.unwrap_or_default();
    let mut people: HashMap<String, String> = db
        .fetch_tv_shares_by_server(&server.id)
        .await?
        .into_iter()
        .map(|share| (share.grant_id, share.id.user))
        .collect();
    people.insert(server.id.clone(), server.owner_id.clone());

    let ids: Vec<String> = reported
        .iter()
        .filter_map(|session| session.device_id.clone())
        .collect();
    let devices: HashSet<(String, String)> = db
        .fetch_tv_devices(&ids)
        .await?
        .into_iter()
        .map(|device| (device.id, device.user_id))
        .collect();

    let sessions = reported
        .into_iter()
        .filter_map(|session| {
            let user_id = people.get(&session.grant_id)?.clone();
            Some(v0::TvSessionView {
                device_id: session
                    .device_id
                    .filter(|id| devices.contains(&(id.clone(), user_id.clone()))),
                user_id,
                device_name: session.device_name,
                last_seen: session.last_seen,
            })
        })
        .collect();

    Ok(v0::TvSessions {
        request_id: request.id,
        state,
        sessions: Some(sessions),
    })
}

fn libraries_view(server: &TvServer, request: TvRequest, now: i64) -> v0::TvLibraries {
    let state = tv::request_state(&request, server, now);
    let libraries = request.libraries.unwrap_or_default();
    v0::TvLibraries {
        request_id: request.id,
        libraries: (state == v0::TvRequestState::Ready)
            .then(|| libraries.into_iter().map(Into::into).collect()),
        state,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use revolt_database::{
        now_ms, Database, PartialUser, RelationshipStatus, TvCertState, TvCertificateRequest,
        TvComputerChange, TvDevice, TvDeviceKind, TvLibrary, TvLibraryKind, TvNotice, TvNoticeKind,
        TvRequest, TvRequestKind, TvRequestOutcome, TvServer, TvServerState, TvSessionInfo,
        TvShareState,
    };
    use revolt_models::v0::TvUpdateKind;
    use revolt_result::{create_error, ErrorType};
    use revolt_tv::sim::SimHome;
    use rocket::http::{Method, Status};
    use serde_json::{json, Value};
    use ulid::Ulid;

    use super::super::fixtures::*;
    use super::{app_name, approve_key, decline_key, session_ended};
    use crate::util::test::rt;

    const NO_BODY: Option<Value> = None;

    #[test]
    fn the_overview_holds_what_each_person_may_see() {
        rt().block_on(the_overview_holds_what_each_person_may_see_case())
    }

    /// Fails if: a server is in the wrong list, an invite says more than whose
    /// server it is and what it is called, or an invite is still shown after
    /// the invited person blocked the owner, the owner blocked them, or the
    /// owner's account was deleted.
    async fn the_overview_holds_what_each_person_may_see_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;
        let viewer = Person::new(&h).await;
        let invited = Person::new(&h).await;
        let server = new_server(&h.db, owner.id()).await;
        new_share(&h.db, &server, viewer.id(), TvShareState::Accepted).await;
        new_share(&h.db, &server, invited.id(), TvShareState::Pending).await;

        let see = |person: &Person| {
            let session = person.session.clone();
            let h = &h;
            async move { call(h, &session, Method::Get, "/tv", NO_BODY).await.ok() }
        };

        let overview = see(&owner).await;
        assert_eq!(overview["servers"].as_array().unwrap().len(), 1);
        assert_eq!(overview["servers"][0]["id"], json!(server.id));
        assert_eq!(overview["servers"][0]["mine"], json!(true));
        assert_eq!(overview["shared"], json!([]));
        assert_eq!(overview["invites"], json!([]));
        assert_eq!(
            overview["limits"],
            json!({ "servers": null, "people": null, "streams": null })
        );

        let overview = see(&viewer).await;
        assert_eq!(overview["servers"], json!([]));
        assert_eq!(overview["shared"].as_array().unwrap().len(), 1);
        assert_eq!(overview["shared"][0]["id"], json!(server.id));
        assert_eq!(overview["shared"][0]["mine"], json!(false));
        assert_eq!(overview["shared"][0]["libraries"], json!(["films"]));
        assert_eq!(overview["invites"], json!([]));

        let invite = json!([{
            "id": server.id,
            "name": "Naples",
            "owner": { "id": owner.id(), "username": owner.user.username },
        }]);
        let overview = see(&invited).await;
        assert_eq!(overview["invites"], invite);
        assert_eq!(overview["servers"], json!([]));
        assert_eq!(overview["shared"], json!([]));

        // One row that knows of a block is enough
        use RelationshipStatus::{Blocked, BlockedOther, Friend, None as Nothing};
        for (theirs, owners) in [
            (Blocked, Friend),
            (Friend, Blocked),
            (BlockedOther, Nothing),
        ] {
            relate(&h, &invited, &owner, theirs.clone(), owners.clone()).await;
            let overview = see(&invited).await;
            assert_eq!(overview["invites"], json!([]), "{theirs:?} {owners:?}");

            // It was ended, and does not come back with the block lifted
            relate(&h, &invited, &owner, Nothing, Nothing).await;
            assert_eq!(see(&invited).await["invites"], json!([]), "{theirs:?}");
            new_share(&h.db, &server, invited.id(), TvShareState::Pending).await;
            assert_eq!(see(&invited).await["invites"], invite, "the control");
        }

        let mut gone = owner.user.clone();
        gone.mark_deleted(&h.db).await.expect("a deleted user");
        assert_eq!(see(&invited).await["invites"], json!([]));
    }

    #[test]
    fn a_server_can_be_renamed() {
        rt().block_on(a_server_can_be_renamed_case())
    }

    /// Fails if: a new name is not stored or not told to the viewers, a
    /// refused name is stored, or the refusal repeats what was sent.
    async fn a_server_can_be_renamed_case() {
        let mut h = harness().await;
        let owner = Person::new(&h).await;
        let viewer = Person::new(&h).await;
        let server = new_server(&h.db, owner.id()).await;
        new_share(&h.db, &server, viewer.id(), TvShareState::Accepted).await;
        let path = format!("/tv/servers/{}", server.id);
        let rename = |name: &str| Some(json!({ "name": name }));

        let too_long = "x".repeat(33);
        for name in ["", "   ", "Li\u{7}ving", too_long.as_str()] {
            let answer = call(&h, &owner.session, Method::Patch, &path, rename(name)).await;
            answer.refused(Status::BadRequest, "FailedValidation");
            assert_eq!(answer.body["error"], json!("name"), "{name:?}");
        }
        call(&h, &owner.session, Method::Patch, &path, rename("F4GG0T"))
            .await
            .refused(Status::BadRequest, "DisallowedName");
        let stored = h.db.fetch_tv_server(&server.id).await.unwrap();
        assert_eq!(stored.name, "Naples");

        let view = call(&h, &owner.session, Method::Patch, &path, rename("Miami"))
            .await
            .ok();
        assert_eq!(view["name"], json!("Miami"));
        assert_eq!(view["id"], json!(server.id));
        let stored = h.db.fetch_tv_server(&server.id).await.unwrap();
        assert_eq!(stored.name, "Miami");

        let topic = format!("{}!", viewer.id());
        h.wait_for_event(&topic, update_of(TvUpdateKind::Servers, &server.id))
            .await;
        let seen = call(&h, &viewer.session, Method::Get, &path, NO_BODY)
            .await
            .ok();
        assert_eq!(seen["name"], json!("Miami"));
        assert_eq!(seen["notices"], Value::Null);
    }

    #[test]
    fn notices_can_be_cleared() {
        rt().block_on(notices_can_be_cleared_case())
    }

    /// Fails if: clearing leaves a notice behind.
    async fn notices_can_be_cleared_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;
        let server = new_server(&h.db, owner.id()).await;
        for kind in [TvNoticeKind::PasswordChanged, TvNoticeKind::NetworkChanged] {
            h.db.put_tv_notice(&server.id, &TvNotice { kind, at: 1 })
                .await
                .unwrap();
        }

        let path = format!("/tv/servers/{}", server.id);
        let view = call(&h, &owner.session, Method::Get, &path, NO_BODY)
            .await
            .ok();
        assert_eq!(view["notices"].as_array().unwrap().len(), 2);

        let notices = format!("{path}/notices");
        call(&h, &owner.session, Method::Delete, &notices, NO_BODY)
            .await
            .done();
        let view = call(&h, &owner.session, Method::Get, &path, NO_BODY)
            .await
            .ok();
        assert_eq!(view["notices"], json!([]));
    }

    #[test]
    fn a_new_key_is_accepted_once_and_for_all() {
        rt().block_on(a_new_key_is_accepted_once_and_for_all_case())
    }

    /// Fails if: a key other than the one that waits can be decided, an
    /// approval does not change the server's key and order a certificate for
    /// it, an approval that stopped halfway cannot be sent again, a repeated
    /// one is refused or orders another certificate, or a decision can be
    /// turned around afterwards.
    async fn a_new_key_is_accepted_once_and_for_all_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;
        let decide = |server: &str, fingerprint: &str, approve: bool| {
            let path = format!("/tv/servers/{server}/key");
            let body = json!({ "fingerprint": fingerprint, "approve": approve });
            let (h, session) = (&h, &owner.session);
            async move { call(h, session, Method::Post, &path, Some(body)).await }
        };

        for half_done in [false, true] {
            let server = new_server(&h.db, owner.id()).await;
            let (home, other) = (SimHome::new(), SimHome::new());
            h.db.set_tv_server_key(
                &server.id,
                &server.key_fingerprint,
                &home.public_key(),
                &home.fingerprint(),
            )
            .await
            .unwrap();
            let server = h.db.fetch_tv_server(&server.id).await.unwrap();
            let waiting = new_key_waits(&h.db, &server, &home, &other).await;

            for (fingerprint, approve) in [
                (WRONG_HASH, true),
                (WRONG_HASH, false),
                // The key in use does not wait for anything
                (home.fingerprint().as_str(), true),
                (home.fingerprint().as_str(), false),
            ] {
                decide(&server.id, fingerprint, approve).await.not_found();
            }
            assert_eq!(h.db.fetch_tv_server(&server.id).await.unwrap(), server);
            assert_eq!(
                h.db.fetch_tv_certificate(&server.id).await.unwrap(),
                Some(waiting.clone())
            );

            if half_done {
                // The state an approval leaves when it stops after its first step
                assert!(h
                    .db
                    .set_tv_server_key(
                        &server.id,
                        &home.fingerprint(),
                        &other.public_key(),
                        &other.fingerprint()
                    )
                    .await
                    .unwrap());
            }

            decide(&server.id, &other.fingerprint(), true).await.done();
            let stored = h.db.fetch_tv_server(&server.id).await.unwrap();
            assert_eq!(stored.key_fingerprint, other.fingerprint());
            assert_eq!(stored.public_key, other.public_key());
            let certificate =
                h.db.fetch_tv_certificate(&server.id)
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(certificate.state, TvCertState::Queued);
            assert_eq!(certificate.key_fingerprint, other.fingerprint());
            assert_eq!(Some(&certificate.csr), waiting.pending_csr.as_ref());
            assert_eq!(certificate.pending_csr, None);
            assert_eq!(certificate.pending_key, None);
            assert_eq!(certificate.pending_fingerprint, None);
            assert_eq!(certificate.chain_pem, None, "the old key's certificate");

            decide(&server.id, &other.fingerprint(), true).await.done();
            decide(&server.id, &other.fingerprint(), false)
                .await
                .not_found();
            assert_eq!(h.db.fetch_tv_server(&server.id).await.unwrap(), stored);
            assert_eq!(
                h.db.fetch_tv_certificate(&server.id).await.unwrap(),
                Some(certificate)
            );
        }

        // Nothing was ever asked for
        let server = new_server(&h.db, owner.id()).await;
        decide(&server.id, &server.key_fingerprint, true)
            .await
            .not_found();
    }

    #[test]
    fn a_certificate_asked_for_during_an_approval_finishes_it() {
        rt().block_on(a_certificate_asked_for_during_an_approval_finishes_it_case())
    }

    /// Fails if: an approval is refused because the home server asked for the
    /// certificate of that very key before the approval got to it, or goes
    /// through although the certificate is for another key by then.
    async fn a_certificate_asked_for_during_an_approval_finishes_it_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;

        for same_key in [true, false] {
            let (home, other, third) = (SimHome::new(), SimHome::new(), SimHome::new());
            let server = new_server(&h.db, owner.id()).await;
            has_key_of(&h.db, &server, &home).await;
            // What the approval has read when it starts
            let server = h.db.fetch_tv_server(&server.id).await.unwrap();
            let certificate = new_key_waits(&h.db, &server, &home, &other).await;

            // Its first step is done, and the home server comes in between
            has_key_of(&h.db, &server, &other).await;
            let asks = if same_key { &other } else { &third };
            let request = TvCertificateRequest {
                state: TvCertState::Queued,
                csr: asks.certificate_request_for(&[&certificate.host]).csr,
                key_fingerprint: asks.fingerprint(),
                pending_csr: None,
                pending_key: None,
                pending_fingerprint: None,
                attempts: 0,
                next_attempt_at: now_ms(),
            };
            assert!(h
                .db
                .request_tv_certificate(&server.id, &home.fingerprint(), &request)
                .await
                .unwrap());
            let asked = h.db.fetch_tv_certificate(&server.id).await.unwrap();

            let answer = approve_key(&h.db, &server, &certificate, &other.fingerprint()).await;
            match answer {
                Ok(()) => assert!(same_key),
                Err(error) => {
                    assert!(!same_key && matches!(error.error_type, ErrorType::NotFound))
                }
            }
            let stored = h.db.fetch_tv_certificate(&server.id).await.unwrap();
            assert_eq!(stored, asked);
            let stored = h.db.fetch_tv_server(&server.id).await.unwrap();
            assert_eq!(stored.key_fingerprint, other.fingerprint());
        }
    }

    #[test]
    fn a_declined_key_changes_nothing() {
        rt().block_on(a_declined_key_changes_nothing_case())
    }

    /// Fails if: declining leaves the key waiting or touches the certificate
    /// in use, a key that the server has already after an approval that stopped
    /// halfway can be declined, or a server without a certificate is not queued
    /// for one again.
    async fn a_declined_key_changes_nothing_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;

        for half_done in [false, true] {
            let server = new_server(&h.db, owner.id()).await;
            let (home, other) = (SimHome::new(), SimHome::new());
            has_key_of(&h.db, &server, if half_done { &other } else { &home }).await;
            let server = h.db.fetch_tv_server(&server.id).await.unwrap();
            let waiting = new_key_waits(&h.db, &server, &home, &other).await;

            let path = format!("/tv/servers/{}/key", server.id);
            let body = json!({ "fingerprint": other.fingerprint(), "approve": false });
            let session = &owner.session;
            let answer = call(&h, session, Method::Post, &path, Some(body.clone())).await;
            let mut expected = waiting.clone();
            if half_done {
                answer.not_found();
            } else {
                answer.done();
                expected.state = TvCertState::Issued;
                expected.pending_csr = None;
                expected.pending_key = None;
                expected.pending_fingerprint = None;
            }

            assert_eq!(h.db.fetch_tv_server(&server.id).await.unwrap(), server);
            assert_eq!(
                h.db.fetch_tv_certificate(&server.id).await.unwrap(),
                Some(expected)
            );

            call(&h, session, Method::Post, &path, Some(body))
                .await
                .not_found();
        }

        // Before the first certificate there is none to go back to
        let server = new_server(&h.db, owner.id()).await;
        let (home, other) = (SimHome::new(), SimHome::new());
        has_key_of(&h.db, &server, &home).await;
        let mut waiting = new_key_waits(&h.db, &server, &home, &other).await;
        h.db.delete_tv_certificate(&server.id).await.unwrap();
        waiting.chain_pem = None;
        assert!(h.db.insert_tv_certificate(&waiting).await.unwrap());
        let path = format!("/tv/servers/{}/key", server.id);
        let body = json!({ "fingerprint": other.fingerprint(), "approve": false });
        call(&h, &owner.session, Method::Post, &path, Some(body))
            .await
            .done();
        let certificate =
            h.db.fetch_tv_certificate(&server.id)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(certificate.state, TvCertState::Queued);
        assert_eq!(certificate.csr, waiting.csr);
    }

    #[test]
    fn a_refusal_takes_no_key_from_a_new_computer() {
        rt().block_on(a_refusal_takes_no_key_from_a_new_computer_case())
    }

    /// Fails if: the owner refuses the key of a computer that has just taken the
    /// server over, that computer asks for its certificate before the refusal is
    /// written, and then the server has the old key, or the certificate asked
    /// for is changed.
    async fn a_refusal_takes_no_key_from_a_new_computer_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;

        for read_after_the_takeover in [false, true] {
            let (home, other) = (SimHome::new(), SimHome::new());
            let server = new_server(&h.db, owner.id()).await;
            has_key_of(&h.db, &server, &home).await;
            let certificate = new_key_waits(&h.db, &server, &home, &other).await;

            let before = h.db.fetch_tv_server(&server.id).await.unwrap();
            let change = TvComputerChange {
                now: now_ms(),
                credential_hash: Ulid::new().to_string(),
                public_key: other.public_key(),
                key_fingerprint: other.fingerprint(),
            };
            assert!(h
                .db
                .replace_tv_computer(&server.id, owner.id(), &before.credential_hash, &change)
                .await
                .unwrap());
            let after = h.db.fetch_tv_server(&server.id).await.unwrap();

            // The refusal has read both rows. Now the new computer comes in.
            let request = TvCertificateRequest {
                state: TvCertState::Queued,
                csr: other.certificate_request_for(&[&certificate.host]).csr,
                key_fingerprint: other.fingerprint(),
                pending_csr: None,
                pending_key: None,
                pending_fingerprint: None,
                attempts: 0,
                next_attempt_at: now_ms(),
            };
            assert!(h
                .db
                .request_tv_certificate(&server.id, &home.fingerprint(), &request)
                .await
                .unwrap());
            let asked = h.db.fetch_tv_certificate(&server.id).await.unwrap();

            let read = if read_after_the_takeover {
                &after
            } else {
                &before
            };
            let answer = decline_key(&h.db, read, &certificate, &other.fingerprint()).await;
            assert!(matches!(
                answer.unwrap_err().error_type,
                ErrorType::NotFound
            ));
            assert_eq!(h.db.fetch_tv_server(&server.id).await.unwrap(), after);
            let stored = h.db.fetch_tv_certificate(&server.id).await.unwrap();
            assert_eq!(stored, asked);
        }
    }

    /// Give the server the key of this computer
    async fn has_key_of(db: &Database, server: &TvServer, home: &SimHome) {
        let current = db.fetch_tv_server(&server.id).await.unwrap();
        assert!(db
            .set_tv_server_key(
                &server.id,
                &current.key_fingerprint,
                &home.public_key(),
                &home.fingerprint(),
            )
            .await
            .unwrap());
    }

    #[test]
    fn a_key_left_by_a_replaced_computer_is_gone() {
        rt().block_on(a_key_left_by_a_replaced_computer_is_gone_case())
    }

    /// Fails if: a key that waited when another computer took the server over is
    /// still shown, or can be accepted or refused, or one is not shown that
    /// waits as usual or after an approval that was cut short.
    async fn a_key_left_by_a_replaced_computer_is_gone_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;
        let (home, other, newer) = (SimHome::new(), SimHome::new(), SimHome::new());
        let server = new_server(&h.db, owner.id()).await;
        let certificate = new_key_waits(&h.db, &server, &home, &other).await;

        let path = format!("/tv/servers/{}", server.id);
        let shown = || {
            let (h, session, path) = (&h, &owner.session, &path);
            async move {
                let view = call(h, session, Method::Get, path, NO_BODY).await.ok();
                view["key_waiting_fingerprint"].clone()
            }
        };
        for on_server in [&home, &other] {
            has_key_of(&h.db, &server, on_server).await;
            assert_eq!(shown().await, json!(other.fingerprint()));
        }

        // The certificate still is as the old computer left it
        let before = h.db.fetch_tv_server(&server.id).await.unwrap();
        let change = TvComputerChange {
            now: now_ms(),
            credential_hash: "credential of the new computer".to_string(),
            public_key: newer.public_key(),
            key_fingerprint: newer.fingerprint(),
        };
        assert!(h
            .db
            .replace_tv_computer(&server.id, owner.id(), &before.credential_hash, &change)
            .await
            .unwrap());
        let server = h.db.fetch_tv_server(&server.id).await.unwrap();
        assert_eq!(shown().await, Value::Null);

        let path = format!("{path}/key");
        for key in [&other, &home, &newer] {
            for approve in [true, false] {
                let body = json!({ "fingerprint": key.fingerprint(), "approve": approve });
                call(&h, &owner.session, Method::Post, &path, Some(body))
                    .await
                    .not_found();
            }
        }
        assert_eq!(h.db.fetch_tv_server(&server.id).await.unwrap(), server);
        assert_eq!(
            h.db.fetch_tv_certificate(&server.id).await.unwrap(),
            Some(certificate)
        );
    }

    #[test]
    fn an_app_signs_in_as_its_session() {
        rt().block_on(an_app_signs_in_as_its_session_case())
    }

    /// Fails if: one session gets two devices or two sessions share one, a
    /// repeated request makes a second one, another app of the same person
    /// can read it, the answer of the server does not come through, or an app
    /// whose session has ended is still listed.
    async fn an_app_signs_in_as_its_session_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;
        let viewer = Person::new(&h).await;
        let server = new_server(&h.db, owner.id()).await;
        let share = new_share(&h.db, &server, viewer.id(), TvShareState::Accepted).await;
        let path = format!("/tv/servers/{}/sign_in", server.id);

        let phone = viewer.signs_in(&h, "Phone\u{7}").await;
        let first = call(
            &h,
            &phone,
            Method::Post,
            &path,
            Some(sign_in_body("111111")),
        )
        .await
        .ok();
        assert_eq!(first["state"], json!("waiting"));
        let again = call(
            &h,
            &phone,
            Method::Post,
            &path,
            Some(sign_in_body("111111")),
        )
        .await
        .ok();
        assert_eq!(again, first);
        let second = call(
            &h,
            &phone,
            Method::Post,
            &path,
            Some(sign_in_body("222222")),
        )
        .await
        .ok();
        assert_ne!(second["request_id"], first["request_id"]);

        let device =
            h.db.fetch_tv_device_by_session(&phone.id)
                .await
                .unwrap()
                .expect("the app's row");
        assert_eq!(device.kind, TvDeviceKind::App);
        assert_eq!(device.user_id, viewer.id());
        assert_eq!(device.name, "Phone");
        assert_eq!(device.credential_hash, None);
        let open =
            h.db.fetch_open_tv_requests(&server.id, now_ms())
                .await
                .unwrap();
        assert_eq!(open.len(), 2);
        for request in &open {
            assert_eq!(request.kind, TvRequestKind::ApproveCode);
            assert_eq!(request.device_id, device.id);
            assert_eq!(request.grant_id, share.grant_id);
        }

        // Only the app that asked can read it, not another one of the same
        // person, before and after that one has a row of its own
        let id = first["request_id"].as_str().unwrap();
        let status = format!("{path}/{id}");
        let laptop = viewer.signs_in(&h, "").await;
        call(&h, &laptop, Method::Get, &status, NO_BODY)
            .await
            .not_found();
        let other = call(
            &h,
            &laptop,
            Method::Post,
            &path,
            Some(sign_in_body("111111")),
        )
        .await
        .ok();
        assert_ne!(other["request_id"], first["request_id"]);
        call(&h, &laptop, Method::Get, &status, NO_BODY)
            .await
            .not_found();
        assert_eq!(
            call(&h, &phone, Method::Get, &status, NO_BODY).await.ok(),
            first
        );

        assert!(h
            .db
            .finish_tv_request(&server.id, id, TvRequestOutcome::Approved, None, None)
            .await
            .unwrap());
        assert_eq!(
            call(&h, &phone, Method::Get, &status, NO_BODY).await.ok(),
            json!({ "request_id": id, "state": "ready" })
        );

        let devices = |of: Value| of["devices"].as_array().unwrap().clone();
        let overview = call(&h, &phone, Method::Get, "/tv", NO_BODY).await.ok();
        let mut seen: Vec<(Value, Value, Value)> = devices(overview)
            .into_iter()
            .map(|device| {
                let (name, kind) = (device["name"].clone(), device["kind"].clone());
                (name, kind, device["current"].clone())
            })
            .collect();
        seen.sort_by_key(|(name, _, _)| name.to_string());
        assert_eq!(
            seen,
            [
                (json!("Phone"), json!("app"), json!(true)),
                (json!("Sloga"), json!("app"), json!(false)),
            ]
        );

        h.db.delete_session(&laptop.id).await.unwrap();
        let overview = call(&h, &phone, Method::Get, "/tv", NO_BODY).await.ok();
        let left = devices(overview);
        assert_eq!(left.len(), 1, "{left:?}");
        assert_eq!(left[0]["id"], json!(device.id));
    }

    #[test]
    fn sign_ins_are_counted() {
        rt().block_on(sign_ins_are_counted_case())
    }

    /// Fails if: an app can put more than ten sign-ins to a server in one
    /// window, or the body is not checked.
    async fn sign_ins_are_counted_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;
        let server = new_server(&h.db, owner.id()).await;
        let path = format!("/tv/servers/{}/sign_in", server.id);
        let app = &owner.session;

        let answer = call(&h, app, Method::Post, &path, Some(sign_in_body("12345x"))).await;
        answer.refused(Status::BadRequest, "FailedValidation");
        assert_eq!(answer.body["error"], json!("code"));

        for code in 0..10 {
            let body = sign_in_body(&format!("{code:06}"));
            call(&h, app, Method::Post, &path, Some(body)).await.ok();
        }
        let answer = call(&h, app, Method::Post, &path, Some(sign_in_body("999999"))).await;
        answer.refused(Status::TooManyRequests, "TvTooManyAttempts");
        let open =
            h.db.fetch_open_tv_requests(&server.id, now_ms())
                .await
                .unwrap();
        assert_eq!(open.len(), 10);
    }

    #[test]
    fn the_owner_can_see_who_is_signed_in() {
        rt().block_on(the_owner_can_see_who_is_signed_in_case())
    }

    /// Fails if: asking twice makes two requests, a session is shown under
    /// the wrong person or under a grant nobody has, a device is named that is
    /// not that person's, or an answer to another question can be read here.
    async fn the_owner_can_see_who_is_signed_in_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;
        let viewer = Person::new(&h).await;
        let server = new_server(&h.db, owner.id()).await;
        let share = new_share(&h.db, &server, viewer.id(), TvShareState::Accepted).await;
        let device = TvDevice {
            id: Ulid::new().to_string(),
            user_id: viewer.id().to_string(),
            kind: TvDeviceKind::Tv,
            credential_hash: Some(Ulid::new().to_string()),
            session_id: None,
            name: "Den".to_string(),
            created_at: 1,
            last_seen: 1,
        };
        assert!(h.db.insert_tv_device(&device).await.unwrap());

        let app = &owner.session;
        let path = format!("/tv/servers/{}/sessions", server.id);
        let asked = call(&h, app, Method::Post, &path, NO_BODY).await.ok();
        let id = asked["request_id"].as_str().unwrap().to_string();
        assert_eq!(asked, json!({ "request_id": id, "state": "waiting" }));
        assert_eq!(
            call(&h, app, Method::Post, &path, NO_BODY).await.ok(),
            asked
        );
        let stored = h.db.fetch_tv_request(&id).await.unwrap().unwrap();
        assert_eq!(stored.kind, TvRequestKind::ListSessions);
        assert_eq!(stored.grant_id, server.id);
        assert!(stored.expires_at <= now_ms() + 600_000);

        let session = |grant: &str, device_id: Option<&str>, name: &str| TvSessionInfo {
            grant_id: grant.to_string(),
            device_id: device_id.map(str::to_string),
            device_name: name.to_string(),
            last_seen: 7,
        };
        let reported = vec![
            session(&server.id, None, "Desk"),
            session(&share.grant_id, Some(&device.id), "Den"),
            // The device is the viewer's, and not one of the owner's
            session(&server.id, Some(&device.id), "Borrowed"),
            session("01NOBODYSGRANT000000000000", None, "Ghost"),
        ];
        assert!(h
            .db
            .finish_tv_request(
                &server.id,
                &id,
                TvRequestOutcome::Approved,
                Some(reported),
                None
            )
            .await
            .unwrap());

        let status = format!("{path}/{id}");
        assert_eq!(
            call(&h, app, Method::Get, &status, NO_BODY).await.ok(),
            json!({
                "request_id": id,
                "state": "ready",
                "sessions": [
                    { "user_id": owner.id(), "device_name": "Desk", "last_seen": 7 },
                    {
                        "user_id": viewer.id(),
                        "device_id": device.id,
                        "device_name": "Den",
                        "last_seen": 7,
                    },
                    { "user_id": owner.id(), "device_name": "Borrowed", "last_seen": 7 },
                ],
            })
        );
        let libraries = format!("/tv/servers/{}/libraries/{id}", server.id);
        call(&h, app, Method::Get, &libraries, NO_BODY)
            .await
            .not_found();
    }

    #[test]
    fn library_names_reach_the_owner_only() {
        rt().block_on(library_names_reach_the_owner_only_case())
    }

    /// Fails if: the owner does not get the names, a viewer gets them or can
    /// ask for them, they can be read after ten minutes, or an answer that
    /// failed carries any.
    async fn library_names_reach_the_owner_only_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;
        let viewer = Person::new(&h).await;
        let server = new_server(&h.db, owner.id()).await;
        new_share(&h.db, &server, viewer.id(), TvShareState::Accepted).await;
        let films = || {
            Some(vec![TvLibrary {
                id: "lib-1".to_string(),
                name: "Films in 4K".to_string(),
                kind: TvLibraryKind::Films,
            }])
        };

        let path = format!("/tv/servers/{}/libraries", server.id);
        let asked = call(&h, &owner.session, Method::Post, &path, NO_BODY)
            .await
            .ok();
        assert_eq!(asked["state"], json!("waiting"));
        assert_eq!(asked["libraries"], Value::Null);
        let id = asked["request_id"].as_str().unwrap();
        h.db.finish_tv_request(&server.id, id, TvRequestOutcome::Approved, None, films())
            .await
            .unwrap();

        let status = format!("{path}/{id}");
        assert_eq!(
            call(&h, &owner.session, Method::Get, &status, NO_BODY)
                .await
                .ok(),
            json!({
                "request_id": id,
                "state": "ready",
                "libraries": [{ "id": "lib-1", "name": "Films in 4K", "kind": "films" }],
            })
        );
        call(&h, &viewer.session, Method::Get, &status, NO_BODY)
            .await
            .not_found();
        call(&h, &viewer.session, Method::Post, &path, NO_BODY)
            .await
            .not_found();
        let overview = call(&h, &viewer.session, Method::Get, "/tv", NO_BODY).await;
        assert!(!overview.ok().to_string().contains("Films in 4K"));

        let answered = h.db.fetch_tv_request(id).await.unwrap().unwrap();
        for (outcome, expires_at, expected) in [
            (TvRequestOutcome::Failed, now_ms() + 60_000, Some("failed")),
            (TvRequestOutcome::Approved, now_ms() - 1, None),
        ] {
            let request = TvRequest {
                id: Ulid::new().to_string(),
                outcome: Some(outcome),
                expires_at,
                ..answered.clone()
            };
            h.db.insert_tv_request(&request).await.unwrap();
            let status = format!("{path}/{}", request.id);
            let answer = call(&h, &owner.session, Method::Get, &status, NO_BODY).await;
            match expected {
                Some(state) => assert_eq!(
                    answer.ok(),
                    json!({ "request_id": request.id, "state": state })
                ),
                None => answer.not_found(),
            }
        }
    }

    #[test]
    fn a_silent_server_is_shown_as_offline() {
        rt().block_on(a_silent_server_is_shown_as_offline_case())
    }

    /// Fails if: a request to a server that never checked in reads as waiting.
    async fn a_silent_server_is_shown_as_offline_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;
        let mut server = new_server(&h.db, owner.id()).await;
        h.db.delete_tv_server(&server.id).await.unwrap();
        server.last_seen = None;
        assert!(h.db.insert_tv_server(&server).await.unwrap());

        for (leaf, body) in [
            ("sessions", NO_BODY),
            ("libraries", NO_BODY),
            ("sign_in", Some(sign_in_body("123456"))),
        ] {
            let path = format!("/tv/servers/{}/{leaf}", server.id);
            let answer = call(&h, &owner.session, Method::Post, &path, body)
                .await
                .ok();
            assert_eq!(answer["state"], json!("offline"), "{leaf}");
        }
    }

    #[test]
    fn a_device_can_be_signed_out() {
        rt().block_on(a_device_can_be_signed_out_case())
    }

    /// Fails if: the row or an open sign-in of the device stays, another
    /// device goes with it, or somebody else can do it.
    async fn a_device_can_be_signed_out_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;
        let other = Person::new(&h).await;
        let server = new_server(&h.db, owner.id()).await;
        let phone = owner.signs_in(&h, "Phone").await;
        let laptop = owner.signs_in(&h, "Laptop").await;
        let path = format!("/tv/servers/{}/sign_in", server.id);
        for app in [&phone, &laptop] {
            let body = Some(sign_in_body("123456"));
            call(&h, app, Method::Post, &path, body).await.ok();
        }
        let row = |app: &revolt_database::Session| {
            let (db, id) = (h.db.clone(), app.id.clone());
            async move { db.fetch_tv_device_by_session(&id).await.unwrap() }
        };
        let device = row(&phone).await.expect("the phone's row");
        let kept = row(&laptop).await.expect("the laptop's row");

        let path = format!("/tv/devices/{}", device.id);
        call(&h, &other.session, Method::Delete, &path, NO_BODY)
            .await
            .not_found();
        assert_eq!(row(&phone).await, Some(device.clone()));

        // From another app of the same person
        call(&h, &laptop, Method::Delete, &path, NO_BODY)
            .await
            .done();
        assert_eq!(row(&phone).await, None);
        assert_eq!(row(&laptop).await, Some(kept.clone()));
        let open =
            h.db.fetch_open_tv_requests(&server.id, now_ms())
                .await
                .unwrap();
        let devices: Vec<&String> = open.iter().map(|request| &request.device_id).collect();
        assert_eq!(devices, [&kept.id]);
        call(&h, &laptop, Method::Delete, &path, NO_BODY)
            .await
            .not_found();
    }

    #[test]
    fn staff_can_switch_a_server_off_and_on() {
        rt().block_on(staff_can_switch_a_server_off_and_on_case())
    }

    /// Fails if: the owner or anyone who is not staff can do it, a server
    /// comes back in another state than it had, repeating it is an error, or
    /// an unlinked server is brought back.
    async fn staff_can_switch_a_server_off_and_on_case() {
        let mut h = harness().await;
        let owner = Person::new(&h).await;
        let mut staff = Person::new(&h).await;
        let new = PartialUser {
            privileged: Some(true),
            ..Default::default()
        };
        staff.user.update(&h.db, new, vec![]).await.unwrap();

        let active = new_server(&h.db, owner.id()).await;
        let mut pending = new_server(&h.db, owner.id()).await;
        h.db.delete_tv_server(&pending.id).await.unwrap();
        pending.last_seen = None;
        pending.state = TvServerState::Pending;
        assert!(h.db.insert_tv_server(&pending).await.unwrap());

        let path = |server: &str| format!("/tv/servers/{server}/suspended");
        let body = |suspended: bool| Some(json!({ "suspended": suspended }));

        call(
            &h,
            &owner.session,
            Method::Put,
            &path(&active.id),
            body(true),
        )
        .await
        .refused(Status::Forbidden, "NotPrivileged");
        let state = |id: &str| {
            let (db, id) = (h.db.clone(), id.to_string());
            async move { db.fetch_tv_server(&id).await.unwrap().state }
        };
        assert_eq!(state(&active.id).await, TvServerState::Active);

        for server in [&active, &pending] {
            for (suspended, expected) in [
                (false, server.state),
                (true, TvServerState::Suspended),
                (true, TvServerState::Suspended),
                (false, server.state),
            ] {
                let session = &staff.session;
                call(&h, session, Method::Put, &path(&server.id), body(suspended))
                    .await
                    .done();
                assert_eq!(state(&server.id).await, expected);
            }
        }

        let gone = new_server(&h.db, owner.id()).await;
        assert!(h.db.unlink_tv_server(&gone.id).await.unwrap());
        let app = staff.signs_in(&h, "").await;
        for id in [gone.id.as_str(), "01NOSUCHSERVER000000000000"] {
            for suspended in [true, false] {
                call(&h, &app, Method::Put, &path(id), body(suspended))
                    .await
                    .not_found();
            }
        }
        assert_eq!(state(&gone.id).await, TvServerState::Deleting);

        let topic = format!("{}!", owner.id());
        h.wait_for_event(&topic, update_of(TvUpdateKind::Servers, &pending.id))
            .await;
    }

    #[test]
    fn switching_a_server_off_is_on_record() {
        rt().block_on(switching_a_server_off_is_on_record_case())
    }

    /// The `AUDIT tv_server_suspend` lines this process logged
    static AUDIT_LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

    struct AuditLog;

    impl log::Log for AuditLog {
        fn enabled(&self, metadata: &log::Metadata) -> bool {
            metadata.level() <= log::Level::Info
        }

        fn log(&self, record: &log::Record) {
            let line = record.args().to_string();
            if self.enabled(record.metadata()) && line.starts_with("AUDIT tv_server_suspend") {
                AUDIT_LINES.lock().unwrap().push(line);
            }
        }

        fn flush(&self) {}
    }

    /// Fails if: a change by staff leaves no line, the line says anything but
    /// who, which server and what, or a refused call leaves one.
    async fn switching_a_server_off_is_on_record_case() {
        static LOGGER: AuditLog = AuditLog;
        log::set_logger(&LOGGER).expect("no other logger in this process");
        log::set_max_level(log::LevelFilter::Info);

        let h = harness().await;
        let owner = Person::new(&h).await;
        let mut staff = Person::new(&h).await;
        let new = PartialUser {
            privileged: Some(true),
            ..Default::default()
        };
        staff.user.update(&h.db, new, vec![]).await.unwrap();
        let server = new_server(&h.db, owner.id()).await;
        let gone = new_server(&h.db, owner.id()).await;
        assert!(h.db.unlink_tv_server(&gone.id).await.unwrap());

        let put = |person: &Person, server: &str, suspended: bool| {
            let path = format!("/tv/servers/{server}/suspended");
            let (h, session) = (&h, person.session.clone());
            let body = Some(json!({ "suspended": suspended }));
            async move { call(h, &session, Method::Put, &path, body).await }
        };
        put(&owner, &server.id, true)
            .await
            .refused(Status::Forbidden, "NotPrivileged");
        put(&staff, &gone.id, true).await.not_found();
        put(&staff, "01NOSUCHSERVER000000000000", true)
            .await
            .not_found();
        put(&staff, &server.id, true).await.done();
        put(&staff, &server.id, false).await.done();

        let expected: Vec<String> = [true, false]
            .iter()
            .map(|suspended| {
                format!(
                    "AUDIT tv_server_suspend: actor={} server={} suspended={}",
                    staff.id(),
                    server.id,
                    suspended
                )
            })
            .collect();
        assert_eq!(*AUDIT_LINES.lock().unwrap(), expected);
    }

    /// An app row of `person` for the session `session`
    async fn app_row(db: &Database, person: &Person, session: &str) -> TvDevice {
        let device = TvDevice {
            id: Ulid::new().to_string(),
            user_id: person.id().to_string(),
            kind: TvDeviceKind::App,
            credential_hash: None,
            session_id: Some(session.to_string()),
            name: "Sloga".to_string(),
            created_at: 1,
            last_seen: 1,
        };
        assert!(db.insert_tv_device(&device).await.unwrap());
        device
    }

    #[test]
    fn the_row_of_a_signed_out_app_is_deleted() {
        rt().block_on(the_row_of_a_signed_out_app_is_deleted_case())
    }

    /// Fails if: the overview leaves the row of an app whose session has ended,
    /// or deletes a TV, an app that is still signed in or somebody else's row.
    async fn the_row_of_a_signed_out_app_is_deleted_case() {
        let h = harness().await;
        let person = Person::new(&h).await;
        let other = Person::new(&h).await;
        let here = app_row(&h.db, &person, &person.session.id).await;
        let elsewhere = person.signs_in(&h, "Laptop").await;
        let elsewhere = app_row(&h.db, &person, &elsewhere.id).await;
        let tv = TvDevice {
            id: Ulid::new().to_string(),
            kind: TvDeviceKind::Tv,
            credential_hash: Some(Ulid::new().to_string()),
            session_id: None,
            ..here.clone()
        };
        assert!(h.db.insert_tv_device(&tv).await.unwrap());
        let ended = app_row(&h.db, &person, &Ulid::new().to_string()).await;
        let others = app_row(&h.db, &other, &Ulid::new().to_string()).await;

        let overview = call(&h, &person.session, Method::Get, "/tv", NO_BODY)
            .await
            .ok();
        assert_eq!(overview["devices"].as_array().unwrap().len(), 3);
        for (device, stays) in [
            (&here, true),
            (&elsewhere, true),
            (&tv, true),
            (&ended, false),
            (&others, true),
        ] {
            let stored = h.db.fetch_tv_device(&device.id).await.unwrap();
            assert_eq!(stored.as_ref(), Some(device).filter(|_| stays));
        }
    }

    #[test]
    fn a_session_that_cannot_be_read_has_not_ended() {
        rt().block_on(a_session_that_cannot_be_read_has_not_ended_case())
    }

    /// Fails if: anything but a session that is not there counts as ended.
    async fn a_session_that_cannot_be_read_has_not_ended_case() {
        let h = harness().await;
        let person = Person::new(&h).await;
        let read = |id: &str| {
            let (db, id) = (h.db.clone(), id.to_string());
            async move { db.fetch_session(&id).await }
        };
        assert!(!session_ended(read(&person.session.id).await));
        assert!(session_ended(read(&Ulid::new().to_string()).await));
        assert!(!session_ended(Err(create_error!(InternalError))));
    }

    #[test]
    fn the_overview_does_without_the_clean_up() {
        rt().block_on(the_overview_does_without_the_clean_up_case())
    }

    /// Fails if: an app row that cannot be deleted takes the overview down
    /// with it.
    async fn the_overview_does_without_the_clean_up_case() {
        let h = harness().await;
        let person = Person::new(&h).await;
        let ended = app_row(&h.db, &person, &Ulid::new().to_string()).await;

        // On MongoDB, a view can be read and not written to
        if let Database::MongoDb(mongo) = &h.db {
            use revolt_database::mongodb::bson::{doc, Document};

            let rows = mongo.col::<Document>("tv_devices");
            let row = rows.find_one(doc! {}).await.unwrap().expect("the row");
            rows.drop().await.unwrap();
            mongo
                .col::<Document>("tv_devices_kept")
                .insert_one(row)
                .await
                .unwrap();
            mongo
                .db()
                .run_command(doc! {
                    "create": "tv_devices",
                    "viewOn": "tv_devices_kept",
                    "pipeline": [],
                })
                .await
                .expect("a view");
            assert!(h.db.delete_tv_device(&ended.id, person.id()).await.is_err());
        }

        let overview = call(&h, &person.session, Method::Get, "/tv", NO_BODY)
            .await
            .ok();
        assert_eq!(overview["devices"], json!([]));
    }

    /// Fails if: a session name reaches a home server with control characters,
    /// blank or longer than it takes.
    #[test]
    fn an_app_is_named_after_its_session() {
        for (session, expected) in [
            ("chrome on Windows", "chrome on Windows".to_string()),
            (" a\u{0}b\u{200B}\n ", "ab".to_string()),
            ("", "Sloga".to_string()),
            (" \t ", "Sloga".to_string()),
            (&"x".repeat(200), "x".repeat(64)),
        ] {
            assert_eq!(app_name(session), expected);
        }
    }
}
