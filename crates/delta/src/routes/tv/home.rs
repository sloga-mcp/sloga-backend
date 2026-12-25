//! What a home server calls: the check-in that tells it who may watch, the
//! request for its certificate, and the end of its link.
//!
//! The server signs in with the credential it made for itself
//! (`TvHomeAuth`), never as a user. Everything it reports about itself is
//! CLIENT-CLAIMED and changes nothing but its own row.
use revolt_config::{config, FeaturesTv};
use revolt_database::{
    now_ms, tv_unlink_server, Database, TvCertState, TvCertificate, TvCertificateRequest,
    TvCheckInRecord, TvNotice, TvNoticeKind, TvRequest, TvRequestKind, TvRequestOutcome, TvServer,
    TvServerState, TvSessionInfo, TvShareState,
};
use revolt_models::v0;
use revolt_result::{create_error, Error, ErrorType, Result};
use revolt_tv::{
    address::{allowed_ports, new_high_port, public_ipv4, server_host},
    csr::check_csr,
    desired::{desired_state, signed_out_devices, Desired},
    limits::limits_for,
    standing::standing,
    wanted::{certificate_wanted, outdated},
};
use rocket::{serde::json::Json, State};
use rocket_empty::EmptyResponse;

use crate::util::tv::{
    checked, gate_open, notify_server, notify_user, TvBody, TvCaller, TvHomeAuth,
};

/// Time between two check-ins
const CHECK_IN_MS: i64 = 30 * 1000;
/// The same while someone is waiting for the server
const CHECK_IN_SOON_MS: i64 = 3 * 1000;
/// Least time between two changes of a server's high port
const HIGH_PORT_SPACING_MS: i64 = 60 * 60 * 1000;
/// How often to start over when a certificate row changed underneath
const CERTIFICATE_ATTEMPTS: usize = 3;

/// # Check In
///
/// Tells a home server everyone who may watch, and what else it should do. It
/// removes whoever is not listed. Works while Sloga TV is switched off and for
/// an owner whose account is suspended, so that removals always arrive.
#[openapi(tag = "Sloga TV")]
#[post("/home/checkin", data = "<data>")]
pub async fn check_in(
    db: &State<Database>,
    home: TvHomeAuth,
    caller: TvCaller,
    data: TvBody<v0::DataTvCheckIn>,
) -> Result<Json<v0::TvCheckInResponse>> {
    let TvBody(data) = data;
    checked(&data)?;

    let cfg = config().await.features.tv;
    let before = home.server;
    let now = now_ms();
    // The address of this very request. The server signs the outside check for
    // it, and nothing is published before that check has succeeded.
    let observed_ip = public_ipv4(&caller.ip).map(|ip| ip.to_string());

    let server = db
        .record_tv_checkin(
            &before.id,
            &TvCheckInRecord {
                now,
                version: data.helper_version,
                observed_ip: observed_ip.clone(),
                port: data.port,
                applied_version: data.applied_version,
                check_now: data.check_now,
                problem: data.problem.map(Into::into),
            },
        )
        .await?
        .ok_or_else(unknown_server)?;

    let moved = matches!(
        (&before.desired_ip, &server.desired_ip),
        (Some(old), Some(new)) if old != new
    );
    let started = server.state == TvServerState::Pending
        && db
            .set_tv_server_state(&server.id, &[TvServerState::Pending], TvServerState::Active)
            .await?
            .is_some();

    if data.high_port_busy && data.port != Some(server.high_port) {
        db.change_tv_high_port(
            &server.id,
            server.high_port,
            another_high_port(server.high_port),
            now,
            now - HIGH_PORT_SPACING_MS,
        )
        .await?;
    }

    take_results(db, &server, data.results, now).await?;
    let removed = db
        .confirm_tv_removed(&server.id, server.acked_version)
        .await?;

    let desired = match desired_state(db, &cfg, &server.id).await {
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => {
            return Err(unknown_server())
        }
        desired => desired?,
    };
    let server = &desired.server;
    let active = desired.state == v0::TvHomeState::Active;

    let signed_out_devices = if server.state == TvServerState::Deleting {
        // Everyone is signed out, whatever the shares say
        data.devices
    } else {
        let shares = db.fetch_tv_shares_by_server(&server.id).await?;
        signed_out_devices(db, server, &shares, &data.devices).await?
    };

    let requests = if active {
        open_requests(db, &desired, now).await?
    } else {
        vec![]
    };
    let in_use = data.certificate_serial.as_deref();
    let certificate = if active {
        db.fetch_tv_certificate(&server.id)
            .await?
            .map(|certificate| certificate_view(certificate, in_use))
    } else {
        None
    };
    let limits = match db.fetch_user(&server.owner_id).await {
        Ok(owner) => limits_for(&owner),
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => v0::TvLimits::default(),
        Err(error) => return Err(error),
    };

    let next_check_in_ms = if requests.is_empty() && data.waiting == 0 {
        CHECK_IN_MS
    } else {
        CHECK_IN_SOON_MS
    };
    let answer = v0::TvCheckInResponse {
        server_id: server.id.clone(),
        name: server.name.clone(),
        state: desired.state.clone(),
        serve: desired.serve,
        version: server.desired_version,
        viewers: desired.viewers.clone(),
        signed_out_devices,
        requests,
        address: address_view(&cfg, &desired, observed_ip),
        certificate,
        limits,
        min_version: Some(cfg.min_helper_version.clone()).filter(|version| !version.is_empty()),
        update_required: outdated(&cfg, &server.version),
        next_check_in_ms,
    };

    if server.state != TvServerState::Deleting {
        if started {
            notify_server(db, server, v0::TvUpdateKind::Servers).await;
        } else if moved || before.problem != server.problem {
            notify_user(
                &server.owner_id,
                v0::TvUpdateKind::Servers,
                Some(&server.id),
            )
            .await;
        }
        if removed > 0 {
            notify_user(&server.owner_id, v0::TvUpdateKind::Shares, Some(&server.id)).await;
        }
    }

    drop_when_clean(db, server).await?;

    Ok(Json(answer))
}

/// # Request Certificate
///
/// Ask for the certificate of the server's own host name. Repeating it orders
/// nothing. A request with a new key waits until the owner accepts the key.
#[openapi(tag = "Sloga TV")]
#[post("/home/certificate", data = "<data>")]
pub async fn submit_certificate(
    db: &State<Database>,
    home: TvHomeAuth,
    data: TvBody<v0::DataTvCertificate>,
) -> Result<Json<v0::TvHomeCertificate>> {
    let cfg = gate_open().await?;
    let TvBody(data) = data;
    checked(&data)?;

    let server = home.server;
    let now = now_ms();
    if !certificate_wanted(&cfg, &server, standing(db, &server.owner_id).await?, now) {
        return Err(create_error!(InvalidOperation));
    }

    let host = server_host(&server.label, &cfg.domain);
    let request = check_csr(&data.csr, &host).map_err(|_| {
        create_error!(FailedValidation {
            error: "csr".to_string()
        })
    })?;

    for _ in 0..CERTIFICATE_ATTEMPTS {
        let Some(stored) = db.fetch_tv_certificate(&server.id).await? else {
            // The key the owner linked is the only one that needs no approval
            if request.fingerprint != server.key_fingerprint {
                return Err(create_error!(InvalidOperation));
            }

            let certificate = TvCertificate {
                id: server.id.clone(),
                host: host.clone(),
                state: TvCertState::Queued,
                csr: data.csr.clone(),
                key_fingerprint: request.fingerprint.clone(),
                pending_csr: None,
                pending_key: None,
                pending_fingerprint: None,
                chain_pem: None,
                serial: None,
                not_after: None,
                renew_at: None,
                issued_at: None,
                counted_at: None,
                attempts: 0,
                next_attempt_at: now,
                claimed_at: None,
            };
            if db.insert_tv_certificate(&certificate).await? {
                return Ok(Json(certificate_view(certificate, None)));
            }
            continue;
        };

        let known = stored.key_fingerprint == request.fingerprint
            || stored.pending_fingerprint.as_ref() == Some(&request.fingerprint);
        if known {
            return Ok(Json(certificate_view(stored, None)));
        }

        let waiting = TvCertificateRequest {
            state: TvCertState::WaitingOwner,
            csr: stored.csr.clone(),
            key_fingerprint: stored.key_fingerprint.clone(),
            pending_csr: Some(data.csr.clone()),
            pending_key: Some(request.spki.clone()),
            pending_fingerprint: Some(request.fingerprint.clone()),
            attempts: stored.attempts,
            next_attempt_at: stored.next_attempt_at,
        };
        if db
            .request_tv_certificate(&server.id, &stored.key_fingerprint, &waiting)
            .await?
        {
            let notice = TvNotice {
                kind: TvNoticeKind::NewKeyWaiting,
                at: now,
            };
            db.put_tv_notice(&server.id, &notice).await?;
            notify_user(
                &server.owner_id,
                v0::TvUpdateKind::Servers,
                Some(&server.id),
            )
            .await;

            return Ok(Json(certificate_view(
                TvCertificate {
                    state: TvCertState::WaitingOwner,
                    ..stored
                },
                None,
            )));
        }
    }

    Err(create_error!(InternalError))
}

/// # Unlink Home Server
///
/// The server gives up its link and has signed everyone out already. Works
/// while Sloga TV is switched off.
#[openapi(tag = "Sloga TV")]
#[delete("/home")]
pub async fn unlink_from_home(db: &State<Database>, home: TvHomeAuth) -> Result<EmptyResponse> {
    let cfg = config().await.features.tv;
    let id = &home.server.id;

    if tv_unlink_server(db, id).await? {
        notify_server(db, &home.server, v0::TvUpdateKind::Servers).await;
        // Unanswered invites went with it. A failed read costs these people
        // an event and nothing else.
        for share in db.fetch_tv_shares_by_server(id).await.unwrap_or_default() {
            if share.state == TvShareState::Pending {
                notify_user(&share.id.user, v0::TvUpdateKind::Shares, Some(id)).await;
            }
        }
    }

    // The server applied an empty list by itself, so the version that says so
    // counts as acknowledged. A second round covers a change in between.
    for _ in 0..2 {
        let desired = match desired_state(db, &cfg, id).await {
            Err(error) if matches!(error.error_type, ErrorType::NotFound) => {
                return Ok(EmptyResponse)
            }
            desired => desired?.server,
        };
        let record = TvCheckInRecord {
            now: now_ms(),
            version: desired.version,
            observed_ip: None,
            port: None,
            applied_version: desired.desired_version,
            check_now: false,
            problem: None,
        };
        let Some(server) = db.record_tv_checkin(id, &record).await? else {
            return Ok(EmptyResponse);
        };
        if server.clean_up_confirmed() {
            drop_when_clean(db, &server).await?;
            break;
        }
    }

    Ok(EmptyResponse)
}

/// The answer for a server that is gone, as its credential would get
fn unknown_server() -> Error {
    create_error!(InvalidSession)
}

fn another_high_port(current: i32) -> i32 {
    loop {
        let port = new_high_port();
        if port != current {
            return port;
        }
    }
}

/// Store the answers a server sent, each only for a request that is its own
/// and still open
async fn take_results(
    db: &Database,
    server: &TvServer,
    results: Vec<v0::TvRequestResult>,
    now: i64,
) -> Result<()> {
    if results.is_empty() {
        return Ok(());
    }

    let open = db.fetch_open_tv_requests(&server.id, now).await?;
    for result in results {
        let Some(request) = open.iter().find(|request| request.id == result.id) else {
            continue;
        };

        let approved = result.outcome == v0::TvRequestOutcome::Approved;
        // A list only with the request that asked for that list
        let sessions = result
            .sessions
            .filter(|_| approved && request.kind == TvRequestKind::ListSessions)
            .map(|sessions| sessions.into_iter().map(session_info).collect::<Vec<_>>());
        let libraries = result
            .libraries
            .filter(|_| approved && request.kind == TvRequestKind::ListLibraries)
            .map(|libraries| libraries.into_iter().map(Into::into).collect::<Vec<_>>());

        // Without its list, an answer would read as "nobody" or "nothing"
        let complete = match request.kind {
            TvRequestKind::ApproveCode => true,
            TvRequestKind::ListSessions => sessions.is_some(),
            TvRequestKind::ListLibraries => libraries.is_some(),
        };
        let outcome = match result.outcome {
            v0::TvRequestOutcome::Approved if complete => TvRequestOutcome::Approved,
            v0::TvRequestOutcome::Approved | v0::TvRequestOutcome::Failed => {
                TvRequestOutcome::Failed
            }
            v0::TvRequestOutcome::Mismatch => TvRequestOutcome::Mismatch,
            v0::TvRequestOutcome::Expired => TvRequestOutcome::Expired,
        };

        if db
            .finish_tv_request(&server.id, &request.id, outcome, sessions, libraries)
            .await?
        {
            notify_user(
                &request.user_id,
                v0::TvUpdateKind::Requests,
                Some(&server.id),
            )
            .await;
        }
    }

    Ok(())
}

fn session_info(session: v0::TvHomeSession) -> TvSessionInfo {
    TvSessionInfo {
        grant_id: session.grant_id,
        device_id: session.device_id,
        device_name: session.device_name,
        last_seen: session.last_seen,
    }
}

/// The requests to pass on: those of someone who may watch right now
async fn open_requests(
    db: &Database,
    desired: &Desired,
    now: i64,
) -> Result<Vec<v0::TvHomeRequest>> {
    let may_ask = |request: &TvRequest| {
        desired
            .viewers
            .iter()
            .any(|viewer| viewer.grant_id == request.grant_id && !viewer.paused)
    };

    Ok(db
        .fetch_open_tv_requests(&desired.server.id, now)
        .await?
        .into_iter()
        .filter(may_ask)
        .map(|request| v0::TvHomeRequest {
            id: request.id,
            kind: match request.kind {
                TvRequestKind::ApproveCode => v0::TvRequestKind::ApproveCode,
                TvRequestKind::ListSessions => v0::TvRequestKind::ListSessions,
                TvRequestKind::ListLibraries => v0::TvRequestKind::ListLibraries,
            },
            grant_id: request.grant_id,
            device_id: request.device_id,
            device_name: request.device_name,
            code: request.code,
            secret_hash: request.secret_hash,
        })
        .collect())
}

/// Where the server is, or will be, reached from outside
fn address_view(
    cfg: &FeaturesTv,
    desired: &Desired,
    observed_ip: Option<String>,
) -> v0::TvHomeAddress {
    let server = &desired.server;
    let active = desired.state == v0::TvHomeState::Active;

    // Someone in this state who runs current software is to have an address,
    // so what is left is how far the worker got with it
    let state = if !active || !cfg.dns_configured() || outdated(cfg, &server.version) {
        v0::TvAddressState::None
    } else if server.desired_ip.is_some() && server.applied_ip == server.desired_ip {
        v0::TvAddressState::Published
    } else if observed_ip.is_none() {
        v0::TvAddressState::NeedsIpv4
    } else if server
        .probe
        .as_ref()
        .is_some_and(|probe| !probe.ok && Some(&probe.ip) == server.desired_ip.as_ref())
    {
        v0::TvAddressState::Unreachable
    } else {
        v0::TvAddressState::Checking
    };

    v0::TvHomeAddress {
        host: server_host(&server.label, &cfg.domain),
        state,
        observed_ip: observed_ip.filter(|_| active),
        ports: allowed_ports(server).map(i32::from),
    }
}

/// A certificate as its server sees it. The chain comes along unless the
/// server uses the one with this serial number already.
fn certificate_view(certificate: TvCertificate, in_use: Option<&str>) -> v0::TvHomeCertificate {
    let current = in_use.is_some() && certificate.serial.as_deref() == in_use;

    v0::TvHomeCertificate {
        state: match certificate.state {
            TvCertState::WaitingOwner => v0::TvCertificateState::WaitingOwner,
            TvCertState::Queued => v0::TvCertificateState::Queued,
            TvCertState::Issued => v0::TvCertificateState::Issued,
            TvCertState::Failed => v0::TvCertificateState::Failed,
        },
        serial: certificate.serial,
        not_after: certificate.not_after,
        chain: certificate.chain_pem.filter(|_| !current),
    }
}

/// Whether nothing is left to do for an unlinked server
fn is_clean(server: &TvServer) -> bool {
    server.clean_up_confirmed() && server.applied_ip.is_none()
}

/// Delete an unlinked server that has signed everyone out
///
/// Under the claim for its address, or one could be published for a row that
/// is gone. Whoever holds the claim now deletes the server later.
async fn drop_when_clean(db: &Database, server: &TvServer) -> Result<()> {
    if !is_clean(server) {
        return Ok(());
    }

    // Never takes a claim over, however old it is
    let claimed_at = now_ms();
    if !db.claim_tv_dns(&server.id, claimed_at, i64::MIN).await? {
        return Ok(());
    }

    match db.fetch_tv_server(&server.id).await {
        Ok(server) if is_clean(&server) => db.delete_tv_server(&server.id).await,
        Ok(server) => db.release_tv_dns(&server.id, claimed_at).await,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use futures::future::join;
    use revolt_database::{
        events::client::EventV1, Account, TvDevice, TvDeviceKind, TvHomeProblem, TvProbe, TvShare,
        TvShareKey, User,
    };
    use revolt_models::v0::{
        TvAddressState, TvCertificateState, TvCheckInResponse, TvHomeState, TvLibraryKind,
    };
    use revolt_tv::{codes, sim::SimHome};
    use rocket::http::{ContentType, Header, Status};
    use rocket::local::asynchronous::Client;
    use serde_json::Value;

    use super::super::pairing::testing::{new_ip, post, post_as, send, tv_on, tv_on_with, Answer};
    use super::*;
    use crate::util::test::{rt, TestHarness};

    const HOUR_MS: i64 = 60 * 60 * 1000;

    /// A server of `owner` that has not checked in yet, and the simulator of
    /// the computer it runs on
    async fn linked(db: &Database, owner: &User) -> SimHome {
        let mut sim = SimHome::new();
        let id = ulid::Ulid::new().to_string();
        let confirm = sim.confirm(&id, "secret");
        let server = TvServer {
            id: id.clone(),
            owner_id: owner.id.clone(),
            name: "Den".to_string(),
            label: codes::new_label(),
            credential_hash: confirm.credential_hash,
            public_key: sim.public_key(),
            key_fingerprint: sim.fingerprint(),
            state: TvServerState::Pending,
            desired_version: 0,
            desired_digest: String::new(),
            acked_version: 0,
            high_port: 23456,
            port: None,
            version: String::new(),
            created_at: now_ms(),
            last_seen: None,
            desired_ip: None,
            applied_ip: None,
            probe: None,
            dns_claimed_at: None,
            notices: vec![],
            problem: None,
            high_port_changed_at: None,
        };
        assert!(db.insert_tv_server(&server).await.unwrap());
        sim.link(&v0::TvHomeLinked { server_id: id });
        sim
    }

    /// Send this check-in with the server's credential
    async fn check_in_with(
        client: &Client,
        sim: &SimHome,
        body: &impl serde::Serialize,
        ip: &str,
    ) -> Answer {
        let request = client
            .post("/tv/home/checkin")
            .header(ContentType::JSON)
            .header(token(sim))
            .body(serde_json::to_string(body).unwrap());
        send(request, ip).await
    }

    fn token(sim: &SimHome) -> Header<'static> {
        Header::new("x-tv-home-token", sim.credential().unwrap().to_string())
    }

    /// Check in and let the server apply the answer
    async fn sync(client: &Client, sim: &mut SimHome, ip: &str) -> TvCheckInResponse {
        let answer = check_in_with(client, sim, &sim.check_in(), ip).await;
        let response = answer.ok();
        assert!(sim.apply_json(&answer.text), "{}", answer.text);
        response
    }

    async fn certificate(client: &Client, sim: &SimHome, body: &v0::DataTvCertificate) -> Answer {
        let request = client
            .post("/tv/home/certificate")
            .header(ContentType::JSON)
            .header(token(sim))
            .body(serde_json::to_string(body).unwrap());
        send(request, &new_ip()).await
    }

    async fn unlink_at_home(client: &Client, sim: &SimHome) -> Answer {
        send(client.delete("/tv/home").header(token(sim)), &new_ip()).await
    }

    async fn stored(db: &Database, sim: &SimHome) -> TvServer {
        db.fetch_tv_server(sim.server_id().unwrap()).await.unwrap()
    }

    /// Give `user` an accepted share. Returns the grant.
    async fn share(db: &Database, sim: &SimHome, user: &User) -> String {
        let grant_id = invite(db, sim, user).await;
        db.accept_tv_share(sim.server_id().unwrap(), &user.id)
            .await
            .unwrap()
            .unwrap();
        grant_id
    }

    /// The same, not accepted yet
    async fn invite(db: &Database, sim: &SimHome, user: &User) -> String {
        let server = sim.server_id().unwrap();
        let grant_id = ulid::Ulid::new().to_string();
        let share = TvShare {
            id: TvShareKey {
                server: server.to_string(),
                user: user.id.clone(),
            },
            grant_id: grant_id.clone(),
            state: TvShareState::Pending,
            libraries: vec!["films".to_string()],
            created_at: now_ms(),
            owes_removal: false,
            removed_in: None,
        };
        assert!(db.invite_tv_share(&share).await.unwrap());
        grant_id
    }

    async fn device(db: &Database, user: &User) -> TvDevice {
        let device = TvDevice {
            id: ulid::Ulid::new().to_string(),
            user_id: user.id.clone(),
            kind: TvDeviceKind::Tv,
            credential_hash: Some(ulid::Ulid::new().to_string()),
            session_id: None,
            name: "Shield".to_string(),
            created_at: now_ms(),
            last_seen: now_ms(),
        };
        assert!(db.insert_tv_device(&device).await.unwrap());
        device
    }

    fn request(sim: &SimHome, kind: TvRequestKind, user_id: &str, grant_id: &str) -> TvRequest {
        TvRequest {
            id: ulid::Ulid::new().to_string(),
            server_id: sim.server_id().unwrap().to_string(),
            kind,
            user_id: user_id.to_string(),
            grant_id: grant_id.to_string(),
            device_id: String::new(),
            device_name: String::new(),
            code: String::new(),
            secret_hash: String::new(),
            outcome: None,
            sessions: None,
            libraries: None,
            created_at: now_ms(),
            expires_at: now_ms() + 600_000,
        }
    }

    fn result(id: &str, outcome: v0::TvRequestOutcome) -> v0::TvRequestResult {
        v0::TvRequestResult {
            id: id.to_string(),
            outcome,
            sessions: None,
            libraries: None,
        }
    }

    /// Sign a device in through the whole exchange. Returns its token.
    async fn sign_in(
        db: &Database,
        client: &Client,
        sim: &mut SimHome,
        device: &TvDevice,
        grant_id: &str,
        ip: &str,
    ) -> String {
        let (code, secret) = sim.start_quick_connect(&device.name);
        let request = TvRequest {
            device_id: device.id.clone(),
            device_name: device.name.clone(),
            code,
            secret_hash: codes::secret_hash(&secret),
            ..request(sim, TvRequestKind::ApproveCode, &device.user_id, grant_id)
        };
        db.insert_tv_request(&request).await.unwrap();

        let answer = sync(client, sim, ip).await;
        assert_eq!(answer.requests.len(), 1);
        sync(client, sim, ip).await;
        let stored = db.fetch_tv_request(&request.id).await.unwrap().unwrap();
        assert_eq!(stored.outcome, Some(TvRequestOutcome::Approved));
        sim.exchange(&secret).expect("the sign-in was approved")
    }

    async fn suspend(db: &Database, account: &Account, disabled: bool) {
        let account = Account {
            disabled,
            ..account.clone()
        };
        db.save_account(&account).await.unwrap();
    }

    fn grants(answer: &TvCheckInResponse) -> Vec<&str> {
        answer
            .viewers
            .iter()
            .map(|viewer| viewer.grant_id.as_str())
            .collect()
    }

    /// Fails if: any step of a server's life goes wrong between Sloga and the
    /// home server: linking, the first check-in, an invite, a sign-in, a
    /// removal and its acknowledgment, the end of the link, and the 401 after.
    #[test]
    fn the_whole_life_of_a_home_server() {
        rt().block_on(the_whole_life_of_a_home_server_case())
    }

    async fn the_whole_life_of_a_home_server_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (_, owner_session, mut owner) = harness.new_user().await;
        let (_, friend_session, mut friend) = harness.new_user().await;
        owner
            .apply_relationship(
                &harness.db,
                &mut friend,
                revolt_database::RelationshipStatus::Friend,
                revolt_database::RelationshipStatus::Friend,
                None,
            )
            .await
            .unwrap();
        let (db, client) = (&harness.db, &harness.client);
        let ip = new_ip();

        // Linked with a code
        let mut sim = SimHome::new();
        let created: v0::TvPairingCreated = post(client, "/tv/pair", &sim.pairing("Den"), &ip)
            .await
            .ok();
        let body = json!({ "code": created.code });
        post_as(client, &owner_session, "/tv/pair/approve", &body, &ip)
            .await
            .done();
        let body = sim.confirm(&created.id, &created.secret);
        let path = format!("/tv/pair/{}/confirm", created.id);
        sim.link(&post(client, &path, &body, &ip).await.ok());
        let id = created.id;

        // The first check-in, and only then the port
        assert!(!sim.port_open());
        assert_eq!(stored(db, &sim).await.state, TvServerState::Pending);
        let answer = sync(client, &mut sim, &ip).await;
        assert_eq!(stored(db, &sim).await.state, TvServerState::Active);
        assert_eq!(answer.name, "Den");
        assert_eq!((&answer.state, answer.serve), (&TvHomeState::Active, true));
        assert_eq!(grants(&answer), [&id]);
        assert_eq!(answer.address.observed_ip.as_deref(), Some(ip.as_str()));
        assert_eq!(answer.next_check_in_ms, 30_000);
        assert!(sim.port_open());

        // A friend is invited and accepts
        let request = client
            .put(format!("/tv/servers/{id}/shares/{}", friend.id))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", owner_session.token.clone()))
            .body(json!({ "libraries": ["films"] }).to_string());
        send(request, &ip).await.done();
        assert_eq!(grants(&sync(client, &mut sim, &ip).await), [&id]);
        let path = format!("/tv/servers/{id}/accept");
        post_as(client, &friend_session, &path, &json!({}), &ip)
            .await
            .done();
        assert_eq!(sync(client, &mut sim, &ip).await.viewers.len(), 2);

        // Their TV is paired and signs in
        let body = json!({ "kind": "tv", "device_name": "Shield" });
        let created: v0::TvPairingCreated = post(client, "/tv/pair", &body, &ip).await.ok();
        let body = json!({ "code": created.code });
        post_as(client, &friend_session, "/tv/pair/approve", &body, &ip)
            .await
            .done();
        let path = format!("/tv/pair/{}/poll", created.id);
        let body = json!({ "secret": created.secret });
        let paired: v0::TvPairingStatus = post(client, &path, &body, &ip).await.ok();
        let credential = paired.credential.unwrap();

        let (code, secret) = sim.start_quick_connect("Shield");
        assert_eq!(sim.exchange(&secret), None);
        let request = client
            .post(format!("/tv/device/servers/{id}/sign_in"))
            .header(ContentType::JSON)
            .header(Header::new("x-tv-device-token", credential))
            .body(json!({ "code": code, "secret_hash": codes::secret_hash(&secret) }).to_string());
        let started: v0::TvSignIn = send(request, &ip).await.ok();
        let answer = sync(client, &mut sim, &ip).await;
        assert_eq!(answer.requests.len(), 1);
        assert_eq!(answer.next_check_in_ms, 3_000);
        let token = sim.exchange(&secret).expect("the sign-in was approved");
        let answer = sync(client, &mut sim, &ip).await;
        assert!(answer.requests.is_empty());
        let request = db
            .fetch_tv_request(&started.request_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request.outcome, Some(TvRequestOutcome::Approved));
        assert!(sim.can_watch(&token, "films") && !sim.can_watch(&token, "series"));

        // Removed while the server is off
        sim.switch_off();
        let request = client
            .delete(format!("/tv/servers/{id}/shares/{}", friend.id))
            .header(Header::new("x-session-token", owner_session.token.clone()));
        send(request, &ip).await.done();
        sim.switch_on();
        assert!(sim.holds_token(&token) && !sim.port_open());
        let answer = sync(client, &mut sim, &ip).await;
        assert_eq!(grants(&answer), [&id]);
        assert!(sim.port_open() && !sim.holds_token(&token));
        assert!(db.fetch_tv_share(&id, &friend.id).await.unwrap().is_some());
        sync(client, &mut sim, &ip).await;
        assert!(db.fetch_tv_share(&id, &friend.id).await.unwrap().is_none());

        // Unlinked in the app
        let request = client
            .delete(format!("/tv/servers/{id}"))
            .header(Header::new("x-session-token", owner_session.token.clone()));
        send(request, &ip).await.done();
        let answer = sync(client, &mut sim, &ip).await;
        assert_eq!(
            (&answer.state, answer.serve),
            (&TvHomeState::Deleting, false)
        );
        assert!(answer.viewers.is_empty() && sim.viewers().is_empty() && !sim.port_open());
        assert_eq!(answer.address.observed_ip, None);
        assert!(db.fetch_tv_server(&id).await.is_ok());

        // It acknowledges, gets the same answer once more, and is forgotten
        let answer = sync(client, &mut sim, &ip).await;
        assert_eq!(answer.state, TvHomeState::Deleting);
        assert!(db.fetch_tv_server(&id).await.is_err());
        check_in_with(client, &sim, &sim.check_in(), &ip)
            .await
            .unauthorized();
    }

    /// Fails if: an unlink at home leaves the row, or a repeated one, one in
    /// the app before it, or a share that cannot be acknowledged stops it, or
    /// a viewer or someone with an open invite is not told.
    #[test]
    fn a_server_can_unlink_itself() {
        rt().block_on(a_server_can_unlink_itself_case())
    }

    async fn a_server_can_unlink_itself_case() {
        // Switched off: this has to work all the same
        tv_on_with(|tv| tv.enabled = false).await;
        let mut harness = TestHarness::new().await;
        let (account, _, owner) = harness.new_user().await;
        let (_, _, friend) = harness.new_user().await;
        let (_, _, invited) = harness.new_user().await;
        let ip = new_ip();
        let id;
        {
            let (db, client) = (&harness.db, &harness.client);

            // Before its first check-in
            let sim = linked(db, &owner).await;
            unlink_at_home(client, &sim).await.done();
            assert_eq!(db.count_tv_servers().await.unwrap(), 0);
            unlink_at_home(client, &sim).await.unauthorized();

            // In use, by a suspended owner, with a viewer who came after the
            // first check-in: that one tells viewers too
            let mut sim = linked(db, &owner).await;
            sync(client, &mut sim, &ip).await;
            share(db, &sim, &friend).await;
            invite(db, &sim, &invited).await;
            sync(client, &mut sim, &ip).await;
            suspend(db, &account, true).await;
            id = sim.server_id().unwrap().to_string();
            unlink_at_home(client, &sim).await.done();
            assert!(db.fetch_tv_server(&id).await.is_err());
            assert!(db.fetch_tv_share(&id, &friend.id).await.unwrap().is_none());

            // Unlinked in the app a moment before
            let mut sim = linked(db, &owner).await;
            sync(client, &mut sim, &ip).await;
            assert!(tv_unlink_server(db, sim.server_id().unwrap())
                .await
                .unwrap());
            unlink_at_home(client, &sim).await.done();
            assert!(db.fetch_tv_server(sim.server_id().unwrap()).await.is_err());
        }

        for (person, wanted) in [
            (&friend, v0::TvUpdateKind::Servers),
            (&invited, v0::TvUpdateKind::Shares),
        ] {
            harness
                .wait_for_event(&format!("{}!", person.id), |event| {
                    matches!(
                        event,
                        EventV1::TvUpdate {
                            kind,
                            server_id: Some(server),
                        } if *server == id && *kind == wanted
                    )
                })
                .await;
        }
    }

    /// Fails if: an unlinked server gets an address back by checking in, or a
    /// notice about a new network.
    #[test]
    fn an_unlinked_server_stores_no_address() {
        rt().block_on(an_unlinked_server_stores_no_address_case())
    }

    async fn an_unlinked_server_stores_no_address_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);
        let ip = new_ip();

        // Published, so that the row stays until the address is withdrawn
        let mut sim = linked(db, &owner).await;
        sync(client, &mut sim, &ip).await;
        let id = sim.server_id().unwrap().to_string();
        assert!(db.claim_tv_dns(&id, 7, 0).await.unwrap());
        assert!(db.set_tv_applied_ip(&id, 7, Some(&ip)).await.unwrap());
        db.release_tv_dns(&id, 7).await.unwrap();
        assert_eq!(stored(db, &sim).await.desired_ip.as_ref(), Some(&ip));
        assert!(tv_unlink_server(db, &id).await.unwrap());
        assert_eq!(stored(db, &sim).await.desired_ip, None);

        for ip in [ip, new_ip(), new_ip()] {
            let answer = sync(client, &mut sim, &ip).await;
            assert_eq!(answer.state, TvHomeState::Deleting);
            assert_eq!(answer.address.observed_ip, None);
            let server = stored(db, &sim).await;
            assert_eq!(server.desired_ip, None);
            assert!(server.applied_ip.is_some());
            assert!(server.notices.is_empty());
        }
    }

    /// Fails if: a server is dropped while its address is published or
    /// someone else works on that address.
    #[test]
    fn a_server_with_an_address_is_left_to_the_worker() {
        rt().block_on(a_server_with_an_address_is_left_to_the_worker_case())
    }

    async fn a_server_with_an_address_is_left_to_the_worker_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);
        let ip = new_ip();

        // Published
        let mut published = linked(db, &owner).await;
        sync(client, &mut published, &ip).await;
        let id = published.server_id().unwrap().to_string();
        assert!(db.claim_tv_dns(&id, 7, 0).await.unwrap());
        assert!(db.set_tv_applied_ip(&id, 7, Some(&ip)).await.unwrap());
        db.release_tv_dns(&id, 7).await.unwrap();
        unlink_at_home(client, &published).await.done();
        let server = stored(db, &published).await;
        assert!(server.clean_up_confirmed());
        assert_eq!(server.applied_ip.as_ref(), Some(&ip));
        assert_eq!(server.dns_claimed_at, None);

        // Being worked on, however long ago that began
        let mut claimed = linked(db, &owner).await;
        sync(client, &mut claimed, &ip).await;
        let id = claimed.server_id().unwrap().to_string();
        assert!(db.claim_tv_dns(&id, 7, 0).await.unwrap());
        unlink_at_home(client, &claimed).await.done();
        let server = stored(db, &claimed).await;
        assert!(server.clean_up_confirmed());
        assert_eq!(server.dns_claimed_at, Some(7));

        // The next check-in still gets its answer, and drops the server once
        // the address is free
        let answer = sync(client, &mut claimed, &ip).await;
        assert_eq!(answer.state, TvHomeState::Deleting);
        db.release_tv_dns(&id, 7).await.unwrap();
        sync(client, &mut claimed, &ip).await;
        assert!(db.fetch_tv_server(&id).await.is_err());
    }

    /// Fails if: a server is dropped by a version it had acknowledged before
    /// it was told that everyone has to go.
    #[test]
    fn an_old_acknowledgment_does_not_drop_a_server() {
        rt().block_on(an_old_acknowledgment_does_not_drop_a_server_case())
    }

    async fn an_old_acknowledgment_does_not_drop_a_server_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);
        let ip = new_ip();
        let mut sim = linked(db, &owner).await;
        sync(client, &mut sim, &ip).await;
        let device = device(db, &owner).await;
        let grant = sim.server_id().unwrap().to_string();
        let token = sign_in(db, client, &mut sim, &device, &grant, &ip).await;

        // A home server far ahead of what is stored
        tv_unlink_server(db, &grant).await.unwrap();
        let mut body = sim.check_in();
        body.applied_version = stored(db, &sim).await.desired_version;
        let answer: TvCheckInResponse = check_in_with(client, &sim, &body, &ip).await.ok();
        assert_eq!(answer.state, TvHomeState::Deleting);
        assert!(answer.version > body.applied_version);
        assert!(answer.viewers.is_empty());
        assert_eq!(answer.signed_out_devices, [device.id]);
        assert!(db.fetch_tv_server(&grant).await.is_ok());

        assert!(sim.apply(&answer) && !sim.holds_token(&token));
        sync(client, &mut sim, &ip).await;
        assert!(db.fetch_tv_server(&grant).await.is_err());
    }

    /// Fails if: a check-in needs the feature or the owner's good standing,
    /// anything is served or passed on meanwhile, or a removal does not
    /// arrive.
    #[test]
    fn check_ins_go_on_for_a_suspended_owner() {
        rt().block_on(check_ins_go_on_for_a_suspended_owner_case())
    }

    async fn check_ins_go_on_for_a_suspended_owner_case() {
        tv_on_with(|tv| {
            tv.dns_api_token = "token".to_string();
            tv.dns_zone_id = "zone".to_string();
        })
        .await;
        let harness = TestHarness::new().await;
        let (account, _, owner) = harness.new_user().await;
        let (_, _, friend) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);
        let ip = new_ip();
        let mut sim = linked(db, &owner).await;
        let id = sim.server_id().unwrap().to_string();
        let grant = share(db, &sim, &friend).await;
        sync(client, &mut sim, &ip).await;
        let csr = sim.certificate_request();
        certificate(client, &sim, &csr).await.ok::<Value>();
        let shield = device(db, &friend).await;
        let token = sign_in(db, client, &mut sim, &shield, &grant, &ip).await;

        suspend(db, &account, true).await;
        let open = request(&sim, TvRequestKind::ListSessions, &owner.id, &id);
        db.insert_tv_request(&open).await.unwrap();
        let answer = sync(client, &mut sim, &ip).await;
        assert_eq!((&answer.state, answer.serve), (&TvHomeState::Paused, false));
        assert!(answer.viewers.iter().all(|viewer| viewer.paused));
        assert_eq!(answer.viewers.len(), 2);
        assert!(answer.signed_out_devices.is_empty());
        assert!(answer.requests.is_empty());
        assert_eq!(answer.certificate, None);
        assert_eq!(answer.address.state, TvAddressState::None);
        assert_eq!(answer.address.observed_ip, None);
        assert!(!answer.address.host.is_empty());
        assert!(!sim.port_open() && sim.holds_token(&token));
        certificate(client, &sim, &csr)
            .await
            .refused(Status::BadRequest, "InvalidOperation");

        // A removal arrives, and is acknowledged
        assert!(db.end_tv_share(&id, &friend.id).await.unwrap());
        assert_eq!(grants(&sync(client, &mut sim, &ip).await), [&id]);
        assert!(!sim.holds_token(&token));
        sync(client, &mut sim, &ip).await;
        assert!(db.fetch_tv_share(&id, &friend.id).await.unwrap().is_none());

        // Lifted: everything is as it was
        suspend(db, &account, false).await;
        let answer = sync(client, &mut sim, &ip).await;
        assert_eq!((&answer.state, answer.serve), (&TvHomeState::Active, true));
        assert!(answer.certificate.is_some());
        assert_eq!(answer.requests.len(), 1);
        assert!(sim.port_open());
    }

    /// Fails if: switching the feature off stops the check-in, or leaves
    /// anyone able to watch or a certificate to be had.
    #[test]
    fn check_ins_go_on_while_it_is_off() {
        rt().block_on(check_ins_go_on_while_it_is_off_case())
    }

    async fn check_ins_go_on_while_it_is_off_case() {
        tv_on_with(|tv| tv.enabled = false).await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (_, _, friend) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);
        let mut sim = linked(db, &owner).await;
        share(db, &sim, &friend).await;

        let answer = sync(client, &mut sim, &new_ip()).await;
        assert_eq!((&answer.state, answer.serve), (&TvHomeState::Paused, false));
        assert_eq!(answer.viewers.len(), 2);
        assert!(answer.viewers.iter().all(|viewer| viewer.paused));
        assert!(!sim.port_open());
        certificate(client, &sim, &sim.certificate_request())
            .await
            .refused(Status::BadRequest, "FeatureDisabled");
    }

    /// Fails if: a restored database makes an answer the server has passed
    /// already, or counts its version as an acknowledgment.
    #[test]
    fn a_restored_database_catches_up() {
        rt().block_on(a_restored_database_catches_up_case())
    }

    async fn a_restored_database_catches_up_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (_, _, friend) = harness.new_user().await;
        let (_, _, other) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);
        let ip = new_ip();
        let mut sim = linked(db, &owner).await;
        let id = sim.server_id().unwrap().to_string();
        let old = share(db, &sim, &friend).await;
        sync(client, &mut sim, &ip).await;

        // The backup knows of a removal the server has not heard of
        assert!(db.end_tv_share(&id, &friend.id).await.unwrap());
        let backup = stored(db, &sim).await;

        // Meanwhile, and lost later
        db.stamp_tv_removed(&id, &[(friend.id.clone(), old.clone())], 2)
            .await
            .unwrap();
        for _ in 0..3 {
            share(db, &sim, &other).await;
            sync(client, &mut sim, &ip).await;
            assert!(db.end_tv_share(&id, &other.id).await.unwrap());
            sync(client, &mut sim, &ip).await;
        }
        let passed = sim.applied_version();
        assert!(passed > backup.desired_version + 2);

        db.delete_tv_server(&id).await.unwrap();
        assert!(db.insert_tv_server(&backup).await.unwrap());
        share(db, &sim, &friend).await;
        assert!(db.end_tv_share(&id, &friend.id).await.unwrap());

        let answer = sync(client, &mut sim, &ip).await;
        assert!(answer.version > passed);
        assert_eq!(grants(&answer), [&id]);
        // Nothing was acknowledged by that
        assert_eq!(stored(db, &sim).await.acked_version, backup.acked_version);
        assert!(db.fetch_tv_share(&id, &friend.id).await.unwrap().is_some());

        sync(client, &mut sim, &ip).await;
        assert!(db.fetch_tv_share(&id, &friend.id).await.unwrap().is_none());
    }

    /// Fails if: repeating a check-in whose answer was lost changes the list,
    /// the version or a stored result, or two at once disagree.
    #[test]
    fn a_check_in_can_be_repeated() {
        rt().block_on(a_check_in_can_be_repeated_case())
    }

    async fn a_check_in_can_be_repeated_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);
        let ip = new_ip();
        let mut sim = linked(db, &owner).await;
        let id = sim.server_id().unwrap().to_string();

        for round in 0..3 {
            let (_, _, friend) = harness.new_user().await;
            share(db, &sim, &friend).await;
            if round > 0 {
                let shares = db.fetch_tv_shares_by_server(&id).await.unwrap();
                assert!(db.end_tv_share(&id, &shares[0].id.user).await.unwrap());
            }

            let body = sim.check_in();
            let (one, other) = join(
                check_in_with(client, &sim, &body, &ip),
                check_in_with(client, &sim, &body, &ip),
            )
            .await;
            let (one, other): (TvCheckInResponse, TvCheckInResponse) = (one.ok(), other.ok());
            assert_eq!(one.viewers.len(), 2);
            assert_eq!(one.viewers, other.viewers);

            // Both were lost. A removal may have made each a version of its
            // own; from the newer one on nothing changes.
            let answer: TvCheckInResponse = check_in_with(client, &sim, &body, &ip).await.ok();
            assert_eq!(answer.version, one.version.max(other.version));
            assert_eq!(answer.viewers, one.viewers);
            let (older, newer) = if one.version <= other.version {
                (one, other)
            } else {
                (other, one)
            };
            assert!(sim.apply(&older) && sim.apply(&newer) && sim.apply(&answer));
            sync(client, &mut sim, &ip).await;
        }

        // The answer to a request arrives twice, the second time another one
        let open = request(&sim, TvRequestKind::ApproveCode, &owner.id, &id);
        db.insert_tv_request(&open).await.unwrap();
        for outcome in [
            v0::TvRequestOutcome::Mismatch,
            v0::TvRequestOutcome::Approved,
        ] {
            let mut body = sim.check_in();
            body.results = vec![result(&open.id, outcome)];
            check_in_with(client, &sim, &body, &ip).await.ok::<Value>();
            let stored = db.fetch_tv_request(&open.id).await.unwrap().unwrap();
            assert_eq!(stored.outcome, Some(TvRequestOutcome::Mismatch));
        }
    }

    /// Fails if: a server can answer another server's request, a list is
    /// stored with a request that did not ask for it, or an answer without
    /// its list counts as one.
    #[test]
    fn results_count_only_where_they_belong() {
        rt().block_on(results_count_only_where_they_belong_case())
    }

    async fn results_count_only_where_they_belong_case() {
        tv_on().await;
        let mut harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let ip = new_ip();
        let id;
        {
            let (db, client) = (&harness.db, &harness.client);
            let mut sim = linked(db, &owner).await;
            let mut other = linked(db, &owner).await;
            sync(client, &mut sim, &ip).await;
            sync(client, &mut other, &ip).await;
            id = sim.server_id().unwrap().to_string();

            let ask = |sim: &SimHome, kind| {
                let request = request(sim, kind, &owner.id, sim.server_id().unwrap());
                async move { db.insert_tv_request(&request).await.unwrap() }
            };
            let foreign = ask(&other, TvRequestKind::ListLibraries).await;
            let code = ask(&sim, TvRequestKind::ApproveCode).await;
            let sessions = ask(&sim, TvRequestKind::ListSessions).await;
            let libraries = ask(&sim, TvRequestKind::ListLibraries).await;
            let empty = ask(&sim, TvRequestKind::ListLibraries).await;
            let failed = ask(&sim, TvRequestKind::ListLibraries).await;

            let full = |id: &str, outcome| v0::TvRequestResult {
                sessions: Some(vec![v0::TvHomeSession {
                    grant_id: "grant".to_string(),
                    device_id: None,
                    device_name: "Shield".to_string(),
                    last_seen: 5,
                }]),
                libraries: Some(vec![v0::TvLibrary {
                    id: "films".to_string(),
                    name: "Films".to_string(),
                    kind: TvLibraryKind::Films,
                }]),
                ..result(id, outcome)
            };
            let approved = v0::TvRequestOutcome::Approved;
            let mut body = sim.check_in();
            body.results = vec![
                full(&foreign.id, approved.clone()),
                full("unknown", approved.clone()),
                full(&code.id, approved.clone()),
                full(&sessions.id, approved.clone()),
                full(&libraries.id, approved.clone()),
                result(&empty.id, approved),
                full(&failed.id, v0::TvRequestOutcome::Failed),
            ];
            let answer: TvCheckInResponse = check_in_with(client, &sim, &body, &ip).await.ok();
            assert!(answer.requests.is_empty());

            // Outcome, how many sessions, how many libraries
            for (request, outcome, session_count, library_count) in [
                (&foreign, None, None, None),
                (&code, Some(TvRequestOutcome::Approved), None, None),
                (&sessions, Some(TvRequestOutcome::Approved), Some(1), None),
                (&libraries, Some(TvRequestOutcome::Approved), None, Some(1)),
                (&empty, Some(TvRequestOutcome::Failed), None, None),
                (&failed, Some(TvRequestOutcome::Failed), None, None),
            ] {
                let stored = db.fetch_tv_request(&request.id).await.unwrap().unwrap();
                assert_eq!(stored.outcome, outcome, "{stored:?}");
                assert_eq!(stored.sessions.map(|list| list.len()), session_count);
                assert_eq!(stored.libraries.map(|list| list.len()), library_count);
            }
        }

        harness
            .wait_for_event(&format!("{}!", owner.id), |event| {
                matches!(
                    event,
                    EventV1::TvUpdate {
                        kind: v0::TvUpdateKind::Requests,
                        server_id: Some(server),
                    } if *server == id
                )
            })
            .await;
    }

    /// Fails if: a request of someone who may not watch now is passed on.
    #[test]
    fn only_requests_of_viewers_are_passed_on() {
        rt().block_on(only_requests_of_viewers_are_passed_on_case())
    }

    async fn only_requests_of_viewers_are_passed_on_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (account, _, friend) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);
        let ip = new_ip();
        let mut sim = linked(db, &owner).await;
        let grant = share(db, &sim, &friend).await;

        for (user, grant) in [(&friend.id, grant.as_str()), (&friend.id, "an old grant")] {
            let open = request(&sim, TvRequestKind::ApproveCode, user, grant);
            db.insert_tv_request(&open).await.unwrap();
        }
        let answer: TvCheckInResponse =
            check_in_with(client, &sim, &sim.check_in(), &ip).await.ok();
        assert_eq!(answer.requests.len(), 1);
        assert_eq!(answer.requests[0].grant_id, grant);
        assert_eq!(answer.next_check_in_ms, 3_000);

        suspend(db, &account, true).await;
        assert!(sync(client, &mut sim, &ip).await.requests.is_empty());
    }

    /// Fails if: a device that was removed, whose session ended, or that is of
    /// nobody who may watch keeps its sign-in, or a good one loses it.
    #[test]
    fn devices_are_signed_out() {
        rt().block_on(devices_are_signed_out_case())
    }

    async fn devices_are_signed_out_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (_, session, owner) = harness.new_user().await;
        let (_, _, friend) = harness.new_user().await;
        let (_, _, stranger) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);
        let sim = linked(db, &owner).await;
        share(db, &sim, &friend).await;

        let app = |session_id: &str| TvDevice {
            id: ulid::Ulid::new().to_string(),
            user_id: owner.id.clone(),
            kind: TvDeviceKind::App,
            credential_hash: None,
            session_id: Some(session_id.to_string()),
            name: "App".to_string(),
            created_at: 1,
            last_seen: 1,
        };
        let (live, ended) = (app(&session.id), app("no such session"));
        for device in [&live, &ended] {
            assert!(db.insert_tv_device(device).await.unwrap());
        }
        let (own, theirs) = (device(db, &owner).await, device(db, &friend).await);
        let foreign = device(db, &stranger).await;
        let removed = device(db, &owner).await;
        assert!(db.delete_tv_device(&removed.id, &owner.id).await.unwrap());

        let mut body = sim.check_in();
        let good = [&live, &own, &theirs].map(|device| device.id.clone());
        let bad = [&ended, &foreign, &removed].map(|device| device.id.clone());
        body.devices = [good, bad.clone()].concat();
        let answer: TvCheckInResponse = check_in_with(client, &sim, &body, &new_ip()).await.ok();
        assert_eq!(answer.signed_out_devices, bad);
    }

    /// Fails if: an answer names another address than the one of the very
    /// request, a private one is taken, or a change goes without a notice.
    #[test]
    fn the_address_is_the_one_of_this_request() {
        rt().block_on(the_address_is_the_one_of_this_request_case())
    }

    async fn the_address_is_the_one_of_this_request_case() {
        tv_on_with(|tv| {
            tv.dns_api_token = "token".to_string();
            tv.dns_zone_id = "zone".to_string();
        })
        .await;
        let mut harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let id;
        {
            let (db, client) = (&harness.db, &harness.client);
            let (home, away) = (new_ip(), new_ip());
            let mut sim = linked(db, &owner).await;
            id = sim.server_id().unwrap().to_string();
            // Not its first check-in: that one tells the owner too
            db.set_tv_server_state(&id, &[TvServerState::Pending], TvServerState::Active)
                .await
                .unwrap()
                .unwrap();
            // The server cannot choose it
            let mut body = serde_json::to_value(sim.check_in()).unwrap();
            body["observed_ip"] = json!("9.9.9.9");
            body["address"] = json!({ "observed_ip": "9.9.9.9" });

            // From a private address, before there is any other
            let answer: TvCheckInResponse =
                check_in_with(client, &sim, &body, "192.168.1.7").await.ok();
            assert_eq!(answer.address.observed_ip, None);
            assert_eq!(answer.address.state, TvAddressState::NeedsIpv4);
            assert_eq!(stored(db, &sim).await.desired_ip, None);

            let answer: TvCheckInResponse = check_in_with(client, &sim, &body, &home).await.ok();
            assert_eq!(answer.address.observed_ip.as_ref(), Some(&home));
            assert_eq!(answer.address.state, TvAddressState::Checking);
            assert_eq!(answer.address.ports, [443, 8443, 23456]);
            let server = stored(db, &sim).await;
            assert_eq!(server.desired_ip.as_ref(), Some(&home));
            assert!(server.notices.is_empty());

            for ip in ["10.0.0.1", "2001:db8::1", "not an address"] {
                let answer = sync(client, &mut sim, ip).await;
                assert_eq!(answer.address.observed_ip, None);
                assert_eq!(answer.address.state, TvAddressState::NeedsIpv4);
            }
            let server = stored(db, &sim).await;
            assert_eq!(server.desired_ip.as_ref(), Some(&home));
            assert!(server.notices.is_empty());

            // What the worker found out
            let probe = |ip: &str, ok| TvProbe {
                ip: ip.to_string(),
                port: 443,
                ok,
                checked_at: 1,
                failures: 1,
                next_at: i64::MAX,
            };
            assert!(db.claim_tv_dns(&id, 7, 0).await.unwrap());
            for (checked, published, state) in [
                (probe(&away, false), None, TvAddressState::Checking),
                (probe(&home, false), None, TvAddressState::Unreachable),
                (probe(&home, true), None, TvAddressState::Checking),
                (probe(&home, true), Some(&away), TvAddressState::Checking),
                (probe(&home, true), Some(&home), TvAddressState::Published),
            ] {
                assert!(db.set_tv_probe(&id, 7, &checked).await.unwrap());
                let published = published.map(String::as_str);
                assert!(db.set_tv_applied_ip(&id, 7, published).await.unwrap());
                assert_eq!(sync(client, &mut sim, &home).await.address.state, state);
            }

            let answer = sync(client, &mut sim, &away).await;
            assert_eq!(answer.address.observed_ip.as_ref(), Some(&away));
            assert_eq!(answer.address.state, TvAddressState::Checking);
            let server = stored(db, &sim).await;
            assert_eq!(server.desired_ip.as_ref(), Some(&away));
            assert_eq!(server.notices.len(), 1);
            assert_eq!(server.notices[0].kind, TvNoticeKind::NetworkChanged);
        }

        harness
            .wait_for_event(&format!("{}!", owner.id), |event| {
                matches!(
                    event,
                    EventV1::TvUpdate {
                        kind: v0::TvUpdateKind::Servers,
                        server_id: Some(server),
                    } if *server == id
                )
            })
            .await;
    }

    /// Fails if: a busy high port is not replaced, is replaced again within
    /// the hour, or while it is the open one.
    #[test]
    fn a_busy_high_port_is_replaced() {
        rt().block_on(a_busy_high_port_is_replaced_case())
    }

    async fn a_busy_high_port_is_replaced_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);
        let ip = new_ip();
        let sim = linked(db, &owner).await;
        let id = sim.server_id().unwrap();

        let mut body = sim.check_in();
        let port_after = |body: v0::DataTvCheckIn| {
            let (sim, ip) = (&sim, &ip);
            async move {
                let answer: TvCheckInResponse = check_in_with(client, sim, &body, ip).await.ok();
                let port = stored(db, sim).await.high_port;
                assert_eq!(answer.address.ports, [443, 8443, port]);
                port
            }
        };

        assert_eq!(port_after(body.clone()).await, 23456);
        body.high_port_busy = true;
        body.port = Some(23456);
        assert_eq!(port_after(body.clone()).await, 23456);

        body.port = Some(443);
        let second = port_after(body.clone()).await;
        assert_ne!(second, 23456);
        assert!((20_000..=59_999).contains(&second));
        assert_eq!(port_after(body.clone()).await, second);

        // An hour later
        let long_ago = now_ms() - HOUR_MS;
        for (at, changes) in [(long_ago + 60_000, false), (long_ago - 1, true)] {
            let mut server = stored(db, &sim).await;
            server.high_port_changed_at = Some(at);
            db.delete_tv_server(id).await.unwrap();
            assert!(db.insert_tv_server(&server).await.unwrap());
            assert_eq!(port_after(body.clone()).await != second, changes);
        }
    }

    /// Fails if: a certificate can be had for a key the owner did not accept,
    /// repeating a request changes anything, or the chain is sent when it need
    /// not be or is left out when it must not.
    #[test]
    fn certificates_are_for_accepted_keys() {
        rt().block_on(certificates_are_for_accepted_keys_case())
    }

    async fn certificates_are_for_accepted_keys_case() {
        tv_on().await;
        let mut harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let id;
        {
            let (db, client) = (&harness.db, &harness.client);
            let ip = new_ip();
            let mut sim = linked(db, &owner).await;
            id = sim.server_id().unwrap().to_string();
            let host = format!("{}.sloga.tv", stored(db, &sim).await.label);
            let row = || async { db.fetch_tv_certificate(&id).await.unwrap() };

            // Before the first check-in
            let first = sim.certificate_request_for(&[&host]);
            certificate(client, &sim, &first)
                .await
                .refused(Status::BadRequest, "InvalidOperation");
            assert_eq!(sync(client, &mut sim, &ip).await.certificate, None);

            // Not a request for exactly this name
            for bad in [
                sim.certificate_request_for(&["other.sloga.tv"]),
                sim.certificate_request_for(&[&host, "other.sloga.tv"]),
                v0::DataTvCertificate {
                    csr: "MARKER".to_string(),
                },
                v0::DataTvCertificate {
                    csr: "MARKER?".to_string(),
                },
            ] {
                let answer = certificate(client, &sim, &bad).await;
                answer.refused(Status::BadRequest, "FailedValidation");
                assert_eq!(answer.json()["error"], "csr");
                assert!(!answer.text.contains("MARKER"));
            }
            // A key that is not the one the owner linked
            let mut thief = SimHome::new();
            thief.confirm(&id, "secret");
            certificate(client, &sim, &thief.certificate_request_for(&[&host]))
                .await
                .refused(Status::BadRequest, "InvalidOperation");
            assert_eq!(row().await, None);

            // The first one, and again, also with another signature
            let answer: v0::TvHomeCertificate = certificate(client, &sim, &first).await.ok();
            assert_eq!(answer.state, TvCertificateState::Queued);
            assert_eq!((answer.serial, answer.chain), (None, None));
            let queued = row().await.unwrap();
            assert_eq!(queued.csr, first.csr);
            assert_eq!(queued.host, host);
            assert_eq!(queued.key_fingerprint, sim.fingerprint());
            let again = sim.certificate_request();
            assert_ne!(again.csr, first.csr);
            certificate(client, &sim, &again).await.ok::<Value>();
            assert_eq!(row().await.as_ref(), Some(&queued));

            // Issued: asking again orders nothing and brings the chain
            assert!(db.claim_tv_certificate(&id, 7, 0).await.unwrap());
            let issued = TvCertificate {
                state: TvCertState::Issued,
                chain_pem: Some("chain".to_string()),
                serial: Some("01ab".to_string()),
                not_after: Some(9),
                issued_at: Some(8),
                counted_at: Some(8),
                ..queued.clone()
            };
            assert!(db
                .finish_tv_certificate(7, &queued.key_fingerprint, &issued)
                .await
                .unwrap());
            let before = row().await;
            let answer: v0::TvHomeCertificate = certificate(client, &sim, &again).await.ok();
            assert_eq!(answer.state, TvCertificateState::Issued);
            assert_eq!(answer.chain.as_deref(), Some("chain"));
            assert_eq!(row().await, before);

            // In the check-in, only when it is another one
            for (serial, chain) in [
                (None, Some("chain")),
                (Some("other"), Some("chain")),
                (Some("01ab"), None),
            ] {
                let mut body = sim.check_in();
                body.certificate_serial = serial.map(str::to_string);
                let answer: TvCheckInResponse = check_in_with(client, &sim, &body, &ip).await.ok();
                let sent = answer.certificate.unwrap();
                assert_eq!(sent.serial.as_deref(), Some("01ab"));
                assert_eq!(sent.not_after, Some(9));
                assert_eq!(sent.chain.as_deref(), chain);
            }

            // A new key waits for the owner, and the old certificate stays
            sim.new_key();
            let new = sim.certificate_request_for(&[&host]);
            assert!(stored(db, &sim).await.notices.is_empty());
            for body in [&new, &sim.certificate_request_for(&[&host])] {
                let answer: v0::TvHomeCertificate = certificate(client, &sim, body).await.ok();
                assert_eq!(answer.state, TvCertificateState::WaitingOwner);
                let waiting = row().await.unwrap();
                assert_eq!(waiting.state, TvCertState::WaitingOwner);
                assert_eq!(waiting.key_fingerprint, queued.key_fingerprint);
                assert_eq!(waiting.csr, queued.csr);
                assert_eq!(waiting.chain_pem.as_deref(), Some("chain"));
                assert_eq!(waiting.pending_csr.as_ref(), Some(&new.csr));
                assert_eq!(waiting.pending_key, Some(sim.public_key()));
                assert_eq!(waiting.pending_fingerprint, Some(sim.fingerprint()));
            }
            let server = stored(db, &sim).await;
            assert_eq!(server.notices.len(), 1);
            assert_eq!(server.notices[0].kind, TvNoticeKind::NewKeyWaiting);
            assert_ne!(server.key_fingerprint, sim.fingerprint());
        }

        harness
            .wait_for_event(&format!("{}!", owner.id), |event| {
                matches!(
                    event,
                    EventV1::TvUpdate {
                        kind: v0::TvUpdateKind::Servers,
                        server_id: Some(server),
                    } if *server == id
                )
            })
            .await;
    }

    /// Fails if: outdated software loses more than its public address, or is
    /// not told.
    #[test]
    fn outdated_software_loses_only_its_address() {
        rt().block_on(outdated_software_loses_only_its_address_case())
    }

    async fn outdated_software_loses_only_its_address_case() {
        tv_on_with(|tv| {
            tv.min_helper_version = "1.10.0".to_string();
            tv.dns_api_token = "token".to_string();
            tv.dns_zone_id = "zone".to_string();
        })
        .await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (_, _, friend) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);
        let ip = new_ip();
        let mut sim = linked(db, &owner).await;
        let id = sim.server_id().unwrap().to_string();
        share(db, &sim, &friend).await;
        let open = request(&sim, TvRequestKind::ListLibraries, &owner.id, &id);
        db.insert_tv_request(&open).await.unwrap();

        sim.helper_version = "1.9.9".to_string();
        let answer = sync(client, &mut sim, &ip).await;
        assert!(answer.update_required);
        assert_eq!(answer.min_version.as_deref(), Some("1.10.0"));
        assert_eq!(answer.address.state, TvAddressState::None);
        assert!(answer.serve);
        assert_eq!(answer.viewers.len(), 2);
        assert_eq!(answer.requests.len(), 1);
        certificate(client, &sim, &sim.certificate_request())
            .await
            .ok::<Value>();

        sim.helper_version = "1.10".to_string();
        let answer = sync(client, &mut sim, &ip).await;
        assert!(!answer.update_required);
        assert_eq!(answer.address.state, TvAddressState::Checking);
        assert!(answer.certificate.is_some());
    }

    /// Fails if: a field from a newer server is refused, a wrong value is
    /// taken or repeated in the answer, a refused check-in is recorded, or
    /// the problem a server reports is not stored and cleared.
    #[test]
    fn check_ins_are_read_with_care() {
        rt().block_on(check_ins_are_read_with_care_case())
    }

    async fn check_ins_are_read_with_care_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);
        let sim = linked(db, &owner).await;
        let ip = new_ip();
        let good = serde_json::to_value(sim.check_in()).unwrap();
        let with = |field: &str, value: Value| {
            let mut body = good.clone();
            body[field] = value;
            body
        };

        for (field, value) in [
            ("devices", json!(["MARKER!"])),
            ("devices", json!(vec!["MARKER"; 1001])),
            ("results", json!([{ "id": "MARKER!", "outcome": "failed" }])),
            (
                "results",
                json!(vec![json!({ "id": "MARKER", "outcome": "failed" }); 51]),
            ),
            ("applied_version", json!(9_007_199_254_740_000i64)),
            ("applied_version", json!(-1)),
            ("helper_version", json!("MARKER\n")),
            ("port", json!(0)),
        ] {
            let answer = check_in_with(client, &sim, &with(field, value), &ip).await;
            answer.refused(Status::BadRequest, "FailedValidation");
            assert_eq!(answer.json()["error"], field);
            assert!(!answer.text.contains("MARKER"));
        }
        for body in [
            with("problem", json!("MARKER")),
            with("results", json!([{ "id": "a", "outcome": "MARKER" }])),
        ] {
            let answer = check_in_with(client, &sim, &body, &ip).await;
            assert_eq!(answer.status, Status::UnprocessableEntity);
            assert!(!answer.text.contains("MARKER"));
        }
        assert_eq!(stored(db, &sim).await.last_seen, None);

        // Nothing but the credential of a home server gets in
        for request in [
            client.post("/tv/home/checkin"),
            client
                .post("/tv/home/checkin")
                .header(Header::new("x-tv-home-token", "MARKER")),
            client.post("/tv/home/checkin").header(Header::new(
                "x-tv-device-token",
                sim.credential().unwrap().to_string(),
            )),
        ] {
            let request = request.header(ContentType::JSON).body(good.to_string());
            send(request, &ip).await.unauthorized();
        }

        let mut newer = with("later", json!({ "field": [1, 2] }));
        newer["problem"] = json!("media_server_down");
        newer["waiting"] = json!(1);
        let answer: TvCheckInResponse = check_in_with(client, &sim, &newer, &ip).await.ok();
        assert_eq!(answer.next_check_in_ms, 3_000);
        let server = stored(db, &sim).await;
        assert_eq!(server.problem, Some(TvHomeProblem::MediaServerDown));
        assert_eq!(server.version, "1.0.0");

        check_in_with(client, &sim, &good, &ip).await.ok::<Value>();
        assert_eq!(stored(db, &sim).await.problem, None);
    }

    /// Fails if: a share that cannot be read turns into a list without that
    /// person, or keeps an unlinked server from cleaning up.
    ///
    /// Only MongoDB can hold such a row.
    #[test]
    fn a_failure_never_becomes_a_shorter_list() {
        rt().block_on(a_failure_never_becomes_a_shorter_list_case())
    }

    async fn a_failure_never_becomes_a_shorter_list_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (_, _, owner) = harness.new_user().await;
        let (_, _, friend) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);
        let Database::MongoDb(mongo) = db else {
            return;
        };
        let ip = new_ip();
        let mut sim = linked(db, &owner).await;
        let id = sim.server_id().unwrap().to_string();
        share(db, &sim, &friend).await;
        let first = sync(client, &mut sim, &ip).await;
        assert_eq!(first.viewers.len(), 2);

        mongo
            .col::<revolt_database::mongodb::bson::Document>("tv_shares")
            .insert_one(revolt_database::mongodb::bson::doc! {
                "_id": { "server": &id, "user": "someone" },
                "state": "accepted",
            })
            .await
            .unwrap();
        let answer = check_in_with(client, &sim, &sim.check_in(), &ip).await;
        assert_eq!(answer.status, Status::InternalServerError);
        assert_eq!(stored(db, &sim).await.desired_version, first.version);

        tv_unlink_server(db, &id).await.unwrap();
        assert_eq!(
            sync(client, &mut sim, &ip).await.state,
            TvHomeState::Deleting
        );
        sync(client, &mut sim, &ip).await;
        assert!(db.fetch_tv_server(&id).await.is_err());
    }
}
