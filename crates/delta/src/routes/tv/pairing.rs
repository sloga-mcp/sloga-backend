//! Linking a TV or a home server to an account with a short code.
//!
//! The device asks for a code and shows it, someone signed in to Sloga types
//! it in the app and approves, and the device finds out by polling with a
//! secret only it knows. A home server then waits for a click at the computer
//! before it is linked, so a guessed code cannot take one over.
use std::convert::TryFrom;

use revolt_config::FeaturesTv;
use revolt_database::{
    now_ms, tv_unlink_server, util::name_filter::contains_blocked_slur, Database, Session,
    TvDevice, TvDeviceKind, TvPairing, TvPairingKind, TvPairingState, TvServer, TvServerState,
    User,
};
use revolt_models::v0;
use revolt_result::{create_error, ErrorType, Result};
use revolt_tv::{
    address, codes, keys,
    limits::limits_for,
    standing::{standing_of, TvStanding},
};
use rocket::{serde::json::Json, State};
use rocket_empty::EmptyResponse;
use ulid::Ulid;

use crate::util::tv::{
    checked, count_new_pairing, gate, gate_open, may_try_code, notify_user, right_code, wrong_code,
    TvBody, TvCaller,
};

const MINUTE_MS: i64 = 60 * 1000;
/// How long the code of a TV works
const TV_CODE_LIFE_MS: i64 = 10 * MINUTE_MS;
/// How long the code of a home server works
const SERVER_CODE_LIFE_MS: i64 = 15 * MINUTE_MS;
/// Most TV codes alive at once. There are a million of them, so with many
/// more a guess would be worth trying.
const MAX_LIVE_TV_CODES: u64 = 5000;
/// How often to try another code when one is in use
const CODE_ATTEMPTS: usize = 10;
/// How often to try another host name when one is in use
const LABEL_ATTEMPTS: usize = 5;
/// Longest name of a home server, in characters
const SERVER_NAME_LENGTH: usize = 32;

/// # Start Pairing
///
/// For a TV or a home server that is not linked yet: get a code to show and a
/// secret to poll with. Needs no login.
#[openapi(tag = "Sloga TV")]
#[post("/pair", data = "<data>")]
pub async fn create_pairing(
    db: &State<Database>,
    caller: TvCaller,
    data: TvBody<v0::DataTvCreatePairing>,
) -> Result<Json<v0::TvPairingCreated>> {
    let cfg = gate_open().await?;
    let TvBody(data) = data;
    checked(&data)?;

    let (kind, life, public_key) = match data.kind {
        v0::TvPairingKind::Tv => (TvPairingKind::Tv, TV_CODE_LIFE_MS, None),
        v0::TvPairingKind::Server => {
            let key = data
                .public_key
                .filter(|key| keys::parse_public_key(key).is_some())
                .ok_or_else(|| {
                    create_error!(FailedValidation {
                        error: "public_key".to_string()
                    })
                })?;
            (TvPairingKind::Server, SERVER_CODE_LIFE_MS, Some(key))
        }
    };

    let ip_hash = caller.ip_hash(&cfg);
    count_new_pairing(&ip_hash).await?;

    let now = now_ms();
    if kind == TvPairingKind::Tv
        && db.count_live_tv_pairings(TvPairingKind::Tv, now).await? >= MAX_LIVE_TV_CODES
    {
        return Err(create_error!(TvFull));
    }

    let secret = codes::new_secret(codes::POLL_SECRET_PREFIX);
    for _ in 0..CODE_ATTEMPTS {
        let code = match kind {
            TvPairingKind::Tv => codes::new_tv_code(),
            TvPairingKind::Server => codes::new_server_code(),
        };
        let pairing = TvPairing {
            id: Ulid::new().to_string(),
            kind,
            state: TvPairingState::Waiting,
            code_hash: codes::code_hash(&cfg.code_key, &kind, &code),
            poll_secret_hash: codes::secret_hash(&secret),
            // CLIENT-CLAIMED: shown to the person who approves, and trusted
            // for nothing
            device_name: data.device_name.trim().to_string(),
            country: caller.country.clone(),
            ip_hash: ip_hash.clone(),
            public_key: public_key.clone(),
            name: None,
            approved_by: None,
            approved_session: None,
            created_at: now,
            expires_at: now + life,
        };
        if db.insert_tv_pairing(&pairing).await? {
            return Ok(Json(v0::TvPairingCreated {
                id: pairing.id,
                code: codes::display_code(&code),
                secret,
                expires_in: life / 1000,
            }));
        }
    }

    Err(create_error!(InternalError))
}

/// # Poll Pairing
///
/// Ask whether the code was approved. A TV gets its credential here, a single
/// time; a home server gets the name of the account and has to confirm.
#[openapi(tag = "Sloga TV")]
#[post("/pair/<id>/poll", data = "<data>")]
pub async fn poll_pairing(
    db: &State<Database>,
    id: String,
    data: TvBody<v0::DataTvPairingPoll>,
) -> Result<Json<v0::TvPairingStatus>> {
    let cfg = gate_open().await?;
    let TvBody(data) = data;
    checked(&data)?;

    let now = now_ms();
    let secret_hash = codes::secret_hash(&data.secret);
    let pairing = db
        .fetch_tv_pairing(&id, now)
        .await?
        .filter(|pairing| pairing.poll_secret_hash == secret_hash)
        .ok_or_else(|| create_error!(NotFound))?;

    match pairing.state {
        TvPairingState::Waiting => return Ok(status(v0::TvPairingState::Waiting)),
        TvPairingState::Denied => return Ok(status(v0::TvPairingState::Denied)),
        TvPairingState::Approved => {}
    }

    if pairing.kind == TvPairingKind::Server {
        return Ok(match approver(db, &cfg, &pairing).await? {
            Some(user) => Json(v0::TvPairingStatus {
                state: v0::TvPairingState::Approved,
                username: Some(user.username),
                device_id: None,
                credential: None,
            }),
            None => status(v0::TvPairingState::Denied),
        });
    }

    let Some(user) = approver(db, &cfg, &pairing).await? else {
        return Ok(status(v0::TvPairingState::Denied));
    };
    let (device, credential) = insert_tv(db, pairing, &user, now).await?;
    finish_tv(db, &id, &secret_hash, now, user, device, credential).await
}

/// # Confirm Pairing
///
/// For a home server, once someone at the computer has agreed to link it to
/// the account the poll named. A repeated call gets the same answer.
#[openapi(tag = "Sloga TV")]
#[post("/pair/<id>/confirm", data = "<data>")]
pub async fn confirm_pairing(
    db: &State<Database>,
    id: String,
    data: TvBody<v0::DataTvPairingConfirm>,
) -> Result<Json<v0::TvHomeLinked>> {
    let cfg = gate_open().await?;
    let TvBody(data) = data;
    checked(&data)?;

    let now = now_ms();
    let secret_hash = codes::secret_hash(&data.secret);
    let Some(pairing) = db.fetch_tv_pairing(&id, now).await? else {
        // Finished before, if the server is there with this very credential
        return if linked(db, &id, &data.credential_hash).await? {
            Ok(Json(v0::TvHomeLinked { server_id: id }))
        } else {
            Err(create_error!(NotFound))
        };
    };

    let public_key = pairing
        .public_key
        .as_deref()
        .filter(|_| {
            pairing.kind == TvPairingKind::Server
                && pairing.poll_secret_hash == secret_hash
                && pairing.state == TvPairingState::Approved
        })
        .ok_or_else(|| create_error!(NotFound))?;
    let fingerprint = keys::fingerprint(public_key).ok_or_else(|| create_error!(InternalError))?;
    let message = keys::link_message(&pairing.id, &fingerprint, &data.credential_hash);
    if !keys::verify(public_key, &message, &data.signature) {
        return Err(create_error!(NotFound));
    }

    if !linked(db, &id, &data.credential_hash).await? {
        let owner = approver(db, &cfg, &pairing)
            .await?
            .ok_or_else(|| create_error!(NotFound))?;
        if db.count_tv_servers().await? >= cfg.max_servers {
            return Err(create_error!(TvFull));
        }

        let server = TvServer {
            id: pairing.id.clone(),
            owner_id: owner.id,
            name: pairing
                .name
                .clone()
                .unwrap_or_else(|| shortened(&pairing.device_name)),
            label: String::new(),
            credential_hash: data.credential_hash,
            public_key: public_key.to_string(),
            key_fingerprint: fingerprint,
            state: TvServerState::Pending,
            desired_version: 0,
            desired_digest: String::new(),
            acked_version: 0,
            high_port: address::new_high_port(),
            port: None,
            version: String::new(),
            created_at: now,
            last_seen: None,
            desired_ip: None,
            applied_ip: None,
            probe: None,
            dns_claimed_at: None,
            notices: vec![],
            problem: None,
            high_port_changed_at: None,
        };
        link(db, server).await?;
    }

    finish_server(db, &cfg, &pairing, now).await
}

/// # Look Up Pairing Code
///
/// What a code belongs to, to show before it is approved.
#[openapi(tag = "Sloga TV")]
#[post("/pair/lookup", data = "<data>")]
pub async fn lookup_pairing(
    db: &State<Database>,
    user: User,
    caller: TvCaller,
    data: TvBody<v0::DataTvPairingCode>,
) -> Result<Json<v0::TvPairingInfo>> {
    let cfg = gate(&user).await?;
    let TvBody(data) = data;
    let ip_hash = caller.ip_hash(&cfg);
    let pairing = find(db, &cfg, &user, &ip_hash, &data.code, now_ms()).await?;

    Ok(Json(v0::TvPairingInfo {
        kind: match pairing.kind {
            TvPairingKind::Server => v0::TvPairingKind::Server,
            TvPairingKind::Tv => v0::TvPairingKind::Tv,
        },
        device_name: pairing.device_name,
        country: pairing.country,
        same_network: pairing.ip_hash == ip_hash,
        expires_at: pairing.expires_at,
    }))
}

/// # Approve Pairing
///
/// Link the TV or home server that shows this code to the caller's account.
/// If the caller signs out before the device has finished, nothing is linked.
#[openapi(tag = "Sloga TV")]
#[post("/pair/approve", data = "<data>")]
pub async fn approve_pairing(
    db: &State<Database>,
    user: User,
    session: Option<Session>,
    caller: TvCaller,
    data: TvBody<v0::DataTvPairingApprove>,
) -> Result<EmptyResponse> {
    let cfg = gate(&user).await?;
    let session = session.ok_or_else(|| create_error!(InvalidSession))?;
    let TvBody(data) = data;
    let ip_hash = caller.ip_hash(&cfg);
    let now = now_ms();
    let pairing = find(db, &cfg, &user, &ip_hash, &data.code, now).await?;

    // Not before the code, because a malformed one is counted like any other
    // wrong one. A code that was found is well formed, so this can only refuse
    // the name, and the code goes on working.
    checked(&data)?;
    let name = match (&data.name, pairing.kind) {
        (Some(name), _) => name.trim().to_string(),
        (None, TvPairingKind::Tv) => pairing.device_name.clone(),
        (None, TvPairingKind::Server) => shortened(&pairing.device_name),
    };
    if contains_blocked_slur(&name) {
        return Err(create_error!(DisallowedName));
    }

    if pairing.kind == TvPairingKind::Server {
        if let Some(max) = limits_for(&user).servers {
            let owned = db.fetch_tv_server_ids_by_owner(&user.id).await?;
            room_for_server(max, owned.len())?;
        }
    }

    decide(db, &user, &pairing, now, Some((&session.id, &name))).await
}

/// # Deny Pairing
///
/// Turn down the TV or home server that shows this code.
#[openapi(tag = "Sloga TV")]
#[post("/pair/deny", data = "<data>")]
pub async fn deny_pairing(
    db: &State<Database>,
    user: User,
    caller: TvCaller,
    data: TvBody<v0::DataTvPairingCode>,
) -> Result<EmptyResponse> {
    let cfg = gate(&user).await?;
    let TvBody(data) = data;
    let ip_hash = caller.ip_hash(&cfg);
    let now = now_ms();
    let pairing = find(db, &cfg, &user, &ip_hash, &data.code, now).await?;

    decide(db, &user, &pairing, now, None).await
}

/// The pairing that waits for a decision on this code
///
/// The attempt counters come first. Whatever is wrong with a code, it is
/// counted and refused in the same way. A code that is found does not count.
async fn find(
    db: &Database,
    cfg: &FeaturesTv,
    user: &User,
    ip_hash: &str,
    code: &str,
    now: i64,
) -> Result<TvPairing> {
    may_try_code(&user.id, ip_hash).await?;

    if let Some((kind, code)) = codes::normalise_code(code) {
        let code_hash = codes::code_hash(&cfg.code_key, &kind, &code);
        if let Some(pairing) = db.fetch_tv_pairing_by_code(&code_hash, now).await? {
            right_code(&user.id, ip_hash).await?;
            return Ok(pairing);
        }
    }

    wrong_code(&user.id, ip_hash).await?;
    Err(create_error!(TvCodeInvalid))
}

/// Approve a pairing with this session and under this name, or deny it with
/// `None`
///
/// Someone else may have decided since it was looked up. The code is used
/// then, and refused as such. It was right, so it does not count.
async fn decide(
    db: &Database,
    user: &User,
    pairing: &TvPairing,
    now: i64,
    approval: Option<(&str, &str)>,
) -> Result<EmptyResponse> {
    let approved_by = approval.map(|(session_id, _)| (user.id.as_str(), session_id));
    let name = approval.map(|(_, name)| name);
    let decided = db
        .decide_tv_pairing(&pairing.code_hash, now, approved_by, name)
        .await?;
    if decided.is_none() {
        return Err(create_error!(TvCodeInvalid));
    }

    Ok(EmptyResponse)
}

/// Whether an account that owns this many servers may link one more
fn room_for_server(max: i64, owned: usize) -> Result<()> {
    if owned >= usize::try_from(max).unwrap_or(0) {
        return Err(create_error!(TvFull));
    }
    Ok(())
}

/// Store the device of an approved TV. Its credential is handed out only by
/// `finish_tv`.
async fn insert_tv(
    db: &Database,
    pairing: TvPairing,
    user: &User,
    now: i64,
) -> Result<(TvDevice, String)> {
    let credential = codes::new_secret(codes::DEVICE_SECRET_PREFIX);
    let device = TvDevice {
        id: Ulid::new().to_string(),
        user_id: user.id.clone(),
        kind: TvDeviceKind::Tv,
        credential_hash: Some(codes::secret_hash(&credential)),
        session_id: None,
        name: pairing.name.unwrap_or(pairing.device_name),
        created_at: now,
        last_seen: now,
    };
    if !db.insert_tv_device(&device).await? {
        return Err(create_error!(InternalError));
    }

    Ok((device, credential))
}

/// Take the pairing and hand the credential out
///
/// Of several polls one gets the pairing. Signing out deletes the session
/// first, then the pairings, then the devices. A TV that finishes at that
/// moment is either deleted there, or finds its pairing or the session gone
/// and is deleted here.
async fn finish_tv(
    db: &Database,
    id: &str,
    secret_hash: &str,
    now: i64,
    user: User,
    device: TvDevice,
    credential: String,
) -> Result<Json<v0::TvPairingStatus>> {
    let stands = match db.claim_tv_pairing(id, secret_hash, now).await {
        Ok(Some(pairing)) => approval_stands(db, &pairing).await,
        Ok(None) => Err(create_error!(NotFound)),
        Err(error) => Err(error),
    };
    if !matches!(stands, Ok(true)) {
        db.delete_tv_device(&device.id, &device.user_id).await?;
        stands?;
        return Ok(status(v0::TvPairingState::Denied));
    }
    notify_user(&device.user_id, v0::TvUpdateKind::Devices, None).await;

    Ok(Json(v0::TvPairingStatus {
        state: v0::TvPairingState::Approved,
        username: Some(user.username),
        device_id: Some(device.id),
        credential: Some(credential),
    }))
}

/// Check the approval of a server once more, now that the server is stored,
/// and remove the pairing
///
/// The pairing goes last: as long as it is there, a confirm that broke off is
/// repeated with this check. That it is gone already only means that another
/// confirm was faster.
async fn finish_server(
    db: &Database,
    cfg: &FeaturesTv,
    pairing: &TvPairing,
    now: i64,
) -> Result<Json<v0::TvHomeLinked>> {
    if approver(db, cfg, pairing).await?.is_none() {
        tv_unlink_server(db, &pairing.id).await?;
        return Err(create_error!(NotFound));
    }
    db.claim_tv_pairing(&pairing.id, &pairing.poll_secret_hash, now)
        .await?;
    if let Some(owner_id) = &pairing.approved_by {
        notify_user(owner_id, v0::TvUpdateKind::Servers, Some(&pairing.id)).await;
    }

    Ok(Json(v0::TvHomeLinked {
        server_id: pairing.id.clone(),
    }))
}

/// Whether the session that approved a pairing still exists. An approval
/// lives only as long as its session.
async fn approval_stands(db: &Database, pairing: &TvPairing) -> Result<bool> {
    match (&pairing.approved_by, &pairing.approved_session) {
        (Some(user_id), Some(session_id)) => {
            session_exists(db.fetch_session(session_id).await, user_id)
        }
        _ => Ok(false),
    }
}

/// What reading a session of this user says about it. Only a session that was
/// not found is gone; a read that failed stays an error.
fn session_exists(read: Result<Session>, user_id: &str) -> Result<bool> {
    match read {
        Ok(session) => Ok(session.user_id == user_id),
        Err(error) if matches!(error.error_type, ErrorType::UnknownUser) => Ok(false),
        Err(error) => Err(error),
    }
}

/// The account that approved a pairing, if the approval still stands and the
/// account may still use Sloga TV
async fn approver(db: &Database, cfg: &FeaturesTv, pairing: &TvPairing) -> Result<Option<User>> {
    if !approval_stands(db, pairing).await? {
        return Ok(None);
    }
    let Some(user_id) = &pairing.approved_by else {
        return Ok(None);
    };
    let user = match db.fetch_user(user_id).await {
        Ok(user) => user,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => return Ok(None),
        Err(error) => return Err(error),
    };

    let good = cfg.allows(&user.id) && standing_of(db, &user).await? == TvStanding::Ok;
    Ok(good.then_some(user))
}

/// Whether this pairing already became a server with this credential.
/// `NotFound` if it became one with another credential.
async fn linked(db: &Database, id: &str, credential_hash: &str) -> Result<bool> {
    match db.fetch_tv_server(id).await {
        Ok(server) if server.credential_hash == credential_hash => Ok(true),
        Ok(_) => Err(create_error!(NotFound)),
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Store a new server under a host name nobody else has
async fn link(db: &Database, mut server: TvServer) -> Result<()> {
    for _ in 0..LABEL_ATTEMPTS {
        server.label = codes::new_label();
        if db.insert_tv_server(&server).await? {
            return Ok(());
        }

        // The same call, a moment earlier
        if linked(db, &server.id, &server.credential_hash).await? {
            return Ok(());
        }
        // Another server signs in with this credential
        if db
            .fetch_tv_server_by_credential(&server.credential_hash)
            .await?
            .is_some()
        {
            return Err(create_error!(NotFound));
        }
    }

    Err(create_error!(InternalError))
}

/// The name of a device, cut to what a home server may be called
fn shortened(name: &str) -> String {
    let name: String = name.trim().chars().take(SERVER_NAME_LENGTH).collect();
    name.trim_end().to_string()
}

/// A status with nothing but the state
fn status(state: v0::TvPairingState) -> Json<v0::TvPairingStatus> {
    Json(v0::TvPairingStatus {
        state,
        username: None,
        device_id: None,
        credential: None,
    })
}

/// What the tests of this folder's pairing and home server routes share
#[cfg(test)]
pub(super) mod testing {
    use std::sync::atomic::{AtomicU32, Ordering};

    use revolt_config::FeaturesTv;
    use revolt_database::Session;
    use revolt_tv::codes::{new_secret, secret_hash};
    use rocket::{
        http::{ContentType, Header, Status},
        local::asynchronous::{Client, LocalRequest},
    };
    use serde::{de::DeserializeOwned, Serialize};
    use serde_json::Value;

    /// Sloga TV on for everyone, then `extra`. Call it before
    /// `TestHarness::new()`, and once per test.
    ///
    /// The key is new for every test, and with it every counter in Redis that
    /// belongs to an address.
    pub async fn tv_on_with(extra: impl FnOnce(&mut FeaturesTv)) {
        revolt_config::overwrite_config(|settings| {
            let tv = &mut settings.features.tv;
            tv.enabled = true;
            tv.allowed_users = vec!["*".to_string()];
            tv.code_key = secret_hash(&new_secret(""));
            extra(tv);
        })
        .await;
    }

    pub async fn tv_on() {
        tv_on_with(|_| {}).await
    }

    /// A public address no other request of this test came from
    pub fn new_ip() -> String {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        format!("9.8.{}.{}", n / 250, n % 250 + 1)
    }

    pub struct Answer {
        pub status: Status,
        pub text: String,
    }

    impl Answer {
        pub fn json(&self) -> Value {
            serde_json::from_str(&self.text).unwrap_or(Value::Null)
        }

        /// The body of a 200
        #[track_caller]
        pub fn ok<T: DeserializeOwned>(&self) -> T {
            assert_eq!(self.status, Status::Ok, "{}", self.text);
            serde_json::from_str(&self.text).unwrap()
        }

        #[track_caller]
        pub fn done(&self) {
            assert_eq!(self.status, Status::NoContent, "{}", self.text);
        }

        /// A 401, which carries no error of ours in its body
        #[track_caller]
        pub fn unauthorized(&self) {
            assert_eq!(self.status, Status::Unauthorized, "{}", self.text);
        }

        #[track_caller]
        pub fn refused(&self, status: Status, kind: &str) {
            assert_eq!(self.status, status, "{}", self.text);
            assert_eq!(self.json()["type"], kind, "{}", self.text);
        }
    }

    /// Send a request as if it came from this address
    pub async fn send(request: LocalRequest<'_>, ip: &str) -> Answer {
        let response = request
            .header(Header::new("X-Forwarded-For", ip.to_string()))
            .dispatch()
            .await;
        Answer {
            status: response.status(),
            text: response.into_string().await.unwrap_or_default(),
        }
    }

    /// POST a body without any login
    pub async fn post(client: &Client, path: &str, body: &impl Serialize, ip: &str) -> Answer {
        let request = client
            .post(path.to_string())
            .header(ContentType::JSON)
            .body(serde_json::to_string(body).unwrap());
        send(request, ip).await
    }

    /// POST a body as someone signed in to Sloga
    pub async fn post_as(
        client: &Client,
        session: &Session,
        path: &str,
        body: &impl Serialize,
        ip: &str,
    ) -> Answer {
        let request = client
            .post(path.to_string())
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", session.token.clone()))
            .body(serde_json::to_string(body).unwrap());
        send(request, ip).await
    }
}

#[cfg(test)]
mod tests {
    use futures::future::{join, join_all};
    use revolt_config::config;
    use revolt_database::Account;
    use revolt_tv::sim::SimHome;
    use rocket::http::Status;
    use rocket::local::asynchronous::Client;

    use super::testing::{new_ip, post, post_as, tv_on, tv_on_with, Answer};
    use super::*;
    use crate::util::test::{rt, TestHarness};

    fn a_tv(name: &str) -> v0::DataTvCreatePairing {
        v0::DataTvCreatePairing {
            kind: v0::TvPairingKind::Tv,
            device_name: name.to_string(),
            public_key: None,
        }
    }

    async fn start(client: &Client, body: &v0::DataTvCreatePairing) -> v0::TvPairingCreated {
        post(client, "/tv/pair", body, &new_ip()).await.ok()
    }

    async fn poll(client: &Client, id: &str, secret: &str) -> Answer {
        let body = json!({ "secret": secret });
        post(client, &format!("/tv/pair/{id}/poll"), &body, &new_ip()).await
    }

    async fn confirm(client: &Client, id: &str, body: &v0::DataTvPairingConfirm) -> Answer {
        post(client, &format!("/tv/pair/{id}/confirm"), body, &new_ip()).await
    }

    /// `lookup`, `approve` or `deny` a code
    async fn use_code(client: &Client, who: &Session, what: &str, code: &str) -> Answer {
        let body = json!({ "code": code });
        post_as(client, who, &format!("/tv/pair/{what}"), &body, &new_ip()).await
    }

    async fn code_hash_of(code: &str) -> String {
        let (kind, code) = codes::normalise_code(code).unwrap();
        codes::code_hash(&config().await.features.tv.code_key, &kind, &code)
    }

    /// A stored pairing of a TV that shows `code`
    async fn stored_tv(id: &str, code: &str, expires_at: i64) -> TvPairing {
        TvPairing {
            id: id.to_string(),
            kind: TvPairingKind::Tv,
            state: TvPairingState::Waiting,
            code_hash: code_hash_of(code).await,
            poll_secret_hash: codes::secret_hash("poll"),
            device_name: "Shield".to_string(),
            country: None,
            ip_hash: "ip".to_string(),
            public_key: None,
            name: None,
            approved_by: None,
            approved_session: None,
            created_at: expires_at - TV_CODE_LIFE_MS,
            expires_at,
        }
    }

    /// The same, approved with this session
    async fn approved_by(id: &str, code: &str, session: &Session) -> TvPairing {
        TvPairing {
            state: TvPairingState::Approved,
            approved_by: Some(session.user_id.clone()),
            approved_session: Some(session.id.clone()),
            ..stored_tv(id, code, now_ms() + TV_CODE_LIFE_MS).await
        }
    }

    fn a_server(id: &str, owner_id: &str) -> TvServer {
        TvServer {
            id: id.to_string(),
            owner_id: owner_id.to_string(),
            name: "Den".to_string(),
            label: String::new(),
            credential_hash: format!("credential of {id}"),
            public_key: "key".to_string(),
            key_fingerprint: "print".to_string(),
            state: TvServerState::Pending,
            desired_version: 0,
            desired_digest: String::new(),
            acked_version: 0,
            high_port: 23456,
            port: None,
            version: String::new(),
            created_at: 1,
            last_seen: None,
            desired_ip: None,
            applied_ip: None,
            probe: None,
            dns_claimed_at: None,
            notices: vec![],
            problem: None,
            high_port_changed_at: None,
        }
    }

    async fn suspend(db: &Database, mut account: Account) {
        account.disabled = true;
        db.save_account(&account).await.unwrap();
    }

    /// Fails if: the details shown are not the TV's, a credential comes
    /// before the approval, more than once or for another secret, or is
    /// stored itself.
    #[test]
    fn a_tv_gets_one_credential() {
        rt().block_on(a_tv_gets_one_credential_case())
    }

    async fn a_tv_gets_one_credential_case() {
        tv_on().await;
        let mut harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let client = &harness.client;

        let ip = new_ip();
        let mut body = serde_json::to_value(a_tv("  Shield ")).unwrap();
        body["later"] = json!({ "field": 1 });
        let created: v0::TvPairingCreated = post(client, "/tv/pair", &body, &ip).await.ok();
        assert_eq!(created.expires_in, 600);
        assert_eq!(created.code.len(), 6);
        assert!(created.secret.starts_with(codes::POLL_SECRET_PREFIX));

        let status: v0::TvPairingStatus = poll(client, &created.id, &created.secret).await.ok();
        assert_eq!(status.state, v0::TvPairingState::Waiting);
        assert_eq!((status.username, status.credential), (None, None));
        poll(client, &created.id, "another")
            .await
            .refused(Status::NotFound, "NotFound");
        poll(client, "unknown", &created.secret)
            .await
            .refused(Status::NotFound, "NotFound");

        // As people type it
        let typed = json!({ "code": format!(" {}-{} ", &created.code[..3], &created.code[3..]) });
        let info: v0::TvPairingInfo = post_as(client, &session, "/tv/pair/lookup", &typed, &ip)
            .await
            .ok();
        assert_eq!(info.kind, v0::TvPairingKind::Tv);
        assert_eq!(info.device_name, "Shield");
        assert!(info.same_network);
        assert!(info.expires_at > now_ms() && info.expires_at <= now_ms() + 600_000);
        let info: v0::TvPairingInfo = use_code(client, &session, "lookup", &created.code)
            .await
            .ok();
        assert!(!info.same_network);

        let body = json!({ "code": created.code, "name": " Bedroom " });
        post_as(client, &session, "/tv/pair/approve", &body, &new_ip())
            .await
            .done();
        poll(client, &created.id, "another")
            .await
            .refused(Status::NotFound, "NotFound");

        let status: v0::TvPairingStatus = poll(client, &created.id, &created.secret).await.ok();
        assert_eq!(status.state, v0::TvPairingState::Approved);
        assert_eq!(status.username, Some(user.username.clone()));
        let credential = status.credential.clone().unwrap();
        assert!(credential.starts_with(codes::DEVICE_SECRET_PREFIX));

        poll(client, &created.id, &created.secret)
            .await
            .refused(Status::NotFound, "NotFound");

        let devices = harness.db.fetch_tv_devices_by_user(&user.id).await.unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(Some(&devices[0].id), status.device_id.as_ref());
        assert_eq!(devices[0].name, "Bedroom");
        assert_eq!(devices[0].kind, TvDeviceKind::Tv);
        assert_eq!(
            devices[0].credential_hash,
            Some(codes::secret_hash(&credential))
        );

        harness
            .wait_for_event(&format!("{}!", user.id), |event| {
                matches!(
                    event,
                    revolt_database::events::client::EventV1::TvUpdate {
                        kind: v0::TvUpdateKind::Devices,
                        server_id: None,
                    }
                )
            })
            .await;
    }

    /// Fails if: a guessed, malformed, used, denied or expired code can be
    /// told from any other by its answer.
    #[test]
    fn wrong_codes_are_refused_alike() {
        rt().block_on(wrong_codes_are_refused_alike_case())
    }

    async fn wrong_codes_are_refused_alike_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (db, client) = (&harness.db, &harness.client);
        let (_, owner, _) = harness.new_user().await;

        let used = start(client, &a_tv("Used")).await.code;
        use_code(client, &owner, "approve", &used).await.done();
        let denied = start(client, &a_tv("Denied")).await.code;
        use_code(client, &owner, "deny", &denied).await.done();
        let taken = [used.as_str(), denied.as_str()];
        let mut free = ["100001", "100002", "100003", "100004"]
            .iter()
            .copied()
            .filter(|code| !taken.contains(code));
        let (guessed, expired) = (free.next().unwrap(), free.next().unwrap());
        let gone = stored_tv("expired", expired, now_ms() - 1).await;
        assert!(db.insert_tv_pairing(&gone).await.unwrap());

        let codes = [
            guessed,
            "BCDFG-HJKLM",
            "12345",
            "",
            "no code at all, and far too long for one",
            &used,
            &denied,
            expired,
        ];
        let mut answers = vec![];
        for what in ["lookup", "approve", "deny"] {
            for (n, code) in codes.iter().enumerate() {
                // Nobody gets more than five attempts
                let account = format!("{what}-{}", n / 4);
                if n % 4 == 0 {
                    answers.push((account, harness.new_user().await.1, vec![]));
                }
                let (_, session, given) = answers.last_mut().unwrap();
                given.push(use_code(client, session, what, code).await);
            }
        }

        let answers: Vec<Answer> = answers
            .into_iter()
            .flat_map(|(_, _, given)| given)
            .collect();
        assert_eq!(answers.len(), 24);
        for answer in &answers {
            answer.refused(Status::NotFound, "TvCodeInvalid");
            assert_eq!(answer.text, answers[0].text);
        }
    }

    /// Fails if: a wrong code of any sort is not counted, or a right one is
    /// looked up when the attempts are used up.
    #[test]
    fn attempts_run_out_before_the_code_is_looked_up() {
        rt().block_on(attempts_run_out_before_the_code_is_looked_up_case())
    }

    async fn attempts_run_out_before_the_code_is_looked_up_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let client = &harness.client;
        let (_, first, _) = harness.new_user().await;
        let (_, second, _) = harness.new_user().await;
        let (_, third, _) = harness.new_user().await;
        let created = start(client, &a_tv("Shield")).await;

        // Five on one account, from different places
        for (what, code) in [
            ("lookup", "12345"),
            ("approve", ""),
            ("deny", "BCDFG-HJKLM"),
            ("lookup", "BCDFG-HJKLN"),
            ("approve", "nonsense"),
        ] {
            use_code(client, &first, what, code)
                .await
                .refused(Status::NotFound, "TvCodeInvalid");
        }
        for what in ["lookup", "approve", "deny"] {
            let answer = use_code(client, &first, what, &created.code).await;
            answer.refused(Status::TooManyRequests, "TvTooManyAttempts");
            assert!(answer.json()["retry_after"].as_u64().unwrap() > 0);
        }

        // Ten from one place, on different accounts
        let ip = new_ip();
        let try_code = |session: Session, code: String| {
            let ip = ip.clone();
            async move {
                let body = json!({ "code": code });
                post_as(client, &session, "/tv/pair/deny", &body, &ip).await
            }
        };
        for session in [&second, &third] {
            for _ in 0..5 {
                try_code(session.clone(), "12345".to_string())
                    .await
                    .refused(Status::NotFound, "TvCodeInvalid");
            }
        }
        let (_, fourth, _) = harness.new_user().await;
        try_code(fourth.clone(), created.code.clone())
            .await
            .refused(Status::TooManyRequests, "TvTooManyAttempts");

        // Nothing happened to the code
        use_code(client, &fourth, "approve", &created.code)
            .await
            .done();
    }

    /// Fails if: a right code uses up an attempt.
    #[test]
    fn right_codes_do_not_count() {
        rt().block_on(right_codes_do_not_count_case())
    }

    async fn right_codes_do_not_count_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let client = &harness.client;
        let (_, careless, _) = harness.new_user().await;
        let (_, curious, _) = harness.new_user().await;
        let created = start(client, &a_tv("Shield")).await;

        for _ in 0..6 {
            let _: v0::TvPairingInfo = use_code(client, &curious, "lookup", &created.code)
                .await
                .ok();
        }

        // One attempt left, and it is still there after the lookup
        for _ in 0..4 {
            use_code(client, &careless, "lookup", "12345")
                .await
                .refused(Status::NotFound, "TvCodeInvalid");
        }
        let _: v0::TvPairingInfo = use_code(client, &careless, "lookup", &created.code)
            .await
            .ok();
        use_code(client, &careless, "approve", &created.code)
            .await
            .done();
    }

    /// Fails if: two people can use one code at the same moment.
    #[test]
    fn of_two_people_one_gets_the_code() {
        rt().block_on(of_two_people_one_gets_the_code_case())
    }

    async fn of_two_people_one_gets_the_code_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let client = &harness.client;
        let (_, first, _) = harness.new_user().await;
        let (_, second, _) = harness.new_user().await;

        for _ in 0..3 {
            let created = start(client, &a_tv("Shield")).await;
            let (one, other) = join(
                use_code(client, &first, "approve", &created.code),
                use_code(client, &second, "approve", &created.code),
            )
            .await;
            let (won, lost, winner) = if one.status == Status::NoContent {
                (one, other, &first)
            } else {
                (other, one, &second)
            };
            won.done();
            lost.refused(Status::NotFound, "TvCodeInvalid");

            let pairing = harness
                .db
                .fetch_tv_pairing(&created.id, now_ms())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(pairing.approved_by.as_ref(), Some(&winner.user_id));
        }
    }

    /// Fails if: of several polls at the same moment not exactly one gets a
    /// credential, or the others leave a device behind.
    #[test]
    fn of_several_polls_one_gets_the_credential() {
        rt().block_on(of_several_polls_one_gets_the_credential_case())
    }

    async fn of_several_polls_one_gets_the_credential_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let client = &harness.client;
        let (_, session, user) = harness.new_user().await;

        for round in 1..=3 {
            let created = start(client, &a_tv("Shield")).await;
            use_code(client, &session, "approve", &created.code)
                .await
                .done();
            let answers =
                join_all((0..5).map(|_| poll(client, &created.id, &created.secret))).await;
            let (won, lost): (Vec<Answer>, Vec<Answer>) = answers
                .into_iter()
                .partition(|answer| answer.status == Status::Ok);
            assert_eq!(won.len(), 1);
            let status: v0::TvPairingStatus = won[0].ok();
            let credential = status.credential.clone().unwrap();
            for answer in lost {
                answer.refused(Status::NotFound, "NotFound");
            }

            let devices = harness.db.fetch_tv_devices_by_user(&user.id).await.unwrap();
            assert_eq!(devices.len(), round);
            assert!(devices.iter().any(|device| {
                Some(&device.id) == status.device_id.as_ref()
                    && device.credential_hash == Some(codes::secret_hash(&credential))
            }));
        }
    }

    /// Fails if: a TV whose pairing is deleted while it finishes stays signed
    /// in.
    #[test]
    fn a_pairing_deleted_at_the_end_leaves_no_tv() {
        rt().block_on(a_pairing_deleted_at_the_end_leaves_no_tv_case())
    }

    async fn a_pairing_deleted_at_the_end_leaves_no_tv_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let db = &harness.db;
        let (_, session, user) = harness.new_user().await;
        let pairing = approved_by("tv", "100001", &session).await;
        assert!(db.insert_tv_pairing(&pairing).await.unwrap());

        let secret_hash = pairing.poll_secret_hash.clone();
        let (device, credential) = insert_tv(db, pairing, &user, now_ms()).await.unwrap();
        assert!(db.fetch_tv_device(&device.id).await.unwrap().is_some());
        db.delete_tv_pairings_for_user(&user.id).await.unwrap();

        let user_id = user.id.clone();
        let answer = finish_tv(db, "tv", &secret_hash, now_ms(), user, device, credential).await;
        assert!(matches!(
            answer.err().unwrap().error_type,
            ErrorType::NotFound
        ));
        assert!(db
            .fetch_tv_devices_by_user(&user_id)
            .await
            .unwrap()
            .is_empty());
    }

    /// Fails if: a TV that finishes while the session that approved it ends
    /// stays signed in, or gets its credential.
    #[test]
    fn a_session_that_ends_at_the_end_leaves_no_tv() {
        rt().block_on(a_session_that_ends_at_the_end_leaves_no_tv_case())
    }

    async fn a_session_that_ends_at_the_end_leaves_no_tv_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let db = &harness.db;
        let (_, session, user) = harness.new_user().await;
        let pairing = approved_by("tv", "100001", &session).await;
        assert!(db.insert_tv_pairing(&pairing).await.unwrap());

        let secret_hash = pairing.poll_secret_hash.clone();
        let (device, credential) = insert_tv(db, pairing, &user, now_ms()).await.unwrap();
        db.delete_session(&session.id).await.unwrap();

        let Json(answer) = finish_tv(db, "tv", &secret_hash, now_ms(), user, device, credential)
            .await
            .unwrap();
        assert_eq!(answer.state, v0::TvPairingState::Denied);
        assert_eq!((answer.username, answer.device_id), (None, None));
        assert_eq!(answer.credential, None);
        assert!(db
            .fetch_tv_devices_by_user(&session.user_id)
            .await
            .unwrap()
            .is_empty());
    }

    /// Fails if: an approval that arrives after its session ended, or one
    /// that names no session, links a TV or a server.
    #[test]
    fn an_approval_without_its_session_links_nothing() {
        rt().block_on(an_approval_without_its_session_links_nothing_case())
    }

    async fn an_approval_without_its_session_links_nothing_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);

        let tv = start(client, &a_tv("Shield")).await;
        let mut home = SimHome::new();
        let server = start(client, &home.pairing("Den")).await;
        db.delete_all_sessions(&user.id, None).await.unwrap();
        db.delete_tv_pairings_for_user(&user.id).await.unwrap();
        for created in [&tv, &server] {
            let code_hash = code_hash_of(&created.code).await;
            let approved_by = Some((user.id.as_str(), session.id.as_str()));
            assert!(db
                .decide_tv_pairing(&code_hash, now_ms(), approved_by, None)
                .await
                .unwrap()
                .is_some());
        }
        let (_, session, other) = harness.new_user().await;
        let unnamed = TvPairing {
            approved_session: None,
            ..approved_by("unnamed", "100009", &session).await
        };
        assert!(db.insert_tv_pairing(&unnamed).await.unwrap());

        for (id, secret) in [
            (tv.id.as_str(), tv.secret.as_str()),
            (server.id.as_str(), server.secret.as_str()),
            ("unnamed", "poll"),
        ] {
            let status: v0::TvPairingStatus = poll(client, id, secret).await.ok();
            assert_eq!(status.state, v0::TvPairingState::Denied);
            assert_eq!((status.username, status.credential), (None, None));
        }
        let body = home.confirm(&server.id, &server.secret);
        confirm(client, &server.id, &body)
            .await
            .refused(Status::NotFound, "NotFound");

        assert_eq!(db.count_tv_servers().await.unwrap(), 0);
        for id in [&user.id, &other.id] {
            let devices = db.fetch_tv_devices_by_user(id).await.unwrap();
            assert!(devices.is_empty());
        }
    }

    /// Fails if: a session that could not be read passes for one that ended,
    /// or for one that is there.
    #[test]
    fn a_failed_session_read_is_an_error() {
        rt().block_on(a_failed_session_read_is_an_error_case())
    }

    async fn a_failed_session_read_is_an_error_case() {
        let harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let read = || harness.db.fetch_session(&session.id);

        assert!(session_exists(read().await, &user.id).unwrap());
        assert!(!session_exists(read().await, "someone").unwrap());
        harness.db.delete_session(&session.id).await.unwrap();
        assert!(!session_exists(read().await, &user.id).unwrap());

        let failed = session_exists(Err(create_error!(InternalError)), &user.id);
        assert!(matches!(
            failed.unwrap_err().error_type,
            ErrorType::InternalError
        ));
    }

    /// Fails if: a server that is linked while its approver leaves, or while
    /// the session that approved it ends, stays linked.
    #[test]
    fn a_server_whose_approver_left_is_unlinked() {
        rt().block_on(a_server_whose_approver_left_is_unlinked_case())
    }

    async fn a_server_whose_approver_left_is_unlinked_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (db, cfg) = (&harness.db, config().await.features.tv);
        let (account, session, user) = harness.new_user().await;
        let suspended = approved_by("one", "100001", &session).await;
        link(db, a_server("one", &user.id)).await.unwrap();
        suspend(db, account).await;

        let (_, session, user) = harness.new_user().await;
        let signed_out = approved_by("two", "100002", &session).await;
        link(db, a_server("two", &user.id)).await.unwrap();
        db.delete_session(&session.id).await.unwrap();

        for pairing in [&suspended, &signed_out] {
            let answer = finish_server(db, &cfg, pairing, now_ms()).await;
            let error = answer.err().unwrap();
            assert!(matches!(error.error_type, ErrorType::NotFound));
            let server = db.fetch_tv_server(&pairing.id).await.unwrap();
            assert_eq!(server.state, TvServerState::Deleting);
        }
    }

    /// Fails if: a confirm is refused, or its server unlinked, because
    /// another one was faster.
    #[test]
    fn a_slower_confirm_is_answered_too() {
        rt().block_on(a_slower_confirm_is_answered_too_case())
    }

    async fn a_slower_confirm_is_answered_too_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (db, cfg) = (&harness.db, config().await.features.tv);
        let (_, session, user) = harness.new_user().await;
        let pairing = approved_by("server", "100001", &session).await;
        assert!(db.insert_tv_pairing(&pairing).await.unwrap());
        link(db, a_server("server", &user.id)).await.unwrap();

        // The first takes the pairing, for the others it is gone
        for _ in 0..3 {
            let answer = finish_server(db, &cfg, &pairing, now_ms()).await;
            assert_eq!(answer.unwrap().server_id, "server");
        }
        let server = db.fetch_tv_server("server").await.unwrap();
        assert_eq!(server.state, TvServerState::Pending);
    }

    /// Fails if: an account gets more servers than its limit, or fewer.
    #[test]
    fn an_account_has_room_for_so_many_servers() {
        assert!(room_for_server(3, 2).is_ok());
        for (max, owned) in [(3, 3), (3, 4), (0, 0), (-1, 0)] {
            let error = room_for_server(max, owned).unwrap_err();
            assert!(matches!(error.error_type, ErrorType::TvFull));
        }
    }

    /// Fails if: a denied TV or server is told anything else, or gets
    /// anything.
    #[test]
    fn a_denied_pairing_stays_denied() {
        rt().block_on(a_denied_pairing_stays_denied_case())
    }

    async fn a_denied_pairing_stays_denied_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let client = &harness.client;
        let (_, session, user) = harness.new_user().await;

        let tv = start(client, &a_tv("Shield")).await;
        let mut home = SimHome::new();
        let server = start(client, &home.pairing("Den")).await;
        for created in [&tv, &server] {
            use_code(client, &session, "deny", &created.code)
                .await
                .done();
            let status: v0::TvPairingStatus = poll(client, &created.id, &created.secret).await.ok();
            assert_eq!(status.state, v0::TvPairingState::Denied);
            assert_eq!(status.credential, None);
        }

        let body = home.confirm(&server.id, &server.secret);
        confirm(client, &server.id, &body)
            .await
            .refused(Status::NotFound, "NotFound");
        assert!(harness
            .db
            .fetch_tv_devices_by_user(&user.id)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(harness.db.count_tv_servers().await.unwrap(), 0);
    }

    /// Fails if: a home server is linked without the approval, the secret or
    /// its own signature, a repeated confirm makes a second server or is
    /// refused, or another credential takes over.
    #[test]
    fn a_home_server_is_linked_once() {
        rt().block_on(a_home_server_is_linked_once_case())
    }

    async fn a_home_server_is_linked_once_case() {
        tv_on().await;
        let mut harness = TestHarness::new().await;
        let (_, session, user) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);

        let mut home = SimHome::new();
        let created = start(client, &home.pairing("Den")).await;
        assert_eq!(created.expires_in, 900);
        assert_eq!(created.code.len(), 11);
        let good = home.confirm(&created.id, &created.secret);
        let refused = |answer: Answer| answer.refused(Status::NotFound, "NotFound");

        // Not approved yet
        refused(confirm(client, &created.id, &good).await);
        let body = json!({ "code": created.code.to_lowercase(), "name": "Living room" });
        post_as(client, &session, "/tv/pair/approve", &body, &new_ip())
            .await
            .done();
        let status: v0::TvPairingStatus = poll(client, &created.id, &created.secret).await.ok();
        assert_eq!(status.state, v0::TvPairingState::Approved);
        assert_eq!(status.username, Some(user.username.clone()));
        assert_eq!((status.device_id, status.credential), (None, None));

        // Wrong in one way each
        let mut stranger = SimHome::new();
        for bad in [
            v0::DataTvPairingConfirm {
                secret: "another".to_string(),
                ..good.clone()
            },
            // Signed by another key
            stranger.confirm(&created.id, &created.secret),
            // Signed for another credential
            v0::DataTvPairingConfirm {
                credential_hash: codes::secret_hash("another"),
                ..good.clone()
            },
            // Signed for another pairing
            home.confirm("another", &created.secret),
            v0::DataTvPairingConfirm {
                signature: "AAAA".to_string(),
                ..good.clone()
            },
        ] {
            refused(confirm(client, &created.id, &bad).await);
        }
        refused(confirm(client, "unknown", &good).await);
        assert_eq!(db.count_tv_servers().await.unwrap(), 0);

        // Twice at the same moment, and again afterwards
        let (one, other) = join(
            confirm(client, &created.id, &good),
            confirm(client, &created.id, &good),
        )
        .await;
        for answer in [one, other, confirm(client, &created.id, &good).await] {
            let linked: v0::TvHomeLinked = answer.ok();
            assert_eq!(linked.server_id, created.id);
        }
        assert_eq!(db.count_tv_servers().await.unwrap(), 1);
        assert!(db
            .fetch_tv_pairing(&created.id, now_ms())
            .await
            .unwrap()
            .is_none());

        let server = db.fetch_tv_server(&created.id).await.unwrap();
        assert_eq!(server.owner_id, user.id);
        assert_eq!(server.name, "Living room");
        assert_eq!(server.state, TvServerState::Pending);
        assert_eq!(server.credential_hash, good.credential_hash);
        assert_eq!(server.key_fingerprint, home.fingerprint());
        assert_eq!(server.label.len(), 10);
        assert!((20_000..=59_999).contains(&server.high_port));

        // The server is there: only its own credential gets the answer
        let other = v0::DataTvPairingConfirm {
            credential_hash: codes::secret_hash("another"),
            ..good.clone()
        };
        refused(confirm(client, &created.id, &other).await);

        harness
            .wait_for_event(&format!("{}!", user.id), |event| {
                matches!(
                    event,
                    revolt_database::events::client::EventV1::TvUpdate {
                        kind: v0::TvUpdateKind::Servers,
                        server_id: Some(id),
                    } if *id == created.id
                )
            })
            .await;
    }

    /// Fails if: a confirm that broke off after the server was stored cannot
    /// be finished, also with no room left; a new server gets in when there is
    /// none; or two servers share a credential.
    #[test]
    fn a_full_service_links_no_more_servers() {
        rt().block_on(a_full_service_links_no_more_servers_case())
    }

    async fn a_full_service_links_no_more_servers_case() {
        tv_on_with(|tv| tv.max_servers = 2).await;
        let harness = TestHarness::new().await;
        let (_, session, _) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);

        let approved = |body: v0::DataTvCreatePairing| {
            let session = session.clone();
            async move {
                let created = start(client, &body).await;
                use_code(client, &session, "approve", &created.code)
                    .await
                    .done();
                created
            }
        };

        let mut home = SimHome::new();
        let first = approved(home.pairing("One")).await;
        let pairing = db
            .fetch_tv_pairing(&first.id, now_ms())
            .await
            .unwrap()
            .unwrap();
        let body = home.confirm(&first.id, &first.secret);
        let _: v0::TvHomeLinked = confirm(client, &first.id, &body).await.ok();

        let second = approved(home.pairing("Two")).await;
        let last = home.confirm(&second.id, &second.secret);
        let _: v0::TvHomeLinked = confirm(client, &second.id, &last).await.ok();
        assert_eq!(db.count_tv_servers().await.unwrap(), 2);

        // Full
        let mut late = SimHome::new();
        let third = approved(late.pairing("Three")).await;
        let late = late.confirm(&third.id, &third.secret);
        confirm(client, &third.id, &late)
            .await
            .refused(Status::Conflict, "TvFull");
        assert_eq!(db.count_tv_servers().await.unwrap(), 2);

        // The first confirm broke off before it removed the pairing
        assert!(db.insert_tv_pairing(&pairing).await.unwrap());
        let linked: v0::TvHomeLinked = confirm(client, &first.id, &body).await.ok();
        assert_eq!(linked.server_id, first.id);
        assert!(db
            .fetch_tv_pairing(&first.id, now_ms())
            .await
            .unwrap()
            .is_none());
        assert_eq!(db.count_tv_servers().await.unwrap(), 2);
    }

    /// Fails if: a credential that is taken goes to a second server, or the
    /// attempt fails as anything but a refusal.
    #[test]
    fn a_credential_belongs_to_one_server() {
        rt().block_on(a_credential_belongs_to_one_server_case())
    }

    async fn a_credential_belongs_to_one_server_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (_, _, user) = harness.new_user().await;
        let mut server = a_server("first", &user.id);

        link(&harness.db, server.clone()).await.unwrap();
        // The same call again
        link(&harness.db, server.clone()).await.unwrap();
        server.id = "second".to_string();
        let error = link(&harness.db, server).await.unwrap_err();
        assert!(matches!(error.error_type, ErrorType::NotFound));
        assert_eq!(harness.db.count_tv_servers().await.unwrap(), 1);
    }

    /// Fails if: an account that was suspended after it approved still gets a
    /// TV or a server.
    #[test]
    fn the_approver_is_checked_again() {
        rt().block_on(the_approver_is_checked_again_case())
    }

    async fn the_approver_is_checked_again_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (account, session, user) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);

        let tv = start(client, &a_tv("Shield")).await;
        let mut home = SimHome::new();
        let server = start(client, &home.pairing("Den")).await;
        for created in [&tv, &server] {
            use_code(client, &session, "approve", &created.code)
                .await
                .done();
        }
        suspend(db, account).await;

        for created in [&tv, &server] {
            let status: v0::TvPairingStatus = poll(client, &created.id, &created.secret).await.ok();
            assert_eq!(status.state, v0::TvPairingState::Denied);
            assert_eq!((status.username, status.credential), (None, None));
        }
        let body = home.confirm(&server.id, &server.secret);
        confirm(client, &server.id, &body)
            .await
            .refused(Status::NotFound, "NotFound");

        assert!(db
            .fetch_tv_devices_by_user(&user.id)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(db.count_tv_servers().await.unwrap(), 0);
    }

    /// Fails if: a refused name uses the code up, a bad body is repeated in
    /// the answer, or a server gets a name longer than it may have.
    #[test]
    fn names_and_keys_are_checked() {
        rt().block_on(names_and_keys_are_checked_case())
    }

    async fn names_and_keys_are_checked_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (_, session, _) = harness.new_user().await;
        let (db, client) = (&harness.db, &harness.client);
        let mut home = SimHome::new();

        let long = format!("{:>50}", "MARKER");
        for (body, field) in [
            (a_tv(&"MARKER".repeat(20)), "device_name"),
            (a_tv(" \u{200B}"), "device_name"),
            (
                v0::DataTvCreatePairing {
                    public_key: None,
                    ..home.pairing("Den")
                },
                "public_key",
            ),
            (
                v0::DataTvCreatePairing {
                    public_key: Some("MARKER+MARKER".to_string()),
                    ..home.pairing("Den")
                },
                "public_key",
            ),
        ] {
            let answer = post(client, "/tv/pair", &body, &new_ip()).await;
            answer.refused(Status::BadRequest, "FailedValidation");
            assert_eq!(answer.json()["error"], field);
            assert!(!answer.text.contains("MARKER"));
        }

        // A name that is refused leaves the code as it was
        let created = start(client, &home.pairing(&format!("{:<40}Den", "Basement"))).await;
        for (name, kind) in [
            (long.as_str(), "FailedValidation"),
            ("f4gg0t", "DisallowedName"),
        ] {
            let body = json!({ "code": created.code, "name": name });
            let answer = post_as(client, &session, "/tv/pair/approve", &body, &new_ip()).await;
            answer.refused(Status::BadRequest, kind);
            assert!(!answer.text.contains(name.trim()));
        }
        use_code(client, &session, "approve", &created.code)
            .await
            .done();
        let pairing = db.fetch_tv_pairing(&created.id, now_ms()).await.unwrap();
        assert_eq!(pairing.unwrap().name.as_deref(), Some("Basement"));

        // The name a server gave itself is filtered too
        let created = start(client, &home.pairing("f4gg0t")).await;
        use_code(client, &session, "approve", &created.code)
            .await
            .refused(Status::BadRequest, "DisallowedName");
    }

    /// Fails if: a network can ask for more than ten pairings.
    #[test]
    fn new_pairings_are_counted_per_network() {
        rt().block_on(new_pairings_are_counted_per_network_case())
    }

    async fn new_pairings_are_counted_per_network_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (client, cfg) = (&harness.client, config().await.features.tv);
        let (busy, other) = (new_ip(), new_ip());

        for _ in 0..10 {
            count_new_pairing(&codes::ip_hash(&cfg.code_key, &busy))
                .await
                .unwrap();
        }
        post(client, "/tv/pair", &a_tv("Shield"), &busy)
            .await
            .refused(Status::TooManyRequests, "TvTooManyAttempts");
        let _: v0::TvPairingCreated = post(client, "/tv/pair", &a_tv("Shield"), &other).await.ok();
    }

    /// Fails if: more TV codes than planned can be alive, or home servers are
    /// refused because of them.
    #[test]
    fn tv_codes_are_capped() {
        rt().block_on(tv_codes_are_capped_case())
    }

    async fn tv_codes_are_capped_case() {
        tv_on().await;
        let harness = TestHarness::new().await;
        let (db, client) = (&harness.db, &harness.client);

        let row = stored_tv("row", "100001", now_ms() + TV_CODE_LIFE_MS).await;
        for start in (0..MAX_LIVE_TV_CODES - 1).step_by(250) {
            let end = (start + 250).min(MAX_LIVE_TV_CODES - 1);
            let rows = (start..end).map(|n| TvPairing {
                id: format!("row-{n}"),
                code_hash: format!("code-{n}"),
                ..row.clone()
            });
            let stored =
                join_all(rows.map(|row| async move { db.insert_tv_pairing(&row).await.unwrap() }))
                    .await;
            assert!(stored.into_iter().all(|stored| stored));
        }

        start(client, &a_tv("The last one")).await;
        post(client, "/tv/pair", &a_tv("Shield"), &new_ip())
            .await
            .refused(Status::Conflict, "TvFull");
        start(client, &SimHome::new().pairing("Den")).await;
    }

    /// Everything that starts or finishes a pairing, for someone it must not
    /// work for
    async fn nothing_works(harness: &TestHarness, for_anyone: bool) {
        let (_, session, _) = harness.new_user().await;
        let client = &harness.client;
        for what in ["lookup", "approve", "deny"] {
            use_code(client, &session, what, "100001")
                .await
                .refused(Status::BadRequest, "FeatureDisabled");
        }

        if !for_anyone {
            let bodies = SimHome::new().confirm("id", "poll");
            for answer in [
                post(client, "/tv/pair", &a_tv("Shield"), &new_ip()).await,
                poll(client, "id", "poll").await,
                confirm(client, "id", &bodies).await,
            ] {
                answer.refused(Status::BadRequest, "FeatureDisabled");
            }
        }
    }

    /// Fails if: any of the pairing routes answers while the feature is off.
    #[test]
    fn nothing_works_while_it_is_off() {
        rt().block_on(nothing_works_while_it_is_off_case())
    }

    async fn nothing_works_while_it_is_off_case() {
        tv_on_with(|tv| tv.enabled = false).await;
        let harness = TestHarness::new().await;
        let live = stored_tv("id", "100001", now_ms() + TV_CODE_LIFE_MS).await;
        assert!(harness.db.insert_tv_pairing(&live).await.unwrap());

        nothing_works(&harness, false).await;
    }

    /// Fails if: someone who is not on the allow-list can use a code, or gets
    /// anything from one that was approved before they left the list.
    #[test]
    fn the_allow_list_counts() {
        rt().block_on(the_allow_list_counts_case())
    }

    async fn the_allow_list_counts_case() {
        tv_on_with(|tv| tv.allowed_users = vec!["someone".to_string()]).await;
        let harness = TestHarness::new().await;
        let (db, client) = (&harness.db, &harness.client);
        let live = stored_tv("id", "100001", now_ms() + TV_CODE_LIFE_MS).await;
        assert!(db.insert_tv_pairing(&live).await.unwrap());

        nothing_works(&harness, true).await;

        let (_, session, user) = harness.new_user().await;
        let approved_by = Some((user.id.as_str(), session.id.as_str()));
        assert!(db
            .decide_tv_pairing(&live.code_hash, now_ms(), approved_by, Some("Den"))
            .await
            .unwrap()
            .is_some());
        let status: v0::TvPairingStatus = poll(client, "id", "poll").await.ok();
        assert_eq!(status.state, v0::TvPairingState::Denied);
        assert_eq!(status.credential, None);
    }
}
