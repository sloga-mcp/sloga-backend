//! Sloga TV: what the routes under `/tv` share.
//!
//! * the two guards. A TV and a home server each have a credential of their
//!   own in a header of their own. A guard reads that header and nothing
//!   else, and neither credential is worth anything on a route that asks for
//!   a `User` or a `Session`;
//! * who may see which server, and what they see of it;
//! * sign-in requests to a home server;
//! * counters in Redis against guessing. They are raised in one script
//!   before the work they count, and a counter that is full or cannot be read
//!   refuses.
//!
//! Redis keys (none is ever listed or scanned; each expires on its own; every
//! `<hash>` is a SHA-256):
//!
//! * `tv:code:{user,net}:<hash>:wrong`: wrong codes, 10 minutes;
//! * `tv:code:{user,net}:<hash>:trying`: codes being looked up right now, 30
//!   seconds;
//! * `tv:pair:{net,block}:<hash>`: new pairings, 10 minutes;
//! * `tv:sign_in:{user,device}:<hash>`: sign-in requests, 10 minutes.
//!
//! Nothing here logs or prints an address, a code, a credential or a hash of
//! one.

use std::collections::{BTreeSet, HashMap};
use std::convert::TryFrom;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use redis_kiss::get_connection;
use redis_kiss::redis::Script;
use revolt_config::{config, FeaturesTv};
use revolt_database::events::client::EventV1;
use revolt_database::util::ip::rocket::to_real_ip;
use revolt_database::{
    credential_error_status, now_ms, Database, RelationshipStatus, TvCertState, TvCertificate,
    TvDevice, TvDeviceKind, TvHomeProblem, TvNoticeKind, TvRequest, TvRequestKind,
    TvRequestOutcome, TvServer, TvServerState, TvShare, TvShareState, User,
};
use revolt_models::v0;
use revolt_models::validator::{Validate, ValidationErrors, ValidationErrorsKind};
use revolt_result::{create_error, note_guard_refusal, Error, ErrorType, Result};
use revolt_rocket_okapi::gen::OpenApiGenerator;
use revolt_rocket_okapi::request::{OpenApiFromData, OpenApiFromRequest, RequestHeaderInput};
use revolt_rocket_okapi::revolt_okapi::openapi3::{
    RequestBody, SecurityScheme, SecuritySchemeData,
};
use revolt_tv::address::{allowed_ports, server_host};
use revolt_tv::codes::{ip_hash, is_home_credential, secret_hash, DEVICE_SECRET_PREFIX};
use revolt_tv::standing::{standing, standing_of, TvStanding};
use revolt_tv::wanted::outdated;
use rocket::data::{Data, FromData};
use rocket::http::Status;
use rocket::outcome::Outcome as AnyOutcome;
use rocket::request::{FromRequest, Outcome};
use rocket::serde::json::Json;
use rocket::Request;
use schemars::JsonSchema;
use serde::Deserialize;
use ulid::Ulid;

/// Header a TV sends its credential in
const DEVICE_HEADER: &str = "x-tv-device-token";
/// Header a home server sends its credential in
const HOME_HEADER: &str = "x-tv-home-token";
/// Header Cloudflare sets to the country it places the client in
const CF_IP_COUNTRY: &str = "CF-IPCountry";

/// Length of the random part of a TV's credential: 32 bytes as base64url
const DEVICE_SECRET_LENGTH: usize = 43;

/// How long a request to a home server can be answered and read
pub const REQUEST_TTL_MS: i64 = 10 * 60 * 1000;

/// A server counts as online until its last check-in is this old
const ONLINE_MS: i64 = 90 * 1000;

/// How old a TV's `last_seen` may get before it is written again
const TOUCH_AFTER_MS: i64 = 60 * 1000;

/// The window every counter covers, from its first entry on
const WINDOW_MS: i64 = 10 * 60 * 1000;

/// How long a lookup holds its place in the count. It only has to outlive the
/// lookup.
const TRYING_MS: i64 = 30 * 1000;

const WRONG_CODES_PER_USER: i64 = 5;
const WRONG_CODES_PER_NETWORK: i64 = 10;
const PAIRINGS_PER_NETWORK: i64 = 10;
const PAIRINGS_PER_IPV6_BLOCK: i64 = 40;
const SIGN_INS_PER_USER_AND_SERVER: i64 = 10;
const SIGN_INS_PER_DEVICE: i64 = 10;

/// Raise every counter by one, or none of them.
///
/// `ARGV` holds the window in milliseconds, the time now, then the limit of
/// each counter. Keys after the counters are sets of running lookups; each
/// loses the entry of a lookup that has ended. Returns 0 after raising, the
/// milliseconds until there is room when a counter is full, and -1 when one
/// does not hold a number.
const COUNT_LUA: &str = r"
local counters = #ARGV - 2
local wait = 0
for i = counters + 1, #KEYS do
  redis.call('ZREMRANGEBYSCORE', KEYS[i], '-inf', ARGV[2])
end
for i = 1, counters do
  local held = tonumber(redis.call('GET', KEYS[i]) or '0')
  if not held then
    return -1
  end
  if held >= tonumber(ARGV[2 + i]) then
    local left = redis.call('PTTL', KEYS[i])
    if left < 0 then
      redis.call('PEXPIRE', KEYS[i], ARGV[1])
      left = tonumber(ARGV[1])
    end
    wait = math.max(wait, left, 1)
  end
end
if wait > 0 then
  return wait
end
for i = 1, counters do
  if redis.call('INCR', KEYS[i]) == 1 or redis.call('PTTL', KEYS[i]) < 0 then
    redis.call('PEXPIRE', KEYS[i], ARGV[1])
  end
end
for i = counters + 1, #KEYS do
  redis.call('ZREMRANGEBYRANK', KEYS[i], 0, 0)
end
return 0
";

/// Take a place for one lookup under every counter, or under none.
///
/// `KEYS` are pairs of a counter and its set of running lookups. `ARGV` holds
/// the time now, how long a place is held and the window (all milliseconds),
/// a name for this lookup, then one limit per pair. Running lookups count as
/// if they had failed, so many at once cannot get past the limit. Returns as
/// `COUNT_LUA` does.
const TRY_LUA: &str = r"
local wait = 0
for i = 1, #KEYS / 2 do
  local counter, trying = KEYS[2 * i - 1], KEYS[2 * i]
  local limit = tonumber(ARGV[4 + i])
  redis.call('ZREMRANGEBYSCORE', trying, '-inf', ARGV[1])
  local held = tonumber(redis.call('GET', counter) or '0')
  if not held then
    return -1
  end
  if held >= limit then
    local left = redis.call('PTTL', counter)
    if left < 0 then
      redis.call('PEXPIRE', counter, ARGV[3])
      left = tonumber(ARGV[3])
    end
    wait = math.max(wait, left, 1)
  elseif held + redis.call('ZCARD', trying) >= limit then
    local first = redis.call('ZRANGE', trying, 0, 0, 'WITHSCORES')
    wait = math.max(wait, tonumber(first[2]) - tonumber(ARGV[1]), 1)
  end
end
if wait > 0 then
  return wait
end
for i = 1, #KEYS / 2 do
  redis.call('ZADD', KEYS[2 * i], tonumber(ARGV[1]) + tonumber(ARGV[2]), ARGV[4])
  redis.call('PEXPIRE', KEYS[2 * i], ARGV[2])
end
return 0
";

static COUNT: LazyLock<Script> = LazyLock::new(|| Script::new(COUNT_LUA));
static TRY: LazyLock<Script> = LazyLock::new(|| Script::new(TRY_LUA));

// Guards

/// The home server behind `x-tv-home-token`, whatever its state and whether
/// or not Sloga TV is switched on: a server that is unlinked, or whose owner
/// is suspended, still has to be told so.
///
/// 401 when the header is missing, malformed or unknown, 410 `TvReplaced` when
/// another computer has taken the server over, 500 when the database could not
/// be asked. A server closes itself on the first two, so a failure must never
/// look like one of them.
#[derive(Debug)]
pub struct TvHomeAuth {
    pub server: TvServer,
}

/// The TV behind `x-tv-device-token` and the user it belongs to.
///
/// 401 as for a home server. 403 when the credential is good and the user may
/// not use Sloga TV now: switched off, not on the allow-list, an account that
/// is not in good standing, a bot or a guest. A TV keeps its credential on a
/// 403.
#[derive(Debug)]
pub struct TvDeviceAuth {
    pub device: TvDevice,
    pub user: User,
}

async fn home_auth(
    db: &Database,
    cfg: &FeaturesTv,
    credential: Option<&str>,
) -> Result<TvHomeAuth> {
    let credential = credential
        .filter(|credential| is_home_credential(credential))
        .ok_or_else(|| create_error!(InvalidSession))?;

    let credential_hash = secret_hash(credential);
    match db.fetch_tv_server_by_credential(&credential_hash).await {
        Ok(Some(server)) => Ok(TvHomeAuth { server }),
        Ok(None) => Err(home_refusal(db, cfg, &credential_hash).await),
        Err(error) => Err(guard_failed(error)),
    }
}

/// The answer for the credential of a home server, given by its hash, that no
/// server has (any more)
///
/// `TvReplaced` when another computer has taken the server over: that one
/// serves there now, and this one stops for everyone. `InvalidSession` for any
/// other, and while Sloga TV is switched off: a computer could not be linked
/// again then. A failed read is `InternalError`, never one of the two.
pub async fn home_refusal(db: &Database, cfg: &FeaturesTv, credential_hash: &str) -> Error {
    if !cfg.active() {
        return create_error!(InvalidSession);
    }

    match db.is_tv_credential_replaced(credential_hash).await {
        Ok(true) => create_error!(TvReplaced),
        Ok(false) => create_error!(InvalidSession),
        Err(error) => guard_failed(error),
    }
}

async fn device_auth(
    db: &Database,
    cfg: &FeaturesTv,
    credential: Option<&str>,
    now: i64,
) -> Result<TvDeviceAuth> {
    let credential = credential
        .filter(|credential| is_device_credential(credential))
        .ok_or_else(|| create_error!(InvalidSession))?;

    if !cfg.active() {
        return Err(feature_disabled());
    }

    let device = db
        .fetch_tv_device_by_credential(&secret_hash(credential))
        .await
        .map_err(guard_failed)?
        .filter(|device| device.kind == TvDeviceKind::Tv)
        .ok_or_else(|| create_error!(InvalidSession))?;

    let user = match db.fetch_user(&device.user_id).await {
        Ok(user) => user,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => {
            return Err(create_error!(TvNoAccess))
        }
        Err(error) => return Err(guard_failed(error)),
    };

    if user.is_guest() {
        return Err(create_error!(GuestNotAllowed));
    }
    if standing_of(db, &user).await.map_err(guard_failed)? != TvStanding::Ok {
        return Err(create_error!(TvNoAccess));
    }
    permitted(cfg, &user)?;

    if now.saturating_sub(device.last_seen) > TOUCH_AFTER_MS {
        // Only shown in the list of devices: not worth a refusal
        if let Err(error) = db.touch_tv_device(&device.id, now).await {
            log::error!("tv: the last use of a device was not stored: {error:?}");
        }
    }

    Ok(TvDeviceAuth { device, user })
}

/// Whether this text has the form of a TV's credential
fn is_device_credential(credential: &str) -> bool {
    credential
        .strip_prefix(DEVICE_SECRET_PREFIX)
        .is_some_and(|random| {
            random.len() == DEVICE_SECRET_LENGTH
                && random
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

/// A database failure inside a guard
fn guard_failed(error: Error) -> Error {
    log::error!("tv: a credential could not be checked: {error:?}");
    create_error!(InternalError)
}

fn guard_status(error: &Error) -> Status {
    match error.error_type {
        ErrorType::FeatureDisabled { .. }
        | ErrorType::GuestNotAllowed
        | ErrorType::IsBot
        | ErrorType::TvNoAccess => Status::Forbidden,
        ErrorType::TvReplaced => Status::Gone,
        _ => credential_error_status(error),
    }
}

fn guard_outcome<T>(request: &Request<'_>, result: Result<T>) -> Outcome<T, Error> {
    match result {
        Ok(value) => Outcome::Success(value),
        Err(error) => {
            note_guard_refusal(request, &error);
            Outcome::Error((guard_status(&error), error))
        }
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for TvHomeAuth {
    type Error = Error;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let db = request.rocket().state::<Database>().expect("`Database`");
        let credential = request.headers().get_one(HOME_HEADER);
        let cfg = config().await.features.tv;

        guard_outcome(request, home_auth(db, &cfg, credential).await)
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for TvDeviceAuth {
    type Error = Error;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let db = request.rocket().state::<Database>().expect("`Database`");
        let credential = request.headers().get_one(DEVICE_HEADER);
        let cfg = config().await.features.tv;

        guard_outcome(request, device_auth(db, &cfg, credential, now_ms()).await)
    }
}

/// A credential in a header, as the API description shows it
fn header_scheme(name: &str, header: &str, description: &str) -> RequestHeaderInput {
    RequestHeaderInput::Security(
        name.to_owned(),
        SecurityScheme {
            data: SecuritySchemeData::ApiKey {
                name: header.to_owned(),
                location: "header".to_owned(),
            },
            description: Some(description.to_owned()),
            extensions: Default::default(),
        },
        std::iter::once((name.to_owned(), vec![])).collect(),
    )
}

impl OpenApiFromRequest<'_> for TvHomeAuth {
    fn from_request_input(
        _gen: &mut OpenApiGenerator,
        _name: String,
        _required: bool,
    ) -> revolt_rocket_okapi::Result<RequestHeaderInput> {
        Ok(header_scheme(
            "TV Home Token",
            HOME_HEADER,
            "Used to authenticate as a home server.",
        ))
    }
}

impl OpenApiFromRequest<'_> for TvDeviceAuth {
    fn from_request_input(
        _gen: &mut OpenApiGenerator,
        _name: String,
        _required: bool,
    ) -> revolt_rocket_okapi::Result<RequestHeaderInput> {
        Ok(header_scheme(
            "TV Device Token",
            DEVICE_HEADER,
            "Used to authenticate as a TV.",
        ))
    }
}

/// Where a request comes from, as the proxy in front reports it. Used for
/// counting, for display and for the same-network hint, never for access.
pub struct TvCaller {
    /// The caller's network, for counting and comparing: an IPv4 address as it
    /// is, also when it came written as IPv6; any other IPv6 address as its
    /// /64, which one home line holds as a whole. A request without a usable
    /// address has the unspecified one, so that all of them count together.
    pub ip: String,
    /// Two letters, when Cloudflare is trusted and knows it
    pub country: Option<String>,
}

impl TvCaller {
    /// The only form the caller's address is stored, compared and counted in:
    /// the hash of its network, for IPv6 followed by a dot and the hash of the
    /// /48 the network is in
    pub fn ip_hash(&self, cfg: &FeaturesTv) -> String {
        let network = ip_hash(&cfg.code_key, &self.ip);
        match ipv6_block(&self.ip) {
            Some(block) => format!("{network}.{}", ip_hash(&cfg.code_key, &block)),
            None => network,
        }
    }
}

/// The /48 a /64 from `network_of` is in; `None` for an IPv4 address
fn ipv6_block(network: &str) -> Option<String> {
    let (block, _) = network.strip_suffix("::/64")?.rsplit_once(':')?;
    Some(format!("{block}::/48"))
}

impl std::fmt::Debug for TvCaller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field has to be dealt with here
        let TvCaller { ip: _, country } = self;
        f.debug_struct("TvCaller")
            .field("ip", &"<redacted>")
            .field("country", country)
            .finish()
    }
}

/// The network of an address; see `TvCaller::ip`
fn network_of(address: &str) -> String {
    match address.trim().parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V4(ip)) => ip.to_string(),
        Ok(IpAddr::V6(ip)) => {
            let [a, b, c, d, ..] = ip.segments();
            format!("{a:x}:{b:x}:{c:x}:{d:x}::/64")
        }
        Err(_) => Ipv4Addr::UNSPECIFIED.to_string(),
    }
}

/// The caller's country as Cloudflare reports it. Without Cloudflare in front
/// any client could send the header, so it is read only when Cloudflare is
/// trusted. `XX` (unknown) and `T1` (Tor) are not countries.
fn country_of(trust_cloudflare: bool, header: Option<&str>) -> Option<String> {
    header
        .filter(|_| trust_cloudflare)
        .filter(|code| code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()))
        .map(str::to_ascii_uppercase)
        .filter(|code| code != "XX")
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for TvCaller {
    type Error = std::convert::Infallible;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let trust = config().await.api.security.trust_cloudflare;

        Outcome::Success(TvCaller {
            ip: network_of(&to_real_ip(request).await),
            country: country_of(trust, request.headers().get_one(CF_IP_COUNTRY)),
        })
    }
}

/// Set by the proxy, not the client: nothing to document
impl OpenApiFromRequest<'_> for TvCaller {
    fn from_request_input(
        _gen: &mut OpenApiGenerator,
        _name: String,
        _required: bool,
    ) -> revolt_rocket_okapi::Result<RequestHeaderInput> {
        Ok(RequestHeaderInput::None)
    }
}

// Checks every route starts with

fn feature_disabled() -> Error {
    create_error!(FeatureDisabled {
        feature: "tv".to_string()
    })
}

fn permitted(cfg: &FeaturesTv, user: &User) -> Result<()> {
    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }
    if !cfg.active() || !cfg.allows(&user.id) {
        return Err(feature_disabled());
    }
    Ok(())
}

/// Refuse anyone who may not use Sloga TV. Returns its settings.
pub async fn gate(user: &User) -> Result<FeaturesTv> {
    let cfg = config().await.features.tv;
    permitted(&cfg, user)?;
    Ok(*cfg)
}

/// As `gate`, for a route without a login: only whether it is switched on
pub async fn gate_open() -> Result<FeaturesTv> {
    let cfg = config().await.features.tv;
    if !cfg.active() {
        return Err(feature_disabled());
    }
    Ok(*cfg)
}

/// A JSON body that may hold a code or a secret. Works as `Json` does, except
/// that Rocket writes the error of a failed body to the log, and the one of
/// `Json` repeats the whole body.
pub struct TvBody<T>(pub T);

#[rocket::async_trait]
impl<'r, T: Deserialize<'r>> FromData<'r> for TvBody<T> {
    type Error = &'static str;

    async fn from_data(
        request: &'r Request<'_>,
        data: Data<'r>,
    ) -> rocket::data::Outcome<'r, Self> {
        match Json::<T>::from_data(request, data).await {
            AnyOutcome::Success(Json(body)) => AnyOutcome::Success(TvBody(body)),
            AnyOutcome::Error((status, _)) => {
                AnyOutcome::Error((status, "the body could not be read"))
            }
            AnyOutcome::Forward(forward) => AnyOutcome::Forward(forward),
        }
    }
}

impl<'r, T: JsonSchema + Deserialize<'r>> OpenApiFromData<'r> for TvBody<T> {
    fn request_body(gen: &mut OpenApiGenerator) -> revolt_rocket_okapi::Result<RequestBody> {
        Json::<T>::request_body(gen)
    }
}

/// Validate a request body. The error names the fields that are wrong and
/// never repeats what was sent.
pub fn checked<T: Validate>(data: &T) -> Result<()> {
    data.validate().map_err(|errors| {
        let mut names = BTreeSet::new();
        field_names("", &errors, &mut names);

        create_error!(FailedValidation {
            error: names.into_iter().collect::<Vec<_>>().join(", ")
        })
    })
}

/// Collect the names of the fields in `errors`, `outer.inner` for one inside
/// another
fn field_names(prefix: &str, errors: &ValidationErrors, names: &mut BTreeSet<String>) {
    for (field, kind) in errors.errors() {
        let name = format!("{prefix}{field}");
        match kind {
            ValidationErrorsKind::Field(_) => {
                names.insert(name);
            }
            ValidationErrorsKind::Struct(inner) => {
                field_names(&format!("{name}."), inner, names);
            }
            ValidationErrorsKind::List(entries) => {
                for inner in entries.values() {
                    field_names(&format!("{name}."), inner, names);
                }
            }
        }
    }
}

// Servers

/// The caller's own server. `NotFound` for someone else's and for one that is
/// being unlinked.
pub async fn own_server(db: &Database, id: &str, user: &User) -> Result<TvServer> {
    let server = db.fetch_tv_server(id).await?;
    if server.owner_id != user.id || server.state == TvServerState::Deleting {
        return Err(create_error!(NotFound));
    }
    Ok(server)
}

/// A server someone may watch on
#[derive(Debug)]
pub struct TvAccess {
    pub server: TvServer,
    pub owner: User,
    /// `None` for the owner
    pub share: Option<TvShare>,
}

impl TvAccess {
    /// What the home server knows this viewer by
    pub fn grant_id(&self) -> &str {
        match &self.share {
            Some(share) => &share.grant_id,
            None => &self.server.id,
        }
    }
}

/// A server `user` owns or was given and accepted. `NotFound` in every other
/// case: no such server, one that is being unlinked, no share, a block in
/// either direction, or an owner who is gone.
pub async fn access(db: &Database, id: &str, user: &User) -> Result<TvAccess> {
    let server = db.fetch_tv_server(id).await?;
    if server.owner_id == user.id {
        return allowed(server, user.clone(), None, user);
    }

    let share = db
        .fetch_tv_share(id, &user.id)
        .await?
        .ok_or_else(|| create_error!(NotFound))?;
    let owner = db.fetch_user(&server.owner_id).await?;
    allowed(server, owner, Some(share), user)
}

/// The rules of `access`, for rows that were read already
fn allowed(server: TvServer, owner: User, share: Option<TvShare>, user: &User) -> Result<TvAccess> {
    let good = server.state != TvServerState::Deleting
        && !is_gone(&owner)
        && match &share {
            Some(share) => {
                share.state == TvShareState::Accepted
                    && !blocks(user, &owner.id)
                    && !blocks(&owner, &user.id)
            }
            None => server.owner_id == user.id,
        };

    if good {
        Ok(TvAccess {
            server,
            owner,
            share,
        })
    } else {
        Err(create_error!(NotFound))
    }
}

/// Whether only the empty shell of a deleted account is left
fn is_gone(user: &User) -> bool {
    user.flags.unwrap_or_default() & v0::UserFlags::Deleted as i32 != 0
}

/// Whether either of the two has blocked the other, as far as this row says
fn blocks(user: &User, other: &str) -> bool {
    matches!(
        user.relationship_with(other),
        RelationshipStatus::Blocked | RelationshipStatus::BlockedOther
    )
}

fn is_online(server: &TvServer, now: i64) -> bool {
    server
        .last_seen
        .is_some_and(|seen| now.saturating_sub(seen) < ONLINE_MS)
}

/// A server as this caller sees it
pub async fn server_view(
    db: &Database,
    cfg: &FeaturesTv,
    access: &TvAccess,
    now: i64,
) -> Result<v0::TvServerView> {
    let TvAccess {
        server,
        owner,
        share,
    } = access;

    let state = if server.state == TvServerState::Suspended {
        v0::TvServerViewState::Suspended
    } else if !cfg.allows(&owner.id) || standing_of(db, owner).await? != TvStanding::Ok {
        v0::TvServerViewState::Paused
    } else if server.state == TvServerState::Pending {
        v0::TvServerViewState::Pending
    } else {
        v0::TvServerViewState::Active
    };

    let viewer_paused = match share {
        Some(share) => standing(db, &share.id.user).await? != TvStanding::Ok,
        None => false,
    };
    let open = !viewer_paused
        && matches!(
            state,
            v0::TvServerViewState::Active | v0::TvServerViewState::Pending
        );
    let host = open.then(|| server_host(&server.label, &cfg.domain));

    let mut view = v0::TvServerView {
        id: server.id.clone(),
        name: server.name.clone(),
        owner: v0::TvOwner {
            id: owner.id.clone(),
            username: owner.username.clone(),
        },
        mine: share.is_none(),
        state,
        online: is_online(server, now),
        last_seen: server.last_seen,
        url: host.as_deref().and_then(|host| published_url(server, host)),
        host,
        version: Some(server.version.clone()).filter(|version| !version.is_empty()),
        update_required: false,
        problem: None,
        removals_waiting: None,
        notices: None,
        key_waiting_fingerprint: None,
        libraries: share.as_ref().map(|share| share.libraries.clone()),
    };

    if share.is_none() {
        let removed = db
            .fetch_tv_shares_by_server(&server.id)
            .await?
            .iter()
            .filter(|share| share.state == TvShareState::Removed)
            .count();

        // Before the first check-in the version is not known, so not too old
        view.update_required = server.last_seen.is_some() && outdated(cfg, &server.version);
        view.problem = server.problem.map(|problem| match problem {
            TvHomeProblem::MediaServerDown => v0::TvHomeProblem::MediaServerDown,
            TvHomeProblem::ApplyFailed => v0::TvHomeProblem::ApplyFailed,
        });
        view.removals_waiting = Some(removed as i64);
        view.notices = Some(
            server
                .notices
                .iter()
                .map(|notice| v0::TvNotice {
                    kind: match notice.kind {
                        TvNoticeKind::SignedOutEverywhere => v0::TvNoticeKind::SignedOutEverywhere,
                        TvNoticeKind::PasswordChanged => v0::TvNoticeKind::PasswordChanged,
                        TvNoticeKind::NewKeyWaiting => v0::TvNoticeKind::NewKeyWaiting,
                        TvNoticeKind::NetworkChanged => v0::TvNoticeKind::NetworkChanged,
                    },
                    at: notice.at,
                })
                .chain(server.replaced_at.map(|at| v0::TvNotice {
                    kind: v0::TvNoticeKind::ComputerReplaced,
                    at,
                }))
                .collect(),
        );
        view.key_waiting_fingerprint = db
            .fetch_tv_certificate(&server.id)
            .await?
            .and_then(|certificate| waiting_key(server, &certificate).map(str::to_string));
    }

    Ok(view)
}

/// Fingerprint of the key that waits for the owner of this server, who is shown
/// this one and can decide about no other
///
/// It counts while the server still has the key it replaces, or has it already
/// because the approval was cut short. With any third key on the server it was
/// left behind by a computer that another one has replaced since.
pub fn waiting_key<'a>(server: &TvServer, certificate: &'a TvCertificate) -> Option<&'a str> {
    let waiting = certificate.pending_fingerprint.as_deref()?;
    let on_server =
        [certificate.key_fingerprint.as_str(), waiting].contains(&server.key_fingerprint.as_str());

    (on_server && certificate.state == TvCertState::WaitingOwner).then_some(waiting)
}

/// Whether a check of the server's address from outside is on record.
///
/// A computer that has just taken a server over has none, though the address
/// of the one before it can still be published, or even be its own.
pub fn address_checked(server: &TvServer) -> bool {
    server.probe.is_some()
}

/// Where to reach a server from outside: its address was checked and is
/// published, and one of its own ports is open
fn published_url(server: &TvServer, host: &str) -> Option<String> {
    if server.applied_ip.is_none() || !address_checked(server) {
        return None;
    }

    let port = u16::try_from(server.port?).ok()?;
    allowed_ports(server).contains(&port).then(|| match port {
        443 => format!("https://{host}"),
        _ => format!("https://{host}:{port}"),
    })
}

/// The servers `user` owns and the ones shared with them, each oldest first
pub async fn servers_for(
    db: &Database,
    cfg: &FeaturesTv,
    user: &User,
    now: i64,
) -> Result<(Vec<v0::TvServerView>, Vec<v0::TvServerView>)> {
    let mut own = vec![];
    for server in db.fetch_tv_servers_by_owner(&user.id).await? {
        if let Ok(access) = allowed(server, user.clone(), None, user) {
            own.push(server_view(db, cfg, &access, now).await?);
        }
    }

    let mut shares: HashMap<String, TvShare> = db
        .fetch_tv_shares_by_user(&user.id)
        .await?
        .into_iter()
        .filter(|share| share.state == TvShareState::Accepted)
        .map(|share| (share.id.server.clone(), share))
        .collect();

    let ids: Vec<String> = shares.keys().cloned().collect();
    let mut shared = vec![];
    for server in db.fetch_tv_servers(&ids).await? {
        let Some(share) = shares.remove(&server.id) else {
            continue;
        };
        let owner = match db.fetch_user(&server.owner_id).await {
            Ok(owner) => owner,
            Err(error) if matches!(error.error_type, ErrorType::NotFound) => continue,
            Err(error) => return Err(error),
        };
        if let Ok(access) = allowed(server, owner, Some(share), user) {
            shared.push(server_view(db, cfg, &access, now).await?);
        }
    }

    Ok((own, shared))
}

// Requests to a home server

/// Ask a home server to let a device in. Asking for the same sign-in again
/// returns the request made the first time.
pub async fn start_sign_in(
    db: &Database,
    access: &TvAccess,
    user_id: &str,
    device: &TvDevice,
    data: &v0::DataTvSignIn,
    now: i64,
) -> Result<v0::TvSignIn> {
    let v0::DataTvSignIn {
        code,
        secret_hash: device_secret_hash,
    } = data;
    let server = &access.server;

    let request = db
        .insert_tv_request(&TvRequest {
            id: secret_hash(&format!(
                "sloga-tv-sign-in-v1\n{}\n{}\n{code}\n{device_secret_hash}",
                server.id, device.id
            )),
            server_id: server.id.clone(),
            kind: TvRequestKind::ApproveCode,
            user_id: user_id.to_string(),
            grant_id: access.grant_id().to_string(),
            device_id: device.id.clone(),
            device_name: device.name.clone(),
            code: code.clone(),
            secret_hash: device_secret_hash.clone(),
            outcome: None,
            sessions: None,
            libraries: None,
            created_at: now,
            expires_at: now + REQUEST_TTL_MS,
        })
        .await?;

    Ok(v0::TvSignIn {
        state: request_state(&request, server, now),
        request_id: request.id,
    })
}

/// A request the caller made. `NotFound` for one of another person, device,
/// server or kind, and for one that expired. `device_id` is `None` only where
/// a request belongs to a person rather than to a device.
pub async fn read_request(
    db: &Database,
    server: &TvServer,
    request_id: &str,
    user_id: &str,
    device_id: Option<&str>,
    kind: TvRequestKind,
    now: i64,
) -> Result<TvRequest> {
    db.fetch_tv_request(request_id)
        .await?
        .filter(|request| {
            request.server_id == server.id
                && request.user_id == user_id
                && device_id.map_or(true, |device_id| request.device_id == device_id)
                && request.kind == kind
                && request.expires_at > now
        })
        .ok_or_else(|| create_error!(NotFound))
}

/// How far a home server is with a request
pub fn request_state(request: &TvRequest, server: &TvServer, now: i64) -> v0::TvRequestState {
    match request.outcome {
        Some(TvRequestOutcome::Approved) => v0::TvRequestState::Ready,
        Some(TvRequestOutcome::Mismatch | TvRequestOutcome::Expired | TvRequestOutcome::Failed) => {
            v0::TvRequestState::Failed
        }
        None if is_online(server, now) => v0::TvRequestState::Waiting,
        None => v0::TvRequestState::Offline,
    }
}

// Counters

/// A Redis key for this subject. Holds a hash, so neither an id nor an address
/// can be read from it.
fn key(name: &str, subject: &str) -> String {
    format!("tv:{name}:{}", secret_hash(subject))
}

/// The counters a code is tried under, with their limits
fn code_counters(user_id: &str, ip_hash: &str) -> [(String, i64); 2] {
    [
        (key("code:user", user_id), WRONG_CODES_PER_USER),
        (key("code:net", ip_hash), WRONG_CODES_PER_NETWORK),
    ]
}

/// What a script's answer means; `None` when Redis gave none
fn verdict(answer: Option<i64>) -> Result<()> {
    match answer {
        Some(0) => Ok(()),
        Some(wait_ms) if wait_ms > 0 => Err(create_error!(TvTooManyAttempts {
            retry_after: (wait_ms as u64).div_ceil(1000)
        })),
        _ => {
            log::error!("tv: refused: a counter could not be read");
            Err(create_error!(InternalError))
        }
    }
}

/// Raise every counter, or none and refuse. `trying` are the sets that lose the
/// entry of a lookup that has ended.
async fn count(counters: &[(String, i64)], trying: &[String]) -> Result<()> {
    let mut invocation = COUNT.prepare_invoke();
    invocation.arg(WINDOW_MS).arg(now_ms());
    for (key, limit) in counters {
        invocation.key(key).arg(*limit);
    }
    for key in trying {
        invocation.key(key);
    }

    let answer = async {
        let mut conn = get_connection().await.ok()?.into_inner();
        invocation.invoke_async::<_, i64>(&mut conn).await.ok()
    };
    verdict(answer.await)
}

/// The sets of running lookups that belong to the counters of `wrong_code`
fn running_lookups(user_id: &str, ip_hash: &str) -> [String; 2] {
    code_counters(user_id, ip_hash).map(|(key, _)| format!("{key}:trying"))
}

/// Count a wrong code. Always an error, the one to answer with:
/// `TvCodeInvalid`, or `TvTooManyAttempts` when there was no room left.
pub async fn wrong_code(user_id: &str, ip_hash: &str) -> Result<()> {
    let wrong = code_counters(user_id, ip_hash).map(|(key, limit)| (format!("{key}:wrong"), limit));

    count(&wrong, &running_lookups(user_id, ip_hash)).await?;
    Err(create_error!(TvCodeInvalid))
}

/// Give back the attempt `may_try_code` took, once its lookup found the code.
/// Only wrong codes count.
pub async fn right_code(user_id: &str, ip_hash: &str) -> Result<()> {
    count(&[], &running_lookups(user_id, ip_hash)).await
}

/// Whether this account and network may look up another code. Call it before
/// every lookup, then `right_code` when the lookup finds the code and
/// `wrong_code` when it does not.
///
/// A lookup holds a place in the count while it runs, so lookups at the same
/// time cannot get past the limit together. The place of one that never ended
/// expires by itself.
pub async fn may_try_code(user_id: &str, ip_hash: &str) -> Result<()> {
    let counters = code_counters(user_id, ip_hash);

    let mut invocation = TRY.prepare_invoke();
    invocation
        .arg(now_ms())
        .arg(TRYING_MS)
        .arg(WINDOW_MS)
        .arg(Ulid::new().to_string());
    for (key, limit) in &counters {
        invocation
            .key(format!("{key}:wrong"))
            .key(format!("{key}:trying"))
            .arg(*limit);
    }

    let answer = async {
        let mut conn = get_connection().await.ok()?.into_inner();
        invocation.invoke_async::<_, i64>(&mut conn).await.ok()
    };
    verdict(answer.await)
}

/// Count a new pairing against the network that asks for one, and for IPv6
/// against the /48 around it. `ip_hash` is what `TvCaller::ip_hash` returned.
pub async fn count_new_pairing(ip_hash: &str) -> Result<()> {
    let (network, block) = match ip_hash.split_once('.') {
        Some((network, block)) => (network, Some(block)),
        None => (ip_hash, None),
    };

    let mut counters = vec![(key("pair:net", network), PAIRINGS_PER_NETWORK)];
    if let Some(block) = block {
        counters.push((key("pair:block", block), PAIRINGS_PER_IPV6_BLOCK));
    }
    count(&counters, &[]).await
}

/// Count a sign-in request against the account on this server and against the
/// device
pub async fn count_sign_in(user_id: &str, server_id: &str, device_id: &str) -> Result<()> {
    count(
        &[
            (
                key("sign_in:user", &format!("{user_id}\n{server_id}")),
                SIGN_INS_PER_USER_AND_SERVER,
            ),
            (key("sign_in:device", device_id), SIGN_INS_PER_DEVICE),
        ],
        &[],
    )
    .await
}

// Events

/// Tell a person's apps to fetch something again
pub async fn notify_user(user_id: &str, kind: v0::TvUpdateKind, server_id: Option<&str>) {
    EventV1::TvUpdate {
        kind,
        server_id: server_id.map(str::to_string),
    }
    .private(user_id.to_string())
    .await;
}

/// `notify_user` for the owner of a server and everyone who accepted a share.
/// A failure to read the shares is logged; the owner is told anyway.
pub async fn notify_server(db: &Database, server: &TvServer, kind: v0::TvUpdateKind) {
    notify_user(&server.owner_id, kind.clone(), Some(&server.id)).await;

    match db.fetch_tv_shares_by_server(&server.id).await {
        Ok(shares) => {
            for share in shares {
                if share.state == TvShareState::Accepted {
                    notify_user(&share.id.user, kind.clone(), Some(&server.id)).await;
                }
            }
        }
        Err(error) => log::error!("tv: the viewers of a server were not told: {error:?}"),
    }
}

/// Rows for the tests of the TV routes
#[cfg(test)]
pub mod testing {
    use iso8601_timestamp::Timestamp;
    use revolt_config::{overwrite_config, Settings};
    use revolt_database::{
        now_ms, Account, Database, DeletionInfo, EmailVerification, PartialUser, Relationship,
        RelationshipStatus, TvDevice, TvDeviceKind, TvServer, TvServerState, TvShare, TvShareKey,
        TvShareState, User,
    };
    use revolt_tv::codes::{new_label, new_secret, secret_hash, DEVICE_SECRET_PREFIX};
    use ulid::Ulid;

    /// Switch Sloga TV on for everyone, then apply `edit`. Once per process,
    /// and before anything reads the settings.
    pub async fn tv_on(edit: impl FnOnce(&mut Settings)) {
        overwrite_config(|settings| {
            settings.features.tv.enabled = true;
            settings.features.tv.allowed_users = vec!["*".to_string()];
            settings.features.tv.code_key = "ab".repeat(32);
            edit(settings);
        })
        .await;
        assert!(revolt_config::config().await.features.tv.active());
    }

    /// Everything set for everyone, and the switch off
    pub async fn tv_off() {
        overwrite_config(|settings| {
            settings.features.tv.enabled = false;
            settings.features.tv.allowed_users = vec!["*".to_string()];
            settings.features.tv.code_key = "ab".repeat(32);
        })
        .await;
        assert!(revolt_config::config().await.features.tv.allows("anyone"));
    }

    pub fn id() -> String {
        Ulid::new().to_string()
    }

    /// A stored user in good standing, changed by `edit` first
    pub async fn person_with(db: &Database, id: String, edit: impl FnOnce(&mut User)) -> User {
        let mut user = User {
            username: format!("name-{id}"),
            discriminator: "0001".to_string(),
            id,
            ..Default::default()
        };
        edit(&mut user);
        db.insert_user(&user).await.expect("a user");
        account(db, &user.id, false, None).await;
        user
    }

    pub async fn person(db: &Database) -> User {
        person_with(db, id(), |_| {}).await
    }

    /// Store the account of a user in this state
    pub async fn account(db: &Database, id: &str, disabled: bool, deletion: Option<DeletionInfo>) {
        db.save_account(&Account {
            id: id.to_string(),
            email: format!("{id}@example.test"),
            email_normalised: format!("{id}@example.test"),
            password: "hash".to_string(),
            disabled,
            verification: EmailVerification::Verified,
            password_reset: None,
            deletion: None,
            lockout: None,
            mfa: Default::default(),
            google_id: None,
            apple_id: None,
            password_absent: false,
            email_absent: false,
        })
        .await
        .expect("an account");
        db.set_account_deletion(id, deletion)
            .await
            .expect("an account state");
    }

    pub fn scheduled() -> Option<DeletionInfo> {
        Some(DeletionInfo::Scheduled {
            after: Timestamp::now_utc(),
        })
    }

    /// Write one side of a relationship
    pub async fn relate(db: &Database, user: &str, other: &str, status: RelationshipStatus) {
        db.update_user(
            user,
            &PartialUser {
                relations: Some(vec![Relationship {
                    id: other.to_string(),
                    status,
                    note: None,
                }]),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("a relationship");
    }

    /// A server that checked in just now
    pub fn server(owner: &str) -> TvServer {
        TvServer {
            id: id(),
            owner_id: owner.to_string(),
            name: "Living room".to_string(),
            label: new_label(),
            credential_hash: secret_hash(&id()),
            public_key: "key".to_string(),
            key_fingerprint: "print".to_string(),
            state: TvServerState::Active,
            desired_version: 1,
            desired_digest: "digest".to_string(),
            acked_version: 1,
            high_port: 23456,
            port: Some(443),
            version: "1.0.0".to_string(),
            created_at: now_ms(),
            last_seen: Some(now_ms()),
            desired_ip: None,
            applied_ip: None,
            probe: None,
            dns_claimed_at: None,
            notices: vec![],
            problem: None,
            high_port_changed_at: None,
            replaced_at: None,
            replaced_credentials: vec![],
        }
    }

    pub async fn stored_server(
        db: &Database,
        owner: &str,
        edit: impl FnOnce(&mut TvServer),
    ) -> TvServer {
        let mut server = server(owner);
        edit(&mut server);
        assert!(db.insert_tv_server(&server).await.expect("a server"));
        server
    }

    /// Store a share and bring it to this state
    pub async fn share(db: &Database, server: &str, user: &str, state: TvShareState) -> TvShare {
        assert!(db
            .invite_tv_share(&TvShare {
                id: TvShareKey {
                    server: server.to_string(),
                    user: user.to_string(),
                },
                grant_id: id(),
                state: TvShareState::Pending,
                libraries: vec!["films".to_string()],
                created_at: now_ms(),
                owes_removal: false,
                removed_in: None,
            })
            .await
            .expect("an invite"));
        if state != TvShareState::Pending {
            db.accept_tv_share(server, user)
                .await
                .expect("an answer")
                .expect("an accepted share");
        }
        if state == TvShareState::Removed {
            assert!(db.end_tv_share(server, user).await.expect("a removal"));
        }
        db.fetch_tv_share(server, user)
            .await
            .expect("an answer")
            .expect("a share")
    }

    /// Store a TV of this user; returns it with its credential
    pub async fn tv(db: &Database, user: &str) -> (TvDevice, String) {
        let credential = new_secret(DEVICE_SECRET_PREFIX);
        let device = TvDevice {
            id: id(),
            user_id: user.to_string(),
            kind: TvDeviceKind::Tv,
            credential_hash: Some(secret_hash(&credential)),
            session_id: None,
            name: "Den TV".to_string(),
            created_at: now_ms(),
            last_seen: now_ms(),
        };
        assert!(db.insert_tv_device(&device).await.expect("a device"));
        (device, credential)
    }
}

#[cfg(test)]
mod tests {
    use redis_kiss::redis;
    use revolt_database::{
        mongodb::bson::doc, BotInformation, GuestInfo, Session, TvComputerChange, TvNotice,
        TvProbe, TV_REPLACED_KEPT,
    };
    use revolt_tv::codes::{new_secret, HOME_SECRET_PREFIX};
    use rocket::futures::future::join_all;
    use rocket::http::{ContentType, Header};
    use rocket::local::asynchronous::Client;

    use super::testing::*;
    use super::*;
    use crate::routes::session::revoke_all::tv_tests::{make_read_only, make_writable};
    use crate::util::test::{rt, TestHarness};

    /// The type of the error, or "ok"
    fn outcome<T>(result: Result<T>) -> String {
        match result {
            Ok(_) => "ok".to_string(),
            Err(error) => format!("{:?}", error.error_type),
        }
    }

    /// The wait a refusal names; panics on any other answer
    fn wait<T>(result: Result<T>) -> u64 {
        match result.map(|_| ()).map_err(|error| error.error_type) {
            Err(ErrorType::TvTooManyAttempts { retry_after }) => retry_after,
            other => panic!("expected TvTooManyAttempts, got {:?}", other),
        }
    }

    // Guards

    #[rocket::get("/home")]
    fn probe_home(auth: TvHomeAuth) -> String {
        auth.server.id
    }

    #[rocket::get("/device")]
    fn probe_device(auth: TvDeviceAuth) -> String {
        format!("{} {}", auth.device.id, auth.user.id)
    }

    #[rocket::get("/user")]
    fn probe_user(user: User) -> String {
        user.id
    }

    #[rocket::get("/session")]
    fn probe_session(session: Session) -> String {
        session.id
    }

    #[rocket::get("/why")]
    fn why_device(auth: std::result::Result<TvDeviceAuth, Error>) -> String {
        outcome(auth)
    }

    #[rocket::get("/caller")]
    fn probe_caller(caller: TvCaller) -> String {
        format!("{} {}", caller.ip, caller.country.unwrap_or_default())
    }

    #[rocket::post("/body", data = "<body>")]
    fn probe_body(
        body: std::result::Result<TvBody<v0::DataTvPairingCode>, &'static str>,
    ) -> String {
        match body {
            Ok(TvBody(data)) => data.code,
            Err(error) => error.to_string(),
        }
    }

    #[rocket::post("/strict", data = "<body>")]
    fn probe_strict_body(body: TvBody<v0::DataTvPairingCode>) -> String {
        body.0.code
    }

    async fn probes(harness: &TestHarness) -> Client {
        Client::tracked(rocket::build().manage(harness.db.clone()).mount(
            "/",
            rocket::routes![
                probe_home,
                probe_device,
                probe_user,
                probe_session,
                why_device,
                probe_caller,
                probe_body,
                probe_strict_body
            ],
        ))
        .await
        .expect("probe rocket")
    }

    async fn get(client: &Client, path: &str, headers: &[(&str, &str)]) -> (u16, String) {
        let mut request = client.get(path.to_string());
        for (name, value) in headers {
            request = request.header(Header::new(name.to_string(), value.to_string()));
        }
        let response = request.dispatch().await;
        (
            response.status().code,
            response.into_string().await.unwrap_or_default(),
        )
    }

    /// Every other place a credential could be looked for
    const OTHER_HEADERS: [&str; 6] = [
        "x-session-token",
        "x-bot-token",
        "Authorization",
        "x-mfa-ticket",
        "Cookie",
        "token",
    ];

    /// `credential` sent anywhere but in `header` is worth nothing on `path`,
    /// and in any header nothing on a route for people
    async fn only_works_in(client: &Client, path: &str, header: &str, credential: &str) {
        assert_eq!(get(client, path, &[(header, credential)]).await.0, 200);

        let cookie = format!("{header}={credential}");
        for other in OTHER_HEADERS.iter().chain(&[DEVICE_HEADER, HOME_HEADER]) {
            let value = if *other == "Cookie" {
                cookie.as_str()
            } else {
                credential
            };
            if *other != header {
                assert_eq!(
                    get(client, path, &[(*other, value)]).await.0,
                    401,
                    "{other}"
                );
            }
            for people in ["/user", "/session"] {
                assert_eq!(
                    get(client, people, &[(*other, value)]).await.0,
                    401,
                    "{people} {other}"
                );
            }
        }
        for query in [header, "token"] {
            let path = format!("{path}?{query}={credential}");
            assert_eq!(get(client, &path, &[]).await.0, 401, "{path}");
        }
    }

    /// Texts that do not have the form of a credential, though a row with
    /// their hash may exist
    fn malformed(prefix: &str, other_prefix: &str) -> Vec<String> {
        let random = "A".repeat(43);
        vec![
            "x".to_string(),
            random.clone(),
            format!("{prefix}{}", "A".repeat(42)),
            format!("{prefix}{}", "A".repeat(44)),
            format!("{prefix}{}.", "A".repeat(42)),
            format!("{other_prefix}{random}"),
        ]
    }

    /// Fails if: the home guard takes its credential from anywhere but its
    /// own header, takes a text of another form, lets the credential in on a
    /// route for people, or turns away a server that is unlinked, whose owner
    /// is suspended, or that is not on the allow-list.
    #[test]
    fn the_home_guard_takes_its_own_header_only() {
        rt().block_on(async {
            // Nobody is allowed: a server has to hear that as well
            tv_on(|settings| settings.features.tv.allowed_users = vec![]).await;
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let client = probes(&harness).await;

            let (_, session, owner) = harness.new_user().await;
            let credential = new_secret(HOME_SECRET_PREFIX);
            let server = stored_server(db, &owner.id, |server| {
                server.credential_hash = secret_hash(&credential)
            })
            .await;

            assert_eq!(
                get(&client, "/home", &[(HOME_HEADER, &credential)]).await,
                (200, server.id.clone())
            );
            only_works_in(&client, "/home", HOME_HEADER, &credential).await;

            // Missing, unknown, and the owner's own session
            assert_eq!(get(&client, "/home", &[]).await.0, 401);
            let unknown = new_secret(HOME_SECRET_PREFIX);
            assert_eq!(
                get(&client, "/home", &[(HOME_HEADER, &unknown)]).await.0,
                401
            );
            let login = ("x-session-token", session.token.as_str());
            assert_eq!(get(&client, "/user", &[login]).await.0, 200);
            assert_eq!(get(&client, "/home", &[login]).await.0, 401);
            // A login beside it changes nothing
            assert_eq!(
                get(&client, "/home", &[(HOME_HEADER, &credential), login]).await,
                (200, server.id.clone())
            );

            for text in malformed(HOME_SECRET_PREFIX, DEVICE_SECRET_PREFIX) {
                stored_server(db, &owner.id, |server| {
                    server.credential_hash = secret_hash(&text)
                })
                .await;
                assert_eq!(
                    get(&client, "/home", &[(HOME_HEADER, &text)]).await.0,
                    401,
                    "{text}"
                );
            }

            account(db, &owner.id, true, None).await;
            assert!(db.unlink_tv_server(&server.id).await.unwrap());
            assert_eq!(
                get(&client, "/home", &[(HOME_HEADER, &credential)]).await.0,
                200
            );
        })
    }

    /// Fails if: the TV guard takes its credential from anywhere but its own
    /// header, takes a text of another form or an app's row, or lets the
    /// credential in on a route for people.
    #[test]
    fn the_tv_guard_takes_its_own_header_only() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let client = probes(&harness).await;

            let (_, session, user) = harness.new_user().await;
            let (device, credential) = tv(db, &user.id).await;

            let expected = format!("{} {}", device.id, user.id);
            assert_eq!(
                get(&client, "/device", &[(DEVICE_HEADER, &credential)]).await,
                (200, expected)
            );
            only_works_in(&client, "/device", DEVICE_HEADER, &credential).await;

            assert_eq!(get(&client, "/device", &[]).await.0, 401);
            let unknown = new_secret(DEVICE_SECRET_PREFIX);
            assert_eq!(
                get(&client, "/device", &[(DEVICE_HEADER, &unknown)])
                    .await
                    .0,
                401
            );
            let login = ("x-session-token", session.token.as_str());
            assert_eq!(get(&client, "/user", &[login]).await.0, 200);
            assert_eq!(get(&client, "/device", &[login]).await.0, 401);

            for text in malformed(DEVICE_SECRET_PREFIX, HOME_SECRET_PREFIX) {
                let (mut device, _) = tv(db, &user.id).await;
                device.id = id();
                device.credential_hash = Some(secret_hash(&text));
                assert!(db.insert_tv_device(&device).await.unwrap());
                assert_eq!(
                    get(&client, "/device", &[(DEVICE_HEADER, &text)]).await.0,
                    401,
                    "{text}"
                );
            }

            // The row of an app, should it ever hold a credential
            let app_credential = new_secret(DEVICE_SECRET_PREFIX);
            assert!(db
                .insert_tv_device(&TvDevice {
                    id: id(),
                    kind: TvDeviceKind::App,
                    credential_hash: Some(secret_hash(&app_credential)),
                    session_id: Some(session.id.clone()),
                    ..device.clone()
                })
                .await
                .unwrap());
            assert_eq!(
                get(&client, "/device", &[(DEVICE_HEADER, &app_credential)])
                    .await
                    .0,
                401
            );

            // Signed out: gone at once
            assert!(db.delete_tv_device(&device.id, &user.id).await.unwrap());
            assert_eq!(
                get(&client, "/device", &[(DEVICE_HEADER, &credential)])
                    .await
                    .0,
                401
            );
        })
    }

    /// Fails if: a TV gets in for someone who may not use Sloga TV at that
    /// moment, is told 401 for it (and so drops its credential), or does not
    /// get in again once the reason is gone.
    #[test]
    fn the_tv_guard_asks_about_the_account_every_time() {
        rt().block_on(async {
            let [good, stranger, bot, guest]: [String; 4] = std::array::from_fn(|_| id());
            let allowed = vec![good.clone(), bot.clone(), guest.clone()];
            tv_on(|settings| settings.features.tv.allowed_users = allowed).await;
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let client = probes(&harness).await;

            let ask = |credential: String| {
                let client = &client;
                async move {
                    let headers = [(DEVICE_HEADER, credential.as_str())];
                    let status = get(client, "/device", &headers).await.0;
                    (status, get(client, "/why", &headers).await.1)
                }
            };
            let refused = |why: &str| (403, why.to_string());

            person_with(db, good.clone(), |_| {}).await;
            let (_, credential) = tv(db, &good).await;
            assert_eq!(ask(credential.clone()).await, (200, "ok".to_string()));

            account(db, &good, true, None).await;
            assert_eq!(ask(credential.clone()).await, refused("TvNoAccess"));
            account(db, &good, false, scheduled()).await;
            assert_eq!(ask(credential.clone()).await, refused("TvNoAccess"));
            account(db, &good, false, None).await;
            assert_eq!(ask(credential.clone()).await, (200, "ok".to_string()));

            // Not on the list
            person_with(db, stranger.clone(), |_| {}).await;
            let (_, credential) = tv(db, &stranger).await;
            let (status, why) = ask(credential).await;
            assert_eq!(status, 403);
            assert!(why.starts_with("FeatureDisabled"), "{}", why);

            person_with(db, bot.clone(), |user| {
                user.bot = Some(BotInformation {
                    owner: good.clone(),
                })
            })
            .await;
            let (_, credential) = tv(db, &bot).await;
            assert_eq!(ask(credential).await, refused("IsBot"));

            person_with(db, guest.clone(), |user| {
                user.guest = Some(GuestInfo {
                    expires_at: iso8601_timestamp::Timestamp::UNIX_EPOCH,
                    server: id(),
                    upgrading: None,
                })
            })
            .await;
            let (_, credential) = tv(db, &guest).await;
            assert_eq!(ask(credential).await, refused("GuestNotAllowed"));

            // Nobody there any more
            let (_, credential) = tv(db, &id()).await;
            assert_eq!(ask(credential).await, refused("TvNoAccess"));
        })
    }

    /// Fails if: switching Sloga TV off lets a TV in, signs it out, or locks
    /// a home server out.
    #[test]
    fn with_the_switch_off_only_home_servers_get_in() {
        rt().block_on(async {
            tv_off().await;
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let client = probes(&harness).await;

            let user = person(db).await;
            let (_, credential) = tv(db, &user.id).await;
            assert_eq!(
                get(&client, "/device", &[(DEVICE_HEADER, &credential)])
                    .await
                    .0,
                403
            );

            let credential = new_secret(HOME_SECRET_PREFIX);
            stored_server(db, &user.id, |server| {
                server.credential_hash = secret_hash(&credential)
            })
            .await;
            assert_eq!(
                get(&client, "/home", &[(HOME_HEADER, &credential)]).await.0,
                200
            );

            assert!(outcome(gate(&user).await).starts_with("FeatureDisabled"));
            assert!(outcome(gate_open().await).starts_with("FeatureDisabled"));
        })
    }

    /// What a home server's credential is refused with: the status and the
    /// `type` in the body, through the routes as they are mounted. The same at
    /// all three.
    async fn refused_at_home(harness: &TestHarness, credential: &str) -> (u16, Option<String>) {
        let client = &harness.client;
        let mut answers = vec![];
        for request in [
            client.post("/tv/home/checkin").body("{}"),
            client.post("/tv/home/certificate").body("{}"),
            client.delete("/tv/home"),
        ] {
            let response = request
                .header(ContentType::JSON)
                .header(Header::new(HOME_HEADER, credential.to_string()))
                .dispatch()
                .await;
            let status = response.status().code;
            let text = response.into_string().await.unwrap_or_default();
            assert!(!text.contains(credential) && !text.contains(&secret_hash(credential)));
            let body: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
            answers.push((status, body["type"].as_str().map(str::to_string)));
        }
        assert_eq!(answers[0], answers[1]);
        assert_eq!(answers[0], answers[2]);
        answers.remove(0)
    }

    /// Link a server and have another computer take it over. Returns the
    /// server's id and the credentials of the old and the new computer.
    async fn taken_over(db: &Database, owner: &str) -> (String, String, String) {
        let old = new_secret(HOME_SECRET_PREFIX);
        let server = stored_server(db, owner, |server| {
            server.credential_hash = secret_hash(&old);
        })
        .await;
        let new = replace_computer(db, &server.id, owner, &old).await;
        (server.id, old, new)
    }

    /// Returns the credential of the new computer
    async fn replace_computer(db: &Database, id: &str, owner: &str, old: &str) -> String {
        let new = new_secret(HOME_SECRET_PREFIX);
        let change = TvComputerChange {
            now: now_ms(),
            credential_hash: secret_hash(&new),
            public_key: "new key".to_string(),
            key_fingerprint: "new print".to_string(),
        };
        assert!(db
            .replace_tv_computer(id, owner, &secret_hash(old), &change)
            .await
            .unwrap());
        new
    }

    fn replaced() -> (u16, Option<String>) {
        (410, Some("TvReplaced".to_string()))
    }

    /// Fails if: a computer that was replaced is not told so by name, anyone
    /// else is, or it is still told so once nobody serves there any more.
    #[test]
    fn a_replaced_computer_is_told_so() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let client = probes(&harness).await;
            let owner = person(db).await;
            let (id, old, new) = taken_over(db, &owner.id).await;

            assert_eq!(refused_at_home(&harness, &old).await, replaced());
            assert_eq!(
                get(&client, "/home", &[(HOME_HEADER, &new)]).await,
                (200, id.clone())
            );
            let unknown = new_secret(HOME_SECRET_PREFIX);
            assert_eq!(refused_at_home(&harness, &unknown).await, (401, None));

            // Texts of another form are not looked up, though they are listed
            for text in malformed(HOME_SECRET_PREFIX, DEVICE_SECRET_PREFIX) {
                let server = stored_server(db, &owner.id, |server| {
                    server.replaced_credentials = vec![secret_hash(&text)]
                })
                .await;
                let listed = db.is_tv_credential_replaced(&secret_hash(&text)).await;
                assert!(listed.unwrap());
                assert_eq!(
                    get(&client, "/home", &[(HOME_HEADER, &text)]).await.0,
                    401,
                    "{text}"
                );
                db.delete_tv_server(&server.id).await.unwrap();
            }

            // Two in a row, and staff switches the server off
            let newest = replace_computer(db, &id, &owner.id, &new).await;
            db.set_tv_server_state(&id, &[TvServerState::Pending], TvServerState::Suspended)
                .await
                .unwrap()
                .unwrap();
            for credential in [&old, &new] {
                assert_eq!(refused_at_home(&harness, credential).await, replaced());
            }

            assert!(db.unlink_tv_server(&id).await.unwrap());
            assert_eq!(refused_at_home(&harness, &old).await, (401, None));
            assert_eq!(
                get(&client, "/home", &[(HOME_HEADER, &newest)]).await.0,
                200
            );
        })
    }

    /// Fails if: a computer that was replaced long ago, or whose server is gone,
    /// is still told so by name.
    #[test]
    fn a_replaced_computer_is_forgotten_in_the_end() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let owner = person(db).await;
            let (id, first, second) = taken_over(db, &owner.id).await;

            let mut newest = second.clone();
            for _ in 1..TV_REPLACED_KEPT {
                newest = replace_computer(db, &id, &owner.id, &newest).await;
            }
            assert_eq!(refused_at_home(&harness, &first).await, replaced());
            replace_computer(db, &id, &owner.id, &newest).await;
            assert_eq!(refused_at_home(&harness, &first).await, (401, None));
            assert_eq!(refused_at_home(&harness, &second).await, replaced());

            db.delete_tv_server(&id).await.unwrap();
            assert_eq!(refused_at_home(&harness, &second).await, (401, None));
        })
    }

    /// Fails if: a key that waits is decided by another rule than this: the
    /// server has the key of the certificate, or the waiting one already.
    #[test]
    fn a_key_waits_for_the_computer_that_asked() {
        let mut server = server("u");
        let mut row = certificate(&server.id, TvCertState::WaitingOwner);
        for (key, waits) in [("print", true), ("new print", true), ("third", false)] {
            server.key_fingerprint = key.to_string();
            let expected = Some("new print").filter(|_| waits);
            assert_eq!(waiting_key(&server, &row), expected, "{key}");
        }

        server.key_fingerprint = "print".to_string();
        row.pending_fingerprint = None;
        assert_eq!(waiting_key(&server, &row), None);
    }

    /// Fails if: a replaced computer closes for good at a time when it could
    /// not be linked again.
    #[test]
    fn a_replaced_computer_is_not_told_so_while_switched_off() {
        rt().block_on(async {
            tv_off().await;
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let owner = person(db).await;
            let (_, old, _) = taken_over(db, &owner.id).await;
            let listed = db.is_tv_credential_replaced(&secret_hash(&old)).await;
            assert!(listed.unwrap());
            assert_eq!(refused_at_home(&harness, &old).await, (401, None));
        })
    }

    /// Fails if: a computer is told that it was replaced, or that nobody knows
    /// it, when that could not be read. MongoDB only, where the second read
    /// can be made to fail and the first one not.
    #[test]
    fn a_failed_look_at_the_replaced_ones_is_a_500() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let Database::MongoDb(mongo) = db else {
                return;
            };
            let owner = person(db).await;
            let (_, old, _) = taken_over(db, &owner.id).await;
            let unknown = new_secret(HOME_SECRET_PREFIX);

            // A view on the collection in which the list cannot be worked out
            make_read_only(mongo, "tv_servers").await;
            mongo
                .db()
                .run_command(doc! {
                    "collMod": "tv_servers",
                    "viewOn": "kept_tv_servers",
                    "pipeline": [
                        { "$addFields": { "replaced_credentials": { "$toInt": "$name" } } },
                    ],
                })
                .await
                .unwrap();

            for credential in [&old, &unknown] {
                let hash = secret_hash(credential);
                let found = db.fetch_tv_server_by_credential(&hash).await;
                assert_eq!(found.unwrap(), None);
                assert!(db.is_tv_credential_replaced(&hash).await.is_err());
                assert_eq!(refused_at_home(&harness, credential).await, (500, None));
            }

            make_writable(mongo, "tv_servers").await;
            assert_eq!(refused_at_home(&harness, &old).await, replaced());
        })
    }

    /// Fails if: a database error reads as an unknown credential: a home
    /// server closes itself on a 401. Only MongoDB can be made to fail, by a
    /// row that does not decode.
    #[test]
    fn a_failed_lookup_is_a_500() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            let harness = TestHarness::new().await;
            let Database::MongoDb(mongo) = &harness.db else {
                return;
            };
            let client = probes(&harness).await;

            for (path, header, prefix, collection) in [
                ("/home", HOME_HEADER, HOME_SECRET_PREFIX, "tv_servers"),
                ("/device", DEVICE_HEADER, DEVICE_SECRET_PREFIX, "tv_devices"),
            ] {
                let credential = new_secret(prefix);
                mongo
                    .col::<revolt_database::mongodb::bson::Document>(collection)
                    .insert_one(doc! { "_id": id(), "credential_hash": secret_hash(&credential) })
                    .await
                    .unwrap();
                assert_eq!(
                    get(&client, path, &[(header, &credential)]).await.0,
                    500,
                    "{path}"
                );
            }
        })
    }

    /// Fails if: every request of a TV writes to the database, or its last
    /// use is not stored at all.
    #[test]
    fn the_last_use_of_a_tv_is_stored_once_a_minute() {
        rt().block_on(async {
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let cfg = cfg();
            let user = person(db).await;
            let (device, credential) = tv(db, &user.id).await;
            let start = device.last_seen;

            for (now, stored) in [
                (start + TOUCH_AFTER_MS, start),
                (start + TOUCH_AFTER_MS + 1, start + TOUCH_AFTER_MS + 1),
            ] {
                device_auth(db, &cfg, Some(&credential), now).await.unwrap();
                let row = db.fetch_tv_device(&device.id).await.unwrap().unwrap();
                assert_eq!(row.last_seen, stored);
            }
        })
    }

    fn cfg() -> FeaturesTv {
        FeaturesTv {
            enabled: true,
            allowed_users: vec!["*".to_string()],
            code_key: "ab".repeat(32),
            ..Default::default()
        }
    }

    // The caller

    /// Fails if: two addresses of one home line count as two networks, two
    /// lines as one, or a request without a usable address gets a count of
    /// its own.
    #[test]
    fn an_address_counts_by_its_network() {
        for (address, network) in [
            ("198.51.100.7", "198.51.100.7"),
            (" 198.51.100.7 ", "198.51.100.7"),
            ("::ffff:198.51.100.7", "198.51.100.7"),
            ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"),
            ("2001:db8:1:2:ffff::1", "2001:db8:1:2::/64"),
            ("2001:db8:1:3::1", "2001:db8:1:3::/64"),
            ("", "0.0.0.0"),
            ("not an address", "0.0.0.0"),
        ] {
            assert_eq!(network_of(address), network, "{address}");
        }
    }

    /// Fails if: a country is believed without Cloudflare in front, or
    /// something that is not a country is shown as one.
    #[test]
    fn a_country_needs_cloudflare() {
        assert_eq!(country_of(true, Some("de")), Some("DE".to_string()));
        assert_eq!(country_of(false, Some("DE")), None);
        for odd in ["XX", "T1", "D", "DEU", "", "D\n"] {
            assert_eq!(country_of(true, Some(odd)), None, "{odd:?}");
        }
        assert_eq!(country_of(true, None), None);
    }

    /// Fails if: with Cloudflare trusted the caller is not read from its
    /// headers, or a printed caller shows the address.
    #[test]
    fn the_caller_is_read_from_cloudflare_when_trusted() {
        rt().block_on(async {
            tv_on(|settings| settings.api.security.trust_cloudflare = true).await;
            let harness = TestHarness::new().await;
            let client = probes(&harness).await;

            assert_eq!(
                get(
                    &client,
                    "/caller",
                    &[
                        ("CF-Connecting-IP", "2001:db8:1:2:3::9"),
                        ("CF-IPCountry", "fr"),
                    ],
                )
                .await
                .1,
                "2001:db8:1:2::/64 FR"
            );

            let caller = TvCaller {
                ip: "198.51.100.7".to_string(),
                country: None,
            };
            assert!(!format!("{caller:?}").contains("198"));
            let hash = caller.ip_hash(&cfg());
            assert_eq!(hash.len(), 64);
            assert_eq!(hash, ip_hash(&cfg().code_key, "198.51.100.7"));
        })
    }

    /// Fails if: without Cloudflare in front its headers are believed.
    #[test]
    fn the_caller_is_not_read_from_cloudflare_by_default() {
        rt().block_on(async {
            let harness = TestHarness::new().await;
            assert!(!config().await.api.security.trust_cloudflare);
            let client = probes(&harness).await;

            let headers = [("CF-Connecting-IP", "198.51.100.7"), ("CF-IPCountry", "FR")];
            let (status, caller) = get(&client, "/caller", &headers).await;
            assert_eq!(status, 200);
            assert!(
                !caller.contains("198") && !caller.contains("FR"),
                "{}",
                caller
            );
        })
    }

    // Checks

    /// Fails if: a bot or someone who is not on the list gets through, or the
    /// order of the two answers changes.
    #[test]
    fn the_gate_refuses_bots_and_people_not_on_the_list() {
        rt().block_on(async {
            let listed = id();
            let list = vec![listed.clone()];
            tv_on(|settings| settings.features.tv.allowed_users = list).await;

            let user = |id: String| User {
                id,
                ..Default::default()
            };
            assert_eq!(gate(&user(listed)).await.unwrap().allowed_users.len(), 1);
            assert!(outcome(gate(&user(id())).await).contains("tv"));
            let bot = User {
                bot: Some(BotInformation { owner: id() }),
                ..user(id())
            };
            assert_eq!(outcome(gate(&bot).await), "IsBot");
            assert_eq!(outcome(gate_open().await), "ok");
        })
    }

    #[derive(Validate)]
    struct Inner {
        #[validate(length(max = 3))]
        word: String,
    }

    #[derive(Validate)]
    struct Outer {
        #[validate(length(max = 3))]
        title: String,
        #[validate]
        entries: Vec<Inner>,
        #[validate]
        one: Inner,
    }

    fn validation_text<T: Validate>(data: &T) -> String {
        match checked(data).unwrap_err().error_type {
            ErrorType::FailedValidation { error } => error,
            other => panic!("{:?}", other),
        }
    }

    /// Fails if: a validation error repeats a value that was sent, or does not
    /// name the fields, those inside a list included.
    #[test]
    fn a_validation_error_names_fields_only() {
        let word = |word: &str| Inner {
            word: word.to_string(),
        };
        let mut data = Outer {
            title: "MARKER".to_string(),
            entries: vec![word("ok"), word("MARKER"), word("MARKER")],
            one: word("MARKER"),
        };
        assert_eq!(validation_text(&data), "entries.word, one.word, title");

        data.title.clear();
        data.entries.clear();
        data.one = word("ok");
        assert!(checked(&data).is_ok());

        // A real body, with a code and a hash that are wrong
        let error = validation_text(&v0::DataTvSignIn {
            code: "MARKER".to_string(),
            secret_hash: "MARKER".to_string(),
        });
        assert_eq!(error, "code, secret_hash");
    }

    /// Fails if: the error of a body that cannot be read, which Rocket logs,
    /// repeats any of it.
    #[test]
    fn a_body_that_cannot_be_read_is_not_repeated() {
        rt().block_on(async {
            let harness = TestHarness::new().await;
            let client = probes(&harness).await;
            let post = |path: &'static str, body: &'static str| {
                let request = client.post(path).header(ContentType::JSON).body(body);
                async move {
                    let response = request.dispatch().await;
                    (
                        response.status().code,
                        response.into_string().await.unwrap_or_default(),
                    )
                }
            };

            assert_eq!(
                post("/strict", r#"{"code":"123456"}"#).await,
                (200, "123456".to_string())
            );
            for body in [r#"{"kode":"MARKER"}"#, r#"{"code":"MARKER"#, r#""MARKER""#] {
                assert_eq!(post("/body", body).await.1, "the body could not be read");
                assert!(
                    (400..500).contains(&post("/strict", body).await.0),
                    "{}",
                    body
                );
            }
        })
    }

    // Servers

    /// Fails if: anyone but the owner and a viewer who accepted gets to a
    /// server, a block on either person's row is overlooked, or a server that
    /// is being unlinked is still there for anyone.
    #[test]
    fn only_the_owner_and_accepted_viewers_have_access() {
        rt().block_on(async {
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let owner = person(db).await;
            let viewer = person(db).await;
            let server = stored_server(db, &owner.id, |_| {}).await;

            let own = access(db, &server.id, &owner).await.unwrap();
            assert!(own.share.is_none());
            assert_eq!(own.grant_id(), server.id);
            assert_eq!(outcome(own_server(db, &server.id, &owner).await), "ok");

            // Nothing, invited, accepted, removed
            let ask = || async {
                let viewer = db.fetch_user(&viewer.id).await.unwrap();
                assert_eq!(
                    outcome(own_server(db, &server.id, &viewer).await),
                    "NotFound"
                );
                access(db, &server.id, &viewer).await
            };
            assert_eq!(outcome(ask().await), "NotFound");
            share(db, &server.id, &viewer.id, TvShareState::Pending).await;
            assert_eq!(outcome(ask().await), "NotFound");
            let accepted = db
                .accept_tv_share(&server.id, &viewer.id)
                .await
                .unwrap()
                .unwrap();
            let given = ask().await.unwrap();
            assert_eq!(given.grant_id(), accepted.grant_id);
            assert_eq!(given.owner.id, owner.id);

            for (user, other) in [(&owner.id, &viewer.id), (&viewer.id, &owner.id)] {
                for status in [
                    RelationshipStatus::Blocked,
                    RelationshipStatus::BlockedOther,
                ] {
                    relate(db, user, other, status).await;
                    assert_eq!(outcome(ask().await), "NotFound");
                    let caller = db.fetch_user(&viewer.id).await.unwrap();
                    assert_eq!(
                        servers_for(db, &cfg(), &caller, now_ms())
                            .await
                            .unwrap()
                            .1
                            .len(),
                        0
                    );
                }
                relate(db, user, other, RelationshipStatus::Friend).await;
                assert_eq!(outcome(ask().await), "ok");
            }

            assert!(db.end_tv_share(&server.id, &viewer.id).await.unwrap());
            assert_eq!(outcome(ask().await), "NotFound");

            // Unknown, and the owner once it is being unlinked
            assert_eq!(outcome(access(db, &id(), &owner).await), "NotFound");
            assert_eq!(outcome(own_server(db, &id(), &owner).await), "NotFound");
            assert!(db.unlink_tv_server(&server.id).await.unwrap());
            assert_eq!(outcome(access(db, &server.id, &owner).await), "NotFound");
            assert_eq!(
                outcome(own_server(db, &server.id, &owner).await),
                "NotFound"
            );
        })
    }

    /// Fails if: a viewer keeps a server that is being unlinked or whose owner
    /// is gone.
    #[test]
    fn a_server_without_an_owner_is_gone_for_its_viewers() {
        rt().block_on(async {
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let viewer = person(db).await;
            let owner = person(db).await;
            let deleted = person_with(db, id(), |user| {
                user.flags = Some(v0::UserFlags::Deleted as i32)
            })
            .await;

            let good = stored_server(db, &owner.id, |_| {}).await;
            let unlinked = stored_server(db, &owner.id, |_| {}).await;
            let emptied = stored_server(db, &deleted.id, |_| {}).await;
            let missing = stored_server(db, &id(), |_| {}).await;
            for server in [&good, &unlinked, &emptied, &missing] {
                share(db, &server.id, &viewer.id, TvShareState::Accepted).await;
            }
            assert!(db.unlink_tv_server(&unlinked.id).await.unwrap());

            assert_eq!(outcome(access(db, &good.id, &viewer).await), "ok");
            for server in [&unlinked, &emptied, &missing] {
                assert_eq!(outcome(access(db, &server.id, &viewer).await), "NotFound");
            }

            let (own, shared) = servers_for(db, &cfg(), &viewer, now_ms()).await.unwrap();
            assert!(own.is_empty());
            assert_eq!(shared.len(), 1);
            assert_eq!(shared[0].id, good.id);
            let (own, shared) = servers_for(db, &cfg(), &owner, now_ms()).await.unwrap();
            assert_eq!(own.len(), 1);
            assert_eq!(own[0].id, good.id);
            assert!(shared.is_empty());
        })
    }

    /// Fails if: a viewer is told something that is for the owner only, the
    /// owner misses any of it, or either sees an address or a hash.
    #[test]
    fn the_owner_sees_more_than_a_viewer() {
        rt().block_on(async {
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let owner = person(db).await;
            let viewer = person(db).await;
            let gone = person(db).await;
            let server = stored_server(db, &owner.id, |server| {
                server.applied_ip = Some("198.51.100.7".to_string());
                server.desired_ip = Some("198.51.100.8".to_string());
                server.probe = Some(probe());
                server.port = Some(8443);
                server.problem = Some(TvHomeProblem::MediaServerDown);
                server.notices = vec![TvNotice {
                    kind: TvNoticeKind::NewKeyWaiting,
                    at: 7,
                }];
                server.replaced_at = Some(9);
            })
            .await;
            share(db, &server.id, &viewer.id, TvShareState::Accepted).await;
            share(db, &server.id, &gone.id, TvShareState::Removed).await;
            assert!(db
                .insert_tv_certificate(&certificate(&server.id, TvCertState::WaitingOwner))
                .await
                .unwrap());

            let cfg = FeaturesTv {
                min_helper_version: "2.0".to_string(),
                ..cfg()
            };
            let now = now_ms();
            let view = |user: User| {
                let (cfg, server) = (&cfg, &server);
                async move {
                    let access = access(db, &server.id, &user).await.unwrap();
                    server_view(db, cfg, &access, now).await.unwrap()
                }
            };
            let mine = view(owner.clone()).await;
            let theirs = view(viewer).await;

            let host = format!("{}.sloga.tv", server.label);
            for view in [&mine, &theirs] {
                assert_eq!(view.owner.username, owner.username);
                assert_eq!(view.state, v0::TvServerViewState::Active);
                assert!(view.online);
                assert_eq!(view.host.as_deref(), Some(host.as_str()));
                assert_eq!(view.url, Some(format!("https://{host}:8443")));
                let text = serde_json::to_string(view).unwrap();
                for secret in ["198.51.100", &server.credential_hash, "digest"] {
                    assert!(!text.contains(secret), "{}", text);
                }
            }

            assert!(mine.mine && mine.update_required);
            assert_eq!(mine.problem, Some(v0::TvHomeProblem::MediaServerDown));
            assert_eq!(mine.removals_waiting, Some(1));
            let notices: Vec<_> = mine
                .notices
                .unwrap()
                .into_iter()
                .map(|notice| (notice.kind, notice.at))
                .collect();
            assert_eq!(
                notices,
                [
                    (v0::TvNoticeKind::NewKeyWaiting, 7),
                    (v0::TvNoticeKind::ComputerReplaced, 9)
                ]
            );
            assert_eq!(mine.key_waiting_fingerprint.as_deref(), Some("new print"));
            assert_eq!(mine.libraries, None);

            assert!(!theirs.mine && !theirs.update_required);
            assert_eq!(theirs.problem, None);
            assert_eq!(theirs.removals_waiting, None);
            assert_eq!(theirs.notices, None);
            assert_eq!(theirs.key_waiting_fingerprint, None);
            assert_eq!(theirs.libraries, Some(vec!["films".to_string()]));
        })
    }

    /// A check from outside that is on record
    fn probe() -> TvProbe {
        TvProbe {
            ip: "198.51.100.7".to_string(),
            port: 443,
            ok: true,
            checked_at: 1,
            failures: 0,
            next_at: 2,
        }
    }

    fn certificate(server: &str, state: TvCertState) -> TvCertificate {
        TvCertificate {
            id: server.to_string(),
            host: "host".to_string(),
            state,
            csr: "csr".to_string(),
            key_fingerprint: "print".to_string(),
            pending_csr: Some("csr".to_string()),
            pending_key: Some("key".to_string()),
            pending_fingerprint: Some("new print".to_string()),
            chain_pem: None,
            serial: None,
            not_after: None,
            renew_at: None,
            issued_at: None,
            counted_at: None,
            attempts: 0,
            next_attempt_at: 0,
            claimed_at: None,
        }
    }

    /// Fails if: a host name or address is given out while the server or this
    /// viewer is paused, an address before it is published, before it was
    /// checked or with a port the server may not use, or a server shows the
    /// wrong state.
    #[test]
    fn the_host_is_only_shown_while_it_may_be_used() {
        rt().block_on(async {
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let owner = person(db).await;
            let viewer = person(db).await;
            let server = stored_server(db, &owner.id, |server| {
                server.applied_ip = Some("198.51.100.7".to_string());
                server.probe = Some(probe());
            })
            .await;
            share(db, &server.id, &viewer.id, TvShareState::Accepted).await;

            // State, whether there is a host, and the address after it
            let look = |user: &User, cfg: FeaturesTv, edit: fn(&mut TvServer)| {
                let user = user.clone();
                let id = server.id.clone();
                async move {
                    let mut access = access(db, &id, &user).await.unwrap();
                    edit(&mut access.server);
                    let view = server_view(db, &cfg, &access, now_ms()).await.unwrap();
                    let host = server_host(&access.server.label, "sloga.tv");
                    assert!(view.host.iter().all(|shown| *shown == host));
                    (
                        view.state,
                        view.host.is_some(),
                        view.url.map(|url| url.replace(&host, "")),
                    )
                }
            };
            let at = |port: &str| Some(format!("https://{port}"));
            use v0::TvServerViewState::*;

            for user in [&owner, &viewer] {
                assert_eq!(look(user, cfg(), |_| {}).await, (Active, true, at("")));
                assert_eq!(
                    look(user, cfg(), |s| s.port = Some(23456)).await,
                    (Active, true, at(":23456"))
                );
                for edit in [
                    (|s| s.port = Some(22)) as fn(&mut TvServer),
                    |s| s.port = None,
                    |s| s.applied_ip = None,
                    |s| s.probe = None,
                ] {
                    assert_eq!(look(user, cfg(), edit).await, (Active, true, None));
                }
                assert_eq!(
                    look(user, cfg(), |s| {
                        s.state = TvServerState::Pending;
                        s.applied_ip = None;
                    })
                    .await,
                    (Pending, true, None)
                );
                assert_eq!(
                    look(user, cfg(), |s| s.state = TvServerState::Suspended).await,
                    (Suspended, false, None)
                );
            }

            // The owner is no longer on the allow-list
            let nobody = FeaturesTv {
                allowed_users: vec![viewer.id.clone()],
                ..cfg()
            };
            assert_eq!(look(&viewer, nobody, |_| {}).await, (Paused, false, None));

            // The viewer is suspended: nothing for them, no change for the owner
            account(db, &viewer.id, true, None).await;
            assert_eq!(look(&viewer, cfg(), |_| {}).await, (Active, false, None));
            assert_eq!(look(&owner, cfg(), |_| {}).await, (Active, true, at("")));
            account(db, &viewer.id, false, None).await;

            // The owner is, or is leaving
            for (disabled, deletion) in [(true, None), (false, scheduled())] {
                account(db, &owner.id, disabled, deletion).await;
                assert_eq!(look(&viewer, cfg(), |_| {}).await, (Paused, false, None));
                assert_eq!(look(&owner, cfg(), |_| {}).await, (Paused, false, None));
            }
        })
    }

    // Requests

    fn sign_in_data(code: &str) -> v0::DataTvSignIn {
        v0::DataTvSignIn {
            code: code.to_string(),
            secret_hash: "0e".repeat(32),
        }
    }

    /// Fails if: the same sign-in makes a second request, also when asked for
    /// at the same time, another one does not, or an answer that came in is
    /// lost by asking again.
    #[test]
    fn a_repeated_sign_in_is_the_same_request() {
        rt().block_on(async {
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let owner = person(db).await;
            let viewer = person(db).await;
            let server = stored_server(db, &owner.id, |_| {}).await;
            let grant = share(db, &server.id, &viewer.id, TvShareState::Accepted).await;
            let access = access(db, &server.id, &viewer).await.unwrap();
            let (device, _) = tv(db, &viewer.id).await;
            let (other_device, _) = tv(db, &viewer.id).await;
            let now = now_ms();

            let data = sign_in_data("123456");
            let started = join_all(
                (0..5).map(|n| start_sign_in(db, &access, &viewer.id, &device, &data, now + n)),
            )
            .await;
            let first = started[0].as_ref().unwrap().clone();
            assert_eq!(first.state, v0::TvRequestState::Waiting);
            for again in started {
                assert_eq!(again.unwrap(), first);
            }

            let open = db.fetch_open_tv_requests(&server.id, now).await.unwrap();
            assert_eq!(open.len(), 1);
            let row = &open[0];
            assert_eq!(row.id, first.request_id);
            assert_eq!(row.grant_id, grant.grant_id);
            assert_eq!((&row.user_id, &row.device_id), (&viewer.id, &device.id));
            assert_eq!(
                (&row.code, &row.secret_hash),
                (&data.code, &data.secret_hash)
            );
            assert!((now..now + 5).contains(&row.created_at));
            assert_eq!(row.expires_at - row.created_at, 600_000);

            // Any part of it another: another request
            let other_code = sign_in_data("123457");
            let mut other_secret = sign_in_data("123456");
            other_secret.secret_hash = "1e".repeat(32);
            let mut ids = BTreeSet::new();
            ids.insert(first.request_id.clone());
            for (device, data) in [
                (&device, &other_code),
                (&device, &other_secret),
                (&other_device, &data),
            ] {
                let request = start_sign_in(db, &access, &viewer.id, device, data, now)
                    .await
                    .unwrap();
                assert!(ids.insert(request.request_id));
            }

            assert!(db
                .finish_tv_request(
                    &server.id,
                    &first.request_id,
                    TvRequestOutcome::Approved,
                    None,
                    None
                )
                .await
                .unwrap());
            let again = start_sign_in(db, &access, &viewer.id, &device, &data, now)
                .await
                .unwrap();
            assert_eq!(again.request_id, first.request_id);
            assert_eq!(again.state, v0::TvRequestState::Ready);
        })
    }

    /// Fails if: a request can be read by another person, on another device,
    /// through another server, as another kind, or after it expired.
    #[test]
    fn a_request_is_only_for_whoever_made_it() {
        rt().block_on(async {
            let harness = TestHarness::new().await;
            let db = &harness.db;
            let owner = person(db).await;
            let server = stored_server(db, &owner.id, |_| {}).await;
            let other_server = stored_server(db, &owner.id, |_| {}).await;
            let access = access(db, &server.id, &owner).await.unwrap();
            let (device, _) = tv(db, &owner.id).await;
            let now = now_ms();
            let request = start_sign_in(
                db,
                &access,
                &owner.id,
                &device,
                &sign_in_data("000000"),
                now,
            )
            .await
            .unwrap()
            .request_id;

            let kind = TvRequestKind::ApproveCode;
            let (user, device) = (owner.id.as_str(), Some(device.id.as_str()));
            let last = now + REQUEST_TTL_MS - 1;
            for (server, id, user, device, kind, now, found) in [
                (&server, &request, user, device, kind, now, true),
                (&server, &request, user, None, kind, now, true),
                (&server, &request, user, device, kind, last, true),
                (&server, &request, user, device, kind, last + 1, false),
                (&other_server, &request, user, device, kind, now, false),
                (&server, &id(), user, device, kind, now, false),
                (&server, &request, "someone", device, kind, now, false),
                (&server, &request, user, Some("another"), kind, now, false),
                (
                    &server,
                    &request,
                    user,
                    device,
                    TvRequestKind::ListSessions,
                    now,
                    false,
                ),
            ] {
                let read = read_request(db, server, id, user, device, kind, now).await;
                assert_eq!(outcome(read), if found { "ok" } else { "NotFound" });
            }
        })
    }

    /// Fails if: an answer reads as anything but ready or failed, or a server
    /// counts as online for another time than 90 seconds.
    #[test]
    fn the_state_follows_the_answer_and_the_last_check_in() {
        use v0::TvRequestState::*;

        let now = 1_800_000_000_000;
        let request = |outcome| TvRequest {
            id: "r".to_string(),
            server_id: "s".to_string(),
            kind: TvRequestKind::ApproveCode,
            user_id: "u".to_string(),
            grant_id: "g".to_string(),
            device_id: "d".to_string(),
            device_name: "TV".to_string(),
            code: "123456".to_string(),
            secret_hash: "hash".to_string(),
            outcome,
            sessions: None,
            libraries: None,
            created_at: now,
            expires_at: now + REQUEST_TTL_MS,
        };

        for (seen, open) in [
            (Some(now), Waiting),
            (Some(now - 89_999), Waiting),
            (Some(now - 90_000), Offline),
            (None, Offline),
        ] {
            let server = TvServer {
                last_seen: seen,
                ..server("u")
            };
            assert_eq!(request_state(&request(None), &server, now), open);
            for (outcome, state) in [
                (TvRequestOutcome::Approved, Ready),
                (TvRequestOutcome::Mismatch, Failed),
                (TvRequestOutcome::Expired, Failed),
                (TvRequestOutcome::Failed, Failed),
            ] {
                assert_eq!(request_state(&request(Some(outcome)), &server, now), state);
            }
        }
    }

    // Counters

    async fn ask_redis<T: redis::FromRedisValue>(command: &[&str]) -> T {
        let mut conn = get_connection().await.expect("redis").into_inner();
        let mut query = redis::cmd(command[0]);
        for part in &command[1..] {
            query.arg(*part);
        }
        query.query_async(&mut conn).await.expect(command[0])
    }

    /// The keys a wrong code is counted under: account, then network
    fn code_keys(user: &str, network: &str, set: &str) -> Vec<String> {
        code_counters(user, network)
            .iter()
            .map(|(key, _)| format!("{key}:{set}"))
            .collect()
    }

    /// Fails if: the fifth wrong code of an account is answered with anything
    /// but `TvCodeInvalid`, the sixth is still looked up, or the time to wait
    /// is not given in seconds.
    #[test]
    fn an_account_gets_five_wrong_codes() {
        rt().block_on(async {
            let user = id();
            for n in 1..=5 {
                assert_eq!(outcome(may_try_code(&user, &id()).await), "ok", "try {n}");
                assert_eq!(
                    outcome(wrong_code(&user, &id()).await),
                    "TvCodeInvalid",
                    "try {n}"
                );
            }

            // Another network does not help, and nothing is raised any more
            let other = id();
            for _ in 0..2 {
                assert!((595..=600).contains(&wait(may_try_code(&user, &other).await)));
                assert!((595..=600).contains(&wait(wrong_code(&user, &other).await)));
            }
            for key in code_keys(&user, &other, "wrong") {
                let held: Option<i64> = ask_redis(&["GET", &key]).await;
                let expected = if key.contains(":user:") {
                    Some(5)
                } else {
                    None
                };
                assert_eq!(held, expected);
            }
        })
    }

    /// Fails if: accounts behind one network do not share its ten wrong codes.
    #[test]
    fn a_network_gets_ten_wrong_codes() {
        rt().block_on(async {
            let network = id();
            for n in 1..=10 {
                // Two accounts, five each
                let user = format!("{network}-{}", n % 2);
                assert_eq!(
                    outcome(may_try_code(&user, &network).await),
                    "ok",
                    "try {n}"
                );
                assert_eq!(outcome(wrong_code(&user, &network).await), "TvCodeInvalid");
            }
            assert!(wait(may_try_code(&id(), &network).await) > 590);
            assert_eq!(outcome(may_try_code(&id(), &id()).await), "ok");
        })
    }

    /// Fails if: codes tried at the same time get past the limit of the
    /// account or, from two accounts, past the one of their network.
    #[test]
    fn codes_tried_at_once_count_together() {
        rt().block_on(async {
            let passed = |answers: Vec<Result<()>>| answers.iter().filter(|a| a.is_ok()).count();

            let (user, network) = (id(), id());
            let tries = join_all((0..30).map(|_| may_try_code(&user, &network))).await;
            assert_eq!(passed(tries), 5);

            // Six accounts could try 30 codes, their network only ten
            let (users, network) = ([id(), id(), id(), id(), id(), id()], id());
            let tries = join_all((0..60).map(|n| may_try_code(&users[n % 6], &network))).await;
            assert_eq!(passed(tries), 10);

            // Two accounts at once against one counter that has one place left
            let network = id();
            for _ in 0..9 {
                let _ = wrong_code(&id(), &network).await;
            }
            let (a, b) = (id(), id());
            let tries = join_all([&a, &b].map(|user| may_try_code(user, &network))).await;
            assert_eq!(passed(tries), 1);

            // As do wrong codes that were never announced
            let (user, network) = (id(), id());
            let wrong = join_all((0..30).map(|_| wrong_code(&user, &network))).await;
            let counted = wrong
                .into_iter()
                .filter(|answer| {
                    matches!(
                        answer.as_ref().unwrap_err().error_type,
                        ErrorType::TvCodeInvalid
                    )
                })
                .count();
            assert_eq!(counted, 5);
        })
    }

    /// Fails if: a right code uses up an attempt of the account or its
    /// network, or gives back more than its own.
    #[test]
    fn a_right_code_does_not_count() {
        rt().block_on(async {
            let (user, network) = (id(), id());
            let try_right = || async {
                assert_eq!(outcome(may_try_code(&user, &network).await), "ok");
                assert_eq!(outcome(right_code(&user, &network).await), "ok");
            };

            // More than either limit, before and between wrong ones
            for _ in 0..15 {
                try_right().await;
            }
            for _ in 0..4 {
                assert_eq!(outcome(may_try_code(&user, &network).await), "ok");
                assert_eq!(outcome(wrong_code(&user, &network).await), "TvCodeInvalid");
                try_right().await;
                try_right().await;
            }
            assert_eq!(outcome(may_try_code(&user, &network).await), "ok");
            assert_eq!(outcome(wrong_code(&user, &network).await), "TvCodeInvalid");
            assert!(wait(may_try_code(&user, &network).await) > 590);

            // With every place taken, one right code makes room for one
            let (user, network) = (id(), id());
            for _ in 0..5 {
                assert_eq!(outcome(may_try_code(&user, &network).await), "ok");
            }
            assert_eq!(outcome(right_code(&user, &network).await), "ok");
            let tries = join_all((0..10).map(|_| may_try_code(&user, &network))).await;
            assert_eq!(tries.iter().filter(|answer| answer.is_ok()).count(), 1);
        })
    }

    /// Fails if: a lookup that never ended blocks longer than half a minute,
    /// one that ended frees the place of such a lookup instead of its own, or
    /// a wrong code is counted twice.
    #[test]
    fn a_lookup_holds_its_place_until_it_ends() {
        rt().block_on(async {
            let (user, network) = (id(), id());
            let [wrong, _] = <[String; 2]>::try_from(code_keys(&user, &network, "wrong")).unwrap();
            let trying = running_lookups(&user, &network);

            for _ in 0..5 {
                assert_eq!(outcome(may_try_code(&user, &network).await), "ok");
            }
            assert!((1..=30).contains(&wait(may_try_code(&user, &network).await)));
            for key in &trying {
                let left: i64 = ask_redis(&["PTTL", key]).await;
                assert!((1..=TRYING_MS).contains(&left), "{}", left);
            }
            assert_eq!(ask_redis::<Option<i64>>(&["GET", &wrong]).await, None);

            // Half a minute later, for four of them
            for key in &trying {
                let members: Vec<String> = ask_redis(&["ZRANGE", key, "0", "3"]).await;
                assert_eq!(members.len(), 4);
                for member in members {
                    let _: i64 = ask_redis(&["ZADD", key, "1", &member]).await;
                }
            }
            assert_eq!(outcome(right_code(&user, &network).await), "ok");
            for key in &trying {
                assert_eq!(ask_redis::<i64>(&["ZCARD", key]).await, 0);
            }

            // A wrong one takes over the place it held
            for n in 1..=5 {
                assert_eq!(outcome(may_try_code(&user, &network).await), "ok");
                assert_eq!(outcome(wrong_code(&user, &network).await), "TvCodeInvalid");
                assert_eq!(ask_redis::<Option<i64>>(&["GET", &wrong]).await, Some(n));
                assert_eq!(ask_redis::<i64>(&["ZCARD", &trying[0]]).await, 0);
            }
            assert!(wait(may_try_code(&user, &network).await) > 590);
        })
    }

    /// Fails if: a /48 gets more than forty pairings, a /64 in it more than
    /// ten, a refusal of one /64 uses up what is left for the others, or IPv4
    /// addresses count together.
    #[test]
    fn an_ipv6_block_gets_forty_pairings() {
        rt().block_on(async {
            // A block no other run uses
            let run = Ulid::new().0;
            let block = |n: u8| format!("fd{n:02x}:{:x}:{:x}", run as u16, (run >> 16) as u16);
            let hash = |address: String| {
                let caller = TvCaller {
                    ip: network_of(&address),
                    country: None,
                };
                caller.ip_hash(&cfg())
            };

            for home in 0..4 {
                // Another address of the /64 every time, and more than allowed
                let tries = join_all((0..15).map(|n| {
                    let network = hash(format!("{}:{home}::{:x}", block(1), n + 1));
                    async move { count_new_pairing(&network).await }
                }))
                .await;
                assert_eq!(tries.iter().filter(|answer| answer.is_ok()).count(), 10);
            }
            let fifth = hash(format!("{}:4::1", block(1)));
            assert!(wait(count_new_pairing(&fifth).await) > 590);
            let elsewhere = hash(format!("{}:4::1", block(2)));
            assert_eq!(outcome(count_new_pairing(&elsewhere).await), "ok");

            // One hash of one address, as before
            let ipv4 = hash("198.51.100.7".to_string());
            assert_eq!(ipv4, ip_hash(&cfg().code_key, "198.51.100.7"));
            assert_eq!(ipv6_block("198.51.100.7"), None);
            assert_eq!(
                ipv6_block("2001:db8:1:2::/64").as_deref(),
                Some("2001:db8:1::/48")
            );
            assert!(!fifth.contains(&block(1)));
        })
    }

    /// Fails if: the eleventh pairing of a network or the eleventh sign-in of
    /// an account on a server, or of a device, gets through, or a refusal on
    /// one counter raises the other.
    #[test]
    fn pairings_and_sign_ins_stop_at_ten() {
        rt().block_on(async {
            let network = id();
            let pairings = join_all((0..25).map(|_| count_new_pairing(&network))).await;
            assert_eq!(pairings.iter().filter(|a| a.is_ok()).count(), 10);
            assert!(wait(count_new_pairing(&network).await) > 590);
            assert_eq!(outcome(count_new_pairing(&id()).await), "ok");

            // One account on one server, from many devices
            let (user, server) = (id(), id());
            for _ in 0..10 {
                assert_eq!(outcome(count_sign_in(&user, &server, &id()).await), "ok");
            }
            let device = id();
            assert!(wait(count_sign_in(&user, &server, &device).await) > 590);

            // The device was not charged for that, and gets its ten elsewhere
            for _ in 0..10 {
                assert_eq!(outcome(count_sign_in(&user, &id(), &device).await), "ok");
            }
            assert!(wait(count_sign_in(&user, &id(), &device).await) > 590);
            assert_eq!(outcome(count_sign_in(&id(), &server, &id()).await), "ok");
        })
    }

    /// Fails if: a key says whose it is, or stays longer than its window.
    #[test]
    fn keys_hold_hashes_and_expire() {
        rt().block_on(async {
            let (user, network) = (id(), id());
            let _ = may_try_code(&user, &network).await;
            let _ = wrong_code(&user, &network).await;
            count_new_pairing(&network).await.unwrap();

            let mut keys = code_keys(&user, &network, "wrong");
            keys.push(key("pair:net", &network));
            for key in keys {
                assert!(!key.contains(&user) && !key.contains(&network), "{}", key);
                assert!(key.contains(&secret_hash(&user)) || key.contains(&secret_hash(&network)));
                let left: i64 = ask_redis(&["PTTL", &key]).await;
                assert!((1..=WINDOW_MS).contains(&left), "{} {}", key, left);
            }

            // One that lost its expiry gets it back, full or not
            let [wrong, _] = <[String; 2]>::try_from(code_keys(&user, &network, "wrong")).unwrap();
            for held in ["1", "5"] {
                let _: () = ask_redis(&["SET", &wrong, held]).await;
                let _ = wrong_code(&user, &network).await;
                assert!(ask_redis::<i64>(&["PTTL", &wrong]).await > 0, "{}", held);
                let _: () = ask_redis(&["SET", &wrong, held]).await;
                if held == "5" {
                    assert!(wait(may_try_code(&user, &network).await) > 590);
                    assert!(ask_redis::<i64>(&["PTTL", &wrong]).await > 0, "{}", held);
                }
            }
            let _: i64 = ask_redis(&["DEL", &wrong]).await;
        })
    }

    /// Fails if: a counter that cannot be read lets a request through, or the
    /// counter beside it is raised all the same.
    #[test]
    fn a_counter_that_cannot_be_read_refuses() {
        rt().block_on(async {
            for broken in [0, 1] {
                let (user, network) = (id(), id());
                let wrong = code_keys(&user, &network, "wrong");
                let trying = code_keys(&user, &network, "trying");

                // Not a number, then not even a string
                for command in [
                    vec!["SET", &wrong[broken], "many", "EX", "60"],
                    vec!["RPUSH", &wrong[broken], "x"],
                ] {
                    let _: i64 = ask_redis(&["DEL", &wrong[broken]]).await;
                    let _: redis::Value = ask_redis(&command).await;
                    assert_eq!(
                        outcome(may_try_code(&user, &network).await),
                        "InternalError"
                    );
                    assert_eq!(outcome(wrong_code(&user, &network).await), "InternalError");
                    for key in [&wrong[1 - broken], &trying[0], &trying[1]] {
                        assert_eq!(ask_redis::<i64>(&["EXISTS", key]).await, 0, "{key}");
                    }
                }
                let _: i64 = ask_redis(&["DEL", &wrong[broken]]).await;

                // The same for the lookups that are running
                let _: () = ask_redis(&["SET", &trying[broken], "x", "EX", "60"]).await;
                for answer in [
                    may_try_code(&user, &network).await,
                    wrong_code(&user, &network).await,
                    right_code(&user, &network).await,
                ] {
                    assert_eq!(outcome(answer), "InternalError");
                }
                for key in [&wrong[0], &wrong[1], &trying[1 - broken]] {
                    assert_eq!(ask_redis::<i64>(&["EXISTS", key]).await, 0, "{key}");
                }
            }
        })
    }

    /// Fails if: anything gets through while Redis is not there at all. Needs
    /// a process of its own, as nextest gives every test.
    #[test]
    fn without_redis_everything_is_refused() {
        assert!(
            std::env::var("NEXTEST").is_ok(),
            "this test points the whole process at a Redis that is not there"
        );
        // Nothing listens on port 1
        std::env::set_var("REDIS_URI", "redis://127.0.0.1:1");

        rt().block_on(async {
            let (user, other) = (id(), id());
            for answer in [
                may_try_code(&user, &other).await,
                wrong_code(&user, &other).await,
                right_code(&user, &other).await,
                count_new_pairing(&other).await,
                count_sign_in(&user, &other, &other).await,
            ] {
                assert_eq!(outcome(answer), "InternalError");
            }
        })
    }

    // Events

    /// Fails if: the owner or an accepted viewer is not told, someone who has
    /// not accepted or was removed is, or the event says more than what to
    /// fetch.
    #[test]
    fn a_change_is_told_to_the_owner_and_accepted_viewers() {
        rt().block_on(async {
            let mut harness = TestHarness::new().await;
            let db = harness.db.clone();
            let owner = person(&db).await;
            let viewer = person(&db).await;
            let invited = person(&db).await;
            let removed = person(&db).await;
            let server = stored_server(&db, &owner.id, |_| {}).await;
            share(&db, &server.id, &viewer.id, TvShareState::Accepted).await;
            share(&db, &server.id, &invited.id, TvShareState::Pending).await;
            share(&db, &server.id, &removed.id, TvShareState::Removed).await;

            notify_server(&db, &server, v0::TvUpdateKind::Servers).await;
            // Comes after it on every topic
            for user in [&invited, &removed] {
                notify_user(&user.id, v0::TvUpdateKind::Devices, None).await;
            }

            let is_kind = |wanted: v0::TvUpdateKind| {
                move |event: &EventV1| matches!(event, EventV1::TvUpdate { kind, .. } if *kind == wanted)
            };
            for user in [&owner, &viewer] {
                let event = harness
                    .wait_for_event(
                        &format!("{}!", user.id),
                        is_kind(v0::TvUpdateKind::Servers),
                    )
                    .await;
                assert_eq!(
                    serde_json::to_value(event).unwrap(),
                    serde_json::json!({
                        "type": "TvUpdate",
                        "kind": "servers",
                        "server_id": server.id,
                    })
                );
            }
            for user in [&invited, &removed] {
                let topic = format!("{}!", user.id);
                harness
                    .wait_for_event(&topic, is_kind(v0::TvUpdateKind::Devices))
                    .await;
                harness.assert_no_buffered_event(&topic, is_kind(v0::TvUpdateKind::Servers));
            }
        })
    }
}
