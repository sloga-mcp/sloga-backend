//! Guest access: what guest creation, the guest upgrade and invite fetch
//! share.
//!
//! * abuse counters in Redis: `reserve_all` raises any number of counters in
//!   one script, all or none. A full counter, a limit of 0 and any Redis
//!   failure all refuse;
//! * the network tag: counters about a caller's network are keyed by a keyed
//!   hash of its address, never by the address. The key (a salt) lives only
//!   in Redis, one per clock hour and one per day, and is gone soon after its
//!   period is over, so a tag cannot be turned back into an address later.
//!   Nothing about the address is stored in the database;
//! * the captcha rule for guests, the per-server rules, the guest username
//!   and where a new guest is taken.
//!
//! Redis keys (none is ever listed or scanned; each expires on its own):
//!
//! * `guest:salt:hour:<YYYYMMDDHH>`, 2 hours; `guest:salt:day:<YYYYMMDD>`,
//!   2 days;
//! * `guest:create:net:hour:<YYYYMMDDHH>:<tag>`, 2 hours;
//! * `guest:create:site:hour:<YYYYMMDDHH>`, 2 hours;
//! * `guest:create:site:day:<YYYYMMDD>`, 2 days.
//!
//! Nothing here logs or prints an address, a tag or a salt.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use rand::{Rng, RngCore};
use redis_kiss::redis::Script;
use redis_kiss::{get_connection, redis};
use revolt_config::config;
use revolt_database::util::captcha::check_captcha;
use revolt_database::util::noemail_guard::is_welcome_server;
use revolt_database::{guest_voice_joinable, Channel, Database, Invite, Server};
use revolt_models::v0;
use revolt_result::{create_error, Error, Result};
use sha2::{Digest, Sha256};

/// Lifetime of a key named after a clock hour. It only has to outlive that
/// hour.
pub const HOUR_KEY_TTL_SECS: u64 = 2 * 60 * 60;

/// Lifetime of a key named after a day
pub const DAY_KEY_TTL_SECS: u64 = 2 * 24 * 60 * 60;

/// Letters a guest username is drawn from. No vowels and no digits: the name
/// filter reads digits as letters and matches runs of letters, and every
/// word it blocks has a vowel.
const USERNAME_LETTERS: &[u8] = b"bcdfghjkmnpqrstvwxz";

/// Raise every counter by one, or none of them.
///
/// `KEYS[i]` is a counter, `ARGV[i]` its limit and `ARGV[#KEYS + i]` the
/// expiry it gets, in seconds. Returns 1 after raising all of them, 0 when
/// any is at its limit (nothing is raised, so a refusal on one counter does
/// not eat into the others), -1 when a counter does not hold a number. A key
/// gets its expiry when it is created, in the same script, and again if it is
/// ever found without one.
const RESERVE_LUA: &str = r"
for i = 1, #KEYS do
  local held = tonumber(redis.call('GET', KEYS[i]) or '0')
  if not held then
    return -1
  end
  if held >= tonumber(ARGV[i]) then
    return 0
  end
end
for i = 1, #KEYS do
  if redis.call('INCR', KEYS[i]) == 1 or redis.call('TTL', KEYS[i]) < 0 then
    redis.call('EXPIRE', KEYS[i], ARGV[#KEYS + i])
  end
end
return 1
";

static RESERVE: LazyLock<Script> = LazyLock::new(|| Script::new(RESERVE_LUA));

/// The window an abuse counter covers. The network tag for a counter is made
/// with the salt of the same period, so a day counter keeps counting one
/// network across the hours of its day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterPeriod {
    Hour,
    Day,
}

impl CounterPeriod {
    /// The clock hour or the day `now` falls in (UTC), as key names carry it
    pub fn stamp(self, now: DateTime<Utc>) -> String {
        match self {
            CounterPeriod::Hour => now.format("%Y%m%d%H").to_string(),
            CounterPeriod::Day => now.format("%Y%m%d").to_string(),
        }
    }

    /// How long a key named after this period lives
    pub fn ttl_secs(self) -> u64 {
        match self {
            CounterPeriod::Hour => HOUR_KEY_TTL_SECS,
            CounterPeriod::Day => DAY_KEY_TTL_SECS,
        }
    }

    fn name(self) -> &'static str {
        match self {
            CounterPeriod::Hour => "hour",
            CounterPeriod::Day => "day",
        }
    }
}

/// The address counters are kept for, from what the request carried.
///
/// `ip` is the address `ShieldValidationInput` resolved (`to_real_ip` in
/// `revolt_database::util::ip`):
///
/// * with `[api.security] trust_cloudflare` on, the `CF-Connecting-IP`
///   header;
/// * with it off, or on a request without that header, Rocket's
///   `client_ip()`: the header `main.rs` names as `ip_header`, which is
///   `X-Forwarded-For`, when it holds exactly one address, else the socket
///   peer. `X-Real-IP` is never read.
///
/// CLIENT-CLAIMED wherever the header that is read can reach this server
/// from anyone but the proxy in front: the per-network counters are only as
/// good as that address. Production therefore runs with `trust_cloudflare`
/// on and can be reached only through Cloudflare, which sets
/// `CF-Connecting-IP` itself on every request. With it off, the proxy in
/// front has to replace `X-Forwarded-For` with the one address it saw.
///
/// A request with no address, or one that does not parse, counts against
/// the unspecified address, so all such requests share one allowance
/// instead of each getting a fresh one.
pub fn caller_address(ip: Option<&str>) -> IpAddr {
    ip.and_then(|ip| ip.trim().parse().ok())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

/// The network an address belongs to, as text: an IPv4 address as it is, an
/// IPv4-mapped IPv6 address as its IPv4, any other IPv6 address as its /64
/// (one home line holds a whole /64).
fn network_of(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => match address.to_ipv4_mapped() {
            Some(mapped) => mapped.to_string(),
            None => {
                let segments = address.segments();
                format!(
                    "{:x}:{:x}:{:x}:{:x}::/64",
                    segments[0], segments[1], segments[2], segments[3]
                )
            }
        },
    }
}

/// HMAC-SHA256 (RFC 2104), on the SHA-256 this crate already has
fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    const BLOCK: usize = 64;

    // A key longer than a block is hashed first; a shorter one is padded
    // with zeros
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        block[..digest.len()].copy_from_slice(digest.as_slice());
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    let inner_pad: Vec<u8> = block.iter().map(|byte| byte ^ 0x36).collect();
    let outer_pad: Vec<u8> = block.iter().map(|byte| byte ^ 0x5c).collect();

    let mut inner = Sha256::new();
    inner.update(&inner_pad);
    inner.update(message);
    let inner = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&outer_pad);
    outer.update(inner.as_slice());
    outer.finalize().to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// 32 bytes from the OS generator, lower-case hex
fn random_salt() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex(&bytes)
}

/// 64 lower-case hex characters: the shape of a salt
fn is_salt(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn salt_key(period: CounterPeriod, now: DateTime<Utc>) -> String {
    format!("guest:salt:{}:{}", period.name(), period.stamp(now))
}

/// The salt kept under `key`, made now if there is none. Every replica reads
/// the same one back: the first to ask sets it, the rest find it. None when
/// Redis cannot give one.
async fn salt_in(key: &str, ttl_secs: u64) -> Option<String> {
    let mut conn = get_connection().await.ok()?.into_inner();

    // Answers nothing when the key is already there, which is fine
    let _: redis::Value = redis::cmd("SET")
        .arg(key)
        .arg(random_salt())
        .arg("NX")
        .arg("EX")
        .arg(ttl_secs)
        .query_async(&mut conn)
        .await
        .ok()?;

    let stored: Option<String> = redis::cmd("GET")
        .arg(key)
        .query_async(&mut conn)
        .await
        .ok()?;

    stored.filter(|salt| is_salt(salt))
}

/// The tag of `network` under `salt`: the first 16 bytes of the HMAC, hex
fn tag_of(salt: &str, network: &str) -> String {
    hex(&hmac_sha256(salt.as_bytes(), network.as_bytes())[..16])
}

/// `network_tag`, for the period `now` falls in
async fn network_tag_at(ip: IpAddr, period: CounterPeriod, now: DateTime<Utc>) -> Result<String> {
    match salt_in(&salt_key(period, now), period.ttl_secs()).await {
        Some(salt) => Ok(tag_of(&salt, &network_of(ip))),
        None => {
            log::error!("guests: refused: the salt for network counters could not be read");
            Err(create_error!(GuestLimitReached))
        }
    }
}

/// Tag of the caller's network for abuse counters: HMAC of the address (IPv6
/// collapsed to /64) under a salt kept in Redis for that period. Nothing
/// about the address is stored in the database.
///
/// Use the `Hour` tag in the key of an hourly counter and the `Day` tag in
/// the key of a daily one: the salt changes with the period, so an hourly
/// tag would split one network's day into 24 counters.
///
/// Fails closed: `GuestLimitReached` when Redis cannot give the salt.
pub async fn network_tag(ip: IpAddr, period: CounterPeriod) -> Result<String> {
    network_tag_at(ip, period, Utc::now()).await
}

/// The script's answer, or None when Redis could not give one
async fn run_reserve(counters: &[(String, u32, u64)]) -> Option<i64> {
    let mut conn = get_connection().await.ok()?.into_inner();

    let mut invocation = RESERVE.prepare_invoke();
    for (key, _, _) in counters {
        invocation.key(key.as_str());
    }
    for (_, limit, _) in counters {
        invocation.arg(*limit);
    }
    for (_, _, ttl_secs) in counters {
        invocation.arg(*ttl_secs);
    }

    invocation.invoke_async::<_, i64>(&mut conn).await.ok()
}

/// Atomically reserve one unit on every `(key, limit, ttl_seconds)`: all of
/// them are raised by one, or none is.
///
/// * `Ok(true)`: every counter was below its limit and has been raised. A
///   key gets `ttl_seconds` (at least 1) when it is created and keeps the
///   expiry it has afterwards. An empty list reserves nothing and is
///   `Ok(true)`.
/// * `Ok(false)`: a counter is at its limit, or a limit is 0 (refused before
///   Redis is asked). Nothing was raised.
/// * `Err(GuestLimitReached)`: Redis could not answer, or a counter does not
///   hold a number. Nothing was raised.
///
/// So it fails closed: only `Ok(true)` lets the caller go on. A reservation
/// is not given back if what it was taken for fails afterwards.
pub async fn reserve_all(counters: &[(String, u32, u64)]) -> Result<bool> {
    if counters.is_empty() {
        return Ok(true);
    }

    if counters.iter().any(|(_, limit, _)| *limit == 0) {
        return Ok(false);
    }

    match run_reserve(counters).await {
        Some(1) => Ok(true),
        Some(0) => Ok(false),
        _ => {
            log::error!("guests: refused: a counter could not be read");
            Err(create_error!(GuestLimitReached))
        }
    }
}

/// The three counters one guest creation takes from: this network's hour
/// (`network_hour_tag` is the `Hour` tag), the site's hour and the site's day
fn creation_counters(
    network_hour_tag: &str,
    per_network_hour: u32,
    site_hour: u32,
    site_day: u32,
    now: DateTime<Utc>,
) -> [(String, u32, u64); 3] {
    let hour = CounterPeriod::Hour.stamp(now);
    let day = CounterPeriod::Day.stamp(now);

    [
        (
            format!("guest:create:net:hour:{hour}:{network_hour_tag}"),
            per_network_hour,
            HOUR_KEY_TTL_SECS,
        ),
        (
            format!("guest:create:site:hour:{hour}"),
            site_hour,
            HOUR_KEY_TTL_SECS,
        ),
        (
            format!("guest:create:site:day:{day}"),
            site_day,
            DAY_KEY_TTL_SECS,
        ),
    ]
}

/// `reserve_creation`, with the caps and the clock passed in
async fn reserve_creation_at(
    ip: IpAddr,
    per_network_hour: u32,
    site_hour: u32,
    site_day: u32,
    now: DateTime<Utc>,
) -> Result<()> {
    // A cap of 0 allows none. Refused here, before Redis is asked.
    if per_network_hour == 0 || site_hour == 0 || site_day == 0 {
        log::warn!("guests: creation refused: a cap is 0");
        return Err(create_error!(GuestLimitReached));
    }

    let tag = network_tag_at(ip, CounterPeriod::Hour, now).await?;
    let counters = creation_counters(&tag, per_network_hour, site_hour, site_day, now);

    if reserve_all(&counters).await? {
        Ok(())
    } else {
        log::warn!("guests: creation refused: a cap is reached");
        Err(create_error!(GuestLimitReached))
    }
}

/// Take one guest creation out of the caller's network's hour, the site's
/// hour and the site's day (`per_ip_hour`, `site_hour`, `site_day` of
/// `[features.guests]`), all three or none.
///
/// `GuestLimitReached` when a cap is 0 or reached and on any Redis failure.
/// A reservation is not given back if the creation is refused afterwards:
/// what is bounded is attempts per network, not only guests made.
pub async fn reserve_creation(ip: IpAddr) -> Result<()> {
    let config = config().await;
    let guests = &config.features.guests;

    reserve_creation_at(
        ip,
        guests.per_ip_hour,
        guests.site_hour,
        guests.site_day,
        Utc::now(),
    )
    .await
}

/// Whether guest creation is switched on and can work at all: the switch,
/// a lifetime above 0 (a guest must not be born expired) and, where a
/// captcha is required, a captcha key to check it with.
fn creation_usable(
    enabled: bool,
    lifetime_days: u32,
    require_captcha: bool,
    captcha_key: &str,
) -> bool {
    enabled && lifetime_days > 0 && !(require_captcha && captcha_key.is_empty())
}

/// The captcha rule for guests. Use this, never `check_captcha` alone.
///
/// Where `require_captcha` is on, the answer is checked, and with no captcha
/// key configured the request is refused with `GuestsDisabled`: a captcha
/// that cannot be checked keeps guests shut instead of letting everyone
/// through. Where it is off, nothing is asked.
pub async fn assert_captcha(token: Option<&str>) -> Result<()> {
    let config = config().await;

    if !config.features.guests.require_captcha {
        return Ok(());
    }

    if config.api.security.captcha.hcaptcha_key.is_empty() {
        log::error!(
            "guests: refused: a captcha is required and no captcha key is configured"
        );
        return Err(create_error!(GuestsDisabled));
    }

    check_captcha(token).await
}

/// Why a server takes no guest right now
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestRefusal {
    /// Guest access is off, or cannot work as configured
    Disabled,
    /// The Welcome server never takes guests, whatever its row says
    Welcome,
    /// A mature server never takes guests, whatever its row says
    Mature,
    /// The server has not turned guests on
    NotOptedIn,
    /// The server has as many live guests as one server may have
    ServerFull,
}

impl From<GuestRefusal> for Error {
    fn from(refusal: GuestRefusal) -> Error {
        match refusal {
            GuestRefusal::Disabled => create_error!(GuestsDisabled),
            GuestRefusal::Welcome | GuestRefusal::Mature | GuestRefusal::NotOptedIn => {
                create_error!(GuestNotAllowed)
            }
            GuestRefusal::ServerFull => create_error!(GuestLimitReached),
        }
    }
}

/// The rules of `server_refusal` that need no lookup, in order. Welcome
/// comes before the server's own setting, so a Welcome row that somehow has
/// guests turned on is still refused. A mature server comes next, for the
/// same reason: nobody's age is checked on the way in and a guest is given
/// nothing in a mature server, so guests turned on in its row open nothing.
fn standing_refusal(
    usable: bool,
    server_id: &str,
    welcome: Option<&str>,
    mature: bool,
    allow_guests: bool,
) -> Option<GuestRefusal> {
    if !usable {
        Some(GuestRefusal::Disabled)
    } else if is_welcome_server(server_id, welcome) {
        Some(GuestRefusal::Welcome)
    } else if mature {
        Some(GuestRefusal::Mature)
    } else if !allow_guests {
        Some(GuestRefusal::NotOptedIn)
    } else {
        None
    }
}

/// Why `server` takes no guest right now, or None when it does. Reads only.
///
/// Used by guest creation (the refusal) and by invite fetch (the advert), so
/// the two cannot drift apart. The count of live guests is a look: creation
/// counts again after it has written its guest.
pub async fn server_refusal(db: &Database, server: &Server) -> Result<Option<GuestRefusal>> {
    let config = config().await;
    let guests = &config.features.guests;

    let usable = creation_usable(
        guests.enabled,
        guests.lifetime_days,
        guests.require_captcha,
        &config.api.security.captcha.hcaptcha_key,
    );

    if let Some(refusal) = standing_refusal(
        usable,
        &server.id,
        config.features.welcome_server.as_deref(),
        server.nsfw,
        // A Protected server has no guests, whatever its row says
        server.allow_guests && !server.protected_mode,
    ) {
        return Ok(Some(refusal));
    }

    if db.count_guests_in_server(&server.id).await? >= u64::from(guests.per_server_alive) {
        return Ok(Some(GuestRefusal::ServerFull));
    }

    Ok(None)
}

/// Whether the row of a server still lets a guest of it stay: guests turned
/// on, not mature and not a Protected server. What creation asks of the stored row once its writes
/// are done, when the copy it started from may be out of date.
pub fn row_takes_guests(server: &Server) -> bool {
    server.allow_guests && !server.nsfw && !server.protected_mode
}

/// Whether a guest could come in through invite `code` to `server` right
/// now, for the invite response. True only when guest access is on and
/// usable, the server is not the Welcome server and not mature, has guests
/// turned on and has room, and `code` is a stored invite to that server:
/// the id of a discoverable server is answered like an invite by invite
/// fetch, and is never a way in for a guest.
///
/// A look only: nothing is reserved, and creation still decides. Any failure
/// reads as false.
pub async fn guests_allowed(db: &Database, code: &str, server: &Server) -> bool {
    if !matches!(server_refusal(db, server).await, Ok(None)) {
        return false;
    }

    match db.fetch_invite(code).await {
        Ok(Invite::Server {
            server: invited, ..
        }) => invited == server.id,
        _ => false,
    }
}

/// A username for a new guest: `guest_` and six letters
pub fn guest_username() -> String {
    let mut rng = rand::rngs::OsRng;
    let suffix: String = (0..6)
        .map(|_| USERNAME_LETTERS[rng.gen_range(0..USERNAME_LETTERS.len())] as char)
        .collect();

    format!("guest_{suffix}")
}

/// Where the client takes a guest that has just joined `server`.
///
/// `viewable` is the list `Member::create` returned: the channels the guest
/// can see. `channel` is the invite's channel when it is a text channel of
/// this server in that list, else the first of the server's channels that
/// is, else absent. An id the guest cannot see is never sent.
///
/// `voice_channel` is the voice channel the guest is taken into, when there
/// is one: the invite's channel if a guest can join its calls, else the
/// server's guest voice channel if a guest still can, else absent
/// (`voice_landing`). Never set unless guest access is on, and never for
/// the Welcome server. It is advice to the client: the join decides again.
///
/// The voice channel mode switch (`[features.voice_e2ee_mode]`) is not
/// read, because the join does not read it: it only gates storing a mode,
/// and turning it off does not stop guest voice in a channel already
/// stored Open with its guest setting on. Only guest access closes that.
/// The channel and the server are judged again for every guest
/// (`voice_landing`), the stored `Server::guest_voice_channel` included.
pub async fn landing(
    db: &Database,
    server: &Server,
    invite_channel: &str,
    viewable: &[Channel],
) -> v0::GuestLanding {
    let config = config().await;

    landing_with(
        db,
        server,
        invite_channel,
        viewable,
        config.features.guests.enabled,
        config.features.welcome_server.as_deref(),
    )
    .await
}

/// [`landing`], given the guest access switch and the Welcome server's id.
/// Private, and called only by it (and by this file's tests, which cannot
/// change the settings of a running process).
async fn landing_with(
    db: &Database,
    server: &Server,
    invite_channel: &str,
    viewable: &[Channel],
    guests_enabled: bool,
    welcome: Option<&str>,
) -> v0::GuestLanding {
    let can_open = |id: &str| {
        viewable.iter().any(|channel| {
            channel.id() == id
                && matches!(channel, Channel::TextChannel { server: of, .. } if of == &server.id)
        })
    };

    let channel = if can_open(invite_channel) {
        Some(invite_channel.to_string())
    } else {
        server
            .channels
            .iter()
            .find(|id| can_open(id.as_str()))
            .cloned()
    };

    // With guest access off no channel is read: `guest_voice_joinable`
    // would refuse every one
    let voice_channel = if guests_enabled {
        voice_landing(db, server, invite_channel, viewable, guests_enabled, welcome).await
    } else {
        None
    };

    v0::GuestLanding {
        server: server.id.clone(),
        channel,
        voice_channel,
    }
}

/// The voice channel a new guest of `server` is taken into: the invite's
/// channel, else the server's guest voice channel, whichever first is in
/// `viewable` and passes `guest_voice_joinable` right now (an Open voice
/// channel of this server with its guest setting on, enabled, not mature,
/// not protected; the server taking guests, not mature, not the Welcome
/// server; guest access on).
///
/// Each candidate is read again from the database. The copy in `viewable`
/// may be out of date, and the server's pointer is checked when it is
/// written, not kept true afterwards: a channel that has since left Open or
/// lost its guest setting is not named, whether or not the pointer was
/// cleared. A channel that fails to load is skipped. The server's AFK
/// channel is never named: everyone in it is muted.
async fn voice_landing(
    db: &Database,
    server: &Server,
    invite_channel: &str,
    viewable: &[Channel],
    guests_enabled: bool,
    welcome: Option<&str>,
) -> Option<String> {
    let named_by_server = server.guest_voice_channel.as_deref();

    for id in std::iter::once(invite_channel).chain(named_by_server) {
        if server.afk_channel_id.as_deref() == Some(id)
            || !viewable.iter().any(|channel| channel.id() == id)
        {
            continue;
        }

        if let Ok(channel) = db.fetch_channel(id).await {
            if guest_voice_joinable(&channel, server, guests_enabled, welcome) {
                return Some(id.to_string());
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    //! The counters and the salt live in the shared Redis, so every test
    //! here uses keys of its own. Nothing here turns guest access on: the
    //! functions that read the config are covered by the route tests.

    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use chrono::{TimeZone, Utc};
    use redis_kiss::{get_connection, redis};
    use revolt_database::{Channel, PartialChannel, PartialServer, Server, User};
    use revolt_models::v0;
    use ulid::Ulid;

    use super::{
        caller_address, creation_counters, creation_usable, guest_username, hex, hmac_sha256,
        is_salt, landing, landing_with, network_of, network_tag, network_tag_at, reserve_all,
        reserve_creation_at, salt_in, salt_key, standing_refusal, tag_of, CounterPeriod,
        GuestRefusal, DAY_KEY_TTL_SECS, HOUR_KEY_TTL_SECS,
    };
    use crate::util::test::{rt, without_comments, without_whitespace, TestHarness};

    async fn ttl(key: &str) -> i64 {
        let mut conn = get_connection().await.expect("redis").into_inner();
        redis::cmd("TTL")
            .arg(key)
            .query_async(&mut conn)
            .await
            .expect("TTL")
    }

    async fn get(key: &str) -> Option<String> {
        let mut conn = get_connection().await.expect("redis").into_inner();
        redis::cmd("GET")
            .arg(key)
            .query_async(&mut conn)
            .await
            .expect("GET")
    }

    async fn del(key: &str) {
        let mut conn = get_connection().await.expect("redis").into_inner();
        let _: i64 = redis::cmd("DEL")
            .arg(key)
            .query_async(&mut conn)
            .await
            .expect("DEL");
    }

    async fn expire(key: &str, seconds: i64) {
        let mut conn = get_connection().await.expect("redis").into_inner();
        let _: i64 = redis::cmd("EXPIRE")
            .arg(key)
            .arg(seconds)
            .query_async(&mut conn)
            .await
            .expect("EXPIRE");
    }

    /// Counter keys no other run uses
    fn test_keys(count: usize) -> Vec<String> {
        let run = Ulid::new();
        (0..count)
            .map(|index| format!("guest:test:{run}:{index}"))
            .collect()
    }

    fn counters(keys: &[String], limits: &[u32], ttl_secs: u64) -> Vec<(String, u32, u64)> {
        keys.iter()
            .zip(limits)
            .map(|(key, limit)| (key.clone(), *limit, ttl_secs))
            .collect()
    }

    /// The type of the error, or "ok"
    fn outcome<T>(result: revolt_result::Result<T>) -> String {
        match result {
            Ok(_) => "ok".to_string(),
            Err(error) => format!("{:?}", error.error_type),
        }
    }

    /// Fails if: the hand-written HMAC is not HMAC-SHA256. The vectors are
    /// RFC 4231 test cases 1, 2 and 6 (a short key, a shorter one, and a key
    /// longer than a block).
    #[test]
    fn hmac_matches_the_rfc_4231_vectors() {
        assert_eq!(
            hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    /// Fails if: an IPv6 address is counted on its own instead of with its
    /// /64, an IPv4-mapped address is not its IPv4, or two networks read as
    /// one.
    #[test]
    fn an_address_is_counted_with_its_network() {
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        assert_eq!(network_of(v4), "203.0.113.7");
        assert_ne!(
            network_of(v4),
            network_of(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)))
        );

        let home: Ipv6Addr = "2001:db8:12:34:aaaa:bbbb:cccc:dddd".parse().unwrap();
        let same_line: Ipv6Addr = "2001:db8:12:34::1".parse().unwrap();
        let next_line: Ipv6Addr = "2001:db8:12:35::1".parse().unwrap();
        assert_eq!(network_of(IpAddr::V6(home)), "2001:db8:12:34::/64");
        assert_eq!(
            network_of(IpAddr::V6(home)),
            network_of(IpAddr::V6(same_line))
        );
        assert_ne!(
            network_of(IpAddr::V6(home)),
            network_of(IpAddr::V6(next_line))
        );

        let mapped: Ipv6Addr = "::ffff:203.0.113.7".parse().unwrap();
        assert_eq!(network_of(IpAddr::V6(mapped)), network_of(v4));
    }

    /// Fails if: a request with no usable address gets an allowance of its
    /// own instead of sharing one, or a good address is not read.
    #[test]
    fn a_missing_or_malformed_address_shares_one_allowance() {
        let shared = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        for odd in [None, Some(""), Some("   "), Some("not an address"), Some("1.2.3")] {
            assert_eq!(caller_address(odd), shared, "{:?}", odd);
        }

        assert_eq!(
            caller_address(Some("203.0.113.7")),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))
        );
        assert_eq!(
            caller_address(Some(" 2001:db8::1 ")),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
    }

    /// Fails if: the tag gives the address away, two networks share a tag,
    /// one network gets two, or the salt stops mattering.
    #[test]
    fn the_tag_is_keyed_and_is_not_the_address() {
        let salt = "0f".repeat(32);
        let other_salt = "f0".repeat(32);
        assert!(is_salt(&salt) && is_salt(&other_salt));

        let tag = tag_of(&salt, "203.0.113.7");
        assert_eq!(tag.len(), 32);
        assert!(tag.bytes().all(|byte| byte.is_ascii_hexdigit()), "{}", tag);
        assert_eq!(tag, tag_of(&salt, "203.0.113.7"));
        assert_ne!(tag, tag_of(&salt, "203.0.113.8"));
        assert_ne!(tag, tag_of(&other_salt, "203.0.113.7"));

        // What a salt has to look like to be used
        for bad in [
            String::new(),
            "0f".to_string(),
            "0F".repeat(32),
            "0g".repeat(32),
            "0f".repeat(33),
        ] {
            assert!(!is_salt(&bad), "{}", bad);
        }
    }

    /// Fails if: the creation keys lose the clock hour or day, the network
    /// key loses the tag, a cap lands on another counter, or a key is given
    /// the other period's lifetime.
    #[test]
    fn creation_keys_carry_the_hour_the_day_and_the_tag() {
        let now = Utc.with_ymd_and_hms(2026, 12, 7, 19, 5, 9).unwrap();
        assert_eq!(CounterPeriod::Hour.stamp(now), "2026120719");
        assert_eq!(CounterPeriod::Day.stamp(now), "20261207");
        assert_eq!(CounterPeriod::Hour.ttl_secs(), HOUR_KEY_TTL_SECS);
        assert_eq!(CounterPeriod::Day.ttl_secs(), DAY_KEY_TTL_SECS);
        assert_eq!(salt_key(CounterPeriod::Hour, now), "guest:salt:hour:2026120719");
        assert_eq!(salt_key(CounterPeriod::Day, now), "guest:salt:day:20261207");

        let counters = creation_counters("abc123", 3, 200, 1000, now);
        assert_eq!(
            counters,
            [
                (
                    "guest:create:net:hour:2026120719:abc123".to_string(),
                    3,
                    HOUR_KEY_TTL_SECS
                ),
                (
                    "guest:create:site:hour:2026120719".to_string(),
                    200,
                    HOUR_KEY_TTL_SECS
                ),
                (
                    "guest:create:site:day:20261207".to_string(),
                    1000,
                    DAY_KEY_TTL_SECS
                ),
            ]
        );

        // Two hours of one day: other hour keys, the same day key
        let later = Utc.with_ymd_and_hms(2026, 12, 7, 20, 0, 0).unwrap();
        let next = creation_counters("abc123", 3, 200, 1000, later);
        assert_ne!(next[0].0, counters[0].0);
        assert_ne!(next[1].0, counters[1].0);
        assert_eq!(next[2].0, counters[2].0);
    }

    /// Fails if: the landing names a channel the guest cannot see or a
    /// channel of another server, stops preferring the invite's channel, or
    /// names a voice channel while guest access is off (the test config;
    /// the channel the server names here is a plain text channel besides).
    #[test]
    fn the_landing_only_names_channels_the_guest_can_see() {
        rt().block_on(async {
            let harness = TestHarness::new().await;
            let (_, _, owner) = harness.new_user().await;
            let (server, channels) = harness.new_server(&owner).await;
            let first = channels.into_iter().next().expect("a channel");
            let second = harness.new_channel(&server).await;

            // Another server's channel, which must never be opened here
            let (_, other_channels) = harness.new_server(&owner).await;
            let foreign = other_channels.into_iter().next().expect("a channel");

            // The server names a guest voice channel: not sent
            harness
                .db
                .update_server(
                    &server.id,
                    &PartialServer {
                        guest_voice_channel: Some(second.id().to_string()),
                        ..Default::default()
                    },
                    vec![],
                )
                .await
                .expect("the server row");
            let server = harness.db.fetch_server(&server.id).await.expect("`Server`");
            assert_eq!(
                server.channels,
                [first.id().to_string(), second.id().to_string()],
                "the fixture: both channels, in order"
            );
            assert_eq!(server.guest_voice_channel.as_deref(), Some(second.id()));

            let both = [first.clone(), second.clone()];

            // The invite's channel, when the guest can see it
            let to_second = landing(&harness.db, &server, second.id(), &both).await;
            assert_eq!(to_second.server, server.id);
            assert_eq!(to_second.channel.as_deref(), Some(second.id()));
            assert_eq!(to_second.voice_channel, None);

            // Not visible: the first channel of the server that is
            let only_second = [second.clone()];
            let fallback = landing(&harness.db, &server, first.id(), &only_second).await;
            assert_eq!(fallback.channel.as_deref(), Some(second.id()));

            // An invite channel that is gone: the first visible one
            let gone = landing(&harness.db, &server, "01GUESTNOCHANNEL0000000000", &both).await;
            assert_eq!(gone.channel.as_deref(), Some(first.id()));

            // Nothing visible: no channel at all
            let nothing = landing(&harness.db, &server, first.id(), &[]).await;
            assert_eq!(nothing.server, server.id);
            assert_eq!(nothing.channel, None);
            assert_eq!(nothing.voice_channel, None);

            // A channel of another server is never opened, listed or not
            let with_foreign = [foreign.clone()];
            let stray = landing(&harness.db, &server, foreign.id(), &with_foreign).await;
            assert_eq!(stray.channel, None);
        })
    }

    /// Voice settings of a channel that takes guests in its calls: Open,
    /// with the channel's own guest setting on
    fn guest_voice() -> v0::VoiceInformation {
        v0::VoiceInformation {
            max_users: None,
            disabled: false,
            e2ee_mode: Some(v0::VoiceE2eeMode::Open),
            allow_guests: Some(true),
        }
    }

    /// A new voice channel of the server with these settings, stored as
    /// given (the model checks nothing). Made from the stored server, so its
    /// channel list is never written from a stale copy.
    async fn voice_channel(
        harness: &TestHarness,
        server_id: &str,
        mature: bool,
        voice: v0::VoiceInformation,
    ) -> Channel {
        let mut server = harness.db.fetch_server(server_id).await.expect("`Server`");
        Channel::create_server_channel(
            &harness.db,
            &mut server,
            v0::DataCreateServerChannel {
                channel_type: v0::LegacyServerChannelType::Voice,
                name: "Voice".to_string(),
                nsfw: Some(mature),
                voice: Some(voice),
                ..Default::default()
            },
            true,
        )
        .await
        .expect("`Channel`")
    }

    /// A stored copy of `channel` under a new id, marked protected. No route
    /// makes a protected channel with voice settings, so the row is written
    /// by hand.
    async fn protected_copy(harness: &TestHarness, channel: &Channel) -> Channel {
        let mut copy = channel.clone();
        if let Channel::TextChannel { id, protected, .. } = &mut copy {
            *id = Ulid::new().to_string();
            *protected = true;
        }
        harness.db.insert_channel(&copy).await.expect("`Channel`");
        assert!(copy.is_protected(), "the fixture: a protected channel");
        copy
    }

    /// The server as guest creation holds it, with guests turned on
    async fn taking_guests(harness: &TestHarness, server_id: &str) -> Server {
        let server = Server {
            allow_guests: true,
            ..harness.db.fetch_server(server_id).await.expect("`Server`")
        };
        assert!(!server.nsfw, "the fixture: not a mature server");
        assert_eq!(server.guest_voice_channel, None);
        assert_eq!(server.afk_channel_id, None);
        server
    }

    /// `server`, naming `channel_id` as its guest voice channel
    fn sending_guests_to(server: &Server, channel_id: &str) -> Server {
        Server {
            guest_voice_channel: Some(channel_id.to_string()),
            ..server.clone()
        }
    }

    /// The landing with guest access on and no Welcome server. The voice
    /// channel mode switch is not an input, so each of these is also the
    /// landing with that switch off.
    async fn landed(
        harness: &TestHarness,
        server: &Server,
        invite_channel: &str,
        viewable: &[Channel],
    ) -> v0::GuestLanding {
        landing_with(&harness.db, server, invite_channel, viewable, true, None).await
    }

    /// Fails if: a guest is not taken into a voice channel that takes
    /// guests (by invite, or named by the server) while guest access is on,
    /// whatever the voice channel mode switch says (it is not an input; the
    /// textual pin below holds `landing` to that); the invite's channel
    /// stops coming first; or a voice channel is named with guest access
    /// off, for the Welcome server, for a server that does not take guests
    /// or is mature, for a channel the guest cannot see, for the AFK channel
    /// or for a channel of another server.
    #[test]
    fn a_guest_is_taken_into_voice_only_while_every_condition_holds() {
        rt().block_on(async {
            let harness = TestHarness::new().await;
            let (_, _, owner) = harness.new_user().await;
            let (server, channels) = harness.new_server(&owner).await;
            let text = channels.into_iter().next().expect("a channel");
            let voice = voice_channel(&harness, &server.id, false, guest_voice()).await;
            let other = voice_channel(&harness, &server.id, false, guest_voice()).await;

            let server = taking_guests(&harness, &server.id).await;
            let seen = [text.clone(), voice.clone(), other.clone()];

            // The invite's channel is one a guest can join: taken into it
            let to_voice = landed(&harness, &server, voice.id(), &seen).await;
            assert_eq!(to_voice.server, server.id);
            assert_eq!(to_voice.channel.as_deref(), Some(voice.id()));
            assert_eq!(to_voice.voice_channel.as_deref(), Some(voice.id()));

            // An invite to a text channel, and the server names no channel
            let to_text = landed(&harness, &server, text.id(), &seen).await;
            assert_eq!(to_text.channel.as_deref(), Some(text.id()));
            assert_eq!(to_text.voice_channel, None);

            // The server names one: taken there, and the invite's channel
            // is still the one opened
            let pointing = sending_guests_to(&server, other.id());
            let by_pointer = landed(&harness, &pointing, text.id(), &seen).await;
            assert_eq!(by_pointer.channel.as_deref(), Some(text.id()));
            assert_eq!(by_pointer.voice_channel.as_deref(), Some(other.id()));

            // The invite's channel comes before the server's
            let both = landed(&harness, &pointing, voice.id(), &seen).await;
            assert_eq!(both.voice_channel.as_deref(), Some(voice.id()));

            // Guest access alone decides, by invite or by pointer. On (with
            // the voice channel mode switch off as much as on: it is not an
            // input), the guest is taken in; off, no voice channel. Either
            // way the channel to open is what it was
            for (invite, taken_to) in [(voice.id(), voice.id()), (text.id(), other.id())] {
                let on = landing_with(&harness.db, &pointing, invite, &seen, true, None).await;
                assert_eq!(on.voice_channel.as_deref(), Some(taken_to), "guests on");
                assert_eq!(on.channel.as_deref(), Some(invite));

                let off = landing_with(&harness.db, &pointing, invite, &seen, false, None).await;
                assert_eq!(off.voice_channel, None, "guests off");
                assert_eq!(off.channel.as_deref(), Some(invite));
            }

            // The Welcome server: never, by invite or by pointer
            for invite in [voice.id(), text.id()] {
                let welcome = landing_with(
                    &harness.db,
                    &pointing,
                    invite,
                    &seen,
                    true,
                    Some(server.id.as_str()),
                )
                .await;
                assert_eq!(welcome.voice_channel, None);
            }
            // Another server being the Welcome server changes nothing
            let not_welcome = landing_with(
                &harness.db,
                &pointing,
                voice.id(),
                &seen,
                true,
                Some("01GUESTWELCOME000000000000"),
            )
            .await;
            assert_eq!(not_welcome.voice_channel.as_deref(), Some(voice.id()));

            // The server's own switch off, or a mature server
            let closed = Server {
                allow_guests: false,
                ..pointing.clone()
            };
            let mature = Server {
                nsfw: true,
                ..pointing.clone()
            };
            for (row, asked) in [("guests off", &closed), ("mature", &mature)] {
                for invite in [voice.id(), text.id()] {
                    let landing = landed(&harness, asked, invite, &seen).await;
                    assert_eq!(landing.voice_channel, None, "{}", row);
                }
            }

            // A channel the guest cannot see is never named
            let only_text = [text.clone()];
            let unseen = landed(&harness, &pointing, voice.id(), &only_text).await;
            assert_eq!(unseen.voice_channel, None);

            // The AFK channel is never named; the other candidate still is
            let afk_is_the_invite = Server {
                afk_channel_id: Some(voice.id().to_string()),
                ..pointing.clone()
            };
            let landing = landed(&harness, &afk_is_the_invite, voice.id(), &seen).await;
            assert_eq!(landing.voice_channel.as_deref(), Some(other.id()));
            let afk_is_named = Server {
                afk_channel_id: Some(other.id().to_string()),
                ..pointing.clone()
            };
            let landing = landed(&harness, &afk_is_named, text.id(), &seen).await;
            assert_eq!(landing.voice_channel, None);

            // A channel of another server, named by this one and listed
            let (foreign_server, _) = harness.new_server(&owner).await;
            let foreign = voice_channel(&harness, &foreign_server.id, false, guest_voice()).await;
            let astray = sending_guests_to(&server, foreign.id());
            let with_foreign = [text.clone(), foreign.clone()];
            let landing = landed(&harness, &astray, foreign.id(), &with_foreign).await;
            assert_eq!(landing.voice_channel, None);
        })
    }

    /// One condition of the channel flipped at a time, everything else as in
    /// the channel that works.
    ///
    /// Fails if: a guest is taken into a channel that is not Open (no mode,
    /// Automatic, Encrypted only, a mode this build does not know), whose
    /// guest setting is unset or off, with calling turned off, mature or
    /// protected, as the invite's channel or as the one the server names; or
    /// such a channel as the invite's stops the server's good one from being
    /// used.
    #[test]
    fn a_channel_guests_cannot_join_is_never_the_voice_landing() {
        rt().block_on(async {
            let harness = TestHarness::new().await;
            let (_, _, owner) = harness.new_user().await;
            let (server, _) = harness.new_server(&owner).await;
            let good = voice_channel(&harness, &server.id, false, guest_voice()).await;

            let settings = |e2ee_mode, allow_guests| v0::VoiceInformation {
                max_users: None,
                disabled: false,
                e2ee_mode,
                allow_guests,
            };
            let stored = [
                ("no mode", false, settings(None, Some(true))),
                (
                    "Automatic",
                    false,
                    settings(Some(v0::VoiceE2eeMode::Automatic), Some(true)),
                ),
                (
                    "Encrypted only",
                    false,
                    settings(Some(v0::VoiceE2eeMode::EncryptedOnly), Some(true)),
                ),
                (
                    "unknown mode",
                    false,
                    settings(Some(v0::VoiceE2eeMode::Unknown), Some(true)),
                ),
                (
                    "guests unset",
                    false,
                    settings(Some(v0::VoiceE2eeMode::Open), None),
                ),
                (
                    "guests off",
                    false,
                    settings(Some(v0::VoiceE2eeMode::Open), Some(false)),
                ),
                (
                    "calling off",
                    false,
                    v0::VoiceInformation {
                        disabled: true,
                        ..guest_voice()
                    },
                ),
                ("mature channel", true, guest_voice()),
            ];
            let mut flipped = Vec::new();
            for (row, mature, voice) in stored {
                flipped.push((row, voice_channel(&harness, &server.id, mature, voice).await));
            }
            flipped.push(("protected", protected_copy(&harness, &good).await));

            let server = taking_guests(&harness, &server.id).await;

            // The control: the channel with nothing flipped
            let seen = [good.clone()];
            let landing = landed(&harness, &server, good.id(), &seen).await;
            assert_eq!(landing.voice_channel.as_deref(), Some(good.id()));

            for (row, channel) in &flipped {
                let seen = [channel.clone(), good.clone()];

                // As the invite's channel
                let landing = landed(&harness, &server, channel.id(), &seen).await;
                assert_eq!(landing.voice_channel, None, "{} by invite", row);

                // As the channel the server names
                let pointing = sending_guests_to(&server, channel.id());
                let landing =
                    landed(&harness, &pointing, "01GUESTNOCHANNEL0000000000", &seen).await;
                assert_eq!(landing.voice_channel, None, "{} by pointer", row);

                // As the invite's channel, with the server naming a good one
                let pointing = sending_guests_to(&server, good.id());
                let landing = landed(&harness, &pointing, channel.id(), &seen).await;
                assert_eq!(
                    landing.voice_channel.as_deref(),
                    Some(good.id()),
                    "{}: the server's channel is still used",
                    row
                );
            }
        })
    }

    /// Fails if: the landing trusts the copy of the channel it was handed,
    /// or the server's pointer, instead of the stored channel: a channel
    /// whose guest setting was turned off a moment ago must not be named,
    /// although the copy in hand still says guests are let in and the server
    /// still points at it.
    #[test]
    fn the_voice_landing_reads_the_channel_again() {
        rt().block_on(async {
            let harness = TestHarness::new().await;
            let (_, _, owner) = harness.new_user().await;
            let (server, _) = harness.new_server(&owner).await;
            let voice = voice_channel(&harness, &server.id, false, guest_voice()).await;
            let server = sending_guests_to(&taking_guests(&harness, &server.id).await, voice.id());
            let seen = [voice.clone()];

            // The control: before the change it is named
            let landing = landed(&harness, &server, voice.id(), &seen).await;
            assert_eq!(landing.voice_channel.as_deref(), Some(voice.id()));

            // The stored channel stays Open and loses its guest setting
            let mut stored = voice.clone();
            stored
                .update(
                    &harness.db,
                    PartialChannel {
                        voice: Some(revolt_database::VoiceInformation {
                            max_users: None,
                            disabled: false,
                            e2ee_mode: Some(revolt_database::VoiceE2eeMode::Open),
                            allow_guests: None,
                        }),
                        ..Default::default()
                    },
                    vec![],
                )
                .await
                .expect("the guest setting turned off");
            assert!(
                revolt_database::channel_takes_guest_calls(&voice),
                "the copy in hand still says guests are let in"
            );

            let landing = landed(&harness, &server, voice.id(), &seen).await;
            assert_eq!(landing.voice_channel, None, "by invite");
            let landing = landed(&harness, &server, "01GUESTNOCHANNEL0000000000", &seen).await;
            assert_eq!(landing.voice_channel, None, "by pointer");
        })
    }

    /// What no test above can reach, as this file's tests cannot change the
    /// settings of the process: `landing` hands on the guest access switch
    /// and the Welcome server as the config has them, and nothing else; the
    /// voice channel is looked for whenever guest access is on, and the
    /// voice channel mode switch is not read at all (the join does not read
    /// it, so turning it off must not close guest voice where it is already
    /// set up); and the channel is judged by the shared rule
    /// (`guest_voice_joinable`, the one a guest's join is held to) and not
    /// by a copy of it. Control: the text before this rule, where the
    /// landing also asked for the voice channel mode switch, fails the first
    /// two needles and the switch check.
    #[test]
    fn the_landing_reads_only_the_guest_switch_and_the_shared_rule() {
        const SOURCE: &str = include_str!("guest.rs");
        let shipping = SOURCE
            .split("\n#[cfg(test)]\nmod tests \u{7b}")
            .next()
            .expect("the code above the tests");
        let code = without_whitespace(&without_comments(shipping));

        for needle in [
            "landing_with(db,server,invite_channel,viewable,config.features.guests.enabled,\
             config.features.welcome_server.as_deref(),).await",
            "letvoice_channel=ifguests_enabled\
             {voice_landing(db,server,invite_channel,viewable,guests_enabled,welcome).await}\
             else{None};",
            "ifguest_voice_joinable(&channel,server,guests_enabled,welcome)\
             {returnSome(id.to_string());}",
        ] {
            assert_eq!(
                code.matches(needle).count(),
                1,
                "the landing lost `{}`",
                needle
            );
        }
        assert_eq!(code.matches("guest_voice_joinable\u{28}").count(), 1);
        assert!(
            !code.contains("voice_e2ee_mode") && !code.contains("voice_mode_enabled"),
            "the landing reads the voice channel mode switch"
        );
    }

    /// Fails if: creation counts as usable with the switch off, with a
    /// lifetime of 0, or with a captcha required and no key to check it.
    #[test]
    fn creation_is_usable_only_when_it_can_work() {
        assert!(creation_usable(true, 7, false, ""));
        assert!(creation_usable(true, 7, true, "key"));
        assert!(creation_usable(true, 1, false, "key"));

        assert!(!creation_usable(false, 7, false, ""));
        assert!(!creation_usable(false, 7, true, "key"));
        assert!(!creation_usable(true, 0, false, ""));
        assert!(!creation_usable(true, 7, true, ""));
    }

    /// Fails if: the Welcome server or a mature server is ever open to
    /// guests, a server that did not turn guests on is, or the order lets a
    /// Welcome or mature row with guests turned on through.
    #[test]
    fn the_standing_rules_refuse_welcome_before_anything_the_server_says() {
        const HOME: &str = "01GUESTHOME000000000000000";
        const WELCOME: &str = "01GUESTWELCOME000000000000";

        assert_eq!(standing_refusal(true, HOME, Some(WELCOME), false, true), None);
        assert_eq!(standing_refusal(true, HOME, None, false, true), None);
        // An empty Welcome id names no server
        assert_eq!(standing_refusal(true, HOME, Some(""), false, true), None);

        assert_eq!(
            standing_refusal(true, HOME, Some(WELCOME), false, false),
            Some(GuestRefusal::NotOptedIn)
        );
        for allow_guests in [false, true] {
            assert_eq!(
                standing_refusal(true, WELCOME, Some(WELCOME), false, allow_guests),
                Some(GuestRefusal::Welcome),
                "allow_guests {}",
                allow_guests
            );
            assert_eq!(
                standing_refusal(false, WELCOME, Some(WELCOME), false, allow_guests),
                Some(GuestRefusal::Disabled),
                "allow_guests {}",
                allow_guests
            );
            assert_eq!(
                standing_refusal(false, HOME, Some(WELCOME), false, allow_guests),
                Some(GuestRefusal::Disabled),
                "allow_guests {}",
                allow_guests
            );

            // A mature server takes no guest, whatever its row says about
            // guests
            assert_eq!(
                standing_refusal(true, HOME, Some(WELCOME), true, allow_guests),
                Some(GuestRefusal::Mature),
                "allow_guests {}",
                allow_guests
            );
            assert_eq!(
                standing_refusal(true, HOME, None, true, allow_guests),
                Some(GuestRefusal::Mature),
                "allow_guests {}",
                allow_guests
            );
            // The switch and the Welcome server still come first
            assert_eq!(
                standing_refusal(false, HOME, Some(WELCOME), true, allow_guests),
                Some(GuestRefusal::Disabled),
                "allow_guests {}",
                allow_guests
            );
            assert_eq!(
                standing_refusal(true, WELCOME, Some(WELCOME), true, allow_guests),
                Some(GuestRefusal::Welcome),
                "allow_guests {}",
                allow_guests
            );
        }

        // What each refusal answers. A mature server is answered as one that
        // has not turned guests on.
        let kind = |refusal: GuestRefusal| {
            format!("{:?}", revolt_result::Error::from(refusal).error_type)
        };
        assert_eq!(kind(GuestRefusal::Disabled), "GuestsDisabled");
        assert_eq!(kind(GuestRefusal::Welcome), "GuestNotAllowed");
        assert_eq!(kind(GuestRefusal::Mature), "GuestNotAllowed");
        assert_eq!(kind(GuestRefusal::NotOptedIn), "GuestNotAllowed");
        assert_eq!(kind(GuestRefusal::ServerFull), "GuestLimitReached");
    }

    /// Fails if: a guest username can be turned down by the name filter
    /// (creation would then fail now and then), is changed by the clean-up,
    /// or is not `guest_` and six letters.
    #[test]
    fn guest_usernames_pass_the_name_filter() {
        rt().block_on(async {
            let mut seen = std::collections::HashSet::new();
            for _ in 0..2_000 {
                let username = guest_username();
                assert_eq!(username.len(), 12, "{}", username);
                assert!(username.starts_with("guest_"), "{}", username);
                assert!(
                    username[6..]
                        .bytes()
                        .all(|byte| b"bcdfghjkmnpqrstvwxz".contains(&byte)),
                    "{}",
                    username
                );

                let cleaned = User::check_new_username(&username)
                    .await
                    .unwrap_or_else(|_| panic!("{} was refused", username));
                assert_eq!(cleaned, username);

                seen.insert(username);
            }
            assert!(seen.len() > 1_900, "only {} distinct names", seen.len());
        })
    }

    /// Fails if: the script compares with `>` (one too many), raises only
    /// some of the counters, lets a refusal on one counter eat into the
    /// others, or a key is made without an expiry or has it renewed later.
    #[test]
    fn a_limit_allows_exactly_that_many_and_the_keys_expire() {
        rt().block_on(async {
            let _harness = TestHarness::new().await;

            // The first counter fills first
            let keys = test_keys(3);
            let limits = [3, 10, 10];
            let first = counters(&keys, &limits, 7200);
            assert!(reserve_all(&first).await.expect("the first"));

            for key in &keys {
                let left = ttl(key).await;
                assert!((1..=7200).contains(&left), "ttl {} of {}", left, key);
            }

            // A later reservation does not push the expiry out
            for key in &keys {
                expire(key, 100).await;
            }
            assert!(reserve_all(&first).await.expect("the second"));
            assert!(reserve_all(&first).await.expect("the third"));
            for key in &keys {
                assert!((1..=100).contains(&ttl(key).await), "the ttl was renewed");
            }

            for _ in 0..3 {
                assert!(!reserve_all(&first).await.expect("an answer"), "the fourth");
            }
            for key in &keys {
                assert_eq!(get(key).await.as_deref(), Some("3"), "refusals were counted");
            }

            // The last counter full: the first two are not raised
            let keys = test_keys(3);
            let limits = [10, 10, 2];
            let last = counters(&keys, &limits, 60);
            assert!(reserve_all(&last).await.expect("one"));
            assert!(reserve_all(&last).await.expect("two"));
            assert!(!reserve_all(&last).await.expect("an answer"), "the third");
            assert_eq!(get(&keys[0]).await.as_deref(), Some("2"));
            assert_eq!(get(&keys[1]).await.as_deref(), Some("2"));
            assert_eq!(get(&keys[2]).await.as_deref(), Some("2"));

            // The middle one full
            let keys = test_keys(3);
            let middle = counters(&keys, &[10, 1, 10], 60);
            assert!(reserve_all(&middle).await.expect("one"));
            assert!(!reserve_all(&middle).await.expect("an answer"), "the second");
            assert_eq!(get(&keys[0]).await.as_deref(), Some("1"));
            assert_eq!(get(&keys[2]).await.as_deref(), Some("1"));

            // One counter alone, and each key gets its own expiry
            let keys = test_keys(2);
            let mixed = vec![(keys[0].clone(), 5, 50), (keys[1].clone(), 5, 5000)];
            assert!(reserve_all(&mixed).await.expect("mixed"));
            assert!((1..=50).contains(&ttl(&keys[0]).await));
            assert!((51..=5000).contains(&ttl(&keys[1]).await));

            // Nothing to reserve is not a refusal
            assert!(reserve_all(&[]).await.expect("an empty list"));
        })
    }

    /// Fails if: a limit of 0 stops meaning "none allowed", or such a
    /// refusal touches Redis.
    #[test]
    fn a_limit_of_zero_refuses_and_touches_nothing() {
        rt().block_on(async {
            let _harness = TestHarness::new().await;

            for limits in [[0, 5, 5], [5, 0, 5], [5, 5, 0], [0, 0, 0]] {
                let keys = test_keys(3);
                assert!(
                    !reserve_all(&counters(&keys, &limits, 60))
                        .await
                        .expect("an answer"),
                    "limits {:?}",
                    limits
                );
                for key in &keys {
                    assert_eq!(get(key).await, None, "limits {:?}", limits);
                }
            }

            // The same for a creation: each cap alone at 0 refuses, before
            // the salt is asked for
            let address = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
            for (network, hour, day) in [(0, 5, 5), (5, 0, 5), (5, 5, 0)] {
                assert_eq!(
                    outcome(reserve_creation_at(address, network, hour, day, Utc::now()).await),
                    "GuestLimitReached",
                    "caps {}/{}/{}",
                    network,
                    hour,
                    day
                );
            }
        })
    }

    /// Fails if: a counter that cannot be read lets the request through, or
    /// such a refusal raises the counters that could be read. A counter that
    /// is not a number and a key of another type are how a broken backend
    /// looks from here.
    #[test]
    fn a_counter_that_cannot_be_read_refuses_and_takes_nothing() {
        rt().block_on(async {
            let _harness = TestHarness::new().await;
            let mut conn = get_connection().await.expect("redis").into_inner();

            // Not a number
            let keys = test_keys(3);
            let _: () = redis::cmd("SET")
                .arg(&keys[1])
                .arg("many")
                .arg("EX")
                .arg(60)
                .query_async(&mut conn)
                .await
                .expect("SET");
            assert_eq!(
                outcome(reserve_all(&counters(&keys, &[5, 5, 5], 60)).await),
                "GuestLimitReached"
            );
            assert_eq!(get(&keys[0]).await, None);
            assert_eq!(get(&keys[2]).await, None);

            // Not a string at all: the script fails as a whole
            let keys = test_keys(3);
            let _: i64 = redis::cmd("RPUSH")
                .arg(&keys[2])
                .arg("x")
                .query_async(&mut conn)
                .await
                .expect("RPUSH");
            expire(&keys[2], 60).await;
            assert_eq!(
                outcome(reserve_all(&counters(&keys, &[5, 5, 5], 60)).await),
                "GuestLimitReached"
            );
            assert_eq!(get(&keys[0]).await, None);
            assert_eq!(get(&keys[1]).await, None);

            // A key found without an expiry gets one
            let keys = test_keys(1);
            let _: () = redis::cmd("SET")
                .arg(&keys[0])
                .arg("1")
                .query_async(&mut conn)
                .await
                .expect("SET");
            assert!(reserve_all(&counters(&keys, &[5], 60)).await.expect("reserve"));
            assert!((1..=60).contains(&ttl(&keys[0]).await), "no expiry");
            assert_eq!(get(&keys[0]).await.as_deref(), Some("2"));
            del(&keys[0]).await;
        })
    }

    /// Fails if: two callers of one period get different salts, the salt has
    /// no expiry, or a stored value that is not a salt is used as one.
    #[test]
    fn the_salt_is_shared_and_expires() {
        rt().block_on(async {
            let _harness = TestHarness::new().await;

            let key = format!("guest:test:{}:salt", Ulid::new());
            let first = salt_in(&key, 120).await.expect("a salt");
            assert!(is_salt(&first), "{}", first);
            let left = ttl(&key).await;
            assert!((1..=120).contains(&left), "ttl {}", left);

            // The second caller finds the first one's, and does not renew it
            expire(&key, 60).await;
            assert_eq!(salt_in(&key, 120).await.as_deref(), Some(first.as_str()));
            assert!((1..=60).contains(&ttl(&key).await), "the ttl was renewed");
            del(&key).await;

            // Another key, another salt
            let other_key = format!("guest:test:{}:salt", Ulid::new());
            let other = salt_in(&other_key, 120).await.expect("a salt");
            assert_ne!(other, first);
            del(&other_key).await;

            // Something else under the key: refused, not used
            let odd_key = format!("guest:test:{}:salt", Ulid::new());
            let mut conn = get_connection().await.expect("redis").into_inner();
            let _: () = redis::cmd("SET")
                .arg(&odd_key)
                .arg("not a salt")
                .arg("EX")
                .arg(60)
                .query_async(&mut conn)
                .await
                .expect("SET");
            assert_eq!(salt_in(&odd_key, 120).await, None);
            del(&odd_key).await;
        })
    }

    /// Fails if: one network gets two tags within a period, two networks
    /// share one, the hour tag and the day tag are the same (one salt for
    /// both), or the day tag changes with the hour (a day counter would then
    /// never add up).
    #[test]
    fn network_tags_hold_for_their_period() {
        rt().block_on(async {
            let _harness = TestHarness::new().await;

            // A day of its own, far from the clock, so no other run's salt
            // is involved
            let year = 2200 + (rand::random::<u32>() % 500) as i32;
            let morning = Utc.with_ymd_and_hms(year, 3, 4, 9, 0, 0).unwrap();
            let same_hour = Utc.with_ymd_and_hms(year, 3, 4, 9, 59, 59).unwrap();
            let evening = Utc.with_ymd_and_hms(year, 3, 4, 21, 30, 0).unwrap();
            let next_day = Utc.with_ymd_and_hms(year, 3, 5, 9, 0, 0).unwrap();

            let here = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
            let there = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8));

            let hour_tag = network_tag_at(here, CounterPeriod::Hour, morning)
                .await
                .expect("a tag");
            assert_eq!(hour_tag.len(), 32);
            assert_eq!(
                network_tag_at(here, CounterPeriod::Hour, same_hour)
                    .await
                    .expect("a tag"),
                hour_tag
            );
            assert_ne!(
                network_tag_at(there, CounterPeriod::Hour, morning)
                    .await
                    .expect("a tag"),
                hour_tag
            );
            assert_ne!(
                network_tag_at(here, CounterPeriod::Hour, evening)
                    .await
                    .expect("a tag"),
                hour_tag,
                "the hour salt did not change with the hour"
            );

            let day_tag = network_tag_at(here, CounterPeriod::Day, morning)
                .await
                .expect("a tag");
            assert_ne!(day_tag, hour_tag, "one salt for both periods");
            assert_eq!(
                network_tag_at(here, CounterPeriod::Day, evening)
                    .await
                    .expect("a tag"),
                day_tag,
                "the day tag changed within the day"
            );
            assert_ne!(
                network_tag_at(here, CounterPeriod::Day, next_day)
                    .await
                    .expect("a tag"),
                day_tag
            );

            // An IPv6 /64 is one network
            let home: IpAddr = "2001:db8:12:34:aaaa::1".parse().unwrap();
            let same_line: IpAddr = "2001:db8:12:34:bbbb::2".parse().unwrap();
            assert_eq!(
                network_tag_at(home, CounterPeriod::Hour, morning)
                    .await
                    .expect("a tag"),
                network_tag_at(same_line, CounterPeriod::Hour, morning)
                    .await
                    .expect("a tag")
            );

            // The salts carry their lifetimes
            let left = ttl(&salt_key(CounterPeriod::Hour, morning)).await;
            assert!((1..=HOUR_KEY_TTL_SECS as i64).contains(&left), "{}", left);
            let left = ttl(&salt_key(CounterPeriod::Day, morning)).await;
            assert!(
                (HOUR_KEY_TTL_SECS as i64 + 1..=DAY_KEY_TTL_SECS as i64).contains(&left),
                "{}",
                left
            );

            for (period, at) in [
                (CounterPeriod::Hour, morning),
                (CounterPeriod::Hour, evening),
                (CounterPeriod::Day, morning),
                (CounterPeriod::Day, next_day),
            ] {
                del(&salt_key(period, at)).await;
            }

            // The public entry uses the clock
            let now_tag = network_tag(here, CounterPeriod::Hour).await.expect("a tag");
            assert_eq!(now_tag.len(), 32);
        })
    }

    /// Fails if: a creation is not counted against its network, the site
    /// hour and the site day together, the network cap stops at the wrong
    /// count, or another network is held back by it.
    #[test]
    fn a_creation_takes_from_its_network_and_the_site() {
        rt().block_on(async {
            let _harness = TestHarness::new().await;

            // A clock of its own, so the site counters are this run's
            let year = 2200 + (rand::random::<u32>() % 500) as i32;
            let now = Utc.with_ymd_and_hms(year, 6, 7, 8, 0, 0).unwrap();
            let here = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
            let there = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8));

            for _ in 0..2 {
                reserve_creation_at(here, 2, 100, 100, now)
                    .await
                    .expect("within the network cap");
            }
            assert_eq!(
                outcome(reserve_creation_at(here, 2, 100, 100, now).await),
                "GuestLimitReached",
                "the third from one network"
            );
            reserve_creation_at(there, 2, 100, 100, now)
                .await
                .expect("another network");

            let tag = network_tag_at(here, CounterPeriod::Hour, now)
                .await
                .expect("a tag");
            let keys = creation_counters(&tag, 2, 100, 100, now);
            assert_eq!(get(&keys[0].0).await.as_deref(), Some("2"));
            assert_eq!(get(&keys[1].0).await.as_deref(), Some("3"), "the site hour");
            assert_eq!(get(&keys[2].0).await.as_deref(), Some("3"), "the site day");

            // The site hour full: a fresh network is refused and not counted
            let fresh = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
            assert_eq!(
                outcome(reserve_creation_at(fresh, 2, 3, 100, now).await),
                "GuestLimitReached",
                "the site hour cap"
            );
            // The site day full
            assert_eq!(
                outcome(reserve_creation_at(fresh, 2, 100, 3, now).await),
                "GuestLimitReached",
                "the site day cap"
            );
            let fresh_tag = network_tag_at(fresh, CounterPeriod::Hour, now)
                .await
                .expect("a tag");
            let fresh_keys = creation_counters(&fresh_tag, 2, 100, 100, now);
            assert_eq!(get(&fresh_keys[0].0).await, None, "a refusal was counted");
            assert_eq!(get(&keys[2].0).await.as_deref(), Some("3"));

            let there_tag = network_tag_at(there, CounterPeriod::Hour, now)
                .await
                .expect("a tag");
            let there_keys = creation_counters(&there_tag, 2, 100, 100, now);
            for key in [&keys[0].0, &keys[1].0, &keys[2].0, &there_keys[0].0] {
                del(key).await;
            }
            del(&salt_key(CounterPeriod::Hour, now)).await;
        })
    }
}
