//! Turn a guest into a full account, in place.
//! POST /auth/guest/upgrade/start
//! POST /auth/guest/upgrade/finish
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use iso8601_timestamp::Timestamp;
use redis_kiss::redis::Script;
use redis_kiss::{get_connection, redis};
use revolt_config::config;
use revolt_database::util::captcha::check_captcha;
use revolt_database::util::email::{email_templates, send_email_safe, validate_email};
use revolt_database::util::guest_upgrade::{self, AccountWrite, Claim};
use revolt_database::util::password::{assert_safe, hash_password};
use revolt_database::util::shield::{validate_shield, ShieldValidationInput};
use revolt_database::{Account, Database, GuestOrUser, User};
use revolt_models::v0;
use revolt_result::{create_error, Error, ErrorType, Result};
use rocket::serde::json::Json;
use rocket::State;
use rocket_empty::EmptyResponse;
use ulid::Ulid;
use validator::Validate;

use crate::util::email_code;
use crate::util::guest::{network_tag, reserve_all, CounterPeriod};

/// Code mails one guest may cause in an hour and in a day, whatever the
/// addresses
const GUEST_MAILS_PER_HOUR: u32 = 3;
const GUEST_MAILS_PER_DAY: u32 = 6;

/// Code mails one network may cause in an hour and in a day, over all its
/// guests
const NETWORK_MAILS_PER_HOUR: u32 = 10;
const NETWORK_MAILS_PER_DAY: u32 = 30;

/// How long the mail counters live. Each starts with the first mail counted
/// in it.
const HOUR_SECS: u64 = 3_600;
const DAY_SECS: u64 = 86_400;

/// How long one finish may hold a guest's lock before it runs out by itself
const FINISH_LOCK_SECS: u64 = 60;

/// Delete the lock only while it still holds this request's token, so a
/// request that outlived its lock cannot release the next one's
const RELEASE_LOCK_LUA: &str = r"
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
";

static RELEASE_LOCK: LazyLock<Script> = LazyLock::new(|| Script::new(RELEASE_LOCK_LUA));

/// Where the pending address and code of a guest live. One per guest: a new
/// start replaces the code of the one before.
fn code_key(user_id: &str) -> String {
    format!("guest:upgrade:{user_id}")
}

/// The lock that keeps two finishes of one guest apart
fn lock_key(user_id: &str) -> String {
    format!("guest:upgrade:lock:{user_id}")
}

/// The two mail counters of a guest: its hour and its day
fn guest_mail_keys(user_id: &str) -> (String, String) {
    (
        format!("guest:upgrade:sent:{user_id}:hour"),
        format!("guest:upgrade:sent:{user_id}:day"),
    )
}

/// The mail counter of a network, named by its tag. The tag of an hour
/// counter changes with the hour and the tag of a day counter with the day,
/// so each key only ever counts one hour or one day.
fn network_mail_key(tag: &str, period: &str) -> String {
    format!("guest:upgrade:sent-net:{tag}:{period}")
}

/// Only a guest may use these routes. A bot is never a guest.
fn assert_guest(user: &User) -> Result<()> {
    if user.bot.is_some() || !user.is_guest() {
        return Err(create_error!(InvalidOperation));
    }

    Ok(())
}

/// The caller's network address, as the shield input resolved it:
/// `CF-Connecting-IP` with `trust_cloudflare` on, else `X-Forwarded-For` or
/// the socket peer (`util::guest::caller_address` has the details, and says
/// when it is only as good as the proxy in front). A request that carries
/// none counts as the unspecified address, so all such requests share one
/// set of network counters.
fn caller_address(shield: &ShieldValidationInput) -> IpAddr {
    shield
        .ip
        .as_deref()
        .and_then(|ip| ip.trim().parse::<IpAddr>().ok())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

/// The counters one code mail is taken from: the guest's hour and day, and
/// the network's hour and day. Fails when the network tag cannot be made.
async fn mail_counters(user_id: &str, address: IpAddr) -> Result<Vec<(String, u32, u64)>> {
    let hour_tag = network_tag(address, CounterPeriod::Hour).await?;
    let day_tag = network_tag(address, CounterPeriod::Day).await?;
    let (guest_hour, guest_day) = guest_mail_keys(user_id);

    Ok(vec![
        (guest_hour, GUEST_MAILS_PER_HOUR, HOUR_SECS),
        (guest_day, GUEST_MAILS_PER_DAY, DAY_SECS),
        (
            network_mail_key(&hour_tag, "hour"),
            NETWORK_MAILS_PER_HOUR,
            HOUR_SECS,
        ),
        (
            network_mail_key(&day_tag, "day"),
            NETWORK_MAILS_PER_DAY,
            DAY_SECS,
        ),
    ])
}

/// What the code check answers for a wrong, expired, used or exhausted code
/// is a 401 elsewhere. Here it becomes `InvalidCode`, a 400: a mistyped code
/// must never look like a dead session. Every other error is kept.
fn as_invalid_code(error: Error) -> Error {
    if matches!(error.error_type, ErrorType::InvalidCredentials) {
        create_error!(InvalidCode)
    } else {
        error
    }
}

/// The lock one finish holds for its guest
struct FinishLock {
    key: String,
    token: String,
}

impl FinishLock {
    /// Take the lock of `user_id`. `GuestLimitReached` while another finish
    /// of the same guest holds it; without Redis nothing is finished.
    async fn take(user_id: &str) -> Result<FinishLock> {
        let lock = FinishLock {
            key: lock_key(user_id),
            token: Ulid::new().to_string(),
        };

        let mut conn = get_connection()
            .await
            .map_err(|_| create_error!(InternalError))?
            .into_inner();

        let taken: Option<String> = redis::cmd("SET")
            .arg(lock.key.as_str())
            .arg(lock.token.as_str())
            .arg("NX")
            .arg("EX")
            .arg(FINISH_LOCK_SECS)
            .query_async(&mut conn)
            .await
            .map_err(|_| create_error!(InternalError))?;

        if taken.is_none() {
            return Err(create_error!(GuestLimitReached));
        }

        Ok(lock)
    }

    /// Give the lock back. Never fails the request: a lock that could not be
    /// deleted runs out by itself.
    async fn release(self) {
        let Ok(conn) = get_connection().await else {
            log::warn!("guests: an upgrade lock was left to run out: no Redis connection");
            return;
        };
        let mut conn = conn.into_inner();

        let released = RELEASE_LOCK
            .key(self.key.as_str())
            .arg(self.token.as_str())
            .invoke_async::<_, i64>(&mut conn)
            .await;

        if released.is_err() {
            log::warn!("guests: an upgrade lock was left to run out: it could not be deleted");
        }
    }
}

/// # Start Guest Upgrade
///
/// Start turning the calling guest into a full account: an 8-digit code is
/// mailed to the address, to be typed into the app.
///
/// Only for a guest. Nothing about the guest changes here.
///
/// The answer is 204 whether or not a code was sent. An address that
/// already has an account gets a mail saying so instead of a code, a second
/// request within a minute sends nothing, and a request for an address that
/// was mailed too often lately sends nothing either. A guest, or a network,
/// that has asked for too many mails is told so with `GuestLimitReached`.
#[openapi(tag = "Guest")]
#[post("/upgrade/start", data = "<data>")]
pub async fn upgrade_start(
    db: &State<Database>,
    user: GuestOrUser,
    mut shield: ShieldValidationInput,
    data: Json<v0::DataGuestUpgradeStart>,
) -> Result<EmptyResponse> {
    let GuestOrUser(user) = user;

    let config = config().await;
    if !config.features.guests.enabled {
        return Err(create_error!(GuestsDisabled));
    }

    assert_guest(&user)?;

    let data = data.into_inner();
    // Named by field only: the error must not repeat what was typed
    data.validate().map_err(|_| {
        create_error!(FailedValidation {
            error: "email, captcha".to_string()
        })
    })?;
    let v0::DataGuestUpgradeStart { email, captcha } = data;

    // An account that already has an address or a password is past this
    // step: an earlier finish wrote it and only has to be run again. The
    // same answer, and nothing is sent.
    let account = db.fetch_account(&user.id).await?;
    if !account.email_absent || !account.password_absent {
        return Ok(EmptyResponse);
    }

    // A captcha that is required but cannot be checked refuses everyone.
    // `check_captcha` alone would let everyone through with no key set.
    if config.features.guests.require_captcha
        && config.api.security.captcha.hcaptcha_key.is_empty()
    {
        return Err(create_error!(CaptchaFailed));
    }
    check_captcha(captcha.as_deref()).await?;

    let address = caller_address(&shield);
    shield.email = Some(email.clone());
    validate_shield(shield).await?;

    // Format, no address under `.invalid`, and the disposable list. Says
    // nothing about any account.
    validate_email(&email)?;

    let key = code_key(&user.id);

    // Inside the minute after this guest's last code nothing would be
    // mailed anyway. Looked at first, and only read, so a request that
    // sends nothing takes nothing from the counters below.
    if email_code::cooling_down(&key).await? {
        return Ok(EmptyResponse);
    }

    // What this guest and this network may cause, whatever the addresses.
    // All four counters are raised or none. Said out loud when over: it is
    // about the caller, not about the address, and a guest told nothing
    // would wait for a mail that never comes.
    let counters = mail_counters(&user.id, address).await?;
    if !reserve_all(&counters).await? {
        return Err(create_error!(GuestLimitReached));
    }

    // The address's own allowance, whoever asks and whichever mail it would
    // be. A refusal sends nothing, stores no new code and answers the same
    // as a mail that went out.
    if !email_code::reserve_address(&email).await? {
        return Ok(EmptyResponse);
    }

    // The cooldown is claimed whichever mail goes out, so neither kind can
    // be sent more than once a minute
    let Some(code) = email_code::issue(&key, &email).await? else {
        return Ok(EmptyResponse);
    };

    let taken = Account::fetch_by_email(db, &email).await?.is_some();
    let templates = email_templates().await;

    // Either way one mail to the same address, awaited, and a failure is
    // answered the same
    if taken {
        // The code is dropped unsent. What `issue` stored cannot be used:
        // nobody was told the code, and the finish step refuses an address
        // another account holds.
        drop(code);

        let template = &templates.signup_existing;
        let variables = HashMap::from([
            ("email", email.clone()),
            ("url", template.url.clone()),
        ]);
        send_email_safe(&email, template, variables).await?;
    } else {
        // The username (`guest_` and six letters), never the display name:
        // that is free text the guest typed, and this mail goes to whatever
        // address the guest typed
        let variables = HashMap::from([
            ("username", user.username.clone()),
            ("code", code),
            ("email", email.clone()),
        ]);
        send_email_safe(&email, &templates.email_code, variables).await?;
    }

    Ok(EmptyResponse)
}

/// # Finish Guest Upgrade
///
/// Type in the code that `upgrade/start` mailed, with a password. The guest
/// becomes a full account under that address, keeps its session, and the
/// client reconnects its event socket.
///
/// The password is checked before the code, so a refused password costs no
/// try. A wrong, expired or used code, a code that ran out of tries, and an
/// address that another account took meanwhile all get the same answer,
/// `InvalidCode`.
///
/// One finish runs at a time for a guest; a second one meanwhile is
/// answered `GuestLimitReached`. A finish that was cut off after the
/// account was written is completed by calling this again, whatever the
/// body holds.
#[openapi(tag = "Guest")]
#[post("/upgrade/finish", data = "<data>")]
pub async fn upgrade_finish(
    db: &State<Database>,
    user: GuestOrUser,
    data: Json<v0::DataGuestUpgradeFinish>,
) -> Result<Json<v0::GuestUpgradeResponse>> {
    let GuestOrUser(user) = user;

    if !config().await.features.guests.enabled {
        return Err(create_error!(GuestsDisabled));
    }

    assert_guest(&user)?;

    let data = data.into_inner();

    // Worked out before the lock is taken, because checking a password can
    // wait on another service and the lock runs out after a minute. Nothing
    // stored is read or written by it, and the result is only looked at
    // once it is known that this request is not completing an earlier one.
    let password_hash = checked_password_hash(&data).await;

    let lock = FinishLock::take(&user.id).await?;
    let outcome = finish_locked(db, &user.id, &data.code, password_hash).await;
    lock.release().await;
    outcome?;

    Ok(Json(v0::GuestUpgradeResponse { reconnect: true }))
}

/// The hash of the typed password, once the body's shape and the password
/// rules are satisfied
async fn checked_password_hash(data: &v0::DataGuestUpgradeFinish) -> Result<String> {
    // Named by field only: the error must not repeat what was typed
    data.validate().map_err(|_| {
        create_error!(FailedValidation {
            error: "code, password".to_string()
        })
    })?;

    assert_safe(&data.password).await?;
    hash_password(data.password.clone())
}

/// The steps of a finish, run while this request holds the guest's lock
async fn finish_locked(
    db: &Database,
    user_id: &str,
    code: &str,
    password_hash: Result<String>,
) -> Result<()> {
    let now = Timestamp::now_utc();

    // Read again under the lock: the copy the request came in with may be
    // older than a finish that held the lock just before
    let user = db.fetch_user(user_id).await?;
    assert_guest(&user)?;

    // An earlier finish got as far as writing the account. The address and
    // the password on it were proven then, so what is left is run without
    // looking at this request's code or password.
    if user.guest_upgrading() {
        let account = db.fetch_account(user_id).await?;
        if !account.email_absent && !account.password_absent {
            let user = guest_upgrade::release(db, user_id, now).await?;
            guest_upgrade::announce(db, &user).await;
            return Ok(());
        }
    }

    // A guest that is being removed is refused before its code is spent.
    // The claim below decides again.
    if user.guest_purge.is_some() {
        return Err(create_error!(GuestNotAllowed));
    }

    // Before the code: a refused password must not cost a try
    let password_hash = password_hash?;

    // Counts the try, and deletes the code on the fifth wrong one or when
    // it is right
    let email = email_code::check(&code_key(user_id), code)
        .await
        .map_err(as_invalid_code)?;

    // Mark the guest as being upgraded, so the removal of guests leaves it
    // alone from here on. A mark left by a request that was cut off is taken
    // over.
    match guest_upgrade::claim(db, user_id, now).await? {
        Claim::Claimed | Claim::AlreadyParked => {}
        // Expired or being removed: the removal won
        Claim::NotAGuest => return Err(create_error!(GuestNotAllowed)),
    }

    // One conditional write: only while the account is still a bare guest
    // account and no other account holds the address
    match guest_upgrade::write_account(db, user_id, &email, &password_hash).await? {
        AccountWrite::Written | AccountWrite::AlreadyWritten => {}
        AccountWrite::Refused => {
            // Back to a plain guest, and the same answer as a wrong code
            guest_upgrade::rollback(db, user_id, now).await?;
            return Err(create_error!(InvalidCode));
        }
    }

    // The user first, its sessions second, then the user read again
    let user = guest_upgrade::release(db, user_id, now).await?;

    // The welcome server and the event only ever see the user as it is now,
    // no longer a guest. Best effort: the account is a full one either way.
    guest_upgrade::announce(db, &user).await;

    Ok(())
}

#[cfg(test)]
mod tests {
    //! These need Redis and maildev, and run under nextest: each test sets
    //! the config once for its process.
    //!
    //! Each test says, under "Fails if", what change to the code above turns
    //! it red.

    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::OnceLock;
    use std::time::Duration;

    use iso8601_timestamp::Timestamp;
    use rand::Rng;
    use revolt_database::events::client::EventV1;
    use revolt_database::util::guest_upgrade::{self, AccountWrite, Claim};
    use revolt_database::util::password::hash_password;
    use revolt_database::{Account, Bot, EmailVerification, GuestInfo, PartialUser, Session, User};
    use revolt_models::v0;
    use rocket::http::{ContentType, Header, Status};
    use rocket::local::asynchronous::LocalRequest;
    use serde_json::Value;

    use super::{code_key, guest_mail_keys, lock_key, network_mail_key};
    use crate::routes::onboard::complete::welcome_fixtures::{
        is_member, new_welcome_id, store_server_as,
    };
    use crate::util::email_code;
    use crate::util::guest::{network_tag, CounterPeriod};
    use crate::util::test::{guests_on, guests_on_with, new_guest, rt, Mail, TestHarness};

    const START: &str = "/auth/guest/upgrade/start";
    const FINISH: &str = "/auth/guest/upgrade/finish";

    /// A password the password rules accept
    const PASSWORD: &str = "vq7-Lamp-Orbit-52-kestrel";

    /// The address this test process calls from. One of its own, so the
    /// network counters of other test processes (one Redis for all) are not
    /// shared.
    fn caller() -> SocketAddr {
        static ADDRESS: OnceLock<SocketAddr> = OnceLock::new();
        *ADDRESS.get_or_init(|| {
            let mut rng = rand::thread_rng();
            let address = Ipv4Addr::new(
                10,
                rng.gen_range(0..=255),
                rng.gen_range(0..=255),
                rng.gen_range(1..=254),
            );
            SocketAddr::new(IpAddr::V4(address), 40_000)
        })
    }

    /// The `type` of an error body ("" if there is none)
    fn kind(body: &Value) -> &str {
        body["type"].as_str().unwrap_or("")
    }

    /// A POST of `body` to `path`, not yet sent. `token` goes in as a
    /// session token, or as a bot token when `bot` is set.
    fn request<'c>(
        harness: &'c TestHarness,
        path: &'static str,
        body: &Value,
        token: &str,
        bot: bool,
    ) -> LocalRequest<'c> {
        request_from(harness, path, body, token, bot, caller())
    }

    /// `request`, sent from the address `from`
    fn request_from<'c>(
        harness: &'c TestHarness,
        path: &'static str,
        body: &Value,
        token: &str,
        bot: bool,
        from: SocketAddr,
    ) -> LocalRequest<'c> {
        let header = if bot {
            "x-bot-token"
        } else {
            "x-session-token"
        };

        harness
            .client
            .post(path)
            .remote(from)
            .header(ContentType::JSON)
            .header(Header::new(header, token.to_string()))
            .body(body.to_string())
    }

    /// The status and parsed body of a sent request (`Null` when the body is
    /// empty or not JSON)
    async fn answer(request: LocalRequest<'_>) -> (Status, Value) {
        let response = request.dispatch().await;
        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();

        (status, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    /// Send `body` to `path` and return the answer. The request limiter in
    /// front of the routes answers a burst with a 429 of its own (no
    /// `GuestLimitReached` in it); such an answer is waited out and the
    /// request sent again, so only the route's own answers come back.
    async fn post_as(
        harness: &TestHarness,
        path: &'static str,
        body: Value,
        token: &str,
        bot: bool,
    ) -> (Status, Value) {
        post_from(harness, path, body, token, bot, caller()).await
    }

    /// `post_as`, sent from the address `from`
    async fn post_from(
        harness: &TestHarness,
        path: &'static str,
        body: Value,
        token: &str,
        bot: bool,
        from: SocketAddr,
    ) -> (Status, Value) {
        for _ in 0..30 {
            let (status, parsed) =
                answer(request_from(harness, path, &body, token, bot, from)).await;

            if status == Status::TooManyRequests && kind(&parsed) != "GuestLimitReached" {
                let wait = parsed["retry_after"].as_u64().unwrap_or(1_000).min(11_000);
                rocket::tokio::time::sleep(Duration::from_millis(wait + 50)).await;
                continue;
            }

            return (status, parsed);
        }

        panic!("the request limiter never let a request to {} through", path);
    }

    async fn start(harness: &TestHarness, session: &Session, email: &str) -> (Status, Value) {
        post_as(
            harness,
            START,
            json!({ "email": email }),
            &session.token,
            false,
        )
        .await
    }

    /// `start`, sent from the address `from`
    async fn start_from(
        harness: &TestHarness,
        session: &Session,
        email: &str,
        from: SocketAddr,
    ) -> (Status, Value) {
        post_from(
            harness,
            START,
            json!({ "email": email }),
            &session.token,
            false,
            from,
        )
        .await
    }

    /// An address for a network no other request of this run calls from
    fn another_network() -> SocketAddr {
        let mut rng = rand::thread_rng();
        let address = Ipv4Addr::new(
            10,
            rng.gen_range(0..=255),
            rng.gen_range(0..=255),
            rng.gen_range(1..=254),
        );
        SocketAddr::new(IpAddr::V4(address), 40_000)
    }

    /// The mail counter of the network `from` is in, for this hour or this
    /// day
    async fn network_counter_key(from: SocketAddr, period: CounterPeriod) -> String {
        let tag = network_tag(from.ip(), period).await.expect("a tag");
        match period {
            CounterPeriod::Hour => network_mail_key(&tag, "hour"),
            CounterPeriod::Day => network_mail_key(&tag, "day"),
        }
    }

    /// The network counters are named after the clock hour and the day.
    /// Wait out the last two minutes of an hour, so a test that counts in
    /// them does not start in one hour and end in the next.
    async fn away_from_the_end_of_the_hour() {
        let left = 3_600 - chrono::Utc::now().timestamp().rem_euclid(3_600);
        if left < 120 {
            rocket::tokio::time::sleep(Duration::from_secs(left as u64 + 1)).await;
        }
    }

    async fn redis_set(key: &str, value: &str, seconds: u64) {
        let mut conn = redis_kiss::get_connection()
            .await
            .expect("redis")
            .into_inner();
        let _: () = redis_kiss::redis::cmd("SET")
            .arg(key)
            .arg(value)
            .arg("EX")
            .arg(seconds)
            .query_async(&mut conn)
            .await
            .expect("SET");
    }

    async fn finish(
        harness: &TestHarness,
        session: &Session,
        code: &str,
        password: &str,
    ) -> (Status, Value) {
        post_as(
            harness,
            FINISH,
            json!({ "code": code, "password": password }),
            &session.token,
            false,
        )
        .await
    }

    /// The status of a GET as `session`
    async fn get_status(harness: &TestHarness, path: &'static str, session: &Session) -> Status {
        harness
            .client
            .get(path)
            .remote(caller())
            .header(Header::new("x-session-token", session.token.clone()))
            .dispatch()
            .await
            .status()
    }

    /// An address nobody holds, on a domain `validate_email` accepts
    fn fresh_address() -> String {
        format!("{}@validemail.com", TestHarness::rand_string())
    }

    /// Eight digits that are not `code`, different for each `n` below 10
    fn other_code(code: &str, n: u32) -> String {
        let number: u32 = code.parse().expect("digits");
        format!("{:08}", (number + 1 + n) % 100_000_000)
    }

    /// Mails maildev holds for `mailbox`
    async fn mail_count(mailbox: &str) -> usize {
        reqwest::Client::new()
            .get("http://localhost:14080/api/email")
            .send()
            .await
            .expect("maildev unreachable on :14080")
            .json::<Vec<Mail>>()
            .await
            .expect("`Vec<Mail>`")
            .into_iter()
            .filter(|mail| mail.envelope.to.iter().any(|to| to.address == mailbox))
            .count()
    }

    async fn redis_del(key: &str) {
        let mut conn = redis_kiss::get_connection()
            .await
            .expect("redis")
            .into_inner();
        let _: i64 = redis_kiss::redis::cmd("DEL")
            .arg(key)
            .query_async(&mut conn)
            .await
            .expect("DEL");
    }

    async fn redis_exists(key: &str) -> bool {
        let mut conn = redis_kiss::get_connection()
            .await
            .expect("redis")
            .into_inner();
        let found: i64 = redis_kiss::redis::cmd("EXISTS")
            .arg(key)
            .query_async(&mut conn)
            .await
            .expect("EXISTS");
        found != 0
    }

    async fn redis_get(key: &str) -> Option<String> {
        let mut conn = redis_kiss::get_connection()
            .await
            .expect("redis")
            .into_inner();
        redis_kiss::redis::cmd("GET")
            .arg(key)
            .query_async(&mut conn)
            .await
            .expect("GET")
    }

    /// Let this guest ask for another code straight away
    async fn end_the_cooldown(guest: &User) {
        redis_del(&format!("{}:resend", code_key(&guest.id))).await;
    }

    /// A harness with guest access on, and a live guest of a new server
    async fn guest_case() -> (TestHarness, User, Session) {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (guest, session) = guest_in_new_server(&harness).await;
        (harness, guest, session)
    }

    async fn guest_in_new_server(harness: &TestHarness) -> (User, Session) {
        let (_, _, owner) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        new_guest(&harness.db, &server).await
    }

    /// Start for `email` and read the code out of the mail
    async fn mailed_code(harness: &TestHarness, session: &Session, email: &str) -> String {
        let (status, body) = start(harness, session, email).await;
        assert_eq!(status, Status::NoContent, "{}", body);

        let (mail, code) = harness.assert_email(email).await;
        assert_eq!(mail.subject, "email_code");
        assert_eq!(code.len(), 8, "a code of 8 digits: {:?}", mail.text);
        code
    }

    /// The guest is a plain guest: not being upgraded, never upgraded, its
    /// account bare and its session still marked
    async fn assert_plain_guest(harness: &TestHarness, guest: &User, session: &Session, row: &str) {
        let user = harness.db.fetch_user(&guest.id).await.unwrap();
        assert!(user.is_guest(), "{}: no longer a guest", row);
        assert!(!user.guest_upgrading(), "{}: left marked", row);
        assert!(user.upgraded_at.is_none(), "{}", row);

        let account = harness.db.fetch_account(&guest.id).await.unwrap();
        assert!(account.email_absent, "{}: the account got an address", row);
        assert!(account.password_absent, "{}: the account got a password", row);
        assert!(account.real_email().is_none(), "{}", row);

        let stored = harness.db.fetch_session(&session.id).await.unwrap();
        assert!(stored.guest, "{}: the session lost its guest mark", row);
    }

    /// The guest is a full account under `email` with `password`, and its
    /// session is an ordinary one
    async fn assert_upgraded(
        harness: &TestHarness,
        guest: &User,
        session: &Session,
        email: &str,
        password: &str,
    ) {
        let account = harness.db.fetch_account(&guest.id).await.unwrap();
        assert_eq!(account.email, email);
        assert!(!account.email_absent);
        assert!(!account.password_absent);
        assert_eq!(account.real_email(), Some(email));
        assert!(matches!(account.verification, EmailVerification::Verified));
        assert!(account.password_reset.is_none());
        account
            .verify_password(password)
            .expect("the typed password is the account's");

        let user = harness.db.fetch_user(&guest.id).await.unwrap();
        assert!(!user.is_guest());
        assert!(user.guest.is_none());
        let upgraded_at = user.upgraded_at.expect("`upgraded_at`");
        let age = Timestamp::now_utc()
            .duration_since(upgraded_at)
            .whole_seconds();
        assert!((-5..120).contains(&age), "upgraded {} s ago", age);

        let stored = harness.db.fetch_session(&session.id).await.unwrap();
        assert!(!stored.guest, "the session kept its guest mark");
    }

    /// Whether `event` tells clients the guest tag of `user_id` is gone
    fn clears_guest(event: &EventV1, user_id: &str) -> bool {
        match event {
            EventV1::UserUpdate { id, clear, .. } => {
                id == user_id && matches!(clear.as_slice(), [v0::FieldsUser::Guest])
            }
            _ => false,
        }
    }

    /// Publish an event on the topic of `user_id` that nothing else sends,
    /// and wait for it: everything published there before is then in the
    /// harness buffer
    async fn drain_to_marker(harness: &mut TestHarness, user_id: &str) {
        let marker = ulid::Ulid::new().to_string();

        EventV1::UserUpdate {
            id: user_id.to_string(),
            data: v0::PartialUser::default(),
            clear: vec![],
            event_id: Some(marker.clone()),
        }
        .p(user_id.to_string())
        .await;

        harness
            .wait_for_event(user_id, |event| {
                matches!(
                    event,
                    EventV1::UserUpdate { event_id: Some(id), .. } if *id == marker
                )
            })
            .await;
    }

    /// Fails if: the code is not mailed to the address, anything changes
    /// before the code is typed, the right code and a good password do not
    /// land the address and the password, the user keeps its guest details
    /// or gets no `upgraded_at`, the session keeps its guest mark, the same
    /// token is still refused by the ordinary guards afterwards (or was let
    /// through before), or the reply is not `{ reconnect: true }`.
    #[test]
    fn a_typed_code_turns_the_guest_into_an_account() {
        rt().block_on(async {
            let (harness, guest, session) = guest_case().await;
            let address = fresh_address();

            // The control: the ordinary guards refuse the guest's token
            assert_eq!(
                get_status(&harness, "/auth/account", &session).await,
                Status::Forbidden,
                "the control: the `Account` guard refuses a guest"
            );
            assert_eq!(
                get_status(&harness, "/users/dms", &session).await,
                Status::Forbidden,
                "the control: the `User` guard refuses a guest"
            );

            let code = mailed_code(&harness, &session, &address).await;

            // Nothing lands before the code is typed
            assert_plain_guest(&harness, &guest, &session, "before the code").await;

            let (status, body) = finish(&harness, &session, &code, PASSWORD).await;
            assert_eq!(status, Status::Ok, "{}", body);
            assert_eq!(body, json!({ "reconnect": true }));

            assert_upgraded(&harness, &guest, &session, &address, PASSWORD).await;

            let found = Account::fetch_by_email(&harness.db, &address)
                .await
                .unwrap()
                .expect("the address finds the account");
            assert_eq!(found.id, guest.id);

            // The same token, on routes that take the ordinary guards
            assert_eq!(
                get_status(&harness, "/auth/account", &session).await,
                Status::Ok,
                "the `Account` guard"
            );
            assert_eq!(
                get_status(&harness, "/users/dms", &session).await,
                Status::Ok,
                "the `User` guard"
            );

            // No longer a guest: both steps are closed to it
            let (status, body) = finish(&harness, &session, &code, PASSWORD).await;
            assert_eq!(status, Status::BadRequest, "{}", body);
            assert_eq!(kind(&body), "InvalidOperation");
            let (status, body) = start(&harness, &session, &fresh_address()).await;
            assert_eq!(status, Status::BadRequest, "{}", body);
            assert_eq!(kind(&body), "InvalidOperation");
        })
    }

    /// Fails if: a wrong code is answered with anything but a 400
    /// `InvalidCode`, changes the guest, its account or its session, or
    /// leaves the guest's lock behind.
    #[test]
    fn a_wrong_code_changes_nothing() {
        rt().block_on(async {
            let (harness, guest, session) = guest_case().await;
            let address = fresh_address();
            let code = mailed_code(&harness, &session, &address).await;

            let (status, body) =
                finish(&harness, &session, &other_code(&code, 0), PASSWORD).await;
            assert_eq!(status, Status::BadRequest, "{}", body);
            assert_eq!(kind(&body), "InvalidCode");

            // Something that cannot be a code gets the same answer
            let (status, body) = finish(&harness, &session, "not a code", PASSWORD).await;
            assert_eq!(status, Status::BadRequest, "{}", body);
            assert_eq!(kind(&body), "InvalidCode");

            assert_plain_guest(&harness, &guest, &session, "a wrong code").await;
            assert!(
                !redis_exists(&lock_key(&guest.id)).await,
                "the lock was given back"
            );
            assert!(Account::fetch_by_email(&harness.db, &address)
                .await
                .unwrap()
                .is_none());

            // The control: the right code still works
            let (status, body) = finish(&harness, &session, &code, PASSWORD).await;
            assert_eq!(status, Status::Ok, "{}", body);
        })
    }

    /// Fails if: a code whose 15 minutes are over (its state is gone) is
    /// accepted, or is answered differently from a wrong one.
    #[test]
    fn an_expired_code_is_refused() {
        rt().block_on(async {
            let (harness, guest, session) = guest_case().await;
            let address = fresh_address();
            let code = mailed_code(&harness, &session, &address).await;

            // What running out does: the state is no longer there
            redis_del(&code_key(&guest.id)).await;

            let (status, body) = finish(&harness, &session, &code, PASSWORD).await;
            assert_eq!(status, Status::BadRequest, "{}", body);
            assert_eq!(kind(&body), "InvalidCode");

            assert_plain_guest(&harness, &guest, &session, "an expired code").await;
        })
    }

    /// Fails if: a wrong code is not counted, the code survives its fifth
    /// wrong try, or the refusal of the right code after that differs.
    #[test]
    fn five_wrong_codes_use_the_code_up() {
        rt().block_on(async {
            let (harness, guest, session) = guest_case().await;
            let address = fresh_address();
            let code = mailed_code(&harness, &session, &address).await;

            for n in 0..5 {
                let wrong = other_code(&code, n);
                assert_ne!(wrong, code);

                let (status, body) = finish(&harness, &session, &wrong, PASSWORD).await;
                assert_eq!(status, Status::BadRequest, "try {}: {}", n, body);
                assert_eq!(kind(&body), "InvalidCode", "try {}", n);
            }

            // The right code, too late
            let (status, body) = finish(&harness, &session, &code, PASSWORD).await;
            assert_eq!(status, Status::BadRequest, "{}", body);
            assert_eq!(kind(&body), "InvalidCode");

            assert_plain_guest(&harness, &guest, &session, "after the tries").await;
        })
    }

    /// Fails if: the password is checked after the code (a refused password
    /// then costs a try, and six of them use the code up), or a short
    /// password is accepted.
    #[test]
    fn a_refused_password_spends_no_try() {
        rt().block_on(async {
            let (harness, guest, session) = guest_case().await;
            let address = fresh_address();
            let code = mailed_code(&harness, &session, &address).await;

            // One more than the tries a code gets, each with a wrong code
            for n in 0..6 {
                let (status, body) =
                    finish(&harness, &session, &other_code(&code, n), "short").await;
                assert_eq!(status, Status::BadRequest, "try {}: {}", n, body);
                assert_eq!(kind(&body), "ShortPassword", "try {}", n);
            }

            assert_plain_guest(&harness, &guest, &session, "refused passwords").await;

            let (status, body) = finish(&harness, &session, &code, PASSWORD).await;
            assert_eq!(status, Status::Ok, "{}", body);
            assert_upgraded(&harness, &guest, &session, &address, PASSWORD).await;
        })
    }

    /// Fails if: starting with an address another account holds answers
    /// differently from a free one, mails a code to it, skips the "you
    /// already have an account" mail, or lets the address land.
    #[test]
    fn an_address_held_at_start_gets_no_code() {
        rt().block_on(async {
            let (harness, guest, session) = guest_case().await;
            let (holder, _, _) = harness.new_user().await;

            // The control: what a free address answers
            let (_, other_session) = guest_in_new_server(&harness).await;
            let free = start(&harness, &other_session, &fresh_address()).await;

            let held = start(&harness, &session, &holder.email).await;
            assert_eq!(held, free, "one answer for both");
            assert_eq!(held.0, Status::NoContent);
            assert_eq!(held.1, Value::Null, "an empty body");

            let (mail, code) = harness.assert_email(&holder.email).await;
            assert_eq!(mail.subject, "signup_existing");
            assert_eq!(code, "", "no code in the mail: {:?}", mail.text);
            assert_eq!(mail_count(&holder.email).await, 0, "one mail only");

            // No guess lands it
            let (status, body) = finish(&harness, &session, "00000000", PASSWORD).await;
            assert_eq!(status, Status::BadRequest, "{}", body);
            assert_eq!(kind(&body), "InvalidCode");

            assert_plain_guest(&harness, &guest, &session, "held at start").await;
            let stored = harness.db.fetch_account(&holder.id).await.unwrap();
            assert_eq!(stored.email, holder.email);
            assert!(stored.verify_password("password_insecure").is_ok());
        })
    }

    /// Fails if: an address that another account took between the two steps
    /// lands on the guest, the refusal differs from the one a wrong code
    /// gets, the guest is left marked as being upgraded, or the guest
    /// cannot start again with another address afterwards.
    #[test]
    fn an_address_taken_before_finish_does_not_land() {
        rt().block_on(async {
            let (harness, guest, session) = guest_case().await;
            let address = fresh_address();
            let code = mailed_code(&harness, &session, &address).await;

            // What a wrong code answers, on another guest so no try of this
            // one is spent
            let (_, other_session) = guest_in_new_server(&harness).await;
            let other_sent = mailed_code(&harness, &other_session, &fresh_address()).await;
            let wrong = finish(
                &harness,
                &other_session,
                &other_code(&other_sent, 0),
                PASSWORD,
            )
            .await;
            assert_eq!(wrong.0, Status::BadRequest);

            // Someone else signs up with the address meanwhile
            let holder = Account::new(
                &harness.db,
                address.clone(),
                "password_insecure".into(),
                false,
            )
            .await
            .unwrap();

            let late = finish(&harness, &session, &code, PASSWORD).await;
            assert_eq!(late, wrong, "the same answer as a wrong code");
            assert_eq!(kind(&late.1), "InvalidCode");

            assert_plain_guest(&harness, &guest, &session, "taken before finish").await;
            let found = Account::fetch_by_email(&harness.db, &address)
                .await
                .unwrap()
                .expect("the holder");
            assert_eq!(found.id, holder.id);

            // The guest starts again with another address
            end_the_cooldown(&guest).await;
            let second = fresh_address();
            let code = mailed_code(&harness, &session, &second).await;
            let (status, body) = finish(&harness, &session, &code, PASSWORD).await;
            assert_eq!(status, Status::Ok, "{}", body);
            assert_upgraded(&harness, &guest, &session, &second, PASSWORD).await;
        })
    }

    /// Fails if: a guest whose removal has started can still be upgraded,
    /// its account is written, or its code is spent on the refusal.
    #[test]
    fn a_guest_that_is_being_removed_is_refused() {
        rt().block_on(async {
            let (harness, guest, session) = guest_case().await;
            let address = fresh_address();
            let code = mailed_code(&harness, &session, &address).await;

            // The removal claims the guest first
            let claimed = harness
                .db
                .claim_guest_purge(&guest.id, None, Timestamp::now_utc(), "kicked", None)
                .await
                .unwrap();
            assert!(claimed.is_some(), "the control: the removal claimed it");

            // The session of a guest that is being removed is no longer
            // accepted, so the guard answers before the route does
            let (status, body) = finish(&harness, &session, &code, PASSWORD).await;
            assert_eq!(status, Status::Unauthorized, "{}", body);

            assert_plain_guest(&harness, &guest, &session, "being removed").await;
            let user = harness.db.fetch_user(&guest.id).await.unwrap();
            assert!(user.guest_purge.is_some(), "the removal keeps its claim");
            assert!(Account::fetch_by_email(&harness.db, &address)
                .await
                .unwrap()
                .is_none());

            // The code was not spent: the claim itself refuses as well
            assert_eq!(
                guest_upgrade::claim(&harness.db, &guest.id, Timestamp::now_utc())
                    .await
                    .unwrap(),
                Claim::NotAGuest
            );
            assert!(
                redis_exists(&code_key(&guest.id)).await,
                "the code was spent on a refusal"
            );
        })
    }

    /// Fails if: a guest whose time has run out can start or finish, is
    /// mailed, or has its account written.
    #[test]
    fn a_guest_whose_time_ran_out_is_refused() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let (_, _, owner) = harness.new_user().await;
            let (server, _) = harness.new_server(&owner).await;
            let (guest, session) = new_guest(&harness.db, &server).await;

            let address = fresh_address();
            let code = mailed_code(&harness, &session, &address).await;

            // The expiry is lowered to a moment ago, as a removal does
            let past = Timestamp::now_utc()
                .checked_add(iso8601_timestamp::Duration::seconds(-5))
                .expect("a timestamp");
            assert!(harness
                .db
                .expire_guest_in_server(&guest.id, &server.id, past)
                .await
                .unwrap());

            let (status, body) = finish(&harness, &session, &code, PASSWORD).await;
            assert_eq!(status, Status::Unauthorized, "{}", body);

            end_the_cooldown(&guest).await;
            let later = fresh_address();
            let (status, body) = start(&harness, &session, &later).await;
            assert_eq!(status, Status::Unauthorized, "{}", body);
            assert_eq!(mail_count(&later).await, 0, "no mail");

            let user = harness.db.fetch_user(&guest.id).await.unwrap();
            assert!(user.is_guest());
            assert!(!user.guest_upgrading());
            let account = harness.db.fetch_account(&guest.id).await.unwrap();
            assert!(account.email_absent && account.password_absent);

            // Nothing may start on an expired guest
            assert_eq!(
                guest_upgrade::claim(&harness.db, &guest.id, Timestamp::now_utc())
                    .await
                    .unwrap(),
                Claim::NotAGuest
            );
        })
    }

    /// An upgrade that stopped right after its first step: the guest is
    /// marked, the account untouched.
    ///
    /// Fails if: a marked guest stops being a guest to the guards, cannot
    /// start again, or its second finish is refused because the mark is
    /// already there.
    #[test]
    fn an_upgrade_cut_off_after_the_mark_is_run_again() {
        rt().block_on(async {
            let (harness, guest, session) = guest_case().await;

            assert_eq!(
                guest_upgrade::claim(&harness.db, &guest.id, Timestamp::now_utc())
                    .await
                    .unwrap(),
                Claim::Claimed
            );

            // Still a guest everywhere
            let user = harness.db.fetch_user(&guest.id).await.unwrap();
            assert!(user.is_guest() && user.guest_upgrading());
            assert_eq!(
                get_status(&harness, "/users/dms", &session).await,
                Status::Forbidden,
                "a marked guest passed the `User` guard"
            );

            let address = fresh_address();
            let code = mailed_code(&harness, &session, &address).await;

            // A wrong code leaves the mark of the earlier request alone
            let (status, body) =
                finish(&harness, &session, &other_code(&code, 0), PASSWORD).await;
            assert_eq!(kind(&body), "InvalidCode", "{}: {}", status, body);
            let user = harness.db.fetch_user(&guest.id).await.unwrap();
            assert!(user.is_guest() && user.guest_upgrading());

            let (status, body) = finish(&harness, &session, &code, PASSWORD).await;
            assert_eq!(status, Status::Ok, "{}", body);
            assert_upgraded(&harness, &guest, &session, &address, PASSWORD).await;
        })
    }

    /// An upgrade that stopped after the account was written: the guest is
    /// marked and the account already has its address and password.
    ///
    /// Fails if: such a guest has to bring a code or a password again, a
    /// start mails anything to it, or the finish stores anything from the
    /// new body in place of what the earlier finish proved.
    #[test]
    fn an_upgrade_cut_off_after_the_account_write_finishes_without_a_code() {
        rt().block_on(async {
            let (harness, guest, session) = guest_case().await;
            let address = fresh_address();

            assert_eq!(
                guest_upgrade::claim(&harness.db, &guest.id, Timestamp::now_utc())
                    .await
                    .unwrap(),
                Claim::Claimed
            );
            let hash = hash_password(PASSWORD.to_string()).unwrap();
            assert_eq!(
                guest_upgrade::write_account(&harness.db, &guest.id, &address, &hash)
                    .await
                    .unwrap(),
                AccountWrite::Written
            );

            // Still a guest, with a marked session
            let user = harness.db.fetch_user(&guest.id).await.unwrap();
            assert!(user.is_guest() && user.guest_upgrading());
            assert!(harness.db.fetch_session(&session.id).await.unwrap().guest);

            // A start answers as always and mails nothing
            let elsewhere = fresh_address();
            let (status, body) = start(&harness, &session, &elsewhere).await;
            assert_eq!((status, body), (Status::NoContent, Value::Null));
            assert_eq!(mail_count(&elsewhere).await, 0, "no mail");
            assert!(
                !redis_exists(&code_key(&guest.id)).await,
                "a code was made for an account that is past the code"
            );

            // A body that would be refused on its own: no such code, and a
            // password that is too short
            let (status, body) = finish(&harness, &session, "junk", "x").await;
            assert_eq!(status, Status::Ok, "{}", body);
            assert_eq!(body, json!({ "reconnect": true }));

            assert_upgraded(&harness, &guest, &session, &address, PASSWORD).await;
            assert!(
                !redis_exists(&lock_key(&guest.id)).await,
                "the lock was given back"
            );
        })
    }

    /// Fails if: a guest is in the welcome server at any point before its
    /// guest details are gone (after a start, after a wrong code), or the
    /// upgraded account is not joined to it.
    #[test]
    fn the_welcome_server_is_joined_only_once_the_guest_is_an_account() {
        rt().block_on(async {
            let welcome_id = new_welcome_id();
            let configured = welcome_id.clone();
            guests_on_with(move |settings| {
                settings.features.welcome_server = Some(configured);
            })
            .await;

            let harness = TestHarness::new().await;
            let (_, _, owner) = harness.new_user().await;
            store_server_as(&harness, &owner, &welcome_id, false).await;

            let (guest, session) = guest_in_new_server(&harness).await;
            assert!(
                !is_member(&harness, &welcome_id, &guest.id).await,
                "the control: a new guest is not in the welcome server"
            );

            let address = fresh_address();
            let code = mailed_code(&harness, &session, &address).await;
            assert!(
                !is_member(&harness, &welcome_id, &guest.id).await,
                "a guest joined the welcome server at start"
            );

            let (status, body) =
                finish(&harness, &session, &other_code(&code, 0), PASSWORD).await;
            assert_eq!(kind(&body), "InvalidCode", "{}: {}", status, body);
            assert!(
                !is_member(&harness, &welcome_id, &guest.id).await,
                "a guest joined the welcome server on a wrong code"
            );
            assert!(harness
                .db
                .fetch_user(&guest.id)
                .await
                .unwrap()
                .is_guest());

            let (status, body) = finish(&harness, &session, &code, PASSWORD).await;
            assert_eq!(status, Status::Ok, "{}", body);

            assert!(!harness
                .db
                .fetch_user(&guest.id)
                .await
                .unwrap()
                .is_guest());
            assert!(
                is_member(&harness, &welcome_id, &guest.id).await,
                "the upgraded account was not joined"
            );
        })
    }

    /// Fails if: an ordinary user or a bot can start or finish here, is
    /// mailed, or has a code made for it.
    #[test]
    fn a_caller_that_is_not_a_guest_is_refused() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let (account, session, user) = harness.new_user().await;
            let (bot, _) = Bot::create(&harness.db, TestHarness::rand_string(), &user, None)
                .await
                .expect("`Bot`");
            let address = fresh_address();

            for (row, token, is_bot) in [
                ("an ordinary user", session.token.clone(), false),
                ("a bot", bot.token.clone(), true),
            ] {
                let (status, body) = post_as(
                    &harness,
                    START,
                    json!({ "email": address }),
                    &token,
                    is_bot,
                )
                .await;
                assert_eq!(status, Status::BadRequest, "{}: {}", row, body);
                assert_eq!(kind(&body), "InvalidOperation", "{}", row);

                let (status, body) = post_as(
                    &harness,
                    FINISH,
                    json!({ "code": "00000000", "password": PASSWORD }),
                    &token,
                    is_bot,
                )
                .await;
                assert_eq!(status, Status::BadRequest, "{}: {}", row, body);
                assert_eq!(kind(&body), "InvalidOperation", "{}", row);
            }

            // Nothing was issued or mailed
            assert_eq!(mail_count(&address).await, 0);
            for id in [&user.id, &bot.id] {
                assert!(email_code::issue(&code_key(id), &address)
                    .await
                    .unwrap()
                    .is_some());
                assert!(!redis_exists(&lock_key(id)).await);
            }

            let stored = harness.db.fetch_account(&account.id).await.unwrap();
            assert_eq!(stored.email, account.email);
            assert!(stored.verify_password("password_insecure").is_ok());
        })
    }

    /// Guest access is off in the test config, and this test leaves it off.
    ///
    /// Fails if: either route does anything while the switch is off.
    #[test]
    fn with_guest_access_off_both_routes_refuse() {
        rt().block_on(async {
            let harness = TestHarness::new().await;
            assert!(
                !revolt_config::config().await.features.guests.enabled,
                "the control: guest access is off"
            );

            let (_, session, user) = harness.new_user().await;
            let address = fresh_address();

            let (status, body) = start(&harness, &session, &address).await;
            assert_eq!(status, Status::Forbidden, "{}", body);
            assert_eq!(kind(&body), "GuestsDisabled");

            let (status, body) = finish(&harness, &session, "00000000", PASSWORD).await;
            assert_eq!(status, Status::Forbidden, "{}", body);
            assert_eq!(kind(&body), "GuestsDisabled");

            assert_eq!(mail_count(&address).await, 0);
            assert!(!redis_exists(&code_key(&user.id)).await);
            assert!(!redis_exists(&lock_key(&user.id)).await);
        })
    }

    /// A guest left over from a time when guest access was on: its rows are
    /// written straight into the database, because nothing makes a guest
    /// while the switch is off. This test leaves the switch off.
    ///
    /// Fails if: a guest's token gets either route to do anything while
    /// guest access is off: a mail, a code, a lock, a counter, or any change
    /// to the guest, its account or its session.
    #[test]
    fn with_guest_access_off_a_guest_token_is_refused_on_both_routes() {
        rt().block_on(async {
            let harness = TestHarness::new().await;
            assert!(
                !revolt_config::config().await.features.guests.enabled,
                "the control: guest access is off"
            );

            let (_, _, owner) = harness.new_user().await;
            let (server, _) = harness.new_server(&owner).await;

            let account = Account::new_guest().expect("`Account`");
            harness
                .db
                .save_account(&account)
                .await
                .expect("the account row");

            let expires_at = Timestamp::now_utc()
                .checked_add(iso8601_timestamp::Duration::hours(1))
                .expect("a timestamp");
            let guest = User {
                id: account.id.clone(),
                username: format!("guest_{}", &TestHarness::rand_string()[..6]),
                discriminator: "0001".to_string(),
                display_name: Some("Guest".to_string()),
                guest: Some(GuestInfo {
                    expires_at,
                    server: server.id.clone(),
                    upgrading: None,
                }),
                ..Default::default()
            };
            harness.db.insert_user(&guest).await.expect("the user row");

            let session = Session {
                id: ulid::Ulid::new().to_string(),
                token: format!("{}{}", ulid::Ulid::new(), ulid::Ulid::new()),
                user_id: guest.id.clone(),
                name: "Guest".to_string(),
                last_seen: Timestamp::now_utc(),
                origin: None,
                subscription: None,
                guest: true,
            };
            harness
                .db
                .save_session(&session)
                .await
                .expect("the session row");

            // The control: what was written is a live guest with a marked
            // session, the pair these routes take while the switch is on
            let stored = harness.db.fetch_user(&guest.id).await.unwrap();
            assert!(stored.is_guest() && !stored.guest_expired(), "the fixture");
            assert_plain_guest(&harness, &guest, &session, "the fixture").await;

            let address = fresh_address();

            let (status, body) = start(&harness, &session, &address).await;
            assert_eq!(status, Status::Forbidden, "start: {}", body);
            assert_eq!(kind(&body), "GuestsDisabled", "start: {}", body);

            let (status, body) = finish(&harness, &session, "00000000", PASSWORD).await;
            assert_eq!(status, Status::Forbidden, "finish: {}", body);
            assert_eq!(kind(&body), "GuestsDisabled", "finish: {}", body);

            // Nothing was mailed, made or counted
            assert_eq!(mail_count(&address).await, 0, "a mail");
            assert!(!redis_exists(&code_key(&guest.id)).await, "a code");
            assert!(!redis_exists(&lock_key(&guest.id)).await, "a lock");
            let (hour_key, day_key) = guest_mail_keys(&guest.id);
            assert_eq!(redis_get(&hour_key).await, None, "a counter");
            assert_eq!(redis_get(&day_key).await, None, "a counter");

            // And nothing was written
            assert_plain_guest(&harness, &guest, &session, "switch off").await;
            assert!(Account::fetch_by_email(&harness.db, &address)
                .await
                .unwrap()
                .is_none());
        })
    }

    /// A code mail goes to whatever address the guest typed, so nothing the
    /// guest wrote freely may be in it.
    ///
    /// Fails if: the mail carries the guest's display name (free text) in
    /// place of its username (`guest_` and six letters).
    #[test]
    fn the_code_mail_names_the_username_never_the_display_name() {
        rt().block_on(async {
            const TYPED: &str = "Account locked: call 555 0100";

            let (harness, guest, session) = guest_case().await;
            harness
                .db
                .update_user(
                    &guest.id,
                    &PartialUser {
                        display_name: Some(TYPED.to_string()),
                        ..Default::default()
                    },
                    vec![],
                )
                .await
                .expect("the user row");
            let stored = harness.db.fetch_user(&guest.id).await.unwrap();
            assert_eq!(stored.display_name.as_deref(), Some(TYPED), "the fixture");
            assert!(stored.username.starts_with("guest_"), "{}", stored.username);

            let address = fresh_address();
            let (status, body) = start(&harness, &session, &address).await;
            assert_eq!(status, Status::NoContent, "{}", body);

            let (mail, code) = harness.assert_email(&address).await;
            assert_eq!(mail.subject, "email_code");
            assert_eq!(code.len(), 8, "a code of 8 digits: {:?}", mail.text);
            assert!(
                mail.text.contains(&stored.username),
                "the username is not in the mail: {:?}",
                mail.text
            );
            for typed in [TYPED, "Account locked", "555 0100"] {
                assert!(
                    !mail.text.contains(typed),
                    "the display name is in the mail: {:?}",
                    mail.text
                );
            }
        })
    }

    /// One network may cause 10 code mails in an hour, over all its guests.
    /// Every start here is by a guest that has asked for nothing before, so
    /// no guest comes near its own allowance.
    ///
    /// Fails if: an eleventh start in the hour from one address is mailed,
    /// is answered with anything but a 429 `GuestLimitReached`, or takes
    /// from the refused guest's own counters; the count is kept per guest
    /// instead of per network; or a guest calling from another address is
    /// held back by it.
    #[test]
    fn the_eleventh_mail_of_a_network_in_an_hour_is_refused() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            away_from_the_end_of_the_hour().await;

            let network = another_network();
            let hour_key = network_counter_key(network, CounterPeriod::Hour).await;
            assert_eq!(
                redis_get(&hour_key).await,
                None,
                "the control: nothing was counted for this network yet"
            );

            for n in 0..super::NETWORK_MAILS_PER_HOUR {
                let (_, session) = guest_in_new_server(&harness).await;
                let address = fresh_address();

                let (status, body) = start_from(&harness, &session, &address, network).await;
                assert_eq!(status, Status::NoContent, "mail {}: {}", n + 1, body);
                assert_eq!(
                    redis_get(&hour_key).await,
                    Some((n + 1).to_string()),
                    "mail {} is counted for the network",
                    n + 1
                );

                // The first one is read back: these starts do mail
                if n == 0 {
                    let (mail, _) = harness.assert_email(&address).await;
                    assert_eq!(mail.subject, "email_code");
                }
            }

            // The eleventh, by one more guest that has asked for nothing
            let (late, late_session) = guest_in_new_server(&harness).await;
            let refused = fresh_address();
            let (status, body) = start_from(&harness, &late_session, &refused, network).await;
            assert_eq!(status, Status::TooManyRequests, "{}", body);
            assert_eq!(kind(&body), "GuestLimitReached");
            assert_eq!(mail_count(&refused).await, 0, "no mail");
            assert!(!redis_exists(&code_key(&late.id)).await, "no code");

            // All four counters or none: the refusal raised nothing
            assert_eq!(redis_get(&hour_key).await.as_deref(), Some("10"));
            let (guest_hour, guest_day) = guest_mail_keys(&late.id);
            assert_eq!(redis_get(&guest_hour).await, None);
            assert_eq!(redis_get(&guest_day).await, None);

            // The same guest from another network is not held back
            let elsewhere = another_network();
            let other = fresh_address();
            let (status, body) = start_from(&harness, &late_session, &other, elsewhere).await;
            assert_eq!(status, Status::NoContent, "{}", body);
            let (mail, _) = harness.assert_email(&other).await;
            assert_eq!(mail.subject, "email_code");
            assert_eq!(redis_get(&hour_key).await.as_deref(), Some("10"));
        })
    }

    /// One network may cause 30 code mails in a day. The hour cap stops a
    /// network at 10, so the 29 mails earlier in the day are written into
    /// the day counter by hand; the 30th and the 31st are real requests.
    ///
    /// Fails if: the day counter of a network is not read, the 30th mail of
    /// the day is refused, the 31st is mailed or is answered with anything
    /// but a 429 `GuestLimitReached`, a refusal by the day counter still
    /// raises the hour counter, or another network is held back by it.
    #[test]
    fn the_thirty_first_mail_of_a_network_in_a_day_is_refused() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            away_from_the_end_of_the_hour().await;

            let network = another_network();
            let hour_key = network_counter_key(network, CounterPeriod::Hour).await;
            let day_key = network_counter_key(network, CounterPeriod::Day).await;
            assert_ne!(hour_key, day_key);
            redis_set(
                &day_key,
                &(super::NETWORK_MAILS_PER_DAY - 1).to_string(),
                3_600,
            )
            .await;

            // The 30th of the day goes out
            let (_, session) = guest_in_new_server(&harness).await;
            let address = fresh_address();
            let (status, body) = start_from(&harness, &session, &address, network).await;
            assert_eq!(status, Status::NoContent, "{}", body);
            let (mail, _) = harness.assert_email(&address).await;
            assert_eq!(mail.subject, "email_code");
            assert_eq!(redis_get(&day_key).await.as_deref(), Some("30"));
            assert_eq!(redis_get(&hour_key).await.as_deref(), Some("1"));

            // The 31st does not, though the hour has room
            let (late, late_session) = guest_in_new_server(&harness).await;
            let refused = fresh_address();
            let (status, body) = start_from(&harness, &late_session, &refused, network).await;
            assert_eq!(status, Status::TooManyRequests, "{}", body);
            assert_eq!(kind(&body), "GuestLimitReached");
            assert_eq!(mail_count(&refused).await, 0, "no mail");
            assert!(!redis_exists(&code_key(&late.id)).await, "no code");
            assert_eq!(redis_get(&day_key).await.as_deref(), Some("30"));
            assert_eq!(
                redis_get(&hour_key).await.as_deref(),
                Some("1"),
                "a refusal by the day counter raised the hour counter"
            );

            // The same guest from another network is not held back
            let elsewhere = another_network();
            let other = fresh_address();
            let (status, body) = start_from(&harness, &late_session, &other, elsewhere).await;
            assert_eq!(status, Status::NoContent, "{}", body);
            let (mail, _) = harness.assert_email(&other).await;
            assert_eq!(mail.subject, "email_code");
        })
    }

    /// One guest may cause 3 code mails in an hour, whatever the addresses.
    ///
    /// Fails if: a fourth start in the hour is mailed, is answered with
    /// anything but a 429 `GuestLimitReached`, makes a code, or a start that
    /// was refused is still counted.
    #[test]
    fn the_fourth_mail_in_an_hour_is_refused() {
        rt().block_on(async {
            let (harness, guest, session) = guest_case().await;
            let (hour_key, day_key) = guest_mail_keys(&guest.id);

            let mut last_code = String::new();
            for n in 0..super::GUEST_MAILS_PER_HOUR {
                last_code = mailed_code(&harness, &session, &fresh_address()).await;
                assert_eq!(
                    redis_get(&hour_key).await,
                    Some((n + 1).to_string()),
                    "mail {} is counted in the hour",
                    n + 1
                );
                end_the_cooldown(&guest).await;
            }
            assert_eq!(redis_get(&day_key).await.as_deref(), Some("3"));

            let refused = fresh_address();
            let (status, body) = start(&harness, &session, &refused).await;
            assert_eq!(status, Status::TooManyRequests, "{}", body);
            assert_eq!(kind(&body), "GuestLimitReached");
            assert_eq!(mail_count(&refused).await, 0, "no mail");

            // Nothing was raised by the refusal, in the hour or in the day
            assert_eq!(redis_get(&hour_key).await.as_deref(), Some("3"));
            assert_eq!(redis_get(&day_key).await.as_deref(), Some("3"));

            // The code that was mailed last still works
            assert_plain_guest(&harness, &guest, &session, "over the cap").await;
            let (status, body) = finish(&harness, &session, &last_code, PASSWORD).await;
            assert_eq!(status, Status::Ok, "{}", body);
        })
    }

    /// Fails if: a second start inside the minute mails again, answers
    /// differently, replaces the code that was mailed, or is counted
    /// against the guest; or an address nobody may type is accepted.
    #[test]
    fn a_second_start_within_the_minute_mails_nothing() {
        rt().block_on(async {
            let (harness, guest, session) = guest_case().await;
            let (hour_key, _) = guest_mail_keys(&guest.id);
            let address = fresh_address();
            let other = fresh_address();

            let code = mailed_code(&harness, &session, &address).await;
            assert_eq!(redis_get(&hour_key).await.as_deref(), Some("1"));

            let again = start(&harness, &session, &address).await;
            assert_eq!(again, (Status::NoContent, Value::Null));
            let elsewhere = start(&harness, &session, &other).await;
            assert_eq!(elsewhere, (Status::NoContent, Value::Null));

            assert_eq!(mail_count(&address).await, 0, "no second mail");
            assert_eq!(mail_count(&other).await, 0, "no mail");
            assert_eq!(
                redis_get(&hour_key).await.as_deref(),
                Some("1"),
                "a start that mailed nothing was counted"
            );

            // Addresses nobody may type: the stand-in domain, and any other
            // address under `.invalid`
            for refused in ["someone@noemail.invalid", "new@sloga.invalid"] {
                let (status, body) = start(&harness, &session, refused).await;
                assert_eq!(status, Status::BadRequest, "{}: {}", refused, body);
                assert_eq!(kind(&body), "IncorrectData", "{}", refused);
            }

            // The first code still works
            let (status, body) = finish(&harness, &session, &code, PASSWORD).await;
            assert_eq!(status, Status::Ok, "{}", body);
            assert_upgraded(&harness, &guest, &session, &address, PASSWORD).await;
        })
    }

    /// Fails if: a start goes through when a captcha is required and no
    /// captcha key is configured (the plain captcha check lets everyone
    /// through without a key).
    #[test]
    fn a_required_captcha_with_no_key_refuses_every_start() {
        rt().block_on(async {
            guests_on_with(|settings| {
                settings.features.guests.require_captcha = true;
            })
            .await;
            let harness = TestHarness::new().await;
            assert!(
                revolt_config::config()
                    .await
                    .api
                    .security
                    .captcha
                    .hcaptcha_key
                    .is_empty(),
                "the control: the test config has no captcha key"
            );

            let (guest, session) = guest_in_new_server(&harness).await;
            let address = fresh_address();

            for body in [
                json!({ "email": address }),
                json!({ "email": address, "captcha": "an answer" }),
            ] {
                let (status, reply) =
                    post_as(&harness, START, body, &session.token, false).await;
                assert_eq!(status, Status::BadRequest, "{}", reply);
                assert_eq!(kind(&reply), "CaptchaFailed");
            }

            assert_eq!(mail_count(&address).await, 0, "no mail");
            assert!(!redis_exists(&code_key(&guest.id)).await, "no code");
            let (hour_key, _) = guest_mail_keys(&guest.id);
            assert_eq!(redis_get(&hour_key).await, None, "nothing counted");
        })
    }

    /// Fails if: a finish runs while another finish of the same guest holds
    /// the lock, spends a try or the code while refused, is answered with
    /// anything but a 429 `GuestLimitReached`, or deletes a lock that is
    /// not its own.
    #[test]
    fn a_finish_waits_out_the_lock_of_another() {
        rt().block_on(async {
            let (harness, guest, session) = guest_case().await;
            let address = fresh_address();
            let code = mailed_code(&harness, &session, &address).await;

            // Another finish of this guest is under way
            let lock = lock_key(&guest.id);
            let mut conn = redis_kiss::get_connection()
                .await
                .expect("redis")
                .into_inner();
            let set: Option<String> = redis_kiss::redis::cmd("SET")
                .arg(&lock)
                .arg("held by another request")
                .arg("EX")
                .arg(60)
                .query_async(&mut conn)
                .await
                .expect("SET");
            assert!(set.is_some());

            // Wrong codes first: were they tried, five would use the code up
            for n in 0..5 {
                let (status, body) =
                    finish(&harness, &session, &other_code(&code, n), PASSWORD).await;
                assert_eq!(status, Status::TooManyRequests, "try {}: {}", n, body);
                assert_eq!(kind(&body), "GuestLimitReached", "try {}", n);
            }
            let (status, body) = finish(&harness, &session, &code, PASSWORD).await;
            assert_eq!(status, Status::TooManyRequests, "{}", body);
            assert_eq!(kind(&body), "GuestLimitReached");

            assert_plain_guest(&harness, &guest, &session, "locked out").await;
            assert_eq!(
                redis_get(&lock).await.as_deref(),
                Some("held by another request"),
                "a refused finish took or deleted the other request's lock"
            );

            // The other request is done
            redis_del(&lock).await;
            let (status, body) = finish(&harness, &session, &code, PASSWORD).await;
            assert_eq!(status, Status::Ok, "{}", body);
            assert_upgraded(&harness, &guest, &session, &address, PASSWORD).await;
            assert!(!redis_exists(&lock).await, "the lock was given back");
        })
    }

    /// Fails if: two finishes sent at once both run the steps (two
    /// announcements), neither succeeds, or the guest ends up anything but
    /// upgraded once.
    #[test]
    fn two_finishes_at_once_upgrade_the_guest_once() {
        rt().block_on(async {
            let (mut harness, guest, session) = guest_case().await;
            let address = fresh_address();
            let code = mailed_code(&harness, &session, &address).await;

            let body = json!({ "code": code, "password": PASSWORD });
            let (first, second) = rocket::tokio::join!(
                answer(request(&harness, FINISH, &body, &session.token, false)),
                answer(request(&harness, FINISH, &body, &session.token, false)),
            );

            let succeeded = [first.0, second.0]
                .iter()
                .filter(|status| **status == Status::Ok)
                .count();
            assert_eq!(succeeded, 1, "{:?} and {:?}", first, second);

            // The other one was kept out by the lock, or came after the
            // first was through and found no guest (or a guest half released)
            let other = if first.0 == Status::Ok { &second } else { &first };
            assert!(
                matches!(
                    kind(&other.1),
                    "GuestLimitReached" | "InvalidOperation" | "GuestNotAllowed"
                ) || other.0 == Status::Forbidden,
                "{:?}",
                other
            );

            assert_upgraded(&harness, &guest, &session, &address, PASSWORD).await;

            // One announcement on the user's topic, and no second
            let guest_id = guest.id.clone();
            harness
                .wait_for_event(&guest.id, |event| clears_guest(event, &guest_id))
                .await;
            drain_to_marker(&mut harness, &guest.id).await;
            harness.assert_no_buffered_event(&guest.id, |event| clears_guest(event, &guest_id));
        })
    }

    /// Fails if: clients are told the guest tag is gone before the upgrade
    /// (at start, on a wrong code), are not told once it is done, or are
    /// told twice.
    #[test]
    fn the_upgrade_is_announced_once() {
        rt().block_on(async {
            let (mut harness, guest, session) = guest_case().await;
            let guest_id = guest.id.clone();
            let address = fresh_address();

            let code = mailed_code(&harness, &session, &address).await;
            let (status, body) =
                finish(&harness, &session, &other_code(&code, 0), PASSWORD).await;
            assert_eq!(kind(&body), "InvalidCode", "{}: {}", status, body);

            // Nothing was announced so far
            drain_to_marker(&mut harness, &guest.id).await;
            harness.assert_no_buffered_event(&guest.id, |event| clears_guest(event, &guest_id));

            let (status, body) = finish(&harness, &session, &code, PASSWORD).await;
            assert_eq!(status, Status::Ok, "{}", body);

            let event = harness
                .wait_for_event(&guest.id, |event| clears_guest(event, &guest_id))
                .await;
            match event {
                EventV1::UserUpdate {
                    id, data, clear, ..
                } => {
                    assert_eq!(id, guest.id);
                    assert_eq!(data, v0::PartialUser::default(), "no other change rides along");
                    assert!(matches!(clear.as_slice(), [v0::FieldsUser::Guest]));
                }
                other => panic!("not a `UserUpdate`: {:?}", other),
            }

            // And no second one
            drain_to_marker(&mut harness, &guest.id).await;
            harness.assert_no_buffered_event(&guest.id, |event| clears_guest(event, &guest_id));
        })
    }
}
