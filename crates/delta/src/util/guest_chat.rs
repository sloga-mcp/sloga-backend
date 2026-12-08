//! Guest chat limits that need Redis: slow mode, the repeat detector, and
//! the reaction and report rates.
//!
//! The rules that need nothing but the request are in
//! `revolt_database::util::guest_chat`. A route asks those first, so a
//! refused draft spends nothing here.
//!
//! Every function here is for a guest and is called for a guest only: the
//! routes ask `user.is_guest()` first. None of them reads a config key of
//! its own; the numbers are the constants below.
//!
//! Everything fails CLOSED. When Redis gives no answer the act is refused
//! with `InSlowmode`, the refusal a client already has words for, so a Redis
//! outage silences guests and nobody else.
//!
//! Keys, all with an expiry set in the same script that creates them, and
//! all found by exact name:
//!
//! - `guest:slow:send:{user}`: held while the guest may not send again
//! - `guest:slow:edit:{user}`: the same for edits
//! - `guest:react:{user}`: reactions added and removed this minute
//! - `guest:report:{user}`: reports filed this hour
//! - `guest:fp:u:{user}:{fingerprint}`: ZSET, one member per copy of a text
//!   by this guest, scored by its time (ms)
//! - `guest:fp:s:{server}:{fingerprint}`: ZSET, one member per copy of a
//!   text by any guest of this server. A copy that is refused only because
//!   of this count is kept in neither ZSET.
//! - `guest:reported:{user}`: held for a day after the detector reported the
//!   guest to staff
//!
//! The two ZSETs hold fingerprints and times, never text.

use std::sync::LazyLock;

use iso8601_timestamp::{Duration, Timestamp};
use redis_kiss::get_connection;
use redis_kiss::redis::Script;
use revolt_config::config;
use revolt_database::util::antispam::fingerprint;
use revolt_database::{Database, PartialMember, Report, User};
use revolt_result::{create_error, Error, Result};
use ulid::Ulid;

/// Seconds a guest waits between two messages, over all channels, and
/// between two edits
pub const GUEST_SLOWMODE_SECS: u64 = 3;

/// Reactions a guest may add or remove in one window
pub const GUEST_REACTIONS_PER_MINUTE: u32 = 20;

/// The reaction window, in seconds
pub const GUEST_REACTION_WINDOW_SECS: u64 = 60;

/// Reports a guest may file in one window
pub const GUEST_REPORTS_PER_HOUR: u32 = 5;

/// The report window, in seconds
pub const GUEST_REPORT_WINDOW_SECS: u64 = 3600;

/// How long a copy of a text counts, in seconds
pub const GUEST_REPEAT_WINDOW_SECS: u64 = 600;

/// Text shorter than this once normalized is never counted ("lol", "gg")
pub const GUEST_REPEAT_MIN_CHARS: usize = 12;

/// The copy of one text by one guest that is refused: the third
pub const GUEST_REPEAT_SAME_GUEST: usize = 3;

/// The copy of one text by the guests of one server that is refused: the
/// fourth, whoever wrote the others
pub const GUEST_REPEAT_SERVER_COPIES: usize = 4;

/// Copies of its own a guest needs in the window before a refusal by the
/// server count also mutes and reports it: two. A guest whose first copy
/// happens to be the server's fourth is refused and nothing more.
pub const GUEST_REPEAT_SERVER_OWN_COPIES: usize = 2;

/// Seconds a guest is muted for (a member timeout) after a repeat
pub const GUEST_MUTE_SECS: u64 = 600;

/// Seconds before the detector reports the same guest to staff again
pub const GUEST_REPORT_EVERY_SECS: u64 = 86_400;

/// Characters of the refused text a staff report quotes
pub const GUEST_REPORT_SAMPLE_CHARS: usize = 200;

/// Claim `KEYS[1]` for `ARGV[1]` seconds unless it is held.
///
/// Returns 0 when the key was claimed, else the seconds left on it (at
/// least 1). A held key found without an expiry is given one, so nothing
/// here can hold a guest for good.
const CLAIM_LUA: &str = r"
if redis.call('SET', KEYS[1], '1', 'NX', 'EX', ARGV[1]) then
  return 0
end
local ttl = redis.call('TTL', KEYS[1])
if ttl < 0 then
  redis.call('EXPIRE', KEYS[1], ARGV[1])
  ttl = tonumber(ARGV[1])
end
if ttl < 1 then
  ttl = 1
end
return ttl
";

/// Count one act on `KEYS[1]`, a counter that lives `ARGV[1]` seconds from
/// its first act.
///
/// Returns the count and the seconds left (at least 1). The expiry is set
/// with the first count, in the same script, and again if the key is ever
/// found without one.
const COUNT_LUA: &str = r"
local count = redis.call('INCR', KEYS[1])
if count == 1 or redis.call('TTL', KEYS[1]) < 0 then
  redis.call('EXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('TTL', KEYS[1])
if ttl < 1 then
  ttl = 1
end
return {count, ttl}
";

/// Record one copy of a text for its guest (`KEYS[1]`) and for its server
/// (`KEYS[2]`), and count what is left in each window.
///
/// `ARGV[1]` is the time (ms), `ARGV[2]` the oldest score kept, written as
/// an exclusive bound, `ARGV[3]` the window in seconds and `ARGV[4]` a
/// member no other copy has. Returns the two counts, this copy included.
///
/// `ARGV[5]` is `GUEST_REPEAT_SERVER_OWN_COPIES` and `ARGV[6]`
/// `GUEST_REPEAT_SERVER_COPIES`. A copy that the server count refuses while
/// its guest is below the own count is taken out of both sets again before
/// the script ends: it is refused and not held against anyone, so trying
/// once more does not make its guest a repeater, and refused copies do not
/// keep the server's window open. The counts returned still include it.
const REPEAT_LUA: &str = r"
local counts = {}
for index = 1, 2 do
  redis.call('ZREMRANGEBYSCORE', KEYS[index], '-inf', ARGV[2])
  redis.call('ZADD', KEYS[index], ARGV[1], ARGV[4])
  redis.call('EXPIRE', KEYS[index], ARGV[3])
  counts[index] = redis.call('ZCARD', KEYS[index])
end
if counts[1] < tonumber(ARGV[5]) and counts[2] >= tonumber(ARGV[6]) then
  redis.call('ZREM', KEYS[1], ARGV[4])
  redis.call('ZREM', KEYS[2], ARGV[4])
end
return counts
";

static CLAIM: LazyLock<Script> = LazyLock::new(|| Script::new(CLAIM_LUA));
static COUNT: LazyLock<Script> = LazyLock::new(|| Script::new(COUNT_LUA));
static REPEAT: LazyLock<Script> = LazyLock::new(|| Script::new(REPEAT_LUA));

fn send_slot_key(user_id: &str) -> String {
    format!("guest:slow:send:{user_id}")
}

fn edit_slot_key(user_id: &str) -> String {
    format!("guest:slow:edit:{user_id}")
}

fn reaction_key(user_id: &str) -> String {
    format!("guest:react:{user_id}")
}

fn report_key(user_id: &str) -> String {
    format!("guest:report:{user_id}")
}

fn own_copies_key(user_id: &str, print: &str) -> String {
    format!("guest:fp:u:{user_id}:{print}")
}

fn server_copies_key(server_id: &str, print: &str) -> String {
    format!("guest:fp:s:{server_id}:{print}")
}

fn reported_key(user_id: &str) -> String {
    format!("guest:reported:{user_id}")
}

/// The one refusal of this module
fn slowed(retry_after: u64) -> Error {
    create_error!(InSlowmode { retry_after })
}

/// What Redis said about a key a guest tried to claim
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    /// The key was free and is now held
    Claimed,
    /// The key is held for this many more seconds (at least 1)
    Held(u64),
}

/// Claim `key` for `seconds`. None when Redis gave no answer.
async fn claim_slot(key: &str, seconds: u64) -> Option<Slot> {
    let mut conn = get_connection().await.ok()?.into_inner();

    let left = CLAIM
        .key(key)
        .arg(seconds)
        .invoke_async::<_, i64>(&mut conn)
        .await
        .ok()?;

    Some(if left == 0 {
        Slot::Claimed
    } else {
        Slot::Held(left.max(1) as u64)
    })
}

/// Whether a guest who asked for a slot of `seconds` may go on. No answer
/// from Redis is a refusal.
fn slot_verdict(slot: Option<Slot>, seconds: u64) -> Result<()> {
    match slot {
        Some(Slot::Claimed) => Ok(()),
        Some(Slot::Held(left)) => Err(slowed(left)),
        None => Err(slowed(seconds)),
    }
}

/// Count one act on `key`: the count so far, this act included, and the
/// seconds left in the window. None when Redis gave no answer.
async fn count_act(key: &str, window_secs: u64) -> Option<(u64, u64)> {
    let mut conn = get_connection().await.ok()?.into_inner();

    let counted = COUNT
        .key(key)
        .arg(window_secs)
        .invoke_async::<_, Vec<i64>>(&mut conn)
        .await
        .ok()?;

    match counted.as_slice() {
        &[count, left] if count >= 1 => Some((count as u64, left.max(1) as u64)),
        _ => None,
    }
}

/// Whether an act counted in a window may go on. No answer from Redis is a
/// refusal.
fn rate_verdict(counted: Option<(u64, u64)>, limit: u32, window_secs: u64) -> Result<()> {
    match counted {
        Some((count, _)) if count <= limit as u64 => Ok(()),
        Some((_, left)) => Err(slowed(left)),
        None => Err(slowed(window_secs)),
    }
}

/// Note that Redis gave no answer for a guest, without flooding the error
/// tracker during an outage
fn warn_no_answer(what: &str, user_id: &str) {
    log::warn!("guests: {what} of guest {user_id} refused: Redis gave no answer");
}

/// One message per `GUEST_SLOWMODE_SECS` for a guest, over all channels.
///
/// Call it for a guest only, after the checks that spend nothing and before
/// anything is stored. `InSlowmode { retry_after }` (seconds, at least 1)
/// while the guest has to wait, the refusal channel slow mode gives; the
/// same when Redis gives no answer.
pub async fn guest_slowmode_check(user_id: &str) -> Result<()> {
    let slot = claim_slot(&send_slot_key(user_id), GUEST_SLOWMODE_SECS).await;
    if slot.is_none() {
        warn_no_answer("a send", user_id);
    }

    slot_verdict(slot, GUEST_SLOWMODE_SECS)
}

/// One edit per `GUEST_SLOWMODE_SECS` for a guest, counted apart from its
/// sends. Refuses as [`guest_slowmode_check`] does.
pub async fn guest_edit_slowmode_check(user_id: &str) -> Result<()> {
    let slot = claim_slot(&edit_slot_key(user_id), GUEST_SLOWMODE_SECS).await;
    if slot.is_none() {
        warn_no_answer("an edit", user_id);
    }

    slot_verdict(slot, GUEST_SLOWMODE_SECS)
}

/// `GUEST_REACTIONS_PER_MINUTE` reactions a minute for a guest. Adding and
/// removing share the count: each one sends an event to the channel.
///
/// `InSlowmode { retry_after }` over the limit and when Redis gives no
/// answer.
pub async fn guest_reaction_rate_check(user_id: &str) -> Result<()> {
    let counted = count_act(&reaction_key(user_id), GUEST_REACTION_WINDOW_SECS).await;
    if counted.is_none() {
        warn_no_answer("a reaction", user_id);
    }

    rate_verdict(
        counted,
        GUEST_REACTIONS_PER_MINUTE,
        GUEST_REACTION_WINDOW_SECS,
    )
}

/// `GUEST_REPORTS_PER_HOUR` reports an hour for a guest: the staff queue is
/// the scarce thing.
///
/// `InSlowmode { retry_after }` over the limit and when Redis gives no
/// answer.
pub async fn guest_report_rate_check(user_id: &str) -> Result<()> {
    let counted = count_act(&report_key(user_id), GUEST_REPORT_WINDOW_SECS).await;
    if counted.is_none() {
        warn_no_answer("a report", user_id);
    }

    rate_verdict(counted, GUEST_REPORTS_PER_HOUR, GUEST_REPORT_WINDOW_SECS)
}

/// How many copies of one text the window holds, the newest included
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Copies {
    /// By the guest who is sending
    own: usize,
    /// By every guest of the server
    server: usize,
}

/// What the detector makes of one counted copy
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Repeat {
    /// Not a repeat: the text goes through
    No,
    /// The guests of the server have sent this text too often, and this
    /// guest has not repeated it: the copy is refused, and that is all
    Refused,
    /// The guest is repeating itself: refused, muted and reported
    Muted,
}

impl Copies {
    /// The server count alone never mutes: several guests saying the same
    /// thing (a greeting, a chant) must not get the one who says it next
    /// timed out and reported, and three guests must not be able to set
    /// that up for a fourth. It mutes only a guest that has sent the text
    /// before.
    fn repeat(&self) -> Repeat {
        if self.own >= GUEST_REPEAT_SAME_GUEST {
            Repeat::Muted
        } else if self.server < GUEST_REPEAT_SERVER_COPIES {
            Repeat::No
        } else if self.own >= GUEST_REPEAT_SERVER_OWN_COPIES {
            Repeat::Muted
        } else {
            Repeat::Refused
        }
    }
}

/// Record one copy of the text behind `print` and count the window. None
/// when Redis gave no answer.
async fn count_copies(user_id: &str, server_id: &str, print: &str) -> Option<Copies> {
    let mut conn = get_connection().await.ok()?.into_inner();

    let now = revolt_database::now_ms();
    let oldest_kept = now - GUEST_REPEAT_WINDOW_SECS as i64 * 1000;

    let counts = REPEAT
        .key(own_copies_key(user_id, print))
        .key(server_copies_key(server_id, print))
        .arg(now)
        .arg(format!("({oldest_kept}"))
        .arg(GUEST_REPEAT_WINDOW_SECS)
        .arg(Ulid::new().to_string())
        .arg(GUEST_REPEAT_SERVER_OWN_COPIES)
        .arg(GUEST_REPEAT_SERVER_COPIES)
        .invoke_async::<_, Vec<i64>>(&mut conn)
        .await
        .ok()?;

    match counts.as_slice() {
        &[own, server] if own >= 1 && server >= 1 => Some(Copies {
            own: own as usize,
            server: server as usize,
        }),
        _ => None,
    }
}

/// What the counted text is. No answer from Redis is a refusal.
fn copies_verdict(copies: Option<Copies>) -> Result<Repeat> {
    match copies {
        Some(copies) => Ok(copies.repeat()),
        None => Err(slowed(GUEST_SLOWMODE_SECS)),
    }
}

/// Whether `new` is the text `old` already was, as the repeat detector reads
/// text: both are long enough to be counted and have one fingerprint. An
/// edit that only changes case, spacing or punctuation shows nothing new,
/// and the edit route does not count it as another copy.
pub fn same_counted_text(old: Option<&str>, new: &str) -> bool {
    match (
        old.and_then(|old| fingerprint(old, GUEST_REPEAT_MIN_CHARS)),
        fingerprint(new, GUEST_REPEAT_MIN_CHARS),
    ) {
        (Some(old), Some(new)) => old == new,
        _ => false,
    }
}

/// Mute a guest in its server with a member timeout of `GUEST_MUTE_SECS`.
///
/// A timeout, because the permission calculation then refuses the guest's
/// sends and reactions on every path by itself, the member update tells the
/// client, and a moderator can see it and lift it. A longer timeout that is
/// already set is left alone.
async fn mute_guest(db: &Database, user: &User, server_id: &str) -> Result<()> {
    let Some(until) = Timestamp::now_utc().checked_add(Duration::seconds(GUEST_MUTE_SECS as i64))
    else {
        return Err(create_error!(InternalError));
    };

    let mut member = db.fetch_member(server_id, &user.id).await?;
    if member.timeout.is_some_and(|current| current >= until) {
        return Ok(());
    }

    member
        .update(
            db,
            PartialMember {
                timeout: Some(until),
                ..Default::default()
            },
            vec![],
        )
        .await
}

/// Tell staff about a guest the detector stopped, at most once per guest
/// per `GUEST_REPORT_EVERY_SECS`.
///
/// The refused text is never stored as a message, so the report quotes the
/// start of it. Best effort: the refusal and the mute stand whatever
/// happens here.
async fn report_guest(
    db: &Database,
    user: &User,
    server_id: &str,
    channel_id: &str,
    text: &str,
    copies: Copies,
) {
    match claim_slot(&reported_key(&user.id), GUEST_REPORT_EVERY_SECS).await {
        Some(Slot::Claimed) => {}
        Some(Slot::Held(_)) => return,
        None => {
            log::error!(
                "guests: no staff report for guest {}: Redis gave no answer",
                user.id
            );
            return;
        }
    }

    let sample: String = text.chars().take(GUEST_REPORT_SAMPLE_CHARS).collect();
    let context = format!(
        "Automated: a guest repeated one text in server {server_id} (channel {channel_id}): \
         {} copies by this guest and {} by guests of the server in {} minutes. The last copy \
         was refused and the guest was muted for {} minutes. The text began: {sample}",
        copies.own,
        copies.server,
        GUEST_REPEAT_WINDOW_SECS / 60,
        GUEST_MUTE_SECS / 60,
    );

    if let Err(error) = Report::create_system(db, Ulid::new().to_string(), user, &[], context).await
    {
        log::error!(
            "guests: the staff report for guest {} could not be filed: {:?}",
            user.id,
            error
        );

        // Let a later repeat file it
        release(&reported_key(&user.id)).await;
    }
}

/// Delete `key`, best effort
async fn release(key: &str) {
    let Ok(conn) = get_connection().await else {
        return;
    };
    let mut conn = conn.into_inner();

    let _: std::result::Result<i64, _> = redis_kiss::redis::cmd("DEL")
        .arg(key)
        .query_async(&mut conn)
        .await;
}

/// The repeat detector for a guest's text, asked BEFORE the text is stored
/// (a send, or an edit that brings new text).
///
/// The text is reduced to a fingerprint (`antispam::fingerprint`; text
/// shorter than `GUEST_REPEAT_MIN_CHARS` once normalized is exempt) and
/// counted for the guest and for the server, so one guest repeating itself
/// and several guests pasting the same thing are both caught. The copy that
/// reaches `GUEST_REPEAT_SAME_GUEST` or `GUEST_REPEAT_SERVER_COPIES` within
/// `GUEST_REPEAT_WINDOW_SECS` is refused with
/// `InSlowmode { retry_after: GUEST_MUTE_SECS }`.
///
/// A guest that is repeating itself is also muted in the server for that
/// long (a member timeout) and reported to staff: its own third copy, or
/// its own second copy once the server count is reached. A guest whose
/// first copy of a text is the one the server count refuses is only
/// refused: no timeout, no report, and that copy is not counted.
///
/// `server_id` and `channel_id` are the place the guest is writing in.
/// A copy is counted even if the send fails afterwards.
///
/// Nothing happens for a user who is not a guest. With guest access
/// switched off the answer is `GuestsDisabled`, and with no answer from
/// Redis `InSlowmode`: a guest's text is never let through uncounted.
pub async fn observe_guest_message(
    db: &Database,
    user: &User,
    server_id: &str,
    channel_id: &str,
    text: &str,
) -> Result<()> {
    if !user.is_guest() {
        return Ok(());
    }

    if !config().await.features.guests.enabled {
        return Err(create_error!(GuestsDisabled));
    }

    let Some(print) = fingerprint(text, GUEST_REPEAT_MIN_CHARS) else {
        return Ok(());
    };

    let copies = count_copies(&user.id, server_id, &print).await;
    if copies.is_none() {
        warn_no_answer("a message", &user.id);
    }

    match copies_verdict(copies)? {
        Repeat::No => return Ok(()),
        // Other guests sent this text and this one has not repeated it: the
        // same refusal, and the guest is left alone
        Repeat::Refused => return Err(slowed(GUEST_MUTE_SECS)),
        Repeat::Muted => {}
    }

    if let Err(error) = mute_guest(db, user, server_id).await {
        log::error!(
            "guests: guest {} could not be muted in server {}: {:?}",
            user.id,
            server_id,
            error
        );
    }

    if let Some(copies) = copies {
        report_guest(db, user, server_id, channel_id, text, copies).await;
    }

    Err(slowed(GUEST_MUTE_SECS))
}

/// What the tests of the guest message routes share: this module's keys, a
/// server with a guest in it, and the request and fixture helpers
#[cfg(test)]
pub mod test_support {
    use redis_kiss::{get_connection, redis};
    use revolt_database::{
        Channel, Member, Message, MessageFilter, MessageQuery, MessageTimePeriod, Server,
        SYSTEM_USER_ID,
    };
    use revolt_models::v0;
    use rocket::http::{ContentType, Header, Method, Status};
    use serde_json::Value;

    use super::*;
    use crate::util::test::{new_guest, TestHarness};

    /// A server that takes guests: its owner, an ordinary member, a guest,
    /// and its default text channel
    pub struct GuestRoom {
        pub server: Server,
        pub channel: Channel,
        pub owner: User,
        pub owner_token: String,
        pub member: User,
        pub member_token: String,
        pub guest: User,
        pub guest_token: String,
    }

    /// Needs `guests_on()` called first
    pub async fn guest_room(harness: &TestHarness) -> GuestRoom {
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, member_session, member) = harness.new_user().await;
        let (server, channels) = harness.new_server(&owner).await;
        Member::create(&harness.db, &server, &member, None)
            .await
            .expect("member");
        let channel = channels
            .into_iter()
            .find(|channel| matches!(channel, Channel::TextChannel { .. }))
            .expect("the server's default text channel");
        let (guest, guest_session) = new_guest(&harness.db, &server).await;

        GuestRoom {
            server,
            channel,
            owner,
            owner_token: owner_session.token,
            member,
            member_token: member_session.token,
            guest,
            guest_token: guest_session.token,
        }
    }

    /// One request as the session `token`; the status and the JSON body
    /// (null when there is none)
    pub async fn call(
        harness: &TestHarness,
        method: Method,
        path: String,
        token: &str,
        body: Option<Value>,
    ) -> (Status, Value) {
        let mut request = harness
            .client
            .req(method, path)
            .header(Header::new("x-session-token", token.to_string()));
        if let Some(body) = body {
            request = request.header(ContentType::JSON).body(body.to_string());
        }

        let response = request.dispatch().await;
        let status = response.status();
        let body = response.into_json::<Value>().await.unwrap_or_default();
        (status, body)
    }

    /// The `type` and `error` of an error body
    pub fn refusal(body: &Value) -> (String, String) {
        let text = |field: &str| body[field].as_str().unwrap_or_default().to_string();
        (text("type"), text("error"))
    }

    /// A message stored as it is, with no send path and no events
    #[allow(clippy::disallowed_methods)] // a test fixture, stored directly
    pub async fn stored_message(
        harness: &TestHarness,
        channel_id: &str,
        author_id: &str,
        content: &str,
    ) -> String {
        let id = Ulid::new().to_string();
        harness
            .db
            .insert_message(&Message {
                id: id.clone(),
                channel: channel_id.to_string(),
                author: author_id.to_string(),
                content: Some(content.to_string()),
                ..Default::default()
            })
            .await
            .expect("message");
        id
    }

    /// The text of a stored message
    pub async fn content_of(harness: &TestHarness, message_id: &str) -> Option<String> {
        harness
            .db
            .fetch_message(message_id)
            .await
            .expect("message")
            .content
    }

    /// The newest messages of a channel
    pub async fn channel_messages(harness: &TestHarness, channel_id: &str) -> Vec<Message> {
        harness
            .db
            .fetch_messages(MessageQuery {
                limit: Some(50),
                filter: MessageFilter {
                    channel: Some(channel_id.to_string()),
                    ..Default::default()
                },
                time_period: MessageTimePeriod::Absolute {
                    before: None,
                    after: None,
                    sort: None,
                },
            })
            .await
            .expect("the channel's messages")
    }

    /// A thread under `parent`, started by `creator` (never a guest)
    pub async fn thread_under(harness: &TestHarness, parent: &Channel, creator: &User) -> Channel {
        Channel::create_thread(
            &harness.db,
            parent,
            creator,
            None,
            v0::DataCreateThread {
                name: "guest-thread".to_string(),
                auto_archive_minutes: None,
            },
        )
        .await
        .expect("thread")
    }

    /// A mature text channel in `server`
    pub async fn mature_channel(harness: &TestHarness, server: &Server) -> Channel {
        Channel::create_server_channel(
            &harness.db,
            &mut server.clone(),
            v0::DataCreateServerChannel {
                channel_type: v0::LegacyServerChannelType::Text,
                name: "Mature".to_string(),
                description: None,
                nsfw: Some(true),
                spoiler: None,
                voice: None,
                announcement: None,
                ..Default::default()
            },
            true,
        )
        .await
        .expect("a mature channel")
    }

    /// Set `protected` on a stored text channel directly, past the protect
    /// route's checks
    pub async fn protect_raw(db: &Database, channel_id: &str) {
        match db {
            Database::Reference(reference) => {
                match reference.channels.lock().await.get_mut(channel_id) {
                    Some(Channel::TextChannel { protected, .. }) => *protected = true,
                    other => panic!("expected a text channel, got {:?}", other),
                }
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};

                let result = mongo
                    .col::<Document>("channels")
                    .update_one(
                        doc! { "_id": channel_id },
                        doc! { "$set": { "protected": true } },
                    )
                    .await
                    .expect("raw protect");
                assert_eq!(result.matched_count, 1);
            }
        }

        assert!(db
            .fetch_channel(channel_id)
            .await
            .expect("channel")
            .is_protected());
    }

    /// The reports the server itself filed about `user_id`
    pub async fn system_reports_about(harness: &TestHarness, user_id: &str) -> Vec<Report> {
        harness
            .db
            .fetch_reports(None)
            .await
            .expect("reports")
            .into_iter()
            .filter(|report| {
                report.author_id == SYSTEM_USER_ID
                    && matches!(
                        &report.content,
                        v0::ReportedContent::User { id, .. } if id == user_id
                    )
            })
            .collect()
    }

    /// Whether `user` is timed out in `server`
    pub async fn timed_out(harness: &TestHarness, server: &Server, user: &User) -> bool {
        harness
            .db
            .fetch_member(&server.id, &user.id)
            .await
            .expect("member")
            .in_timeout()
    }

    /// Let a guest send and edit again at once
    pub async fn forget_slowmode(user_id: &str) {
        let mut conn = get_connection().await.expect("redis").into_inner();
        let _: i64 = redis::cmd("DEL")
            .arg(send_slot_key(user_id))
            .arg(edit_slot_key(user_id))
            .query_async(&mut conn)
            .await
            .expect("DEL");
    }

    /// Whether a guest's send slot is held
    pub async fn send_slot_is_held(user_id: &str) -> bool {
        let mut conn = get_connection().await.expect("redis").into_inner();
        let held: i64 = redis::cmd("EXISTS")
            .arg(send_slot_key(user_id))
            .query_async(&mut conn)
            .await
            .expect("EXISTS");
        held == 1
    }

    /// Set a guest's reaction count for the running minute
    pub async fn set_reaction_count(user_id: &str, count: u32) {
        let mut conn = get_connection().await.expect("redis").into_inner();
        let _: () = redis::cmd("SET")
            .arg(reaction_key(user_id))
            .arg(count)
            .arg("EX")
            .arg(GUEST_REACTION_WINDOW_SECS)
            .query_async(&mut conn)
            .await
            .expect("SET");
    }
}

#[cfg(test)]
mod tests {
    //! These need Redis, and the detector tests a database as well. Every
    //! test works under ids of its own. The detector tests turn guest
    //! access on with `guests_on`, which works once per process: run these
    //! under nextest (one process per test).
    //!
    //! Redis cannot be taken away from a running test, so "no answer" is
    //! tested on the three verdict functions every refusal goes through.
    //!
    //! Each test says, under "Fails if", the change to the code above that
    //! turns it red.

    use redis_kiss::{get_connection, redis};
    use revolt_database::{GuestInfo, Member, Server};
    use revolt_result::ErrorType;

    use super::test_support::{system_reports_about as reports_about, timed_out};
    use super::*;
    use crate::util::test::{guests_on, new_guest, rt, TestHarness};

    /// A text long enough to be counted
    const PASTED: &str = "join my new server for free things today";

    /// Another one
    const OTHER: &str = "the weather turned out very nice this week";

    fn fresh_id() -> String {
        Ulid::new().to_string()
    }

    /// The seconds an `InSlowmode` refusal carries; panics on anything else
    fn retry_after(result: Result<()>) -> u64 {
        match result {
            Err(Error {
                error_type: ErrorType::InSlowmode { retry_after },
                ..
            }) => retry_after,
            other => panic!("expected InSlowmode, got {other:?}"),
        }
    }

    async fn ttl(key: &str) -> i64 {
        let mut conn = get_connection().await.expect("redis").into_inner();
        redis::cmd("TTL")
            .arg(key)
            .query_async(&mut conn)
            .await
            .expect("TTL")
    }

    async fn set_without_expiry(key: &str, value: &str) {
        let mut conn = get_connection().await.expect("redis").into_inner();
        let _: () = redis::cmd("SET")
            .arg(key)
            .arg(value)
            .query_async(&mut conn)
            .await
            .expect("SET");
    }

    /// An owner's server and its first channel's id
    async fn server_with_channel(harness: &TestHarness) -> (Server, String) {
        let (_, _, owner) = harness.new_user().await;
        let (server, channels) = harness.new_server(&owner).await;
        let channel = channels.first().expect("a channel").id().to_string();
        (server, channel)
    }

    /// Fails if: the slot is not held for its seconds, is shared between
    /// guests or between sends and edits, or a refusal carries no wait.
    #[test]
    fn a_guest_sends_and_edits_once_per_slow_mode_window() {
        rt().block_on(async {
            let (guest, other) = (fresh_id(), fresh_id());

            guest_slowmode_check(&guest).await.expect("the first send");
            let wait = retry_after(guest_slowmode_check(&guest).await);
            assert!((1..=GUEST_SLOWMODE_SECS).contains(&wait), "{wait}");

            let left = ttl(&send_slot_key(&guest)).await;
            assert!(
                left > 0 && left <= GUEST_SLOWMODE_SECS as i64,
                "the slot expires by itself: {left}"
            );

            // Another guest, and this guest's edits, have slots of their own
            guest_slowmode_check(&other).await.expect("another guest");
            guest_edit_slowmode_check(&guest)
                .await
                .expect("an edit right after a send");
            let wait = retry_after(guest_edit_slowmode_check(&guest).await);
            assert!((1..=GUEST_SLOWMODE_SECS).contains(&wait), "{wait}");

            // Once the slot is gone the guest sends again
            test_support::forget_slowmode(&guest).await;
            guest_slowmode_check(&guest).await.expect("after the wait");
        })
    }

    /// Fails if: a slot found without an expiry holds its guest for good.
    #[test]
    fn a_slot_without_an_expiry_is_given_one() {
        rt().block_on(async {
            let guest = fresh_id();
            set_without_expiry(&send_slot_key(&guest), "1").await;

            let wait = retry_after(guest_slowmode_check(&guest).await);
            assert_eq!(wait, GUEST_SLOWMODE_SECS);
            let left = ttl(&send_slot_key(&guest)).await;
            assert!(left > 0 && left <= GUEST_SLOWMODE_SECS as i64, "{left}");
        })
    }

    /// Fails if: any of the three verdicts lets a guest through when Redis
    /// gave no answer, or answers with anything but `InSlowmode`.
    #[test]
    fn no_answer_from_redis_is_a_refusal() {
        assert_eq!(
            retry_after(slot_verdict(None, GUEST_SLOWMODE_SECS)),
            GUEST_SLOWMODE_SECS
        );
        assert_eq!(
            retry_after(rate_verdict(
                None,
                GUEST_REACTIONS_PER_MINUTE,
                GUEST_REACTION_WINDOW_SECS
            )),
            GUEST_REACTION_WINDOW_SECS
        );
        assert_eq!(
            retry_after(rate_verdict(
                None,
                GUEST_REPORTS_PER_HOUR,
                GUEST_REPORT_WINDOW_SECS
            )),
            GUEST_REPORT_WINDOW_SECS
        );
        assert_eq!(
            retry_after(copies_verdict(None).map(|_| ())),
            GUEST_SLOWMODE_SECS
        );

        // The answers Redis does give
        assert!(slot_verdict(Some(Slot::Claimed), 3).is_ok());
        assert_eq!(retry_after(slot_verdict(Some(Slot::Held(2)), 3)), 2);
        assert!(rate_verdict(Some((20, 41)), 20, 60).is_ok());
        assert_eq!(retry_after(rate_verdict(Some((21, 41)), 20, 60)), 41);
        let verdict = |own: usize, server: usize| {
            copies_verdict(Some(Copies { own, server })).expect("counted")
        };
        assert_eq!(verdict(1, 1), Repeat::No);
        assert_eq!(verdict(2, 3), Repeat::No);
        assert_eq!(verdict(3, 3), Repeat::Muted);
        // The server count alone refuses and does nothing else
        assert_eq!(verdict(1, 4), Repeat::Refused);
        assert_eq!(verdict(1, 40), Repeat::Refused);
        // It mutes a guest that has sent the text before
        assert_eq!(verdict(2, 4), Repeat::Muted);
        assert_eq!(verdict(3, 4), Repeat::Muted);
    }

    /// Fails if: the reaction limit is off by one, is shared between
    /// guests, or its counter is left without an expiry.
    #[test]
    fn a_guest_reacts_up_to_the_limit_each_minute() {
        rt().block_on(async {
            let (guest, other) = (fresh_id(), fresh_id());

            for nth in 1..=GUEST_REACTIONS_PER_MINUTE {
                guest_reaction_rate_check(&guest)
                    .await
                    .unwrap_or_else(|error| panic!("reaction {nth}: {error:?}"));
            }

            let wait = retry_after(guest_reaction_rate_check(&guest).await);
            assert!((1..=GUEST_REACTION_WINDOW_SECS).contains(&wait), "{wait}");
            let left = ttl(&reaction_key(&guest)).await;
            assert!(
                left > 0 && left <= GUEST_REACTION_WINDOW_SECS as i64,
                "{left}"
            );

            guest_reaction_rate_check(&other)
                .await
                .expect("another guest");
        })
    }

    /// Fails if: the report limit is off by one, its signature changes
    /// (another lane calls it), or its counter is left without an expiry.
    #[test]
    fn a_guest_files_up_to_the_limit_of_reports_each_hour() {
        rt().block_on(async {
            let guest = fresh_id();
            let user_id: &str = &guest;

            for nth in 1..=GUEST_REPORTS_PER_HOUR {
                let allowed: Result<()> = guest_report_rate_check(user_id).await;
                allowed.unwrap_or_else(|error| panic!("report {nth}: {error:?}"));
            }

            let wait = retry_after(guest_report_rate_check(user_id).await);
            assert!((1..=GUEST_REPORT_WINDOW_SECS).contains(&wait), "{wait}");
            let left = ttl(&report_key(user_id)).await;
            assert!(left > 0 && left <= GUEST_REPORT_WINDOW_SECS as i64, "{left}");
        })
    }

    /// Fails if: a counter found without an expiry keeps counting for good.
    #[test]
    fn a_counter_without_an_expiry_is_given_one() {
        rt().block_on(async {
            let guest = fresh_id();
            set_without_expiry(&reaction_key(&guest), "3").await;

            guest_reaction_rate_check(&guest).await.expect("the fourth");
            let left = ttl(&reaction_key(&guest)).await;
            assert!(
                left > 0 && left <= GUEST_REACTION_WINDOW_SECS as i64,
                "{left}"
            );
        })
    }

    /// Fails if: the third copy by one guest gets through, the guest is not
    /// timed out, no report or more than one is filed, the report does not
    /// quote the text, or an earlier copy or another text is refused.
    #[test]
    fn the_third_copy_by_one_guest_is_refused_muted_and_reported_once() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let (server, channel) = server_with_channel(&harness).await;
            let (guest, _) = new_guest(&harness.db, &server).await;
            let db = &harness.db;

            for nth in 1..GUEST_REPEAT_SAME_GUEST {
                observe_guest_message(db, &guest, &server.id, &channel, PASTED)
                    .await
                    .unwrap_or_else(|error| panic!("copy {nth}: {error:?}"));
            }
            // The same words, dressed up, are the same text
            let dressed = format!("  {}!!  ", PASTED.to_uppercase());
            observe_guest_message(db, &guest, &server.id, &channel, OTHER)
                .await
                .expect("another text");
            assert!(!timed_out(&harness, &server, &guest).await);
            assert!(reports_about(&harness, &guest.id).await.is_empty());

            let refused = observe_guest_message(db, &guest, &server.id, &channel, &dressed).await;
            assert_eq!(retry_after(refused), GUEST_MUTE_SECS);
            assert!(timed_out(&harness, &server, &guest).await, "muted");

            let reports = reports_about(&harness, &guest.id).await;
            assert_eq!(reports.len(), 1, "{reports:?}");
            let context = &reports[0].additional_context;
            assert!(context.contains(dressed.trim_end()), "{context}");
            assert!(context.contains(&server.id), "{context}");
            assert!(context.contains(&channel), "{context}");

            // Another copy is refused again and files nothing more
            let refused = observe_guest_message(db, &guest, &server.id, &channel, PASTED).await;
            assert_eq!(retry_after(refused), GUEST_MUTE_SECS);
            assert_eq!(reports_about(&harness, &guest.id).await.len(), 1);
        })
    }

    /// Fails if: copies by several guests of one server do not add up, a
    /// guest who sends its second copy as the server's fourth is not the
    /// one muted, or copies in another server count toward this one.
    #[test]
    fn copies_by_several_guests_add_up_in_one_server_and_no_further() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let (server, channel) = server_with_channel(&harness).await;
            let (elsewhere, elsewhere_channel) = server_with_channel(&harness).await;
            let (first, _) = new_guest(&harness.db, &server).await;
            let (second, _) = new_guest(&harness.db, &server).await;
            let (far, _) = new_guest(&harness.db, &elsewhere).await;
            let db = &harness.db;

            // Two copies each: neither guest reaches its own limit
            for guest in [&first, &first, &second] {
                observe_guest_message(db, guest, &server.id, &channel, PASTED)
                    .await
                    .expect("under the server limit");
            }

            // The same text in another server is not counted here
            observe_guest_message(db, &far, &elsewhere.id, &elsewhere_channel, PASTED)
                .await
                .expect("another server");

            let refused = observe_guest_message(db, &second, &server.id, &channel, PASTED).await;
            assert_eq!(retry_after(refused), GUEST_MUTE_SECS);
            assert!(timed_out(&harness, &server, &second).await);
            assert!(!timed_out(&harness, &server, &first).await);
            assert!(!timed_out(&harness, &elsewhere, &far).await);
            assert_eq!(reports_about(&harness, &second.id).await.len(), 1);
            assert!(reports_about(&harness, &first.id).await.is_empty());
        })
    }

    /// Three guests post one greeting, then a fourth guest posts it too.
    ///
    /// Fails if: the fourth copy gets through; the guest who sent it, with
    /// one copy of its own, is timed out or reported; its refused copy is
    /// held against it (a second try would then mute it); any of the first
    /// three is touched by that; or a guest that sends the text again once
    /// the server count is reached is not muted and reported.
    #[test]
    fn a_text_others_sent_is_refused_without_punishing_a_first_copy() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let (server, channel) = server_with_channel(&harness).await;
            let (first, _) = new_guest(&harness.db, &server).await;
            let (second, _) = new_guest(&harness.db, &server).await;
            let (third, _) = new_guest(&harness.db, &server).await;
            let (fresh, _) = new_guest(&harness.db, &server).await;
            let db = &harness.db;

            for guest in [&first, &second, &third] {
                observe_guest_message(db, guest, &server.id, &channel, PASTED)
                    .await
                    .expect("one copy each, under the server limit");
            }

            // The fourth copy, and a second try at it: refused both times,
            // and the guest is neither timed out nor reported
            for attempt in ["the fourth copy", "the same guest again"] {
                let refused =
                    observe_guest_message(db, &fresh, &server.id, &channel, PASTED).await;
                assert_eq!(retry_after(refused), GUEST_MUTE_SECS, "{}", attempt);
                assert!(
                    !timed_out(&harness, &server, &fresh).await,
                    "{}: a guest with one copy of its own was timed out",
                    attempt
                );
                assert!(
                    reports_about(&harness, &fresh.id).await.is_empty(),
                    "{}: a guest with one copy of its own was reported",
                    attempt
                );
            }

            for guest in [&first, &second, &third] {
                assert!(!timed_out(&harness, &server, guest).await);
                assert!(reports_about(&harness, &guest.id).await.is_empty());
            }

            // Another text from the refused guest goes through
            observe_guest_message(db, &fresh, &server.id, &channel, OTHER)
                .await
                .expect("another text");

            // One of the three says it again: its own second copy, with the
            // server count reached. That is a repeat, treated as before.
            let refused = observe_guest_message(db, &first, &server.id, &channel, PASTED).await;
            assert_eq!(retry_after(refused), GUEST_MUTE_SECS);
            assert!(timed_out(&harness, &server, &first).await, "muted");
            assert_eq!(reports_about(&harness, &first.id).await.len(), 1);

            assert!(!timed_out(&harness, &server, &fresh).await);
            assert!(reports_about(&harness, &fresh.id).await.is_empty());
        })
    }

    /// Fails if: text that differs only in case, spacing or punctuation is
    /// read as new text, other text is read as the same, or text too short
    /// to be counted is.
    #[test]
    fn the_same_counted_text_is_told_from_new_text() {
        assert!(same_counted_text(Some(PASTED), PASTED));
        assert!(same_counted_text(
            Some(PASTED),
            &format!("  {}!!  ", PASTED.to_uppercase())
        ));

        assert!(!same_counted_text(Some(PASTED), OTHER));
        assert!(!same_counted_text(None, PASTED));
        assert!(!same_counted_text(Some("hi"), PASTED));
        // Too short to be counted, on either side
        assert!(!same_counted_text(Some("lol ok"), "lol ok"));
        assert!(!same_counted_text(Some(PASTED), "lol ok"));
    }

    /// Fails if: short text is counted, or the detector acts on a user who
    /// is not a guest.
    #[test]
    fn short_text_and_ordinary_users_are_left_alone() {
        rt().block_on(async {
            guests_on().await;
            let harness = TestHarness::new().await;
            let (server, channel) = server_with_channel(&harness).await;
            let (guest, _) = new_guest(&harness.db, &server).await;
            let (_, _, member) = harness.new_user().await;
            Member::create(&harness.db, &server, &member, None)
                .await
                .expect("member");
            let db = &harness.db;

            for _ in 0..10 {
                observe_guest_message(db, &guest, &server.id, &channel, "lol ok")
                    .await
                    .expect("short text");
                observe_guest_message(db, &member, &server.id, &channel, PASTED)
                    .await
                    .expect("an ordinary member");
            }

            assert!(!timed_out(&harness, &server, &guest).await);
            assert!(!timed_out(&harness, &server, &member).await);
            assert!(reports_about(&harness, &member.id).await.is_empty());
        })
    }

    /// Fails if: the detector lets a guest's text through while guest
    /// access is switched off (the shipped default; this test turns nothing
    /// on).
    #[test]
    fn with_guest_access_off_a_guests_text_is_refused() {
        rt().block_on(async {
            assert!(
                !config().await.features.guests.enabled,
                "this test needs the shipped default"
            );
            let harness = TestHarness::new().await;
            let (server, channel) = server_with_channel(&harness).await;

            let Some(expires_at) = Timestamp::now_utc().checked_add(Duration::hours(1)) else {
                panic!("a timestamp");
            };
            let guest = User {
                id: fresh_id(),
                username: "guest_bcdfgh".to_string(),
                discriminator: "0001".to_string(),
                guest: Some(GuestInfo {
                    expires_at,
                    server: server.id.clone(),
                    upgrading: None,
                }),
                ..Default::default()
            };

            let refused =
                observe_guest_message(&harness.db, &guest, &server.id, &channel, PASTED).await;
            assert!(
                matches!(
                    &refused,
                    Err(error) if matches!(error.error_type, ErrorType::GuestsDisabled)
                ),
                "{refused:?}"
            );
        })
    }
}
