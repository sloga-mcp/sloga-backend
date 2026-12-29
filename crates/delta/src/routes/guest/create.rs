//! Create a guest
//! POST /auth/guest
//!
//! A visitor with an invite to a server that takes guests gets a temporary
//! account for that one server: an account row with nothing to sign in with,
//! a user that carries the guest mark from its first write, one marked
//! session and a membership. Nothing is announced as a sign-up, and the
//! guest never goes through onboarding or into the Welcome server.
//!
//! The route takes no session. It is dead while guest access is switched
//! off: the switch is the first thing the handler reads.
use iso8601_timestamp::{Duration, Timestamp};
use revolt_config::config;
use revolt_database::{
    events::client::EventV1,
    util::{name_filter::contains_blocked_slur, shield::ShieldValidationInput},
    Account, Channel, Database, GuestInfo, Invite, Member, MemberCompositeKey, PartialUser,
    Server, User,
};
use revolt_models::v0;
use revolt_result::{create_error, ErrorType, Result};
use rocket::serde::json::Json;
use rocket::State;
use validator::Validate;

use crate::util::guest;

/// The name a guest's one session is stored under
const SESSION_NAME: &str = "Guest";

/// # Create Guest
///
/// Join a server as a temporary guest through one of its invites. The answer
/// is shaped like a successful login, plus where to take the guest.
#[openapi(tag = "Guest")]
#[post("/", data = "<data>")]
pub async fn create(
    db: &State<Database>,
    shield: ShieldValidationInput,
    data: Json<v0::DataCreateGuest>,
) -> Result<Json<v0::ResponseCreateGuest>> {
    // The switch first: while it is off nothing below runs. A lifetime of 0
    // would make a guest that is expired from the start.
    let config = config().await;
    let guests = &config.features.guests;
    if !guests.enabled || guests.lifetime_days == 0 {
        return Err(create_error!(GuestsDisabled));
    }

    // CLIENT-CLAIMED: the name is shown to other people and trusted for
    // nothing else. Its shape and the name filter come before the captcha,
    // because a captcha answer works once: a name refused after it would
    // make an honest visitor solve another. Neither check reads or spends
    // anything.
    let mut data = data.into_inner();
    data.display_name = data.display_name.trim().to_string();
    data.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;

    if contains_blocked_slur(&data.display_name) {
        return Err(create_error!(DisallowedName));
    }

    guest::assert_captcha(data.captcha.as_deref()).await?;

    // Per network and site-wide, taken before the invite is looked at, so
    // guessing invite codes costs the caller its allowance. The address is
    // CLIENT-CLAIMED unless the header it is read from can only come from
    // the proxy in front: `CF-Connecting-IP` with `trust_cloudflare` on,
    // else `X-Forwarded-For` or the socket peer (`guest::caller_address`
    // has the details). The site-wide caps and the captcha do not depend
    // on it.
    guest::reserve_creation(guest::caller_address(shield.ip.as_deref())).await?;

    let (server, invite_channel) = resolve_invite(db, &data.invite).await?;

    // A guest has no encryption device, so a Protected server takes none
    if server.protected_mode {
        return Err(create_error!(GuestNotAllowed));
    }

    // The Welcome server, a mature server, a server that has not turned
    // guests on and a full server are refused before anything is written
    if let Some(refusal) = guest::server_refusal(db, &server).await? {
        return Err(refusal.into());
    }

    write_guest(
        db,
        &server,
        &invite_channel,
        data.display_name,
        guests.lifetime_days,
        guests.per_server_alive,
    )
    .await
    .map(Json)
}

/// The server and channel a stored server invite points to.
///
/// Only the stored invite is read. The lookups the join routes use also
/// answer for the id of a discoverable server as if it were an invite; a
/// guest comes in through a real invite code, so that id is `NotFound`
/// here. An invite to a group is refused: a guest belongs to one server.
async fn resolve_invite(db: &Database, code: &str) -> Result<(Server, String)> {
    match db.fetch_invite(code).await? {
        Invite::Server {
            server, channel, ..
        } => Ok((db.fetch_server(&server).await?, channel)),
        Invite::Group { .. } => Err(create_error!(GuestNotAllowed)),
    }
}

/// Insert the account, then everything that hangs off it. If anything after
/// the account insert fails, what was written is removed again and the
/// first error is the answer.
///
/// Nothing here is announced as a sign-up and nothing is onboarded: no
/// account or session event, no referral, no Welcome join.
async fn write_guest(
    db: &Database,
    server: &Server,
    invite_channel: &str,
    display_name: String,
    lifetime_days: u32,
    per_server_alive: u32,
) -> Result<v0::ResponseCreateGuest> {
    let expires_at = Timestamp::now_utc()
        .checked_add(Duration::days(i64::from(lifetime_days)))
        .ok_or_else(|| create_error!(GuestsDisabled))?;

    let account = Account::new_guest()?;

    // An insert, never a write over a row that is there. A clash on the id
    // stored nothing, and whatever is stored there is not this request's,
    // so the error goes straight back and the undo does not run. (A write
    // that landed while its answer was lost can leave the account row;
    // nothing else has been written yet.)
    db.insert_account(&account).await?;

    match write_rows(
        db,
        &account,
        server,
        display_name,
        expires_at,
        per_server_alive,
    )
    .await
    {
        Ok((session, viewable)) => {
            let landing = guest::landing(db, server, invite_channel, &viewable).await;

            Ok(v0::ResponseCreateGuest::new(session, landing))
        }
        Err(error) => {
            // What could not be removed is in the log
            let _ = undo_guest(db, &account.id, &server.id).await;
            Err(error)
        }
    }
}

/// The writes after the account insert, in order: user (same id as the
/// account), session, membership. Returns the session and the channels the
/// guest can see.
async fn write_rows(
    db: &Database,
    account: &Account,
    server: &Server,
    display_name: String,
    expires_at: Timestamp,
    per_server_alive: u32,
) -> Result<(v0::Session, Vec<Channel>)> {
    // The guest mark goes in with the row, in one insert: a guest's user
    // never exists without it. The username goes through the same checks as
    // any new username.
    let user = User::create(
        db,
        guest::guest_username(),
        Some(account.id.clone()),
        Some(PartialUser {
            display_name: Some(display_name),
            guest: Some(GuestInfo {
                expires_at,
                server: server.id.clone(),
                upgrading: None,
            }),
            ..Default::default()
        }),
    )
    .await?;

    // The cap was looked at before the insert, and two creations can both
    // have passed that look. Counted again with this guest in: both may back
    // out, neither goes over.
    if db.count_guests_in_server(&server.id).await? > u64::from(per_server_alive) {
        return Err(create_error!(GuestLimitReached));
    }

    // The one place a guest gets a session. Before the join, because it
    // tells nobody.
    let session: v0::Session = account
        .create_guest_session(db, &user, SESSION_NAME.to_string())
        .await?
        .into();

    // Last of the writes: it is the one step the server's members see. It
    // applies the guest rules again (the Welcome server, the server's own
    // setting, the switch) and the ban check.
    let (_, viewable) = Member::create(db, server, &user, None).await?;

    // The owner may have turned guests off, marked the server mature or
    // deleted it while this ran. The server's guests are expired when
    // guests are turned off or the server is deleted, and a guest that was
    // only half made by then would be missed, so the row is read again
    // now, after the last write. A row that no longer takes guests, a
    // server that is gone and a failed read all undo the guest.
    if !guest::row_takes_guests(&db.fetch_server(&server.id).await?) {
        return Err(create_error!(GuestNotAllowed));
    }

    Ok((session, viewable))
}

/// Take the membership of a failed creation out again, if one was written,
/// and tell the server's members the guest is gone: they were told it
/// joined. False when a row may still be there.
async fn remove_member(db: &Database, account_id: &str, server_id: &str) -> bool {
    match db.fetch_member(server_id, account_id).await {
        Ok(_) => {}
        // It was never written
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => return true,
        // Not known: try the delete anyway
        Err(_) => {}
    }

    let id = MemberCompositeKey {
        server: server_id.to_string(),
        user: account_id.to_string(),
    };

    match db.force_delete_member(&id).await {
        Ok(()) => {}
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => return true,
        Err(_) => return false,
    }

    EventV1::ServerMemberLeave {
        id: server_id.to_string(),
        user: account_id.to_string(),
        reason: v0::RemovalIntention::Leave,
    }
    .p(server_id.to_string())
    .await;

    true
}

/// Remove what a failed creation wrote for `account_id`: the session, the
/// membership, the user, then the account row. Every step is tried whatever
/// the one before it did; one line is logged if any of them fails. Returns
/// what could not be removed (empty when all of it went).
///
/// The account step also counts as failed when no row was removed: this is
/// only called after the insert, so a missing row means something else took
/// it, or it is no longer the row of a guest. An account that has an email
/// or a password is never removed here.
///
/// Only ever called with the id of the account this request just inserted.
async fn undo_guest(db: &Database, account_id: &str, server_id: &str) -> Vec<&'static str> {
    let mut left: Vec<&'static str> = Vec::new();

    if db.delete_all_sessions(account_id, None).await.is_err() {
        left.push("sessions");
    }

    if !remove_member(db, account_id, server_id).await {
        left.push("member");
    }

    match db.delete_user(account_id).await {
        Ok(()) => {}
        // It was never created
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => {}
        Err(_) => left.push("user"),
    }

    match db.delete_guest_account(account_id).await {
        Ok(true) => {}
        Ok(false) => left.push("account (no row was removed)"),
        Err(_) => left.push("account"),
    }

    if !left.is_empty() {
        log::error!(
            "guests: a failed creation could not be fully undone for account {account_id}; \
             still stored: {}",
            left.join(", ")
        );
    }

    left
}

#[cfg(test)]
mod tests {
    //! The config is set with `guests_on` / `guests_on_with`, which works
    //! once per process and before anything reads it: every test that needs
    //! guest access on sets it first and relies on nextest's one process per
    //! test.
    //!
    //! Every request comes from an address of its own unless a test is about
    //! the per-network cap, so no two requests share a rate limit bucket or a
    //! network counter. The site counters live in the shared Redis under one
    //! key per clock hour and day, so the tests that pass them use caps no
    //! run can reach; the caps themselves are proven on keys of their own in
    //! `util/guest.rs`.

    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use chrono::Utc;
    use iso8601_timestamp::{Duration, Timestamp};
    use rand::Rng;
    use redis_kiss::{get_connection, redis};
    use revolt_config::config;
    use revolt_database::{
        events::client::EventV1, Account, Channel, Database, Invite, Member, PartialServer,
        Server, SystemMessageChannels, User,
    };
    use revolt_models::v0;
    use rocket::http::{ContentType, Header, Status};
    use serde_json::Value;
    use ulid::Ulid;

    use super::{undo_guest, write_guest};
    use crate::routes::e2ee_only_scan_tests::without_test_modules;
    use crate::routes::onboard::complete::welcome_fixtures::{
        is_member, new_welcome_id, store_server_as,
    };
    use crate::util::guest::{self, CounterPeriod};
    use crate::util::test::{
        guests_and_voice_mode_on, guests_and_voice_mode_on_with, guests_on, guests_on_with,
        new_guest, rt, statement_at, without_comments, without_whitespace, TestHarness,
        GUEST_TEST_ROOMY_CAP,
    };

    const CREATE: &str = "/auth/guest";

    /// A display name every check lets through
    const NAME: &str = "Riverbank Visitor";

    /// An address no other request of this run uses
    fn fresh_address() -> IpAddr {
        let mut rng = rand::thread_rng();
        IpAddr::V4(Ipv4Addr::new(
            10,
            rng.gen_range(0..=255),
            rng.gen_range(0..=255),
            rng.gen_range(1..=254),
        ))
    }

    /// Status and parsed body (`Null` when empty or not JSON) of a creation
    /// sent from `address`
    async fn post_from(harness: &TestHarness, address: IpAddr, body: Value) -> (Status, Value) {
        let res = harness
            .client
            .post(CREATE)
            .remote(SocketAddr::new(address, 40_000))
            .header(ContentType::JSON)
            .body(body.to_string())
            .dispatch()
            .await;
        let status = res.status();
        let body = res.into_string().await.unwrap_or_default();

        (status, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    async fn post(harness: &TestHarness, body: Value) -> (Status, Value) {
        post_from(harness, fresh_address(), body).await
    }

    /// Status and parsed body of a GET sent with `token`, if one is given
    async fn get_as(harness: &TestHarness, path: &str, token: Option<&str>) -> (Status, Value) {
        let mut request = harness
            .client
            .get(path.to_string())
            .remote(SocketAddr::new(fresh_address(), 40_000));
        if let Some(token) = token {
            request = request.header(Header::new("x-session-token", token.to_string()));
        }

        let res = request.dispatch().await;
        let status = res.status();
        let body = res.into_string().await.unwrap_or_default();

        (status, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    /// The `type` of an error body ("" if there is none)
    fn kind(body: &Value) -> &str {
        body["type"].as_str().unwrap_or("")
    }

    /// The keys of a JSON object, sorted
    fn keys(value: &Value) -> Vec<&str> {
        let mut keys: Vec<&str> = value
            .as_object()
            .expect("a JSON object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        keys
    }

    fn assert_refused(answer: &(Status, Value), status: Status, error: &str, row: &str) {
        assert_eq!(answer.0, status, "{}: {}", row, answer.1);
        assert_eq!(kind(&answer.1), error, "{}: {}", row, answer.1);
    }

    /// The type of the error, or "ok"
    fn outcome<T>(result: revolt_result::Result<T>) -> String {
        match result {
            Ok(_) => "ok".to_string(),
            Err(error) => format!("{:?}", error.error_type),
        }
    }

    /// Write `allow_guests` on the stored server row, with no event
    async fn set_allow_guests(harness: &TestHarness, server_id: &str, allow: bool) {
        harness
            .db
            .update_server(
                server_id,
                &PartialServer {
                    allow_guests: Some(allow),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the server row");
    }

    async fn invite_to(harness: &TestHarness, creator: &User, channel: &Channel) -> String {
        Invite::create_channel_invite(&harness.db, creator, channel)
            .await
            .expect("`Invite`")
            .code()
            .to_string()
    }

    /// A server that takes guests: its owner, its row as stored, its first
    /// channel and the code of an invite to that channel
    async fn guest_server(harness: &TestHarness) -> (User, Server, Channel, String) {
        let (_, _, owner) = harness.new_user().await;
        let (server, channels) = harness.new_server(&owner).await;
        let channel = channels.into_iter().next().expect("a channel");

        set_allow_guests(harness, &server.id, true).await;
        let server = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert!(server.allow_guests, "the fixture: the server takes guests");

        let code = invite_to(harness, &owner, &channel).await;
        (owner, server, channel, code)
    }

    fn body(code: &str) -> Value {
        json!({ "invite": code, "display_name": NAME })
    }

    /// Write the mature flag on the stored server row, with no event
    async fn set_mature(harness: &TestHarness, server_id: &str, mature: bool) {
        harness
            .db
            .update_server(
                server_id,
                &PartialServer {
                    nsfw: Some(mature),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the server row");
    }

    /// What invite fetch says about guests for `code`: None when the key is
    /// left out
    async fn advert(harness: &TestHarness, code: &str) -> Option<bool> {
        let (status, invite) = get_as(harness, &format!("/invites/{}", code), None).await;
        assert_eq!(status, Status::Ok, "GET /invites/{}: {}", code, invite);
        invite.get("guests_allowed").and_then(Value::as_bool)
    }

    /// A creation sent from `address` that also carries the header `name`
    /// with the address `claimed` in it
    async fn post_with_header(
        harness: &TestHarness,
        address: IpAddr,
        name: &'static str,
        claimed: IpAddr,
        body: Value,
    ) -> (Status, Value) {
        let res = harness
            .client
            .post(CREATE)
            .remote(SocketAddr::new(address, 40_000))
            .header(ContentType::JSON)
            .header(Header::new(name, claimed.to_string()))
            .body(body.to_string())
            .dispatch()
            .await;
        let status = res.status();
        let body = res.into_string().await.unwrap_or_default();

        (status, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    async fn account_count(db: &Database) -> u64 {
        match db {
            Database::Reference(reference) => reference.accounts.lock().await.len() as u64,
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};

                mongo
                    .col::<Document>("accounts")
                    .count_documents(doc! {})
                    .await
                    .expect("the count")
            }
        }
    }

    /// Everything a creation writes, counted: account rows, guest users,
    /// guest sessions (both over the whole database) and the members of one
    /// server
    #[derive(Debug, PartialEq, Eq)]
    struct Rows {
        accounts: u64,
        guests: usize,
        guest_sessions: usize,
        members: usize,
    }

    async fn rows(harness: &TestHarness, server_id: &str) -> Rows {
        Rows {
            accounts: account_count(&harness.db).await,
            guests: harness
                .db
                .fetch_live_guests(None, 1_000)
                .await
                .expect("the guests")
                .len(),
            guest_sessions: harness
                .db
                .fetch_guest_marked_sessions(1_000)
                .await
                .expect("the sessions")
                .len(),
            members: harness
                .db
                .fetch_member_count(server_id)
                .await
                .expect("the members"),
        }
    }

    /// One guest more than `before`, in every count
    fn one_more(before: &Rows) -> Rows {
        Rows {
            accounts: before.accounts + 1,
            guests: before.guests + 1,
            guest_sessions: before.guest_sessions + 1,
            members: before.members + 1,
        }
    }

    /// What this hour's counter for `address` holds, if anything
    async fn network_counter(address: IpAddr) -> Option<String> {
        let tag = guest::network_tag(address, CounterPeriod::Hour)
            .await
            .expect("a tag");
        let key = format!(
            "guest:create:net:hour:{}:{}",
            CounterPeriod::Hour.stamp(Utc::now()),
            tag
        );

        let mut conn = get_connection().await.expect("redis").into_inner();
        redis::cmd("GET")
            .arg(key)
            .query_async(&mut conn)
            .await
            .expect("GET")
    }

    /// On MongoDB, the stored expiry of a guest is a number (milliseconds),
    /// which is what every expiry filter compares against
    async fn assert_expiry_is_stored_as_a_number(db: &Database, user_id: &str) {
        if let Database::MongoDb(mongo) = db {
            use revolt_database::mongodb::bson::{doc, Bson, Document};

            let row = mongo
                .col::<Document>("users")
                .find_one(doc! { "_id": user_id })
                .await
                .expect("the read")
                .expect("the user row");
            let expiry = row
                .get_document("guest")
                .expect("the guest details")
                .get("expires_at")
                .cloned();
            assert!(
                matches!(expiry, Some(Bson::Int64(_))),
                "the expiry is stored as {:?}",
                expiry
            );
        }
    }

    #[test]
    fn refused_while_the_switch_is_off() {
        rt().block_on(refused_while_the_switch_is_off_case())
    }

    /// The default config: guest access off. The body is valid and the
    /// server has guests turned on in its row, so the switch is the only
    /// thing in the way. (That the same request goes through with the switch
    /// on is `creates_a_guest`.)
    ///
    /// Fails if: the route does anything while the switch is off.
    async fn refused_while_the_switch_is_off_case() {
        let harness = TestHarness::new().await;
        assert!(
            !config().await.features.guests.enabled,
            "the control: guest access is off in the test config"
        );

        let (_, server, _, code) = guest_server(&harness).await;
        let before = rows(&harness, &server.id).await;
        let address = fresh_address();

        let answer = post_from(&harness, address, body(&code)).await;
        assert_refused(&answer, Status::Forbidden, "GuestsDisabled", "switch off");

        // A captcha answer changes nothing
        let answer = post(
            &harness,
            json!({ "invite": code, "display_name": NAME, "captcha": "anything" }),
        )
        .await;
        assert_refused(&answer, Status::Forbidden, "GuestsDisabled", "with a captcha");

        assert_eq!(rows(&harness, &server.id).await, before);
        assert_eq!(network_counter(address).await, None, "a counter was raised");
    }

    #[test]
    fn creates_a_guest() {
        rt().block_on(creates_a_guest_case())
    }

    /// Fails if: the reply is not exactly the login shape plus the landing,
    /// the user is stored without the guest mark, with the wrong server, the
    /// wrong expiry or another name, the account can sign in, the session is
    /// not marked, the membership is missing, a "joined" notice is posted,
    /// or the landing names anything but the invite's channel.
    async fn creates_a_guest_case() {
        guests_on().await;
        let mut harness = TestHarness::new().await;
        let lifetime_days = config().await.features.guests.lifetime_days;

        let (_, server, channel, code) = guest_server(&harness).await;

        // Joins are announced in the invite's channel, for everyone who is
        // not a guest
        harness
            .db
            .update_server(
                &server.id,
                &PartialServer {
                    system_messages: Some(SystemMessageChannels {
                        user_joined: Some(channel.id().to_string()),
                        user_left: None,
                        user_kicked: None,
                        user_banned: None,
                    }),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the server row");
        let server = harness.db.fetch_server(&server.id).await.expect("`Server`");

        let before = rows(&harness, &server.id).await;
        let address = fresh_address();
        let asked_at = Timestamp::now_utc();

        // The name is trimmed before it is checked and stored
        let (status, answer) = post_from(
            &harness,
            address,
            json!({ "invite": code, "display_name": format!("  {}  ", NAME) }),
        )
        .await;
        let answered_at = Timestamp::now_utc();
        assert_eq!(status, Status::Ok, "{}", answer);

        // The reply: the flat login shape plus the landing, nothing else
        assert_eq!(
            keys(&answer),
            ["_id", "landing", "name", "result", "token", "user_id"]
        );
        assert_eq!(answer["result"], "Success");
        assert_eq!(answer["name"], "Guest");
        assert_eq!(
            answer["landing"],
            json!({ "server": server.id, "channel": channel.id() }),
            "the landing"
        );
        let user_id = answer["user_id"].as_str().expect("a user id").to_string();
        let token = answer["token"].as_str().expect("a token").to_string();
        assert_eq!(token.len(), 64);
        let parsed: v0::ResponseCreateGuest =
            serde_json::from_value(answer.clone()).expect("`ResponseCreateGuest`");
        // No voice channel: the invite's channel is a text channel and the
        // server names none
        assert_eq!(parsed.landing.voice_channel, None);

        assert_eq!(rows(&harness, &server.id).await, one_more(&before));

        // The user: a guest of this server, from its first write
        let user = harness.db.fetch_user(&user_id).await.expect("a user");
        assert!(user.is_guest());
        assert!(!user.guest_expired());
        assert!(!user.guest_upgrading());
        let details = user.guest.clone().expect("the guest details");
        assert_eq!(details.server, server.id);
        let lifetime = Duration::days(i64::from(lifetime_days));
        let slack = Duration::seconds(1);
        let earliest = asked_at.checked_add(lifetime - slack).expect("a time");
        let latest = answered_at.checked_add(lifetime + slack).expect("a time");
        assert!(
            earliest <= details.expires_at && details.expires_at <= latest,
            "expires at {:?}, asked at {:?}",
            details.expires_at,
            asked_at
        );
        assert_expiry_is_stored_as_a_number(&harness.db, &user_id).await;
        assert_eq!(user.display_name.as_deref(), Some(NAME));
        assert_eq!(user.username.len(), 12, "{}", user.username);
        assert!(user.username.starts_with("guest_"), "{}", user.username);
        assert!(!user.privileged);
        assert!(user.bot.is_none());

        // The account: one id with the user, and nothing to sign in with
        let account = harness
            .db
            .fetch_account(&user_id)
            .await
            .expect("an account");
        assert!(account.email_absent);
        assert!(account.password_absent);
        assert_eq!(account.real_email(), None);

        // The session: the one in the reply, marked
        let sessions = harness.db.fetch_sessions(&user_id).await.unwrap();
        assert_eq!(sessions.len(), 1);
        assert!(sessions[0].guest, "the session is not marked");
        assert_eq!(sessions[0].id, answer["_id"].as_str().expect("an id"));
        assert_eq!(sessions[0].token, token);
        assert_eq!(sessions[0].name, "Guest");

        // No ordinary session can be made for it afterwards
        assert_eq!(
            outcome(account.create_session(&harness.db, String::new()).await),
            "GuestNotAllowed"
        );
        assert_eq!(harness.db.fetch_sessions(&user_id).await.unwrap().len(), 1);

        // The membership, announced to the server's members
        assert!(is_member(&harness, &server.id, &user_id).await);
        let joined = user_id.clone();
        harness
            .wait_for_event(&server.id, |event| {
                matches!(event, EventV1::ServerMemberJoin { user, .. } if user == &joined)
            })
            .await;

        // It spent one creation of its network
        assert_eq!(network_counter(address).await.as_deref(), Some("1"));

        // No "joined" notice for the guest. The control: an ordinary join
        // posts one, and it is the first message the channel ever got.
        let (_, _, ordinary) = harness.new_user().await;
        Member::create(&harness.db, &server, &ordinary, None)
            .await
            .expect("an ordinary join");
        let first = harness.wait_for_message(channel.id()).await;
        assert!(
            matches!(&first.system, Some(v0::SystemMessage::UserJoined { id }) if id == &ordinary.id),
            "the first notice in the channel is {:?}",
            first.system
        );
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
    /// given (the model checks nothing), and the code of an invite to it.
    /// Made from the stored server, so its channel list is never written
    /// from a stale copy.
    async fn voice_channel_and_invite(
        harness: &TestHarness,
        owner: &User,
        server_id: &str,
        mature: bool,
        voice: v0::VoiceInformation,
    ) -> (Channel, String) {
        let mut server = harness.db.fetch_server(server_id).await.expect("`Server`");
        let channel = Channel::create_server_channel(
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
        .expect("`Channel`");
        let code = invite_to(harness, owner, &channel).await;

        (channel, code)
    }

    /// Write the server's guest voice channel on the stored row, with no
    /// event and no validation
    async fn send_guests_to(harness: &TestHarness, server_id: &str, channel_id: &str) {
        harness
            .db
            .update_server(
                server_id,
                &PartialServer {
                    guest_voice_channel: Some(channel_id.to_string()),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the server row");
    }

    /// The landing a guest made through `code` is given
    async fn landing_through(harness: &TestHarness, code: &str) -> Value {
        let (status, answer) = post(harness, body(code)).await;
        assert_eq!(status, Status::Ok, "{}", answer);

        answer["landing"].clone()
    }

    #[test]
    fn a_guest_lands_in_a_voice_channel_that_takes_guests() {
        rt().block_on(a_guest_lands_in_a_voice_channel_that_takes_guests_case())
    }

    /// Guest access and the voice channel mode feature both on.
    ///
    /// Fails if: a guest that comes in through an invite to an Open voice
    /// channel with guests on is not taken into it; the channel the server
    /// names is not used for an invite to a text channel; a voice channel is
    /// named when the invite's is a text channel and the server names none;
    /// or one is named for a channel with any one condition flipped (not
    /// Open, guest setting unset or off, calling off, mature, protected),
    /// that channel being both the invite's and the one the server names.
    async fn a_guest_lands_in_a_voice_channel_that_takes_guests_case() {
        guests_and_voice_mode_on().await;
        let harness = TestHarness::new().await;

        let (owner, server, text, text_code) = guest_server(&harness).await;
        let (voice, voice_code) =
            voice_channel_and_invite(&harness, &owner, &server.id, false, guest_voice()).await;

        // Through an invite to the voice channel
        assert_eq!(
            landing_through(&harness, &voice_code).await,
            json!({ "server": server.id, "channel": voice.id(), "voice_channel": voice.id() })
        );

        // Through an invite to a text channel, the server naming none
        assert_eq!(
            landing_through(&harness, &text_code).await,
            json!({ "server": server.id, "channel": text.id() })
        );

        // The server names the voice channel
        send_guests_to(&harness, &server.id, voice.id()).await;
        assert_eq!(
            landing_through(&harness, &text_code).await,
            json!({ "server": server.id, "channel": text.id(), "voice_channel": voice.id() })
        );

        // One condition flipped at a time
        let settings = |e2ee_mode, allow_guests| v0::VoiceInformation {
            max_users: None,
            disabled: false,
            e2ee_mode,
            allow_guests,
        };
        let rows = [
            ("no mode", false, settings(None, Some(true))),
            (
                "Encrypted only",
                false,
                settings(Some(v0::VoiceE2eeMode::EncryptedOnly), Some(true)),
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
        for (row, mature, voice_settings) in rows {
            let (flipped, code) =
                voice_channel_and_invite(&harness, &owner, &server.id, mature, voice_settings)
                    .await;
            send_guests_to(&harness, &server.id, flipped.id()).await;

            let landing = landing_through(&harness, &code).await;
            assert_eq!(landing["server"], server.id.as_str(), "{}", row);
            assert_eq!(landing.get("voice_channel"), None, "{}: {}", row, landing);
        }

        // A protected channel. No route makes one with voice settings, so
        // the row is written by hand: a copy of the good channel under a
        // new id, marked protected
        let mut protected = voice.clone();
        if let Channel::TextChannel {
            id,
            protected: mark,
            ..
        } = &mut protected
        {
            *id = Ulid::new().to_string();
            *mark = true;
        }
        harness
            .db
            .insert_channel(&protected)
            .await
            .expect("`Channel`");
        assert!(protected.is_protected(), "the fixture: a protected channel");
        let code = invite_to(&harness, &owner, &protected).await;
        send_guests_to(&harness, &server.id, protected.id()).await;
        let landing = landing_through(&harness, &code).await;
        assert_eq!(landing.get("voice_channel"), None, "protected: {}", landing);

        // The control, last: the good channel is still used
        send_guests_to(&harness, &server.id, voice.id()).await;
        assert_eq!(
            landing_through(&harness, &text_code).await,
            json!({ "server": server.id, "channel": text.id(), "voice_channel": voice.id() })
        );
    }

    #[test]
    fn a_guest_lands_in_voice_with_the_voice_mode_feature_off() {
        rt().block_on(a_guest_lands_in_voice_with_the_voice_mode_feature_off_case())
    }

    /// Guest access on, the voice channel mode feature off (as shipped, and
    /// as after that switch is turned off again). The channel is Open with
    /// guests on, stored by hand, as a channel set up while the feature was
    /// on is. The join reads only guest access, so turning the feature off
    /// does not stop guest voice there, and the landing follows the join.
    ///
    /// Fails if: the landing stops naming that voice channel because the
    /// feature is off, by the invite or by the server's pointer.
    async fn a_guest_lands_in_voice_with_the_voice_mode_feature_off_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        assert!(
            !config().await.features.voice_e2ee_mode.enabled,
            "the fixture: the feature is off unless a test turns it on"
        );

        let (owner, server, text, text_code) = guest_server(&harness).await;
        let (voice, code) =
            voice_channel_and_invite(&harness, &owner, &server.id, false, guest_voice()).await;

        // Through an invite to the voice channel, the server naming none
        assert_eq!(
            landing_through(&harness, &code).await,
            json!({ "server": server.id, "channel": voice.id(), "voice_channel": voice.id() })
        );

        // Through an invite to a text channel, the server naming the voice
        // channel
        send_guests_to(&harness, &server.id, voice.id()).await;
        assert_eq!(
            landing_through(&harness, &text_code).await,
            json!({ "server": server.id, "channel": text.id(), "voice_channel": voice.id() })
        );
    }

    #[test]
    fn the_welcome_server_lands_nobody_in_voice() {
        rt().block_on(the_welcome_server_lands_nobody_in_voice_case())
    }

    /// Both features on, and a Welcome server whose row has guests turned
    /// on, an Open voice channel with guests on, and that channel named as
    /// its guest voice channel: nothing but the id is in the way.
    ///
    /// Fails if: a guest is made for the Welcome server (so there is a
    /// landing at all), or the landing itself, asked directly, names a
    /// voice channel there. The control: the same channel settings in
    /// another server take the guest into voice, in this process.
    async fn the_welcome_server_lands_nobody_in_voice_case() {
        let welcome_id = new_welcome_id();
        let configured = welcome_id.clone();
        guests_and_voice_mode_on_with(move |settings| {
            settings.features.welcome_server = Some(configured);
        })
        .await;
        let harness = TestHarness::new().await;

        let (_, _, owner) = harness.new_user().await;
        store_server_as(&harness, &owner, &welcome_id, false).await;
        set_allow_guests(&harness, &welcome_id, true).await;
        let (voice, code) =
            voice_channel_and_invite(&harness, &owner, &welcome_id, false, guest_voice()).await;
        send_guests_to(&harness, &welcome_id, voice.id()).await;
        let welcome = harness.db.fetch_server(&welcome_id).await.expect("`Server`");
        assert!(welcome.allow_guests, "the fixture: its row takes guests");
        assert_eq!(welcome.guest_voice_channel.as_deref(), Some(voice.id()));

        let before = rows(&harness, &welcome_id).await;
        let answer = post(&harness, body(&code)).await;
        assert_refused(&answer, Status::Forbidden, "GuestNotAllowed", "Welcome");
        assert_eq!(rows(&harness, &welcome_id).await, before);

        let seen = [voice.clone()];
        let landing = guest::landing(&harness.db, &welcome, voice.id(), &seen).await;
        assert_eq!(landing.server, welcome_id);
        assert_eq!(landing.voice_channel, None);

        let (other_owner, other, _, _) = guest_server(&harness).await;
        let (other_voice, other_code) =
            voice_channel_and_invite(&harness, &other_owner, &other.id, false, guest_voice())
                .await;
        assert_eq!(
            landing_through(&harness, &other_code).await,
            json!({
                "server": other.id,
                "channel": other_voice.id(),
                "voice_channel": other_voice.id()
            })
        );
    }

    #[test]
    fn a_guest_is_refused_by_name_on_an_ordinary_route() {
        rt().block_on(a_guest_is_refused_by_name_on_an_ordinary_route_case())
    }

    /// The token a creation hands out, on routes that take `User` and
    /// `Session`. Rocket answers a failed guard itself; the catcher
    /// registered in `main.rs` is what puts the guest refusal in the body.
    ///
    /// Fails if: the catcher is not registered (the 403 has no `type`), a
    /// guest gets into a route that is closed to guests, or the catcher
    /// changes the answer for a request without credentials.
    async fn a_guest_is_refused_by_name_on_an_ordinary_route_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, _, _, code) = guest_server(&harness).await;

        let (status, answer) = post(&harness, body(&code)).await;
        assert_eq!(status, Status::Ok, "{}", answer);
        let token = answer["token"].as_str().expect("a token").to_string();

        for path in ["/users/dms", "/auth/session/all"] {
            let refused = get_as(&harness, path, Some(&token)).await;
            assert_eq!(refused.0, Status::Forbidden, "{}: {}", path, refused.1);
            assert_eq!(
                refused.1,
                json!({ "type": "GuestNotAllowed" }),
                "{}: the body of a guest refusal",
                path
            );

            // No credentials: still Rocket's own 401, with no error type
            let anonymous = get_as(&harness, path, None).await;
            assert_eq!(anonymous.0, Status::Unauthorized, "{}", path);
            assert_eq!(kind(&anonymous.1), "", "{}: {}", path, anonymous.1);
        }

        // The control: an ordinary session gets in
        let (_, session, _) = harness.new_user().await;
        let allowed = get_as(&harness, "/users/dms", Some(&session.token)).await;
        assert_eq!(allowed.0, Status::Ok, "{}", allowed.1);

        // A guest made straight in the database is refused the same way
        let (_, server, _, _) = guest_server(&harness).await;
        let (_, session) = new_guest(&harness.db, &server).await;
        let refused = get_as(&harness, "/users/dms", Some(&session.token)).await;
        assert_eq!(refused.0, Status::Forbidden, "{}", refused.1);
        assert_eq!(refused.1, json!({ "type": "GuestNotAllowed" }));
    }

    #[test]
    fn captcha_required_with_no_key_keeps_creation_shut() {
        rt().block_on(captcha_required_with_no_key_keeps_creation_shut_case())
    }

    /// Fails if: a captcha that is required but cannot be checked (no key)
    /// lets a creation through, with or without an answer.
    async fn captcha_required_with_no_key_keeps_creation_shut_case() {
        guests_on_with(|settings| settings.features.guests.require_captcha = true).await;
        let harness = TestHarness::new().await;
        assert!(
            config().await.api.security.captcha.hcaptcha_key.is_empty(),
            "the control: the test config has no captcha key"
        );

        let (_, server, _, code) = guest_server(&harness).await;
        let before = rows(&harness, &server.id).await;
        let address = fresh_address();

        let answer = post_from(&harness, address, body(&code)).await;
        assert_refused(&answer, Status::Forbidden, "GuestsDisabled", "no answer");

        let answer = post_from(
            &harness,
            address,
            json!({ "invite": code, "display_name": NAME, "captcha": "anything" }),
        )
        .await;
        assert_refused(&answer, Status::Forbidden, "GuestsDisabled", "an answer");

        assert_eq!(rows(&harness, &server.id).await, before);
        assert_eq!(network_counter(address).await, None, "a counter was raised");
    }

    #[test]
    fn refused_without_a_captcha_answer() {
        rt().block_on(refused_without_a_captcha_answer_case())
    }

    /// The captcha on, with hCaptcha's public test secret as the key. A
    /// request with no answer is refused before anything asks hCaptcha, so
    /// this needs no network.
    ///
    /// Fails if: a creation goes through without the captcha, or a refused
    /// one spends a counter.
    async fn refused_without_a_captcha_answer_case() {
        guests_on_with(|settings| {
            settings.features.guests.require_captcha = true;
            settings.api.security.captcha.hcaptcha_key =
                "0x0000000000000000000000000000000000000000".to_string();
        })
        .await;
        let harness = TestHarness::new().await;

        let (_, server, _, code) = guest_server(&harness).await;
        let before = rows(&harness, &server.id).await;
        let address = fresh_address();

        let answer = post_from(&harness, address, body(&code)).await;
        assert_refused(&answer, Status::BadRequest, "CaptchaFailed", "no answer");

        assert_eq!(rows(&harness, &server.id).await, before);
        assert_eq!(network_counter(address).await, None, "a counter was raised");
    }

    #[test]
    fn the_per_network_cap_holds() {
        rt().block_on(the_per_network_cap_holds_case())
    }

    /// Fails if: one address makes more guests in an hour than
    /// `per_ip_hour`, a refused creation leaves anything behind, or one
    /// address's cap holds another address back.
    async fn the_per_network_cap_holds_case() {
        guests_on_with(|settings| settings.features.guests.per_ip_hour = 2).await;
        let harness = TestHarness::new().await;

        let (_, server, _, code) = guest_server(&harness).await;
        let before = rows(&harness, &server.id).await;
        let address = fresh_address();

        for nth in ["the first", "the second"] {
            let (status, answer) = post_from(&harness, address, body(&code)).await;
            assert_eq!(status, Status::Ok, "{}: {}", nth, answer);
        }

        let answer = post_from(&harness, address, body(&code)).await;
        assert_refused(
            &answer,
            Status::TooManyRequests,
            "GuestLimitReached",
            "the third",
        );
        assert_eq!(network_counter(address).await.as_deref(), Some("2"));

        // Another address still gets in
        let (status, answer) = post(&harness, body(&code)).await;
        assert_eq!(status, Status::Ok, "{}", answer);

        let after = rows(&harness, &server.id).await;
        assert_eq!(after.accounts, before.accounts + 3, "an account was left");
        assert_eq!(after.guests, before.guests + 3);
        assert_eq!(after.guest_sessions, before.guest_sessions + 3);
        assert_eq!(after.members, before.members + 3);
    }

    #[test]
    fn a_site_hour_cap_of_zero_refuses() {
        rt().block_on(a_site_cap_of_zero_refuses_case(true))
    }

    #[test]
    fn a_site_day_cap_of_zero_refuses() {
        rt().block_on(a_site_cap_of_zero_refuses_case(false))
    }

    /// The site caps are process-wide counters in a Redis every test shares,
    /// so counting up to one here would depend on what else is running. A
    /// cap of 0 does not: it must refuse. That a cap above 0 stops at
    /// exactly that many is proven on keys of its own in `util/guest.rs`.
    ///
    /// Fails if: the route stops reading the site caps from the config.
    async fn a_site_cap_of_zero_refuses_case(hour: bool) {
        guests_on_with(move |settings| {
            if hour {
                settings.features.guests.site_hour = 0;
            } else {
                settings.features.guests.site_day = 0;
            }
        })
        .await;
        let harness = TestHarness::new().await;

        let (_, server, _, code) = guest_server(&harness).await;
        let before = rows(&harness, &server.id).await;
        let address = fresh_address();

        let answer = post_from(&harness, address, body(&code)).await;
        assert_refused(
            &answer,
            Status::TooManyRequests,
            "GuestLimitReached",
            "a site cap of 0",
        );

        assert_eq!(rows(&harness, &server.id).await, before);
        assert_eq!(network_counter(address).await, None, "a counter was raised");
    }

    #[test]
    fn the_per_server_cap_holds() {
        rt().block_on(the_per_server_cap_holds_case())
    }

    /// Fails if: a server gets more live guests than `per_server_alive`, a
    /// refused creation leaves anything behind, or one full server holds
    /// another back.
    async fn the_per_server_cap_holds_case() {
        guests_on_with(|settings| settings.features.guests.per_server_alive = 1).await;
        let harness = TestHarness::new().await;

        let (_, server, _, code) = guest_server(&harness).await;
        let before = rows(&harness, &server.id).await;

        let (status, answer) = post(&harness, body(&code)).await;
        assert_eq!(status, Status::Ok, "{}", answer);

        let answer = post(&harness, body(&code)).await;
        assert_refused(
            &answer,
            Status::TooManyRequests,
            "GuestLimitReached",
            "the second guest of one server",
        );
        assert_eq!(rows(&harness, &server.id).await, one_more(&before));
        assert_eq!(
            harness
                .db
                .count_guests_in_server(&server.id)
                .await
                .expect("the count"),
            1
        );

        // The cap is per server
        let (_, _, _, other_code) = guest_server(&harness).await;
        let (status, answer) = post(&harness, body(&other_code)).await;
        assert_eq!(status, Status::Ok, "{}", answer);
    }

    #[test]
    fn a_bad_name_is_refused_and_spends_nothing() {
        rt().block_on(a_bad_name_is_refused_and_spends_nothing_case())
    }

    /// Fails if: a name outside 2 to 32 characters, with a line break or a
    /// zero width space, or one the name filter blocks gets a guest; a name
    /// the filter must allow is refused; or a refused name spends the
    /// caller's allowance (the checks would then sit behind the counters).
    async fn a_bad_name_is_refused_and_spends_nothing_case() {
        guests_on_with(|settings| settings.features.guests.per_ip_hour = 1).await;
        let harness = TestHarness::new().await;

        let (_, server, _, code) = guest_server(&harness).await;
        let before = rows(&harness, &server.id).await;

        let too_long = "n".repeat(33);
        let shape: [(&str, &str); 6] = [
            ("N", "one character"),
            ("  N  ", "one character once trimmed"),
            ("    ", "only spaces"),
            (too_long.as_str(), "33 characters"),
            ("River\nbank", "a line break"),
            ("River\u{200B}bank", "a zero width space"),
        ];
        for (name, row) in shape {
            let answer = post(&harness, json!({ "invite": code, "display_name": name })).await;
            assert_refused(&answer, Status::BadRequest, "FailedValidation", row);
        }

        // One address: a filtered name twice, then a name that passes. With
        // one creation an hour per address, the last one only goes through
        // if the refusals spent nothing.
        let address = fresh_address();
        for name in ["5p1c", "F4GG0T"] {
            let answer = post_from(
                &harness,
                address,
                json!({ "invite": code, "display_name": name }),
            )
            .await;
            assert_refused(&answer, Status::BadRequest, "DisallowedName", name);
        }
        assert_eq!(network_counter(address).await, None, "a refusal was counted");
        assert_eq!(rows(&harness, &server.id).await, before);

        // The control for the filter: a name that only looks like one
        let (status, answer) = post_from(
            &harness,
            address,
            json!({ "invite": code, "display_name": "Spicy Nigerian Chef" }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{}", answer);
        assert_eq!(network_counter(address).await.as_deref(), Some("1"));

        // 32 characters is still a name
        let (status, answer) = post(
            &harness,
            json!({ "invite": code, "display_name": "n".repeat(32) }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{}", answer);
    }

    #[test]
    fn only_a_real_server_invite_lets_a_guest_in() {
        rt().block_on(only_a_real_server_invite_lets_a_guest_in_case())
    }

    /// Fails if: the id of a discoverable server works as an invite for a
    /// guest (it does for invite fetch), an unknown code, an invite to a
    /// group or an invite to a server that has not turned guests on makes a
    /// guest, or any of those leaves a row behind.
    async fn only_a_real_server_invite_lets_a_guest_in_case() {
        guests_on().await;
        let harness = TestHarness::new().await;

        // A discoverable server that takes guests: its id answers like an
        // invite on invite fetch
        let (owner, server, _, code) = guest_server(&harness).await;
        harness
            .db
            .update_server(
                &server.id,
                &PartialServer {
                    discoverable: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the server row");
        let (status, answer) =
            get_as(&harness, &format!("/invites/{}", server.id), None).await;
        assert_eq!(status, Status::Ok, "the control: {}", answer);
        assert_eq!(answer["server_id"], server.id.as_str(), "{}", answer);

        // Made before the rows are counted: the count of accounts is not
        // per server
        let (_, _, other_owner) = harness.new_user().await;

        let before = rows(&harness, &server.id).await;

        let answer = post(&harness, body(&server.id)).await;
        assert_refused(&answer, Status::NotFound, "NotFound", "a server id");

        let answer = post(&harness, body(&TestHarness::rand_string())).await;
        assert_refused(&answer, Status::NotFound, "NotFound", "an unknown code");

        // An invite to a group
        let group = Channel::create_group(
            &harness.db,
            v0::DataCreateGroup {
                name: "Group".to_string(),
                ..Default::default()
            },
            owner.id.clone(),
        )
        .await
        .expect("`Channel`");
        let group_code = invite_to(&harness, &owner, &group).await;
        let answer = post(&harness, body(&group_code)).await;
        assert_refused(&answer, Status::Forbidden, "GuestNotAllowed", "a group");

        // A server that has not turned guests on
        let (closed, channels) = harness.new_server(&other_owner).await;
        let closed_code = invite_to(&harness, &other_owner, &channels[0]).await;
        let closed_before = rows(&harness, &closed.id).await;
        let answer = post(&harness, body(&closed_code)).await;
        assert_refused(
            &answer,
            Status::Forbidden,
            "GuestNotAllowed",
            "a server without guests",
        );
        assert_eq!(rows(&harness, &closed.id).await, closed_before);

        assert_eq!(rows(&harness, &server.id).await, before);

        // The control: the real invite of the first server works
        let (status, answer) = post(&harness, body(&code)).await;
        assert_eq!(status, Status::Ok, "{}", answer);
    }

    #[test]
    fn the_welcome_server_never_takes_a_guest() {
        rt().block_on(the_welcome_server_never_takes_a_guest_case())
    }

    /// The Welcome server with guests turned on in its row, which the edit
    /// route never allows: the id alone has to refuse.
    ///
    /// Fails if: an invite to the Welcome server makes a guest, the refusal
    /// leaves a guest row of any kind, or the join itself (the second layer,
    /// reached here by calling the writes directly) lets a guest in.
    async fn the_welcome_server_never_takes_a_guest_case() {
        let welcome_id = new_welcome_id();
        let configured = welcome_id.clone();
        guests_on_with(move |settings| settings.features.welcome_server = Some(configured)).await;
        let harness = TestHarness::new().await;

        let (_, _, owner) = harness.new_user().await;
        store_server_as(&harness, &owner, &welcome_id, false).await;
        set_allow_guests(&harness, &welcome_id, true).await;
        let welcome = harness.db.fetch_server(&welcome_id).await.expect("`Server`");
        assert!(welcome.allow_guests, "the fixture: its row takes guests");

        // An invite to it, stored by hand: the Welcome server has no
        // channels of its own here
        let code = TestHarness::rand_string();
        let channel = Ulid::new().to_string();
        harness
            .db
            .insert_invite(&Invite::Server {
                code: code.clone(),
                server: welcome_id.clone(),
                creator: owner.id.clone(),
                channel: channel.clone(),
            })
            .await
            .expect("`Invite`");

        let before = rows(&harness, &welcome_id).await;
        assert_eq!(before.guests, 0);
        assert_eq!(before.guest_sessions, 0);

        let answer = post(&harness, body(&code)).await;
        assert_refused(&answer, Status::Forbidden, "GuestNotAllowed", "Welcome");
        assert_eq!(rows(&harness, &welcome_id).await, before);

        // The second layer: past the route's own check, the join refuses,
        // and everything written before it is removed again
        assert_eq!(
            outcome(
                write_guest(
                    &harness.db,
                    &welcome,
                    &channel,
                    NAME.to_string(),
                    7,
                    GUEST_TEST_ROOMY_CAP
                )
                .await
            ),
            "GuestNotAllowed"
        );
        assert_eq!(rows(&harness, &welcome_id).await, before);
        assert_eq!(
            harness
                .db
                .count_guests_in_server(&welcome_id)
                .await
                .expect("the count"),
            0
        );

        // The control: another server takes a guest in this process
        let (_, _, _, other_code) = guest_server(&harness).await;
        let (status, answer) = post(&harness, body(&other_code)).await;
        assert_eq!(status, Status::Ok, "{}", answer);
        assert!(
            !is_member(
                &harness,
                &welcome_id,
                answer["user_id"].as_str().expect("a user id")
            )
            .await
        );
    }

    #[test]
    fn a_standing_refusal_comes_before_any_write() {
        rt().block_on(a_standing_refusal_comes_before_any_write_case())
    }

    /// The cap on live guests per server is 0 here, so every server is
    /// full. Whatever gets past the standing rules is then answered
    /// `GuestLimitReached`: by the look at the count before the writes, or,
    /// were that look gone, by the count after the user insert. So a
    /// `GuestNotAllowed` for the Welcome server or for a mature server can
    /// only come from the route's own check, made before an account, a user
    /// or a session exists.
    ///
    /// Fails if: the route's check before the writes is removed, or loses
    /// the Welcome rule or the mature rule. (The join and the read after it
    /// would still refuse and the undo would still clean up, which a count
    /// of rows before and after cannot tell from a refusal that wrote
    /// nothing.)
    async fn a_standing_refusal_comes_before_any_write_case() {
        let welcome_id = new_welcome_id();
        let configured = welcome_id.clone();
        guests_on_with(move |settings| {
            settings.features.welcome_server = Some(configured);
            settings.features.guests.per_server_alive = 0;
        })
        .await;
        let harness = TestHarness::new().await;

        // The Welcome server, with guests turned on in its row and an
        // invite stored by hand
        let (_, _, owner) = harness.new_user().await;
        store_server_as(&harness, &owner, &welcome_id, false).await;
        set_allow_guests(&harness, &welcome_id, true).await;
        let welcome_code = TestHarness::rand_string();
        harness
            .db
            .insert_invite(&Invite::Server {
                code: welcome_code.clone(),
                server: welcome_id.clone(),
                creator: owner.id.clone(),
                channel: Ulid::new().to_string(),
            })
            .await
            .expect("`Invite`");

        // A mature server with guests turned on in its row
        let (_, mature, _, mature_code) = guest_server(&harness).await;
        set_mature(&harness, &mature.id, true).await;

        // The control: a server that passes the standing rules is told it
        // is full
        let (_, open, _, open_code) = guest_server(&harness).await;
        let before = rows(&harness, &open.id).await;
        let answer = post(&harness, body(&open_code)).await;
        assert_refused(
            &answer,
            Status::TooManyRequests,
            "GuestLimitReached",
            "the control: past the standing rules",
        );
        assert_eq!(rows(&harness, &open.id).await, before);

        for (row, server_id, code) in [
            ("Welcome", &welcome_id, &welcome_code),
            ("mature", &mature.id, &mature_code),
        ] {
            let before = rows(&harness, server_id).await;
            let answer = post(&harness, body(code)).await;
            assert_refused(&answer, Status::Forbidden, "GuestNotAllowed", row);
            assert_eq!(rows(&harness, server_id).await, before, "{}", row);
        }
    }

    #[test]
    fn a_mature_server_never_takes_a_guest() {
        rt().block_on(a_mature_server_never_takes_a_guest_case())
    }

    /// A mature server with guests turned on in its row, and a Protected one
    /// with the same.
    ///
    /// Fails if: `protected_mode` is not read by `server_refusal` or by
    /// `row_takes_guests`; its invite advertises guests; an invite to it makes a
    /// guest; the refusal differs from the one a server that has not turned
    /// guests on gets, or leaves a row; or a server marked mature while a
    /// creation runs keeps the guest.
    async fn a_mature_server_never_takes_a_guest_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, server, channel, code) = guest_server(&harness).await;

        // The control: not mature, it advertises guests
        assert_eq!(advert(&harness, &code).await, Some(true));
        assert!(guest::guests_allowed(&harness.db, &code, &server).await);
        assert!(guest::row_takes_guests(&server));

        // The same server as a Protected one
        let protected = Server {
            protected_mode: true,
            ..server.clone()
        };
        assert!(!guest::guests_allowed(&harness.db, &code, &protected).await);
        assert_eq!(
            guest::server_refusal(&harness.db, &protected)
                .await
                .expect("an answer"),
            Some(guest::GuestRefusal::NotOptedIn)
        );
        assert!(!guest::row_takes_guests(&protected));

        set_mature(&harness, &server.id, true).await;
        let mature = harness.db.fetch_server(&server.id).await.expect("`Server`");
        assert!(mature.nsfw && mature.allow_guests, "the fixture");

        // The advert
        assert_eq!(
            advert(&harness, &code).await,
            None,
            "a mature server advertises guests"
        );
        assert!(!guest::guests_allowed(&harness.db, &code, &mature).await);
        assert_eq!(
            guest::server_refusal(&harness.db, &mature)
                .await
                .expect("an answer"),
            Some(guest::GuestRefusal::Mature)
        );

        // What a server that has not turned guests on answers
        let (_, _, other_owner) = harness.new_user().await;
        let (_, channels) = harness.new_server(&other_owner).await;
        let closed_code = invite_to(&harness, &other_owner, &channels[0]).await;
        let closed = post(&harness, body(&closed_code)).await;
        assert_refused(&closed, Status::Forbidden, "GuestNotAllowed", "not turned on");

        // Creation: the same answer, and nothing written
        let before = rows(&harness, &server.id).await;
        let answer = post(&harness, body(&code)).await;
        assert_eq!(answer, closed, "one answer for both");
        assert_eq!(rows(&harness, &server.id).await, before);

        // Marked mature while a creation runs: the copy in hand is not
        // mature, the stored row is. The row is read again after the join.
        assert!(!server.nsfw, "the copy in hand is not mature");
        assert_eq!(
            outcome(
                write_guest(
                    &harness.db,
                    &server,
                    channel.id(),
                    NAME.to_string(),
                    7,
                    GUEST_TEST_ROOMY_CAP
                )
                .await
            ),
            "GuestNotAllowed"
        );
        assert_eq!(rows(&harness, &server.id).await, before);
        assert_eq!(
            harness
                .db
                .count_guests_in_server(&server.id)
                .await
                .expect("the count"),
            0
        );

        // The control: no longer mature, the same invite makes a guest
        set_mature(&harness, &server.id, false).await;
        assert_eq!(advert(&harness, &code).await, Some(true));
        let (status, answer) = post(&harness, body(&code)).await;
        assert_eq!(status, Status::Ok, "{}", answer);
    }

    #[test]
    fn the_network_is_the_address_this_server_reads() {
        rt().block_on(the_network_is_the_address_this_server_reads_case())
    }

    /// Which part of a request names the caller's network. The test config
    /// leaves `trust_cloudflare` off, as the shipped one does: the address
    /// is then Rocket's `client_ip()`, which `main.rs` points at
    /// `X-Forwarded-For`, and the socket peer when that header is absent.
    ///
    /// Fails if: `X-Real-IP`, or `CF-Connecting-IP` without
    /// `trust_cloudflare`, starts naming the network; or `X-Forwarded-For`
    /// stops naming it (what the comments and the deploy notes say about
    /// the address would then be about the wrong header).
    async fn the_network_is_the_address_this_server_reads_case() {
        guests_on_with(|settings| settings.features.guests.per_ip_hour = 1).await;
        let harness = TestHarness::new().await;
        assert!(
            !config().await.api.security.trust_cloudflare,
            "the control: the test config does not trust `CF-Connecting-IP`"
        );

        let (_, _, _, code) = guest_server(&harness).await;

        // One creation an hour per network: the peer's is used up
        let peer = fresh_address();
        let (status, answer) = post_from(&harness, peer, body(&code)).await;
        assert_eq!(status, Status::Ok, "{}", answer);

        // Headers that are not read: still the peer's network
        let claimed = fresh_address();
        for name in ["X-Real-IP", "CF-Connecting-IP"] {
            let answer = post_with_header(&harness, peer, name, claimed, body(&code)).await;
            assert_refused(&answer, Status::TooManyRequests, "GuestLimitReached", name);
        }
        assert_eq!(
            network_counter(claimed).await,
            None,
            "a header that is not read named the network"
        );
        assert_eq!(network_counter(peer).await.as_deref(), Some("1"));

        // The header that is read: the request counts for the address in it
        let (status, answer) =
            post_with_header(&harness, peer, "X-Forwarded-For", claimed, body(&code)).await;
        assert_eq!(status, Status::Ok, "{}", answer);
        assert_eq!(network_counter(claimed).await.as_deref(), Some("1"));
        assert_eq!(network_counter(peer).await.as_deref(), Some("1"));
    }

    #[test]
    fn a_refusal_after_the_user_is_written_leaves_nothing() {
        rt().block_on(a_refusal_after_the_user_is_written_leaves_nothing_case())
    }

    /// The server turns out to be full once the new guest is counted in:
    /// the account and the user exist by then.
    ///
    /// Fails if: the count after the insert is dropped, or the account or
    /// the user of the refused guest stays.
    async fn a_refusal_after_the_user_is_written_leaves_nothing_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, server, channel, _) = guest_server(&harness).await;
        let before = rows(&harness, &server.id).await;

        assert_eq!(
            outcome(
                write_guest(
                    &harness.db,
                    &server,
                    channel.id(),
                    NAME.to_string(),
                    7,
                    0
                )
                .await
            ),
            "GuestLimitReached"
        );
        assert_eq!(rows(&harness, &server.id).await, before);

        // The control: with room, the same call makes the guest
        let made = write_guest(
            &harness.db,
            &server,
            channel.id(),
            NAME.to_string(),
            7,
            1,
        )
        .await
        .expect("a guest");
        assert_eq!(made.landing.server, server.id);
        assert_eq!(made.landing.channel.as_deref(), Some(channel.id()));
        assert_eq!(rows(&harness, &server.id).await, one_more(&before));
    }

    #[test]
    fn a_refusal_by_the_join_leaves_nothing() {
        rt().block_on(a_refusal_by_the_join_leaves_nothing_case())
    }

    /// The join refuses (the copy of the server it is given has guests
    /// turned off): the account, the user and the session exist by then.
    ///
    /// Fails if: the account, the user or the session of the refused guest
    /// stays, or the first error is not the answer.
    async fn a_refusal_by_the_join_leaves_nothing_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, server, channel, _) = guest_server(&harness).await;
        let before = rows(&harness, &server.id).await;

        let closed = Server {
            allow_guests: false,
            ..server.clone()
        };
        assert_eq!(
            outcome(
                write_guest(
                    &harness.db,
                    &closed,
                    channel.id(),
                    NAME.to_string(),
                    7,
                    GUEST_TEST_ROOMY_CAP
                )
                .await
            ),
            "GuestNotAllowed"
        );
        assert_eq!(rows(&harness, &server.id).await, before);
    }

    #[test]
    fn guests_turned_off_mid_flight_undoes_the_guest() {
        rt().block_on(guests_turned_off_mid_flight_undoes_the_guest_case())
    }

    /// The owner turns guests off after the route read the server: the copy
    /// in hand still says yes, the stored row says no. Every row exists by
    /// the time the row is read again, the membership included.
    ///
    /// Fails if: the server is not read again after the join, any row of the
    /// guest stays, or the members who saw it join are not told it left.
    async fn guests_turned_off_mid_flight_undoes_the_guest_case() {
        guests_on().await;
        let mut harness = TestHarness::new().await;
        let (owner, server, channel, _) = guest_server(&harness).await;

        set_allow_guests(&harness, &server.id, false).await;
        assert!(server.allow_guests, "the copy in hand still takes guests");
        let before = rows(&harness, &server.id).await;

        assert_eq!(
            outcome(
                write_guest(
                    &harness.db,
                    &server,
                    channel.id(),
                    NAME.to_string(),
                    7,
                    GUEST_TEST_ROOMY_CAP
                )
                .await
            ),
            "GuestNotAllowed"
        );
        assert_eq!(rows(&harness, &server.id).await, before);

        // It joined, and it left again
        let joined = match harness
            .wait_for_event(&server.id, |event| {
                matches!(event, EventV1::ServerMemberJoin { user, .. } if user != &owner.id)
            })
            .await
        {
            EventV1::ServerMemberJoin { user, .. } => user,
            _ => unreachable!(),
        };
        let left = joined.clone();
        harness
            .wait_for_event(&server.id, |event| {
                matches!(event, EventV1::ServerMemberLeave { user, .. } if user == &left)
            })
            .await;
        assert!(harness.db.fetch_user(&joined).await.is_err());
        assert!(harness.db.fetch_account(&joined).await.is_err());
        assert!(harness.db.fetch_sessions(&joined).await.unwrap().is_empty());
        assert!(!is_member(&harness, &server.id, &joined).await);
    }

    #[test]
    fn a_server_deleted_mid_flight_undoes_the_guest() {
        rt().block_on(a_server_deleted_mid_flight_undoes_the_guest_case())
    }

    /// The server row is gone by the time the writes run.
    ///
    /// Fails if: a guest of a server that no longer exists is left behind.
    async fn a_server_deleted_mid_flight_undoes_the_guest_case() {
        guests_on().await;
        let harness = TestHarness::new().await;
        let (_, server, channel, _) = guest_server(&harness).await;

        harness
            .db
            .delete_server(&server.id)
            .await
            .expect("the server row removed");
        let before = rows(&harness, &server.id).await;

        let answer = write_guest(
            &harness.db,
            &server,
            channel.id(),
            NAME.to_string(),
            7,
            GUEST_TEST_ROOMY_CAP,
        )
        .await;
        assert!(answer.is_err(), "a guest was made for a deleted server");
        assert_eq!(rows(&harness, &server.id).await, before);
    }

    #[test]
    fn undo_removes_every_row_of_a_guest_and_nothing_else() {
        rt().block_on(undo_removes_every_row_of_a_guest_and_nothing_else_case())
    }

    /// Fails if: the undo leaves a session, the membership, the user or the
    /// account of a whole guest, does not tell the members it left, reports
    /// success when there was no account row to remove, or removes the
    /// account of someone who can sign in.
    async fn undo_removes_every_row_of_a_guest_and_nothing_else_case() {
        guests_on().await;
        let mut harness = TestHarness::new().await;
        let (_, server, _, _) = guest_server(&harness).await;
        let before = rows(&harness, &server.id).await;

        // Every store filled
        let (user, _) = new_guest(&harness.db, &server).await;
        assert_eq!(rows(&harness, &server.id).await, one_more(&before));

        let left = undo_guest(&harness.db, &user.id, &server.id).await;
        assert!(left.is_empty(), "left behind: {:?}", left);
        assert_eq!(rows(&harness, &server.id).await, before);
        assert!(harness.db.fetch_user(&user.id).await.is_err());
        assert!(harness.db.fetch_account(&user.id).await.is_err());
        assert!(!is_member(&harness, &server.id, &user.id).await);
        let gone = user.id.clone();
        harness
            .wait_for_event(&server.id, |event| {
                matches!(event, EventV1::ServerMemberLeave { user, .. } if user == &gone)
            })
            .await;

        // Only the account written
        let account = Account::new_guest().expect("`Account`");
        harness.db.save_account(&account).await.expect("`Account`");
        let left = undo_guest(&harness.db, &account.id, &server.id).await;
        assert!(left.is_empty(), "left behind: {:?}", left);
        assert!(harness.db.fetch_account(&account.id).await.is_err());

        // Nothing stored under the id: the missing account row is reported
        let left = undo_guest(&harness.db, &Ulid::new().to_string(), &server.id).await;
        assert_eq!(left, ["account (no row was removed)"]);

        // An account that can sign in is not a guest's: its row stays
        let (ordinary, _, _) = harness.new_user().await;
        let left = undo_guest(&harness.db, &ordinary.id, &server.id).await;
        assert_eq!(left, ["account (no row was removed)"]);
        assert!(harness.db.fetch_account(&ordinary.id).await.is_ok());

        assert_eq!(rows(&harness, &server.id).await.guests, before.guests);
    }

    /// The route's own source, with comments, whitespace and this test
    /// module cut
    fn route_code() -> String {
        without_test_modules(&without_whitespace(&without_comments(include_str!(
            "create.rs"
        ))))
    }

    /// Where `needle` first occurs in `code`
    fn at(code: &str, needle: &str) -> usize {
        code.find(needle)
            .unwrap_or_else(|| panic!("`{}` is not in the route", needle))
    }

    /// The order of the checks and the writes, which the tests above cannot
    /// all observe from outside.
    ///
    /// Fails if: the switch is not read first; the name checks move behind
    /// the captcha or the counters; the counters move in front of the
    /// captcha or behind the invite; the membership is not the last write;
    /// the server is not read again after it; the session is made anywhere
    /// but once, between the count and the join; the account is written
    /// any other way than by an insert whose failure goes straight back,
    /// before the undo can run for an id whose rows are not this request's.
    ///
    /// The insert is pinned by its text: `write_guest` makes the account
    /// itself, so no test can hand it an id that is taken.
    #[test]
    fn the_checks_and_the_writes_keep_their_order() {
        let code = route_code();

        let handler = [
            "if!guests.enabled||guests.lifetime_days==0",
            "data.validate()",
            "contains_blocked_slur(",
            "guest::assert_captcha(",
            "guest::reserve_creation(",
            "resolve_invite(db,&data.invite)",
            "guest::server_refusal(",
            "write_guest(db,",
        ];
        for pair in handler.windows(2) {
            assert!(
                at(&code, pair[0]) < at(&code, pair[1]),
                "`{}` no longer comes before `{}`",
                pair[0],
                pair[1]
            );
        }

        let writes = [
            "Account::new_guest()",
            "db.insert_account(&account)",
            "User::create(",
            "db.count_guests_in_server(&server.id)",
            ".create_guest_session(db,&user,",
            "Member::create(db,server,&user,None)",
            "guest::row_takes_guests(&db.fetch_server(&server.id).await?)",
        ];
        for pair in writes.windows(2) {
            assert!(
                at(&code, pair[0]) < at(&code, pair[1]),
                "`{}` no longer comes before `{}`",
                pair[0],
                pair[1]
            );
        }

        // One session mint, one join, and the guest mark in the user insert
        assert_eq!(code.matches("create_guest_session(").count(), 1);
        assert_eq!(code.matches("Member::create(").count(), 1);
        assert!(code.contains("guest:Some(GuestInfo"));
        assert!(code.contains("expires_at,server:server.id.clone(),upgrading:None,"));

        // The undo runs on the failure path of the writes, and the first
        // error is still the answer
        assert!(code.contains("let_=undo_guest(db,&account.id,&server.id).await;Err(error)"));

        // The account goes in by an insert, a statement of its own whose
        // error is the answer, and nothing writes it a second way. The undo
        // is called once, after it, so a failed insert never reaches it.
        let insert = statement_at(&code, "db.insert_account(&account).await?;");
        assert!(!code.contains("save_account("));
        assert_eq!(code.matches("undo_guest(db,").count(), 1);
        assert!(insert < at(&code, "undo_guest(db,"));
    }

    /// Fails if: the route reads a session, makes one any other way,
    /// announces or onboards the guest, or resolves the invite through a
    /// lookup that also answers for a discoverable server's id.
    #[test]
    fn the_route_takes_no_session_and_announces_nothing() {
        let code = route_code();

        for absent in [
            "GuestOrUser",
            "RawSession",
            "fetch_session_by_token(",
            "fetch_live_session_by_token(",
            "fetch_session_gate(",
            "save_session(",
            "insert_session(",
            // A `Session` struct literal or pattern (the brace is written
            // as an escape so the braces in this module stay balanced)
            "Session\u{7b}",
            ".create_session(",
            "complete_login(",
            "create_onboarded_user(",
            "settle(",
            "CreateAccount",
            "CreateSession",
            "Invite::find(",
            "as_invite(",
            "is_protected()",
            "user:User",
            "session:Session",
            "account:Account,",
        ] {
            assert!(
                !code.contains(absent),
                "`{}` is in the guest creation route",
                absent
            );
        }

        // The control: the cut really left the route's code
        assert!(code.contains("pubasyncfncreate("));
        assert!(code.contains("db.fetch_invite(code)"));
        assert!(!code.contains("fnroute_code()"), "the test module was not cut");
    }
}
