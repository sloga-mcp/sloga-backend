//! Route tests for the two read routes of the device ledger: the single read
//! (`GET /e2ee/device_ledger/<target>`) and the batch read without a channel
//! (`POST /e2ee/device_ledgers/fetch`).
//!
//! The ledgers here are stored straight into the database with filler
//! bodies: the read routes send stored bytes as they are and parse none of
//! them. Every case that sends a request names both switches it runs with,
//! and a case that runs with a switch off is its own `#[test]`. The two
//! tests that send no request (`or_no_channel` called directly, and the
//! OpenAPI document) set no switch.

use std::convert::TryFrom;

use revolt_database::{
    Bot, Channel, E2EEDeviceLedger, E2EEDeviceLedgerStatement, MFATicket, RelationshipStatus, User,
    MAX_LEDGER_GET_BYTES, MAX_LEDGER_RANGE, MAX_LEDGER_TARGETS, MAX_LEDGER_TARGETS_PAIR,
};
use revolt_models::v0;
use revolt_ratelimits::ratelimiter::Ratelimiter;
use revolt_result::{create_error, Error, ErrorType};
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::LocalResponse;
use serde_json::{json, Value};

use super::device_ledger_fetch::or_no_channel;
use super::device_ledger_test_support::{
    error_type, fetch_ledgers, get_ledger, member, store_filler_ledger, stored_ledger,
    unbound_session, with_ledger, Member,
};
use super::tests::{mfa_ticket, publish_device};
use crate::util::test::TestHarness;

/// An id in the form of a user id that belongs to no account
fn unknown_id() -> String {
    ulid::Ulid::new().to_string()
}

/// Makes the two accounts friends, straight in the database
async fn make_friends(harness: &TestHarness, first: &User, second: &User) {
    first
        .clone()
        .apply_relationship(
            &harness.db,
            &mut second.clone(),
            RelationshipStatus::Friend,
            RelationshipStatus::Friend,
            None,
        )
        .await
        .expect("the friendship");
}

/// A group of `owner` and `other`, who need not be friends; its id
async fn make_group(harness: &TestHarness, owner: &User, other: &User) -> String {
    let channel = Channel::create_group(
        &harness.db,
        v0::DataCreateGroup {
            name: "g".to_string(),
            description: None,
            icon: None,
            users: std::iter::once(other.id.clone()).collect(),
            nsfw: None,
            spoiler: None,
        },
        owner.id.clone(),
    )
    .await
    .expect("the group");
    channel.id().to_string()
}

/// The account of `token` blocks `blocked`, through the block route
async fn block(harness: &TestHarness, token: &str, blocked: &User) {
    let response = harness
        .client
        .put(format!("/users/{}/block", blocked.id))
        .header(Header::new("x-session-token", token.to_string()))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok, "the block of {}", blocked.id);
}

/// Stores a ledger of filler statements with these body sizes for `user_id`
/// and returns the document as the store reads it back: statement `k` sits
/// at index `k - 1` and its body has the size asked for
async fn store_ledger(
    harness: &TestHarness,
    user_id: &str,
    sizes: &[usize],
) -> E2EEDeviceLedger {
    store_filler_ledger(harness, user_id, sizes).await;
    let stored = stored_ledger(harness, user_id)
        .await
        .expect("the stored ledger");

    assert_eq!(stored.id, user_id);
    assert_eq!(stored.statements.len(), sizes.len(), "one statement per size");
    assert_eq!(u32::try_from(sizes.len()).ok(), Some(stored.seq), "the stored seq");
    for ((statement, size), seq) in stored.statements.iter().zip(sizes).zip(1u32..) {
        assert_eq!(statement.seq, seq, "the seq at index {} - 1", seq);
        assert_eq!(statement.body.len(), *size, "the size of statement {}", seq);
    }

    stored
}

/// Puts `document` in the place of the ledger its user has, as it is
async fn replace_ledger(harness: &TestHarness, document: &E2EEDeviceLedger) {
    harness
        .db
        .delete_e2ee_device_ledger(&document.id)
        .await
        .expect("the delete");
    let inserted = harness
        .db
        .insert_e2ee_device_ledger(document)
        .await
        .expect("the insert");
    assert!(inserted, "the document was not written");
}

/// A stored statement as the read routes send it: the stored hash is not sent
fn statement_json(statement: &E2EEDeviceLedgerStatement) -> Value {
    json!({
        "seq": statement.seq,
        "body": statement.body,
        "signature": statement.signature,
    })
}

/// What the single read answers for `stored` read from statement `from`,
/// when everything from there on fits in one answer
fn whole_answer(stored: &E2EEDeviceLedger, from: u32) -> Value {
    let statements: Vec<Value> = stored
        .statements
        .iter()
        .filter(|statement| statement.seq >= from.max(1))
        .map(statement_json)
        .collect();

    json!({
        "user_id": stored.id,
        "root": stored.root,
        "seq": stored.seq,
        "hash": stored.head_hash,
        "statements": statements,
        "more": false,
    })
}

/// What the single read answers for a user who has no ledger
fn no_ledger_answer(user_id: &str) -> Value {
    json!({
        "user_id": user_id,
        "root": null,
        "seq": 0,
        "hash": null,
        "statements": [],
        "more": false,
    })
}

/// The `Ledger` result of the batch read that carries what the single read
/// answered in `single`
fn ledger_result(single: &Value) -> Value {
    let mut result = single.clone();
    result["type"] = json!("Ledger");
    result
}

/// One answer with its body as it was sent and its rate limit headers
struct Answer {
    status: Status,
    bucket: Option<String>,
    limit: Option<String>,
    text: String,
}

impl Answer {
    /// The body as JSON (`Null` when it is empty or not JSON)
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }
}

async fn read_answer(response: LocalResponse<'_>) -> Answer {
    let status = response.status();
    let bucket = response
        .headers()
        .get_one("X-RateLimit-Bucket")
        .map(str::to_string);
    let limit = response
        .headers()
        .get_one("X-RateLimit-Limit")
        .map(str::to_string);
    let text = response.into_string().await.unwrap_or_default();

    Answer {
        status,
        bucket,
        limit,
        text,
    }
}

/// `GET <path>` as the session of `token`
async fn get_path(harness: &TestHarness, token: &str, path: &str) -> Answer {
    read_answer(
        harness
            .client
            .get(path.to_string())
            .header(Header::new("x-session-token", token.to_string()))
            .dispatch()
            .await,
    )
    .await
}

/// `PUT <path>` with the JSON `body` as the session of `token`
async fn put_json(harness: &TestHarness, token: &str, path: &str, body: &Value) -> Answer {
    read_answer(
        harness
            .client
            .put(path.to_string())
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token.to_string()))
            .body(body.to_string())
            .dispatch()
            .await,
    )
    .await
}

/// `POST <path>` with the JSON `body` as the session of `token`
async fn post_json(harness: &TestHarness, token: &str, path: &str, body: &Value) -> Answer {
    read_answer(
        harness
            .client
            .post(path.to_string())
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token.to_string()))
            .body(body.to_string())
            .dispatch()
            .await,
    )
    .await
}

/// `GET /e2ee/device_ledger/<target>` as the session of `token`, with each
/// `(name, value)` of `extra` as one more header. The status and the JSON
/// body of the answer.
async fn get_ledger_with(
    harness: &TestHarness,
    token: &str,
    extra: &[(&str, &str)],
    target: &str,
) -> (Status, Value) {
    let mut request = harness
        .client
        .get(format!("/e2ee/device_ledger/{}", target))
        .header(Header::new("x-session-token", token.to_string()));
    for (name, value) in extra {
        request = request.header(Header::new(name.to_string(), value.to_string()));
    }

    let answer = read_answer(request.dispatch().await).await;
    (answer.status, answer.json())
}

/// `POST /e2ee/device_ledgers/fetch` without a channel for `user_ids`, each
/// from its first statement, as the session of `token`, with each
/// `(name, value)` of `extra` as one more header. The status and the JSON
/// body of the answer.
async fn fetch_ledgers_with(
    harness: &TestHarness,
    token: &str,
    extra: &[(&str, &str)],
    user_ids: &[&str],
) -> (Status, Value) {
    let targets: Vec<Value> = user_ids
        .iter()
        .map(|user_id| json!({ "user_id": user_id, "from": 0 }))
        .collect();
    let data = json!({ "targets": targets });

    let mut request = harness
        .client
        .post("/e2ee/device_ledgers/fetch")
        .header(ContentType::JSON)
        .header(Header::new("x-session-token", token.to_string()))
        .body(data.to_string());
    for (name, value) in extra {
        request = request.header(Header::new(name.to_string(), value.to_string()));
    }

    let answer = read_answer(request.dispatch().await).await;
    (answer.status, answer.json())
}

/// The value of `X-RateLimit-Bucket` for the session `session_id` in the
/// bucket `name`, worked out by the rate limiter itself on an empty map. The
/// limit given here is not part of the key.
fn bucket_key(session_id: &str, name: &str) -> String {
    let map = dashmap::DashMap::new();
    let (Ok(limiter) | Err(limiter)) = Ratelimiter::from(&map, session_id, 1, (name, None));
    limiter.key.to_string()
}

#[track_caller]
fn assert_refused(answer: &(Status, Value), status: Status, error: &str, case: &str) {
    assert_eq!(answer.0, status, "{}: {}", case, answer.1);
    assert_eq!(error_type(&answer.1), error, "{}: {}", case, answer.1);
}

#[track_caller]
fn assert_disabled(answer: &(Status, Value), feature: &str, case: &str) {
    assert_refused(answer, Status::BadRequest, "FeatureDisabled", case);
    assert_eq!(answer.1["feature"], feature, "{}: {}", case, answer.1);
}

/// The stored document of `user_id` is still `stored`, for the whole read
/// and for the head read
async fn assert_stored(harness: &TestHarness, stored: &E2EEDeviceLedger, case: &str) {
    assert_eq!(
        stored_ledger(harness, &stored.id).await.as_ref(),
        Some(stored),
        "{}: the stored ledger of {}",
        case,
        stored.id
    );

    let head = harness
        .db
        .fetch_e2ee_device_ledger_head(&stored.id)
        .await
        .expect("the head read")
        .expect("a document");
    assert_eq!(head.root, stored.root, "{}: the stored root", case);
    assert_eq!(head.seq, stored.seq, "{}: the stored seq", case);
    assert_eq!(head.head_hash, stored.head_hash, "{}: the stored head", case);
    assert_eq!(head.updated_at, stored.updated_at, "{}: updated_at", case);
}

/// `user_id` has no ledger document, for the whole read and for the head read
async fn assert_no_ledger(harness: &TestHarness, user_id: &str, case: &str) {
    assert_eq!(
        stored_ledger(harness, user_id).await,
        None,
        "{}: no ledger of {}",
        case,
        user_id
    );
    let head = harness
        .db
        .fetch_e2ee_device_ledger_head(user_id)
        .await
        .expect("the head read");
    assert_eq!(head, None, "{}: no head of {}", case, user_id);
}

// ---------------------------------------------------------------------------
// The switches
// ---------------------------------------------------------------------------

#[test]
fn the_single_read_is_disabled_while_e2ee_is_off() {
    with_ledger(false, true, the_single_read_is_disabled_case("e2ee"))
}

#[test]
fn the_single_read_is_disabled_while_the_ledger_switch_is_off() {
    with_ledger(
        true,
        false,
        the_single_read_is_disabled_case("e2ee_device_ledger"),
    )
}

#[test]
fn the_single_read_is_disabled_while_both_switches_are_off() {
    with_ledger(false, false, the_single_read_is_disabled_case("e2ee"))
}

/// With a switch off the single read answers `FeatureDisabled` naming
/// `feature`, whatever is asked: the caller's own ledger and a friend's
/// (both stored, and both answered while the switches are on), an id of no
/// account (not `NotFound`), and the caller's ledger asked for by the
/// friend, whose session has no device (not `NotAuthenticated`). Both stored
/// documents stay as they were.
async fn the_single_read_is_disabled_case(feature: &'static str) {
    let harness = TestHarness::new().await;
    let reader = harness.new_encrypted_user(false).await;
    let (_, friend_session, friend) = harness.new_user().await;
    make_friends(&harness, &reader.user, &friend).await;
    let own = store_ledger(&harness, &reader.user.id, &[40, 41]).await;
    let theirs = store_ledger(&harness, &friend.id, &[42]).await;
    let unknown = unknown_id();

    for (target, case) in [
        (&reader.user.id, "the caller's own ledger"),
        (&friend.id, "a friend's ledger"),
        (&unknown, "an id of no account"),
    ] {
        for from in [None, Some(2)] {
            let answer = get_ledger(&harness, &reader.session.token, target, from).await;
            assert_disabled(&answer, feature, case);
        }
    }

    let answer = get_ledger(&harness, &friend_session.token, &reader.user.id, None).await;
    assert_disabled(&answer, feature, "from a session without a device");

    assert_stored(&harness, &own, "after the refusals").await;
    assert_stored(&harness, &theirs, "after the refusals").await;
    assert_no_ledger(&harness, &unknown, "after the refusals").await;
}

#[test]
fn the_batch_read_is_disabled_while_e2ee_is_off() {
    with_ledger(false, true, the_batch_read_is_disabled_case("e2ee"))
}

#[test]
fn the_batch_read_is_disabled_while_the_ledger_switch_is_off() {
    with_ledger(
        true,
        false,
        the_batch_read_is_disabled_case("e2ee_device_ledger"),
    )
}

#[test]
fn the_batch_read_is_disabled_while_both_switches_are_off() {
    with_ledger(false, false, the_batch_read_is_disabled_case("e2ee"))
}

/// With a switch off the batch read answers `FeatureDisabled` naming
/// `feature` for a request that is answered while the switches are on (the
/// caller's own id, a friend and an id of no account, from a session bound
/// to a device), for a request without targets (not `InvalidOperation`) and
/// from a session without a device (not `NotAuthenticated`). Both stored
/// documents stay as they were.
async fn the_batch_read_is_disabled_case(feature: &'static str) {
    let harness = TestHarness::new().await;
    let reader = harness.new_encrypted_user(false).await;
    let (_, friend_session, friend) = harness.new_user().await;
    make_friends(&harness, &reader.user, &friend).await;
    let own = store_ledger(&harness, &reader.user.id, &[40, 41]).await;
    let theirs = store_ledger(&harness, &friend.id, &[42]).await;
    let unknown = unknown_id();

    let token = &reader.session.token;
    let all = [
        (reader.user.id.as_str(), 0),
        (friend.id.as_str(), 0),
        (unknown.as_str(), 0),
    ];

    let answer = fetch_ledgers(&harness, token, None, &all).await;
    assert_disabled(&answer, feature, "three targets");

    let answer = fetch_ledgers(&harness, token, None, &[]).await;
    assert_disabled(&answer, feature, "no target");

    let answer = fetch_ledgers(&harness, &friend_session.token, None, &all).await;
    assert_disabled(&answer, feature, "from a session without a device");

    assert_stored(&harness, &own, "after the refusals").await;
    assert_stored(&harness, &theirs, "after the refusals").await;
    assert_no_ledger(&harness, &unknown, "after the refusals").await;
}

// ---------------------------------------------------------------------------
// Bots
// ---------------------------------------------------------------------------

#[test]
fn a_bot_is_refused_on_both_reads() {
    with_ledger(true, true, a_bot_is_refused_on_both_reads_case())
}

/// A bot token beside the session of the bot's owner makes the bot the
/// caller. The single read answers 400 `IsBot` for the bot's own id and for
/// the owner's id, and the batch read answers 400 `IsBot` for the owner's
/// id. The owner's session is bound to a published device and the owner has
/// a ledger. After every answer the owner's stored ledger is as it was and
/// the bot has none.
async fn a_bot_is_refused_on_both_reads_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let bot = Bot::create(&harness.db, TestHarness::rand_string(), &owner.user, None)
        .await
        .expect("`Bot`")
        .0;
    let stored = store_ledger(&harness, &owner.user.id, &[80, 81]).await;
    let as_bot = [("x-bot-token", bot.token.as_str())];

    for (target, case) in [
        (&bot.id, "the single read of the bot's own id"),
        (&owner.user.id, "the single read of the owner's id"),
    ] {
        let answer = get_ledger_with(&harness, &owner.token, &as_bot, target).await;
        assert_refused(&answer, Status::BadRequest, "IsBot", case);
        assert_stored(&harness, &stored, case).await;
        assert_no_ledger(&harness, &bot.id, case).await;
    }

    let case = "the batch read of the owner's id";
    let targets = [owner.user.id.as_str()];
    let answer = fetch_ledgers_with(&harness, &owner.token, &as_bot, &targets).await;
    assert_refused(&answer, Status::BadRequest, "IsBot", case);
    assert_stored(&harness, &stored, case).await;
    assert_no_ledger(&harness, &bot.id, case).await;
}

// ---------------------------------------------------------------------------
// The single read: which session may ask
// ---------------------------------------------------------------------------

#[test]
fn own_ledger_is_read_from_a_session_without_a_device() {
    with_ledger(
        true,
        true,
        own_ledger_is_read_from_a_session_without_a_device_case(),
    )
}

/// The caller's own ledger is answered whole from a session that is bound to
/// no device, the same as from the session of the account's device, and to
/// an account that has no device at all. The stored documents stay as they
/// were.
async fn own_ledger_is_read_from_a_session_without_a_device_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let (_, unbound_token) = unbound_session(&harness, &owner).await;
    let stored = store_ledger(&harness, &owner.user.id, &[60, 61, 62]).await;

    for (token, case) in [
        (&unbound_token, "a session bound to no device"),
        (&owner.token, "the session of the device"),
    ] {
        let answer = get_ledger(&harness, token, &owner.user.id, None).await;
        assert_eq!(answer.0, Status::Ok, "{}: {}", case, answer.1);
        assert_eq!(answer.1, whole_answer(&stored, 1), "{}", case);

        let answer = get_ledger(&harness, token, &owner.user.id, Some(3)).await;
        assert_eq!(answer.0, Status::Ok, "{} from 3: {}", case, answer.1);
        assert_eq!(answer.1, whole_answer(&stored, 3), "{} from 3", case);
    }

    let (_, plain_session, plain_user) = harness.new_user().await;
    let theirs = store_ledger(&harness, &plain_user.id, &[63]).await;
    let answer = get_ledger(&harness, &plain_session.token, &plain_user.id, None).await;
    assert_eq!(answer.0, Status::Ok, "an account with no device: {}", answer.1);
    assert_eq!(answer.1, whole_answer(&theirs, 1), "an account with no device");

    assert_stored(&harness, &stored, "after the reads").await;
    assert_stored(&harness, &theirs, "after the reads").await;
}

#[test]
fn another_users_ledger_needs_a_session_bound_to_a_device() {
    with_ledger(
        true,
        true,
        another_users_ledger_needs_a_session_bound_to_a_device_case(),
    )
}

/// From a session that is bound to no device, and from an account that has
/// no device, a read of another user answers `NotAuthenticated` whoever is
/// named: a friend with a ledger, a user with no connection, an id of no
/// account. The session of the account's device reads the same friend, so
/// the session is the only thing that differs. The stored document stays as
/// it was.
async fn another_users_ledger_needs_a_session_bound_to_a_device_case() {
    let harness = TestHarness::new().await;
    let reader = member(&harness).await;
    let (_, unbound_token) = unbound_session(&harness, &reader).await;
    let (_, plain_session, plain_user) = harness.new_user().await;
    let friend = harness.new_user().await.2;
    let stranger = harness.new_user().await.2;
    let unknown = unknown_id();

    make_friends(&harness, &reader.user, &friend).await;
    make_friends(&harness, &plain_user, &friend).await;
    let stored = store_ledger(&harness, &friend.id, &[70, 71]).await;

    for (token, session) in [
        (&unbound_token, "a session bound to no device"),
        (&plain_session.token, "an account with no device"),
    ] {
        for (target, whose) in [
            (&friend.id, "a friend"),
            (&stranger.id, "no connection"),
            (&unknown, "an id of no account"),
        ] {
            let case = format!("{}, {}", session, whose);
            let answer = get_ledger(&harness, token, target, None).await;
            assert_refused(&answer, Status::Unauthorized, "NotAuthenticated", &case);
            assert_stored(&harness, &stored, &case).await;
        }
    }

    let answer = get_ledger(&harness, &reader.token, &friend.id, None).await;
    assert_eq!(answer.0, Status::Ok, "the session of the device: {}", answer.1);
    assert_eq!(answer.1, whole_answer(&stored, 1), "the session of the device");
    assert_stored(&harness, &stored, "after the read").await;
}

// ---------------------------------------------------------------------------
// Who may read whose ledger, on both routes
// ---------------------------------------------------------------------------

/// One user the reader asks for
struct Row {
    case: &'static str,
    user_id: String,
    /// Whether the reader is given this user's ledger
    readable: bool,
    /// The user's stored ledger, when it has one
    stored: Option<E2EEDeviceLedger>,
}

/// The users `reader` asks for, in an order that mixes the outcomes: its own
/// id, an id of no account, a user with no connection, a friend, a user who
/// only shares a group, a user who only shares a server, and two users who
/// share a group with the reader and are a blocked pair with it, one blocked
/// by the reader and one who blocked the reader.
///
/// Of the four users the reader may read, two have a ledger and two have
/// none; of the four it may not read, two have a ledger and two have none.
async fn who_may_read(harness: &TestHarness, reader: &Member) -> Vec<Row> {
    let stranger = harness.new_user().await.2;
    let friend = harness.new_user().await.2;
    let group_peer = harness.new_user().await.2;
    let server_peer = harness.new_user().await.2;
    let blocked = harness.new_user().await.2;
    let (_, blocker_session, blocker) = harness.new_user().await;

    make_friends(harness, &reader.user, &friend).await;
    for peer in [&group_peer, &blocked, &blocker] {
        make_group(harness, &reader.user, peer).await;
    }
    block(harness, &reader.token, &blocked).await;
    block(harness, &blocker_session.token, &reader.user).await;

    let (server, _) = harness.new_server(&reader.user).await;
    harness.join_server(&server, &reader.user).await;
    harness.join_server(&server, &server_peer).await;

    let own_ledger = store_ledger(harness, &reader.user.id, &[30, 31]).await;
    let stranger_ledger = store_ledger(harness, &stranger.id, &[32]).await;
    let group_ledger = store_ledger(harness, &group_peer.id, &[33, 34, 35]).await;
    let blocked_ledger = store_ledger(harness, &blocked.id, &[36, 37]).await;

    vec![
        Row {
            case: "a user with no connection, who has a ledger",
            user_id: stranger.id,
            readable: false,
            stored: Some(stranger_ledger),
        },
        Row {
            case: "the reader's own id",
            user_id: reader.user.id.clone(),
            readable: true,
            stored: Some(own_ledger),
        },
        Row {
            case: "an id of no account",
            user_id: unknown_id(),
            readable: false,
            stored: None,
        },
        Row {
            case: "a friend, who has no ledger",
            user_id: friend.id,
            readable: true,
            stored: None,
        },
        Row {
            case: "a group member the reader blocked, who has a ledger",
            user_id: blocked.id,
            readable: false,
            stored: Some(blocked_ledger),
        },
        Row {
            case: "a group member who is not a friend, who has a ledger",
            user_id: group_peer.id,
            readable: true,
            stored: Some(group_ledger),
        },
        Row {
            case: "a member of a shared server, who has no ledger",
            user_id: server_peer.id,
            readable: true,
            stored: None,
        },
        Row {
            case: "a group member who blocked the reader, who has no ledger",
            user_id: blocker.id,
            readable: false,
            stored: None,
        },
    ]
}

#[test]
fn the_single_read_and_the_batch_read_agree_on_who_may_read() {
    with_ledger(
        true,
        true,
        the_single_read_and_the_batch_read_agree_on_who_may_read_case(),
    )
}

/// For every user of `who_may_read`, asked by a session bound to a device:
///
/// - The single read answers 200 for the four users the reader may read:
///   the stored ledger, or `root: null` for the two without one. It answers
///   404 `NotFound` for the other four, and those four answers have the same
///   status and the same body, byte for byte: an id of no account, a user
///   who has a ledger and one who has none look alike.
/// - The batch read without a channel answers 200 with one result per
///   target in the order asked, and each result says what the single read
///   said: `Ledger` with the same fields, `NoLedger`, or `NotFound`.
/// - Read from statement 2, both routes still give the same statements.
/// - A batch that names only the reader's own id is answered.
///
/// No stored document changes and none is created.
async fn the_single_read_and_the_batch_read_agree_on_who_may_read_case() {
    let harness = TestHarness::new().await;
    let reader = member(&harness).await;
    let rows = who_may_read(&harness, &reader).await;

    let mut refused: Vec<(Status, String)> = Vec::new();
    let mut expected: Vec<Value> = Vec::new();
    for row in &rows {
        let path = format!("/e2ee/device_ledger/{}", row.user_id);
        let answer = get_path(&harness, &reader.token, &path).await;
        let body = answer.json();

        let result = match (row.readable, &row.stored) {
            (true, Some(stored)) => {
                assert_eq!(answer.status, Status::Ok, "{}: {}", row.case, answer.text);
                assert_eq!(body, whole_answer(stored, 1), "{}", row.case);
                ledger_result(&body)
            }
            (true, None) => {
                assert_eq!(answer.status, Status::Ok, "{}: {}", row.case, answer.text);
                assert_eq!(body, no_ledger_answer(&row.user_id), "{}", row.case);
                json!({ "type": "NoLedger", "user_id": row.user_id })
            }
            (false, _) => {
                assert_eq!(
                    answer.status,
                    Status::NotFound,
                    "{}: {}",
                    row.case,
                    answer.text
                );
                assert_eq!(error_type(&body), "NotFound", "{}: {}", row.case, answer.text);
                refused.push((answer.status, answer.text.clone()));
                json!({ "type": "NotFound", "user_id": row.user_id })
            }
        };
        expected.push(result);
    }

    assert_eq!(refused.len(), 4, "four users the reader may not read");
    for (index, answer) in refused.iter().enumerate() {
        assert_eq!(answer, &refused[0], "refusal {} differs from the first", index);
    }
    for kind in ["Ledger", "NoLedger"] {
        let seen = expected.iter().filter(|result| result["type"] == kind).count();
        assert_eq!(seen, 2, "two results of the type {}", kind);
    }

    // The batch read, every user in one request
    let targets: Vec<(&str, u32)> = rows.iter().map(|row| (row.user_id.as_str(), 0)).collect();
    let batch = fetch_ledgers(&harness, &reader.token, None, &targets).await;
    assert_eq!(batch.0, Status::Ok, "{}", batch.1);
    let results = batch.1["results"].as_array().expect("the results");
    assert_eq!(results.len(), rows.len(), "one result per target");
    for ((row, result), wanted) in rows.iter().zip(results).zip(&expected) {
        assert_eq!(result["user_id"], row.user_id, "{}: in the order asked", row.case);
        assert_eq!(result, wanted, "{}", row.case);
    }
    assert_eq!(batch.1, json!({ "results": expected }), "only the results");

    // Both routes from statement 2, for the two users whose ledger is given
    let mut later_targets: Vec<(&str, u32)> = Vec::new();
    let mut later_expected: Vec<Value> = Vec::new();
    for row in &rows {
        if let (true, Some(stored)) = (row.readable, &row.stored) {
            let single = get_ledger(&harness, &reader.token, &row.user_id, Some(2)).await;
            assert_eq!(single.0, Status::Ok, "{} from 2: {}", row.case, single.1);
            assert_eq!(single.1, whole_answer(stored, 2), "{} from 2", row.case);
            later_targets.push((row.user_id.as_str(), 2));
            later_expected.push(ledger_result(&single.1));
        }
    }
    assert_eq!(later_targets.len(), 2, "two ledgers are given");
    let batch = fetch_ledgers(&harness, &reader.token, None, &later_targets).await;
    assert_eq!(batch.0, Status::Ok, "from 2: {}", batch.1);
    assert_eq!(batch.1, json!({ "results": later_expected }), "from 2");

    // Only the reader's own id
    let own = [(reader.user.id.as_str(), 0)];
    let batch = fetch_ledgers(&harness, &reader.token, None, &own).await;
    assert_eq!(batch.0, Status::Ok, "own id alone: {}", batch.1);
    let own_result: Vec<&Value> = expected
        .iter()
        .filter(|result| result["user_id"] == reader.user.id)
        .collect();
    assert_eq!(batch.1, json!({ "results": own_result }), "own id alone");

    for row in &rows {
        match &row.stored {
            Some(stored) => assert_stored(&harness, stored, row.case).await,
            None => assert_no_ledger(&harness, &row.user_id, row.case).await,
        }
    }
}

// ---------------------------------------------------------------------------
// The single read: paging
// ---------------------------------------------------------------------------

/// Reads `stored` from statement 1 with the single read, asking again from
/// the last received `seq` plus 1 for as long as the answer says `more`.
/// Returns how many statements each answer held.
///
/// Every answer must be 200 with the stored root, seq and head hash, hold at
/// least one statement, and hold the statements that follow the start in
/// order. Its statement bodies must fit `MAX_LEDGER_GET_BYTES`, unless the
/// answer is a single statement (the first one sent is never held back for
/// its size). `more` must be true exactly when the last statement sent is
/// not the newest stored one, and then the next stored statement must not
/// have fitted in what was left. All answers together must be the stored
/// statements, in order, with the stored body and signature.
async fn read_in_pages(
    harness: &TestHarness,
    token: &str,
    stored: &E2EEDeviceLedger,
) -> Vec<usize> {
    let mut rebuilt: Vec<Value> = Vec::new();
    let mut pages: Vec<usize> = Vec::new();
    let mut from = 1u32;

    loop {
        assert!(
            pages.len() < stored.statements.len(),
            "more answers than stored statements"
        );

        let (status, body) = get_ledger(harness, token, &stored.id, Some(from)).await;
        assert_eq!(status, Status::Ok, "from {}", from);
        assert_eq!(body["user_id"], stored.id, "from {}: user_id", from);
        assert_eq!(body["root"], stored.root, "from {}: root", from);
        assert_eq!(body["seq"], stored.seq, "from {}: seq", from);
        assert_eq!(body["hash"], stored.head_hash, "from {}: hash", from);

        let statements = body["statements"].as_array().expect("the statements");
        assert!(!statements.is_empty(), "from {}: at least one statement", from);

        let mut bytes = 0usize;
        for (statement, seq) in statements.iter().zip(from..) {
            assert_eq!(statement["seq"], seq, "from {}: seqs count up", from);
            bytes += statement["body"].as_str().expect("a body").len();
        }
        assert!(
            bytes <= MAX_LEDGER_GET_BYTES || statements.len() == 1,
            "from {}: {} statements of {} bytes are above the budget",
            from,
            statements.len(),
            bytes
        );

        let sent = u32::try_from(statements.len()).expect("a count");
        let last = from + sent - 1;
        let more = body["more"].as_bool().expect("more");
        assert_eq!(more, last < stored.seq, "from {}: more", from);
        if more {
            // Statement `last + 1` sits at index `last`
            let next = &stored.statements[usize::try_from(last).expect("an index")];
            assert!(
                bytes + next.body.len() > MAX_LEDGER_GET_BYTES,
                "from {}: statement {} of {} bytes fitted after {} bytes",
                from,
                next.seq,
                next.body.len(),
                bytes
            );
        }

        rebuilt.extend(statements.iter().cloned());
        pages.push(statements.len());
        if !more {
            break;
        }
        from = last + 1;
    }

    let wanted: Vec<Value> = stored.statements.iter().map(statement_json).collect();
    assert_eq!(rebuilt.len(), wanted.len(), "every stored statement was sent");
    for (sent, stored) in rebuilt.iter().zip(&wanted) {
        assert_eq!(sent, stored, "statement {} as stored", stored["seq"]);
    }

    pages
}

#[test]
fn the_single_read_pages_within_its_byte_budget() {
    with_ledger(
        true,
        true,
        the_single_read_pages_within_its_byte_budget_case(),
    )
}

/// A ledger whose bodies come to more than `MAX_LEDGER_GET_BYTES`, with
/// more small statements at its start than one stored range holds, read by
/// following `more` (the rules are those of `read_in_pages`): the first
/// answer holds more statements than one range and stays within the budget,
/// and the answers together are the stored ledger.
///
/// A start that is absent, 0 or 1 gives one and the same answer. A start
/// past the newest statement gives no statements and `more: false`, with
/// the stored root, seq and head hash. A start at the newest statement gives
/// that statement alone. The stored document stays as it was.
async fn the_single_read_pages_within_its_byte_budget_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;

    let small = 64usize;
    let large = MAX_LEDGER_GET_BYTES / 16;
    let range = usize::try_from(MAX_LEDGER_RANGE).expect("a count");
    let mut sizes = vec![small; range + 8];
    sizes.extend(vec![large; 20]);
    sizes.extend(vec![small; 3]);
    assert!(
        sizes.iter().sum::<usize>() > MAX_LEDGER_GET_BYTES,
        "the ledger is larger than one answer"
    );
    let stored = store_ledger(&harness, &owner.user.id, &sizes).await;

    let pages = read_in_pages(&harness, &owner.token, &stored).await;
    assert!(pages.len() >= 2, "more than one answer: {:?}", pages);
    assert!(
        pages[0] > range,
        "the first answer holds more than one stored range: {:?}",
        pages
    );

    let absent = get_ledger(&harness, &owner.token, &stored.id, None).await;
    assert_eq!(absent.0, Status::Ok, "no start");
    assert_eq!(absent.1["more"], true, "the answer with no start is not the whole ledger");
    assert_eq!(
        absent.1["statements"].as_array().map(Vec::len),
        Some(pages[0]),
        "no start reads from statement 1"
    );
    for from in [0, 1] {
        let answer = get_ledger(&harness, &owner.token, &stored.id, Some(from)).await;
        assert!(answer == absent, "a start of {} differs from no start", from);
    }

    let past = json!({
        "user_id": stored.id,
        "root": stored.root,
        "seq": stored.seq,
        "hash": stored.head_hash,
        "statements": [],
        "more": false,
    });
    for from in [stored.seq + 1, stored.seq + 2, u32::MAX] {
        let answer = get_ledger(&harness, &owner.token, &stored.id, Some(from)).await;
        assert_eq!(answer.0, Status::Ok, "a start of {}", from);
        assert_eq!(answer.1, past, "a start of {}", from);
    }

    let newest = stored.statements.last().expect("a newest statement");
    let answer = get_ledger(&harness, &owner.token, &stored.id, Some(stored.seq)).await;
    assert_eq!(answer.0, Status::Ok, "a start at the newest statement");
    assert_eq!(
        answer.1["statements"],
        json!([statement_json(newest)]),
        "a start at the newest statement"
    );
    assert_eq!(answer.1["more"], false, "a start at the newest statement");

    assert_stored(&harness, &stored, "after the reads").await;
}

#[test]
fn a_statement_larger_than_the_budget_is_sent_alone() {
    with_ledger(
        true,
        true,
        a_statement_larger_than_the_budget_is_sent_alone_case(),
    )
}

/// Five stored statements: a small one, one that is a byte larger than
/// `MAX_LEDGER_GET_BYTES`, two that fill the budget exactly together, and a
/// small one. Read by following `more`, the answers hold 1, 1, 2 and 1
/// statements:
///
/// - the large statement is not sent after the small one, which leaves less
///   than its size;
/// - asked for as the first statement it is sent, alone, though it is above
///   the budget;
/// - the two that fill the budget exactly share an answer, and the small one
///   after them waits for the next.
///
/// The stored document stays as it was.
async fn a_statement_larger_than_the_budget_is_sent_alone_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;

    let half = MAX_LEDGER_GET_BYTES / 2;
    assert_eq!(half + half, MAX_LEDGER_GET_BYTES, "two halves fill the budget");
    let sizes = [10, MAX_LEDGER_GET_BYTES + 1, half, half, 10];
    let stored = store_ledger(&harness, &owner.user.id, &sizes).await;

    let pages = read_in_pages(&harness, &owner.token, &stored).await;
    assert_eq!(pages, [1, 1, 2, 1], "statements per answer");

    assert_stored(&harness, &stored, "after the reads").await;
}

#[test]
fn a_ledger_that_lacks_a_counted_statement_is_a_server_error_in_both_reads() {
    with_ledger(
        true,
        true,
        a_ledger_that_lacks_a_counted_statement_is_a_server_error_in_both_reads_case(),
    )
}

/// Documents whose `seq` counts more statements than their list holds, put
/// straight into the store: a `seq` of 2 over an empty list, and a `seq` of
/// 3 over the first two statements. The owner's single read is
/// `InternalError` (500), and so is the whole batch read that names the
/// ledger, although the other ledger it names is sound. Neither read changes
/// the document. The complete ledger is given by both.
async fn a_ledger_that_lacks_a_counted_statement_is_a_server_error_in_both_reads_case() {
    let harness = TestHarness::new().await;
    let reader = member(&harness).await;
    let friend = harness.new_user().await.2;
    make_friends(&harness, &reader.user, &friend).await;
    let user_id = reader.user.id.as_str();
    let complete = store_ledger(&harness, user_id, &[20, 21, 22]).await;
    let sound = store_ledger(&harness, &friend.id, &[20]).await;
    let targets = [(friend.id.as_str(), 1u32), (user_id, 1u32)];

    let mut empty = complete.clone();
    empty.seq = 2;
    empty.statements.clear();
    let mut short = complete.clone();
    short.statements.truncate(2);
    assert_eq!((short.seq, short.statements.len()), (3, 2));

    for (document, case) in [(empty, "an empty list"), (short, "a short list")] {
        replace_ledger(&harness, &document).await;
        assert_stored(&harness, &document, case).await;

        let answer = get_ledger(&harness, &reader.token, user_id, None).await;
        assert_refused(&answer, Status::InternalServerError, "InternalError", case);
        let answer = fetch_ledgers(&harness, &reader.token, None, &targets).await;
        assert_refused(&answer, Status::InternalServerError, "InternalError", case);
        assert_stored(&harness, &document, case).await;
    }

    replace_ledger(&harness, &complete).await;
    let (status, own) = get_ledger(&harness, &reader.token, user_id, None).await;
    assert_eq!(status, Status::Ok, "the complete ledger: {own}");
    assert_eq!(own, whole_answer(&complete, 1), "the complete ledger");
    let (status, body) = fetch_ledgers(&harness, &reader.token, None, &targets).await;
    assert_eq!(status, Status::Ok, "the complete ledger: {body}");
    let results = [ledger_result(&whole_answer(&sound, 1)), ledger_result(&own)];
    assert_eq!(body, json!({ "results": results }), "the complete ledger");
}

#[test]
fn a_start_that_is_not_a_number_reads_from_statement_1() {
    with_ledger(
        true,
        true,
        a_start_that_is_not_a_number_reads_from_statement_1_case(),
    )
}

/// A `from` that does not parse as an unsigned 32-bit number (text, a
/// negative number, a number one above the largest, a fraction) is answered
/// like an absent `from`: the same status and the same body, byte for byte,
/// which is the ledger from statement 1. A `from` of 3 on the same ledger
/// answers something else, so the query is read. The stored document stays
/// as it was.
async fn a_start_that_is_not_a_number_reads_from_statement_1_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let stored = store_ledger(&harness, &owner.user.id, &[20, 21, 22]).await;
    let path = format!("/e2ee/device_ledger/{}", owner.user.id);

    let absent = get_path(&harness, &owner.token, &path).await;
    assert_eq!(absent.status, Status::Ok, "{}", absent.text);
    assert_eq!(absent.json(), whole_answer(&stored, 1), "no start");

    let third = get_path(&harness, &owner.token, &format!("{}?from=3", path)).await;
    assert_eq!(third.status, Status::Ok, "{}", third.text);
    assert_eq!(third.json(), whole_answer(&stored, 3), "a start of 3");
    assert_ne!(third.text, absent.text, "a start of 3 is another answer");

    for from in ["abc", "-1", "4294967296", "1.5"] {
        let answer = get_path(&harness, &owner.token, &format!("{}?from={}", path, from)).await;
        assert_eq!(answer.status, absent.status, "from={}: {}", from, answer.text);
        assert_eq!(answer.text, absent.text, "from={}", from);
    }

    assert_stored(&harness, &stored, "after the reads").await;
}

#[test]
fn a_user_without_a_ledger_answers_null_root_and_hash() {
    with_ledger(
        true,
        true,
        a_user_without_a_ledger_answers_null_root_and_hash_case(),
    )
}

/// For a user who has no ledger (the caller itself, and a friend) the single
/// read answers 200 with `root` and `hash` present in the JSON with the
/// value null, `seq` 0, no statements and `more: false`, whatever start is
/// asked for. The read creates no document.
async fn a_user_without_a_ledger_answers_null_root_and_hash_case() {
    let harness = TestHarness::new().await;
    let reader = member(&harness).await;
    let friend = harness.new_user().await.2;
    make_friends(&harness, &reader.user, &friend).await;

    for (target, from, case) in [
        (&reader.user.id, None, "own id"),
        (&reader.user.id, Some(0), "own id from 0"),
        (&reader.user.id, Some(7), "own id from 7"),
        (&friend.id, None, "a friend"),
        (&friend.id, Some(1), "a friend from 1"),
        (&friend.id, Some(u32::MAX), "a friend from the largest start"),
    ] {
        let answer = get_ledger(&harness, &reader.token, target, from).await;
        assert_eq!(answer.0, Status::Ok, "{}: {}", case, answer.1);
        assert_eq!(answer.1.get("root"), Some(&Value::Null), "{}: root", case);
        assert_eq!(answer.1.get("hash"), Some(&Value::Null), "{}: hash", case);
        assert_eq!(answer.1.get("seq"), Some(&json!(0)), "{}: seq", case);
        assert_eq!(answer.1, no_ledger_answer(target), "{}", case);
    }

    assert_no_ledger(&harness, &reader.user.id, "after the reads").await;
    assert_no_ledger(&harness, &friend.id, "after the reads").await;
}

// ---------------------------------------------------------------------------
// The batch read: session and targets
// ---------------------------------------------------------------------------

#[test]
fn the_batch_read_checks_its_session_and_its_targets() {
    with_ledger(
        true,
        true,
        the_batch_read_checks_its_session_and_its_targets_case(),
    )
}

/// The batch read answers `NotAuthenticated` from a session bound to no
/// device and to an account with no device, for a request (the caller's own
/// id) that the session of the device is answered.
///
/// From that session it answers `InvalidOperation` for no target, for one
/// target more than `MAX_LEDGER_TARGETS_PAIR` without a channel, for one
/// more than `MAX_LEDGER_TARGETS` for a channel, and for a user named twice.
/// It answers 200 with one `NotFound` per target, in order, for exactly
/// `MAX_LEDGER_TARGETS_PAIR` ids of no account without a channel, and for
/// one more than that and for exactly `MAX_LEDGER_TARGETS` when the request
/// is made for a group the caller is in. The caller's stored ledger stays as
/// it was after every refusal.
async fn the_batch_read_checks_its_session_and_its_targets_case() {
    let harness = TestHarness::new().await;
    let reader = member(&harness).await;
    let (_, unbound_token) = unbound_session(&harness, &reader).await;
    let (_, plain_session, plain_user) = harness.new_user().await;
    let peer = harness.new_user().await.2;
    let group = make_group(&harness, &reader.user, &peer).await;
    let stored = store_ledger(&harness, &reader.user.id, &[20, 21]).await;

    // The session
    let own = [(reader.user.id.as_str(), 0)];
    let answer = fetch_ledgers(&harness, &unbound_token, None, &own).await;
    let case = "a session bound to no device";
    assert_refused(&answer, Status::Unauthorized, "NotAuthenticated", case);
    assert_stored(&harness, &stored, case).await;

    let plain_own = [(plain_user.id.as_str(), 0)];
    let answer = fetch_ledgers(&harness, &plain_session.token, None, &plain_own).await;
    let case = "an account with no device";
    assert_refused(&answer, Status::Unauthorized, "NotAuthenticated", case);

    let answer = fetch_ledgers(&harness, &reader.token, None, &own).await;
    assert_eq!(answer.0, Status::Ok, "the session of the device: {}", answer.1);
    assert_eq!(
        answer.1,
        json!({ "results": [ledger_result(&whole_answer(&stored, 1))] }),
        "the session of the device"
    );

    // The targets
    let pair = MAX_LEDGER_TARGETS_PAIR;
    let most = MAX_LEDGER_TARGETS;
    assert!(pair < most, "the limit without a channel is the lower one");
    let ids: Vec<String> = (0..most + 1).map(|_| unknown_id()).collect();
    let targets: Vec<(&str, u32)> = ids.iter().map(|id| (id.as_str(), 0)).collect();
    let twice = [targets[0], targets[1], targets[0]];
    let channel = Some(group.as_str());

    for (channel_id, named, case) in [
        (None, &targets[..0], "no target"),
        (channel, &targets[..0], "no target, for a channel"),
        (None, &targets[..pair + 1], "one above the limit without a channel"),
        (channel, &targets[..most + 1], "one above the limit for a channel"),
        (None, &twice[..], "a user named twice"),
        (channel, &twice[..], "a user named twice, for a channel"),
    ] {
        let answer = fetch_ledgers(&harness, &reader.token, channel_id, named).await;
        assert_refused(&answer, Status::BadRequest, "InvalidOperation", case);
        assert_stored(&harness, &stored, case).await;
    }

    for (channel_id, count, case) in [
        (None, pair, "the limit without a channel"),
        (channel, pair + 1, "above the limit without a channel, for a channel"),
        (channel, most, "the limit for a channel"),
    ] {
        let named = &targets[..count];
        let answer = fetch_ledgers(&harness, &reader.token, channel_id, named).await;
        assert_eq!(answer.0, Status::Ok, "{}: {}", case, answer.1);

        let wanted: Vec<Value> = named
            .iter()
            .map(|(id, _)| json!({ "type": "NotFound", "user_id": id }))
            .collect();
        assert_eq!(wanted.len(), count, "{}", case);
        assert_eq!(answer.1, json!({ "results": wanted }), "{}", case);
    }

    assert_stored(&harness, &stored, "after the requests").await;
}

// ---------------------------------------------------------------------------
// The reads write nothing
// ---------------------------------------------------------------------------

/// What a read must leave as it was
#[derive(Debug, PartialEq)]
struct Kept {
    /// One-time keys left, per device
    one_time_keys: Vec<u64>,
    /// The whole ledger document, per user
    ledgers: Vec<Option<E2EEDeviceLedger>>,
    /// The stored tickets
    tickets: Vec<MFATicket>,
}

/// Reads the one-time key count of every `(user id, device id)`, the ledger
/// document of every user and every ticket by its token. A ticket that was
/// used up is no longer stored, which fails here.
async fn kept(
    harness: &TestHarness,
    devices: &[(&str, &str)],
    users: &[&str],
    tickets: &[&str],
) -> Kept {
    let mut seen = Kept {
        one_time_keys: Vec::new(),
        ledgers: Vec::new(),
        tickets: Vec::new(),
    };

    for (user_id, device_id) in devices {
        let count = harness
            .db
            .count_e2ee_one_time_keys(user_id, device_id)
            .await
            .expect("the key count");
        seen.one_time_keys.push(count);
    }
    for user_id in users {
        seen.ledgers.push(stored_ledger(harness, user_id).await);
    }
    for token in tickets {
        let ticket = harness
            .db
            .fetch_ticket_by_token(token)
            .await
            .expect("a ticket that was not used up");
        seen.tickets.push(ticket);
    }

    seen
}

#[test]
fn the_reads_use_up_no_key_and_no_ticket_and_write_no_ledger() {
    with_ledger(
        true,
        true,
        the_reads_use_up_no_key_and_no_ticket_and_write_no_ledger_case(),
    )
}

/// A reader and a friend, each with a published device; the friend's device
/// holds three one-time keys and the friend has a ledger, the reader has
/// none. Each account holds a validated ticket that was not used.
///
/// The single read (the friend's ledger from statement 1 and from 2, the
/// reader's own, an id of no account, and the friend reading the reader)
/// and the batch read (all three ids in one request) are each answered as
/// expected. Both reads are then sent once more with the reader's ticket in
/// the `X-MFA-Ticket` header and are answered as without it, and the ticket
/// is still stored. After all of them everything is as before: the one-time
/// key count of both devices, the friend's ledger document, the absence of
/// a ledger for the reader, and both tickets.
///
/// The key fetch for the same pair then takes the friend's count from three
/// to two, so a read that used up a key would have shown in the count.
async fn the_reads_use_up_no_key_and_no_ticket_and_write_no_ledger_case() {
    let harness = TestHarness::new().await;
    let reader = member(&harness).await;
    let (friend_account, friend_session, friend) = harness.new_user().await;
    let friend_device =
        publish_device(&harness, &friend_account.id, &friend_session.token, 3).await;
    make_friends(&harness, &reader.user, &friend).await;
    let stored = store_ledger(&harness, &friend.id, &[50, 51, 52]).await;
    let unknown = unknown_id();

    let reader_ticket = mfa_ticket(&harness, &reader.user.id).await;
    let friend_ticket = mfa_ticket(&harness, &friend_account.id).await;

    let devices = [
        (friend.id.as_str(), friend_device.device_id.as_str()),
        (reader.user.id.as_str(), reader.device.device_id.as_str()),
    ];
    let users = [friend.id.as_str(), reader.user.id.as_str(), unknown.as_str()];
    let tickets = [reader_ticket.as_str(), friend_ticket.as_str()];

    let before = kept(&harness, &devices, &users, &tickets).await;
    assert_eq!(before.one_time_keys[0], 3, "the friend's device holds three keys");
    assert_eq!(before.ledgers[0].as_ref(), Some(&stored), "the friend's ledger");
    assert_eq!(before.ledgers[1], None, "the reader has no ledger");

    // The single read
    for from in [1, 2] {
        let answer = get_ledger(&harness, &reader.token, &friend.id, Some(from)).await;
        assert_eq!(answer.0, Status::Ok, "the friend from {}: {}", from, answer.1);
        assert_eq!(answer.1, whole_answer(&stored, from), "the friend from {}", from);
    }
    let answer = get_ledger(&harness, &reader.token, &reader.user.id, None).await;
    assert_eq!(answer.0, Status::Ok, "own id: {}", answer.1);
    assert_eq!(answer.1, no_ledger_answer(&reader.user.id), "own id");
    let answer = get_ledger(&harness, &reader.token, &unknown, None).await;
    assert_refused(&answer, Status::NotFound, "NotFound", "an id of no account");
    let answer = get_ledger(&harness, &friend_session.token, &reader.user.id, None).await;
    assert_eq!(answer.0, Status::Ok, "the friend reads the reader: {}", answer.1);
    assert_eq!(
        answer.1,
        no_ledger_answer(&reader.user.id),
        "the friend reads the reader"
    );

    // The batch read
    let all = [
        (friend.id.as_str(), 0),
        (reader.user.id.as_str(), 0),
        (unknown.as_str(), 0),
    ];
    let answer = fetch_ledgers(&harness, &reader.token, None, &all).await;
    assert_eq!(answer.0, Status::Ok, "the batch read: {}", answer.1);
    assert_eq!(
        answer.1,
        json!({ "results": [
            ledger_result(&whole_answer(&stored, 1)),
            { "type": "NoLedger", "user_id": reader.user.id },
            { "type": "NotFound", "user_id": unknown },
        ] }),
        "the batch read"
    );

    // Both reads once more, each with the reader's ticket in the ticket
    // header
    let without_ticket = answer;
    let with_ticket = [("X-MFA-Ticket", reader_ticket.as_str())];
    let answer = get_ledger_with(&harness, &reader.token, &with_ticket, &friend.id).await;
    assert_eq!(answer.0, Status::Ok, "the single read with a ticket: {}", answer.1);
    assert_eq!(answer.1, whole_answer(&stored, 1), "the single read with a ticket");
    let answer = fetch_ledgers_with(&harness, &reader.token, &with_ticket, &users).await;
    assert_eq!(answer, without_ticket, "the batch read with a ticket");
    let named = harness.db.fetch_ticket_by_token(&reader_ticket).await;
    assert!(named.is_ok(), "the ticket in the header is no longer stored: {:?}", named);

    let after = kept(&harness, &devices, &users, &tickets).await;
    assert_eq!(after, before, "the reads changed something");

    let path = format!("/e2ee/keys/{}", friend.id);
    let fetched = get_path(&harness, &reader.token, &path).await;
    assert_eq!(fetched.status, Status::Ok, "the key fetch: {}", fetched.text);
    let left = harness
        .db
        .count_e2ee_one_time_keys(&friend.id, &friend_device.device_id)
        .await
        .expect("the key count");
    assert_eq!(left, 2, "the key fetch uses up one key");
}

// ---------------------------------------------------------------------------
// The batch read: an error of the channel read
// ---------------------------------------------------------------------------

/// `or_no_channel`, which the batch read passes both of its channel reads
/// through: a value is returned as it is; a read that ended in `NotFound`
/// answers `NotFound`; a read that ended in `InternalError`, or in a
/// `DatabaseError`, comes back with the same type, the same fields and the
/// same location, so neither becomes `NotFound`.
#[test]
fn the_channel_read_keeps_errors_other_than_not_found() {
    match or_no_channel(Ok(7u32)) {
        Ok(value) => assert_eq!(value, 7, "a value"),
        Err(error) => panic!("a value came back as {:?}", error),
    }

    let answer = or_no_channel::<u32>(Err(create_error!(NotFound)));
    assert!(
        matches!(
            &answer,
            Err(Error {
                error_type: ErrorType::NotFound,
                ..
            })
        ),
        "a read that ended in NotFound came back as {:?}",
        answer
    );

    let internal = create_error!(InternalError);
    match or_no_channel::<u32>(Err(internal.clone())) {
        Err(Error {
            error_type: ErrorType::InternalError,
            location,
        }) => assert_eq!(location, internal.location, "InternalError: the location"),
        other => panic!("InternalError came back as {:?}", other),
    }

    // What the MongoDB driver answers for a failed query
    let database = create_error!(DatabaseError {
        operation: "find_one".to_string(),
        collection: "channels".to_string(),
    });
    match or_no_channel::<u32>(Err(database.clone())) {
        Err(Error {
            error_type: ErrorType::DatabaseError {
                operation,
                collection,
            },
            location,
        }) => {
            assert_eq!(operation, "find_one", "DatabaseError: the operation");
            assert_eq!(collection, "channels", "DatabaseError: the collection");
            assert_eq!(location, database.location, "DatabaseError: the location");
        }
        other => panic!("DatabaseError came back as {:?}", other),
    }
}

// ---------------------------------------------------------------------------
// Rate limit buckets and the OpenAPI document
// ---------------------------------------------------------------------------

#[test]
fn each_ledger_route_answers_with_its_own_rate_limit_bucket() {
    with_ledger(
        true,
        true,
        each_ledger_route_answers_with_its_own_rate_limit_bucket_case(),
    )
}

/// On the router the service runs, each of the three ledger routes is
/// answered by its own handler (the write refuses an empty statement as
/// `InvalidOperation`, the two reads answer the caller's ledger) and the
/// answer carries the bucket of that route in `X-RateLimit-Bucket`, keyed
/// by the caller's session: `e2ee_device_ledger_put`,
/// `e2ee_device_ledger_get` and `e2ee_device_ledgers_fetch`, with the limits
/// 10, 120 and 20 in `X-RateLimit-Limit`. The backup status route beside
/// them carries the shared `e2ee` bucket, and the four keys differ. The
/// stored document stays as it was.
async fn each_ledger_route_answers_with_its_own_rate_limit_bucket_case() {
    let harness = TestHarness::new().await;
    let reader = member(&harness).await;
    let stored = store_ledger(&harness, &reader.user.id, &[20, 21]).await;
    let token = &reader.token;

    let empty = json!({ "body": "", "signature": "" });
    let put = put_json(&harness, token, "/e2ee/device_ledger", &empty).await;
    assert_eq!(put.status, Status::BadRequest, "the write: {}", put.text);
    assert_eq!(
        error_type(&put.json()),
        "InvalidOperation",
        "the write: {}",
        put.text
    );

    let path = format!("/e2ee/device_ledger/{}", reader.user.id);
    let get = get_path(&harness, token, &path).await;
    assert_eq!(get.status, Status::Ok, "the single read: {}", get.text);
    assert_eq!(get.json(), whole_answer(&stored, 1), "the single read");

    let wanted = json!({ "targets": [{ "user_id": reader.user.id }] });
    let post = post_json(&harness, token, "/e2ee/device_ledgers/fetch", &wanted).await;
    assert_eq!(post.status, Status::Ok, "the batch read: {}", post.text);
    assert_eq!(
        post.json(),
        json!({ "results": [ledger_result(&whole_answer(&stored, 1))] }),
        "the batch read"
    );

    let shared = get_path(&harness, token, "/e2ee/backup/status").await;

    let session_id = reader.session.id.as_str();
    for (answer, name, limit, case) in [
        (&put, "e2ee_device_ledger_put", "10", "the write"),
        (&get, "e2ee_device_ledger_get", "120", "the single read"),
        (&post, "e2ee_device_ledgers_fetch", "20", "the batch read"),
    ] {
        assert_eq!(
            answer.bucket,
            Some(bucket_key(session_id, name)),
            "{}: the bucket {}",
            case,
            name
        );
        assert_eq!(answer.limit.as_deref(), Some(limit), "{}: the limit", case);
    }
    assert_eq!(
        shared.bucket,
        Some(bucket_key(session_id, "e2ee")),
        "the backup status route: the shared bucket"
    );

    let keys = [&put.bucket, &get.bucket, &post.bucket, &shared.bucket];
    for (index, key) in keys.iter().enumerate() {
        assert!(
            !keys[..index].contains(key),
            "answer {} shares its bucket with an earlier one: {:?}",
            index,
            keys
        );
    }

    assert_stored(&harness, &stored, "after the requests").await;
}

/// The OpenAPI document of the `/e2ee` routes has the three ledger
/// operations under their paths and methods, each tagged `E2EE` and each
/// with a mounted handler of the route's name. The write and the batch read
/// describe a request body; the single read has none.
#[test]
fn the_ledger_routes_are_in_the_openapi_document() {
    let (routes, spec) = super::routes();
    let paths: Vec<&String> = spec.paths.keys().collect();

    for (method, path, handler, has_body) in [
        ("put", "/device_ledger", "put_device_ledger", true),
        ("get", "/device_ledger/{target}", "fetch_device_ledger", false),
        ("post", "/device_ledgers/fetch", "fetch_device_ledgers", true),
    ] {
        let item = spec
            .paths
            .get(path)
            .unwrap_or_else(|| panic!("{} is not in the document; paths: {:?}", path, paths));
        let operation = match method {
            "put" => item.put.as_ref(),
            "get" => item.get.as_ref(),
            _ => item.post.as_ref(),
        }
        .unwrap_or_else(|| panic!("{} has no {} operation", path, method));

        assert!(
            operation.tags.iter().any(|tag| tag == "E2EE"),
            "{} {} is not tagged E2EE: {:?}",
            method,
            path,
            operation.tags
        );
        assert_eq!(
            operation.request_body.is_some(),
            has_body,
            "{} {}: a request body",
            method,
            path
        );
        assert!(
            routes
                .iter()
                .any(|route| route.name.as_deref() == Some(handler)),
            "the handler {} is not mounted",
            handler
        );
    }
}
