//! Route tests for `POST /e2ee/device_ledgers/fetch` when the request names
//! a channel: whose ledgers a direct message, a group, a channel with seats
//! and every other kind of channel give, how the byte budget of one answer
//! is shared by the targets, and what a stored ledger with wrongly numbered
//! statements answers.
//!
//! Every ledger here is filler put straight into the store: the read routes
//! serve stored bytes and never parse them. Each test sets both switches on.

use iso8601_timestamp::Timestamp;
use revolt_database::{
    device_ledger::statement_hash, Channel, ChannelSeat, Database, E2EEDeviceLedger,
    E2EEDeviceLedgerStatement, PartialChannel, PartialServer, PartialUser, RelationshipStatus,
    SeatList, SeatReleaseCause, User, LEDGER_SIGNATURE_LEN, MAX_LEDGER_ANSWER_BYTES,
};
use revolt_models::v0;
use revolt_permissions::{ChannelPermission, OverrideField};
use rocket::http::{Header, Status};
use serde_json::{json, Value};
use ulid::Ulid;

use super::device_ledger_test_support::{
    error_type, fetch_ledgers, member, store_filler_ledger, stored_ledger, with_ledger,
};
use crate::util::test::TestHarness;

/// Body bytes of each statement in the tests of the answer budget
const STATEMENT: usize = 15_000;

/// The most requests a test makes to follow `more` to the end
const ROUNDS: u32 = 8;

/// Store a ledger of filler statements with these body sizes for `user_id`
/// and read it back whole
async fn store(harness: &TestHarness, user_id: &str, body_sizes: &[usize]) -> E2EEDeviceLedger {
    store_filler_ledger(harness, user_id, body_sizes).await;
    let stored = stored_ledger(harness, user_id)
        .await
        .expect("the stored ledger");
    assert_eq!(
        stored.statements.len(),
        body_sizes.len(),
        "every statement is stored"
    );
    stored
}

/// Every ledger stored for `user_ids`, in that order
async fn stored_ledgers(
    harness: &TestHarness,
    user_ids: &[&str],
) -> Vec<Option<E2EEDeviceLedger>> {
    let mut ledgers = Vec::with_capacity(user_ids.len());
    for user_id in user_ids {
        ledgers.push(stored_ledger(harness, user_id).await);
    }
    ledgers
}

/// A direct message between `first` and `second`, stored as such; its id
async fn new_dm(harness: &TestHarness, first: &User, second: &User) -> String {
    let id = Ulid::new().to_string();
    harness
        .db
        .insert_channel(&Channel::DirectMessage {
            id: id.clone(),
            active: true,
            recipients: vec![first.id.clone(), second.id.clone()],
            last_message_id: None,
        })
        .await
        .expect("the direct message");
    id
}

/// A group owned by `owner` that also holds `others`; its id
async fn new_group(harness: &TestHarness, owner: &User, others: &[&User]) -> String {
    let channel = Channel::create_group(
        &harness.db,
        v0::DataCreateGroup {
            name: "group".to_string(),
            description: None,
            icon: None,
            users: others.iter().map(|user| user.id.clone()).collect(),
            nsfw: None,
            spoiler: None,
        },
        owner.id.clone(),
    )
    .await
    .expect("the group");
    channel.id().to_string()
}

/// A Saved Messages channel of `owner`, stored as such; its id
async fn new_saved_messages(harness: &TestHarness, owner: &User) -> String {
    let id = Ulid::new().to_string();
    harness
        .db
        .insert_channel(&Channel::SavedMessages {
            id: id.clone(),
            user: owner.id.clone(),
        })
        .await
        .expect("the saved messages channel");
    id
}

/// A thread under the server channel `parent`, stored as such; its id
async fn new_thread(harness: &TestHarness, parent: &Channel, creator: &User) -> String {
    let server_id = parent.server().expect("a server channel");
    new_thread_under(harness, server_id, parent.id(), creator).await
}

/// A thread of the server `server_id` that names `parent_id` as its parent,
/// stored as such whatever that id names, and when it names nothing; its id
async fn new_thread_under(
    harness: &TestHarness,
    server_id: &str,
    parent_id: &str,
    creator: &User,
) -> String {
    let id = Ulid::new().to_string();
    harness
        .db
        .insert_channel(&Channel::Thread {
            id: id.clone(),
            server: server_id.to_string(),
            parent_channel: parent_id.to_string(),
            name: "Thread".to_string(),
            creator: creator.id.clone(),
            origin_message_id: None,
            last_message_id: None,
            archived: false,
            archived_timestamp: None,
            auto_archive_minutes: 0,
            locked: false,
            applied_tags: vec![],
        })
        .await
        .expect("the thread");
    id
}

/// Make `first` and `second` friends
async fn befriend(harness: &TestHarness, first: &User, second: &User) {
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

/// Block `blocked_id` through the block route from the session `token` of
/// `blocker_id`, and check what both accounts have stored about each other
async fn block(harness: &TestHarness, token: &str, blocker_id: &str, blocked_id: &str) {
    let response = harness
        .client
        .put(format!("/users/{}/block", blocked_id))
        .header(Header::new("x-session-token", token.to_string()))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok, "the block");

    let blocker = harness.db.fetch_user(blocker_id).await.expect("`User`");
    assert!(
        matches!(
            blocker.relationship_with(blocked_id),
            RelationshipStatus::Blocked
        ),
        "the blocking account has the block stored"
    );
    let blocked = harness.db.fetch_user(blocked_id).await.expect("`User`");
    assert!(
        matches!(
            blocked.relationship_with(blocker_id),
            RelationshipStatus::BlockedOther
        ),
        "the blocked account has the block stored"
    );
}

/// Give `user_id` the platform privilege, straight in the store
async fn make_privileged(harness: &TestHarness, user_id: &str) {
    harness
        .db
        .update_user(
            user_id,
            &PartialUser {
                privileged: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("the privilege");
    assert!(
        harness
            .db
            .fetch_user(user_id)
            .await
            .expect("`User`")
            .privileged,
        "the privilege is stored"
    );
}

/// `user_id`'s seat row in `channel_id`, if there is one
async fn seat_of(harness: &TestHarness, channel_id: &str, user_id: &str) -> Option<ChannelSeat> {
    harness
        .db
        .fetch_channel_seats(channel_id)
        .await
        .expect("the seat rows")
        .into_iter()
        .find(|seat| seat.user_id == user_id)
}

/// How many seat rows `channel_id` has, active or not
async fn seat_rows(harness: &TestHarness, channel_id: &str) -> usize {
    harness
        .db
        .fetch_channel_seats(channel_id)
        .await
        .expect("the seat rows")
        .len()
}

/// Store the seat list `list` for the channel it names, straight in the
/// store and without a seat row
async fn store_seat_list(harness: &TestHarness, list: &SeatList) {
    match &harness.db {
        Database::Reference(reference) => {
            reference
                .channel_seat_lists
                .lock()
                .await
                .insert(list.id.clone(), list.clone());
        }
        Database::MongoDb(mongo) => {
            mongo
                .col::<SeatList>("channel_seat_lists")
                .insert_one(list)
                .await
                .expect("the seat list insert");
        }
    }
}

/// Release `user_id`'s active seat in `channel_id` straight in the store.
/// The row stays, no longer active.
async fn release_seat(harness: &TestHarness, channel_id: &str, user_id: &str) {
    let seat = seat_of(harness, channel_id, user_id)
        .await
        .expect("a seat row");
    assert!(seat.is_active(), "seated before the release");

    let released = harness
        .db
        .release_channel_seat(
            channel_id,
            user_id,
            seat.seated_at,
            SeatReleaseCause::OwnerUnseat,
            Timestamp::now_utc(),
        )
        .await
        .expect("the release");
    assert!(released, "the seat is released");

    let seat = seat_of(harness, channel_id, user_id)
        .await
        .expect("the seat row stays");
    assert!(!seat.is_active(), "the seat row is no longer active");
}

/// A stored statement of `size` filler bytes that carries the number `seq`
fn numbered(seq: u32, size: usize) -> E2EEDeviceLedgerStatement {
    let mut body = format!("statement numbered {} ", seq);
    while body.len() < size {
        body.push('n');
    }
    let hash: String = statement_hash(&body)
        .iter()
        .map(|byte| format!("{:02x}", byte))
        .collect();

    E2EEDeviceLedgerStatement {
        seq,
        body,
        signature: "A".repeat(LEDGER_SIGNATURE_LEN),
        hash,
    }
}

/// Insert a ledger document for `user_id` that holds `statements` with the
/// numbers they carry. Its `seq` is the number of statements, its `root` the
/// first hash and its `head_hash` the last.
async fn insert_as_numbered(
    harness: &TestHarness,
    user_id: &str,
    statements: Vec<E2EEDeviceLedgerStatement>,
) -> E2EEDeviceLedger {
    let root = statements.first().expect("a statement").hash.clone();
    let head_hash = statements.last().expect("a statement").hash.clone();
    let ledger = E2EEDeviceLedger {
        id: user_id.to_string(),
        root,
        seq: statements.len() as u32,
        head_hash,
        statements,
        // Whole milliseconds, which both databases give back unchanged
        updated_at: Timestamp::from_unix_timestamp_ms(Timestamp::now_utc().to_unix_timestamp_ms()),
    };

    let inserted = harness
        .db
        .insert_e2ee_device_ledger(&ledger)
        .await
        .expect("the ledger insert");
    assert!(inserted, "the user had a ledger already");

    ledger
}

/// `POST /e2ee/device_ledgers/fetch` for `channel_id` from the session
/// `token`, each of `user_ids` asked from its first statement
async fn ask(
    harness: &TestHarness,
    token: &str,
    channel_id: &str,
    user_ids: &[&str],
) -> (Status, Value) {
    let targets: Vec<(&str, u32)> = user_ids.iter().map(|user_id| (*user_id, 1u32)).collect();
    fetch_ledgers(harness, token, Some(channel_id), &targets).await
}

/// A statement as the read routes send it: number, body and signature
fn sent(statement: &E2EEDeviceLedgerStatement) -> Value {
    json!({
        "seq": statement.seq,
        "body": statement.body,
        "signature": statement.signature,
    })
}

/// The `Ledger` result for `stored` asked from statement `from` (0 is read
/// as 1): the first `count` statements from there on, and `more`
fn ledger_part(stored: &E2EEDeviceLedger, from: u32, count: usize, more: bool) -> Value {
    let statements: Vec<Value> = stored
        .statements
        .iter()
        .filter(|statement| statement.seq >= from.max(1))
        .take(count)
        .map(sent)
        .collect();

    json!({
        "type": "Ledger",
        "user_id": stored.id,
        "root": stored.root,
        "seq": stored.seq,
        "hash": stored.head_hash,
        "statements": statements,
        "more": more,
    })
}

/// The `Ledger` result that carries every statement of `stored`
fn whole(stored: &E2EEDeviceLedger) -> Value {
    ledger_part(stored, 1, stored.statements.len(), false)
}

/// The result for a user the caller is given who has no ledger
fn no_ledger(user_id: &str) -> Value {
    json!({ "type": "NoLedger", "user_id": user_id })
}

/// The result for a user whose ledger the caller is not given
fn not_found(user_id: &str) -> Value {
    json!({ "type": "NotFound", "user_id": user_id })
}

/// The body bytes of all statements in `results` together
fn body_bytes(results: &[Value]) -> usize {
    results
        .iter()
        .flat_map(|result| result["statements"].as_array().into_iter().flatten())
        .map(|statement| statement["body"].as_str().map_or(0, str::len))
        .sum()
}

/// What a result says, without its statement bodies, for a failure message
fn outline(result: &Value) -> String {
    let statements = result["statements"].as_array().map_or(0, Vec::len);
    format!(
        "{} for {} at seq {} with {} statements of {} body bytes, more {}",
        result["type"],
        result["user_id"],
        result["seq"],
        statements,
        body_bytes(std::slice::from_ref(result)),
        result["more"]
    )
}

/// The answer is 200 and its results are exactly `expected`, in that order
#[track_caller]
fn assert_results(answer: &(Status, Value), expected: &[Value], case: &str) {
    assert_eq!(answer.0, Status::Ok, "{}: {}", case, error_type(&answer.1));
    let results = match answer.1["results"].as_array() {
        Some(results) => results,
        None => panic!("{}: the answer has no `results`", case),
    };
    assert_eq!(
        results.len(),
        expected.len(),
        "{}: one result per target",
        case
    );
    for (index, (got, want)) in results.iter().zip(expected).enumerate() {
        assert!(
            got == want,
            "{}: result {}: got {}, expected {}",
            case,
            index,
            outline(got),
            outline(want)
        );
    }
}

/// The whole request is refused as `NotFound`, with no result for anyone
#[track_caller]
fn assert_no_channel(answer: &(Status, Value), case: &str) {
    assert_eq!(
        answer.0,
        Status::NotFound,
        "{}: {}",
        case,
        error_type(&answer.1)
    );
    assert_eq!(error_type(&answer.1), "NotFound", "{}", case);
    assert!(
        answer.1.get("results").is_none(),
        "{}: no result is sent",
        case
    );
}

/// What following `more` has gathered of one user's ledger
struct Gathered {
    user_id: String,
    /// The `from` of the next request for this user
    next: u32,
    /// The statements received so far, as they were sent
    statements: Vec<Value>,
    /// Whether the last result said there is more
    more: bool,
}

impl Gathered {
    /// Nothing received yet for `user_id`, who is asked from `from` first
    fn asked_from(user_id: &str, from: u32) -> Gathered {
        Gathered {
            user_id: user_id.to_string(),
            next: from,
            statements: Vec::new(),
            more: true,
        }
    }

    /// Take the result of a request that asked this user from `self.next`.
    /// It is a `Ledger` for this user whose statements are numbered from
    /// there without a gap. The next `from` is the last received `seq`
    /// plus 1, and stays as it is when no statement came.
    #[track_caller]
    fn take(&mut self, result: &Value, case: &str) {
        assert_eq!(result["type"], "Ledger", "{}: {}", case, outline(result));
        assert_eq!(result["user_id"], self.user_id.as_str(), "{}", case);
        let page = match result["statements"].as_array() {
            Some(page) => page,
            None => panic!("{}: {} has no `statements`", case, self.user_id),
        };

        let start = self.next.max(1);
        for (statement, seq) in page.iter().zip(start..) {
            assert_eq!(
                statement["seq"], seq,
                "{}: {} is numbered from the `from` that was asked",
                case, self.user_id
            );
        }
        if !page.is_empty() {
            self.next = start + page.len() as u32;
        }
        self.statements.extend(page.iter().cloned());
        self.more = result["more"] == true;
    }
}

/// Ask again for every user in `gathered` that has more, in that order, from
/// the last received `seq` plus 1, until none has more. Every answer stays
/// within the byte budget and gives its first target at least one statement.
async fn follow_more(
    harness: &TestHarness,
    token: &str,
    channel_id: &str,
    gathered: &mut [Gathered],
    case: &str,
) {
    for round in 1..=ROUNDS {
        let asked: Vec<(String, u32)> = gathered
            .iter()
            .filter(|entry| entry.more)
            .map(|entry| (entry.user_id.clone(), entry.next))
            .collect();
        if asked.is_empty() {
            return;
        }
        let targets: Vec<(&str, u32)> = asked
            .iter()
            .map(|(user_id, from)| (user_id.as_str(), *from))
            .collect();

        let answer = fetch_ledgers(harness, token, Some(channel_id), &targets).await;
        assert_eq!(
            answer.0,
            Status::Ok,
            "{}: request {}: {}",
            case,
            round,
            error_type(&answer.1)
        );
        let results = match answer.1["results"].as_array() {
            Some(results) => results,
            None => panic!("{}: request {}: the answer has no `results`", case, round),
        };
        assert_eq!(
            results.len(),
            asked.len(),
            "{}: request {}: one result per target",
            case,
            round
        );
        assert!(
            body_bytes(results) <= MAX_LEDGER_ANSWER_BYTES,
            "{}: request {}: {} body bytes are over the budget",
            case,
            round,
            body_bytes(results)
        );
        assert!(
            results
                .first()
                .and_then(|result| result["statements"].as_array())
                .is_some_and(|page| !page.is_empty()),
            "{}: request {}: the first target got no statement",
            case,
            round
        );

        for (entry, result) in gathered
            .iter_mut()
            .filter(|entry| entry.more)
            .zip(results)
        {
            entry.take(result, case);
        }
    }

    assert!(
        gathered.iter().all(|entry| !entry.more),
        "{}: `more` did not end within {} requests",
        case,
        ROUNDS
    );
}

/// What was gathered for a user asked from `from` first is every stored
/// statement from there on, byte for byte, and nothing is left to ask for
#[track_caller]
fn assert_rebuilt(entry: &Gathered, stored: &E2EEDeviceLedger, from: u32, case: &str) {
    assert_eq!(entry.user_id, stored.id, "{}", case);
    assert!(!entry.more, "{}: {} still has more", case, entry.user_id);

    let expected: Vec<Value> = stored
        .statements
        .iter()
        .filter(|statement| statement.seq >= from.max(1))
        .map(sent)
        .collect();
    assert_eq!(
        entry.statements.len(),
        expected.len(),
        "{}: the number of statements of {}",
        case,
        entry.user_id
    );
    assert!(
        entry.statements == expected,
        "{}: {} differs from the stored ledger",
        case,
        entry.user_id
    );
}

#[test]
fn a_direct_message_gives_each_recipient_the_others_ledger() {
    with_ledger(
        true,
        true,
        a_direct_message_gives_each_recipient_the_others_ledger_case(),
    )
}

/// In a direct message each recipient is given the other's ledger and its
/// own, and a recipient without a ledger is `NoLedger`. A user who is not a
/// recipient of that direct message is `NotFound`: a friend of the caller
/// whose ledger the caller is given without a channel, the recipient of
/// another direct message of the caller, and an id no user has. Once either
/// recipient has blocked the other, the other recipient is `NotFound` too.
/// The request is 200 every time, the caller's own id is always answered,
/// results come in request order, and no stored ledger changes.
async fn a_direct_message_gives_each_recipient_the_others_ledger_case() {
    let harness = TestHarness::new().await;
    let caller = member(&harness).await;
    let peer = member(&harness).await;
    let (_, _, quiet) = harness.new_user().await;
    let (_, _, friend) = harness.new_user().await;
    let (_, _, blocked) = harness.new_user().await;
    let (_, blocker_session, blocker) = harness.new_user().await;
    let unknown = Ulid::new().to_string();
    let caller_id = caller.user.id.as_str();
    let peer_id = peer.user.id.as_str();

    befriend(&harness, &caller.user, &friend).await;
    let own = store(&harness, caller_id, &[300, 200]).await;
    let of_peer = store(&harness, peer_id, &[500, 400, 300]).await;
    let of_friend = store(&harness, &friend.id, &[100]).await;
    store(&harness, &blocked.id, &[100, 100]).await;
    store(&harness, &blocker.id, &[100]).await;

    let with_peer = new_dm(&harness, &caller.user, &peer.user).await;
    let with_quiet = new_dm(&harness, &caller.user, &quiet).await;
    let with_blocked = new_dm(&harness, &caller.user, &blocked).await;
    let with_blocker = new_dm(&harness, &caller.user, &blocker).await;
    block(&harness, &caller.token, caller_id, &blocked.id).await;
    block(&harness, &blocker_session.token, &blocker.id, caller_id).await;

    let holders = [
        caller_id,
        peer_id,
        quiet.id.as_str(),
        friend.id.as_str(),
        blocked.id.as_str(),
        blocker.id.as_str(),
    ];
    let before = stored_ledgers(&harness, &holders).await;

    // With no channel named, the friend's ledger is given to the caller
    let targets = [(friend.id.as_str(), 1u32)];
    let answer = fetch_ledgers(&harness, &caller.token, None, &targets).await;
    assert_results(&answer, &[whole(&of_friend)], "the friend, no channel");

    let answer = ask(
        &harness,
        &caller.token,
        &with_peer,
        &[
            peer_id,
            caller_id,
            friend.id.as_str(),
            unknown.as_str(),
            quiet.id.as_str(),
        ],
    )
    .await;
    assert_results(
        &answer,
        &[
            whole(&of_peer),
            whole(&own),
            not_found(&friend.id),
            not_found(&unknown),
            not_found(&quiet.id),
        ],
        "the caller in the direct message with the peer",
    );

    let answer = ask(&harness, &peer.token, &with_peer, &[caller_id, peer_id]).await;
    assert_results(
        &answer,
        &[whole(&own), whole(&of_peer)],
        "the peer in the same direct message",
    );

    let answer = ask(
        &harness,
        &caller.token,
        &with_quiet,
        &[quiet.id.as_str(), caller_id],
    )
    .await;
    assert_results(
        &answer,
        &[no_ledger(&quiet.id), whole(&own)],
        "a recipient without a ledger",
    );

    let answer = ask(
        &harness,
        &caller.token,
        &with_blocked,
        &[blocked.id.as_str(), caller_id],
    )
    .await;
    assert_results(
        &answer,
        &[not_found(&blocked.id), whole(&own)],
        "a recipient the caller blocked",
    );

    let answer = ask(
        &harness,
        &caller.token,
        &with_blocker,
        &[blocker.id.as_str(), caller_id],
    )
    .await;
    assert_results(
        &answer,
        &[not_found(&blocker.id), whole(&own)],
        "a recipient who blocked the caller",
    );

    assert!(
        stored_ledgers(&harness, &holders).await == before,
        "a read changed a stored ledger"
    );
}

#[test]
fn a_group_gives_each_recipient_the_other_recipients_ledgers() {
    with_ledger(
        true,
        true,
        a_group_gives_each_recipient_the_other_recipients_ledgers_case(),
    )
}

/// In a group a recipient is given the ledgers of the other recipients and
/// its own, and a recipient without a ledger is `NoLedger`. A recipient the
/// caller blocked, and one who blocked the caller, are `NotFound` for that
/// caller only: another recipient is still given both. A friend of the
/// caller who is not in the group and an id no user has are `NotFound`. The
/// request is 200 every time, results come in request order, and no stored
/// ledger changes.
async fn a_group_gives_each_recipient_the_other_recipients_ledgers_case() {
    let harness = TestHarness::new().await;
    let caller = member(&harness).await;
    let peer = member(&harness).await;
    let (_, _, quiet) = harness.new_user().await;
    let (_, _, friend) = harness.new_user().await;
    let (_, _, blocked) = harness.new_user().await;
    let (_, blocker_session, blocker) = harness.new_user().await;
    let unknown = Ulid::new().to_string();
    let caller_id = caller.user.id.as_str();
    let peer_id = peer.user.id.as_str();

    befriend(&harness, &caller.user, &friend).await;
    let own = store(&harness, caller_id, &[300, 200]).await;
    let of_peer = store(&harness, peer_id, &[500, 400, 300]).await;
    let of_friend = store(&harness, &friend.id, &[100]).await;
    let of_blocked = store(&harness, &blocked.id, &[100, 100]).await;
    let of_blocker = store(&harness, &blocker.id, &[100]).await;

    let group = new_group(
        &harness,
        &caller.user,
        &[&peer.user, &quiet, &blocked, &blocker],
    )
    .await;
    block(&harness, &caller.token, caller_id, &blocked.id).await;
    block(&harness, &blocker_session.token, &blocker.id, caller_id).await;

    let holders = [
        caller_id,
        peer_id,
        quiet.id.as_str(),
        friend.id.as_str(),
        blocked.id.as_str(),
        blocker.id.as_str(),
    ];
    let before = stored_ledgers(&harness, &holders).await;

    // With no channel named, the friend's ledger is given to the caller
    let targets = [(friend.id.as_str(), 1u32)];
    let answer = fetch_ledgers(&harness, &caller.token, None, &targets).await;
    assert_results(&answer, &[whole(&of_friend)], "the friend, no channel");

    let answer = ask(
        &harness,
        &caller.token,
        &group,
        &[
            caller_id,
            peer_id,
            quiet.id.as_str(),
            blocked.id.as_str(),
            blocker.id.as_str(),
            friend.id.as_str(),
            unknown.as_str(),
        ],
    )
    .await;
    assert_results(
        &answer,
        &[
            whole(&own),
            whole(&of_peer),
            no_ledger(&quiet.id),
            not_found(&blocked.id),
            not_found(&blocker.id),
            not_found(&friend.id),
            not_found(&unknown),
        ],
        "the caller in the group",
    );

    // The peer has blocked nobody and nobody has blocked the peer
    let answer = ask(
        &harness,
        &peer.token,
        &group,
        &[
            blocker.id.as_str(),
            caller_id,
            quiet.id.as_str(),
            blocked.id.as_str(),
            friend.id.as_str(),
            peer_id,
        ],
    )
    .await;
    assert_results(
        &answer,
        &[
            whole(&of_blocker),
            whole(&own),
            no_ledger(&quiet.id),
            whole(&of_blocked),
            not_found(&friend.id),
            whole(&of_peer),
        ],
        "the peer in the group",
    );

    assert!(
        stored_ledgers(&harness, &holders).await == before,
        "a read changed a stored ledger"
    );
}

#[test]
fn a_channel_the_caller_cannot_view_refuses_the_whole_request() {
    with_ledger(
        true,
        true,
        a_channel_the_caller_cannot_view_refuses_the_whole_request_case(),
    )
}

/// A request for a channel id that does not exist, for a direct message and
/// a group of two other users, for another user's Saved Messages, for a
/// channel of a server the caller is not in, and for two threads of a server
/// the caller owns, one whose parent id names no channel and one whose
/// parent is the caller's own direct message, gets one and the same 404
/// `NotFound`, with no result for anyone: not for the caller's own id and
/// not for a friend. The same targets asked for the caller's own direct
/// message are answered. No stored ledger changes.
async fn a_channel_the_caller_cannot_view_refuses_the_whole_request_case() {
    let harness = TestHarness::new().await;
    let caller = member(&harness).await;
    let (_, _, friend) = harness.new_user().await;
    let (_, _, first) = harness.new_user().await;
    let (_, _, second) = harness.new_user().await;
    let caller_id = caller.user.id.as_str();

    befriend(&harness, &caller.user, &friend).await;
    let own = store(&harness, caller_id, &[300, 200]).await;
    let of_friend = store(&harness, &friend.id, &[100]).await;
    store(&harness, &first.id, &[100]).await;
    store(&harness, &second.id, &[100]).await;

    let own_dm = new_dm(&harness, &caller.user, &friend).await;
    let missing = Ulid::new().to_string();
    let others_dm = new_dm(&harness, &first, &second).await;
    let others_group = new_group(&harness, &first, &[&second]).await;
    let others_saved = new_saved_messages(&harness, &first).await;
    let (server, _) = harness.new_server(&first).await;
    let others_channel = harness.new_channel(&server).await;

    // Two threads of a server the caller owns. A thread is viewed through
    // its parent, which has to be a text or forum channel: one thread names
    // a parent id that no channel has, the other the caller's own direct
    // message
    let (own_server, _) = harness.new_server(&caller.user).await;
    let no_parent = Ulid::new().to_string();
    let orphan_thread =
        new_thread_under(&harness, &own_server.id, &no_parent, &caller.user).await;
    let dm_thread = new_thread_under(&harness, &own_server.id, &own_dm, &caller.user).await;
    assert!(
        harness.db.fetch_channel(&no_parent).await.is_err(),
        "no channel has the parent id of the first thread"
    );
    for (what, thread_id, parent_id) in [
        ("the thread without a parent", orphan_thread.as_str(), no_parent.as_str()),
        ("the thread under the direct message", dm_thread.as_str(), own_dm.as_str()),
    ] {
        let stored = harness.db.fetch_channel(thread_id).await.expect("the thread");
        assert!(
            matches!(
                &stored,
                Channel::Thread { parent_channel, .. } if parent_channel.as_str() == parent_id
            ),
            "{} is stored with that parent",
            what
        );
    }

    let holders = [
        caller_id,
        friend.id.as_str(),
        first.id.as_str(),
        second.id.as_str(),
    ];
    let before = stored_ledgers(&harness, &holders).await;
    let targets = [caller_id, friend.id.as_str(), first.id.as_str()];

    let answer = ask(&harness, &caller.token, &own_dm, &targets).await;
    assert_results(
        &answer,
        &[whole(&own), whole(&of_friend), not_found(&first.id)],
        "the caller's own direct message",
    );

    let mut refusals = Vec::new();
    for (case, channel_id) in [
        ("a channel id that does not exist", missing.as_str()),
        ("a direct message of two other users", others_dm.as_str()),
        ("a group of two other users", others_group.as_str()),
        ("another user's Saved Messages", others_saved.as_str()),
        ("a channel of a server the caller is not in", others_channel.id()),
        ("a thread whose parent does not exist", orphan_thread.as_str()),
        (
            "a thread whose parent is the caller's own direct message",
            dm_thread.as_str(),
        ),
    ] {
        let answer = ask(&harness, &caller.token, channel_id, &targets).await;
        assert_no_channel(&answer, case);
        refusals.push((case, answer.1));
    }

    // Nothing in the body tells one refusal from another
    let first_body = refusals.first().map(|(_, body)| body.clone());
    for (case, body) in &refusals {
        assert_eq!(Some(body), first_body.as_ref(), "{}", case);
    }

    assert!(
        stored_ledgers(&harness, &holders).await == before,
        "a read changed a stored ledger"
    );
}

#[test]
fn a_privileged_account_is_given_no_ledger_in_a_conversation_of_others() {
    with_ledger(
        true,
        true,
        a_privileged_account_is_given_no_ledger_in_a_conversation_of_others_case(),
    )
}

/// An account with the platform privilege can view the direct message and
/// the group of two other users, so its request is answered with 200, but it
/// is a recipient of neither: both recipients are `NotFound`, although each
/// has a ledger, and its own id is answered (`NoLedger`, it has none). An
/// ordinary account that is in neither conversation is refused the whole
/// request. No stored ledger changes.
async fn a_privileged_account_is_given_no_ledger_in_a_conversation_of_others_case() {
    let harness = TestHarness::new().await;
    let staff = member(&harness).await;
    let ordinary = member(&harness).await;
    let (_, _, first) = harness.new_user().await;
    let (_, _, second) = harness.new_user().await;
    let staff_id = staff.user.id.as_str();
    let ordinary_id = ordinary.user.id.as_str();

    make_privileged(&harness, staff_id).await;
    store(&harness, &first.id, &[200, 100]).await;
    store(&harness, &second.id, &[100]).await;
    store(&harness, ordinary_id, &[100]).await;

    let dm = new_dm(&harness, &first, &second).await;
    let group = new_group(&harness, &first, &[&second]).await;

    let holders = [
        staff_id,
        ordinary_id,
        first.id.as_str(),
        second.id.as_str(),
    ];
    let before = stored_ledgers(&harness, &holders).await;
    assert!(
        stored_ledger(&harness, staff_id).await.is_none(),
        "the privileged account has no ledger"
    );

    for (case, channel_id) in [
        ("the direct message", dm.as_str()),
        ("the group", group.as_str()),
    ] {
        let answer = ask(
            &harness,
            &ordinary.token,
            channel_id,
            &[first.id.as_str(), ordinary_id, second.id.as_str()],
        )
        .await;
        assert_no_channel(&answer, case);

        let answer = ask(
            &harness,
            &staff.token,
            channel_id,
            &[first.id.as_str(), staff_id, second.id.as_str()],
        )
        .await;
        assert_results(
            &answer,
            &[
                not_found(&first.id),
                no_ledger(staff_id),
                not_found(&second.id),
            ],
            case,
        );
    }

    assert!(
        stored_ledgers(&harness, &holders).await == before,
        "a read changed a stored ledger"
    );
}

#[test]
fn a_channel_with_seats_gives_ledgers_among_seat_holders_and_the_list_signer() {
    with_ledger(
        true,
        true,
        a_channel_with_seats_gives_ledgers_among_seat_holders_and_the_list_signer_case(),
    )
}

/// In a channel with seats, a caller with an active seat is given the
/// ledgers of the others who hold an active seat (`NoLedger` for one who has
/// none) and of the user who signed the stored seat list, whose own seat was
/// released. A user whose seat was released, a server member with no seat
/// row, the server's owner with no seat row and an id no user has are
/// `NotFound`. The list signer without an active seat is given the seat
/// holders' ledgers as well. A caller whose seat was released, and the
/// server's owner who holds no seat and did not sign the list, are given
/// only their own ledger. Each of these requests is 200.
///
/// Once the channel's default permissions deny viewing it, the caller with
/// the active seat is a server member who cannot view the channel. Its seat
/// row is still active, and its whole request gets 404 `NotFound` with no
/// result for anyone, its own id included. No stored ledger changes.
///
/// The callers that are seat holders or the owner come from `member`, so
/// each has a device published from its session; the list signer calls from
/// the session the fixture bound its signing device to.
async fn a_channel_with_seats_gives_ledgers_among_seat_holders_and_the_list_signer_case() {
    let harness = TestHarness::new().await;
    let (_, signer_session, signer) = harness.new_user().await;
    let seated = member(&harness).await;
    let released = member(&harness).await;
    let heir = member(&harness).await;
    let (_, _, mate) = harness.new_user().await;
    let (_, _, bare) = harness.new_user().await;
    let (_, _, unseated) = harness.new_user().await;
    let unknown = Ulid::new().to_string();
    let seated_id = seated.user.id.as_str();
    let released_id = released.user.id.as_str();
    let heir_id = heir.user.id.as_str();

    // The signer protects the channel and seats itself and four others
    let protected = harness
        .new_protected_channel(
            &signer,
            &signer_session,
            &[&seated.user, &released.user, &mate, &bare],
        )
        .await;
    let channel_id = protected.channel.id();
    harness.join_server(&protected.server, &heir.user).await;
    harness.join_server(&protected.server, &unseated).await;

    // One seat is released after its keys were received, and the signer's
    // own seat is released; then the server gets another owner
    harness.mark_keys_received(channel_id, released_id).await;
    release_seat(&harness, channel_id, released_id).await;
    release_seat(&harness, channel_id, &signer.id).await;
    harness
        .db
        .update_server(
            &protected.server.id,
            &PartialServer {
                owner: Some(heir.user.id.clone()),
                owner_is_creator: Some(false),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("the new owner");

    // The channel holds what the rows below rely on
    let list = harness
        .db
        .fetch_seat_list(channel_id)
        .await
        .expect("the seat list read")
        .expect("a stored seat list");
    assert_eq!(list.signer_user_id, signer.id, "the list signer");
    let server = harness
        .db
        .fetch_server(&protected.server.id)
        .await
        .expect("`Server`");
    assert_eq!(server.owner, heir.user.id, "the server's owner");
    for (who, user_id, active) in [
        ("the seated caller", seated_id, Some(true)),
        ("the seat mate", mate.id.as_str(), Some(true)),
        ("the seat holder without a ledger", bare.id.as_str(), Some(true)),
        ("the released user", released_id, Some(false)),
        ("the list signer", signer.id.as_str(), Some(false)),
        ("the server's owner", heir_id, None),
        ("the member with no seat", unseated.id.as_str(), None),
    ] {
        let seat = seat_of(&harness, channel_id, user_id).await;
        assert_eq!(seat.map(|seat| seat.is_active()), active, "{}", who);
    }

    let of_seated = store(&harness, seated_id, &[300, 200]).await;
    let of_mate = store(&harness, &mate.id, &[500, 400, 300]).await;
    let of_released = store(&harness, released_id, &[100]).await;
    let of_signer = store(&harness, &signer.id, &[200, 100]).await;
    let of_heir = store(&harness, heir_id, &[100, 100]).await;
    store(&harness, &unseated.id, &[100]).await;

    let holders = [
        seated_id,
        mate.id.as_str(),
        bare.id.as_str(),
        released_id,
        signer.id.as_str(),
        heir_id,
        unseated.id.as_str(),
    ];
    let before = stored_ledgers(&harness, &holders).await;

    let answer = ask(
        &harness,
        &seated.token,
        channel_id,
        &[
            mate.id.as_str(),
            bare.id.as_str(),
            seated_id,
            released_id,
            signer.id.as_str(),
            heir_id,
            unseated.id.as_str(),
            unknown.as_str(),
        ],
    )
    .await;
    assert_results(
        &answer,
        &[
            whole(&of_mate),
            no_ledger(&bare.id),
            whole(&of_seated),
            not_found(released_id),
            whole(&of_signer),
            not_found(heir_id),
            not_found(&unseated.id),
            not_found(&unknown),
        ],
        "a caller with an active seat",
    );

    let answer = ask(
        &harness,
        &signer_session.token,
        channel_id,
        &[
            seated_id,
            bare.id.as_str(),
            signer.id.as_str(),
            released_id,
            mate.id.as_str(),
        ],
    )
    .await;
    assert_results(
        &answer,
        &[
            whole(&of_seated),
            no_ledger(&bare.id),
            whole(&of_signer),
            not_found(released_id),
            whole(&of_mate),
        ],
        "the list signer without an active seat",
    );

    let answer = ask(
        &harness,
        &released.token,
        channel_id,
        &[
            seated_id,
            mate.id.as_str(),
            bare.id.as_str(),
            signer.id.as_str(),
            released_id,
        ],
    )
    .await;
    assert_results(
        &answer,
        &[
            not_found(seated_id),
            not_found(&mate.id),
            not_found(&bare.id),
            not_found(&signer.id),
            whole(&of_released),
        ],
        "a caller whose seat was released",
    );

    let answer = ask(
        &harness,
        &heir.token,
        channel_id,
        &[
            seated_id,
            mate.id.as_str(),
            bare.id.as_str(),
            signer.id.as_str(),
            heir_id,
        ],
    )
    .await;
    assert_results(
        &answer,
        &[
            not_found(seated_id),
            not_found(&mate.id),
            not_found(&bare.id),
            not_found(&signer.id),
            whole(&of_heir),
        ],
        "the server's owner without a seat",
    );

    // The channel's default permissions now deny viewing it. The seated
    // caller is a member with no role, so it can no longer view the channel;
    // its seat row stays active.
    let denied = OverrideField {
        a: 0,
        d: ChannelPermission::ViewChannel as i64,
    };
    let mut channel = protected.channel.clone();
    channel
        .update(
            &harness.db,
            PartialChannel {
                default_permissions: Some(denied),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("the denied view");
    let stored = harness
        .db
        .fetch_channel(channel_id)
        .await
        .expect("`Channel`");
    assert!(
        matches!(
            &stored,
            Channel::TextChannel {
                default_permissions: Some(found),
                ..
            } if *found == denied
        ),
        "the denied view is stored"
    );
    let seat = seat_of(&harness, channel_id, seated_id).await;
    assert_eq!(
        seat.map(|seat| seat.is_active()),
        Some(true),
        "the seat is still active once viewing is denied"
    );

    let answer = ask(
        &harness,
        &seated.token,
        channel_id,
        &[mate.id.as_str(), bare.id.as_str(), seated_id, signer.id.as_str()],
    )
    .await;
    assert_no_channel(&answer, "a seat holder who cannot view the channel");

    assert!(
        stored_ledgers(&harness, &holders).await == before,
        "a read changed a stored ledger"
    );
}

#[test]
fn seat_holders_who_blocked_each_other_get_each_others_ledgers_in_that_channel() {
    with_ledger(
        true,
        true,
        seat_holders_who_blocked_each_other_get_each_others_ledgers_in_that_channel_case(),
    )
}

/// Two users hold an active seat in the same channel and block each other.
/// For that channel each is still given the other's ledger, since the seats
/// decide there. With no channel named each is `NotFound` for the other. No
/// stored ledger changes.
async fn seat_holders_who_blocked_each_other_get_each_others_ledgers_in_that_channel_case() {
    let harness = TestHarness::new().await;
    let (_, signer_session, signer) = harness.new_user().await;
    let first = member(&harness).await;
    let second = member(&harness).await;
    let first_id = first.user.id.as_str();
    let second_id = second.user.id.as_str();
    let protected = harness
        .new_protected_channel(&signer, &signer_session, &[&first.user, &second.user])
        .await;
    let channel_id = protected.channel.id();
    let of_first = store(&harness, first_id, &[300, 200]).await;
    let of_second = store(&harness, second_id, &[500, 400, 300]).await;

    // The second block finds the pair blocked from the other side already,
    // so both accounts have `Blocked` stored after it
    block(&harness, &first.token, first_id, second_id).await;
    let response = harness
        .client
        .put(format!("/users/{}/block", first_id))
        .header(Header::new("x-session-token", second.token.clone()))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok, "the block back");
    for (user_id, other_id) in [(first_id, second_id), (second_id, first_id)] {
        let user = harness.db.fetch_user(user_id).await.expect("`User`");
        assert!(
            matches!(
                user.relationship_with(other_id),
                RelationshipStatus::Blocked
            ),
            "both accounts have their own block stored"
        );
        let seat = seat_of(&harness, channel_id, user_id).await;
        assert_eq!(seat.map(|seat| seat.is_active()), Some(true), "still seated");
    }

    let holders = [first_id, second_id];
    let before = stored_ledgers(&harness, &holders).await;
    for (caller, own, other, case) in [
        (&first, &of_first, &of_second, "the first seat holder"),
        (&second, &of_second, &of_first, "the second seat holder"),
    ] {
        let targets = [other.id.as_str(), own.id.as_str()];
        let answer = ask(&harness, &caller.token, channel_id, &targets).await;
        assert_results(&answer, &[whole(other), whole(own)], case);

        let pair = [(other.id.as_str(), 1u32), (own.id.as_str(), 1u32)];
        let answer = fetch_ledgers(&harness, &caller.token, None, &pair).await;
        assert_results(&answer, &[not_found(&other.id), whole(own)], case);
    }
    assert!(
        stored_ledgers(&harness, &holders).await == before,
        "a read changed a stored ledger"
    );
}

#[test]
fn a_channel_without_recipients_or_seats_gives_only_the_callers_own_ledger() {
    with_ledger(
        true,
        true,
        a_channel_without_recipients_or_seats_gives_only_the_callers_own_ledger_case(),
    )
}

/// For the caller's own Saved Messages, for a server text channel with no
/// seat rows, for one that has a stored seat list signed by the friend but
/// no seat rows, and for a thread under a channel with seats, the request is
/// 200 and only the caller's own id is answered: a friend who shares the
/// server and holds a seat in the thread's parent is `NotFound` in all four.
/// The same friend's ledger is given with no channel named and for the
/// parent channel itself. No stored ledger changes.
async fn a_channel_without_recipients_or_seats_gives_only_the_callers_own_ledger_case() {
    let harness = TestHarness::new().await;
    let caller = member(&harness).await;
    let (_, _, friend) = harness.new_user().await;
    let caller_id = caller.user.id.as_str();

    befriend(&harness, &caller.user, &friend).await;
    let own = store(&harness, caller_id, &[300, 200]).await;
    let of_friend = store(&harness, &friend.id, &[500, 400, 300]).await;

    // The caller owns the server; the friend is a member of it and holds a
    // seat in the channel with seats
    let protected = harness
        .new_protected_channel(&caller.user, &caller.session, &[&friend])
        .await;
    let seated_channel = protected.channel.id();
    let saved = new_saved_messages(&harness, &caller.user).await;
    let plain = harness.new_channel(&protected.server).await;
    let thread = new_thread(&harness, &protected.channel, &caller.user).await;

    // The list of the channel with seats, stored for a channel without any
    // and signed by the friend
    let listed = harness.new_channel(&protected.server).await;
    let mut list = harness
        .db
        .fetch_seat_list(seated_channel)
        .await
        .expect("the seat list read")
        .expect("a stored seat list");
    list.id = listed.id().to_string();
    list.signer_user_id = friend.id.clone();
    store_seat_list(&harness, &list).await;
    let stored_list = harness
        .db
        .fetch_seat_list(listed.id())
        .await
        .expect("the seat list read")
        .expect("the list was stored");
    assert_eq!(stored_list.signer_user_id, friend.id, "the list signer");

    // Only the thread's parent has seat rows: the caller's and the friend's
    for (what, channel_id, rows) in [
        ("the channel with seats", seated_channel, 2),
        ("Saved Messages", saved.as_str(), 0),
        ("the text channel", plain.id(), 0),
        ("the text channel with a seat list", listed.id(), 0),
        ("the thread", thread.as_str(), 0),
    ] {
        assert_eq!(seat_rows(&harness, channel_id).await, rows, "{}", what);
    }

    let holders = [caller_id, friend.id.as_str()];
    let before = stored_ledgers(&harness, &holders).await;
    let targets = [friend.id.as_str(), caller_id];

    // Without a channel, and for the channel with seats, the friend's
    // ledger is given
    let pair = [(friend.id.as_str(), 1u32), (caller_id, 1u32)];
    let answer = fetch_ledgers(&harness, &caller.token, None, &pair).await;
    assert_results(
        &answer,
        &[whole(&of_friend), whole(&own)],
        "no channel",
    );
    let answer = ask(&harness, &caller.token, seated_channel, &targets).await;
    assert_results(
        &answer,
        &[whole(&of_friend), whole(&own)],
        "the channel with seats",
    );

    for (case, channel_id) in [
        ("the caller's own Saved Messages", saved.as_str()),
        ("a server text channel with no seat rows", plain.id()),
        ("a text channel with a seat list and no seat rows", listed.id()),
        ("a thread under the channel with seats", thread.as_str()),
    ] {
        let answer = ask(&harness, &caller.token, channel_id, &targets).await;
        assert_results(&answer, &[not_found(&friend.id), whole(&own)], case);
    }

    assert!(
        stored_ledgers(&harness, &holders).await == before,
        "a read changed a stored ledger"
    );
}

#[test]
fn the_answer_budget_is_shared_in_request_order_and_more_completes_every_ledger() {
    with_ledger(
        true,
        true,
        the_answer_budget_is_shared_in_request_order_and_more_completes_every_ledger_case(),
    )
}

/// Ten targets asked for one group, eight of them its recipients and two
/// users outside it, whose ledgers hold more body bytes than one answer
/// takes. The first ledger is sent whole. The second gets as many whole
/// statements as still fit, stops inside the ledger and says `more`.
/// Every recipient with a ledger after that comes with its `root`, `seq` and
/// `hash`, no statements, and `more` exactly when a statement exists at or
/// after its `from` (a `from` of 0 is read as 1, a `from` past the newest
/// statement gives `more: false`), although the small ledgers among them
/// would fit in the bytes the second ledger left over. A recipient without a
/// ledger stays `NoLedger` and a user outside the group stays `NotFound`,
/// before and after the budget is spent, and results come in request order.
/// The body bytes of the answer are within the budget. Asking again from the
/// last received `seq` plus 1 wherever `more` was set gathers every ledger
/// byte for byte as stored, and no stored ledger changes.
async fn the_answer_budget_is_shared_in_request_order_and_more_completes_every_ledger_case() {
    let harness = TestHarness::new().await;
    let caller = member(&harness).await;
    let (_, _, outsider) = harness.new_user().await;
    let (_, _, absent) = harness.new_user().await;
    let (_, _, first) = harness.new_user().await;
    let (_, _, second) = harness.new_user().await;
    let (_, _, also_absent) = harness.new_user().await;
    let (_, _, other_outsider) = harness.new_user().await;
    let (_, _, third) = harness.new_user().await;
    let (_, _, past) = harness.new_user().await;
    let (_, _, late) = harness.new_user().await;
    let caller_id = caller.user.id.as_str();

    // How many statements one answer takes, and two ledgers that put the
    // end of the budget inside the second of them
    let per_answer = MAX_LEDGER_ANSWER_BYTES / STATEMENT;
    let first_count = per_answer * 2 / 3;
    let second_sent = per_answer - first_count;
    let second_count = second_sent + 20;
    assert!(first_count > 0 && second_sent > 0, "both ledgers get a share");

    let of_first = store(&harness, &first.id, &vec![STATEMENT; first_count]).await;
    let of_second = store(&harness, &second.id, &vec![STATEMENT; second_count]).await;
    let of_third = store(&harness, &third.id, &[40, 40, 40]).await;
    let of_past = store(&harness, &past.id, &[40, 40]).await;
    let of_late = store(&harness, &late.id, &[40, 40]).await;
    let own = store(&harness, caller_id, &[40, 40]).await;
    store(&harness, &outsider.id, &[40]).await;
    store(&harness, &other_outsider.id, &[40]).await;

    let group = new_group(
        &harness,
        &caller.user,
        &[&absent, &first, &second, &also_absent, &third, &past, &late],
    )
    .await;

    let holders = [
        outsider.id.as_str(),
        absent.id.as_str(),
        first.id.as_str(),
        second.id.as_str(),
        also_absent.id.as_str(),
        other_outsider.id.as_str(),
        third.id.as_str(),
        past.id.as_str(),
        late.id.as_str(),
        caller_id,
    ];
    let before = stored_ledgers(&harness, &holders).await;

    let targets = [
        (outsider.id.as_str(), 1u32),
        (absent.id.as_str(), 1),
        (first.id.as_str(), 1),
        (second.id.as_str(), 1),
        (also_absent.id.as_str(), 1),
        (other_outsider.id.as_str(), 1),
        (third.id.as_str(), 0),
        (past.id.as_str(), 3),
        (late.id.as_str(), 2),
        (caller_id, 1),
    ];
    let answer = fetch_ledgers(&harness, &caller.token, Some(group.as_str()), &targets).await;
    assert_results(
        &answer,
        &[
            not_found(&outsider.id),
            no_ledger(&absent.id),
            whole(&of_first),
            ledger_part(&of_second, 1, second_sent, true),
            no_ledger(&also_absent.id),
            not_found(&other_outsider.id),
            ledger_part(&of_third, 0, 0, true),
            ledger_part(&of_past, 3, 0, false),
            ledger_part(&of_late, 2, 0, true),
            ledger_part(&own, 1, 0, true),
        ],
        "the first answer",
    );

    let results = answer.1["results"].as_array().expect("the results");
    let sent_bytes = body_bytes(results);
    assert!(
        sent_bytes <= MAX_LEDGER_ANSWER_BYTES,
        "{} body bytes are over the budget",
        sent_bytes
    );
    assert_eq!(sent_bytes, per_answer * STATEMENT, "whole statements only");

    // Each ledger, with the `from` it was first asked from
    let asked_first = [
        (&of_first, 1u32),
        (&of_second, 1),
        (&of_third, 0),
        (&of_past, 3),
        (&of_late, 2),
        (&own, 1),
    ];
    let mut gathered: Vec<Gathered> = asked_first
        .iter()
        .map(|(stored, from)| Gathered::asked_from(&stored.id, *from))
        .collect();
    for result in results.iter().filter(|result| result["type"] == "Ledger") {
        let entry = gathered
            .iter_mut()
            .find(|entry| result["user_id"] == entry.user_id.as_str())
            .expect("a ledger that was asked for");
        entry.take(result, "the first answer");
    }

    follow_more(
        &harness,
        &caller.token,
        &group,
        &mut gathered,
        "after the first answer",
    )
    .await;
    for (entry, (stored, from)) in gathered.iter().zip(asked_first.iter()) {
        assert_rebuilt(entry, stored, *from, "every ledger is complete");
    }

    assert!(
        stored_ledgers(&harness, &holders).await == before,
        "a read changed a stored ledger"
    );
}

#[test]
fn one_ledger_larger_than_the_answer_budget_is_read_in_parts() {
    with_ledger(
        true,
        true,
        one_ledger_larger_than_the_answer_budget_is_read_in_parts_case(),
    )
}

/// One target whose ledger alone holds more body bytes than one answer
/// takes: the first answer carries as many whole statements as fit, at least
/// one, stays within the budget and says `more`. Asking again from the last
/// received `seq` plus 1 ends with `more: false` and gathers the ledger byte
/// for byte as stored. The stored ledger does not change.
async fn one_ledger_larger_than_the_answer_budget_is_read_in_parts_case() {
    let harness = TestHarness::new().await;
    let caller = member(&harness).await;
    let (_, _, big) = harness.new_user().await;

    let per_answer = MAX_LEDGER_ANSWER_BYTES / STATEMENT;
    let count = per_answer + 11;
    assert!(per_answer > 0, "a statement fits in the budget");
    assert!(
        count * STATEMENT > MAX_LEDGER_ANSWER_BYTES,
        "the ledger is larger than the budget"
    );
    let of_big = store(&harness, &big.id, &vec![STATEMENT; count]).await;
    let dm = new_dm(&harness, &caller.user, &big).await;

    let holders = [big.id.as_str()];
    let before = stored_ledgers(&harness, &holders).await;

    let answer = ask(&harness, &caller.token, &dm, &holders).await;
    assert_results(
        &answer,
        &[ledger_part(&of_big, 1, per_answer, true)],
        "the first answer",
    );
    let results = answer.1["results"].as_array().expect("the results");
    assert!(
        body_bytes(results) <= MAX_LEDGER_ANSWER_BYTES,
        "{} body bytes are over the budget",
        body_bytes(results)
    );

    let mut gathered = vec![Gathered::asked_from(&big.id, 1)];
    for (entry, result) in gathered.iter_mut().zip(results) {
        entry.take(result, "the first answer");
    }
    follow_more(
        &harness,
        &caller.token,
        &dm,
        &mut gathered,
        "after the first answer",
    )
    .await;
    for entry in &gathered {
        assert_rebuilt(entry, &of_big, 1, "the ledger is complete");
    }

    assert!(
        stored_ledgers(&harness, &holders).await == before,
        "a read changed the stored ledger"
    );
}

#[test]
fn a_stored_ledger_numbered_wrongly_fails_the_whole_request() {
    with_ledger(
        true,
        true,
        a_stored_ledger_numbered_wrongly_fails_the_whole_request_case(),
    )
}

/// Two stored documents whose statements do not carry the numbers 1, 2, 3 in
/// order: one skips a number (1, 3, 3) and one starts at 2. A request that
/// has either among its targets is answered 500 `InternalError` with no
/// results, alone and with a well-formed ledger before or after it in the
/// same request. The well-formed ledgers asked without them are served, and
/// no stored document changes.
async fn a_stored_ledger_numbered_wrongly_fails_the_whole_request_case() {
    let harness = TestHarness::new().await;
    let caller = member(&harness).await;
    let (_, _, sound) = harness.new_user().await;
    let (_, _, gapped) = harness.new_user().await;
    let (_, _, shifted) = harness.new_user().await;
    let caller_id = caller.user.id.as_str();
    let sound_id = sound.id.as_str();
    let gapped_id = gapped.id.as_str();
    let shifted_id = shifted.id.as_str();

    let group = new_group(&harness, &caller.user, &[&sound, &gapped, &shifted]).await;

    let own = store(&harness, caller_id, &[120]).await;
    let of_sound = store(&harness, sound_id, &[200, 300]).await;
    let of_gapped = insert_as_numbered(
        &harness,
        gapped_id,
        vec![numbered(1, 200), numbered(3, 200), numbered(3, 200)],
    )
    .await;
    let of_shifted = insert_as_numbered(
        &harness,
        shifted_id,
        vec![numbered(2, 200), numbered(3, 200)],
    )
    .await;

    let holders = [caller_id, sound_id, gapped_id, shifted_id];
    let before = stored_ledgers(&harness, &holders).await;
    assert!(
        before
            == vec![
                Some(own.clone()),
                Some(of_sound.clone()),
                Some(of_gapped),
                Some(of_shifted),
            ],
        "the documents are stored as they were built"
    );

    let answer = ask(&harness, &caller.token, &group, &[sound_id, caller_id]).await;
    assert_results(
        &answer,
        &[whole(&of_sound), whole(&own)],
        "the well-formed ledgers alone",
    );

    for (case, targets) in [
        ("the ledger with a skipped number alone", vec![gapped_id]),
        (
            "well-formed ledgers before the one with a skipped number",
            vec![sound_id, caller_id, gapped_id],
        ),
        (
            "a well-formed ledger after the one with a skipped number",
            vec![gapped_id, sound_id],
        ),
        ("the ledger that starts at 2 alone", vec![shifted_id]),
        (
            "a well-formed ledger before the one that starts at 2",
            vec![sound_id, shifted_id],
        ),
    ] {
        let answer = ask(&harness, &caller.token, &group, &targets).await;
        assert_eq!(
            answer.0,
            Status::InternalServerError,
            "{}: {}",
            case,
            error_type(&answer.1)
        );
        assert_eq!(error_type(&answer.1), "InternalError", "{}", case);
        assert!(
            answer.1.get("results").is_none(),
            "{}: no result is sent",
            case
        );
    }

    assert!(
        stored_ledgers(&harness, &holders).await == before,
        "a read changed a stored document"
    );
}
