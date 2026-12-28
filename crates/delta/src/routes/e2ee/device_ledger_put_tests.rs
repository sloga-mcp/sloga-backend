//! Route tests for `PUT /e2ee/device_ledger`: who may store a statement,
//! which statements are stored, what each answer carries and which events
//! follow. Every case reads the ledger back from the store after the answer.
//!
//! A case sets its switches through `with_ledger`, once: the config of a
//! process can be set once, and the test runner gives each test a process of
//! its own.
//!
//! The route takes ten requests in ten seconds from one session, so no case
//! sends more than nine from one.

use std::cell::RefCell;

use futures::future::join_all;
use revolt_database::{
    device_ledger::{check_genesis, check_next, statement_hash, Held, Reject, Statement},
    events::client::EventV1,
    Bot, Channel, E2EEDeviceLedger, MFATicket, User,
};
use revolt_result::{Error, ErrorType};
use rocket::http::{ContentType, Header, Status};
use serde_json::{json, Value};

use super::device_ledger_put::{after_lost_write, first_document_stands, FirstDocument, Sent};
use super::device_ledger_test_support::*;
use super::tests::{mfa_ticket, TestDevice};
use crate::util::test::{without_comments, without_whitespace, TestHarness};

/// How many requests a racing case sends at once
const RACERS: usize = 8;

/// An `E2EEDeviceLedgerUpdate` as `(user_id, root, seq)`
type LedgerEvent = (String, String, u32);

/// Hash of a statement body the way the store and the answers carry it: 64
/// lowercase hex characters
fn hash_of(signed: &Signed) -> String {
    statement_hash(&signed.body)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The answer is the error `error` with `status`
#[track_caller]
fn assert_refused(answer: &(Status, Value), status: Status, error: &str, case: &str) {
    assert_eq!(answer.0, status, "{}: {}", case, answer.1);
    assert_eq!(error_type(&answer.1), error, "{}: {}", case, answer.1);
}

/// The answer is `status` with exactly this head and no other field
#[track_caller]
fn assert_head(
    answer: &(Status, Value),
    status: Status,
    root: &str,
    seq: u32,
    hash: &str,
    unchanged: bool,
    case: &str,
) {
    assert_eq!(answer.0, status, "{}: {}", case, answer.1);
    assert_eq!(
        answer.1,
        json!({ "root": root, "seq": seq, "hash": hash, "unchanged": unchanged }),
        "{}",
        case
    );
}

/// The stored ledger of `user_id` is exactly `sent`, oldest first and byte
/// for byte, with the head fields that follow from it
async fn assert_stored(harness: &TestHarness, user_id: &str, sent: &[&Signed], case: &str) {
    let stored = stored_ledger(harness, user_id)
        .await
        .unwrap_or_else(|| panic!("{}: no ledger is stored", case));

    let hashes: Vec<String> = sent.iter().map(|signed| hash_of(signed)).collect();
    let expected: Vec<(u32, &str, &str, &str)> = sent
        .iter()
        .zip(hashes.iter())
        .zip(1u32..)
        .map(|((signed, hash), seq)| {
            (
                seq,
                signed.body.as_str(),
                signed.signature.as_str(),
                hash.as_str(),
            )
        })
        .collect();
    let rows: Vec<(u32, &str, &str, &str)> = stored
        .statements
        .iter()
        .map(|row| {
            (
                row.seq,
                row.body.as_str(),
                row.signature.as_str(),
                row.hash.as_str(),
            )
        })
        .collect();

    assert_eq!(rows, expected, "{}", case);
    assert_eq!(stored.id, user_id, "{}", case);
    assert_eq!(Some(&stored.root), hashes.first(), "{}", case);
    assert_eq!(Some(&stored.head_hash), hashes.last(), "{}", case);
    assert_eq!(stored.seq as usize, sent.len(), "{}", case);
}

/// No ledger document is stored for `user_id`
async fn assert_no_ledger(harness: &TestHarness, user_id: &str, case: &str) {
    assert_eq!(
        stored_ledger(harness, user_id).await,
        None,
        "{}: a ledger is stored",
        case
    );
}

/// Whether the MFA ticket with this token is still stored. The store answers
/// `InvalidToken` for a ticket it does not hold, and for one older than five
/// minutes; any other error from the read fails the test.
async fn ticket_exists(harness: &TestHarness, token: &str) -> bool {
    match harness.db.fetch_ticket_by_token(token).await {
        Ok(_) => true,
        Err(Error {
            error_type: ErrorType::InvalidToken,
            ..
        }) => false,
        Err(other) => panic!("the ticket read failed: {:?}", other),
    }
}

/// `DELETE /e2ee/keys/<device>` for `member`'s device from `member`'s
/// session, with a fresh MFA ticket. The answer has to be 200 and the device
/// is no longer published afterwards.
async fn revoke_device(harness: &TestHarness, member: &Member) {
    let device_id = member.device.device_id.as_str();
    let ticket = mfa_ticket(harness, &member.user.id).await;
    let response = harness
        .client
        .delete(format!("/e2ee/keys/{device_id}"))
        .header(Header::new("x-session-token", member.token.clone()))
        .header(Header::new("X-MFA-Ticket", ticket))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok, "the revocation");

    let published = harness
        .db
        .fetch_e2ee_identities(&member.user.id)
        .await
        .expect("the published devices");
    assert!(
        published.iter().all(|device| device.device_id != device_id),
        "the revoked device is still published"
    );
}

/// A device with the id and the Curve25519 key of `device` and an Ed25519
/// key of its own
fn with_another_key(device: &TestDevice) -> TestDevice {
    let mut other = TestDevice::new();
    other.device_id = device.device_id.clone();
    other.curve25519_key = device.curve25519_key.clone();
    other
}

/// An account whose one device is written straight into the directory, bound
/// to its session. The publish route does not answer while E2EE is off, so
/// the cases that switch it off start here.
async fn directory_member(harness: &TestHarness) -> Member {
    let fixture = harness.new_encrypted_user(false).await;
    let device = TestDevice {
        signing_key: fixture.device.signing_key.clone(),
        device_id: fixture.device.device_id.clone(),
        curve25519_key: fixture.device.identity.curve25519_key.clone(),
    };

    Member {
        token: fixture.session.token.clone(),
        user: fixture.user,
        session: fixture.session,
        device,
    }
}

/// The statement after `previous` that adds a new device, signed by `signer`,
/// with `edit` applied to it before the new device makes its proof
fn edited_add(previous: &Signed, signer: &TestDevice, edit: impl FnOnce(&mut Statement)) -> Signed {
    let mut statement = successor(previous, signer);
    edit(&mut statement);
    let entry = joining_entry(&statement, &TestDevice::new(), false, "joining");
    statement.entries.push(entry);

    sign_statement(&statement, signer)
}

/// `PUT /e2ee/device_ledger` with a bot token beside a session token
async fn put_with_bot_token(
    harness: &TestHarness,
    bot_token: &str,
    session_token: &str,
    signed: &Signed,
) -> (Status, Value) {
    let data = json!({
        "body": signed.body,
        "signature": signed.signature,
    });

    let response = harness
        .client
        .put("/e2ee/device_ledger")
        .header(ContentType::JSON)
        .header(Header::new("x-bot-token", bot_token.to_string()))
        .header(Header::new("x-session-token", session_token.to_string()))
        .body(data.to_string())
        .dispatch()
        .await;

    let status = response.status();
    let body = response
        .into_string()
        .await
        .and_then(|body| serde_json::from_str(&body).ok())
        .unwrap_or(Value::Null);
    (status, body)
}

/// A direct message between `first` and `second`, stored as such; its id
async fn new_dm(harness: &TestHarness, first: &User, second: &User) -> String {
    let id = ulid::Ulid::new().to_string();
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

/// A group of `owner` and `peer`; its id
async fn new_group(harness: &TestHarness, owner: &User, peer: &User) -> String {
    Channel::create_group(
        &harness.db,
        revolt_models::v0::DataCreateGroup {
            name: "g".to_string(),
            description: None,
            icon: None,
            users: std::iter::once(peer.id.clone()).collect(),
            nsfw: None,
            spoiler: None,
        },
        owner.id.clone(),
    )
    .await
    .expect("the group")
    .id()
    .to_string()
}

/// Publish a marker on `user_id`'s own topic and wait for it. The harness
/// reads every topic through one subscription and redis pub/sub is FIFO on
/// it, so once the marker is seen everything published before it is in the
/// buffer.
async fn flush(harness: &mut TestHarness, user_id: &str) {
    let marker = ulid::Ulid::new().to_string();
    EventV1::ChannelAck {
        id: marker.clone(),
        user: user_id.to_string(),
        message_id: marker.clone(),
    }
    .private(user_id.to_string())
    .await;
    harness
        .wait_for_event(&format!("{user_id}!"), |event| {
            matches!(event, EventV1::ChannelAck { message_id, .. } if message_id == &marker)
        })
        .await;
}

/// Every `E2EEDeviceLedgerUpdate` the harness has buffered on `topic`, oldest
/// first. The predicate matches nothing and only records what it is shown;
/// the call fails when the subscription lost events. Call it after `flush`,
/// and never wait for a ledger event itself: an event a wait returns is not
/// kept in the buffer.
fn ledger_events(harness: &TestHarness, topic: &str) -> Vec<LedgerEvent> {
    let seen: RefCell<Vec<LedgerEvent>> = RefCell::new(Vec::new());
    harness.assert_no_buffered_event(topic, |event| {
        if let EventV1::E2EEDeviceLedgerUpdate { user_id, root, seq } = event {
            seen.borrow_mut()
                .push((user_id.clone(), root.clone(), *seq));
        }
        false
    });
    seen.into_inner()
}

#[test]
fn the_put_is_disabled_while_e2ee_is_off() {
    with_ledger(false, true, switches_case(Some("e2ee")))
}

#[test]
fn the_put_is_disabled_while_the_ledger_is_off() {
    with_ledger(true, false, switches_case(Some("e2ee_device_ledger")))
}

#[test]
fn the_put_stores_while_both_switches_are_on() {
    with_ledger(true, true, switches_case(None))
}

/// One request under three settings: a first statement of the account's only
/// device, from the session that device is bound to, with a validated
/// ticket. With both switches on it is stored. With either switch off the
/// answer is `FeatureDisabled` naming `refused_as` and no ledger is stored.
async fn switches_case(refused_as: Option<&'static str>) {
    let harness = TestHarness::new().await;
    let owner = directory_member(&harness).await;
    let first = genesis(&owner.user.id, &owner.device);
    let ticket = mfa_ticket(&harness, &owner.user.id).await;

    let answer = put_ledger(&harness, &owner.token, Some(ticket.as_str()), &first).await;
    match refused_as {
        Some(feature) => {
            assert_refused(&answer, Status::BadRequest, "FeatureDisabled", feature);
            assert_eq!(answer.1["feature"], feature, "{}", answer.1);
            assert_no_ledger(&harness, &owner.user.id, feature).await;
        }
        None => {
            let root = hash_of(&first);
            assert_head(&answer, Status::Ok, &root, 1, &root, false, "both on");
            assert_stored(&harness, &owner.user.id, &[&first], "both on").await;
        }
    }
}

#[test]
fn a_bot_is_refused() {
    with_ledger(true, true, a_bot_is_refused_case())
}

/// A bot token beside the session of the bot's owner makes the bot the
/// caller: the answer is `IsBot`, and neither the owner nor the bot gets a
/// ledger. The statement is the owner's own first statement.
async fn a_bot_is_refused_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let bot = Bot::create(&harness.db, TestHarness::rand_string(), &owner.user, None)
        .await
        .expect("`Bot`")
        .0;
    let first = genesis(&owner.user.id, &owner.device);

    let answer = put_with_bot_token(&harness, &bot.token, &owner.token, &first).await;
    assert_refused(&answer, Status::BadRequest, "IsBot", "a bot");
    assert_no_ledger(&harness, &owner.user.id, "the owner").await;
    assert_no_ledger(&harness, &bot.id, "the bot").await;
}

#[test]
fn a_body_or_signature_of_the_wrong_size_is_refused() {
    with_ledger(
        true,
        true,
        a_body_or_signature_of_the_wrong_size_is_refused_case(),
    )
}

/// A body of 16,385 bytes, and a signature of 85 or of 87 characters, are
/// `InvalidOperation` and nothing is stored. For a first statement the checks
/// that come after the size check refuse the same requests with the same
/// answer; for a later statement without a ledger only the size check does.
/// The statement with its whole signature is stored afterwards.
async fn a_body_or_signature_of_the_wrong_size_is_refused_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let first = genesis(&owner.user.id, &owner.device);
    assert_eq!(first.signature.len(), 86);

    let long_body = sign_body(&"x".repeat(16_385), &owner.device);
    let mut short_signature = first.clone();
    short_signature.signature.truncate(85);
    let mut long_signature = first.clone();
    long_signature.signature.push('A');

    for (signed, case) in [
        (&long_body, "a body of 16,385 bytes"),
        (&short_signature, "a signature of 85 characters"),
        (&long_signature, "a signature of 87 characters"),
    ] {
        let ticket = mfa_ticket(&harness, &owner.user.id).await;
        let answer = put_ledger(&harness, &owner.token, Some(ticket.as_str()), signed).await;
        assert_refused(&answer, Status::BadRequest, "InvalidOperation", case);
        assert_no_ledger(&harness, &owner.user.id, case).await;
    }

    // A later statement while there is no ledger: with its whole signature
    // it is a 409, so here it is the size that is refused
    let whole = sign_statement(&successor(&first, &owner.device), &owner.device);
    let answer = put_ledger(&harness, &owner.token, None, &whole).await;
    assert_eq!(answer.0, Status::Conflict, "{}", answer.1);
    let mut cut = whole.clone();
    cut.signature.truncate(85);
    let case = "a later statement with a signature of 85 characters";
    let answer = put_ledger(&harness, &owner.token, None, &cut).await;
    assert_refused(&answer, Status::BadRequest, "InvalidOperation", case);
    assert_no_ledger(&harness, &owner.user.id, case).await;

    let stored = start_ledger(&harness, &owner).await;
    assert_eq!(stored.body, first.body);
    assert_eq!(stored.signature, first.signature);
}

#[test]
fn a_later_statement_naming_another_user_is_refused() {
    with_ledger(
        true,
        true,
        a_later_statement_naming_another_user_is_refused_case(),
    )
}

/// A later statement that names another account is `InvalidOperation`, and
/// both ledgers stay as they were. Each statement is signed by the caller's
/// own device, which it lists with its published key, and neither follows
/// the caller's stored head: the answer is the refusal, not a 409 with the
/// caller's head.
async fn a_later_statement_naming_another_user_is_refused_case() {
    let harness = TestHarness::new().await;
    let caller = member(&harness).await;
    let other = member(&harness).await;
    let first = start_ledger(&harness, &caller).await;
    let other_first = start_ledger(&harness, &other).await;
    let before = stored_ledger(&harness, &caller.user.id).await;
    let other_before = stored_ledger(&harness, &other.user.id).await;

    // The caller's next statement under the other account's id, with a
    // `prev` that is not the caller's head
    let mut renamed = successor(&first, &caller.device);
    renamed.user = other.user.id.clone();
    renamed.prev = [0x5a; 32];

    // The statement after the other account's first one, listing the
    // caller's device where the other account's device was
    let mut grafted = successor(&other_first, &caller.device);
    grafted.entries = Statement::parse(&first.body)
        .expect("the caller's first statement")
        .entries;

    for (statement, case) in [
        (&renamed, "the caller's statement under another id"),
        (&grafted, "a statement after the other account's head"),
    ] {
        let signed = sign_statement(statement, &caller.device);
        let parsed = Statement::parse(&signed.body).expect("a well-formed statement");
        assert_eq!(parsed.user, other.user.id, "{}", case);
        assert_eq!(parsed.signer, caller.device.device_id, "{}", case);

        let answer = put_ledger(&harness, &caller.token, None, &signed).await;
        assert_refused(&answer, Status::BadRequest, "InvalidOperation", case);
        assert_eq!(
            stored_ledger(&harness, &caller.user.id).await,
            before,
            "{}",
            case
        );
        assert_eq!(
            stored_ledger(&harness, &other.user.id).await,
            other_before,
            "{}",
            case
        );
    }
}

#[test]
fn a_first_statement_naming_another_user_is_refused() {
    with_ledger(
        true,
        true,
        a_first_statement_naming_another_user_is_refused_case(),
    )
}

/// A first statement that names another account, signed by the caller's own
/// device and sent with the caller's ticket, is `InvalidOperation`. Neither
/// account gets a ledger. The chain check for a first statement refuses the
/// same statement with the same answer, so this pins the answer and the
/// untouched store, not which check answered. The test for later statements
/// above is the one that depends on the route's own comparison of the two
/// ids.
async fn a_first_statement_naming_another_user_is_refused_case() {
    let harness = TestHarness::new().await;
    let caller = member(&harness).await;
    let (_, _, other) = harness.new_user().await;

    let first = genesis(&other.id, &caller.device);
    let ticket = mfa_ticket(&harness, &caller.user.id).await;
    let answer = put_ledger(&harness, &caller.token, Some(ticket.as_str()), &first).await;
    assert_refused(&answer, Status::BadRequest, "InvalidOperation", "another id");
    assert_no_ledger(&harness, &caller.user.id, "the caller").await;
    assert_no_ledger(&harness, &other.id, "the named account").await;
}

#[test]
fn a_statement_is_taken_only_from_the_session_of_its_signing_device() {
    with_ledger(
        true,
        true,
        a_statement_is_taken_only_from_the_session_of_its_signing_device_case(),
    )
}

/// A valid statement signed by the account's second signer device is
/// `NotAuthenticated` from the session the first device is bound to and from
/// a session bound to no device, and nothing is stored. From the session the
/// signing device is bound to it is stored.
async fn a_statement_is_taken_only_from_the_session_of_its_signing_device_case() {
    let harness = TestHarness::new().await;
    let first_device = member(&harness).await;
    let user_id = first_device.user.id.clone();
    let started = start_ledger(&harness, &first_device).await;
    let second = second_device(&harness, &first_device).await;
    let added = add_device(&started, &first_device.device, &second.device, true);
    append_ok(&harness, &first_device.token, &added).await;
    let before = stored_ledger(&harness, &user_id).await;

    let next = add_device(&added, &second.device, &TestDevice::new(), false);
    let (_, unbound) = unbound_session(&harness, &first_device).await;

    for (token, case) in [
        (&first_device.token, "the session of another device"),
        (&unbound, "a session bound to no device"),
    ] {
        let answer = put_ledger(&harness, token, None, &next).await;
        assert_refused(&answer, Status::Unauthorized, "NotAuthenticated", case);
        assert_eq!(stored_ledger(&harness, &user_id).await, before, "{}", case);
    }

    let answer = put_ledger(&harness, &second.token, None, &next).await;
    let root = hash_of(&started);
    assert_head(
        &answer,
        Status::Ok,
        &root,
        3,
        &hash_of(&next),
        false,
        "the session of the signing device",
    );
    assert_stored(&harness, &user_id, &[&started, &added, &next], "stored").await;
}

#[test]
fn a_statement_listing_another_key_for_the_bound_device_is_refused() {
    with_ledger(
        true,
        true,
        a_statement_listing_another_key_for_the_bound_device_is_refused_case(),
    )
}

/// A first statement that lists the session's device under an Ed25519 key
/// other than the one that device published, and is signed with that other
/// key, is `InvalidOperation` even with a ticket, and nothing is stored. The
/// same statement with the published key is stored.
///
/// The same holds for a later statement, over a stored ledger that lists the
/// session's device under the other key, and for a statement in which the
/// signer retires itself and lists the session's device as its successor.
/// Both pass the chain check, so only the published key speaks against them,
/// and the stored ledger stays the same. The replacement that lists the
/// published key is stored.
async fn a_statement_listing_another_key_for_the_bound_device_is_refused_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;

    let other_key = with_another_key(&owner.device);
    let first = genesis(&owner.user.id, &other_key);

    let ticket = mfa_ticket(&harness, &owner.user.id).await;
    let answer = put_ledger(&harness, &owner.token, Some(ticket.as_str()), &first).await;
    assert_refused(&answer, Status::BadRequest, "InvalidOperation", "another key");
    assert_no_ledger(&harness, &owner.user.id, "another key").await;

    let stored = start_ledger(&harness, &owner).await;
    assert_ne!(stored.body, first.body);
    assert_stored(&harness, &owner.user.id, &[&stored], "the published key").await;

    // A later statement: the ledger is written straight into the store
    let later = member(&harness).await;
    let user_id = later.user.id.clone();
    let other_key = with_another_key(&later.device);
    let first = genesis(&user_id, &other_key);
    let row = check_genesis(&user_id, &first.body, &first.signature)
        .expect("a first statement")
        .into_stored(first.body.clone(), first.signature.clone());
    let inserted = harness
        .db
        .insert_e2ee_device_ledger(&E2EEDeviceLedger::first(user_id.clone(), row))
        .await
        .expect("the insert");
    assert!(inserted, "the document was not written");
    let next = add_device(&first, &other_key, &TestDevice::new(), false);
    let held = Held::from_stored(&first.body).expect("the stored head");
    assert!(check_next(&held, &next.body, &next.signature).is_ok());

    let answer = put_ledger(&harness, &later.token, None, &next).await;
    let case = "another key, a later statement";
    assert_refused(&answer, Status::BadRequest, "InvalidOperation", case);
    assert_stored(&harness, &user_id, &[&first], case).await;

    // A replacement: the new device takes the signer's place
    let old = member(&harness).await;
    let user_id = old.user.id.clone();
    let started = start_ledger(&harness, &old).await;
    let new = second_device(&harness, &old).await;
    let replaced = replace_signer(&started, &old.device, &with_another_key(&new.device));
    let held = Held::from_stored(&started.body).expect("the stored head");
    assert!(check_next(&held, &replaced.body, &replaced.signature).is_ok());

    let answer = put_ledger(&harness, &new.token, None, &replaced).await;
    let case = "another key, a replacement";
    assert_refused(&answer, Status::BadRequest, "InvalidOperation", case);
    assert_stored(&harness, &user_id, &[&started], case).await;

    let replaced = replace_signer(&started, &old.device, &new.device);
    append_ok(&harness, &new.token, &replaced).await;
    let case = "the published key, a replacement";
    assert_stored(&harness, &user_id, &[&started, &replaced], case).await;
}

#[test]
fn a_replacement_is_taken_only_from_the_session_of_the_new_device() {
    with_ledger(
        true,
        true,
        a_replacement_is_taken_only_from_the_session_of_the_new_device_case(),
    )
}

/// A statement in which the signer retires itself and a new signer device
/// takes its place, signed by the retiring signer. Naming a device the
/// account has not published it is `InvalidOperation` from either session.
/// Naming the published new device it is `NotAuthenticated` from the retiring
/// signer's session and stored from the new device's session. It is stored
/// from there as well once the retiring signer has been revoked and is no
/// longer a published device.
async fn a_replacement_is_taken_only_from_the_session_of_the_new_device_case() {
    let harness = TestHarness::new().await;
    let old = member(&harness).await;
    let user_id = old.user.id.clone();
    let started = start_ledger(&harness, &old).await;
    let new = second_device(&harness, &old).await;
    let before = stored_ledger(&harness, &user_id).await;
    let root = hash_of(&started);

    let unpublished = replace_signer(&started, &old.device, &TestDevice::new());
    assert!(Statement::parse(&unpublished.body)
        .expect("a well-formed statement")
        .is_replace_shape());
    for (token, case) in [
        (&old.token, "an unpublished device, the old session"),
        (&new.token, "an unpublished device, the new session"),
    ] {
        let answer = put_ledger(&harness, token, None, &unpublished).await;
        assert_refused(&answer, Status::BadRequest, "InvalidOperation", case);
        assert_eq!(stored_ledger(&harness, &user_id).await, before, "{}", case);
    }

    let replaced = replace_signer(&started, &old.device, &new.device);
    let answer = put_ledger(&harness, &old.token, None, &replaced).await;
    assert_refused(
        &answer,
        Status::Unauthorized,
        "NotAuthenticated",
        "the retiring signer's session",
    );
    assert_eq!(stored_ledger(&harness, &user_id).await, before);

    let answer = put_ledger(&harness, &new.token, None, &replaced).await;
    assert_head(
        &answer,
        Status::Ok,
        &root,
        2,
        &hash_of(&replaced),
        false,
        "the new device's session",
    );
    assert_stored(&harness, &user_id, &[&started, &replaced], "stored").await;

    // Another account, whose old device is revoked before the statement
    let old = member(&harness).await;
    let started = start_ledger(&harness, &old).await;
    let new = second_device(&harness, &old).await;
    revoke_device(&harness, &old).await;

    let replaced = replace_signer(&started, &old.device, &new.device);
    let answer = put_ledger(&harness, &new.token, None, &replaced).await;
    let case = "the retiring signer is no longer published";
    assert_head(
        &answer,
        Status::Ok,
        &hash_of(&started),
        2,
        &hash_of(&replaced),
        false,
        case,
    );
    assert_stored(&harness, &old.user.id, &[&started, &replaced], case).await;
}

#[test]
fn a_first_statement_needs_a_validated_ticket() {
    with_ledger(true, true, a_first_statement_needs_a_validated_ticket_case())
}

/// With no ledger yet, a first statement without a ticket, and one with a
/// ticket that was never validated, are `InvalidToken` and nothing is
/// stored. With a validated ticket the answer is 200 with the new head and
/// `unchanged: false`, and the store holds that one statement.
async fn a_first_statement_needs_a_validated_ticket_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let first = genesis(&owner.user.id, &owner.device);
    let root = hash_of(&first);

    let answer = put_ledger(&harness, &owner.token, None, &first).await;
    assert_refused(&answer, Status::Unauthorized, "InvalidToken", "no ticket");
    assert_no_ledger(&harness, &owner.user.id, "no ticket").await;

    let unvalidated = MFATicket::new(owner.user.id.clone(), false);
    unvalidated.save(&harness.db).await.expect("`MFATicket`");
    let answer = put_ledger(&harness, &owner.token, Some(unvalidated.token.as_str()), &first).await;
    assert_refused(
        &answer,
        Status::Unauthorized,
        "InvalidToken",
        "a ticket that was not validated",
    );
    assert_no_ledger(&harness, &owner.user.id, "a ticket that was not validated").await;

    let ticket = mfa_ticket(&harness, &owner.user.id).await;
    let answer = put_ledger(&harness, &owner.token, Some(ticket.as_str()), &first).await;
    assert_head(&answer, Status::Ok, &root, 1, &root, false, "a validated ticket");
    assert_stored(&harness, &owner.user.id, &[&first], "a validated ticket").await;
}

#[test]
fn a_first_statement_whose_signature_does_not_verify_is_refused() {
    with_ledger(
        true,
        true,
        a_first_statement_whose_signature_does_not_verify_is_refused_case(),
    )
}

/// A first statement with a signature made by another key, and one with 86
/// characters that are not a signature at all, are `InvalidOperation` even
/// with a ticket, and nothing is stored. Once a ledger exists, the statement
/// that started it and another first statement are `InvalidOperation` too
/// when another key made their signature: neither is answered with the
/// stored head, and the ledger stays the same.
async fn a_first_statement_whose_signature_does_not_verify_is_refused_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let first = genesis(&owner.user.id, &owner.device);

    let by_another_key = sign_body(&first.body, &TestDevice::new());
    let no_signature = Signed {
        body: first.body.clone(),
        signature: "!".repeat(86),
    };

    for (signed, case) in [
        (&by_another_key, "a signature by another key"),
        (&no_signature, "86 characters that are not base64"),
    ] {
        let ticket = mfa_ticket(&harness, &owner.user.id).await;
        let answer = put_ledger(&harness, &owner.token, Some(ticket.as_str()), signed).await;
        assert_refused(&answer, Status::BadRequest, "InvalidOperation", case);
        assert_no_ledger(&harness, &owner.user.id, case).await;
    }

    let stored = start_ledger(&harness, &owner).await;
    assert_eq!(stored.body, first.body);
    let mut statement = Statement::parse(&first.body).expect("the first statement");
    statement.at += 1;
    let another = sign_statement(&statement, &TestDevice::new());
    for (signed, case) in [
        (&by_another_key, "the stored statement, a signature by another key"),
        (&another, "another first statement, a signature by another key"),
    ] {
        let answer = put_ledger(&harness, &owner.token, None, signed).await;
        assert_refused(&answer, Status::BadRequest, "InvalidOperation", case);
        assert_stored(&harness, &owner.user.id, &[&stored], case).await;
    }
}

#[test]
fn a_first_statement_sent_again_is_unchanged_and_another_one_conflicts() {
    with_ledger(
        true,
        true,
        a_first_statement_sent_again_is_unchanged_and_another_one_conflicts_case(),
    )
}

/// Once a ledger exists, its first statement sent again without a ticket is
/// 200 `unchanged: true` with the stored head, and another first statement
/// by the same device is 409 with the stored head, with a ticket or without
/// one. The stored document is the same after each. After a second statement
/// the first one sent again answers the head as it then is.
async fn a_first_statement_sent_again_is_unchanged_and_another_one_conflicts_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let user_id = owner.user.id.clone();
    let first = start_ledger(&harness, &owner).await;
    let root = hash_of(&first);
    let before = stored_ledger(&harness, &user_id).await;

    let answer = put_ledger(&harness, &owner.token, None, &first).await;
    assert_head(&answer, Status::Ok, &root, 1, &root, true, "sent again");
    assert_eq!(stored_ledger(&harness, &user_id).await, before, "sent again");

    let mut statement = Statement::parse(&first.body).expect("the first statement");
    statement.at += 1;
    let another = sign_statement(&statement, &owner.device);
    let ticket = mfa_ticket(&harness, &user_id).await;
    for (ticket, case) in [
        (None, "another first statement"),
        (Some(ticket.as_str()), "another first statement, ticket"),
    ] {
        let answer = put_ledger(&harness, &owner.token, ticket, &another).await;
        assert_head(&answer, Status::Conflict, &root, 1, &root, false, case);
        assert_eq!(stored_ledger(&harness, &user_id).await, before, "{}", case);
    }

    let added = add_device(&first, &owner.device, &TestDevice::new(), false);
    append_ok(&harness, &owner.token, &added).await;
    let answer = put_ledger(&harness, &owner.token, None, &first).await;
    assert_head(
        &answer,
        Status::Ok,
        &root,
        2,
        &hash_of(&added),
        true,
        "sent again after a second statement",
    );
    assert_stored(&harness, &user_id, &[&first, &added], "after").await;
}

#[test]
fn a_first_statement_is_refused_while_two_devices_are_published() {
    with_ledger(
        true,
        true,
        a_first_statement_is_refused_while_two_devices_are_published_case(),
    )
}

/// While the account has two published devices, a first statement by either
/// of them, from its own session and with a ticket, is `InvalidOperation`
/// and nothing is stored. The ticket sent with it is gone afterwards.
/// Without a ticket the same statement is `InvalidToken`: the missing ticket
/// is reported before the second device.
async fn a_first_statement_is_refused_while_two_devices_are_published_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let second = second_device(&harness, &owner).await;

    for (signer, case) in [(&owner, "the first device"), (&second, "the second device")] {
        let first = genesis(&owner.user.id, &signer.device);
        let answer = put_ledger(&harness, &signer.token, None, &first).await;
        assert_refused(&answer, Status::Unauthorized, "InvalidToken", case);
        assert_no_ledger(&harness, &owner.user.id, case).await;

        let ticket = mfa_ticket(&harness, &owner.user.id).await;
        assert!(
            ticket_exists(&harness, &ticket).await,
            "{}: before the request",
            case
        );
        let answer = put_ledger(&harness, &signer.token, Some(ticket.as_str()), &first).await;
        assert_refused(&answer, Status::BadRequest, "InvalidOperation", case);
        assert_no_ledger(&harness, &owner.user.id, case).await;

        // The guard claims a ticket before the route decides
        assert!(
            !ticket_exists(&harness, &ticket).await,
            "{}: the ticket that was sent is still stored",
            case
        );
    }
}

#[test]
fn a_later_statement_without_a_ledger_conflicts_with_the_empty_head() {
    with_ledger(
        true,
        true,
        a_later_statement_without_a_ledger_conflicts_with_the_empty_head_case(),
    )
}

/// A second statement for an account that has no ledger is 409, and the
/// answer writes `root` and `hash` as `null` and `seq` as 0 rather than
/// leaving them out. Nothing is stored.
async fn a_later_statement_without_a_ledger_conflicts_with_the_empty_head_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let first = genesis(&owner.user.id, &owner.device);
    let next = add_device(&first, &owner.device, &TestDevice::new(), false);

    let answer = put_ledger(&harness, &owner.token, None, &next).await;
    assert_eq!(answer.0, Status::Conflict, "{}", answer.1);
    assert_eq!(
        answer.1,
        json!({ "root": null, "seq": 0, "hash": null, "unchanged": false })
    );
    assert_no_ledger(&harness, &owner.user.id, "no ledger").await;
}

#[test]
fn a_stored_document_that_disagrees_with_itself_is_a_server_error() {
    with_ledger(
        true,
        true,
        a_stored_document_that_disagrees_with_itself_is_a_server_error_case(),
    )
}

/// A document whose `head_hash`, `root` or `seq` is not what its one stored
/// statement gives is written straight into the store. A valid next
/// statement is then `InternalError` (500) and the document stays as it was
/// written. With the document as the route stored it, the same statement is
/// stored.
async fn a_stored_document_that_disagrees_with_itself_is_a_server_error_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let user_id = owner.user.id.clone();
    let first = start_ledger(&harness, &owner).await;
    let next = add_device(&first, &owner.device, &TestDevice::new(), false);
    let good = stored_ledger(&harness, &user_id)
        .await
        .expect("the stored ledger");

    let mut wrong_head = good.clone();
    wrong_head.head_hash = "ab".repeat(32);
    let mut wrong_root = good.clone();
    wrong_root.root = "ab".repeat(32);
    let mut wrong_seq = good.clone();
    wrong_seq.seq = 2;

    for (document, case) in [
        (wrong_head, "another head_hash"),
        (wrong_root, "another root"),
        (wrong_seq, "another seq"),
    ] {
        harness
            .db
            .delete_e2ee_device_ledger(&user_id)
            .await
            .expect("the delete");
        let inserted = harness
            .db
            .insert_e2ee_device_ledger(&document)
            .await
            .expect("the insert");
        assert!(inserted, "{}: the document was not written", case);
        let before = stored_ledger(&harness, &user_id).await;
        assert!(before.is_some(), "{}: the document is not stored", case);

        let answer = put_ledger(&harness, &owner.token, None, &next).await;
        assert_refused(&answer, Status::InternalServerError, "InternalError", case);
        assert_eq!(stored_ledger(&harness, &user_id).await, before, "{}", case);
    }

    harness
        .db
        .delete_e2ee_device_ledger(&user_id)
        .await
        .expect("the delete");
    let inserted = harness
        .db
        .insert_e2ee_device_ledger(&good)
        .await
        .expect("the insert");
    assert!(inserted, "the document was not written back");
    append_ok(&harness, &owner.token, &next).await;
    assert_stored(&harness, &user_id, &[&first, &next], "the good document").await;
}

#[test]
fn the_newest_statement_sent_again_is_unchanged() {
    with_ledger(true, true, the_newest_statement_sent_again_is_unchanged_case())
}

/// The newest stored statement sent again, body and signature as stored, is
/// 200 `unchanged: true` with the stored head. The same body with another
/// signature string is 409 with the stored head. The stored document is the
/// same after each.
async fn the_newest_statement_sent_again_is_unchanged_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let user_id = owner.user.id.clone();
    let first = start_ledger(&harness, &owner).await;
    let added = add_device(&first, &owner.device, &TestDevice::new(), false);
    append_ok(&harness, &owner.token, &added).await;
    let root = hash_of(&first);
    let head = hash_of(&added);
    let before = stored_ledger(&harness, &user_id).await;

    let answer = put_ledger(&harness, &owner.token, None, &added).await;
    assert_head(&answer, Status::Ok, &root, 2, &head, true, "sent again");
    assert_eq!(stored_ledger(&harness, &user_id).await, before, "sent again");

    let resigned = sign_body(&added.body, &TestDevice::new());
    assert_eq!(resigned.body, added.body);
    assert_ne!(resigned.signature, added.signature);
    let answer = put_ledger(&harness, &owner.token, None, &resigned).await;
    assert_head(
        &answer,
        Status::Conflict,
        &root,
        2,
        &head,
        false,
        "the same body with another signature",
    );
    assert_eq!(stored_ledger(&harness, &user_id).await, before, "resigned");
}

#[test]
fn a_statement_that_does_not_follow_the_head_conflicts() {
    with_ledger(
        true,
        true,
        a_statement_that_does_not_follow_the_head_conflicts_case(),
    )
}

/// A statement that adds a device and differs from one the route stores in
/// one field only: a `seq` one too high, another `root`, or another `prev`.
/// Each is 409 with the stored head and the stored document stays the same,
/// and so is the first of them under a signature another key made: the place
/// in the ledger is compared before the signature is checked. The statement
/// with none of the three changed is stored.
async fn a_statement_that_does_not_follow_the_head_conflicts_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let user_id = owner.user.id.clone();
    let first = start_ledger(&harness, &owner).await;
    let root = hash_of(&first);
    let before = stored_ledger(&harness, &user_id).await;

    let skipped = edited_add(&first, &owner.device, |statement| statement.seq += 1);
    let skipped_resigned = sign_body(&skipped.body, &TestDevice::new());
    assert_ne!(skipped_resigned.signature, skipped.signature);
    let other_root = edited_add(&first, &owner.device, |statement| {
        statement.root = [0x11; 32]
    });
    let other_prev = edited_add(&first, &owner.device, |statement| {
        statement.prev = [0x22; 32]
    });

    for (signed, case) in [
        (&skipped, "a skipped number"),
        (&skipped_resigned, "a skipped number, a signature by another key"),
        (&other_root, "another root"),
        (&other_prev, "another prev"),
    ] {
        assert!(
            Statement::parse(&signed.body).is_ok(),
            "{}: not well formed",
            case
        );
        let answer = put_ledger(&harness, &owner.token, None, signed).await;
        assert_head(&answer, Status::Conflict, &root, 1, &root, false, case);
        assert_eq!(stored_ledger(&harness, &user_id).await, before, "{}", case);
    }

    let following = edited_add(&first, &owner.device, |_| {});
    append_ok(&harness, &owner.token, &following).await;
    assert_stored(&harness, &user_id, &[&first, &following], "following").await;
}

#[test]
fn a_statement_the_chain_check_refuses_is_not_stored() {
    with_ledger(
        true,
        true,
        a_statement_the_chain_check_refuses_is_not_stored_case(),
    )
}

/// Four statements that are well formed, follow the stored head and come
/// from the session of their signing device, each refused by the chain check
/// for the reason named beside it: a device without the signer role that
/// gives itself the role, a signature by another key, a removal and an
/// addition in one statement, and an added device whose proof was made by
/// another key. Each is `InvalidOperation` and the stored document stays the
/// same. The statement whose signature was swapped is stored once it carries
/// its own signature.
async fn a_statement_the_chain_check_refuses_is_not_stored_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let user_id = owner.user.id.clone();
    let first = start_ledger(&harness, &owner).await;
    let second = second_device(&harness, &owner).await;
    let added = add_device(&first, &owner.device, &second.device, false);
    append_ok(&harness, &owner.token, &added).await;
    let before = stored_ledger(&harness, &user_id).await;
    let head = Held::from_stored(&added.body).expect("the stored head");

    // The second device, listed without the signer role, signs a statement
    // that gives it the role
    let mut promoted = successor(&added, &second.device);
    for entry in promoted.entries.iter_mut() {
        if entry.device_id == second.device.device_id {
            entry.is_signer = true;
        }
    }
    let self_promotion = sign_statement(&promoted, &second.device);

    // A valid next statement under a signature by the second device
    let valid = add_device(&added, &owner.device, &TestDevice::new(), false);
    let other_signature = sign_body(&valid.body, &second.device);

    // The second device removed and a new device added at once
    let mut two = successor(&added, &owner.device);
    let seq = two.seq;
    for entry in two.entries.iter_mut() {
        if entry.device_id == second.device.device_id {
            entry.active = false;
            entry.removed_seq = seq;
        }
    }
    let entry = joining_entry(&two, &TestDevice::new(), false, "joining");
    two.entries.push(entry);
    let two_changes = sign_statement(&two, &owner.device);

    // A new device listed with the proof of yet another device
    let mut mismatched = successor(&added, &owner.device);
    let mut entry = joining_entry(&mismatched, &TestDevice::new(), false, "joining");
    entry.proof = joining_entry(&mismatched, &TestDevice::new(), false, "another").proof;
    mismatched.entries.push(entry);
    let other_proof = sign_statement(&mismatched, &owner.device);

    for (signed, token, reason, case) in [
        (
            &self_promotion,
            &second.token,
            Reject::SignerStanding,
            "a device that gives itself the signer role",
        ),
        (
            &other_signature,
            &owner.token,
            Reject::Signature,
            "a signature by another key",
        ),
        (
            &two_changes,
            &owner.token,
            Reject::Kind,
            "a removal and an addition at once",
        ),
        (
            &other_proof,
            &owner.token,
            Reject::JoinProof,
            "a proof made by another key",
        ),
    ] {
        assert_eq!(
            check_next(&head, &signed.body, &signed.signature).err(),
            Some(reason),
            "{}",
            case
        );

        let answer = put_ledger(&harness, token, None, signed).await;
        assert_refused(&answer, Status::BadRequest, "InvalidOperation", case);
        assert_eq!(stored_ledger(&harness, &user_id).await, before, "{}", case);
    }

    append_ok(&harness, &owner.token, &valid).await;
    assert_stored(&harness, &user_id, &[&first, &added, &valid], "valid").await;
}

#[test]
fn statements_racing_for_one_place_store_exactly_one() {
    with_ledger(
        true,
        true,
        statements_racing_for_one_place_store_exactly_one_case(),
    )
}

/// Eight different valid statements for the same place in the ledger, sent
/// at once from one session: one is answered 200 `unchanged: false`, the
/// other seven 409 with the head the stored one made. The store holds the
/// first statement and that one, and the account's own topic gets one event
/// for it.
async fn statements_racing_for_one_place_store_exactly_one_case() {
    let mut harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let user_id = owner.user.id.clone();
    let first = start_ledger(&harness, &owner).await;
    let root = hash_of(&first);

    let candidates: Vec<Signed> = (0..RACERS)
        .map(|_| add_device(&first, &owner.device, &TestDevice::new(), false))
        .collect();
    let answers = join_all(
        candidates
            .iter()
            .map(|signed| put_ledger(&harness, &owner.token, None, signed)),
    )
    .await;

    let accepted = answers
        .iter()
        .filter(|answer| answer.0 == Status::Ok)
        .count();
    let conflicts = answers
        .iter()
        .filter(|answer| answer.0 == Status::Conflict)
        .count();
    assert_eq!((accepted, conflicts), (1, RACERS - 1), "{:?}", answers);

    let winner = answers
        .iter()
        .position(|answer| answer.0 == Status::Ok)
        .expect("one statement is stored");
    let head = hash_of(&candidates[winner]);
    for (index, answer) in answers.iter().enumerate() {
        if index == winner {
            assert_head(answer, Status::Ok, &root, 2, &head, false, "the stored one");
        } else {
            assert_head(answer, Status::Conflict, &root, 2, &head, false, "the rest");
        }
    }
    assert_stored(&harness, &user_id, &[&first, &candidates[winner]], "after").await;

    flush(&mut harness, &user_id).await;
    let expected: Vec<LedgerEvent> =
        vec![(user_id.clone(), root.clone(), 1), (user_id.clone(), root, 2)];
    assert_eq!(ledger_events(&harness, &format!("{user_id}!")), expected);
}

#[test]
fn one_statement_sent_many_times_at_once_is_stored_once() {
    with_ledger(
        true,
        true,
        one_statement_sent_many_times_at_once_is_stored_once_case(),
    )
}

/// The same valid statement sent eight times at once from one session: every
/// answer is 200 with the same head, one with `unchanged: false` and seven
/// with `unchanged: true`. The store holds the statement once, and the
/// account's own topic gets one event for it.
async fn one_statement_sent_many_times_at_once_is_stored_once_case() {
    let mut harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let user_id = owner.user.id.clone();
    let first = start_ledger(&harness, &owner).await;
    let root = hash_of(&first);
    let added = add_device(&first, &owner.device, &TestDevice::new(), false);
    let head = hash_of(&added);

    let answers =
        join_all((0..RACERS).map(|_| put_ledger(&harness, &owner.token, None, &added))).await;

    let stored_now = answers
        .iter()
        .filter(|answer| answer.1["unchanged"] == false)
        .count();
    let unchanged = answers
        .iter()
        .filter(|answer| answer.1["unchanged"] == true)
        .count();
    assert_eq!((stored_now, unchanged), (1, RACERS - 1), "{:?}", answers);
    for answer in &answers {
        let unchanged = answer.1["unchanged"] == true;
        assert_head(answer, Status::Ok, &root, 2, &head, unchanged, "each answer");
    }
    assert_stored(&harness, &user_id, &[&first, &added], "after").await;

    flush(&mut harness, &user_id).await;
    let expected: Vec<LedgerEvent> =
        vec![(user_id.clone(), root.clone(), 1), (user_id.clone(), root, 2)];
    assert_eq!(ledger_events(&harness, &format!("{user_id}!")), expected);
}

#[test]
fn first_statements_racing_store_exactly_one() {
    with_ledger(true, true, first_statements_racing_store_exactly_one_case())
}

/// Eight different first statements by the account's only device, each with
/// a ticket of its own, sent at once: one is answered 200 `unchanged:
/// false`, the other seven 409 with the head the stored one made. The store
/// holds that one statement, and the account's own topic gets one event.
async fn first_statements_racing_store_exactly_one_case() {
    let mut harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let user_id = owner.user.id.clone();

    let template = genesis(&user_id, &owner.device);
    let mut candidates: Vec<(Signed, String)> = Vec::new();
    for offset in 0..RACERS as u64 {
        let mut statement = Statement::parse(&template.body).expect("the first statement");
        statement.at += offset;
        let ticket = mfa_ticket(&harness, &user_id).await;
        candidates.push((sign_statement(&statement, &owner.device), ticket));
    }

    let answers = join_all(candidates.iter().map(|(signed, ticket)| {
        put_ledger(&harness, &owner.token, Some(ticket.as_str()), signed)
    }))
    .await;

    let accepted = answers
        .iter()
        .filter(|answer| answer.0 == Status::Ok)
        .count();
    let conflicts = answers
        .iter()
        .filter(|answer| answer.0 == Status::Conflict)
        .count();
    assert_eq!((accepted, conflicts), (1, RACERS - 1), "{:?}", answers);

    let winner = answers
        .iter()
        .position(|answer| answer.0 == Status::Ok)
        .expect("one statement is stored");
    let root = hash_of(&candidates[winner].0);
    for (index, answer) in answers.iter().enumerate() {
        if index == winner {
            assert_head(answer, Status::Ok, &root, 1, &root, false, "the stored one");
        } else {
            assert_head(answer, Status::Conflict, &root, 1, &root, false, "the rest");
        }
    }
    assert_stored(&harness, &user_id, &[&candidates[winner].0], "after").await;

    flush(&mut harness, &user_id).await;
    let expected: Vec<LedgerEvent> = vec![(user_id.clone(), root, 1)];
    assert_eq!(ledger_events(&harness, &format!("{user_id}!")), expected);
}

#[test]
fn a_stored_statement_sends_one_event_and_nothing_else_sends_any() {
    with_ledger(
        true,
        true,
        a_stored_statement_sends_one_event_and_nothing_else_sends_any_case(),
    )
}

/// Each stored statement sends exactly one `E2EEDeviceLedgerUpdate` with the
/// account's id, the root and the new `seq` to the account's own topic, to
/// its direct message and to its group. A statement answered `unchanged`,
/// one answered 409 and one refused send none. A conversation the account is
/// not in and the own topic of the other person get none at any point.
async fn a_stored_statement_sends_one_event_and_nothing_else_sends_any_case() {
    let mut harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let user_id = owner.user.id.clone();
    let (_, _, peer) = harness.new_user().await;
    let (_, _, stranger) = harness.new_user().await;
    let reached = [
        format!("{user_id}!"),
        new_dm(&harness, &owner.user, &peer).await,
        new_group(&harness, &owner.user, &peer).await,
    ];
    let not_reached = [
        format!("{}!", peer.id),
        new_dm(&harness, &peer, &stranger).await,
    ];

    let first = start_ledger(&harness, &owner).await;
    let root = hash_of(&first);
    let after_first: Vec<LedgerEvent> = vec![(user_id.clone(), root.clone(), 1)];
    flush(&mut harness, &user_id).await;
    for topic in &reached {
        assert_eq!(ledger_events(&harness, topic), after_first, "{}", topic);
    }

    // Unchanged, a conflict and a refusal
    let answer = put_ledger(&harness, &owner.token, None, &first).await;
    assert_head(&answer, Status::Ok, &root, 1, &root, true, "sent again");

    let mut statement = Statement::parse(&first.body).expect("the first statement");
    statement.at += 1;
    let another = sign_statement(&statement, &owner.device);
    let answer = put_ledger(&harness, &owner.token, None, &another).await;
    assert_head(&answer, Status::Conflict, &root, 1, &root, false, "another");

    let added = add_device(&first, &owner.device, &TestDevice::new(), false);
    let other_signature = sign_body(&added.body, &TestDevice::new());
    let answer = put_ledger(&harness, &owner.token, None, &other_signature).await;
    assert_refused(&answer, Status::BadRequest, "InvalidOperation", "refused");

    flush(&mut harness, &user_id).await;
    for topic in &reached {
        assert_eq!(ledger_events(&harness, topic), after_first, "{}", topic);
    }

    // A second stored statement, then the same statement again
    append_ok(&harness, &owner.token, &added).await;
    let answer = put_ledger(&harness, &owner.token, None, &added).await;
    assert_head(
        &answer,
        Status::Ok,
        &root,
        2,
        &hash_of(&added),
        true,
        "the newest sent again",
    );

    let after_second: Vec<LedgerEvent> = vec![
        (user_id.clone(), root.clone(), 1),
        (user_id.clone(), root.clone(), 2),
    ];
    let none: Vec<LedgerEvent> = Vec::new();
    flush(&mut harness, &user_id).await;
    for topic in &reached {
        assert_eq!(ledger_events(&harness, topic), after_second, "{}", topic);
    }
    for topic in &not_reached {
        assert_eq!(ledger_events(&harness, topic), none, "{}", topic);
    }
    assert_stored(&harness, &user_id, &[&first, &added], "after").await;
}

#[test]
fn stored_statements_read_back_byte_for_byte() {
    with_ledger(true, true, stored_statements_read_back_byte_for_byte_case())
}

/// Three statements stored through the route (a first one, a device added,
/// that device removed) are in the store and in the answer of
/// `GET /e2ee/device_ledger/<own id>` with the bodies and signatures that
/// were sent, byte for byte and in order, under the root and head hash of
/// those bytes. A body the parser accepts has one byte form and a signature
/// one spelling, so text written again from the parsed statement would read
/// back the same: this shows that what was sent is what is read, not which
/// of the two was stored.
async fn stored_statements_read_back_byte_for_byte_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let user_id = owner.user.id.clone();
    let joining = TestDevice::new();

    let first = start_ledger(&harness, &owner).await;
    let added = add_device(&first, &owner.device, &joining, false);
    append_ok(&harness, &owner.token, &added).await;
    let removed = remove_device(&added, &owner.device, &joining.device_id);
    append_ok(&harness, &owner.token, &removed).await;

    let sent = [&first, &added, &removed];
    assert_stored(&harness, &user_id, &sent, "the store").await;

    let (status, body) = get_ledger(&harness, &owner.token, &user_id, None).await;
    assert_eq!(status, Status::Ok, "{}", body);
    assert_eq!(body["root"].as_str(), Some(hash_of(&first).as_str()));
    assert_eq!(body["hash"].as_str(), Some(hash_of(&removed).as_str()));
    assert_eq!(body["seq"], 3, "{}", body);

    let statements = body["statements"].as_array().expect("the statements");
    assert_eq!(statements.len(), sent.len(), "{}", body);
    for ((read, signed), seq) in statements.iter().zip(sent.iter()).zip(1u32..) {
        assert_eq!(read["seq"], seq, "{}", read);
        assert_eq!(read["body"].as_str(), Some(signed.body.as_str()));
        assert_eq!(read["signature"].as_str(), Some(signed.signature.as_str()));
    }
}

#[test]
fn revoking_a_device_leaves_the_ledger_as_it_is() {
    with_ledger(
        true,
        true,
        revoking_a_device_leaves_the_ledger_as_it_is_case(),
    )
}

/// A ledger lists two published devices. When one of them is revoked through
/// its own route, and then the other, the stored document stays the same: a
/// revoked device leaves the ledger only by a statement that removes it.
async fn revoking_a_device_leaves_the_ledger_as_it_is_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let user_id = owner.user.id.clone();
    let first = start_ledger(&harness, &owner).await;
    let second = second_device(&harness, &owner).await;
    let added = add_device(&first, &owner.device, &second.device, true);
    append_ok(&harness, &owner.token, &added).await;
    let before = stored_ledger(&harness, &user_id).await;

    for (revoked, case) in [(&second, "the second device"), (&owner, "the last device")] {
        revoke_device(&harness, revoked).await;
        assert_eq!(stored_ledger(&harness, &user_id).await, before, "{}", case);
        assert_stored(&harness, &user_id, &[&first, &added], case).await;
    }
}

#[test]
fn a_ticket_sent_while_the_ledger_is_off_is_spent() {
    with_ledger(
        true,
        false,
        a_ticket_sent_while_the_ledger_is_off_is_spent_case(),
    )
}

/// With the ledger switched off, a validated ticket sent with a first
/// statement is gone after the `FeatureDisabled` answer: the ticket is
/// consumed before the route looks at its switches. A ticket that was not
/// sent is still there, and no ledger is stored.
async fn a_ticket_sent_while_the_ledger_is_off_is_spent_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let first = genesis(&owner.user.id, &owner.device);
    let sent = mfa_ticket(&harness, &owner.user.id).await;
    let kept = mfa_ticket(&harness, &owner.user.id).await;
    assert!(ticket_exists(&harness, &sent).await, "before the request");

    let answer = put_ledger(&harness, &owner.token, Some(sent.as_str()), &first).await;
    assert_refused(&answer, Status::BadRequest, "FeatureDisabled", "ledger off");
    assert_eq!(answer.1["feature"], "e2ee_device_ledger", "{}", answer.1);

    assert!(
        !ticket_exists(&harness, &sent).await,
        "the ticket that was sent is still stored"
    );
    assert!(
        ticket_exists(&harness, &kept).await,
        "a ticket that was not sent is gone"
    );
    assert_no_ledger(&harness, &owner.user.id, "ledger off").await;
}

#[test]
fn a_ticket_sent_with_a_later_statement_is_spent() {
    with_ledger(
        true,
        true,
        a_ticket_sent_with_a_later_statement_is_spent_case(),
    )
}

/// A later statement needs no ticket, and a validated ticket sent with one
/// is gone afterwards all the same: after a statement answered 409 and after
/// one that is stored. A ticket that was not sent is still there.
async fn a_ticket_sent_with_a_later_statement_is_spent_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let user_id = owner.user.id.clone();
    let first = start_ledger(&harness, &owner).await;
    let root = hash_of(&first);
    let added = add_device(&first, &owner.device, &TestDevice::new(), false);
    let too_early = add_device(&added, &owner.device, &TestDevice::new(), false);
    let kept = mfa_ticket(&harness, &user_id).await;

    let ticket = mfa_ticket(&harness, &user_id).await;
    assert!(ticket_exists(&harness, &ticket).await, "before the request");
    let answer = put_ledger(&harness, &owner.token, Some(ticket.as_str()), &too_early).await;
    assert_head(&answer, Status::Conflict, &root, 1, &root, false, "too early");
    assert!(
        !ticket_exists(&harness, &ticket).await,
        "the ticket sent with a statement answered 409 is still stored"
    );
    assert_stored(&harness, &user_id, &[&first], "too early").await;

    let ticket = mfa_ticket(&harness, &user_id).await;
    let answer = put_ledger(&harness, &owner.token, Some(ticket.as_str()), &added).await;
    assert_head(
        &answer,
        Status::Ok,
        &root,
        2,
        &hash_of(&added),
        false,
        "the next statement",
    );
    assert!(
        !ticket_exists(&harness, &ticket).await,
        "the ticket sent with a stored statement is still stored"
    );
    assert_stored(&harness, &user_id, &[&first, &added], "stored").await;

    assert!(
        ticket_exists(&harness, &kept).await,
        "a ticket that was not sent is gone"
    );
}

#[test]
fn a_first_document_stands_only_while_its_device_is_published() {
    with_ledger(
        true,
        true,
        a_first_document_stands_only_while_its_device_is_published_case(),
    )
}

/// `first_document_stands`, called directly. For a device the account has
/// published it answers `Stands` and the account's document stays. For a
/// device id nobody published, and for a device that another account
/// published, it answers `Removed` and the account's document is gone. For
/// such a device it answers `MovedOn` and removes nothing when the ledger
/// starts with another statement than the one named, when it holds a second
/// statement, and when there is no ledger. The documents of the other
/// accounts are the same after every call.
async fn a_first_document_stands_only_while_its_device_is_published_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let neighbour = member(&harness).await;
    let bystander = member(&harness).await;
    start_ledger(&harness, &owner).await;
    start_ledger(&harness, &neighbour).await;
    start_ledger(&harness, &bystander).await;
    let owner_before = stored_ledger(&harness, &owner.user.id).await;
    let neighbour_before = stored_ledger(&harness, &neighbour.user.id).await;
    let bystander_before = stored_ledger(&harness, &bystander.user.id).await;
    assert!(owner_before.is_some() && neighbour_before.is_some() && bystander_before.is_some());

    let root_of = |ledger: &Option<E2EEDeviceLedger>| {
        ledger
            .as_ref()
            .map(|ledger| ledger.root.clone())
            .expect("a stored ledger")
    };
    let owner_root = root_of(&owner_before);
    let neighbour_root = root_of(&neighbour_before);
    let bystander_root = root_of(&bystander_before);

    // The account's own published device
    let outcome = first_document_stands(
        &harness.db,
        &owner.user.id,
        &owner.device.device_id,
        &owner_root,
    )
    .await
    .expect("the device read");
    assert_eq!(
        outcome,
        FirstDocument::Stands,
        "the account's own published device"
    );
    assert_eq!(stored_ledger(&harness, &owner.user.id).await, owner_before);
    assert_eq!(
        stored_ledger(&harness, &neighbour.user.id).await,
        neighbour_before
    );
    assert_eq!(
        stored_ledger(&harness, &bystander.user.id).await,
        bystander_before
    );

    // A device id nobody published, and a ledger that starts with another
    // statement than the one named
    let unpublished = TestDevice::new();
    let outcome = first_document_stands(
        &harness.db,
        &owner.user.id,
        &unpublished.device_id,
        &neighbour_root,
    )
    .await
    .expect("the device read");
    assert_eq!(outcome, FirstDocument::MovedOn, "another first statement");
    assert_eq!(stored_ledger(&harness, &owner.user.id).await, owner_before);

    // A device id nobody published
    let outcome = first_document_stands(
        &harness.db,
        &owner.user.id,
        &unpublished.device_id,
        &owner_root,
    )
    .await
    .expect("the device read");
    assert_eq!(
        outcome,
        FirstDocument::Removed,
        "a device id nobody published"
    );
    assert_no_ledger(&harness, &owner.user.id, "nobody published it").await;
    assert_eq!(
        stored_ledger(&harness, &neighbour.user.id).await,
        neighbour_before
    );
    assert_eq!(
        stored_ledger(&harness, &bystander.user.id).await,
        bystander_before
    );

    // The same again, with nothing left to remove
    let outcome = first_document_stands(
        &harness.db,
        &owner.user.id,
        &unpublished.device_id,
        &owner_root,
    )
    .await
    .expect("the device read");
    assert_eq!(outcome, FirstDocument::MovedOn, "no ledger");
    assert_no_ledger(&harness, &owner.user.id, "no ledger").await;

    // A device another account published
    let outcome = first_document_stands(
        &harness.db,
        &neighbour.user.id,
        &bystander.device.device_id,
        &neighbour_root,
    )
    .await
    .expect("the device read");
    assert_eq!(
        outcome,
        FirstDocument::Removed,
        "a device another account published"
    );
    assert_no_ledger(&harness, &neighbour.user.id, "another account's").await;
    assert_eq!(
        stored_ledger(&harness, &bystander.user.id).await,
        bystander_before
    );

    // A ledger with a second statement, named by its first
    let first = genesis(&bystander.user.id, &bystander.device);
    assert_eq!(hash_of(&first), bystander_root);
    let added = add_device(&first, &bystander.device, &TestDevice::new(), false);
    append_ok(&harness, &bystander.token, &added).await;
    let two = stored_ledger(&harness, &bystander.user.id).await;
    let outcome = first_document_stands(
        &harness.db,
        &bystander.user.id,
        &unpublished.device_id,
        &bystander_root,
    )
    .await
    .expect("the device read");
    assert_eq!(outcome, FirstDocument::MovedOn, "a second statement");
    assert_eq!(
        stored_ledger(&harness, &bystander.user.id).await,
        two,
        "a ledger with a second statement"
    );
    let case = "a ledger with a second statement";
    assert_stored(&harness, &bystander.user.id, &[&first, &added], case).await;
}

/// The route calls `first_document_stands` exactly once between storing a
/// first document and announcing its head, and a call that stands only in a
/// comment does not count. Each of its three answers has its own way out:
/// the event and 200, `InvalidOperation`, and the answer read from the
/// ledger as it is then.
#[test]
fn the_route_checks_a_first_document_between_storing_and_announcing_it() {
    let code = without_comments(include_str!("device_ledger_put.rs"));
    assert_eq!(
        code.matches("insert_e2ee_device_ledger(").count(),
        1,
        "the route stores a first document in one place"
    );

    let insert = code
        .find("insert_e2ee_device_ledger(")
        .expect("counted above");
    let after_insert = &code[insert..];
    let announce = after_insert
        .find("publish_head(")
        .expect("the head is announced after the insert");
    let between = &after_insert[..announce];

    assert_eq!(
        between.matches("first_document_stands(").count(),
        1,
        "between the insert and the announcement: {}",
        between
    );

    let handled = without_whitespace(
        "let outcome = first_document_stands(db, &user.id, &entry.device_id, &first.root).await?;
        return match outcome {
            FirstDocument::Stands => {
                Ok(publish_head(db, &user.id, first.root, first.seq, first.head_hash).await)
            }
            FirstDocument::Removed => Err(create_error!(InvalidOperation)),
            FirstDocument::MovedOn => {
                after_lost_write(db, &user.id, Sent::First(&body_hash)).await
            }
        };",
    );
    assert_eq!(
        without_whitespace(after_insert)
            .matches(handled.as_str())
            .count(),
        1,
        "what the route does with each answer: {}",
        after_insert
    );
}

/// An answer of `after_lost_write`, every field of it: `(conflict, root,
/// seq, hash, unchanged)`
type HeadAnswer = (bool, Option<String>, u32, Option<String>, bool);

/// The `HeadAnswer` that carries the head of a stored ledger
fn with_head(conflict: bool, root: &str, seq: u32, hash: &str, unchanged: bool) -> HeadAnswer {
    (conflict, Some(root.to_string()), seq, Some(hash.to_string()), unchanged)
}

/// The newest stored statement of `user_id`, as the store holds it
async fn newest_row(
    harness: &TestHarness,
    user_id: &str,
) -> revolt_database::E2EEDeviceLedgerStatement {
    stored_ledger(harness, user_id)
        .await
        .and_then(|ledger| ledger.statements.last().cloned())
        .unwrap_or_else(|| panic!("{}: no statement is stored", user_id))
}

/// `after_lost_write` for `user_id` gives each `sent` the answer beside it,
/// and after every call the stored ledgers of `user_id` and of `other_id`
/// are what they were before the first
async fn assert_lost_writes(
    harness: &TestHarness,
    user_id: &str,
    other_id: &str,
    cases: Vec<(Sent<'_>, HeadAnswer, &str)>,
) {
    let before = stored_ledger(harness, user_id).await;
    let other_before = stored_ledger(harness, other_id).await;

    for (sent, expected, case) in cases {
        let answer = after_lost_write(&harness.db, user_id, sent)
            .await
            .unwrap_or_else(|error| panic!("{}: {:?}", case, error));
        let conflict = answer.conflict;
        let revolt_models::v0::ResponseE2EEDeviceLedgerHead {
            root,
            seq,
            hash,
            unchanged,
        } = answer.body.into_inner();

        assert_eq!((conflict, root, seq, hash, unchanged), expected, "{}", case);
        assert_eq!(stored_ledger(harness, user_id).await, before, "{}", case);
        assert_eq!(
            stored_ledger(harness, other_id).await,
            other_before,
            "{}",
            case
        );
    }
}

#[test]
fn a_write_that_lost_is_answered_from_the_ledger_as_it_stands() {
    with_ledger(
        true,
        true,
        a_write_that_lost_is_answered_from_the_ledger_as_it_stands_case(),
    )
}

/// `after_lost_write`, called directly, answers from the ledger stored for
/// that account and writes nothing. With no ledger the answer is 409 with
/// the empty head. For a first statement it is 200 `unchanged` with the
/// stored head when the hash is the stored root, also once the ledger holds
/// a second statement, and 409 with the stored head for any other hash. For
/// a later statement it is 200 `unchanged` when body and signature are both
/// those of the newest stored statement, and 409 with the stored head when
/// either of the two differs. Where two accounts have a ledger, each is
/// answered from its own, and neither ledger changes.
async fn a_write_that_lost_is_answered_from_the_ledger_as_it_stands_case() {
    let harness = TestHarness::new().await;
    let owner = member(&harness).await;
    let other = member(&harness).await;
    let user_id = owner.user.id.clone();
    let other_id = other.user.id.clone();
    let another_hash = "ab".repeat(32);

    // The other account has a ledger of two statements from here on
    let other_first = start_ledger(&harness, &other).await;
    let other_added = add_device(&other_first, &other.device, &TestDevice::new(), false);
    append_ok(&harness, &other.token, &other_added).await;
    assert_stored(&harness, &other_id, &[&other_first, &other_added], "other").await;
    let other_root = hash_of(&other_first);
    let other_head = hash_of(&other_added);
    let other_newest = newest_row(&harness, &other_id).await;

    // No ledger for the account
    let unsent = genesis(&user_id, &owner.device);
    let root = hash_of(&unsent);
    let empty: HeadAnswer = (true, None, 0, None, false);
    assert_no_ledger(&harness, &user_id, "before the first statement").await;
    assert_lost_writes(
        &harness,
        &user_id,
        &other_id,
        vec![
            (Sent::First(&root), empty.clone(), "no ledger, a first statement"),
            (Sent::First(&other_root), empty.clone(), "no ledger, the other root"),
            (Sent::Next(&other_newest), empty.clone(), "no ledger, a later statement"),
        ],
    )
    .await;
    assert_no_ledger(&harness, &user_id, "after the calls").await;

    // A ledger of one statement
    let first = start_ledger(&harness, &owner).await;
    assert_eq!(first.body, unsent.body);
    assert_stored(&harness, &user_id, &[&first], "one statement").await;
    let unchanged = with_head(false, &root, 1, &root, true);
    let conflict = with_head(true, &root, 1, &root, false);
    assert_lost_writes(
        &harness,
        &user_id,
        &other_id,
        vec![
            (Sent::First(&root), unchanged, "the stored root"),
            (Sent::First(&another_hash), conflict.clone(), "another hash"),
            (Sent::First(&other_root), conflict.clone(), "the other root"),
            (Sent::Next(&other_newest), conflict, "the other newest statement"),
        ],
    )
    .await;

    // A ledger of two statements
    let added = add_device(&first, &owner.device, &TestDevice::new(), false);
    append_ok(&harness, &owner.token, &added).await;
    assert_stored(&harness, &user_id, &[&first, &added], "two statements").await;
    let head = hash_of(&added);
    let rows = stored_ledger(&harness, &user_id)
        .await
        .expect("the stored ledger")
        .statements;
    let (oldest, newest) = (&rows[0], &rows[1]);

    // The newest body under a signature another key made over it
    let mut resigned = newest.clone();
    resigned.signature = sign_body(&added.body, &TestDevice::new()).signature;
    assert_eq!(resigned.body, newest.body);
    assert_ne!(resigned.signature, newest.signature);

    // Another statement for the same place under the newest signature
    let unstored = add_device(&first, &owner.device, &TestDevice::new(), false);
    let mut rebodied = newest.clone();
    rebodied.body = unstored.body.clone();
    rebodied.hash = hash_of(&unstored);
    assert_ne!(rebodied.body, newest.body);
    assert_eq!(rebodied.signature, newest.signature);

    let unchanged = with_head(false, &root, 2, &head, true);
    let conflict = with_head(true, &root, 2, &head, false);
    assert_lost_writes(
        &harness,
        &user_id,
        &other_id,
        vec![
            (Sent::First(&root), unchanged.clone(), "the stored root, two statements"),
            (Sent::First(&head), conflict.clone(), "the newest hash as a root"),
            (Sent::First(&another_hash), conflict.clone(), "another hash, two statements"),
            (Sent::First(&other_root), conflict.clone(), "the other root, two statements"),
            (Sent::Next(newest), unchanged, "the newest statement"),
            (Sent::Next(&resigned), conflict.clone(), "the newest body, another signature"),
            (Sent::Next(&rebodied), conflict.clone(), "another body, the newest signature"),
            (Sent::Next(oldest), conflict.clone(), "the first stored statement"),
            (Sent::Next(&other_newest), conflict, "the other newest, two statements"),
        ],
    )
    .await;

    // The other account is answered from its own ledger
    let unchanged = with_head(false, &other_root, 2, &other_head, true);
    let conflict = with_head(true, &other_root, 2, &other_head, false);
    assert_lost_writes(
        &harness,
        &other_id,
        &user_id,
        vec![
            (Sent::First(&other_root), unchanged.clone(), "its own root"),
            (Sent::First(&root), conflict.clone(), "the first account's root"),
            (Sent::Next(&other_newest), unchanged, "its own newest statement"),
            (Sent::Next(newest), conflict, "the first account's newest statement"),
        ],
    )
    .await;
}
