//! Tests of the server-wide seats and of creating a protected channel. Every
//! `database_test!` must pass under both `TEST_DB=REFERENCE` and
//! `TEST_DB=MONGODB` (never run without `TEST_DB`: that is production).

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration as Wait;

use futures::future::BoxFuture;
use iso8601_timestamp::{Duration, Timestamp};
use revolt_models::v0;
use revolt_permissions::{ChannelPermission, OverrideField, DEFAULT_PERMISSION_SERVER};
use revolt_result::{ErrorType, Result};

use super::ops::server_protection_tests::{protection, put_protection};
use crate::models::prot::test_rows::protect_server;
use crate::server_steps::{self, Hook, Seen};
use crate::{
    check_slot_claims, plan_new_protected_channel, plan_server_grant, plan_slot_repair,
    refuse_call_outsider, Channel, ChannelEntitlement, ChannelEntitlementSource,
    ChannelEntitlementState, ChannelSeat, Database, EncryptedPayload, EndedServerPiece, File,
    FileUsedFor, FileUsedForType, ForwardedSnapshot, Member, MemberCompositeKey, Message, Metadata,
    MlsCommit, MlsGroup, MlsGroupKind, MlsHistoryLink, MlsJoinIntent, MlsMemberDevice, Poll,
    PollVote, ProtServerLaunch, RemovalIntention, SeatListBody, SeatListSubmission,
    SeatListWriteOutcome, SeatReleaseCause, Server, ServerChannelLimits, ServerLegalHold,
    ServerProtection, ServerProtectionState, ServerSlot, ServerStep, ServerTermination,
    SlotRelease, SoftResReserveRow, SoftResSheet, User, VoiceE2eeMode, MAX_CHANNEL_RESERVATIONS,
    SEAT_COOLDOWN_DAYS,
};
#[cfg(feature = "mongodb")]
use crate::{EndedServer, MlsCommitOutcome, ServerSlotRepair};

const SERVER: &str = "01HZXSERVERSERVERSERVERSER";
const DEVICE: &str = "00112233445566778899aabbccddeeff";
const ADMIN: &str = "01ADMIN";

/// Members of `SERVER` in these tests, `user(0)` its owner
const MEMBERS: u32 = 8;

/// Whole milliseconds, as Mongo stores them
fn at(days: i64) -> Timestamp {
    Timestamp::UNIX_EPOCH
        .checked_add(Duration::milliseconds(1_790_812_800_000))
        .and_then(|base| base.checked_add(Duration::days(days)))
        .expect("timestamp")
}

fn cooled(from: i64) -> Option<Timestamp> {
    Some(at(from + SEAT_COOLDOWN_DAYS))
}

fn user(n: u32) -> String {
    format!("01HZX{n:021}")
}

fn error_of<T: std::fmt::Debug>(result: Result<T>) -> ErrorType {
    result.expect_err("a refusal").error_type
}

/// Two calls at the same time, each on a task of its own
#[allow(clippy::disallowed_methods)]
async fn race<A, B>(
    first: impl Future<Output = A> + Send + 'static,
    second: impl Future<Output = B> + Send + 'static,
) -> (A, B)
where
    A: Send + 'static,
    B: Send + 'static,
{
    let (first, second) = (tokio::spawn(first), tokio::spawn(second));
    (
        first.await.expect("the first call"),
        second.await.expect("the second call"),
    )
}

/// `race`, but in two rounds of three one of the two calls starts well after
/// the other, so that each order happens however fast the driver is
async fn race_in_turn<A, B>(
    round: usize,
    first: impl Future<Output = A> + Send + 'static,
    second: impl Future<Output = B> + Send + 'static,
) -> (A, B)
where
    A: Send + 'static,
    B: Send + 'static,
{
    let wait = |late| Wait::from_millis(if late { 60 } else { 0 });
    let (first_waits, second_waits) = (wait(round % 3 == 1), wait(round % 3 == 2));
    race(
        async move {
            tokio::time::sleep(first_waits).await;
            first.await
        },
        async move {
            tokio::time::sleep(second_waits).await;
            second.await
        },
    )
    .await
}

/// Make `user(n)` a member, if they are none: a second `insert` fails. Rows
/// from the round before may be there, because the Reference driver deletes
/// a server without its members, and a server's row can go alone
async fn join(db: &Database, n: u32) {
    match db.fetch_member(SERVER, &user(n)).await {
        Ok(_) => return,
        Err(error) => assert!(
            matches!(error.error_type, ErrorType::NotFound),
            "a member: {error:?}"
        ),
    }
    db.insert_or_merge_member(&Member {
        id: MemberCompositeKey {
            server: SERVER.to_string(),
            user: user(n),
        },
        ..Default::default()
    })
    .await
    .expect("a member");
}

/// `SERVER`, protected, owned by `user(0)`, with its members and no grant
async fn ungranted(db: &Database) {
    let server: Server = serde_json::from_value(serde_json::json!({
        "_id": SERVER,
        "owner": user(0),
        "name": "protected",
        "channels": [],
        "default_permissions": 0,
    }))
    .expect("a server");
    db.insert_server(&server).await.expect("the server");
    protect_server(db, SERVER).await;
    for n in 0..MEMBERS {
        join(db, n).await;
    }
}

/// `ungranted`, with `seats` seats
async fn granted(db: &Database, seats: u32) {
    ungranted(db).await;
    db.upsert_server_grant(SERVER, seats, 4, ADMIN, at(0))
        .await
        .expect("a grant");
}

fn text_channel(id: &str) -> Channel {
    serde_json::from_value(serde_json::json!({
        "channel_type": "TextChannel",
        "_id": id,
        "server": SERVER,
        "name": "general",
    }))
    .expect("a channel")
}

/// The list of version `version` naming `seats`, signed by `user(0)`
fn list(channel_id: &str, version: i64, seats: &[u32]) -> SeatListSubmission {
    SeatListSubmission {
        body: SeatListBody {
            channel_id: channel_id.to_string(),
            version,
            device_cap: 4,
            issued_at: 1_790_812_800_000,
            signer_user_id: user(0),
            signer_device_id: DEVICE.to_string(),
            seats: seats.iter().map(|n| user(*n)).collect(),
            v2: None,
        }
        .build()
        .expect("a list"),
        // The database layer checks only that this is 64 encoded bytes
        signature: format!("B{}", "A".repeat(85)),
        signer_device_id: DEVICE.to_string(),
        handover: None,
        authority: None,
    }
}

async fn reserve(db: &Database, now: Timestamp) -> String {
    db.reserve_channel(SERVER, &user(0), now)
        .await
        .expect("a reservation")
        .id
}

async fn try_create(
    db: &Database,
    channel_id: &str,
    seats: &[u32],
    now: Timestamp,
) -> Result<SeatListWriteOutcome> {
    db.create_protected_channel(
        &text_channel(channel_id),
        &list(channel_id, 1, seats),
        None,
        now,
    )
    .await
}

/// A new protected channel seating `seats`; its id
async fn create(db: &Database, seats: &[u32], now: Timestamp) -> String {
    let id = reserve(db, now).await;
    try_create(db, &id, seats, now).await.expect("a channel");
    id
}

/// The next list of `channel_id`
async fn put(
    db: &Database,
    channel_id: &str,
    seats: &[u32],
    now: Timestamp,
) -> Result<SeatListWriteOutcome> {
    let stored = db
        .fetch_seat_list(channel_id)
        .await
        .expect("fetch")
        .expect("a list");
    let next = list(channel_id, stored.version + 1, seats);
    store::put_list(db, channel_id, &next, now).await
}

/// `put` while adding people is switched off
async fn put_with_adding_off(
    db: &Database,
    channel_id: &str,
    seats: &[u32],
    now: Timestamp,
) -> Result<SeatListWriteOutcome> {
    let stored = db
        .fetch_seat_list(channel_id)
        .await
        .expect("fetch")
        .expect("a list");
    let next = list(channel_id, stored.version + 1, seats);
    store::put_list_with(db, channel_id, &next, false, now).await
}

/// The one place here that writes a list without the signer's directory
/// facts, in a module of its own that is marked as test code: a scan of the
/// sources checks that no other code does
#[cfg(test)]
mod store {
    use super::*;

    pub async fn put_list(
        db: &Database,
        channel_id: &str,
        list: &SeatListSubmission,
        now: Timestamp,
    ) -> Result<SeatListWriteOutcome> {
        put_list_with(db, channel_id, list, true, now).await
    }

    pub async fn put_list_with(
        db: &Database,
        channel_id: &str,
        list: &SeatListSubmission,
        allow_claims: bool,
        now: Timestamp,
    ) -> Result<SeatListWriteOutcome> {
        db.put_seat_list_unchecked(channel_id, list, allow_claims, now, Some("test"))
            .await
    }
}

async fn slot_of(db: &Database, n: u32) -> Option<ServerSlot> {
    db.fetch_server_slots(SERVER)
        .await
        .expect("the slots")
        .into_iter()
        .find(|slot| slot.user_id == user(n))
}

/// The channels and the cooldown of a slot
async fn holds(db: &Database, n: u32) -> (BTreeSet<String>, Option<Timestamp>) {
    slot_of(db, n)
        .await
        .map(|slot| (slot.channels.into_iter().collect(), slot.cooldown_until))
        .unwrap_or_default()
}

fn only(ids: &[&String]) -> BTreeSet<String> {
    ids.iter().map(|id| id.to_string()).collect()
}

async fn seat_of(db: &Database, channel_id: &str, n: u32) -> Option<ChannelSeat> {
    db.fetch_channel_seats(channel_id)
        .await
        .expect("the seats")
        .into_iter()
        .find(|seat| seat.user_id == user(n))
}

/// Store a seat row as it is, whatever its slot says
async fn put_seat(db: &Database, seat: &ChannelSeat) {
    match db {
        Database::Reference(reference) => {
            reference
                .channel_seats
                .lock()
                .await
                .insert(seat.id.clone(), seat.clone());
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<ChannelSeat>("channel_seats")
                .replace_one(doc! { "_id": &seat.id }, seat)
                .upsert(true)
                .await
                .expect("put seat");
        }
    }
}

/// Store a slot as it is
async fn put_slot(db: &Database, slot: &ServerSlot) {
    match db {
        Database::Reference(reference) => {
            reference
                .server_slots
                .lock()
                .await
                .insert(slot.id.clone(), slot.clone());
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<ServerSlot>("server_slots")
                .replace_one(doc! { "_id": &slot.id }, slot)
                .upsert(true)
                .await
                .expect("put slot");
        }
    }
}

/// Lose a person's slot
async fn drop_slot(db: &Database, n: u32) {
    let id = ServerSlot::composite_id(SERVER, &user(n));
    match db {
        Database::Reference(reference) => {
            reference.server_slots.lock().await.remove(&id);
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<bson::Document>("server_slots")
                .delete_one(doc! { "_id": id })
                .await
                .expect("drop slot");
        }
    }
}

/// Put the server and the row of its channel `channel_id` in `state` with
/// `seats` seats, whatever they were
async fn put_state(db: &Database, channel_id: &str, state: ServerProtectionState, seats: u32) {
    let row = ServerProtection {
        slot_cap: seats,
        ..protection(SERVER, state)
    };
    put_protection(db, &row).await;
    // A server that is ending leaves its channels as they were
    let channel_state = state
        .channel_state()
        .unwrap_or(ChannelEntitlementState::Active);
    match db {
        Database::Reference(reference) => {
            let mut rows = reference.channel_entitlements.lock().await;
            let row = rows
                .values_mut()
                .find(|row| row.channel_id == channel_id)
                .expect("the channel's row");
            row.state = channel_state;
            row.slot_cap = seats;
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let state = bson::to_bson(&channel_state).expect("encode");
            let result = mongo
                .col::<bson::Document>("channel_entitlements")
                .update_one(
                    doc! { "channel_id": channel_id },
                    doc! { "$set": { "state": state, "slot_cap": i64::from(seats) } },
                )
                .await
                .expect("put state");
            assert_eq!(result.matched_count, 1);
        }
    }
}

/// One of the person's devices got the channel's keys, so their next release
/// cools down
async fn got_keys(db: &Database, channel_id: &str, n: u32) {
    let mut seat = seat_of(db, channel_id, n).await.expect("a seat");
    seat.keys_received_at = Some(at(0));
    put_seat(db, &seat).await;
}

/// Store a channel without the checks of `insert_channel`
async fn put_channel(db: &Database, channel: &Channel) {
    match db {
        Database::Reference(reference) => {
            reference
                .channels
                .lock()
                .await
                .insert(channel.id().to_string(), channel.clone());
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<Channel>("channels")
                .insert_one(channel)
                .await
                .expect("put channel");
        }
    }
}

/// Remove a channel and all its rows, so that another round can start
async fn remove_channel(db: &Database, channel_id: &str) {
    db.delete_protected_channel_data(channel_id)
        .await
        .expect("the channel's rows");
    match db {
        Database::Reference(reference) => {
            reference.channels.lock().await.remove(channel_id);
            reference
                .servers
                .lock()
                .await
                .get_mut(SERVER)
                .expect("the server")
                .channels
                .retain(|id| id != channel_id);
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<bson::Document>("channels")
                .delete_one(doc! { "_id": channel_id })
                .await
                .expect("remove channel");
            mongo
                .col::<bson::Document>("servers")
                .update_one(
                    doc! { "_id": SERVER },
                    doc! { "$pull": { "channels": channel_id } },
                )
                .await
                .expect("remove from the server");
        }
    }
}

async fn reservations(db: &Database) -> usize {
    match db {
        Database::Reference(reference) => reference.channel_reservations.lock().await.len(),
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => mongo
            .col::<bson::Document>("channel_reservations")
            .count_documents(doc! {})
            .await
            .expect("count") as usize,
    }
}

async fn drop_reservations(db: &Database) {
    match db {
        Database::Reference(reference) => reference.channel_reservations.lock().await.clear(),
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<bson::Document>("channel_reservations")
                .delete_many(doc! {})
                .await
                .expect("delete");
        }
    }
}

/// That nothing of a refused create is stored
async fn assert_not_created(db: &Database, channel_id: &str) {
    assert!(matches!(
        error_of(db.fetch_channel(channel_id).await),
        ErrorType::NotFound
    ));
    assert_eq!(
        db.fetch_channel_entitlement(channel_id)
            .await
            .expect("fetch"),
        None
    );
    assert_eq!(db.fetch_seat_list(channel_id).await.expect("fetch"), None);
    assert_eq!(
        db.fetch_channel_seats(channel_id).await.expect("fetch"),
        vec![]
    );
    let server = db.fetch_server(SERVER).await.expect("the server");
    assert!(!server.channels.iter().any(|id| id == channel_id));
    for slot in db.fetch_server_slots(SERVER).await.expect("the slots") {
        assert!(!slot.channels.iter().any(|id| id == channel_id));
    }
}

// ---------------------------------------------------------------------------
// The shared rules
// ---------------------------------------------------------------------------

fn slot(n: u32, channels: &[&str], cooldown_until: Option<Timestamp>) -> ServerSlot {
    ServerSlot {
        channels: channels.iter().map(|id| id.to_string()).collect(),
        cooldown_until,
        ..ServerSlot::new(SERVER, &user(n))
    }
}

/// Control: counting every claim instead of every person without a slot
/// fails the second and third lines
#[test]
fn a_claim_needs_a_free_slot_only_for_someone_without_one() {
    let slots = [
        slot(0, &["X", "Y"], None),
        slot(1, &[], cooled(0)),
        slot(2, &[], cooled(-20)),
    ];
    let check = |users: &[u32], slot_cap| {
        let users: Vec<String> = users.iter().map(|n| user(*n)).collect();
        check_slot_claims(&slots, slot_cap, &users, at(1))
    };
    assert!(check(&[2], 3).is_ok(), "a lapsed cooldown is a new slot");
    assert!(check(&[0, 1], 2).is_ok(), "seated and cooling people");
    assert!(check(&[0, 1], 1).is_ok(), "also over the cap");
    for users in [&[2][..], &[3], &[0, 3]] {
        assert!(matches!(
            error_of(check(users, 2)),
            ErrorType::SeatCapReached { max: 2 }
        ));
    }
}

/// Control: `release` writing the new cooldown over the old one, or
/// `plan_slot_repair` starting from an empty slot, fails here
#[test]
fn a_slot_cooldown_only_gets_later() {
    let release = |cooldown_until| SlotRelease {
        user_id: user(1),
        channel_ids: vec!["X".to_string()],
        cooldown_until,
    };
    let mut held = slot(1, &["X", "Y"], cooled(5));
    held.release(&release(cooled(1)));
    assert_eq!(held, slot(1, &["Y"], cooled(5)));
    held.release(&release(None));
    assert_eq!(held.cooldown_until, cooled(5));
    held.release(&release(cooled(9)));
    assert_eq!(held.cooldown_until, cooled(9));
    held.claim("Y");
    held.claim("Z");
    assert_eq!(held, slot(1, &["Y", "Z"], cooled(9)));

    // Cooling, from no seat that is still there
    let none = BTreeSet::new();
    let held = slot(1, &[], cooled(5));
    let plan = |stored: &ServerSlot, gone| {
        plan_slot_repair(Some(stored), SERVER, &user(1), &[], gone, at(6))
    };
    assert_eq!(plan(&held, &none), None);
    // A channel whose rows can't tell keeps its place in the slot
    let gone = BTreeSet::from(["X".to_string()]);
    let held = slot(1, &["X", "Y"], cooled(5));
    assert_eq!(plan(&held, &gone), Some(slot(1, &["X"], cooled(5))));
}

/// Control: without `is_live` a grant revives a server that is over; without
/// the comparison of the devices one that asks for others is taken
#[test]
fn a_grant_changes_only_the_seats_of_a_live_server() {
    let plan = |stored: Option<&ServerProtection>, seats, devices, slots: &[ServerSlot]| {
        plan_server_grant(stored, SERVER, seats, devices, ADMIN, slots, at(3))
    };
    let first = plan(None, 10, 2, &[]).expect("a first grant");
    assert_eq!(first.state, ServerProtectionState::Active);
    assert_eq!((first.slot_cap, first.device_cap), (10, 2));

    let frozen = ServerProtection {
        state: ServerProtectionState::Frozen,
        ..first.clone()
    };
    assert!(matches!(
        error_of(plan(Some(&frozen), 25, 4, &[])),
        ErrorType::InvalidOperation
    ));
    let later = plan(Some(&frozen), 25, 2, &[]).expect("a later grant");
    assert_eq!(later.state, ServerProtectionState::Frozen);
    assert_eq!((later.slot_cap, later.device_cap), (25, 2));

    for (seats, devices) in [(0, 2), (26, 2), (10, 0), (10, 5)] {
        assert!(matches!(
            error_of(plan(None, seats, devices, &[])),
            ErrorType::FailedValidation { .. }
        ));
    }
    for state in [
        ServerProtectionState::Expired,
        ServerProtectionState::Terminated,
        ServerProtectionState::Ending,
    ] {
        let over = ServerProtection {
            state,
            ..first.clone()
        };
        assert!(matches!(
            error_of(plan(Some(&over), 10, 2, &[])),
            ErrorType::InvalidOperation
        ));
    }
    let paid = ServerProtection {
        source: ChannelEntitlementSource::Prot,
        ..first.clone()
    };
    assert!(plan(Some(&paid), 10, 2, &[]).is_err());

    let slots = [slot(0, &["X"], None), slot(1, &[], cooled(0))];
    assert!(plan(Some(&first), 2, 2, &slots).is_ok());
    assert!(matches!(
        error_of(plan(Some(&first), 1, 2, &slots)),
        ErrorType::SeatCapReached { max: 1 }
    ));
}

/// Control: any one field dropped from the pattern lets its line through
#[test]
fn a_new_channel_is_an_empty_text_channel_with_its_own_list() {
    let id = ulid::Ulid::new().to_string();
    let plan = |channel: &Channel, launch: Option<&ProtServerLaunch>| {
        plan_new_protected_channel(channel, &list(&id, 1, &[0]), launch)
    };
    let new = plan(&text_channel(&id), None).expect("a channel");
    assert!(new.channel.is_protected());
    assert_eq!((new.server_id.as_str(), new.owner_id), (SERVER, user(0)));

    let launch = ProtServerLaunch {
        goal_id: "01GOAL".to_string(),
    };
    assert!(plan(&text_channel(&id), Some(&launch)).is_err());
    assert!(plan(&text_channel(&ulid::Ulid::new().to_string()), None).is_err());
    for field in [
        serde_json::json!({ "last_message_id": id }),
        serde_json::json!({ "voice": {} }),
        serde_json::json!({ "announcement": true }),
        serde_json::json!({ "no_text": true }),
        serde_json::json!({
            "protected_history": { "boundary": id, "wipe": { "state": "none" } }
        }),
    ] {
        let mut row = serde_json::to_value(text_channel(&id)).expect("encode");
        row.as_object_mut()
            .expect("an object")
            .extend(field.as_object().expect("an object").clone());
        let channel: Channel = serde_json::from_value(row).expect("decode");
        assert!(plan(&channel, None).is_err(), "{field}");
    }
}

// ---------------------------------------------------------------------------
// Creating channels
// ---------------------------------------------------------------------------

/// Control: an entitlement inserted without `server_scope`, or a create that
/// does not write the slots, fails here
#[tokio::test]
async fn a_created_channel_is_protected_and_follows_its_server() {
    database_test!(|db| async move {
        granted(&db, 10).await;
        db.put_server_seat_request(SERVER, &user(1), at(0))
            .await
            .expect("a request");
        let id = reserve(&db, at(0)).await;
        let outcome = try_create(&db, &id, &[0, 1], at(0)).await.expect("create");
        assert!(!outcome.unchanged);
        assert_eq!(outcome.claimed, vec![user(0), user(1)]);

        let channel = db.fetch_channel(&id).await.expect("the channel");
        assert!(channel.is_protected());
        let row = db
            .fetch_channel_entitlement(&id)
            .await
            .expect("fetch")
            .expect("a row");
        assert!(row.server_scope);
        assert_eq!(row.state, ChannelEntitlementState::Active);
        assert_eq!((row.slot_cap, row.device_cap), (10, Some(4)));
        assert_eq!(row.server_id, SERVER);
        let server = db.fetch_server(SERVER).await.expect("the server");
        assert_eq!(server.channels, vec![id.clone()]);
        for n in [0, 1] {
            assert!(seat_of(&db, &id, n).await.expect("a seat").is_active());
            assert_eq!(holds(&db, n).await, (only(&[&id]), None));
        }
        assert_eq!(reservations(&db).await, 0);
        assert_eq!(
            db.fetch_server_seat_requests(SERVER).await.expect("fetch"),
            vec![],
            "a seat settles the request"
        );
        assert_eq!(
            db.fetch_channel_ids_by_server(SERVER).await.expect("fetch"),
            vec![id.clone()]
        );

        // The same bytes again, as after a lost answer: also once the server
        // takes no new channel any more
        db.set_server_protection_state(
            SERVER,
            ServerProtectionState::Active,
            ServerProtectionState::Frozen,
            at(1),
        )
        .await
        .expect("freeze");
        let again = try_create(&db, &id, &[0, 1], at(1)).await.expect("again");
        assert!(again.unchanged);
        assert_eq!(again.list, outcome.list);
        assert_eq!(holds(&db, 1).await, (only(&[&id]), None));
        // Another list under the same id
        assert!(matches!(
            error_of(try_create(&db, &id, &[0], at(1)).await),
            ErrorType::InvalidOperation
        ));
    });
}

/// Every refusal of a create leaves nothing behind, and the reservation
/// stays usable.
/// Control: any one check moved behind a write. That shows with the
/// Reference driver only: on MongoDB a refusal takes back whatever its
/// transaction wrote. A check left out fails its line with both
#[tokio::test]
async fn a_refused_create_leaves_nothing() {
    database_test!(|db| async move {
        granted(&db, 2).await;
        let id = reserve(&db, at(0)).await;

        let unreserved = ulid::Ulid::new().to_string();
        assert!(matches!(
            error_of(try_create(&db, &unreserved, &[0], at(0)).await),
            ErrorType::InvalidOperation
        ));
        assert_not_created(&db, &unreserved).await;

        // Someone else's list
        let mut foreign = list(&id, 1, &[0, 1]);
        foreign.body = foreign.body.replace(
            &format!("signer_user_id:{}", user(0)),
            &format!("signer_user_id:{}", user(1)),
        );
        assert!(matches!(
            error_of(
                db.create_protected_channel(&text_channel(&id), &foreign, None, at(0))
                    .await
            ),
            ErrorType::NotOwner
        ));
        // A lapsed reservation
        assert!(matches!(
            error_of(try_create(&db, &id, &[0], at(1)).await),
            ErrorType::InvalidOperation
        ));
        // Someone who is no member
        assert!(matches!(
            error_of(try_create(&db, &id, &[0, MEMBERS + 1], at(0)).await),
            ErrorType::FailedValidation { .. }
        ));
        // More people than the server has seats
        assert!(matches!(
            error_of(try_create(&db, &id, &[0, 1, 2], at(0)).await),
            ErrorType::SeatCapReached { max: 2 }
        ));
        // A server that takes nothing new, in every such state
        for state in [
            ServerProtectionState::Grace,
            ServerProtectionState::Frozen,
            ServerProtectionState::Expired,
            ServerProtectionState::Terminated,
            ServerProtectionState::Ending,
        ] {
            put_protection(&db, &protection(SERVER, state)).await;
            assert!(matches!(
                error_of(try_create(&db, &id, &[0], at(0)).await),
                ErrorType::InvalidOperation
            ));
            assert!(matches!(
                error_of(db.reserve_channel(SERVER, &user(0), at(0)).await),
                ErrorType::InvalidOperation
            ));
        }
        assert_not_created(&db, &id).await;
        assert_eq!(db.fetch_server_slots(SERVER).await.expect("slots"), vec![]);
        assert_eq!(reservations(&db).await, 1);

        put_protection(&db, &protection(SERVER, ServerProtectionState::Active)).await;
        try_create(&db, &id, &[0], at(0)).await.expect("create");
    });
}

/// Control: without the count no sixth one is refused; counting lapsed ones
/// refuses the last
#[tokio::test]
async fn only_the_owner_reserves_and_five_at_most() {
    database_test!(|db| async move {
        granted(&db, 10).await;
        assert!(matches!(
            error_of(db.reserve_channel(SERVER, &user(1), at(0)).await),
            ErrorType::NotOwner
        ));
        assert!(matches!(
            error_of(db.reserve_channel("01GONE", &user(0), at(0)).await),
            ErrorType::NotOwner
        ));
        let mut ids = BTreeSet::new();
        for _ in 0..MAX_CHANNEL_RESERVATIONS {
            ids.insert(reserve(&db, at(0)).await);
        }
        assert_eq!(ids.len(), MAX_CHANNEL_RESERVATIONS);
        assert!(matches!(
            error_of(db.reserve_channel(SERVER, &user(0), at(0)).await),
            ErrorType::InvalidOperation
        ));
        // Lapsed after fifteen minutes
        reserve(&db, at(1)).await;
    });
}

/// Two creates for the server's last channel: exactly one lands, and the
/// other is told why and leaves nothing.
/// Control: the channels counted once, before the transaction or the locks:
/// whichever comes second goes by the old count and lands too. (Leaving the
/// server's row unwritten is no control: two creates meet on the grant, the
/// owner's membership and slot as well.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_creates_race_for_the_last_channel() {
    database_test!(|db| async move {
        granted(&db, 10).await;
        let max = ServerChannelLimits::read().await.text;
        for _ in 1..max {
            put_channel(&db, &text_channel(&ulid::Ulid::new().to_string())).await;
        }

        for round in 0..40 {
            let ids = [reserve(&db, at(0)).await, reserve(&db, at(0)).await];
            let call = |id: &String| {
                let (db, id) = (db.clone(), id.clone());
                async move { try_create(&db, &id, &[0], at(0)).await }
            };
            let results = race(call(&ids[0]), call(&ids[1])).await;
            let (won, lost) = match results {
                (Ok(_), Err(error)) => ((&ids[0], &ids[1]), error),
                (Err(error), Ok(_)) => ((&ids[1], &ids[0]), error),
                both => panic!("round {round}: {both:?}"),
            };
            assert!(
                matches!(lost.error_type, ErrorType::TooManyChannels { max: told } if told == max),
                "round {round}: {lost:?}"
            );
            assert_not_created(&db, won.1).await;
            assert_eq!(reservations(&db).await, 1, "the loser keeps its own");
            remove_channel(&db, won.0).await;
            drop_reservations(&db).await;
        }
    });
}

/// A create racing a freeze: the channel is refused, or it is there and
/// frozen with the rest. Never an active channel in a frozen server, and
/// both happen.
/// Control: a create that reads the grant without writing it
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_create_races_a_state_change() {
    use ServerProtectionState::{Active, Frozen};

    database_test!(|db| async move {
        granted(&db, 10).await;
        let (mut landed, mut refused) = (0, 0);
        for round in 0..60 {
            let id = reserve(&db, at(0)).await;
            let (creating, freezing) = (db.clone(), db.clone());
            let channel_id = id.clone();
            let (created, frozen) = race_in_turn(
                round,
                async move { try_create(&creating, &channel_id, &[0], at(0)).await },
                async move {
                    freezing
                        .set_server_protection_state(SERVER, Active, Frozen, at(0))
                        .await
                },
            )
            .await;
            assert!(frozen.expect("freeze"), "round {round}");
            match created {
                Ok(_) => {
                    let row = db
                        .fetch_channel_entitlement(&id)
                        .await
                        .expect("fetch")
                        .expect("a row");
                    assert_eq!(row.state, ChannelEntitlementState::Frozen, "round {round}");
                    remove_channel(&db, &id).await;
                    landed += 1;
                }
                Err(error) => {
                    assert!(
                        matches!(error.error_type, ErrorType::InvalidOperation),
                        "round {round}: {error:?}"
                    );
                    assert_not_created(&db, &id).await;
                    drop_reservations(&db).await;
                    refused += 1;
                }
            }
            assert!(db
                .set_server_protection_state(SERVER, Frozen, Active, at(0))
                .await
                .expect("thaw"));
        }
        assert!(landed > 0 && refused > 0, "{landed} landed, {refused} not");
    });
}

/// A create racing the start of the server's deletion: the channel is
/// refused, or it is there for the deletion to find. Undoing the ending,
/// which destroyed nothing, brings the server back either way.
/// Control: a create that does not ask for the state of the grant: none is
/// refused
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_create_races_the_end_of_the_server() {
    database_test!(|db| async move {
        granted(&db, 10).await;
        let (mut landed, mut refused) = (0, 0);
        for round in 0..60 {
            let id = reserve(&db, at(0)).await;
            let (creating, ending) = (db.clone(), db.clone());
            let channel_id = id.clone();
            let (created, ended) = race_in_turn(
                round,
                async move { try_create(&creating, &channel_id, &[0], at(0)).await },
                async move { ending.begin_server_ending(SERVER, at(0)).await },
            )
            .await;
            ended.expect("begin");
            let row = db.fetch_server_protection(SERVER).await.expect("fetch");
            assert_eq!(row.expect("a row").state, ServerProtectionState::Ending);
            let ids = db.fetch_channel_ids_by_server(SERVER).await.expect("ids");
            // Before the channel goes: that would be destroying something
            assert!(db.cancel_server_ending(SERVER).await.expect("cancel"));
            match created {
                Ok(_) => {
                    assert_eq!(ids, vec![id.clone()], "round {round}");
                    remove_channel(&db, &id).await;
                    landed += 1;
                }
                Err(error) => {
                    assert!(
                        matches!(error.error_type, ErrorType::InvalidOperation),
                        "round {round}: {error:?}"
                    );
                    assert_not_created(&db, &id).await;
                    drop_reservations(&db).await;
                    refused += 1;
                }
            }
        }
        assert!(landed > 0 && refused > 0, "{landed} landed, {refused} not");
    });
}

/// A create racing the removal of someone it seats: they are not seated once
/// both are done. Both orders happen.
/// Control: a create that does not claim the memberships
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_create_races_a_kick() {
    database_test!(|db| async move {
        granted(&db, 10).await;
        let (mut landed, mut refused) = (0, 0);
        for round in 0..60 {
            let id = reserve(&db, at(0)).await;
            let (creating, kicking) = (db.clone(), db.clone());
            let channel_id = id.clone();
            let (created, kicked) = race_in_turn(
                round,
                async move { try_create(&creating, &channel_id, &[0, 1], at(0)).await },
                async move {
                    kicking
                        .force_delete_member(&MemberCompositeKey {
                            server: SERVER.to_string(),
                            user: user(1),
                        })
                        .await
                        .expect("remove the member");
                    kicking
                        .release_channel_seats_for_user(&user(1), Some(SERVER), at(0))
                        .await
                },
            )
            .await;
            kicked.expect("release");
            match created {
                Ok(_) => {
                    let seat = seat_of(&db, &id, 1).await.expect("a seat");
                    assert!(!seat.is_active(), "round {round}");
                    assert_eq!(holds(&db, 1).await, Default::default(), "round {round}");
                    remove_channel(&db, &id).await;
                    landed += 1;
                }
                Err(error) => {
                    assert!(
                        matches!(error.error_type, ErrorType::FailedValidation { .. }),
                        "round {round}: {error:?}"
                    );
                    assert_not_created(&db, &id).await;
                    drop_reservations(&db).await;
                    refused += 1;
                }
            }
            join(&db, 1).await;
        }
        assert!(landed > 0 && refused > 0, "{landed} landed, {refused} not");
    });
}

/// No reader ever sees a new channel that is not protected yet: in the
/// stream of changes to `channels`, each of a thousand creates is one insert
/// of a protected channel and nothing else.
/// Control: inserting the channel unprotected and setting `protected` after
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn a_new_channel_is_never_seen_unprotected() {
    use futures::StreamExt;
    use mongodb::change_stream::event::OperationType;

    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            return;
        };
        granted(&db, 10).await;
        // Exists before the stream is opened on it
        put_channel(&db, &text_channel("01FIRST")).await;
        let channels = mongo.col::<bson::Document>("channels");
        let mut changes = channels.watch().await.expect("a change stream");

        const CREATES: usize = 1_000;
        for _ in 0..CREATES {
            let id = create(&db, &[0], at(0)).await;
            remove_channel(&db, &id).await;
        }
        put_channel(&db, &text_channel("01LAST")).await;

        let mut inserts = 0;
        loop {
            let next = tokio::time::timeout(std::time::Duration::from_secs(60), changes.next());
            let change = next
                .await
                .expect("the next change")
                .expect("the stream goes on")
                .expect("a change");
            match change.operation_type {
                OperationType::Delete => {}
                OperationType::Insert => {
                    let channel = change.full_document.expect("the inserted channel");
                    if channel.get_str("_id").ok() == Some("01LAST") {
                        break;
                    }
                    assert!(
                        channel.get_bool("protected").unwrap_or(false),
                        "{channel:?}"
                    );
                    inserts += 1;
                }
                other => panic!("a channel was changed after its insert: {other:?}"),
            }
        }
        assert_eq!(inserts, CREATES);
    });
}

// ---------------------------------------------------------------------------
// The slots
// ---------------------------------------------------------------------------

/// Two channels claim the server's last seat for two different people:
/// exactly one wins, five hundred times.
/// Control: a claim that reads the grant without writing it lets both
/// through on MongoDB
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_channels_race_for_the_last_seat() {
    database_test!(|db| async move {
        granted(&db, 2).await;
        let channels = [
            create(&db, &[0], at(0)).await,
            create(&db, &[0], at(0)).await,
        ];
        for round in 0..500 {
            let call = |id: &String, n: u32| {
                let (db, id) = (db.clone(), id.clone());
                async move { put(&db, &id, &[0, n], at(0)).await }
            };
            let results = race(call(&channels[0], 1), call(&channels[1], 2)).await;
            let (won, lost) = match results {
                (Ok(_), Err(error)) => ((0, 1, 2), error),
                (Err(error), Ok(_)) => ((1, 2, 1), error),
                both => panic!("round {round}: {both:?}"),
            };
            assert!(
                matches!(lost.error_type, ErrorType::SeatCapReached { max: 2 }),
                "round {round}: {lost:?}"
            );
            let (channel, winner, loser) = won;
            assert_eq!(holds(&db, winner).await.0, only(&[&channels[channel]]));
            assert_eq!(holds(&db, loser).await, Default::default());
            let seat = seat_of(&db, &channels[1 - channel], loser).await;
            assert!(!seat.is_some_and(|seat| seat.is_active()), "round {round}");

            // They never joined, so their slot is free again
            put(&db, &channels[channel], &[0], at(0))
                .await
                .expect("unseat");
        }
    });
}

/// A claim of the third seat racing a grant that takes it away: exactly one
/// of them is refused, and the server never has more people than seats.
/// Control: a claim that writes neither the grant nor its channel's row lets
/// both through on MongoDB
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_races_a_smaller_grant() {
    database_test!(|db| async move {
        granted(&db, 3).await;
        let id = create(&db, &[0, 1], at(0)).await;
        let (mut claims, mut grants) = (0, 0);
        for round in 0..60 {
            let (claiming, granting) = (db.clone(), db.clone());
            let channel_id = id.clone();
            let (claimed, granted) = race_in_turn(
                round,
                async move { put(&claiming, &channel_id, &[0, 1, 2], at(0)).await },
                async move {
                    granting
                        .upsert_server_grant(SERVER, 2, 4, ADMIN, at(0))
                        .await
                },
            )
            .await;
            let lost = match (claimed, granted) {
                (Ok(_), Err(error)) => {
                    claims += 1;
                    put(&db, &id, &[0, 1], at(0)).await.expect("unseat");
                    error
                }
                (Err(error), Ok(_)) => {
                    grants += 1;
                    assert_eq!(holds(&db, 2).await, Default::default());
                    error
                }
                both => panic!("round {round}: {both:?}"),
            };
            assert!(
                matches!(lost.error_type, ErrorType::SeatCapReached { max: 2 }),
                "round {round}: {lost:?}"
            );
            db.upsert_server_grant(SERVER, 3, 4, ADMIN, at(0))
                .await
                .expect("three seats again");
        }
        assert!(claims > 0 && grants > 0, "{claims} claims, {grants} grants");
    });
}

/// A claim racing the end of the server by staff: it lands before or is
/// refused, and seat and slot agree either way.
/// Control: a claim that looks at neither the grant nor its channel's row:
/// none is refused
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_races_a_termination() {
    database_test!(|db| async move {
        granted(&db, 10).await;
        let id = create(&db, &[0], at(0)).await;
        let (mut landed, mut refused) = (0, 0);
        for round in 0..60 {
            let (claiming, terminating) = (db.clone(), db.clone());
            let channel_id = id.clone();
            let (claimed, terminated) = race_in_turn(
                round,
                async move { put(&claiming, &channel_id, &[0, 1], at(0)).await },
                async move {
                    terminating
                        .terminate_server_protection(SERVER, ADMIN, "abuse", at(0))
                        .await
                },
            )
            .await;
            terminated.expect("terminate");
            let row = db.fetch_channel_entitlement(&id).await.expect("fetch");
            assert_eq!(row.expect("a row").state, ChannelEntitlementState::Deleted);
            match claimed {
                Ok(_) => {
                    landed += 1;
                    assert_eq!(holds(&db, 1).await.0, only(&[&id]), "round {round}");
                    // Also in a terminated server
                    put(&db, &id, &[0], at(0)).await.expect("unseat");
                }
                Err(error) => {
                    refused += 1;
                    assert!(
                        matches!(error.error_type, ErrorType::InvalidOperation),
                        "round {round}: {error:?}"
                    );
                }
            }
            assert_eq!(holds(&db, 1).await, Default::default(), "round {round}");
            put_state(&db, &id, ServerProtectionState::Active, 10).await;
        }
        assert!(landed > 0 && refused > 0, "{landed} landed, {refused} not");
    });
}

/// A claim racing the deletion of its channel: nobody keeps a seat, or a
/// slot in the server, for a channel that is gone.
/// Control: a deletion that leaves the slots alone
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_races_the_deletion_of_its_channel() {
    database_test!(|db| async move {
        granted(&db, 10).await;
        let (mut landed, mut refused) = (0, 0);
        for round in 0..60 {
            let id = create(&db, &[0], at(0)).await;
            let (claiming, deleting) = (db.clone(), db.clone());
            let (next, gone) = (list(&id, 2, &[0, 1]), id.clone());
            let channel_id = id.clone();
            let (claimed, deleted) = race_in_turn(
                round,
                async move { store::put_list(&claiming, &channel_id, &next, at(0)).await },
                async move { deleting.delete_protected_channel_data(&gone).await },
            )
            .await;
            deleted.expect("delete");
            match claimed {
                Ok(_) => landed += 1,
                // There is no list to follow any more
                Err(error) => {
                    refused += 1;
                    assert!(
                        matches!(error.error_type, ErrorType::FailedValidation { .. }),
                        "round {round}: {error:?}"
                    );
                }
            }
            assert_eq!(db.fetch_channel_seats(&id).await.expect("seats"), vec![]);
            for n in [0, 1] {
                assert_eq!(holds(&db, n).await, Default::default(), "round {round}");
            }
            remove_channel(&db, &id).await;
        }
        assert!(landed > 0 && refused > 0, "{landed} landed, {refused} not");
    });
}

/// Two channels claim the last seat for the same person: that is one seat,
/// and both land.
/// Control: a claim that counts its people without looking at their slots
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_channels_seat_the_same_person_at_once() {
    database_test!(|db| async move {
        granted(&db, 2).await;
        let channels = [
            create(&db, &[0], at(0)).await,
            create(&db, &[0], at(0)).await,
        ];
        for round in 0..40 {
            let call = |id: &String| {
                let (db, id) = (db.clone(), id.clone());
                async move { put(&db, &id, &[0, 1], at(0)).await }
            };
            let (first, second) = race(call(&channels[0]), call(&channels[1])).await;
            assert!(first.is_ok() && second.is_ok(), "round {round}");
            assert_eq!(holds(&db, 1).await.0, only(&[&channels[0], &channels[1]]));
            for id in &channels {
                put(&db, id, &[0], at(0)).await.expect("unseat");
            }
        }
    });
}

/// One person in ten channels takes one seat of the server. Leaving nine of
/// them changes nothing, leaving the last starts the cooldown, and coming
/// back inside it takes the same seat.
/// Control: one slot per channel fails at the second channel; a release that
/// keeps the slot's cooldown empty fails at the last refusal
#[tokio::test]
async fn one_person_in_ten_channels_takes_one_seat() {
    database_test!(|db| async move {
        granted(&db, 2).await;
        let mut channels = Vec::new();
        for _ in 0..10 {
            channels.push(create(&db, &[0, 1], at(0)).await);
        }
        assert_eq!(db.fetch_server_slots(SERVER).await.expect("slots").len(), 2);
        assert_eq!(holds(&db, 1).await.0.len(), 10);
        let full = |result| matches!(error_of(result), ErrorType::SeatCapReached { max: 2 });
        assert!(full(put(&db, &channels[0], &[0, 1, 2], at(0)).await));

        // They have the keys of the last channel only
        got_keys(&db, &channels[9], 1).await;
        for id in &channels[..9] {
            put(&db, id, &[0], at(1)).await.expect("unseat");
        }
        assert_eq!(holds(&db, 1).await, (only(&[&channels[9]]), None));
        assert!(full(put(&db, &channels[0], &[0, 2], at(1)).await));

        put(&db, &channels[9], &[0], at(1)).await.expect("unseat");
        assert_eq!(holds(&db, 1).await, (BTreeSet::new(), cooled(1)));
        assert!(full(put(&db, &channels[0], &[0, 2], at(2)).await));

        // Back inside the cooldown, in another channel: the same seat, whose
        // cooldown runs on
        put(&db, &channels[0], &[0, 1], at(2)).await.expect("back");
        assert_eq!(holds(&db, 1).await, (only(&[&channels[0]]), cooled(1)));
        put(&db, &channels[0], &[0], at(3)).await.expect("unseat");
        assert!(full(put(&db, &channels[0], &[0, 2], at(3)).await));

        // And free once it is over
        let after = at(2 + SEAT_COOLDOWN_DAYS);
        put(&db, &channels[0], &[0, 2], after).await.expect("free");
    });
}

/// Someone whose devices never got the keys leaves no cooldown.
/// Control: cooling every release
#[tokio::test]
async fn a_person_who_never_joined_frees_the_seat_at_once() {
    database_test!(|db| async move {
        granted(&db, 2).await;
        let id = create(&db, &[0, 1], at(0)).await;
        put(&db, &id, &[0], at(1)).await.expect("unseat");
        assert_eq!(holds(&db, 1).await, Default::default());
        put(&db, &id, &[0, 2], at(1)).await.expect("the next one");
    });
}

/// Every way a seat ends reaches the server's slots, with the cooldown.
/// Control: leaving `release_slots` out of any one of the four paths (the
/// owner's list, the release of a user, the release of one seat, the
/// deletion of the channel) fails its line
#[tokio::test]
async fn every_way_of_releasing_reaches_the_slot() {
    database_test!(|db| async move {
        granted(&db, 25).await;
        for n in 1..=5 {
            let (left, other) = (
                create(&db, &[0, n], at(0)).await,
                create(&db, &[0, n], at(0)).await,
            );
            got_keys(&db, &left, n).await;
            let seated_at = seat_of(&db, &left, n).await.expect("a seat").seated_at;
            match n {
                1 => {
                    put(&db, &left, &[0], at(1)).await.expect("the list");
                }
                2 => {
                    db.release_channel_seats_for_user(&user(n), Some(SERVER), at(1))
                        .await
                        .expect("leaving the server");
                }
                3 => {
                    db.release_channel_seats_for_user(&user(n), None, at(1))
                        .await
                        .expect("deleting the account");
                }
                4 => {
                    let cause = SeatReleaseCause::AccessLost;
                    assert!(db
                        .release_channel_seat(&left, &user(n), seated_at, cause, at(1))
                        .await
                        .expect("losing access"));
                }
                _ => db
                    .delete_protected_channel_data(&left)
                    .await
                    .expect("deleting the channel"),
            }
            let (channels, cooldown) = holds(&db, n).await;
            // Leaving the server or the account ends every seat
            let kept = if n == 2 || n == 3 {
                BTreeSet::new()
            } else {
                only(&[&other])
            };
            assert_eq!(channels, kept, "path {n}");
            if n == 5 {
                // A deletion takes its own time
                let soonest = Timestamp::now_utc()
                    .checked_add(Duration::days(SEAT_COOLDOWN_DAYS - 1))
                    .expect("timestamp");
                assert!(cooldown.is_some_and(|until| until > soonest));
            } else {
                assert_eq!(cooldown, cooled(1), "path {n}");
            }
            remove_channel(&db, &left).await;
            remove_channel(&db, &other).await;
        }
    });
}

/// Losing access in one channel and leaving the server later: the later of
/// the two cooldowns holds, also when the releases are written the other way
/// round.
/// Control: a release that writes its cooldown over the slot's
#[tokio::test]
async fn an_earlier_cooldown_never_replaces_a_later_one() {
    database_test!(|db| async move {
        granted(&db, 10).await;
        for (n, order) in [(1, [1, 5]), (2, [5, 1])] {
            let channels = [
                create(&db, &[0, n], at(0)).await,
                create(&db, &[0, n], at(0)).await,
            ];
            for id in &channels {
                got_keys(&db, id, n).await;
            }
            let seated_at = seat_of(&db, &channels[0], n).await.expect("seat").seated_at;
            let cause = SeatReleaseCause::AccessLost;
            db.release_channel_seat(&channels[0], &user(n), seated_at, cause, at(order[0]))
                .await
                .expect("losing access");
            assert_eq!(holds(&db, n).await.0, only(&[&channels[1]]));
            db.release_channel_seats_for_user(&user(n), Some(SERVER), at(order[1]))
                .await
                .expect("leaving");
            assert_eq!(holds(&db, n).await, (BTreeSet::new(), cooled(5)));
        }
    });
}

/// A channel deleted while one person's seat in it cools and another's is
/// active: both slots keep a cooldown, though no seat row is left.
/// Control: deleting the seats without carrying the cooldowns over
#[tokio::test]
async fn deleting_a_channel_keeps_the_cooldowns() {
    database_test!(|db| async move {
        granted(&db, 3).await;
        let id = create(&db, &[0, 1, 2], at(0)).await;
        got_keys(&db, &id, 1).await;
        got_keys(&db, &id, 2).await;
        // The slot of the first one forgot its cooldown: the seat still
        // knows it
        let now = Timestamp::now_utc();
        put(&db, &id, &[0, 2], now).await.expect("unseat");
        put_slot(&db, &slot(1, &[], None)).await;

        remove_channel(&db, &id).await;
        assert_eq!(db.fetch_channel_seats(&id).await.expect("seats"), vec![]);
        for n in [1, 2] {
            let held = slot_of(&db, n).await.expect("a slot");
            assert!(held.channels.is_empty());
            assert!(held.is_used(now), "person {n}");
        }
        assert!(!slot_of(&db, 0).await.is_some_and(|slot| slot.is_used(now)));
    });
}

/// Removing people works in every state of the server and of the channel's
/// row, over the limit, and with no grant row at all, by a list, by leaving
/// and by losing access. Seating someone works in one state only, but the
/// owner's own seat comes back in every state, alone.
/// Control: a list or a release that needs the grant to be readable or
/// active, or the server to be within its limit, whatever it does; for the
/// owner, their seat refused like anyone's, or someone let in with them
#[tokio::test]
async fn people_can_always_be_removed() {
    use ServerProtectionState::{Active, Ending, Expired, Frozen, Grace, Terminated};

    database_test!(|db| async move {
        granted(&db, 10).await;
        let id = create(&db, &[0], at(0)).await;
        for state in [Active, Grace, Frozen, Expired, Terminated, Ending] {
            // More seats than people, and fewer
            for seats in [10, 1] {
                let what = format!("{state:?} with {seats} seats");
                put_state(&db, &id, Active, 10).await;
                // Someone the server released is seated again only after a
                // list without them
                for people in [&[0][..], &[0, 1, 2, 3]] {
                    put(&db, &id, people, at(0)).await.expect("seat");
                }

                put_state(&db, &id, state, seats).await;
                put(&db, &id, &[0, 1, 2], at(0))
                    .await
                    .unwrap_or_else(|error| panic!("{what}: {error:?}"));
                assert_eq!(holds(&db, 3).await, Default::default(), "{what}");

                let back = put(&db, &id, &[0, 1, 2, 3], at(0)).await;
                match (state, seats) {
                    (Active, 10) => {
                        back.expect("seat");
                    }
                    (Active, _) => assert!(matches!(
                        error_of(back),
                        ErrorType::SeatCapReached { max: 1 }
                    )),
                    _ => assert!(
                        matches!(error_of(back), ErrorType::InvalidOperation),
                        "{what}"
                    ),
                }

                db.release_channel_seats_for_user(&user(2), Some(SERVER), at(0))
                    .await
                    .unwrap_or_else(|error| panic!("{what}: {error:?}"));
                assert_eq!(holds(&db, 2).await, Default::default(), "{what}");
                let seated_at = seat_of(&db, &id, 1).await.expect("a seat").seated_at;
                let cause = SeatReleaseCause::AccessLost;
                assert!(db
                    .release_channel_seat(&id, &user(1), seated_at, cause, at(0))
                    .await
                    .unwrap_or_else(|error| panic!("{what}: {error:?}")));
                assert_eq!(holds(&db, 1).await, Default::default(), "{what}");

                let seated_at = seat_of(&db, &id, 0).await.expect("a seat").seated_at;
                let cause = SeatReleaseCause::AccessLost;
                assert!(db
                    .release_channel_seat(&id, &user(0), seated_at, cause, at(0))
                    .await
                    .unwrap_or_else(|error| panic!("{what}: {error:?}")));
                if state != Active {
                    let error = error_of(put(&db, &id, &[0, 3], at(0)).await);
                    assert!(matches!(error, ErrorType::InvalidOperation), "{what}");
                    assert_eq!(holds(&db, 3).await, Default::default(), "{what}");
                }
                put(&db, &id, &[0], at(0))
                    .await
                    .unwrap_or_else(|error| panic!("{what}: {error:?}"));
                assert!(seat_of(&db, &id, 0).await.expect("a seat").is_active());
            }
        }

        put_state(&db, &id, Active, 10).await;
        for people in [&[0][..], &[0, 1]] {
            put(&db, &id, people, at(0)).await.expect("seat");
        }
        match &db {
            Database::Reference(reference) => {
                reference.server_protections.lock().await.clear();
            }
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                // Worse than none: one that does not read
                mongo
                    .col::<bson::Document>("server_protections")
                    .replace_one(doc! { "_id": SERVER }, doc! { "state": 7_i32 })
                    .await
                    .expect("break the row");
            }
        }
        put(&db, &id, &[0], at(0)).await.expect("remove");
        assert_eq!(holds(&db, 1).await, Default::default());
        db.release_channel_seats_for_user(&user(0), Some(SERVER), at(0))
            .await
            .expect("release");
        assert_eq!(
            db.fetch_server_slots(SERVER)
                .await
                .expect("slots")
                .iter()
                .filter(|slot| slot.is_used(at(0)))
                .count(),
            0
        );
    });
}

/// With adding switched off, a list that removes someone lands in every
/// state of the server, also when it brings the owner's own seat back.
/// Nobody else is let in with it: not a new person, and not one who was
/// seated before.
/// Control: the signer's return refused like any claim while adding is off,
/// or the switch not asked at all (the active server lets person 3 in)
#[tokio::test]
async fn the_owner_removes_people_while_adding_is_off() {
    use ServerProtectionState::{Active, Ending, Expired, Frozen, Grace, Terminated};

    database_test!(|db| async move {
        granted(&db, 10).await;
        let id = create(&db, &[0], at(0)).await;
        for state in [Active, Grace, Frozen, Expired, Terminated, Ending] {
            put_state(&db, &id, Active, 10).await;
            for people in [&[0][..], &[0, 1, 2]] {
                put(&db, &id, people, at(0)).await.expect("seat");
            }
            put_state(&db, &id, state, 10).await;

            let seated_at = seat_of(&db, &id, 0).await.expect("a seat").seated_at;
            let cause = SeatReleaseCause::AccessLost;
            assert!(db
                .release_channel_seat(&id, &user(0), seated_at, cause, at(0))
                .await
                .expect("release"));

            let refused = |error: &ErrorType| match state {
                Active => matches!(error, ErrorType::FeatureDisabled { .. }),
                _ => matches!(error, ErrorType::InvalidOperation),
            };
            for people in [&[0, 1, 3][..], &[0, 3]] {
                let error = error_of(put_with_adding_off(&db, &id, people, at(0)).await);
                assert!(refused(&error), "{state:?}: {error:?}");
                assert_eq!(holds(&db, 0).await, Default::default(), "{state:?}");
                assert_eq!(holds(&db, 3).await, Default::default(), "{state:?}");
            }

            let outcome = put_with_adding_off(&db, &id, &[0, 1], at(0))
                .await
                .unwrap_or_else(|error| panic!("{state:?}: {error:?}"));
            assert_eq!(outcome.claimed, vec![user(0)], "{state:?}");
            assert_eq!(outcome.released, vec![user(2)], "{state:?}");
            assert_eq!(holds(&db, 0).await.0, only(&[&id]), "{state:?}");
            assert_eq!(holds(&db, 2).await, Default::default(), "{state:?}");

            // Person 2 was seated a moment ago, and is an addition all the
            // same. A removal alone lands
            let error = error_of(put_with_adding_off(&db, &id, &[0, 1, 2], at(0)).await);
            assert!(refused(&error), "{state:?}: {error:?}");
            let outcome = put_with_adding_off(&db, &id, &[0], at(0))
                .await
                .unwrap_or_else(|error| panic!("{state:?}: {error:?}"));
            assert_eq!(outcome.released, vec![user(1)], "{state:?}");
        }
    });
}

/// The owner lost their seat and someone took the place: the next list of a
/// full server still brings the owner back, since the stored list names them
/// and nobody is added. With anyone else in it, it is refused.
/// Control: counting the slots, or the channel's own seats, for the signer
/// too; on MongoDB also reading the other slots for nothing
#[tokio::test]
async fn the_owner_comes_back_to_a_full_server() {
    database_test!(|db| async move {
        granted(&db, 3).await;
        let id = create(&db, &[0, 1, 2], at(0)).await;
        let seated_at = seat_of(&db, &id, 0).await.expect("a seat").seated_at;
        let cause = SeatReleaseCause::AccessLost;
        assert!(db
            .release_channel_seat(&id, &user(0), seated_at, cause, at(0))
            .await
            .expect("release"));
        // The two who are left are all it has room for
        db.upsert_server_grant(SERVER, 2, 4, ADMIN, at(0))
            .await
            .expect("two seats");
        assert!(matches!(
            error_of(put(&db, &id, &[0, 1, 2, 3], at(0)).await),
            ErrorType::SeatCapReached { max: 2 }
        ));
        assert_eq!(holds(&db, 0).await, Default::default());

        #[cfg(feature = "mongodb")]
        if let Database::MongoDb(mongo) = &db {
            // Someone else's slot that does not read
            put_slot(&db, &slot(5, &["01ELSEWHERE"], None)).await;
            mongo
                .col::<bson::Document>("server_slots")
                .update_one(
                    doc! { "user_id": user(5) },
                    doc! { "$set": { "channels": 5_i32 } },
                )
                .await
                .expect("break a slot");
        }
        let outcome = put(&db, &id, &[0, 1, 2], at(0)).await.expect("back");
        assert_eq!(outcome.claimed, vec![user(0)]);
        drop_slot(&db, 5).await;
        assert_eq!(holds(&db, 0).await, (only(&[&id]), None));
        assert!(seat_of(&db, &id, 0).await.expect("a seat").is_active());
    });
}

/// A repair makes the slots say what the seats say, and keeps the longer
/// cooldown of the two.
/// Control: a repair that writes the seats' cooldown over the slot's fails
/// at person 2, one that leaves cooldowns alone at person 1
#[tokio::test]
async fn a_repair_follows_the_seats_and_never_shortens_a_cooldown() {
    database_test!(|db| async move {
        granted(&db, 10).await;
        let id = create(&db, &[0, 1, 2, 3], at(0)).await;
        // Seats released behind the slots' back
        for n in [1, 2] {
            let mut seat = seat_of(&db, &id, n).await.expect("a seat");
            seat.keys_received_at = Some(at(0));
            seat.release(at(1), SeatReleaseCause::ServerRemoval, false)
                .expect("release");
            put_seat(&db, &seat).await;
        }
        put_slot(&db, &slot(2, &[&id], cooled(6))).await;
        // A slot lost, and one that holds nothing
        put_slot(&db, &slot(3, &[], None)).await;
        put_slot(&db, &slot(7, &[], cooled(-20))).await;

        let repair = db.repair_server_slots(SERVER, at(2)).await.expect("repair");
        assert_eq!((repair.repaired, repair.failed), (3, 0));
        assert!(!repair.server_gone);
        assert_eq!(holds(&db, 0).await, (only(&[&id]), None));
        assert_eq!(holds(&db, 1).await, (BTreeSet::new(), cooled(1)));
        assert_eq!(holds(&db, 2).await, (BTreeSet::new(), cooled(6)));
        assert_eq!(holds(&db, 3).await, (only(&[&id]), None));
        assert_eq!(slot_of(&db, 7).await, None, "nothing left to hold");

        let again = db.repair_server_slots(SERVER, at(2)).await.expect("repair");
        assert_eq!((again.repaired, again.failed), (0, 0));

        // A channel whose content is over can't tell: its place stays
        db.terminate_server_protection(SERVER, ADMIN, "abuse", at(2))
            .await
            .expect("terminate");
        let mut seat = seat_of(&db, &id, 3).await.expect("a seat");
        seat.release(at(2), SeatReleaseCause::ServerRemoval, false)
            .expect("release");
        put_seat(&db, &seat).await;
        db.repair_server_slots(SERVER, at(2)).await.expect("repair");
        assert_eq!(holds(&db, 3).await.0, only(&[&id]));
    });
}

/// Repair the server's slots, with `act` run once in the middle of the repair
/// of `user(n)`: after its reads, before its writes
#[cfg(feature = "mongodb")]
async fn repair_during<F, A>(db: &Database, n: u32, act: F) -> ServerSlotRepair
where
    F: Fn(Database) -> A + Send + Sync + 'static,
    A: Future<Output = ()> + Send + 'static,
{
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use super::ops::server_protection_tests::with_slot_repair_hook;

    let ran = Arc::new(AtomicBool::new(false));
    let act = Arc::new(act);
    let (inside, first) = (db.clone(), ran.clone());
    let repair = with_slot_repair_hook(
        &user(n),
        Arc::new(move || {
            let (db, act, ran) = (inside.clone(), act.clone(), first.clone());
            Box::pin(async move {
                if !ran.swap(true, Ordering::SeqCst) {
                    act(db).await;
                }
            })
        }),
        db.repair_server_slots(SERVER, at(0)),
    )
    .await
    .expect("repair");
    assert!(ran.load(Ordering::SeqCst), "the repair never got there");
    repair
}

/// A seat claimed while a repair of the same person runs is not lost, also
/// when the slot named the channel already and the claim leaves its list as
/// it is.
/// Control: a repair that reads the seats outside the transaction that
/// writes the slot fails the first; a claim that does not raise the slot's
/// serial fails the second
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn a_claim_during_a_repair_is_kept() {
    database_test!(|db| async move {
        if !matches!(db, Database::MongoDb(_)) {
            // Under one lock there is no such moment
            return;
        }
        granted(&db, 10).await;
        for listed in [false, true] {
            let (one, two) = (
                create(&db, &[0, 1], at(0)).await,
                create(&db, &[0], at(0)).await,
            );
            // Without the first repair has a channel to add, with both one
            // to take out
            let both = [one.as_str(), two.as_str()];
            let held = if listed { &both[..] } else { &[] };
            put_slot(&db, &slot(1, held, None)).await;

            let claimed = two.clone();
            let repair = repair_during(&db, 1, move |db| {
                let id = claimed.clone();
                async move {
                    put(&db, &id, &[0, 1], at(0)).await.expect("seat");
                }
            })
            .await;
            // The second time it finds the slot as it should be, or adds the
            // channel that was missing
            let repaired = usize::from(!listed);
            assert_eq!((repair.repaired, repair.failed), (repaired, 0));
            assert_eq!(holds(&db, 1).await.0, only(&[&one, &two]));
            for id in [&one, &two] {
                remove_channel(&db, id).await;
            }
        }
    });
}

/// A seat released, or its channel deleted, while a repair of the same
/// person runs does not come back: neither where the slot is lost and the
/// release has none to write, nor where it does not name the channel and the
/// release leaves its list as it is.
/// Control: a repair that writes the slot and not the seats it read. (Where
/// there is a slot, the serial a release raises stops it too.)
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn a_release_during_a_repair_stays_released() {
    database_test!(|db| async move {
        if !matches!(db, Database::MongoDb(_)) {
            return;
        }
        granted(&db, 10).await;
        for (has_slot, deletes) in [(false, false), (true, false), (false, true), (true, true)] {
            let id = create(&db, &[0, 1], at(0)).await;
            if has_slot {
                put_slot(&db, &slot(1, &[], None)).await;
            } else {
                drop_slot(&db, 1).await;
            }
            let released = id.clone();
            let repair = repair_during(&db, 1, move |db| {
                let id = released.clone();
                async move {
                    if deletes {
                        db.delete_protected_channel_data(&id).await.expect("delete");
                    } else {
                        put(&db, &id, &[0], at(0)).await.expect("unseat");
                    }
                }
            })
            .await;
            let what = format!("slot {has_slot}, deleted {deletes}");
            assert_eq!((repair.repaired, repair.failed), (0, 0), "{what}");
            assert_eq!(holds(&db, 1).await, Default::default(), "{what}");
            remove_channel(&db, &id).await;
        }
    });
}

/// The same at full speed: a release racing a repair that would write the
/// slot leaves nobody in it.
/// Control: as above, on MongoDB
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_races_a_repair() {
    database_test!(|db| async move {
        granted(&db, 10).await;
        let id = create(&db, &[0], at(0)).await;
        let (mut repaired_first, mut released_first) = (0, 0);
        for round in 0..60 {
            // Someone the server released is seated again only after a list
            // without them
            for people in [&[0][..], &[0, 1]] {
                put(&db, &id, people, at(0)).await.expect("seat");
            }
            drop_slot(&db, 1).await;
            let (repairing, releasing) = (db.clone(), db.clone());
            let (repair, released) = race_in_turn(
                round,
                async move { repairing.repair_server_slots(SERVER, at(0)).await },
                async move {
                    releasing
                        .release_channel_seats_for_user(&user(1), Some(SERVER), at(0))
                        .await
                },
            )
            .await;
            released.expect("release");
            let repair = repair.expect("repair");
            assert_eq!(repair.failed, 0, "round {round}");
            match repair.repaired {
                0 => released_first += 1,
                _ => repaired_first += 1,
            }
            assert_eq!(holds(&db, 1).await, Default::default(), "round {round}");
        }
        assert!(
            repaired_first > 0 && released_first > 0,
            "{repaired_first} repaired first, {released_first} released first"
        );
    });
}

/// One person's row that does not read stops only that person's repair, and
/// takes nothing from them.
/// Control: a repair that skips a seat it can't decode empties the slot
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn a_repair_leaves_what_it_cannot_read() {
    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            return;
        };
        granted(&db, 10).await;
        let id = create(&db, &[0, 1, 2], at(0)).await;
        mongo
            .col::<bson::Document>("channel_seats")
            .update_one(
                doc! { "_id": ChannelSeat::composite_id(&id, &user(1)) },
                doc! { "$set": { "seated_at": "broken" } },
            )
            .await
            .expect("break a seat");
        put_slot(&db, &slot(2, &[], None)).await;

        let repair = db.repair_server_slots(SERVER, at(0)).await.expect("repair");
        assert_eq!((repair.repaired, repair.failed), (1, 1));
        for n in [1, 2] {
            assert_eq!(holds(&db, n).await.0, only(&[&id]), "person {n}");
        }
    });
}

// ---------------------------------------------------------------------------
// The server's state
// ---------------------------------------------------------------------------

/// Control: a fan-out over the channel rows without the `server_scope`
/// filter, or none at all
#[tokio::test]
async fn the_channel_rows_follow_the_server() {
    use ServerProtectionState::{Active, Expired, Frozen, Grace};

    database_test!(|db| async move {
        granted(&db, 10).await;
        let ids = [
            create(&db, &[0], at(0)).await,
            create(&db, &[0], at(0)).await,
        ];
        let rows = |db: Database| {
            let ids = ids.clone();
            async move {
                let mut rows = Vec::new();
                for id in &ids {
                    let row = db
                        .fetch_channel_entitlement(id)
                        .await
                        .expect("fetch")
                        .expect("a row");
                    rows.push((row.state, row.slot_cap));
                }
                rows
            }
        };
        for (from, to, state) in [
            (Active, Grace, ChannelEntitlementState::Grace),
            (Grace, Frozen, ChannelEntitlementState::Frozen),
            (Frozen, Active, ChannelEntitlementState::Active),
        ] {
            assert!(db
                .set_server_protection_state(SERVER, from, to, at(1))
                .await
                .expect("change"));
            assert_eq!(rows(db.clone()).await, vec![(state, 10); 2]);
            assert!(
                !db.set_server_protection_state(SERVER, from, to, at(1))
                    .await
                    .expect("again"),
                "no longer in {from:?}"
            );
        }

        let row = db
            .upsert_server_grant(SERVER, 25, 4, "01OTHER", at(1))
            .await
            .expect("more seats");
        assert_eq!((row.slot_cap, row.device_cap), (25, 4));
        assert_eq!(row.granted_by, "01OTHER");
        assert_eq!(
            db.fetch_server_protection(SERVER).await.expect("fetch"),
            Some(row)
        );
        assert_eq!(
            rows(db.clone()).await,
            vec![(ChannelEntitlementState::Active, 25); 2]
        );

        for to in [
            ServerProtectionState::Terminated,
            ServerProtectionState::Ending,
        ] {
            assert!(db
                .set_server_protection_state(SERVER, Active, to, at(1))
                .await
                .is_err());
        }
        assert!(db
            .set_server_protection_state(SERVER, Active, Expired, at(1))
            .await
            .expect("expire"));
        assert_eq!(
            rows(db.clone()).await,
            vec![(ChannelEntitlementState::Deleted, 25); 2]
        );
        assert!(db
            .set_server_protection_state(SERVER, Expired, Active, at(1))
            .await
            .is_err());
    });
}

/// Control: a grant that does not look at the slots, or at the server
#[tokio::test]
async fn a_grant_needs_a_protected_server_and_room_for_its_people() {
    database_test!(|db| async move {
        granted(&db, 10).await;
        create(&db, &[0, 1, 2], at(0)).await;
        assert!(matches!(
            error_of(db.upsert_server_grant(SERVER, 2, 4, ADMIN, at(0)).await),
            ErrorType::SeatCapReached { max: 2 }
        ));
        db.upsert_server_grant(SERVER, 3, 4, ADMIN, at(0))
            .await
            .expect("just enough");

        let mut ordinary = db.fetch_server(SERVER).await.expect("the server");
        ordinary.id = "01ORDINARY".to_string();
        ordinary.protected_mode = false;
        db.insert_server(&ordinary).await.expect("a server");
        for id in ["01ORDINARY", "01GONE"] {
            assert!(matches!(
                error_of(db.upsert_server_grant(id, 10, 4, ADMIN, at(0)).await),
                ErrorType::InvalidOperation
            ));
            assert_eq!(db.fetch_server_protection(id).await.expect("fetch"), None);
            assert!(db.begin_server_ending(id, at(0)).await.is_err());
            assert!(db
                .terminate_server_protection(id, ADMIN, "abuse", at(0))
                .await
                .is_err());
        }
    });
}

/// Control: a second `begin_server_ending` that notes `Ending` as the state
/// to go back to, or an undo that does not look for `Terminated`
#[tokio::test]
async fn ending_a_server_can_be_undone_until_it_is_terminated() {
    use ServerProtectionState::{Ending, Frozen, Terminated};

    database_test!(|db| async move {
        ungranted(&db).await;
        let state = |db: Database| async move {
            db.fetch_server_protection(SERVER)
                .await
                .expect("fetch")
                .map(|row| (row.state, row.ending_from))
        };
        // Never granted: the row is there only while the server ends
        assert!(!db.cancel_server_ending(SERVER).await.expect("cancel"));
        db.begin_server_ending(SERVER, at(0)).await.expect("begin");
        assert_eq!(state(db.clone()).await, Some((Ending, None)));
        assert!(db
            .upsert_server_grant(SERVER, 10, 4, ADMIN, at(0))
            .await
            .is_err());
        assert!(db.cancel_server_ending(SERVER).await.expect("cancel"));
        assert_eq!(state(db.clone()).await, None);

        put_protection(&db, &protection(SERVER, Frozen)).await;
        for _ in 0..2 {
            db.begin_server_ending(SERVER, at(1)).await.expect("begin");
            assert_eq!(state(db.clone()).await, Some((Ending, Some(Frozen))));
        }
        assert!(db.cancel_server_ending(SERVER).await.expect("cancel"));
        assert_eq!(state(db.clone()).await, Some((Frozen, None)));
        assert!(!db.cancel_server_ending(SERVER).await.expect("cancel"));

        db.begin_server_ending(SERVER, at(1)).await.expect("begin");
        db.terminate_server_protection(SERVER, ADMIN, "abuse", at(1))
            .await
            .expect("terminate");
        assert!(!db.cancel_server_ending(SERVER).await.expect("cancel"));
        assert_eq!(state(db.clone()).await, Some((Terminated, None)));

        // A terminated server that is deleted still counts as terminated
        db.begin_server_ending(SERVER, at(1)).await.expect("begin");
        let row = db.fetch_server_protection(SERVER).await.expect("fetch");
        assert!(row.expect("a row").calls_stopped());
    });
}

/// An ending that a delete left behind is put back by when it began: only one
/// from before the given time, and one that does not say when. A delete that
/// is tried again counts from then. A final one, a terminated server and one
/// that is not ending stay as they are.
///
/// Controls (each driver): the date not compared; not noted by the first
/// `begin_server_ending` or by a repeated one; a row without one kept;
/// `ending_is_final` not asked
#[tokio::test]
async fn an_ending_left_behind_is_put_back() {
    use ServerProtectionState::{Active, Expired, Frozen, Terminated};

    database_test!(|db| async move {
        let undo = |db: Database, before: i64| async move {
            db.cancel_stale_server_ending(SERVER, at(before))
                .await
                .expect("the undo")
        };
        ungranted(&db).await;
        assert!(!undo(db.clone(), 9).await, "no row");
        for state in [
            None,
            Some(Active),
            Some(Frozen),
            Some(Expired),
            Some(Terminated),
        ] {
            if let Some(state) = state {
                put_protection(&db, &protection(SERVER, state)).await;
            }
            let before = db.fetch_server_protection(SERVER).await.expect("fetch");
            assert!(!undo(db.clone(), 9).await, "{state:?}: not ending");

            for forgotten in [false, true] {
                db.begin_server_ending(SERVER, at(1)).await.expect("begin");
                db.begin_server_ending(SERVER, at(5)).await.expect("again");
                let ending = db.fetch_server_protection(SERVER).await.expect("fetch");
                assert_eq!(ending.as_ref().expect("a row").ending_since, Some(at(5)));
                for not_before in [1, 3, 5] {
                    assert!(!undo(db.clone(), not_before).await, "{state:?}");
                }
                let kept = db.fetch_server_protection(SERVER).await.expect("fetch");
                assert_eq!(kept, ending, "{state:?}");

                if forgotten {
                    forget_when_it_began(&db).await;
                }
                assert!(
                    undo(db.clone(), if forgotten { 0 } else { 6 }).await,
                    "{state:?}"
                );
                let back = db.fetch_server_protection(SERVER).await.expect("fetch");
                assert_eq!(
                    back.map(|row| ServerProtection {
                        txn_serial: 0,
                        ..row
                    }),
                    before.clone().map(|row| ServerProtection {
                        txn_serial: 0,
                        ..row
                    }),
                    "{state:?}"
                );
            }
        }

        put_protection(&db, &protection(SERVER, Active)).await;
        db.begin_server_ending(SERVER, at(1)).await.expect("begin");
        assert!(db.mark_server_ending_final(SERVER).await.expect("mark"));
        assert!(!undo(db.clone(), 9).await, "final");
        forget_when_it_began(&db).await;
        assert!(!undo(db.clone(), 9).await, "final, and no date");
    });
}

/// The row of a terminated server says who ended it, when and why, with a
/// grant, without one and while it was being deleted. Doing it again changes
/// nothing of that, and neither does deleting the server.
///
/// Controls (each driver): not written on a row that is there, or on one that
/// is made; the first replaced by the second; on MongoDB the reason not
/// passed as a literal (it starts with a `$`)
#[tokio::test]
async fn who_ended_a_server_is_kept() {
    use ServerProtectionState::{Active, Ending, Terminated};

    database_test!(|db| async move {
        ungranted(&db).await;
        for before in [None, Some(Active), Some(Ending)] {
            if let Some(state) = before {
                put_protection(&db, &protection(SERVER, state)).await;
            }
            db.terminate_server_protection(SERVER, "01STAFF", "$state", at(1))
                .await
                .expect("terminate");
            db.terminate_server_protection(SERVER, ADMIN, "again", at(2))
                .await
                .expect("once more");
            db.begin_server_ending(SERVER, at(3)).await.expect("begin");
            assert!(db.cancel_server_ending(SERVER).await.expect("cancel"));

            let row = db.fetch_server_protection(SERVER).await.expect("fetch");
            let row = row.expect("a row");
            assert_eq!((row.state, row.ending_since), (Terminated, None));
            assert_eq!(
                row.termination,
                Some(ServerTermination {
                    by: "01STAFF".to_string(),
                    at: at(1),
                    reason: "$state".to_string(),
                }),
                "{before:?}"
            );
        }
    });
}

/// Once an attempt to delete the server destroyed something, no later one is
/// undone: the server would be active again without its rows or without one
/// of its channels. A channel deleted before the ending does not count.
/// Control: the first destructive step not noted on the grant: by
/// `delete_server_protection_data` for the first ending here, by the
/// deletion of a channel for the second
#[tokio::test]
async fn an_ending_that_destroyed_something_is_not_undone() {
    use ServerProtectionState::{Active, Ending, Terminated};

    database_test!(|db| async move {
        granted(&db, 10).await;
        let state = |db: Database| async move {
            db.fetch_server_protection(SERVER)
                .await
                .expect("fetch")
                .map(|row| (row.state, row.ending_from))
        };
        let not_undone = |db: Database| async move {
            // Also not by the next attempt
            for _ in 0..2 {
                assert!(!db.cancel_server_ending(SERVER).await.expect("cancel"));
                db.begin_server_ending(SERVER, at(1)).await.expect("begin");
            }
            assert!(!db.cancel_server_ending(SERVER).await.expect("cancel"));
        };

        db.begin_server_ending(SERVER, at(0)).await.expect("begin");
        db.delete_server_protection_data(SERVER)
            .await
            .expect("delete");
        not_undone(db.clone()).await;
        assert_eq!(state(db.clone()).await, Some((Ending, Some(Active))));

        put_protection(&db, &protection(SERVER, Active)).await;
        let (one, two) = (
            create(&db, &[0], at(0)).await,
            create(&db, &[0], at(0)).await,
        );
        db.delete_protected_channel_data(&one)
            .await
            .expect("an ordinary deletion");
        db.begin_server_ending(SERVER, at(0)).await.expect("begin");
        assert!(db.cancel_server_ending(SERVER).await.expect("cancel"));
        assert_eq!(state(db.clone()).await, Some((Active, None)));
        db.begin_server_ending(SERVER, at(0)).await.expect("begin");
        db.delete_protected_channel_data(&two)
            .await
            .expect("delete");
        not_undone(db.clone()).await;
        assert_eq!(state(db.clone()).await, Some((Ending, Some(Active))));

        // A terminated server: its calls stay over
        db.terminate_server_protection(SERVER, ADMIN, "abuse", at(1))
            .await
            .expect("terminate");
        db.begin_server_ending(SERVER, at(1)).await.expect("begin");
        not_undone(db.clone()).await;
        assert_eq!(state(db.clone()).await, Some((Ending, Some(Terminated))));
        let row = db.fetch_server_protection(SERVER).await.expect("fetch");
        assert!(row.expect("a row").calls_stopped());
    });
}

/// A server that was never granted anything: its row was made for the ending
/// and goes with an undo, but not once something is destroyed.
/// Control: `delete_server_protection_data` not noting it
#[tokio::test]
async fn an_ungranted_ending_is_final_too() {
    database_test!(|db| async move {
        ungranted(&db).await;
        db.begin_server_ending(SERVER, at(0)).await.expect("begin");
        db.delete_server_protection_data(SERVER)
            .await
            .expect("delete");
        assert!(!db.cancel_server_ending(SERVER).await.expect("cancel"));
        let row = db.fetch_server_protection(SERVER).await.expect("fetch");
        let row = row.expect("the row stays");
        assert_eq!(row.state, ServerProtectionState::Ending);
        assert!(row.ending_is_final);
    });
}

/// Control: a termination that only updates a row that is there
#[tokio::test]
async fn a_termination_is_final_with_or_without_a_row() {
    database_test!(|db| async move {
        ungranted(&db).await;
        for _ in 0..2 {
            db.terminate_server_protection(SERVER, ADMIN, "abuse", at(0))
                .await
                .expect("terminate");
            let row = db.fetch_server_protection(SERVER).await.expect("fetch");
            assert_eq!(row.expect("a row").state, ServerProtectionState::Terminated);
        }
        assert!(db
            .upsert_server_grant(SERVER, 10, 4, ADMIN, at(0))
            .await
            .is_err());

        put_protection(&db, &protection(SERVER, ServerProtectionState::Active)).await;
        let id = create(&db, &[0, 1], at(0)).await;
        db.terminate_server_protection(SERVER, ADMIN, "abuse", at(1))
            .await
            .expect("terminate");
        let row = db.fetch_channel_entitlement(&id).await.expect("fetch");
        assert_eq!(row.expect("a row").state, ChannelEntitlementState::Deleted);
        db.release_channel_seats_for_user(&user(1), Some(SERVER), at(1))
            .await
            .expect("leaving still works");
        assert_eq!(holds(&db, 1).await, Default::default());
    });
}

/// The two halves of a server delete: what the server leaves goes while its
/// row says it is ending, and that row goes with the server. A repair of a
/// server that is gone finishes the rest.
/// Control: dropping the protection row in the first call
#[tokio::test]
async fn a_deleted_server_leaves_nothing() {
    database_test!(|db| async move {
        granted(&db, 10).await;
        let id = create(&db, &[0, 1], at(0)).await;
        reserve(&db, at(0)).await;
        db.put_server_seat_request(SERVER, &user(2), at(0))
            .await
            .expect("a request");
        assert!(matches!(
            error_of(db.delete_server_protection_data(SERVER).await),
            ErrorType::InvalidOperation
        ));
        assert_eq!(holds(&db, 1).await.0, only(&[&id]));

        db.begin_server_ending(SERVER, at(0)).await.expect("begin");
        for _ in 0..2 {
            db.delete_server_protection_data(SERVER)
                .await
                .expect("the first half");
        }
        assert_eq!(db.fetch_server_slots(SERVER).await.expect("slots"), vec![]);
        assert_eq!(reservations(&db).await, 0);
        let requests = db.fetch_server_seat_requests(SERVER).await;
        assert_eq!(requests.expect("requests"), vec![]);
        let row = db.fetch_server_protection(SERVER).await.expect("fetch");
        assert_eq!(row.expect("a row").state, ServerProtectionState::Ending);

        // Stopped here, and a slot was written late
        remove_channel(&db, &id).await;
        put_slot(&db, &slot(1, &[&id], None)).await;
        db.delete_server(SERVER).await.expect("the server");
        assert_eq!(
            db.fetch_protected_server_ids(None, 10).await.expect("ids"),
            vec![SERVER.to_string()]
        );
        let repair = db.repair_server_slots(SERVER, at(0)).await.expect("repair");
        assert!(repair.server_gone);
        assert_eq!(
            db.fetch_server_protection(SERVER).await.expect("fetch"),
            None
        );
        assert_eq!(
            db.fetch_protected_server_ids(None, 10).await.expect("ids"),
            Vec::<String>::new()
        );
    });
}

/// Control: a page that starts at `after` and not behind it repeats a server;
/// without the `protected_mode` filter the ordinary one is listed
#[tokio::test]
async fn protected_servers_are_listed_in_pages() {
    database_test!(|db| async move {
        ungranted(&db).await;
        let server = db.fetch_server(SERVER).await.expect("the server");
        for (id, protected_mode) in [("01A", true), ("01B", false), ("01C", true)] {
            let mut server = server.clone();
            server.id = id.to_string();
            server.protected_mode = protected_mode;
            db.insert_server(&server).await.expect("a server");
        }
        let page = |after: Option<&'static str>, limit| {
            let db = db.clone();
            async move {
                db.fetch_protected_server_ids(after, limit)
                    .await
                    .expect("ids")
            }
        };
        assert_eq!(page(None, 2).await, vec!["01A", "01C"]);
        assert_eq!(page(Some("01C"), 2).await, vec![SERVER]);
        assert_eq!(page(Some(SERVER), 2).await, Vec::<String>::new());
        assert_eq!(page(None, 0).await, Vec::<String>::new());
    });
}

/// A server that several rows name is listed once and takes one place of a
/// page.
/// Control: a page counted in rows and not in servers ends at the first
/// server; without the comparison with the last id it is listed three times
#[tokio::test]
async fn a_server_named_by_several_slots_is_listed_once() {
    database_test!(|db| async move {
        for server_id in ["01A", "01B"] {
            for n in 0..3 {
                let slot = ServerSlot {
                    channels: vec!["01X".to_string()],
                    ..ServerSlot::new(server_id, &user(n))
                };
                put_slot(&db, &slot).await;
            }
        }
        for (after, limit, expected) in [
            (None, 1, vec!["01A"]),
            (None, 2, vec!["01A", "01B"]),
            (Some("01A"), 2, vec!["01B"]),
            (Some("01B"), 2, vec![]),
        ] {
            assert_eq!(
                db.fetch_protected_server_ids(after, limit)
                    .await
                    .expect("ids"),
                expected,
                "{after:?} {limit}"
            );
        }
    });
}

/// Mongo: a page of Protected servers comes from their own index, without a
/// sort, and ends at its limit: the ordinary servers, which come before and
/// between them here, are never looked at. Taken from the database profiler,
/// so it is the plan of the read as sent.
///
/// Controls: leave `servers` out of `protected_server_indexes` (ordinary
/// servers are read); a limit of 0 in `ids_after` (all 40 are read).
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn a_page_of_protected_servers_reads_no_ordinary_one() {
    use futures::TryStreamExt;

    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            eprintln!("NOTE a_page_of_protected_servers_reads_no_ordinary_one: Mongo only");
            return;
        };
        db.migrate_database().await.expect("schema");
        let mut servers: Vec<bson::Document> = Vec::new();
        for n in 0..100 {
            servers.push(doc! { "_id": format!("01A{n:03}") });
        }
        for n in 0..40 {
            servers.push(doc! { "_id": format!("01B{n:03}"), "protected_mode": true });
            for more in 0..5 {
                let id = format!("01B{n:03}-{more}");
                servers.push(doc! { "_id": id, "protected_mode": false });
            }
        }
        mongo
            .col::<bson::Document>("servers")
            .insert_many(servers)
            .await
            .expect("servers");

        let database = mongo.db();
        let profile = |level: i32| database.run_command(doc! { "profile": level });
        profile(2).await.expect("profiler on");
        let first = db.fetch_protected_server_ids(None, 5).await;
        let second = db.fetch_protected_server_ids(Some("01B004"), 5).await;
        profile(0).await.expect("profiler off");
        let ids = |from: u32| {
            (from..from + 5)
                .map(|n| format!("01B{n:03}"))
                .collect::<Vec<_>>()
        };
        assert_eq!(first.expect("ids"), ids(0));
        assert_eq!(second.expect("ids"), ids(5));

        let reads: Vec<bson::Document> = mongo
            .col::<bson::Document>("system.profile")
            .find(doc! { "command.find": "servers" })
            .await
            .expect("the profile")
            .try_collect()
            .await
            .expect("the profile");
        assert_eq!(reads.len(), 2, "{reads:?}");
        for read in &reads {
            let number = |field: &str| match read.get(field) {
                Some(bson::Bson::Int32(number)) => i64::from(*number),
                Some(bson::Bson::Int64(number)) => *number,
                other => panic!("{field}: {other:?}"),
            };
            assert_eq!(
                read.get_str("planSummary").ok(),
                Some("IXSCAN { protected_mode: 1, _id: 1 }"),
                "{read}"
            );
            assert!(!read.contains_key("hasSortStage"), "{read}");
            // One more key at most, to see that the page is full
            assert!(number("keysExamined") <= 6, "{read}");
            assert!(number("docsExamined") <= 5, "{read}");
        }
    });
}

/// Control: a request that does not look at the slot, or a delete without
/// the server filter
#[tokio::test]
async fn a_seat_request_is_kept_once_per_member() {
    database_test!(|db| async move {
        granted(&db, 10).await;
        create(&db, &[0, 1], at(0)).await;
        assert!(db
            .put_server_seat_request(SERVER, &user(2), at(1))
            .await
            .expect("a request"));
        assert!(db
            .put_server_seat_request(SERVER, &user(3), at(0))
            .await
            .expect("a request"));
        assert!(!db
            .put_server_seat_request(SERVER, &user(2), at(2))
            .await
            .expect("again"));
        for n in [1, MEMBERS + 1] {
            assert!(matches!(
                error_of(db.put_server_seat_request(SERVER, &user(n), at(0)).await),
                ErrorType::InvalidOperation
            ));
        }
        let asking = |db: Database| async move {
            db.fetch_server_seat_requests(SERVER)
                .await
                .expect("fetch")
                .into_iter()
                .map(|request| (request.user_id, request.at))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            asking(db.clone()).await,
            vec![(user(3), at(0)), (user(2), at(2))]
        );
        db.delete_server_seat_requests(&user(2), Some("01OTHER"))
            .await
            .expect("delete");
        assert_eq!(asking(db.clone()).await.len(), 2);
        db.delete_server_seat_requests(&user(2), Some(SERVER))
            .await
            .expect("delete");
        db.delete_server_seat_requests(&user(3), None)
            .await
            .expect("delete");
        assert_eq!(asking(db.clone()).await, vec![]);
    });
}

/// A request is stored only while the owner can give a seat, whatever the
/// caller looked at before. How many seats are free is not asked: the owner
/// can take one back.
///
/// Control: `claim_active_grant` left out of `put_seat_request_attempt`
/// (Mongo), `active` not asked in `put_server_seat_request` (Reference)
#[tokio::test]
async fn a_seat_is_asked_for_only_where_one_can_be_given() {
    use ServerProtectionState::{Active, Ending, Expired, Frozen, Grace, Terminated};

    database_test!(|db| async move {
        ungranted(&db).await;
        let ask =
            |db: Database| async move { db.put_server_seat_request(SERVER, &user(2), at(0)).await };
        let asks = |db: Database, n: u32| async move {
            db.has_server_seat_request(SERVER, &user(n))
                .await
                .expect("read")
        };

        let error = error_of(ask(db.clone()).await);
        assert!(
            matches!(error, ErrorType::InvalidOperation),
            "never granted: {error:?}"
        );
        for state in [Grace, Frozen, Expired, Terminated, Ending] {
            put_protection(&db, &protection(SERVER, state)).await;
            let error = error_of(ask(db.clone()).await);
            assert!(
                matches!(error, ErrorType::InvalidOperation),
                "{state:?}: {error:?}"
            );
            assert!(!asks(db.clone(), 2).await, "{state:?}");
        }

        put_protection(&db, &protection(SERVER, Active)).await;
        assert!(ask(db.clone()).await.expect("a request"));
        assert!(asks(db.clone(), 2).await);
        assert!(!asks(db.clone(), 3).await);
    });
}

/// Control: a stamp that writes `no_text` alone
#[tokio::test]
async fn a_channel_without_a_text_chat_takes_encrypted_calls_only() {
    database_test!(|db| async move {
        granted(&db, 10).await;
        let mut value = serde_json::to_value(text_channel("01VOICE")).expect("encode");
        value["voice"] = serde_json::json!({ "max_users": 5, "allow_guests": true });
        put_channel(&db, &serde_json::from_value(value).expect("decode")).await;
        put_channel(&db, &text_channel("01BARE")).await;
        for id in ["01VOICE", "01BARE"] {
            for _ in 0..2 {
                assert!(db.stamp_no_text(id).await.expect("stamp"));
            }
            let Channel::TextChannel { no_text, voice, .. } =
                db.fetch_channel(id).await.expect("the channel")
            else {
                panic!("a text channel");
            };
            assert!(no_text);
            let voice = voice.expect("voice settings");
            assert_eq!(voice.e2ee_mode, Some(VoiceE2eeMode::EncryptedOnly));
            assert_eq!(voice.allow_guests, None);
        }
        let id = create(&db, &[0], at(0)).await;
        assert!(!db.stamp_no_text(&id).await.expect("a protected channel"));
        assert!(!db.stamp_no_text("01GONE").await.expect("no channel"));
        let channel = db.fetch_channel(&id).await.expect("the channel");
        assert!(matches!(
            channel,
            Channel::TextChannel { no_text: false, .. }
        ));
    });
}

/// Every row written here is stored with exactly these fields, types and
/// values. The release before this one reads them: a state it does not know
/// or a date it takes for a number would fail there.
/// Control: a cooldown stored as a date, a state in another spelling, or a
/// field more
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn the_stored_rows_keep_their_shapes() {
    use bson::{Bson, Document};
    use ServerProtectionState::{Active, Expired, Frozen, Grace};

    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            return;
        };
        granted(&db, 10).await;
        let id = create(&db, &[0, 1], at(0)).await;
        got_keys(&db, &id, 1).await;
        put(&db, &id, &[0], at(1)).await.expect("unseat");
        let reserved = reserve(&db, at(0)).await;
        db.put_server_seat_request(SERVER, &user(2), at(0))
            .await
            .expect("a request");

        // A row without its serial, which is a number wherever there is one
        let stored = |collection: &'static str, filter: Document| {
            let mongo = mongo.clone();
            async move {
                let mut row = mongo
                    .col::<Document>(collection)
                    .find_one(filter)
                    .await
                    .expect("find")
                    .expect("a row");
                if let Some(serial) = row.remove("txn_serial") {
                    assert!(matches!(serial, Bson::Int64(_)), "{collection}: {serial:?}");
                }
                row
            }
        };
        let millis = |at: Timestamp| {
            at.duration_since(Timestamp::UNIX_EPOCH)
                .whole_milliseconds() as i64
        };
        let date = |at: Timestamp| bson::DateTime::from_millis(millis(at));

        let slot_id = ServerSlot::composite_id(SERVER, &user(1));
        assert_eq!(
            stored("server_slots", doc! { "_id": &slot_id }).await,
            doc! {
                "_id": slot_id,
                "server_id": SERVER,
                "user_id": user(1),
                "channels": [],
                "cooldown_until": millis(cooled(1).expect("a cooldown")),
            }
        );
        let slot_id = ServerSlot::composite_id(SERVER, &user(0));
        assert_eq!(
            stored("server_slots", doc! { "_id": &slot_id }).await,
            doc! {
                "_id": slot_id,
                "server_id": SERVER,
                "user_id": user(0),
                "channels": [&id],
            }
        );
        let lapses = at(0).checked_add(Duration::minutes(15)).expect("timestamp");
        assert_eq!(
            stored("channel_reservations", doc! {}).await,
            doc! {
                "_id": reserved,
                "server_id": SERVER,
                "owner_id": user(0),
                "expires_at": date(lapses),
            }
        );
        assert_eq!(
            stored("server_seat_requests", doc! {}).await,
            doc! {
                "_id": ServerSlot::composite_id(SERVER, &user(2)),
                "server_id": SERVER,
                "user_id": user(2),
                "at": date(at(0)),
            }
        );

        let entitlement = db
            .fetch_channel_entitlement(&id)
            .await
            .expect("fetch")
            .expect("a row");
        // What happens, and what the server's row and the channel's say then
        let steps: [(&str, &str, &str, Document); 7] = [
            ("granted", "active", "Active", doc! {}),
            ("grace", "grace", "Grace", doc! {}),
            ("frozen", "frozen", "Frozen", doc! {}),
            ("expired", "expired", "Deleted", doc! {}),
            (
                "ending",
                "ending",
                "Deleted",
                doc! { "ending_from": "expired", "ending_since": date(at(1)) },
            ),
            (
                "deleting",
                "ending",
                "Deleted",
                doc! {
                    "ending_from": "expired",
                    "ending_since": date(at(1)),
                    "ending_is_final": true,
                },
            ),
            (
                "terminated",
                "terminated",
                "Deleted",
                doc! {
                    "ending_is_final": true,
                    "termination": { "by": ADMIN, "at": date(at(1)), "reason": "abuse" },
                },
            ),
        ];
        for (step, state, channel_state, more) in steps {
            let moved = match step {
                "grace" => Some((Active, Grace)),
                "frozen" => Some((Grace, Frozen)),
                "expired" => Some((Frozen, Expired)),
                _ => None,
            };
            if let Some((from, to)) = moved {
                assert!(db
                    .set_server_protection_state(SERVER, from, to, at(1))
                    .await
                    .expect("change"));
            }
            match step {
                "ending" => db.begin_server_ending(SERVER, at(1)).await.expect("begin"),
                "deleting" => db
                    .delete_server_protection_data(SERVER)
                    .await
                    .expect("delete"),
                "terminated" => db
                    .terminate_server_protection(SERVER, ADMIN, "abuse", at(1))
                    .await
                    .expect("terminate"),
                _ => {}
            }

            let mut expected = doc! {
                "_id": SERVER,
                "source": "AdminGrant",
                "slot_cap": 10_i64,
                "device_cap": 4_i64,
                "state": state,
                "granted_by": ADMIN,
                "created_at": millis(at(0)),
            };
            expected.extend(more);
            assert_eq!(
                stored("server_protections", doc! {}).await,
                expected,
                "{step}"
            );
            assert_eq!(
                stored("channel_entitlements", doc! {}).await,
                doc! {
                    "_id": &entitlement.id,
                    "channel_id": &id,
                    "server_id": SERVER,
                    "source": "AdminGrant",
                    "slot_cap": 10_i64,
                    "device_cap": 4_i64,
                    "state": channel_state,
                    "granted_by": ADMIN,
                    "created_at": millis(at(0)),
                    "server_scope": true,
                },
                "{step}"
            );
            db.fetch_server_protection(SERVER)
                .await
                .expect("the server's row reads");
            db.fetch_channel_entitlement(&id)
                .await
                .expect("the channel's row reads");
        }
    });
}

// ---------------------------------------------------------------------------
// A Protected server's life: made, given channels, left, deleted
// ---------------------------------------------------------------------------

/// The steps of deleting a Protected server, in order
const DELETE_STEPS: [ServerStep; 11] = [
    ServerStep::Begin,
    ServerStep::EndCalls,
    ServerStep::Settle,
    ServerStep::MarkFinal,
    ServerStep::Cascades,
    ServerStep::ChannelData,
    ServerStep::ProtectionData,
    ServerStep::ServerRow,
    ServerStep::RowAnswer,
    ServerStep::CallsAgain,
    ServerStep::Leftovers,
];

/// How many of them a failure is still undone at
const UNDONE_STEPS: usize = 4;

/// Run `act` before the step `at`
fn when<A, F>(at: ServerStep, act: A) -> Hook
where
    A: Fn() -> F + Send + Sync + 'static,
    F: Future<Output = Result<()>> + Send + 'static,
{
    Arc::new(move |step: ServerStep| -> BoxFuture<'static, Result<()>> {
        if step == at {
            Box::pin(act())
        } else {
            Box::pin(async { Ok(()) })
        }
    })
}

/// Fail at the step `at`
fn failing(at: ServerStep) -> Hook {
    when(at, || async { Err(create_error!(InternalError)) })
}

/// A step by its name, an event by its type
fn names(seen: &[Seen]) -> Vec<String> {
    seen.iter()
        .map(|seen| match seen {
            Seen::Step(step) => format!("{step:?}"),
            Seen::Event(_, event) => event["type"].as_str().expect("a type").to_string(),
        })
        .collect()
}

/// The channel lists announced, in order
fn announced(seen: &[Seen]) -> Vec<Vec<String>> {
    seen.iter()
        .filter_map(|seen| match seen {
            Seen::Event(_, event) if event["type"] == "ServerUpdate" => Some(
                serde_json::from_value(event["data"]["channels"].clone()).expect("a channel list"),
            ),
            _ => None,
        })
        .collect()
}

async fn server_now(db: &Database) -> Server {
    db.fetch_server(SERVER).await.expect("the server")
}

/// What the create route asks for when an app names no mode
async fn make_voice(db: &Database, copy: &mut Server, name: &str) -> Result<Channel> {
    let data = v0::DataCreateServerChannel {
        channel_type: v0::LegacyServerChannelType::Voice,
        name: name.to_string(),
        ..Default::default()
    };
    Channel::create_server_channel(db, copy, data, true).await
}

/// State, the state before the ending, and whether the ending is final
async fn standing(
    db: &Database,
) -> Option<(ServerProtectionState, Option<ServerProtectionState>, bool)> {
    db.fetch_server_protection(SERVER)
        .await
        .expect("fetch")
        .map(|row| (row.state, row.ending_from, row.ending_is_final))
}

/// `SERVER` with a voice channel and, unless it was never granted anything,
/// a grant in `state`, a text channel seating two people and someone who
/// asks for a seat. The ids of the two channels
async fn lively(db: &Database, state: Option<ServerProtectionState>) -> (String, Option<String>) {
    ungranted(db).await;
    let lounge = make_voice(db, &mut server_now(db).await, "Lounge")
        .await
        .expect("a voice channel")
        .id()
        .to_string();
    let Some(state) = state else {
        return (lounge, None);
    };
    db.upsert_server_grant(SERVER, 10, 4, ADMIN, at(0))
        .await
        .expect("a grant");
    let text = create(db, &[0, 1], at(0)).await;
    db.put_server_seat_request(SERVER, &user(2), at(0))
        .await
        .expect("a request");
    if state != ServerProtectionState::Active {
        put_state(db, &text, state, 10).await;
    }
    (lounge, Some(text))
}

/// That nothing of `SERVER` is stored any more
async fn assert_gone(db: &Database, context: &str) {
    assert!(
        matches!(error_of(db.fetch_server(SERVER).await), ErrorType::NotFound),
        "{context}"
    );
    let none = Vec::<String>::new();
    let ids = db.fetch_channel_ids_by_server(SERVER).await.expect("ids");
    assert_eq!(ids, none, "{context}: channels");
    let ids = db.fetch_entitled_channel_ids(SERVER).await.expect("ids");
    assert_eq!(ids, none, "{context}: channel rows");
    assert_eq!(standing(db).await, None, "{context}: the protection row");
    let slots = db.fetch_server_slots(SERVER).await.expect("slots");
    assert_eq!(slots, vec![], "{context}");
    let requests = db.fetch_server_seat_requests(SERVER).await;
    assert_eq!(requests.expect("requests"), vec![], "{context}");
    assert_eq!(reservations(db).await, 0, "{context}: reservations");
    let ids = db.fetch_protected_server_ids(None, 10).await.expect("ids");
    assert_eq!(ids, none, "{context}: left for the repair");
}

/// Store a channel whatever the driver's insert would say
async fn store_channel(db: &Database, channel: &Channel) {
    match db {
        Database::Reference(reference) => {
            reference
                .channels
                .lock()
                .await
                .insert(channel.id().to_string(), channel.clone());
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<Channel>("channels")
                .insert_one(channel)
                .await
                .expect("store the channel");
        }
    }
}

/// Make the server's row one of the release that did not note when an
/// ending began
async fn forget_when_it_began(db: &Database) {
    match db {
        Database::Reference(reference) => {
            reference
                .server_protections
                .lock()
                .await
                .get_mut(SERVER)
                .expect("a row")
                .ending_since = None;
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<bson::Document>("server_protections")
                .update_one(
                    doc! { "_id": SERVER },
                    doc! { "$unset": { "ending_since": "" } },
                )
                .await
                .expect("forget the date");
        }
    }
}

/// Remove the server's own row and nothing else
async fn drop_server_row(db: &Database) {
    match db {
        Database::Reference(reference) => {
            reference.servers.lock().await.remove(SERVER);
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<bson::Document>("servers")
                .delete_one(doc! { "_id": SERVER })
                .await
                .expect("drop the server");
        }
    }
}

fn staff(name: &str) -> User {
    User {
        id: ulid::Ulid::new().to_string(),
        username: name.to_string(),
        privileged: true,
        ..Default::default()
    }
}

fn protected_request() -> v0::DataCreateServer {
    v0::DataCreateServer {
        name: "Server".to_string(),
        description: None,
        nsfw: None,
        protected_mode: Some(true),
    }
}

/// The point of no return, set by hand: only on a server that is ending, as
/// often as asked, and never undone after it.
/// Control: a mark that writes nothing, or one that does not look at the
/// state
#[tokio::test]
async fn an_ending_is_final_once_marked() {
    use ServerProtectionState::{Active, Ending, Terminated};

    database_test!(|db| async move {
        ungranted(&db).await;
        let marked = |db: Database| async move {
            db.mark_server_ending_final(SERVER).await.expect("the mark")
        };
        assert!(!marked(db.clone()).await);
        assert_eq!(standing(&db).await, None);
        for state in [Active, Terminated] {
            put_protection(&db, &protection(SERVER, state)).await;
            assert!(!marked(db.clone()).await);
            assert_eq!(standing(&db).await, Some((state, None, false)));

            db.begin_server_ending(SERVER, at(0)).await.expect("begin");
            assert_eq!(standing(&db).await, Some((Ending, Some(state), false)));
            for _ in 0..2 {
                assert!(marked(db.clone()).await);
                assert!(!db.cancel_server_ending(SERVER).await.expect("cancel"));
                assert_eq!(standing(&db).await, Some((Ending, Some(state), true)));
            }
        }
    });
}

/// A new Protected server: its own row says so, inviting is off and the rest
/// of the defaults are as anywhere, and it has one voice channel, in the only
/// form such a server stores. The answer says that it is Protected, whatever
/// default channels were asked for. An ordinary server is what it was.
///
/// Controls: `protected_mode: false` stored or answered; the invite
/// permission kept; the ordinary "General" made; the row stored after the
/// channel (the channel is then not held to anything); no override on it
#[tokio::test]
async fn a_new_protected_server_has_one_voice_channel() {
    database_test!(|db| async move {
        let owner = staff("Founder");
        for defaults in [true, false] {
            let (server, channels) =
                Server::create_with_growth(&db, protected_request(), &owner, defaults, true)
                    .await
                    .expect("a Protected server");
            assert!(server.protected_mode);
            assert_eq!(server.owner_is_creator, Some(true));
            assert_eq!(
                server.default_permissions,
                *DEFAULT_PERMISSION_SERVER as i64 & !(ChannelPermission::InviteOthers as i64)
            );
            assert_ne!(
                server.default_permissions,
                *DEFAULT_PERMISSION_SERVER as i64
            );
            let stored = db.fetch_server(&server.id).await.expect("the server");
            assert_eq!(stored, server);

            let [lounge] = channels.as_slice() else {
                panic!("{channels:?}");
            };
            assert_eq!(server.channels, vec![lounge.id().to_string()]);
            let row = db.fetch_channel(lounge.id()).await.expect("the channel");
            assert_eq!(&row, lounge);
            assert!(row.fits_protected_server(), "{row:?}");
            let Channel::TextChannel {
                name,
                default_permissions,
                ..
            } = &row
            else {
                panic!("{row:?}");
            };
            assert_eq!(name, "Lounge");
            assert_eq!(
                *default_permissions,
                Some(OverrideField {
                    a: 0,
                    d: ChannelPermission::SendMessage as i64
                        | ChannelPermission::UploadFiles as i64,
                })
            );

            let answer: v0::Server = server.clone().into();
            let answer = serde_json::to_value(&answer).expect("encode");
            assert_eq!(answer["protected_mode"], true);
        }

        let data = v0::DataCreateServer {
            protected_mode: None,
            ..protected_request()
        };
        let (server, channels) = Server::create_with_growth(&db, data, &owner, true, true)
            .await
            .expect("an ordinary server");
        assert!(!server.protected_mode);
        assert_eq!(
            server.default_permissions,
            *DEFAULT_PERMISSION_SERVER as i64
        );
        assert_eq!(channels.len(), 1);
        assert!(!channels[0].is_no_text());
    });
}

/// A server whose voice channel can't be stored goes again, and the answer is
/// the error. One left without a channel, as after a crash between the two,
/// can be deleted by hand.
/// Control: the delete dropped from `create_with_growth`
#[tokio::test]
async fn a_server_without_its_first_channel_goes_again() {
    database_test!(|db| async move {
        let owner = staff("Unlucky");
        let made = Arc::new(Mutex::new(None));
        let (create_db, owner_id, note) = (db.clone(), owner.id.clone(), made.clone());
        let hook = when(ServerStep::AddChannel, move || {
            let (db, owner_id, note) = (create_db.clone(), owner_id.clone(), note.clone());
            async move {
                let servers = db.fetch_owned_servers(&owner_id).await?;
                *note.lock().expect("a note") = servers.first().map(|server| server.id.clone());
                Err(create_error!(InternalError))
            }
        });
        let (created, _) = server_steps::watch(
            hook,
            Server::create_with_growth(&db, protected_request(), &owner, true, true),
        )
        .await;
        assert!(matches!(error_of(created), ErrorType::InternalError));

        let id = made.lock().expect("a note").clone().expect("a server row");
        assert_eq!(
            db.fetch_owned_servers(&owner.id).await.expect("servers"),
            vec![]
        );
        assert_eq!(
            db.fetch_channel_ids_by_server(&id).await.expect("ids"),
            Vec::<String>::new()
        );
        assert_eq!(db.fetch_server_protection(&id).await.expect("fetch"), None);

        ungranted(&db).await;
        server_now(&db).await.delete(&db).await.expect("the delete");
        assert_gone(&db, "a server without a channel").await;
    });
}

/// Two channels created at the same moment, each from a copy of the server
/// that does not know the other, both stay in the stored list and are both in
/// the last list announced. The second is created after the first, before the
/// first is added to the list, and between the reading and the sending of the
/// first one's list. In either kind of server.
///
/// Controls: the whole list written from the copy in hand; the list announced
/// from the copy in hand; the second read dropped from
/// `publish_stored_channels` (only the last order shows it)
#[tokio::test]
async fn two_channels_created_at_once_both_stay() {
    database_test!(|db| async move {
        for protected_mode in [false, true] {
            for during in [
                None,
                Some(ServerStep::AddChannel),
                Some(ServerStep::Announce),
            ] {
                let context = format!("Protected: {protected_mode}, during {during:?}");
                let server: Server = serde_json::from_value(serde_json::json!({
                    "_id": ulid::Ulid::new().to_string(),
                    "owner": user(0),
                    "name": "server",
                    "channels": [],
                    "default_permissions": 0,
                    "protected_mode": protected_mode,
                }))
                .expect("a server");
                db.insert_server(&server).await.expect("the server");

                let second = Arc::new(Mutex::new(None));
                let started = Arc::new(AtomicBool::new(false));
                let hook = match during {
                    None => server_steps::idle(),
                    Some(step) => {
                        let (db, copy, second) = (db.clone(), server.clone(), second.clone());
                        when(step, move || {
                            let (db, mut copy, second) = (db.clone(), copy.clone(), second.clone());
                            // The second create passes the same step
                            let first_time = !started.swap(true, Ordering::SeqCst);
                            async move {
                                if first_time {
                                    let channel = make_voice(&db, &mut copy, "second").await?;
                                    let id = channel.id().to_string();
                                    *second.lock().expect("a note") = Some(id);
                                }
                                Ok(())
                            }
                        })
                    }
                };
                let (mut one, mut two) = (server.clone(), server.clone());
                let ((first, later), seen) = server_steps::watch(hook, async {
                    let first = make_voice(&db, &mut one, "first").await;
                    let later = match during {
                        None => Some(make_voice(&db, &mut two, "second").await),
                        Some(_) => None,
                    };
                    (first, later)
                })
                .await;
                let first = first.expect("the first channel").id().to_string();
                let second = match later {
                    Some(channel) => channel.expect("the second channel").id().to_string(),
                    None => {
                        let id = second.lock().expect("a note").clone();
                        id.expect("the second channel")
                    }
                };

                let stored = db.fetch_server(&server.id).await.expect("the server");
                assert_eq!(
                    only(&stored.channels.iter().collect::<Vec<_>>()),
                    only(&[&first, &second]),
                    "{context}"
                );
                assert_eq!(stored.channels.len(), 2, "{context}");
                assert_eq!(
                    announced(&seen).last(),
                    Some(&stored.channels),
                    "{context}: {seen:?}"
                );
                // The copy an import goes on with has its own channel
                assert_eq!(one.channels, vec![first], "{context}");
            }
        }
    });
}

/// A new voice channel needs a server that is active, or one that was never
/// granted anything. In every other state it is refused with nothing stored.
/// Control: one of the states let through in `refuse_inactive_server`
#[tokio::test]
async fn a_voice_channel_is_added_to_an_active_server_only() {
    use ServerProtectionState::{Active, Ending, Expired, Frozen, Grace, Terminated};

    database_test!(|db| async move {
        ungranted(&db).await;
        make_voice(&db, &mut server_now(&db).await, "never granted")
            .await
            .expect("a voice channel");
        for state in [Active, Grace, Frozen, Expired, Terminated, Ending] {
            put_protection(&db, &protection(SERVER, state)).await;
            let before = server_now(&db).await;
            let made = make_voice(&db, &mut before.clone(), "new").await;
            if state == Active {
                made.expect("a voice channel");
                continue;
            }
            assert!(
                matches!(error_of(made), ErrorType::InvalidOperation),
                "{state:?}"
            );
            assert_eq!(server_now(&db).await, before, "{state:?}");
            let stored = db.fetch_channel_ids_by_server(SERVER).await.expect("ids");
            assert_eq!(stored.len(), before.channels.len(), "{state:?}");
        }
    });
}

/// A channel list that can't be announced does not undo the channel: it is
/// stored, listed and announced itself.
/// Control: the error handed back
#[tokio::test]
async fn an_unannounced_list_keeps_the_channel() {
    database_test!(|db| async move {
        ungranted(&db).await;
        let mut copy = server_now(&db).await;
        let (created, seen) = server_steps::watch(
            failing(ServerStep::Announce),
            make_voice(&db, &mut copy, "voice"),
        )
        .await;
        let created = created.expect("the channel");
        assert_eq!(server_now(&db).await.channels, vec![created.id()]);
        assert_eq!(names(&seen), ["AddChannel", "Announce", "ChannelCreate"]);
    });
}

/// A channel whose server went while it was being created is not kept, with
/// the server's row gone alone or by a whole delete.
/// Control: the cleanup dropped from `create_server_channel`; for MongoDB
/// also a `delete_channel` that needs the server's row
#[tokio::test]
async fn a_channel_of_a_server_that_went_is_not_kept() {
    database_test!(|db| async move {
        for whole in [false, true] {
            ungranted(&db).await;
            let mut copy = server_now(&db).await;
            let (hook_db, server) = (db.clone(), copy.clone());
            let hook = when(ServerStep::AddChannel, move || {
                let (db, server) = (hook_db.clone(), server.clone());
                async move {
                    if whole {
                        server.delete(&db).await
                    } else {
                        drop_server_row(&db).await;
                        Ok(())
                    }
                }
            });
            let (created, seen) =
                server_steps::watch(hook, make_voice(&db, &mut copy, "voice")).await;
            assert!(
                matches!(error_of(created), ErrorType::NotFound),
                "whole: {whole}"
            );
            assert_eq!(copy.channels, Vec::<String>::new());
            assert_eq!(announced(&seen), Vec::<Vec<String>>::new());
            assert_gone(&db, &format!("whole: {whole}")).await;
        }
    });
}

/// A deleted channel leaves its server's stored list and nothing else does;
/// one whose server is gone can still be deleted.
/// Control: the removal dropped from the driver's `delete_channel`
#[tokio::test]
async fn a_deleted_channel_leaves_the_list() {
    database_test!(|db| async move {
        ungranted(&db).await;
        let mut copy = server_now(&db).await;
        let mut made = Vec::new();
        for name in ["one", "two", "three"] {
            made.push(
                make_voice(&db, &mut copy, name)
                    .await
                    .expect("a voice channel"),
            );
        }
        made.remove(1).delete(&db).await.expect("the delete");
        assert_eq!(
            server_now(&db).await.channels,
            vec![made[0].id(), made[1].id()]
        );

        drop_server_row(&db).await;
        db.delete_channel(&made[0]).await.expect("no server");
        assert!(matches!(
            error_of(db.fetch_channel(made[0].id()).await),
            ErrorType::NotFound
        ));
    });
}

/// Only a server's own people are let into the calls of its voice channels,
/// both the one it is born with and one that is created later: a member and
/// the owner, but not a stranger, nor a staff account that is a member and
/// does not own it.
/// Control: a channel stored without `no_text` by either way of making it
#[tokio::test]
async fn an_outsider_is_kept_out_of_every_new_voice_channel() {
    database_test!(|db| async move {
        let owner = staff("Host");
        let (mut server, mut channels) =
            Server::create_with_growth(&db, protected_request(), &owner, true, true)
                .await
                .expect("a Protected server");
        channels.push(
            make_voice(&db, &mut server, "Second")
                .await
                .expect("a voice channel"),
        );

        let member = User {
            privileged: false,
            ..staff("Member")
        };
        let stranger = User {
            privileged: false,
            ..staff("Stranger")
        };
        let staff_member = staff("Visitor");
        for person in [&owner, &member, &staff_member] {
            db.insert_or_merge_member(&Member {
                id: MemberCompositeKey {
                    server: server.id.clone(),
                    user: person.id.clone(),
                },
                ..Default::default()
            })
            .await
            .expect("a member");
        }

        assert_eq!(channels.len(), 2);
        for channel in &channels {
            for (person, admitted) in [
                (&owner, true),
                (&member, true),
                (&staff_member, false),
                (&stranger, false),
            ] {
                let answer = refuse_call_outsider(&db, person, channel)
                    .await
                    .expect("every row can be read");
                assert_eq!(
                    answer.is_ok(),
                    admitted,
                    "{} in {channel:?}",
                    person.username
                );
            }
        }
    });
}

/// The whole delete, started from a copy that knows none of the channels: the
/// steps in order, the event right after the row and once, and nothing left.
/// The apps are told of the changed state once, right after it is stored.
///
/// Controls: the event above the row or below the last half; a step dropped;
/// the changed state not announced; the channels taken from the copy in hand
/// (the stray seat stays)
#[tokio::test]
async fn a_protected_server_is_deleted_in_order() {
    database_test!(|db| async move {
        for state in [None, Some(ServerProtectionState::Active)] {
            let (lounge, text) = lively(&db, state).await;
            if let Some(text) = &text {
                let mut stray = seat_of(&db, text, 1).await.expect("a seat");
                stray.id = format!("{lounge}:{}", stray.user_id);
                stray.channel_id = lounge.clone();
                put_seat(&db, &stray).await;
            }
            let copy = Server {
                channels: vec![],
                ..server_now(&db).await
            };
            let (deleted, seen) = server_steps::watch(server_steps::idle(), copy.delete(&db)).await;
            deleted.expect("the delete");
            assert_eq!(
                names(&seen),
                [
                    "Begin",
                    "ServerProtectionChanged",
                    "EndCalls",
                    "Settle",
                    "MarkFinal",
                    "Cascades",
                    "ChannelData",
                    "ProtectionData",
                    "ServerRow",
                    "RowAnswer",
                    "ServerDelete",
                    "CallsAgain",
                    "Leftovers",
                ],
                "{state:?}"
            );
            assert_eq!(
                seen[1],
                Seen::Event(
                    SERVER.to_string(),
                    serde_json::json!({
                        "type": "ServerProtectionChanged",
                        "server_id": SERVER,
                    })
                )
            );
            assert!(seen.iter().all(|seen| match seen {
                Seen::Event(topic, _) => topic == SERVER,
                Seen::Step(_) => true,
            }));
            assert_eq!(
                db.fetch_channel_seats(&lounge).await.expect("seats"),
                vec![]
            );
            assert_gone(&db, &format!("{state:?}")).await;
        }
    });
}

/// An ordinary server goes through none of the steps that are a Protected
/// server's, and no protection row is made for it. Its event, too, comes
/// right after the row.
/// Control: `protected_mode` not asked before one of the steps
#[tokio::test]
async fn an_ordinary_server_is_deleted_as_before() {
    database_test!(|db| async move {
        let (server, channels) = Server::create(
            &db,
            v0::DataCreateServer {
                protected_mode: None,
                ..protected_request()
            },
            &staff("Ordinary"),
            true,
        )
        .await
        .expect("an ordinary server");
        assert_eq!(channels.len(), 1);
        let id = server.id.clone();
        let (deleted, seen) = server_steps::watch(server_steps::idle(), server.delete(&db)).await;
        deleted.expect("the delete");
        assert_eq!(
            names(&seen),
            [
                "Cascades",
                "ChannelData",
                "ServerRow",
                "RowAnswer",
                "ServerDelete",
            ]
        );
        assert!(matches!(
            error_of(db.fetch_server(&id).await),
            ErrorType::NotFound
        ));
        assert_eq!(db.fetch_server_protection(&id).await.expect("fetch"), None);
    });
}

/// A delete that fails at any step, of a server in any state. In the first
/// half the state is back as it was and nothing is gone; after that the
/// server stays marked, and a later failure in the first half does not undo
/// it. No app is told that the server is gone; the apps are told of its
/// changed state, and once more when that is put back. Deleting again
/// finishes. Once the row is gone, whatever deleting it answered, a failure
/// is not handed back, and the repair finishes.
///
/// Controls: the undo dropped; the mark dropped or set before the settle
/// step; the event above the row; the error of the last half handed back; the
/// answer to deleting the row not checked against the row; the state put back not announced, or announced when nothing was put back
#[tokio::test]
async fn a_delete_that_fails_is_undone_or_finished_later() {
    use ServerProtectionState::{Active, Ending, Frozen, Terminated};

    database_test!(|db| async move {
        for state in [None, Some(Active), Some(Frozen), Some(Terminated)] {
            for (n, step) in DELETE_STEPS.into_iter().enumerate() {
                let context = format!("{state:?}, failed at {step:?}");
                lively(&db, state).await;
                let before = standing(&db).await;
                let channels = db.fetch_channel_ids_by_server(SERVER).await.expect("ids");
                let asking = db.fetch_server_seat_requests(SERVER).await.expect("asking");
                let slots = db.fetch_server_slots(SERVER).await.expect("slots");

                let server = server_now(&db).await;
                let (deleted, seen) =
                    server_steps::watch(failing(step), server.clone().delete(&db)).await;

                if matches!(step, ServerStep::RowAnswer | ServerStep::CallsAgain) {
                    deleted.unwrap_or_else(|error| panic!("{context}: {error:?}"));
                    assert!(names(&seen).contains(&"ServerDelete".to_string()));
                    assert_gone(&db, &context).await;
                    continue;
                }
                if step == ServerStep::Leftovers {
                    deleted.expect("the server is gone");
                    assert_eq!(names(&seen).last().expect("a step"), "Leftovers");
                    assert!(names(&seen).contains(&"ServerDelete".to_string()));
                    assert_eq!(
                        standing(&db).await.expect("the row stays").0,
                        Ending,
                        "{context}"
                    );
                    let repair = db.repair_server_slots(SERVER, at(0)).await.expect("repair");
                    assert!(repair.server_gone, "{context}");
                    // Only the MongoDB driver deletes channels with a server
                    for id in db.fetch_channel_ids_by_server(SERVER).await.expect("ids") {
                        let channel = db.fetch_channel(&id).await.expect("the channel");
                        db.delete_channel(&channel).await.expect("delete");
                    }
                    assert_gone(&db, &context).await;
                    continue;
                }

                assert!(
                    matches!(error_of(deleted), ErrorType::InternalError),
                    "{context}"
                );
                let changed = "ServerProtectionChanged".to_string();
                let mut expected = DELETE_STEPS[..=n]
                    .iter()
                    .map(|step| format!("{step:?}"))
                    .collect::<Vec<_>>();
                if n > 0 {
                    expected.insert(1, changed.clone());
                }
                if (1..UNDONE_STEPS).contains(&n) {
                    expected.push(changed);
                }
                assert_eq!(names(&seen), expected, "{context}");
                assert_eq!(server_now(&db).await, server, "{context}");
                assert_eq!(
                    db.fetch_channel_ids_by_server(SERVER).await.expect("ids"),
                    channels,
                    "{context}"
                );
                if n < UNDONE_STEPS {
                    assert_eq!(standing(&db).await, before, "{context}");
                    assert_eq!(
                        db.fetch_server_seat_requests(SERVER).await.expect("asking"),
                        asking,
                        "{context}"
                    );
                    assert_eq!(
                        db.fetch_server_slots(SERVER).await.expect("slots"),
                        slots,
                        "{context}"
                    );
                } else {
                    let marked = Some((Ending, before.map(|before| before.0), true));
                    assert_eq!(standing(&db).await, marked, "{context}");
                    for step in [ServerStep::EndCalls, ServerStep::Settle] {
                        let (deleted, seen) =
                            server_steps::watch(failing(step), server_now(&db).await.delete(&db))
                                .await;
                        assert!(deleted.is_err(), "{context}, then at {step:?}");
                        let last = format!("{step:?}");
                        assert_eq!(names(&seen).last(), Some(&last), "{context}");
                        assert_eq!(standing(&db).await, marked, "{context}, then at {step:?}");
                    }
                }

                server_now(&db)
                    .await
                    .delete(&db)
                    .await
                    .unwrap_or_else(|error| panic!("{context}, again: {error:?}"));
                assert_gone(&db, &context).await;
            }
        }
    });
}

/// Nothing new gets into a server that is being deleted: a grant, a voice
/// channel, a reservation, a text channel and a seat are each refused between
/// any two steps, and nothing is left. What comes before the first step is
/// taken, and deleted with the rest.
///
/// Controls: the state not asked for in `create_server_channel` (the voice
/// channel lands); `begin_server_ending` moved below `EndCalls`
#[tokio::test]
async fn nothing_new_between_the_steps_of_a_delete() {
    database_test!(|db| async move {
        for step in DELETE_STEPS {
            lively(&db, Some(ServerProtectionState::Active)).await;
            let text = create(&db, &[0], at(0)).await;
            let reserved = reserve(&db, at(0)).await;
            let server = server_now(&db).await;

            let landed = Arc::new(Mutex::new(Vec::new()));
            let (hook_db, copy, note) = (db.clone(), server.clone(), landed.clone());
            let hook = when(step, move || {
                let (db, mut copy, note) = (hook_db.clone(), copy.clone(), note.clone());
                let (text, reserved) = (text.clone(), reserved.clone());
                async move {
                    let results = vec![
                        (
                            "a grant",
                            db.upsert_server_grant(SERVER, 25, 4, ADMIN, at(0))
                                .await
                                .is_ok(),
                        ),
                        (
                            "a voice channel",
                            make_voice(&db, &mut copy, "late").await.is_ok(),
                        ),
                        (
                            "a reservation",
                            db.reserve_channel(SERVER, &user(0), at(0)).await.is_ok(),
                        ),
                        (
                            "a text channel",
                            try_create(&db, &reserved, &[0], at(0)).await.is_ok(),
                        ),
                        (
                            "a seat",
                            store::put_list(&db, &text, &list(&text, 2, &[0, 3]), at(0))
                                .await
                                .is_ok(),
                        ),
                    ];
                    *note.lock().expect("a note") = results;
                    Ok(())
                }
            });
            let (deleted, _) = server_steps::watch(hook, server.delete(&db)).await;
            deleted.unwrap_or_else(|error| panic!("{step:?}: {error:?}"));

            let landed = landed.lock().expect("a note").clone();
            assert_eq!(landed.len(), 5, "{step:?}");
            for (what, landed) in landed {
                assert_eq!(landed, step == ServerStep::Begin, "{what} at {step:?}");
            }
            assert_gone(&db, &format!("{step:?}")).await;
        }
    });
}

/// The same for a server that was never granted anything: its first grant
/// lands before the delete or not at all.
/// Control: `begin_server_ending` making no row for such a server
#[tokio::test]
async fn no_first_grant_between_the_steps_of_a_delete() {
    database_test!(|db| async move {
        for step in DELETE_STEPS {
            lively(&db, None).await;
            let landed = Arc::new(AtomicBool::new(false));
            let (hook_db, note) = (db.clone(), landed.clone());
            let hook = when(step, move || {
                let (db, note) = (hook_db.clone(), note.clone());
                async move {
                    let grant = db.upsert_server_grant(SERVER, 10, 4, ADMIN, at(0)).await;
                    note.store(grant.is_ok(), Ordering::SeqCst);
                    Ok(())
                }
            });
            let (deleted, _) = server_steps::watch(hook, server_now(&db).await.delete(&db)).await;
            deleted.unwrap_or_else(|error| panic!("{step:?}: {error:?}"));
            assert_eq!(
                landed.load(Ordering::SeqCst),
                step == ServerStep::Begin,
                "{step:?}"
            );
            assert_gone(&db, &format!("{step:?}")).await;
        }
    });
}

/// A voice channel whose row is stored after the server's went, by a create
/// that had asked for the state before the delete began, goes with it.
/// Control: the leftover channels not looked for
#[tokio::test]
async fn a_channel_row_that_comes_late_goes_too() {
    database_test!(|db| async move {
        let (lounge, _) = lively(&db, None).await;
        let mut value = serde_json::to_value(db.fetch_channel(&lounge).await.expect("a channel"))
            .expect("encode");
        value["_id"] = "01LATE".into();
        let late: Channel = serde_json::from_value(value).expect("decode");

        let hook_db = db.clone();
        let hook = when(ServerStep::Leftovers, move || {
            let (db, late) = (hook_db.clone(), late.clone());
            async move {
                store_channel(&db, &late).await;
                Ok(())
            }
        });
        let (deleted, _) = server_steps::watch(hook, server_now(&db).await.delete(&db)).await;
        deleted.expect("the delete");
        assert_gone(&db, "a late channel").await;
    });
}

/// A channel that is left behind and can't be deleted, once the server's row
/// is gone: the delete still answers that the server is gone, and the
/// protection rows stay, so that the repair is told of the server and finds
/// the channel.
/// Controls: the protection rows deleted all the same; the failure handed
/// back
#[tokio::test]
async fn a_leftover_channel_keeps_the_rows_that_lead_to_it() {
    database_test!(|db| async move {
        for state in [None, Some(ServerProtectionState::Active)] {
            let (lounge, _) = lively(&db, state).await;
            let mut value =
                serde_json::to_value(db.fetch_channel(&lounge).await.expect("a channel"))
                    .expect("encode");
            value["_id"] = "01LATE".into();
            let late: Channel = serde_json::from_value(value).expect("decode");

            let hook_db = db.clone();
            let hook = when(ServerStep::Leftovers, move || {
                let (db, late) = (hook_db.clone(), late.clone());
                async move {
                    store_channel(&db, &late).await;
                    Err(create_error!(InternalError))
                }
            });
            let server = server_now(&db).await;
            let (deleted, seen) = server_steps::watch(hook, server.delete(&db)).await;
            deleted.expect("the server is gone");
            assert!(names(&seen).contains(&"ServerDelete".to_string()));
            assert!(matches!(
                error_of(db.fetch_server(SERVER).await),
                ErrorType::NotFound
            ));

            let row = standing(&db).await.expect("the protection row stays");
            assert_eq!(row.0, ServerProtectionState::Ending, "{state:?}");
            let listed = db.fetch_protected_server_ids(None, 10).await.expect("ids");
            assert_eq!(listed, [SERVER], "{state:?}");
            let left = db.fetch_channel_ids_by_server(SERVER).await.expect("ids");
            assert!(left.contains(&"01LATE".to_string()), "{state:?}");

            // What the repair does with a listed server that is gone
            for id in left {
                let channel = db.fetch_channel(&id).await.expect("the channel");
                db.delete_channel(&channel).await.expect("delete");
            }
            db.delete_server_protection_data(SERVER)
                .await
                .expect("the rows");
            assert_gone(&db, &format!("{state:?}")).await;
        }
    });
}

/// A delete whose mark finds the server not ending any more, because staff
/// ended it for good, another delete put its state back, or the repair took it
/// for one that had stopped, stops there with nothing gone and that state
/// kept. Deleting again finishes.
/// Control: the answer of `mark_server_ending_final` ignored
#[tokio::test]
async fn a_delete_overtaken_before_its_mark_stops() {
    use ServerProtectionState::{Active, Terminated};

    database_test!(|db| async move {
        for overtaken_by in ["staff", "a delete", "the repair"] {
            let terminate = overtaken_by == "staff";
            lively(&db, Some(Active)).await;
            let rows = |db: Database| async move {
                (
                    db.fetch_channel_ids_by_server(SERVER).await.expect("ids"),
                    db.fetch_server_slots(SERVER).await.expect("slots"),
                    db.fetch_server_seat_requests(SERVER).await.expect("asking"),
                )
            };
            let before = rows(db.clone()).await;
            let hook_db = db.clone();
            let hook = when(ServerStep::MarkFinal, move || {
                let db = hook_db.clone();
                async move {
                    if terminate {
                        db.terminate_server_protection(SERVER, ADMIN, "abuse", at(0))
                            .await
                    } else if overtaken_by == "a delete" {
                        db.cancel_server_ending(SERVER).await.map(|_| ())
                    } else {
                        let later = Timestamp::now_utc()
                            .checked_add(Duration::hours(1))
                            .expect("timestamp");
                        let undone = db.cancel_stale_server_ending(SERVER, later).await?;
                        assert!(undone, "the ending counts as an old one");
                        Ok(())
                    }
                }
            });
            let server = server_now(&db).await;
            let (deleted, seen) = server_steps::watch(hook, server.clone().delete(&db)).await;
            assert!(matches!(error_of(deleted), ErrorType::InvalidOperation));
            assert_eq!(names(&seen).last().expect("a step"), "MarkFinal");
            let state = if terminate { Terminated } else { Active };
            assert_eq!(standing(&db).await, Some((state, None, false)));
            assert_eq!(server_now(&db).await, server);
            assert_eq!(rows(db.clone()).await, before, "{overtaken_by}");

            server_now(&db).await.delete(&db).await.expect("again");
            assert_gone(&db, overtaken_by).await;
        }
    });
}

/// Deleting the row answers an error. If the row went all the same, the
/// server is announced as deleted, of either kind. If it is still there, the
/// error is the answer, nothing is announced, and deleting again finishes.
/// Controls: the row not read again; the error passed over
#[tokio::test]
async fn a_lost_answer_to_deleting_the_row_is_looked_up() {
    database_test!(|db| async move {
        let ordinary = v0::DataCreateServer {
            protected_mode: None,
            ..protected_request()
        };
        let (ordinary, _) = Server::create(&db, ordinary, &staff("Ordinary"), true)
            .await
            .expect("an ordinary server");
        lively(&db, Some(ServerProtectionState::Active)).await;

        for server in [ordinary, server_now(&db).await] {
            let (hook_db, copy) = (db.clone(), server.clone());
            let still_there = when(ServerStep::RowAnswer, move || {
                let (db, copy) = (hook_db.clone(), copy.clone());
                async move {
                    db.insert_server(&copy).await.expect("the row stays");
                    Err(create_error!(InternalError))
                }
            });
            let told = |seen: &[Seen]| names(seen).contains(&"ServerDelete".to_string());

            let (deleted, seen) =
                server_steps::watch(still_there, server.clone().delete(&db)).await;
            assert!(matches!(error_of(deleted), ErrorType::InternalError));
            assert!(!told(&seen), "{}", server.id);

            let gone = failing(ServerStep::RowAnswer);
            let (deleted, seen) = server_steps::watch(gone, server.clone().delete(&db)).await;
            deleted.expect("the server is gone");
            assert!(told(&seen), "{}", server.id);
            assert!(matches!(
                error_of(db.fetch_server(&server.id).await),
                ErrorType::NotFound
            ));
        }
        assert_gone(&db, "the answer was lost").await;
    });
}

/// A delete that can't mark the server, here because its row is gone, tells
/// the apps nothing: no state was changed, and none put back.
/// Controls: the change announced before it is stored; the undo announced
/// whatever `cancel_server_ending` answers
#[tokio::test]
async fn a_delete_that_marks_nothing_announces_nothing() {
    database_test!(|db| async move {
        lively(&db, None).await;
        let server = server_now(&db).await;
        drop_server_row(&db).await;
        let (deleted, seen) = server_steps::watch(server_steps::idle(), server.delete(&db)).await;
        assert!(matches!(error_of(deleted), ErrorType::InvalidOperation));
        assert_eq!(names(&seen), ["Begin"]);
        assert_eq!(standing(&db).await, None);
    });
}

/// Deleting an account that owns a Protected server takes the same steps, and
/// the next attempt finishes what the last one began.
/// Control: a failed server delete passed over in `User::delete`
#[tokio::test]
async fn a_deleted_account_takes_its_protected_server_with_it() {
    database_test!(|db| async move {
        let mut owner = User {
            id: user(0),
            username: "Leaving".to_string(),
            discriminator: "0001".to_string(),
            ..Default::default()
        };
        db.insert_user(&owner).await.expect("the account");
        lively(&db, Some(ServerProtectionState::Active)).await;
        for (step, marked) in [
            (ServerStep::EndCalls, false),
            (ServerStep::ProtectionData, true),
        ] {
            let (deleted, _) = server_steps::watch(failing(step), owner.delete(&db)).await;
            assert!(matches!(error_of(deleted), ErrorType::InternalError));
            server_now(&db).await;
            assert_eq!(standing(&db).await.expect("a row").2, marked, "{step:?}");
        }
        owner.delete(&db).await.expect("the account goes");
        assert_gone(&db, "its owner's account was deleted").await;
    });
}

/// Someone who leaves, is kicked or banned, or deletes their account no
/// longer asks for a seat. Another person's request stays.
/// Control, one each: the call dropped from `Member::remove_with_outcome` or
/// from `User::delete`
#[tokio::test]
async fn whoever_goes_no_longer_asks_for_a_seat() {
    database_test!(|db| async move {
        granted(&db, 10).await;
        create(&db, &[0], at(0)).await;
        for n in [2, 7] {
            db.put_server_seat_request(SERVER, &user(n), at(0))
                .await
                .expect("a request");
        }
        let asking = |db: Database| async move {
            db.fetch_server_seat_requests(SERVER)
                .await
                .expect("fetch")
                .into_iter()
                .map(|request| request.user_id)
                .collect::<Vec<_>>()
        };
        let server = server_now(&db).await;
        for way in [
            Some(RemovalIntention::Leave),
            Some(RemovalIntention::Kick),
            Some(RemovalIntention::Ban),
            None,
        ] {
            join(&db, 2).await;
            db.put_server_seat_request(SERVER, &user(2), at(1))
                .await
                .expect("a request");
            assert_eq!(asking(db.clone()).await.len(), 2);
            match way {
                Some(intention) => {
                    let member = db.fetch_member(SERVER, &user(2)).await.expect("a member");
                    member
                        .remove(&db, &server, intention, true)
                        .await
                        .expect("the removal");
                }
                None => {
                    let mut account = User {
                        id: user(2),
                        username: "Asking".to_string(),
                        discriminator: "0002".to_string(),
                        ..Default::default()
                    };
                    db.insert_user(&account).await.expect("the account");
                    account.delete(&db).await.expect("the deletion");
                }
            }
            assert_eq!(asking(db.clone()).await, vec![user(7)]);
        }
    });
}

// ---------------------------------------------------------------------------
// The messages of a server that is over
// ---------------------------------------------------------------------------

/// Another server than `SERVER`
const ELSEWHERE: &str = "01HZXELSEWHEREELSEWHEREELS";

fn b64(bytes: usize) -> String {
    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};

    STANDARD_NO_PAD.encode(vec![7_u8; bytes])
}

/// An encrypted message, or a stray one that is not
fn message_in(channel_id: &str, encrypted: bool) -> Message {
    Message {
        id: ulid::Ulid::new().to_string(),
        channel: channel_id.to_string(),
        author: user(0),
        content: (!encrypted).then(|| "plain".to_string()),
        encrypted: encrypted.then(|| EncryptedPayload {
            v: EncryptedPayload::VERSION,
            group_id: "ab".repeat(32),
            epoch: 0,
            sender_device_id: DEVICE.to_string(),
            nonce: b64(EncryptedPayload::NONCE_BYTES),
            ciphertext: b64(EncryptedPayload::CIPHERTEXT_MIN_BYTES),
            sig: b64(EncryptedPayload::SIG_BYTES),
            franking: None,
        }),
        ..Default::default()
    }
}

/// Store a message as it is, past the checks of `insert_message`
async fn store_message(db: &Database, message: &Message) {
    match db {
        Database::Reference(reference) => {
            reference
                .messages
                .lock()
                .await
                .insert(message.id.clone(), message.clone());
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<Message>("messages")
                .insert_one(message)
                .await
                .expect("store the message");
        }
    }
}

/// A history link of `epoch` that `user(n)` wrote
fn link_in(group_id: &str, epoch: i64, n: u32) -> MlsHistoryLink {
    MlsHistoryLink {
        id: MlsHistoryLink::composite_id(group_id, epoch, &user(n)),
        group_id: group_id.to_string(),
        epoch,
        prev_group_id: group_id.to_string(),
        prev_epoch: epoch - 1,
        nonce: b64(24),
        ciphertext: b64(17),
        writer_user_id: user(n),
        writer_device_id: DEVICE.to_string(),
        signature: b64(64),
        size: 17,
        created_at: at(0),
    }
}

/// A commit of `user(0)` that changes no member
fn commit_in(group_id: &str, epoch: i64) -> MlsCommit {
    MlsCommit {
        id: MlsCommit::composite_id(group_id, epoch),
        group_id: group_id.to_string(),
        epoch,
        committer: MlsMemberDevice {
            user_id: user(0),
            device_id: DEVICE.to_string(),
        },
        commit: b64(6),
        size: 6,
        added: vec![],
        removed: vec![],
        created_at: at(0),
        rejoin_intents: vec![],
        removed_reasons: vec![],
        welcome: None,
        history_visible: None,
        added_protocols: vec![],
    }
}

/// Store a group of `channel_id` with one commit, one history link and one
/// join intent; its id
async fn store_group(db: &Database, byte: u8, channel_id: &str, kind: MlsGroupKind) -> String {
    let id = format!("{byte:02x}").repeat(32);
    let device = MlsMemberDevice {
        user_id: user(0),
        device_id: DEVICE.to_string(),
    };
    let group = MlsGroup {
        id: id.clone(),
        channel_id: channel_id.to_string(),
        open: false,
        created_by: device.clone(),
        created_at: at(0),
        current_epoch: 1,
        members: vec![device],
        closed_at: Some(at(0)),
        superseded_by: None,
        kind,
        generation: None,
        seat_list_ad_sha256: None,
        pending_removals: vec![],
        member_added: vec![],
        pending_device_removals: vec![],
        signer_lost: None,
        rejoin_readd: vec![],
        history_visible_at_create: None,
    };
    let commit = commit_in(&id, 1);
    let link = link_in(&id, 1, 0);
    let intent = MlsJoinIntent {
        id: MlsJoinIntent::composite_id(&id, &user(1), DEVICE),
        group_id: id.clone(),
        user_id: user(1),
        device_id: DEVICE.to_string(),
        key_package_ref: "ref".to_string(),
        signature: b64(64),
        created_at: at(0),
        generation: None,
        issued_at: None,
        protocol: None,
    };
    match db {
        Database::Reference(reference) => {
            reference.mls_groups.lock().await.insert(id.clone(), group);
            reference
                .mls_commits
                .lock()
                .await
                .insert(commit.id.clone(), commit);
            reference
                .mls_history_links
                .lock()
                .await
                .insert(link.id.clone(), link);
            reference
                .mls_join_intents
                .lock()
                .await
                .insert(intent.id.clone(), intent);
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<MlsGroup>("mls_groups")
                .insert_one(&group)
                .await
                .expect("store the group");
            mongo
                .col::<MlsCommit>("mls_commits")
                .insert_one(&commit)
                .await
                .expect("store the commit");
            mongo
                .col::<MlsHistoryLink>("mls_history_links")
                .insert_one(&link)
                .await
                .expect("store the link");
            mongo
                .col::<MlsJoinIntent>("mls_join_intents")
                .insert_one(&intent)
                .await
                .expect("store the intent");
        }
    }
    id
}

/// `store_group` with a Text group that still takes commits made for the
/// seat list with this hash
#[cfg(feature = "mongodb")]
async fn store_open_group(
    db: &Database,
    mongo: &crate::MongoDb,
    byte: u8,
    channel_id: &str,
    hash: &str,
) -> String {
    let id = store_group(db, byte, channel_id, MlsGroupKind::Text).await;
    let result = mongo
        .col::<bson::Document>("mls_groups")
        .update_one(
            doc! { "_id": &id },
            doc! {
                "$set": { "open": true, "seat_list_ad_sha256": hash },
                "$unset": { "closed_at": "" }
            },
        )
        .await
        .expect("open the group");
    assert_eq!(result.matched_count, 1);
    id
}

/// How many rows of each kind are stored, of every server
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Stored {
    messages: usize,
    groups: usize,
    commits: usize,
    links: usize,
    intents: usize,
}

async fn stored(db: &Database) -> Stored {
    match db {
        Database::Reference(reference) => Stored {
            messages: reference.messages.lock().await.len(),
            groups: reference.mls_groups.lock().await.len(),
            commits: reference.mls_commits.lock().await.len(),
            links: reference.mls_history_links.lock().await.len(),
            intents: reference.mls_join_intents.lock().await.len(),
        },
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let count = |collection: &'static str| async move {
                mongo
                    .col::<bson::Document>(collection)
                    .count_documents(doc! {})
                    .await
                    .expect("count") as usize
            };
            Stored {
                messages: count("messages").await,
                groups: count("mls_groups").await,
                commits: count("mls_commits").await,
                links: count("mls_history_links").await,
                intents: count("mls_join_intents").await,
            }
        }
    }
}

/// Make `row` the only entitlement of `channel_id`, or leave it none
async fn set_entitlement(db: &Database, channel_id: &str, row: Option<ChannelEntitlement>) {
    match db {
        Database::Reference(reference) => {
            let mut rows = reference.channel_entitlements.lock().await;
            rows.retain(|_, row| row.channel_id != channel_id);
            if let Some(row) = row {
                rows.insert(row.id.clone(), row);
            }
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let rows = mongo.col::<ChannelEntitlement>("channel_entitlements");
            rows.delete_many(doc! { "channel_id": channel_id })
                .await
                .expect("delete");
            if let Some(row) = row {
                rows.insert_one(&row).await.expect("insert");
            }
        }
    }
}

/// The entitlement a channel of `server_id` has once that server is over
fn ended_entitlement(channel_id: &str, server_id: &str) -> ChannelEntitlement {
    ChannelEntitlement {
        id: ulid::Ulid::new().to_string(),
        channel_id: channel_id.to_string(),
        server_id: server_id.to_string(),
        source: ChannelEntitlementSource::AdminGrant,
        slot_cap: 10,
        device_cap: Some(4),
        state: ChannelEntitlementState::Deleted,
        granted_by: ADMIN.to_string(),
        created_at: at(0),
        server_scope: true,
    }
}

/// `ELSEWHERE`, an ordinary server, with one text channel; its id
async fn ordinary_server(db: &Database) -> String {
    let channel_id = "01HZXTEXTELSEWHERETEXTELSE".to_string();
    let server: Server = serde_json::from_value(serde_json::json!({
        "_id": ELSEWHERE,
        "owner": user(0),
        "name": "ordinary",
        "channels": [&channel_id],
        "default_permissions": 0,
    }))
    .expect("a server");
    db.insert_server(&server).await.expect("the server");
    let channel: Channel = serde_json::from_value(serde_json::json!({
        "channel_type": "TextChannel",
        "_id": &channel_id,
        "server": ELSEWHERE,
        "name": "general",
    }))
    .expect("a channel");
    store_channel(db, &channel).await;
    channel_id
}

/// `SERVER` closed by staff on day 1, its messages due from day 2. The ids
/// of its voice channel and its text channel
async fn closed(db: &Database) -> (String, String) {
    let (lounge, text) = lively(db, Some(ServerProtectionState::Active)).await;
    db.terminate_server_protection(SERVER, ADMIN, "abuse", at(1))
        .await
        .expect("ended");
    assert!(db
        .schedule_ended_server(SERVER, at(2))
        .await
        .expect("a date"));
    (lounge, text.expect("a text channel"))
}

/// One piece of `channel_id`'s messages, on day 3
async fn piece(db: &Database, channel_id: &str, limit: u32) -> EndedServerPiece {
    db.delete_ended_server_messages(SERVER, channel_id, limit, at(3))
        .await
        .expect("a piece")
}

/// One piece of a group, on day 3
async fn group_piece(db: &Database, group_id: &str, limit: u32) -> EndedServerPiece {
    db.delete_ended_server_group(SERVER, group_id, limit, at(3))
        .await
        .expect("a piece")
}

async fn finish(db: &Database) -> bool {
    db.finish_ended_server(SERVER, at(3)).await.expect("finish")
}

/// Delete all there is of `SERVER`, two rows at a time, until nothing is
/// left or it is refused
async fn drain(db: &Database) -> Result<()> {
    for channel_id in db.fetch_channel_ids_by_server(SERVER).await? {
        while let EndedServerPiece::Deleted(1..) = db
            .delete_ended_server_messages(SERVER, &channel_id, 2, at(3))
            .await?
        {}
    }
    for group_id in db.fetch_server_text_group_ids(SERVER).await? {
        while let EndedServerPiece::Deleted(1..) = db
            .delete_ended_server_group(SERVER, &group_id, 2, at(3))
            .await?
        {}
    }
    Ok(())
}

fn held(server_id: &str) -> ServerLegalHold {
    ServerLegalHold {
        id: server_id.to_string(),
        set_at: at(1),
        set_by: ADMIN.to_string(),
        note: None,
    }
}

/// Change `SERVER`'s protection row past every check
#[cfg(feature = "mongodb")]
async fn spoil(mongo: &crate::MongoDb, update: bson::Document) {
    let result = mongo
        .col::<bson::Document>("server_protections")
        .update_one(doc! { "_id": SERVER }, update)
        .await
        .expect("the raw write");
    assert_eq!(result.matched_count, 1);
}

/// Only a server that is over loses anything, whatever dates its row has:
/// terminated, expired, or being deleted for good after it was one of them.
/// The channel's entitlement always says `Deleted` here, so the server's
/// state alone decides.
///
/// Control, one each: the states left out of `over_filter` (Mongo) and of
/// the condition in `ended_server_stop` (Reference); `ending_is_final` not
/// asked; `ending_from` not asked
#[tokio::test]
async fn only_a_server_that_is_over_loses_messages() {
    use ServerProtectionState::{Active, Ending, Expired, Frozen, Grace, Terminated};

    database_test!(|db| async move {
        let (_, text) = lively(&db, Some(Terminated)).await;
        let text = text.expect("a text channel");
        let group = store_group(&db, 1, &text, MlsGroupKind::Text).await;
        store_message(&db, &message_in(&text, true)).await;
        let before = stored(&db).await;

        for (state, ending_from, ending_is_final, over) in [
            (Active, None, false, false),
            (Grace, None, false, false),
            (Frozen, None, false, false),
            (Ending, None, true, false),
            (Ending, Some(Active), true, false),
            (Ending, Some(Expired), false, false),
            (Ending, Some(Terminated), false, false),
            (Expired, None, false, true),
            (Terminated, None, false, true),
            (Ending, Some(Expired), true, true),
            (Ending, Some(Terminated), true, true),
        ] {
            let case = format!("{state:?} from {ending_from:?}, final: {ending_is_final}");
            let mut row = ServerProtection {
                ending_from,
                ending_is_final,
                ..protection(SERVER, state)
            };
            assert_eq!(row.is_over(), over, "{case}");
            put_protection(&db, &row).await;
            let listed = db.fetch_ended_servers().await.expect("the list");
            assert_eq!(listed.len(), usize::from(over), "{case}");
            assert_eq!(
                db.schedule_ended_server(SERVER, at(2)).await.expect("date"),
                over,
                "{case}"
            );

            // The date is there, however it came to be
            row.messages_delete_after = Some(at(2));
            put_protection(&db, &row).await;
            if over {
                assert_eq!(
                    piece(&db, &text, 10).await,
                    EndedServerPiece::Deleted(1),
                    "{case}"
                );
                store_message(&db, &message_in(&text, true)).await;
            } else {
                assert_eq!(
                    piece(&db, &text, 10).await,
                    EndedServerPiece::Refused,
                    "{case}"
                );
                assert_eq!(
                    group_piece(&db, &group, 10).await,
                    EndedServerPiece::Refused,
                    "{case}"
                );
                assert!(!finish(&db).await, "{case}");
            }
            assert_eq!(stored(&db).await, before, "{case}");
        }

        // A state this build does not know
        #[cfg(feature = "mongodb")]
        if let Database::MongoDb(mongo) = &db {
            spoil(mongo, doc! { "$set": { "state": "paused" } }).await;
            assert_eq!(piece(&db, &text, 10).await, EndedServerPiece::Refused);
            assert_eq!(db.fetch_ended_servers().await.expect("the list"), vec![]);
        }

        // No row at all
        match &db {
            Database::Reference(reference) => reference.server_protections.lock().await.clear(),
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                mongo
                    .col::<bson::Document>("server_protections")
                    .delete_many(doc! {})
                    .await
                    .expect("no row");
            }
        }
        assert_eq!(piece(&db, &text, 10).await, EndedServerPiece::Refused);
        assert_eq!(
            group_piece(&db, &group, 10).await,
            EndedServerPiece::Refused
        );
        assert!(!finish(&db).await);
        assert_eq!(stored(&db).await, before);
    });
}

/// An ordinary server keeps every message, also with a row beside it that
/// says it is over and an entitlement that says the same.
///
/// Control: the server claimed without asking for `protected_mode`
#[tokio::test]
async fn an_ordinary_server_keeps_every_message() {
    database_test!(|db| async move {
        let channel_id = ordinary_server(&db).await;
        store_message(&db, &message_in(&channel_id, false)).await;
        let group = store_group(&db, 1, &channel_id, MlsGroupKind::Text).await;
        let entitlement = ended_entitlement(&channel_id, ELSEWHERE);
        set_entitlement(&db, &channel_id, Some(entitlement)).await;
        let mut row = protection(ELSEWHERE, ServerProtectionState::Terminated);
        put_protection(&db, &row).await;
        let before = stored(&db).await;

        assert_eq!(db.fetch_ended_servers().await.expect("the list"), vec![]);
        assert!(!db
            .schedule_ended_server(ELSEWHERE, at(2))
            .await
            .expect("no date"));
        row.messages_delete_after = Some(at(2));
        put_protection(&db, &row).await;
        assert_eq!(
            db.delete_ended_server_messages(ELSEWHERE, &channel_id, 10, at(3))
                .await
                .expect("an answer"),
            EndedServerPiece::Refused
        );
        assert_eq!(
            db.delete_ended_server_group(ELSEWHERE, &group, 10, at(3))
                .await
                .expect("an answer"),
            EndedServerPiece::Refused
        );
        assert!(!db
            .finish_ended_server(ELSEWHERE, at(3))
            .await
            .expect("an answer"));
        assert_eq!(stored(&db).await, before);
    });
}

/// A server that is over takes nothing of another server with it, whether
/// or not an entitlement claims that the channel is its own.
///
/// Control: the channel's `server` not compared
#[tokio::test]
async fn a_channel_of_another_server_is_refused() {
    database_test!(|db| async move {
        closed(&db).await;
        let foreign = ordinary_server(&db).await;
        store_message(&db, &message_in(&foreign, false)).await;
        let group = store_group(&db, 1, &foreign, MlsGroupKind::Text).await;
        let before = stored(&db).await;

        for entitlement in [None, Some(ended_entitlement(&foreign, SERVER))] {
            let case = format!("{entitlement:?}");
            set_entitlement(&db, &foreign, entitlement).await;
            assert_eq!(
                piece(&db, &foreign, 10).await,
                EndedServerPiece::Refused,
                "{case}"
            );
            assert_eq!(
                group_piece(&db, &group, 10).await,
                EndedServerPiece::Refused,
                "{case}"
            );
            assert_eq!(stored(&db).await, before, "{case}");
        }
        assert_eq!(
            db.fetch_server_text_group_ids(SERVER).await.expect("ids"),
            Vec::<String>::new()
        );
    });
}

/// An entitlement that lives, that is the channel's own or that is another
/// server's stops the deletion. One that is missing does not: a channel
/// delete that stopped half way leaves the channel without one.
///
/// Control, one each: the entitlement not read; a missing one refused
#[tokio::test]
async fn an_entitlement_that_says_otherwise_refuses() {
    database_test!(|db| async move {
        let (_, text) = closed(&db).await;
        store_message(&db, &message_in(&text, true)).await;
        let group = store_group(&db, 1, &text, MlsGroupKind::Text).await;
        let before = stored(&db).await;
        let ended = ended_entitlement(&text, SERVER);

        for other in [
            ChannelEntitlement {
                state: ChannelEntitlementState::Active,
                ..ended.clone()
            },
            ChannelEntitlement {
                state: ChannelEntitlementState::Frozen,
                ..ended.clone()
            },
            ChannelEntitlement {
                server_scope: false,
                ..ended.clone()
            },
            ChannelEntitlement {
                server_id: ELSEWHERE.to_string(),
                ..ended.clone()
            },
        ] {
            let case = format!("{other:?}");
            set_entitlement(&db, &text, Some(other)).await;
            assert_eq!(
                piece(&db, &text, 10).await,
                EndedServerPiece::Refused,
                "{case}"
            );
            assert_eq!(
                group_piece(&db, &group, 10).await,
                EndedServerPiece::Refused,
                "{case}"
            );
            assert!(!finish(&db).await, "{case}");
            assert_eq!(stored(&db).await, before, "{case}");
        }

        set_entitlement(&db, &text, None).await;
        drain(&db).await.expect("all of it");
        assert_eq!(stored(&db).await, Stored::default());
        assert!(finish(&db).await);
    });
}

/// Nothing goes before its time, asked of each method that deletes.
///
/// Control: the date left out of the claim (Mongo) or of
/// `ended_server_stop` (Reference)
#[tokio::test]
async fn nothing_goes_before_its_time() {
    database_test!(|db| async move {
        let (_, text) = closed(&db).await;
        store_message(&db, &message_in(&text, true)).await;
        let group = store_group(&db, 1, &text, MlsGroupKind::Text).await;
        let before = stored(&db).await;

        let early = at(2)
            .checked_sub(Duration::milliseconds(1))
            .expect("timestamp");
        assert_eq!(
            db.delete_ended_server_messages(SERVER, &text, 10, early)
                .await
                .expect("an answer"),
            EndedServerPiece::Refused
        );
        assert_eq!(
            db.delete_ended_server_group(SERVER, &group, 10, early)
                .await
                .expect("an answer"),
            EndedServerPiece::Refused
        );
        assert!(!db
            .finish_ended_server(SERVER, early)
            .await
            .expect("an answer"));
        assert_eq!(stored(&db).await, before);

        // A second decision does not move it
        assert!(!db
            .schedule_ended_server(SERVER, at(0))
            .await
            .expect("an answer"));
        assert_eq!(
            db.delete_ended_server_messages(SERVER, &text, 10, at(2))
                .await
                .expect("an answer"),
            EndedServerPiece::Deleted(1)
        );
    });
}

/// A date that is null or not a date at all is no date: nothing is deleted,
/// and one can still be set.
///
/// Control: `$lte` on the date replaced by "is there"
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn a_date_that_is_no_date_decides_nothing() {
    use bson::Bson;

    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            // Only a stored document can hold one
            return;
        };
        let (_, text) = closed(&db).await;
        for value in [
            Bson::Null,
            Bson::Int64(1),
            Bson::String("2020-01-01".to_string()),
        ] {
            let case = format!("{value:?}");
            store_message(&db, &message_in(&text, true)).await;
            spoil(mongo, doc! { "$set": { "messages_delete_after": value } }).await;
            assert_eq!(
                piece(&db, &text, 10).await,
                EndedServerPiece::Refused,
                "{case}"
            );
            assert_eq!(
                db.fetch_ended_servers().await.expect("the list"),
                [EndedServer {
                    id: SERVER.to_string(),
                    delete_after: None
                }],
                "{case}"
            );
            assert!(
                db.schedule_ended_server(SERVER, at(2)).await.expect("date"),
                "{case}"
            );
            assert_eq!(
                piece(&db, &text, 10).await,
                EndedServerPiece::Deleted(1),
                "{case}"
            );
        }
    });
}

/// A legal hold stops everything from the next piece on, and what is left
/// goes once it is lifted.
///
/// Control: the hold read only by the method that deletes messages
#[tokio::test]
async fn a_hold_stops_the_next_piece() {
    database_test!(|db| async move {
        let (_, text) = closed(&db).await;
        for _ in 0..3 {
            store_message(&db, &message_in(&text, true)).await;
        }
        let group = store_group(&db, 1, &text, MlsGroupKind::Text).await;
        assert_eq!(piece(&db, &text, 1).await, EndedServerPiece::Deleted(1));
        let before = stored(&db).await;
        assert_eq!(before.messages, 2);

        db.set_server_legal_hold(&held(SERVER)).await.expect("hold");
        assert_eq!(piece(&db, &text, 10).await, EndedServerPiece::Held);
        assert_eq!(group_piece(&db, &group, 10).await, EndedServerPiece::Held);
        assert!(!finish(&db).await);
        assert_eq!(stored(&db).await, before);

        db.clear_server_legal_hold(SERVER).await.expect("lifted");
        // Another server's hold holds nothing here
        db.set_server_legal_hold(&held(ELSEWHERE))
            .await
            .expect("hold");
        drain(&db).await.expect("the rest");
        assert_eq!(stored(&db).await, Stored::default());
        assert!(finish(&db).await);
    });
}

/// While a hold can't be read nothing is deleted: a failed read is not "no
/// hold".
///
/// Control: the error of the read passed over
#[tokio::test]
async fn an_unread_hold_deletes_nothing() {
    use super::ops::server_protection_tests::without_reading_holds;

    database_test!(|db| async move {
        let (_, text) = closed(&db).await;
        store_message(&db, &message_in(&text, true)).await;
        let group = store_group(&db, 1, &text, MlsGroupKind::Text).await;
        let before = stored(&db).await;

        without_reading_holds(async {
            db.delete_ended_server_messages(SERVER, &text, 10, at(3))
                .await
                .expect_err("messages");
            db.delete_ended_server_group(SERVER, &group, 10, at(3))
                .await
                .expect_err("a group");
            db.finish_ended_server(SERVER, at(3))
                .await
                .expect_err("the end");
        })
        .await;
        assert_eq!(stored(&db).await, before);
        assert_eq!(piece(&db, &text, 10).await, EndedServerPiece::Deleted(1));
    });
}

/// A hold row holds whatever is in it.
///
/// Control: the hold read as a `ServerLegalHold`
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn a_hold_row_of_any_shape_holds() {
    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            // Only a stored document can be of another shape
            return;
        };
        let (_, text) = closed(&db).await;
        store_message(&db, &message_in(&text, true)).await;
        let holds = mongo.col::<bson::Document>("server_legal_holds");
        for row in [
            doc! { "_id": SERVER },
            doc! { "_id": SERVER, "set_at": "today", "set_by": 7 },
        ] {
            holds.insert_one(&row).await.expect("a hold");
            assert_eq!(
                piece(&db, &text, 10).await,
                EndedServerPiece::Held,
                "{row:?}"
            );
            holds
                .delete_one(doc! { "_id": SERVER })
                .await
                .expect("lifted");
        }
        assert_eq!(stored(&db).await.messages, 1);
    });
}

/// Setting a hold while a piece is open, after it found none, waits for that
/// piece. Once it is set, nothing more goes.
///
/// Control: `set_server_legal_hold` without its write to the protection row
#[cfg(feature = "mongodb")]
#[tokio::test]
#[allow(clippy::disallowed_methods)]
async fn a_hold_waits_for_the_piece_that_did_not_see_it() {
    use super::ops::server_protection_tests::with_ended_piece_hook;

    database_test!(|db| async move {
        if !matches!(db, Database::MongoDb(_)) {
            // Under one lock there is no such moment
            return;
        }
        let (_, text) = closed(&db).await;
        for _ in 0..2 {
            store_message(&db, &message_in(&text, true)).await;
        }

        type Setting = tokio::task::JoinHandle<Result<()>>;
        let setting: Arc<Mutex<Option<Setting>>> = Default::default();
        let (inside, started) = (db.clone(), setting.clone());
        let deleted = with_ended_piece_hook(
            SERVER,
            Arc::new(move || {
                let (db, started) = (inside.clone(), started.clone());
                Box::pin(async move {
                    if started.lock().expect("lock").is_some() {
                        return;
                    }
                    let task =
                        tokio::spawn(async move { db.set_server_legal_hold(&held(SERVER)).await });
                    *started.lock().expect("lock") = Some(task);
                    tokio::time::sleep(Wait::from_millis(500)).await;
                    let done = started
                        .lock()
                        .expect("lock")
                        .as_ref()
                        .is_some_and(|task| task.is_finished());
                    assert!(!done, "the hold was set beside an open piece");
                })
            }),
            db.delete_ended_server_messages(SERVER, &text, 1, at(3)),
        )
        .await
        .expect("a piece");
        assert_eq!(deleted, EndedServerPiece::Deleted(1));

        let task = setting.lock().expect("lock").take();
        task.expect("the piece never got there")
            .await
            .expect("the task")
            .expect("the hold");
        assert_eq!(piece(&db, &text, 1).await, EndedServerPiece::Held);
        assert_eq!(stored(&db).await.messages, 1);
    });
}

/// Piece by piece until nothing is left, and only then is it noted, once. A
/// group goes last, with what came to it in the meantime, and nothing can
/// come to it afterwards.
///
/// Control, one each: the group deleted before its rows; the group deleted
/// although a piece was full; the end noted without looking for messages,
/// or without looking for groups
#[tokio::test]
async fn pieces_end_with_nothing_left() {
    database_test!(|db| async move {
        let (lounge, text) = closed(&db).await;
        for _ in 0..3 {
            store_message(&db, &message_in(&text, true)).await;
        }
        store_message(&db, &message_in(&lounge, false)).await;
        let first = store_group(&db, 1, &text, MlsGroupKind::Text).await;
        let second = store_group(&db, 2, &text, MlsGroupKind::Text).await;
        assert_eq!(db.count_server_messages(SERVER).await.expect("count"), 4);
        assert!(!finish(&db).await);

        for deleted in [2, 1, 0, 0] {
            assert_eq!(
                piece(&db, &text, 2).await,
                EndedServerPiece::Deleted(deleted)
            );
        }
        assert!(!finish(&db).await, "a message is left in the other channel");
        assert_eq!(piece(&db, &lounge, 2).await, EndedServerPiece::Deleted(1));
        assert_eq!(db.count_server_messages(SERVER).await.expect("count"), 0);
        assert!(!finish(&db).await, "the groups are left");

        let groups = db.fetch_server_text_group_ids(SERVER).await.expect("ids");
        assert_eq!(groups, [first.clone(), second.clone()]);
        // The commit and the link; then the link that came late and the
        // intent; then the group
        assert_eq!(
            group_piece(&db, &first, 2).await,
            EndedServerPiece::Deleted(2)
        );
        db.insert_mls_history_link(&link_in(&first, 1, 1))
            .await
            .expect("a late link");
        assert_eq!(
            group_piece(&db, &first, 2).await,
            EndedServerPiece::Deleted(2)
        );
        assert_eq!(
            db.fetch_server_text_group_ids(SERVER).await.expect("ids"),
            groups
        );
        assert_eq!(
            group_piece(&db, &first, 2).await,
            EndedServerPiece::Deleted(1)
        );
        assert_eq!(
            group_piece(&db, &first, 2).await,
            EndedServerPiece::Deleted(0)
        );
        assert!(matches!(
            error_of(db.insert_mls_history_link(&link_in(&first, 1, 2)).await),
            ErrorType::NotFound
        ));
        assert!(!finish(&db).await, "a group is left");
        assert_eq!(
            group_piece(&db, &second, 10).await,
            EndedServerPiece::Deleted(4)
        );
        assert_eq!(stored(&db).await, Stored::default());

        assert!(finish(&db).await);
        assert!(!finish(&db).await, "noted twice");
        let row = db
            .fetch_server_protection(SERVER)
            .await
            .expect("fetch")
            .expect("a row");
        assert_eq!(row.messages_deleted_at, Some(at(3)));
        assert_eq!(db.fetch_ended_servers().await.expect("the list"), vec![]);
        // Noted: whatever comes now is not this job's
        store_message(&db, &message_in(&text, true)).await;
        assert_eq!(piece(&db, &text, 2).await, EndedServerPiece::Refused);
    });
}

/// A history link that is stored while its group goes is deleted with it or
/// refused, never left behind. That it can't slip in between is shown by the
/// next test: here it may just never happen to.
///
/// Control: the links left out of what a piece of a group deletes
#[tokio::test]
async fn a_late_history_link_is_never_left_behind() {
    database_test!(|db| async move {
        let (_, text) = closed(&db).await;
        for round in 0..9_usize {
            let group = store_group(&db, round as u8 + 1, &text, MlsGroupKind::Text).await;
            let (deleting, writing) = (db.clone(), db.clone());
            let link = link_in(&group, 1, 1);
            let (drained, written) =
                race_in_turn(round, async move { drain(&deleting).await }, async move {
                    writing.insert_mls_history_link(&link).await
                })
                .await;
            drained.expect("the pieces");
            if let Err(error) = written {
                assert!(
                    matches!(error.error_type, ErrorType::NotFound),
                    "round {round}: {error:?}"
                );
            }
            assert_eq!(stored(&db).await, Stored::default(), "round {round}");
        }
    });
}

/// A commit and a history link that come while the last piece of their group
/// is open wait for it, and then find the group gone. Before that piece both
/// would have been stored, which is tried first.
///
/// Control: the claim of the group's row at the start of
/// `delete_ended_group_attempt` left out
#[cfg(feature = "mongodb")]
#[tokio::test]
#[allow(clippy::disallowed_methods)]
async fn a_late_commit_and_a_late_link_wait_for_the_last_piece() {
    use super::ops::server_protection_tests::with_ended_piece_hook;

    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            // Under one lock there is no such moment
            return;
        };
        let (_, text) = closed(&db).await;
        let list = db.fetch_seat_list(&text).await.expect("fetch");
        let hash = list.expect("a list").commit_ad_sha256().expect("its hash");

        let first = store_open_group(&db, mongo, 1, &text, &hash).await;
        let outcome = db
            .insert_mls_text_commit(&commit_in(&first, 2), &hash, 0)
            .await
            .expect("the commit");
        assert!(matches!(outcome, MlsCommitOutcome::Won), "{outcome:?}");
        db.insert_mls_history_link(&link_in(&first, 1, 1))
            .await
            .expect("the link");
        assert_eq!(
            stored(&db).await,
            Stored {
                messages: 0,
                groups: 1,
                commits: 2,
                links: 2,
                intents: 1
            }
        );
        assert_eq!(
            group_piece(&db, &first, 10).await,
            EndedServerPiece::Deleted(6)
        );
        assert_eq!(stored(&db).await, Stored::default());

        let second = store_open_group(&db, mongo, 2, &text, &hash).await;
        let commit = commit_in(&second, 2);
        let link = link_in(&second, 1, 1);

        type Late = (
            tokio::task::JoinHandle<Result<MlsCommitOutcome>>,
            tokio::task::JoinHandle<Result<()>>,
        );
        let late: Arc<Mutex<Option<Late>>> = Default::default();
        let (inside, started) = (db.clone(), late.clone());
        let deleted = with_ended_piece_hook(
            SERVER,
            Arc::new(move || {
                let (committing, linking) = (inside.clone(), inside.clone());
                let (commit, link, hash) = (commit.clone(), link.clone(), hash.clone());
                let started = started.clone();
                Box::pin(async move {
                    if started.lock().expect("lock").is_some() {
                        return;
                    }
                    let tasks = (
                        tokio::spawn(async move {
                            committing.insert_mls_text_commit(&commit, &hash, 0).await
                        }),
                        tokio::spawn(async move {
                            linking.insert_mls_history_link(&link).await.map(|_| ())
                        }),
                    );
                    *started.lock().expect("lock") = Some(tasks);
                    // Long enough for either to be stored if it could be, and
                    // well within the attempts a commit has
                    tokio::time::sleep(Wait::from_millis(150)).await;
                    let done = started
                        .lock()
                        .expect("lock")
                        .as_ref()
                        .map(|(commit, link)| (commit.is_finished(), link.is_finished()));
                    assert_eq!(
                        done,
                        Some((false, false)),
                        "the commit or the link did not wait for the open piece"
                    );
                })
            }),
            db.delete_ended_server_group(SERVER, &second, 10, at(3)),
        )
        .await
        .expect("a piece");
        assert_eq!(deleted, EndedServerPiece::Deleted(4));

        let tasks = late.lock().expect("lock").take();
        let (commit, link) = tasks.expect("the piece never got there");
        let error = error_of(commit.await.expect("the task"));
        assert!(
            matches!(error, ErrorType::NotFound),
            "the commit: {error:?}"
        );
        let error = error_of(link.await.expect("the task"));
        assert!(matches!(error, ErrorType::NotFound), "the link: {error:?}");
        assert_eq!(stored(&db).await, Stored::default());
    });
}

/// Of two that finish at once one does.
///
/// Control: `messages_deleted_at` left out of `over_filter` (Mongo) or of
/// `ended_server_stop` (Reference)
#[tokio::test]
async fn an_end_is_noted_once() {
    database_test!(|db| async move {
        closed(&db).await;
        for round in 0..3 {
            let (one, two) = (db.clone(), db.clone());
            let (one, two) = race(async move { finish(&one).await }, async move {
                finish(&two).await
            })
            .await;
            assert_eq!(one != two, round == 0, "round {round}: {one} {two}");
        }
    });
}

/// Only what holds content goes. Calls, seats, the list, slots, requests,
/// members, channels and who ended the server stay, and people can still
/// leave or be kicked and the owner can still delete the server.
///
/// Control, one each: the kind of a group not asked; the channel's seats
/// deleted as well
#[tokio::test]
async fn everything_but_the_content_stays() {
    database_test!(|db| async move {
        let (lounge, text) = closed(&db).await;
        store_message(&db, &message_in(&text, true)).await;
        store_group(&db, 1, &text, MlsGroupKind::Text).await;
        let call = store_group(&db, 2, &lounge, MlsGroupKind::Call).await;

        let kept = |db: Database, ids: [String; 2]| async move {
            let [lounge, text] = ids;
            let row = db.fetch_server_protection(SERVER).await.expect("fetch");
            (
                db.fetch_channel(&lounge).await.expect("the voice channel"),
                db.fetch_channel(&text).await.expect("the text channel"),
                db.fetch_channel_seats(&text).await.expect("seats"),
                db.fetch_seat_list(&text).await.expect("the list"),
                db.fetch_channel_entitlement(&text).await.expect("the row"),
                db.fetch_server_slots(SERVER).await.expect("slots"),
                db.fetch_server_seat_requests(SERVER).await.expect("asking"),
                row.expect("a row").termination,
            )
        };
        let ids = [lounge.clone(), text.clone()];
        let before = kept(db.clone(), ids.clone()).await;
        assert!(!before.2.is_empty() && before.3.is_some() && before.7.is_some());

        // Asked of the call by name too
        assert_eq!(
            group_piece(&db, &call, 10).await,
            EndedServerPiece::Deleted(0)
        );
        drain(&db).await.expect("all of it");
        assert!(finish(&db).await);
        assert_eq!(
            stored(&db).await,
            Stored {
                messages: 0,
                groups: 1,
                commits: 1,
                links: 1,
                intents: 1
            },
            "the call's"
        );
        assert!(db.fetch_mls_group(&call).await.is_ok());
        assert_eq!(kept(db.clone(), ids).await, before);

        let server = server_now(&db).await;
        for (n, intention) in [(1, RemovalIntention::Leave), (2, RemovalIntention::Kick)] {
            let member = db.fetch_member(SERVER, &user(n)).await.expect("a member");
            member
                .remove(&db, &server, intention, true)
                .await
                .expect("they go");
        }
        assert_eq!(seat_of(&db, &text, 1).await.filter(|s| s.is_active()), None);
        server.delete(&db).await.expect("the owner deletes it");
        assert_gone(&db, "after its messages were deleted").await;
    });
}

/// The files, polls and sheets of a stray plain message go with it: files it
/// holds itself and files of a message it forwards. A file that says it is
/// another message's stays, and so does another message's poll.
///
/// Control, one each: the files looked for by `message_id`; the forwarded
/// ones left out; `used_for` not compared; the polls and sheets left out
#[tokio::test]
async fn what_a_stray_message_carries_goes_with_it() {
    database_test!(|db| async move {
        let (lounge, _) = closed(&db).await;
        let mut stray = message_in(&lounge, false);
        let other = message_in(&lounge, false);

        let mut files = Vec::new();
        for (id, parent) in [
            ("01OWN", &stray.id),
            ("01FORWARDED", &stray.id),
            ("01OTHERS", &other.id),
        ] {
            let file = File {
                id: id.to_string(),
                tag: "attachments".to_string(),
                filename: "file.txt".to_string(),
                hash: None,
                uploaded_at: Some(at(0)),
                uploader_id: Some(user(0)),
                used_for: None,
                deleted: None,
                reported: None,
                metadata: Metadata::File,
                content_type: "text/plain".to_string(),
                size: 1,
                message_id: None,
                user_id: None,
                server_id: None,
                object_id: None,
            };
            db.insert_attachment(&file).await.expect("a file");
            let used_for = FileUsedFor {
                object_type: FileUsedForType::Message,
                id: parent.clone(),
            };
            files.push(
                db.find_and_use_attachment(id, "attachments", used_for, user(0))
                    .await
                    .expect("claimed"),
            );
        }
        let forwarded = files.remove(1);
        stray.attachments = Some(files);
        stray.forwarded = Some(ForwardedSnapshot {
            message_id: "01ORIGIN".to_string(),
            channel_id: "01ORIGIN".to_string(),
            server_id: None,
            author_id: None,
            content: None,
            attachments: vec![forwarded],
            original_sent_at: 0,
        });
        store_message(&db, &stray).await;

        for (poll_id, message_id) in [("01POLL", &stray.id), ("01OTHERPOLL", &other.id)] {
            db.insert_poll(&Poll {
                id: poll_id.to_string(),
                message: message_id.clone(),
                channel: lounge.clone(),
                server: Some(SERVER.to_string()),
                author: user(0),
                question: "When?".to_string(),
                answers: vec![],
                allow_multiselect: false,
                expires_at: 2_000_000,
                closed: false,
                counts: Default::default(),
                total_votes: 0,
            })
            .await
            .expect("a poll");
            db.upsert_poll_vote(&PollVote {
                id: Poll::vote_key(poll_id, &user(1)),
                poll: poll_id.to_string(),
                user: user(1),
                channel: lounge.clone(),
                answer_ids: vec![0],
            })
            .await
            .expect("a vote");
        }
        db.insert_sheet(&SoftResSheet {
            id: "01SHEET".to_string(),
            message: stray.id.clone(),
            channel: lounge.clone(),
            server: Some(SERVER.to_string()),
            event: None,
            creator: user(0),
            title: "Sunday".to_string(),
            edition: "classic".to_string(),
            raids: vec!["mc".to_string()],
            reserves_per_user: 2,
            per_item_cap: None,
            allow_duplicates: false,
            class_restriction: false,
            hidden: false,
            lock_at_event_start: false,
            locks_at: None,
            note: None,
            hard_reserves: vec![],
            locked: false,
            created_at: 0,
            edited_at: None,
        })
        .await
        .expect("a sheet");
        db.upsert_reserve(&SoftResReserveRow {
            id: SoftResSheet::reserve_key("01SHEET", &user(1)),
            sheet: "01SHEET".to_string(),
            user: user(1),
            channel: lounge.clone(),
            character_name: "Crab".to_string(),
            class: v0::WowClass::Rogue,
            items: vec![1],
            note: None,
            plus_ones: 0,
            edited_at: 0,
        })
        .await
        .expect("a reserve");

        assert_eq!(piece(&db, &lounge, 10).await, EndedServerPiece::Deleted(1));

        let mut deleted: Vec<String> = db
            .fetch_deleted_attachments()
            .await
            .expect("the files")
            .into_iter()
            .map(|file| file.id)
            .collect();
        deleted.sort();
        assert_eq!(deleted, ["01FORWARDED", "01OWN"]);
        assert!(db.fetch_poll("01POLL").await.is_err());
        assert_eq!(
            db.remove_poll_vote("01POLL", &user(1)).await.expect("vote"),
            None
        );
        db.fetch_poll("01OTHERPOLL").await.expect("the other poll");
        assert_eq!(
            db.remove_poll_vote("01OTHERPOLL", &user(1))
                .await
                .expect("vote"),
            Some(vec![0])
        );
        assert!(db.fetch_sheet("01SHEET").await.is_err());
        assert_eq!(
            db.fetch_reserves_for_sheet("01SHEET")
                .await
                .expect("reserves"),
            vec![]
        );
    });
}

/// The owner deletes the server while its messages are being deleted: both
/// get through, and nothing is left.
///
/// Control: `ProtectionData` skipped in `Server::delete` when its rows are
/// being written
#[tokio::test]
async fn a_deletion_of_the_server_races_the_pieces() {
    database_test!(|db| async move {
        for round in 0..6_usize {
            let (_, text) = closed(&db).await;
            for _ in 0..5 {
                store_message(&db, &message_in(&text, true)).await;
            }
            store_group(&db, 1, &text, MlsGroupKind::Text).await;
            let server = server_now(&db).await;
            let (draining, deleting) = (db.clone(), db.clone());
            let (drained, deleted) =
                race_in_turn(round, async move { drain(&draining).await }, async move {
                    server.delete(&deleting).await
                })
                .await;
            drained.expect("the pieces");
            deleted.expect("the delete");
            let case = format!("round {round}");
            assert_gone(&db, &case).await;
            let mut left = stored(&db).await;
            if let Database::Reference(reference) = &db {
                // A channel's delete leaves its messages on this driver
                reference.messages.lock().await.clear();
                left.messages = 0;
            }
            assert_eq!(left, Stored::default(), "{case}");
        }
    });
}
