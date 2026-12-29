use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use iso8601_timestamp::{Duration, Timestamp};
use revolt_result::ErrorType;

use crate::{
    BlobPool, Channel, Database, EncryptedPayload, Message, ProtectedBlobDeletedReason,
    ProtectedBlobState, ProtectedChannelBlob, ProtectedChannelStorage, ProtectedRecount,
    ServerLegalHold,
};

const CHANNEL: &str = "01PROTCHANNEL000000000000A";
const OTHER_CHANNEL: &str = "01PROTCHANNEL000000000000B";
const USER_A: &str = "01USERA0000000000000000000";
const USER_B: &str = "01USERB0000000000000000000";
const DEVICE_1: &str = "00000000000000000000000000000001";
const DEVICE_2: &str = "00000000000000000000000000000002";
const SERVER: &str = "01PROTSERVER0000000000000A";
const DAY: i32 = 2026_11_28;
const NEXT_DAY: i32 = 2026_11_29;

/// Plenty, where a test is not about the allowance or the share
const LOTS: i64 = 1_000_000;

pub(super) type Hook = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

tokio::task_local! {
    /// What `recount_window` runs inside `with_recount_hook`
    static RECOUNT_HOOK: Hook;

    /// The page size of a bulk mark inside `with_mark_page`
    #[cfg(feature = "mongodb")]
    static MARK_PAGE_OVERRIDE: u32;
}

/// Called by `ops::recount_window` (`#[cfg(test)]` only)
pub(super) fn recount_hook() -> Option<Hook> {
    RECOUNT_HOOK.try_with(|hook| hook.clone()).ok()
}

/// Run `test` with `hook` called between every recount read and its
/// compare-and-set (task-local, so other tests are unaffected)
pub(super) async fn with_recount_hook<F: Future>(hook: Hook, test: F) -> F::Output {
    RECOUNT_HOOK.scope(hook, test).await
}

/// Called by `ops::mark_page` (`#[cfg(test)]` only)
#[cfg(feature = "mongodb")]
pub(super) fn mark_page_override() -> Option<u32> {
    MARK_PAGE_OVERRIDE.try_with(|page| *page).ok()
}

/// Run `test` with `page` rows per transaction in the Mongo bulk marks
/// (task-local, so other tests are unaffected)
#[cfg(feature = "mongodb")]
pub(super) async fn with_mark_page<F: Future>(page: u32, test: F) -> F::Output {
    MARK_PAGE_OVERRIDE.scope(page, test).await
}

/// The Reference driver has no pages
#[cfg(not(feature = "mongodb"))]
async fn with_mark_page<F: Future>(_page: u32, test: F) -> F::Output {
    test.await
}

fn blob_at(
    channel_id: &str,
    user_id: &str,
    device_id: &str,
    size: i64,
    at: Timestamp,
) -> ProtectedChannelBlob {
    let id = ulid::Ulid::new().to_string();
    ProtectedChannelBlob {
        path: ProtectedChannelBlob::object_path(channel_id, &id),
        id,
        channel_id: channel_id.to_string(),
        server_id: SERVER.to_string(),
        uploader_user_id: user_id.to_string(),
        uploader_device_id: device_id.to_string(),
        size,
        bucket_id: "attachments".to_string(),
        chunked: false,
        state: ProtectedBlobState::Reserved,
        message_id: None,
        deleted_reason: None,
        held: false,
        reserved_until: None,
        created_at: at,
        updated_at: at,
        pool: None,
    }
}

fn blob(channel_id: &str, user_id: &str, device_id: &str, size: i64) -> ProtectedChannelBlob {
    blob_at(channel_id, user_id, device_id, size, Timestamp::now_utc())
}

/// `pool` is left out when unset, and a row stored without it, or with a
/// pool this build does not know, still reads
#[test]
fn the_pool_is_additive_and_an_unknown_one_reads() {
    let row = blob_at(CHANNEL, USER_A, DEVICE_1, 1, Timestamp::UNIX_EPOCH);
    let mut value = serde_json::to_value(&row).unwrap();
    assert!(value.get("pool").is_none());
    assert_eq!(
        serde_json::from_value::<ProtectedChannelBlob>(value.clone())
            .unwrap()
            .pool,
        None
    );

    let pooled = ProtectedChannelBlob {
        pool: Some(BlobPool::Server),
        ..row
    };
    assert_eq!(serde_json::to_value(&pooled).unwrap()["pool"], "server");
    value["pool"] = serde_json::json!("server");
    assert_eq!(
        serde_json::from_value::<ProtectedChannelBlob>(value.clone()).unwrap(),
        pooled
    );

    value["pool"] = serde_json::json!("region");
    assert_eq!(
        serde_json::from_value::<ProtectedChannelBlob>(value)
            .unwrap()
            .pool,
        Some(BlobPool::Unknown)
    );
}

fn ago(seconds: i64) -> Timestamp {
    Timestamp::now_utc()
        .checked_sub(Duration::seconds(seconds))
        .unwrap()
}

fn later(seconds: i64) -> Timestamp {
    Timestamp::now_utc()
        .checked_add(Duration::seconds(seconds))
        .unwrap()
}

/// Reserve and upload `blob`; returns its id
async fn uploaded(db: &Database, blob: ProtectedChannelBlob) -> String {
    db.insert_protected_blob_reserved(&blob, LOTS, 100)
        .await
        .unwrap();
    db.mark_protected_blob_uploaded(&blob.id).await.unwrap();
    blob.id
}

/// Reserve `blob` and leave it there; returns its id
async fn reserved(db: &Database, blob: ProtectedChannelBlob) -> String {
    db.insert_protected_blob_reserved(&blob, LOTS, 100)
        .await
        .unwrap();
    blob.id
}

/// Upload `blob` and attach it to `message_id`; returns its id
async fn attached(db: &Database, blob: ProtectedChannelBlob, message_id: &str) -> String {
    let (channel_id, user_id, device_id) = (
        blob.channel_id.clone(),
        blob.uploader_user_id.clone(),
        blob.uploader_device_id.clone(),
    );
    let id = uploaded(db, blob).await;
    db.claim_protected_blobs(
        &channel_id,
        &user_id,
        &device_id,
        message_id,
        std::slice::from_ref(&id),
    )
    .await
    .unwrap();
    id
}

/// How many times a bulk mark that moved `rows` rows in pages of `page`
/// bumps the storage version of a channel it took all of them from: once
/// per page on Mongo, once on the Reference driver, which has no pages
fn mark_bumps(db: &Database, rows: i64, page: i64) -> i64 {
    match db {
        Database::Reference(_) => 1,
        #[cfg(feature = "mongodb")]
        Database::MongoDb(_) => (rows + page - 1) / page,
    }
}

/// The protected channel `CHANNEL`, and (Mongo) the replay index, which a
/// test database does not have
async fn protected_channel(db: &Database) {
    let channel: Channel = serde_json::from_value(serde_json::json!({
        "channel_type": "TextChannel",
        "_id": CHANNEL,
        "server": SERVER,
        "name": "general",
        "protected": true,
    }))
    .unwrap();
    db.insert_channel(&channel).await.unwrap();

    match db {
        Database::Reference(_) => {}
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .db()
                .run_command(doc! {
                    "createIndexes": "messages",
                    "indexes": [crate::models::admin_migrations::protected_nonce_index()]
                })
                .await
                .unwrap();
        }
    }
}

/// A message to `CHANNEL` by `USER_A` on `DEVICE_1`, under a fresh id and
/// nonce, carrying `ids`
fn files_message(ids: &[&String]) -> Message {
    Message {
        id: ulid::Ulid::new().to_string(),
        nonce: Some(ulid::Ulid::new().to_string()),
        channel: CHANNEL.to_string(),
        author: USER_A.to_string(),
        flags: Some(0),
        encrypted: Some(EncryptedPayload {
            v: 1,
            group_id: "a".repeat(64),
            epoch: 1,
            sender_device_id: DEVICE_1.to_string(),
            // All zero bytes: 24, 17 and 64 of them
            nonce: "A".repeat(32),
            ciphertext: "A".repeat(23),
            sig: "A".repeat(86),
            franking: None,
        }),
        blob_ids: Some(ids.iter().map(|id| id.to_string()).collect()),
        ..Default::default()
    }
}

async fn is_stored(db: &Database, message: &Message) -> bool {
    match db.fetch_message(&message.id).await {
        Ok(stored) => {
            assert_eq!(stored.blob_ids, message.blob_ids);
            true
        }
        Err(error) => {
            assert!(
                matches!(error.error_type, ErrorType::NotFound),
                "{error:?}"
            );
            false
        }
    }
}

async fn assert_attached(db: &Database, id: &str, message: &Message) {
    let row = state_of(db, CHANNEL, id).await;
    assert_eq!(row.state, ProtectedBlobState::Attached);
    assert_eq!(row.message_id.as_deref(), Some(message.id.as_str()));
    assert_eq!(row.deleted_reason, None);
}

async fn assert_unclaimed(db: &Database, id: &str) {
    let row = state_of(db, CHANNEL, id).await;
    assert_eq!(row.state, ProtectedBlobState::Uploaded);
    assert_eq!(row.message_id, None);
    assert_eq!(row.deleted_reason, None);
}

async fn state_of(db: &Database, channel_id: &str, id: &str) -> ProtectedChannelBlob {
    db.fetch_protected_blob(channel_id, id).await.unwrap()
}

fn is_storage_full(error: &revolt_result::Error, used: i64, allowance: i64) -> bool {
    matches!(
        error.error_type,
        ErrorType::ProtectedStorageFull { used: u, allowance: a } if u == used && a == allowance
    )
}

fn is_share_full(error: &revolt_result::Error, used: i64, max_share: i64) -> bool {
    matches!(
        error.error_type,
        ErrorType::ProtectedStorageShareFull { used: u, max_share: m }
            if u == used && m == max_share
    )
}

fn is_blob_invalid(error: &revolt_result::Error) -> bool {
    matches!(error.error_type, ErrorType::ProtectedBlobInvalid)
}

/// S9 sets `held`; there is no driver method for it yet, so write it directly
async fn set_held(db: &Database, id: &str) {
    match db {
        Database::Reference(reference) => {
            reference
                .protected_channel_blobs
                .lock()
                .await
                .get_mut(id)
                .unwrap()
                .held = true;
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let result = mongo
                .col::<bson::Document>("protected_channel_blobs")
                .update_one(doc! { "_id": id }, doc! { "$set": { "held": true } })
                .await
                .unwrap();
            assert_eq!(result.matched_count, 1);
        }
    }
}

/// Corrupt the cached counters (or remove the document: `None`)
async fn corrupt_storage(db: &Database, channel_id: &str, used: Option<i64>) {
    match db {
        Database::Reference(reference) => {
            let mut storage = reference.protected_channel_storage.lock().await;
            match used {
                Some(used) => storage.get_mut(channel_id).unwrap().used = used,
                None => {
                    storage.remove(channel_id);
                }
            }
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let col = mongo.col::<bson::Document>("protected_channel_storage");
            match used {
                Some(used) => {
                    let result = col
                        .update_one(doc! { "_id": channel_id }, doc! { "$set": { "used": used } })
                        .await
                        .unwrap();
                    assert_eq!(result.matched_count, 1);
                }
                None => {
                    col.delete_one(doc! { "_id": channel_id }).await.unwrap();
                }
            }
        }
    }
}

/// Write one counter of the storage document directly (`used`,
/// `reserved` or `extra_bytes`; the document must exist)
async fn set_storage_field(db: &Database, channel_id: &str, field: &str, value: i64) {
    match db {
        Database::Reference(reference) => {
            let mut storage = reference.protected_channel_storage.lock().await;
            let row = storage.get_mut(channel_id).unwrap();
            match field {
                "used" => row.used = value,
                "reserved" => row.reserved = value,
                "extra_bytes" => row.extra_bytes = value,
                _ => panic!("no storage field {field}"),
            }
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let mut set = bson::Document::new();
            set.insert(field, value);
            let result = mongo
                .col::<bson::Document>("protected_channel_storage")
                .update_one(doc! { "_id": channel_id }, doc! { "$set": set })
                .await
                .unwrap();
            assert_eq!(result.matched_count, 1);
        }
    }
}

/// The stored egress day of `channel_id`: `(bytes, channel_id, day,
/// expires_at in unix ms)`. On Mongo it also asserts that `expires_at` is
/// a BSON date, the only type the TTL index expires.
async fn egress_row(db: &Database, channel_id: &str, day: i32) -> Option<(i64, String, i32, i64)> {
    let id = crate::ProtectedChannelEgress::key(channel_id, day);
    match db {
        Database::Reference(reference) => {
            reference
                .protected_channel_egress
                .lock()
                .await
                .get(&id)
                .map(|row| {
                    (
                        row.bytes,
                        row.channel_id.clone(),
                        row.day,
                        millis(&row.expires_at),
                    )
                })
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let row = mongo
                .col::<bson::Document>("protected_channel_egress")
                .find_one(doc! { "_id": &id })
                .await
                .unwrap()?;
            let expires_at = match row.get("expires_at") {
                Some(bson::Bson::DateTime(at)) => at.timestamp_millis(),
                other => panic!("expires_at must be a BSON date for the TTL index: {other:?}"),
            };
            Some((
                row.get_i64("bytes").unwrap(),
                row.get_str("channel_id").unwrap().to_string(),
                row.get_i32("day").unwrap(),
                expires_at,
            ))
        }
    }
}

/// The stored egress day of `user_id` in `channel_id`, as `egress_row`.
/// On Mongo it also asserts the document's shape: an embedded-document
/// `_id`, the `user_id` field and a BSON date `expires_at`.
async fn user_egress_row(
    db: &Database,
    channel_id: &str,
    user_id: &str,
    day: i32,
) -> Option<(i64, String, i32, i64)> {
    match db {
        Database::Reference(reference) => {
            let id = crate::ProtectedChannelEgress::user_key(channel_id, user_id, day);
            reference
                .protected_channel_egress
                .lock()
                .await
                .get(&id)
                .map(|row| {
                    assert_eq!(row.id, id);
                    (
                        row.bytes,
                        row.channel_id.clone(),
                        row.day,
                        millis(&row.expires_at),
                    )
                })
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let id = doc! { "channel_id": channel_id, "user_id": user_id, "day": day };
            let row = mongo
                .col::<bson::Document>("protected_channel_egress")
                .find_one(doc! { "_id": id.clone() })
                .await
                .unwrap()?;
            assert_eq!(row.get("_id"), Some(&bson::Bson::Document(id)));
            assert_eq!(row.get_str("user_id").unwrap(), user_id);
            let expires_at = match row.get("expires_at") {
                Some(bson::Bson::DateTime(at)) => at.timestamp_millis(),
                other => panic!("expires_at must be a BSON date for the TTL index: {other:?}"),
            };
            Some((
                row.get_i64("bytes").unwrap(),
                row.get_str("channel_id").unwrap().to_string(),
                row.get_i32("day").unwrap(),
                expires_at,
            ))
        }
    }
}

/// How many egress counters are stored, channel and user ones together
async fn egress_count(db: &Database) -> u64 {
    match db {
        Database::Reference(reference) => {
            reference.protected_channel_egress.lock().await.len() as u64
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => mongo
            .col::<bson::Document>("protected_channel_egress")
            .count_documents(doc! {})
            .await
            .unwrap(),
    }
}

fn millis(at: &Timestamp) -> i64 {
    at.duration_since(Timestamp::UNIX_EPOCH)
        .whole_milliseconds() as i64
}

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

#[test]
fn object_path_is_under_the_e2ee_prefix() {
    assert_eq!(
        ProtectedChannelBlob::object_path("C1", "B1"),
        "e2ee_pc/C1/B1"
    );
}

#[test]
fn stored_shape_defaults_and_skips() {
    let row = blob(CHANNEL, USER_A, DEVICE_1, 10);
    let value = serde_json::to_value(&row).unwrap();
    assert_eq!(value["_id"], row.id.as_str());
    assert_eq!(value["state"], "Reserved");
    assert!(value.get("message_id").is_none());
    assert!(value.get("deleted_reason").is_none());

    // A row written without `held` / `chunked` reads them as false
    let mut value = value;
    let object = value.as_object_mut().unwrap();
    object.remove("held");
    object.remove("chunked");
    let read: ProtectedChannelBlob = serde_json::from_value(value).unwrap();
    assert!(!read.held);
    assert!(!read.chunked);
}

#[test]
fn egress_key_is_channel_and_day() {
    assert_eq!(
        crate::ProtectedChannelEgress::key("C1", 2026_11_28),
        "C1:20261128"
    );
}

#[test]
fn egress_user_key_is_never_a_channel_key() {
    use crate::ProtectedChannelEgress as Egress;

    assert_eq!(
        Egress::user_key("C1", "U1", 2026_11_28),
        "u:2:C1:2:U1:20261128#"
    );

    // A channel named like a user key still gets another key: every
    // channel key ends in a digit of the day, every user key in `#`
    let lookalike = "u:2:C1:2:U1";
    assert_eq!(Egress::key(lookalike, DAY), "u:2:C1:2:U1:20261128");
    assert_ne!(
        Egress::key(lookalike, DAY),
        Egress::user_key("C1", "U1", DAY)
    );
    for day in [DAY, NEXT_DAY, 0, -1, i32::MAX, i32::MIN] {
        assert!(Egress::key("C1#", day).ends_with(|last: char| last.is_ascii_digit()));
        assert!(Egress::user_key("C1", "U1", day).ends_with('#'));
    }

    // Ids that share their joined text never share a key
    let keys = [
        Egress::user_key("A:1", "B", DAY),
        Egress::user_key("A", "1:B", DAY),
        Egress::user_key("A:1:B", "", DAY),
        Egress::user_key("", "A:1:B", DAY),
        Egress::user_key("A", "B", DAY),
        Egress::user_key("B", "A", DAY),
        Egress::user_key("A", "B", NEXT_DAY),
        Egress::user_key("3:A:1", "B", DAY),
        Egress::user_key("3", "A:1:B", DAY),
        Egress::user_key("A", "B:20261128#", DAY),
    ];
    let distinct: std::collections::BTreeSet<&String> = keys.iter().collect();
    assert_eq!(distinct.len(), keys.len(), "{keys:?}");
}

#[test]
fn quota_checks_never_overflow_into_a_pass() {
    use super::ops::{check_quota, max_share_of};

    let storage = |used: i64, reserved: i64, extra_bytes: i64| ProtectedChannelStorage {
        used,
        reserved,
        extra_bytes,
        ..ProtectedChannelStorage::empty(CHANNEL)
    };

    // committed + size overflows: refused, not saturated to i64::MAX
    let error = check_quota(&storage(300, 0, 0), 0, i64::MAX - 100, i64::MAX, 100).unwrap_err();
    assert!(is_storage_full(&error, 300, i64::MAX), "{error:?}");
    // used + reserved overflows
    let error = check_quota(&storage(i64::MAX, 1, 0), 0, 1, i64::MAX, 100).unwrap_err();
    assert!(is_storage_full(&error, i64::MAX, i64::MAX), "{error:?}");
    // allowance + extra_bytes overflows
    let error = check_quota(&storage(0, 0, i64::MAX), 0, 1, 1, 100).unwrap_err();
    assert!(is_storage_full(&error, 0, i64::MAX), "{error:?}");
    // the uploader's live bytes + size overflows
    let error = check_quota(&storage(0, 0, 0), i64::MAX, 1, i64::MAX, 100).unwrap_err();
    assert!(is_share_full(&error, i64::MAX, i64::MAX), "{error:?}");

    // The share is taken of the whole allowance, rounded down, without
    // overflowing on a huge one
    assert_eq!(max_share_of(1_001, 50), 500);
    assert_eq!(max_share_of(i64::MAX, 100), i64::MAX);
    assert_eq!(max_share_of(i64::MAX, 50), i64::MAX / 2);
    assert!(check_quota(&storage(0, 0, 1_000), 999, 1, 1_000, 50).is_ok());
    let error = check_quota(&storage(0, 0, 1_000), 1_000, 1, 1_000, 50).unwrap_err();
    assert!(is_share_full(&error, 1_000, 1_000), "{error:?}");
}

/// The quota's numbers are the ones `check_quota` decides by, to the byte,
/// and its errors are the parts' own
#[test]
fn storage_quota_is_what_the_quota_checks_enforce() {
    use super::ops::check_quota;
    use crate::{protected_slot_allowance, protected_storage_quota, ProtectedStorageQuota};

    let storage = |used: i64, reserved: i64, extra_bytes: i64| ProtectedChannelStorage {
        used,
        reserved,
        extra_bytes,
        ..ProtectedChannelStorage::empty(CHANNEL)
    };

    let empty = storage(0, 0, 500);
    let quota = protected_storage_quota(1_000, 10, &empty, 33).unwrap();
    assert_eq!(
        quota,
        ProtectedStorageQuota {
            slot_allowance: 10_000,
            total_allowance: Some(10_500),
            max_share: Some(3_465),
        }
    );
    // The share, then (at 100 percent) the pool, at the edge
    assert!(check_quota(&empty, 0, 3_465, 10_000, 33).is_ok());
    let error = check_quota(&empty, 0, 3_466, 10_000, 33).unwrap_err();
    assert!(is_share_full(&error, 0, 3_465), "{error:?}");
    let busy = storage(400, 100, 500);
    assert!(check_quota(&busy, 0, 10_000, 10_000, 100).is_ok());
    let error = check_quota(&busy, 0, 10_001, 10_000, 100).unwrap_err();
    assert!(is_storage_full(&error, 500, 10_500), "{error:?}");

    // What is used changes no limit
    assert_eq!(
        protected_storage_quota(1_000, 10, &busy, 33).unwrap(),
        quota
    );
    assert_eq!(
        protected_storage_quota(1_000, 10, &storage(0, 0, 0), 100).unwrap(),
        ProtectedStorageQuota {
            slot_allowance: 10_000,
            total_allowance: Some(10_000),
            max_share: Some(10_000),
        }
    );
    // A total that overflows is no total, and the checks refuse
    assert_eq!(
        protected_storage_quota(i64::MAX, 1, &storage(0, 0, 1), 100).unwrap(),
        ProtectedStorageQuota {
            slot_allowance: i64::MAX,
            total_allowance: None,
            max_share: None,
        }
    );
    assert!(check_quota(&storage(0, 0, 1), 0, 1, i64::MAX, 100).is_err());

    for (per_slot, slots) in [(i64::MAX, 2), (i64::MAX / 2 + 1, 2), (0, 10), (-1, 10)] {
        // The slots are checked before the percentage
        for result in [
            protected_slot_allowance(per_slot, slots),
            protected_storage_quota(per_slot, slots, &empty, 0).map(|quota| quota.slot_allowance),
        ] {
            assert!(
                matches!(result.unwrap_err().error_type, ErrorType::InternalError),
                "{per_slot} x {slots}"
            );
        }
    }
    for pct in [0, 101] {
        let error = protected_storage_quota(1_000, 10, &empty, pct).unwrap_err();
        assert!(
            matches!(error.error_type, ErrorType::InvalidOperation),
            "{pct}: {error:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Database: both drivers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reserve_then_upload_moves_the_counters() {
    database_test!(|db| async move {
        // Missing document = zeros
        assert_eq!(
            db.fetch_protected_storage(CHANNEL).await.unwrap(),
            ProtectedChannelStorage::empty(CHANNEL)
        );

        let row = blob(CHANNEL, USER_A, DEVICE_1, 100);
        db.insert_protected_blob_reserved(&row, 1_000, 100)
            .await
            .unwrap();
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved, storage.version), (0, 100, 1));
        // Mongo keeps timestamps to the millisecond, so compare the rest
        let stored = state_of(&db, CHANNEL, &row.id).await;
        assert_eq!(
            (&stored.id, &stored.channel_id, &stored.path, stored.size, &stored.state),
            (&row.id, &row.channel_id, &row.path, row.size, &row.state)
        );

        db.mark_protected_blob_uploaded(&row.id).await.unwrap();
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved, storage.version), (100, 0, 2));
        assert_eq!(
            state_of(&db, CHANNEL, &row.id).await.state,
            ProtectedBlobState::Uploaded
        );

        // Again: a no-op, the counters do not move twice
        db.mark_protected_blob_uploaded(&row.id).await.unwrap();
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved, storage.version), (100, 0, 2));

        // Unknown id, another channel's id
        let error = db.mark_protected_blob_uploaded("nope").await.unwrap_err();
        assert!(matches!(error.error_type, ErrorType::NotFound));
        let error = db
            .fetch_protected_blob(OTHER_CHANNEL, &row.id)
            .await
            .unwrap_err();
        assert!(matches!(error.error_type, ErrorType::NotFound));
        assert!(db.fetch_protected_blob(CHANNEL, "nope").await.is_err());

        // A deleted row is not uploaded later
        let late = blob(CHANNEL, USER_A, DEVICE_1, 10);
        db.insert_protected_blob_reserved(&late, 1_000, 100)
            .await
            .unwrap();
        db.mark_protected_blob_deleted(&late.id, ProtectedBlobDeletedReason::Aborted)
            .await
            .unwrap();
        let error = db.mark_protected_blob_uploaded(&late.id).await.unwrap_err();
        assert!(matches!(error.error_type, ErrorType::NotFound));
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (100, 0));
        let late = state_of(&db, CHANNEL, &late.id).await;
        assert_eq!(late.state, ProtectedBlobState::Deleted);
        assert_eq!(
            late.deleted_reason,
            Some(ProtectedBlobDeletedReason::Aborted)
        );
    });
}

#[tokio::test]
async fn reserve_refuses_rows_that_are_not_fresh_reservations() {
    database_test!(|db| async move {
        let mut wrong_path = blob(CHANNEL, USER_A, DEVICE_1, 10);
        wrong_path.path = format!("attachments/{}", wrong_path.id);
        let empty = blob(CHANNEL, USER_A, DEVICE_1, 0);
        let mut not_reserved = blob(CHANNEL, USER_A, DEVICE_1, 10);
        not_reserved.state = ProtectedBlobState::Uploaded;
        let mut attached = blob(CHANNEL, USER_A, DEVICE_1, 10);
        attached.message_id = Some("01MESSAGE".to_string());
        let mut held = blob(CHANNEL, USER_A, DEVICE_1, 10);
        held.held = true;
        let mut no_server = blob(CHANNEL, USER_A, DEVICE_1, 10);
        no_server.server_id = String::new();

        for row in [wrong_path, empty, not_reserved, attached, held, no_server] {
            let error = db
                .insert_protected_blob_reserved(&row, LOTS, 100)
                .await
                .unwrap_err();
            assert!(matches!(error.error_type, ErrorType::InvalidOperation));
            assert!(db.fetch_protected_blob(CHANNEL, &row.id).await.is_err());
        }
        // A share percentage outside 1..=100
        for pct in [0_u8, 101, u8::MAX] {
            let row = blob(CHANNEL, USER_A, DEVICE_1, 10);
            let error = db
                .insert_protected_blob_reserved(&row, LOTS, pct)
                .await
                .unwrap_err();
            assert!(matches!(error.error_type, ErrorType::InvalidOperation), "{pct}");
            assert!(db.fetch_protected_blob(CHANNEL, &row.id).await.is_err());
        }
        assert_eq!(
            db.fetch_protected_storage(CHANNEL).await.unwrap(),
            ProtectedChannelStorage::empty(CHANNEL)
        );

        // A taken id
        let row = blob(CHANNEL, USER_A, DEVICE_1, 10);
        db.insert_protected_blob_reserved(&row, LOTS, 100)
            .await
            .unwrap();
        let error = db
            .insert_protected_blob_reserved(&row, LOTS, 100)
            .await
            .unwrap_err();
        assert!(matches!(error.error_type, ErrorType::InvalidOperation));
        assert_eq!(db.fetch_protected_storage(CHANNEL).await.unwrap().reserved, 10);
    });
}

#[tokio::test]
async fn allowance_and_share_refusals() {
    database_test!(|db| async move {
        // 300 stored + 100 reserved of 1000
        uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 300)).await;
        let pending = blob(CHANNEL, USER_B, DEVICE_1, 100);
        db.insert_protected_blob_reserved(&pending, 1_000, 100)
            .await
            .unwrap();

        // Allowance: 400 + 601 > 1000; refused with used + reserved
        let error = db
            .insert_protected_blob_reserved(&blob(CHANNEL, USER_B, DEVICE_1, 601), 1_000, 100)
            .await
            .unwrap_err();
        assert!(is_storage_full(&error, 400, 1_000), "{error:?}");
        // Exactly at the allowance passes
        let fits = blob(CHANNEL, USER_B, DEVICE_2, 600);
        db.insert_protected_blob_reserved(&fits, 1_000, 100)
            .await
            .unwrap();
        let error = db
            .insert_protected_blob_reserved(&blob(CHANNEL, USER_B, DEVICE_1, 1), 1_000, 100)
            .await
            .unwrap_err();
        assert!(is_storage_full(&error, 1_000, 1_000));
        db.mark_protected_blob_deleted(&fits.id, ProtectedBlobDeletedReason::Aborted)
            .await
            .unwrap();

        // Share alone: 50% of 1000 is 500. A holds 300 (live); the channel
        // has room (400 + 201 <= 1000) but A's share does not
        let error = db
            .insert_protected_blob_reserved(&blob(CHANNEL, USER_A, DEVICE_2, 201), 1_000, 50)
            .await
            .unwrap_err();
        assert!(is_share_full(&error, 300, 500), "{error:?}");
        db.insert_protected_blob_reserved(&blob(CHANNEL, USER_A, DEVICE_2, 200), 1_000, 50)
            .await
            .unwrap();

        // The share counts the user over every device, in this channel only
        db.insert_protected_blob_reserved(&blob(OTHER_CHANNEL, USER_A, DEVICE_1, 500), 1_000, 50)
            .await
            .unwrap();

        // Both broken (600 + 401 > 1000, B's 100 + 401 > 500): the channel
        // refusal wins
        let error = db
            .insert_protected_blob_reserved(&blob(CHANNEL, USER_B, DEVICE_1, 401), 1_000, 50)
            .await
            .unwrap_err();
        assert!(is_storage_full(&error, 600, 1_000), "{error:?}");

        // The share rounds down: 50% of 1001 is 500
        let error = db
            .insert_protected_blob_reserved(&blob(CHANNEL, USER_A, DEVICE_2, 1), 1_001, 50)
            .await
            .unwrap_err();
        assert!(is_share_full(&error, 500, 500), "{error:?}");

        // Bought extra storage joins the allowance and the share is taken
        // of the total: 1000 + 1000 = 2000, 50% = 1000
        set_storage_field(&db, CHANNEL, "extra_bytes", 1_000).await;
        db.insert_protected_blob_reserved(&blob(CHANNEL, USER_A, DEVICE_2, 500), 1_000, 50)
            .await
            .unwrap();
        let error = db
            .insert_protected_blob_reserved(&blob(CHANNEL, USER_A, DEVICE_2, 1), 1_000, 50)
            .await
            .unwrap_err();
        assert!(is_share_full(&error, 1_000, 1_000), "{error:?}");
        let error = db
            .insert_protected_blob_reserved(&blob(CHANNEL, USER_B, DEVICE_1, 901), 1_000, 100)
            .await
            .unwrap_err();
        assert!(is_storage_full(&error, 1_100, 2_000), "{error:?}");
        db.insert_protected_blob_reserved(&blob(CHANNEL, USER_B, DEVICE_1, 900), 1_000, 100)
            .await
            .unwrap();

        // Deleted bytes free the share and the allowance
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (300, 1_700));
        db.mark_protected_blob_deleted(&pending.id, ProtectedBlobDeletedReason::Aborted)
            .await
            .unwrap();
        db.insert_protected_blob_reserved(&blob(CHANNEL, USER_B, DEVICE_1, 100), 1_000, 100)
            .await
            .unwrap();
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (300, 1_700));
    });
}

#[tokio::test]
async fn reservation_overflow_refuses() {
    database_test!(|db| async move {
        uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 300)).await;
        // 300 + (i64::MAX - 100) overflows: refused, nothing written
        let huge = blob(CHANNEL, USER_B, DEVICE_1, i64::MAX - 100);
        let error = db
            .insert_protected_blob_reserved(&huge, i64::MAX, 100)
            .await
            .unwrap_err();
        assert!(is_storage_full(&error, 300, i64::MAX), "{error:?}");
        assert!(db.fetch_protected_blob(CHANNEL, &huge.id).await.is_err());
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (300, 0));
    });
}

#[tokio::test]
async fn negative_counters_are_recounted_inside_the_reservation() {
    database_test!(|db| async move {
        // 900 stored; the cached `used` is then corrupted far below zero
        uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 900)).await;
        set_storage_field(&db, CHANNEL, "used", -1_000_000).await;
        let corrupted = db.fetch_protected_storage(CHANNEL).await.unwrap();

        // Trusting the counter, 200 more would fit in 1000; the rows say 900
        let error = db
            .insert_protected_blob_reserved(&blob(CHANNEL, USER_B, DEVICE_1, 200), 1_000, 100)
            .await
            .unwrap_err();
        assert!(is_storage_full(&error, 900, 1_000), "{error:?}");
        // A refusal writes nothing
        assert_eq!(db.fetch_protected_storage(CHANNEL).await.unwrap(), corrupted);

        // An accepted reservation writes the recounted values back
        let fits = blob(CHANNEL, USER_B, DEVICE_1, 100);
        db.insert_protected_blob_reserved(&fits, 1_000, 100)
            .await
            .unwrap();
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!(
            (storage.used, storage.reserved, storage.version),
            (900, 100, corrupted.version + 1)
        );

        // A negative `reserved` is corrupt too
        set_storage_field(&db, CHANNEL, "reserved", -5_000).await;
        let error = db
            .insert_protected_blob_reserved(&blob(CHANNEL, USER_B, DEVICE_1, 1), 1_000, 100)
            .await
            .unwrap_err();
        assert!(is_storage_full(&error, 1_000, 1_000), "{error:?}");
        db.mark_protected_blob_deleted(&fits.id, ProtectedBlobDeletedReason::Aborted)
            .await
            .unwrap();
        db.insert_protected_blob_reserved(&blob(CHANNEL, USER_B, DEVICE_1, 100), 1_000, 100)
            .await
            .unwrap();
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (900, 100));
    });
}

#[tokio::test]
async fn racing_reservations_never_exceed_the_allowance() {
    database_test!(|db| async move {
        // 12 users race for room for 5
        let rows: Vec<ProtectedChannelBlob> = (0..12)
            .map(|n| blob(CHANNEL, &format!("01RACEUSER{n:016}"), DEVICE_1, 100))
            .collect();
        let results = futures::future::join_all(
            rows.iter()
                .map(|row| db.insert_protected_blob_reserved(row, 500, 100)),
        )
        .await;

        let won = results.iter().filter(|result| result.is_ok()).count();
        for result in &results {
            if let Err(error) = result {
                assert!(
                    matches!(error.error_type, ErrorType::ProtectedStorageFull { .. }),
                    "{error:?}"
                );
            }
        }
        assert_eq!(won, 5);
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!(storage.reserved, 500);
        let mut stored = 0;
        for row in &rows {
            if db.fetch_protected_blob(CHANNEL, &row.id).await.is_ok() {
                stored += 1;
            }
        }
        assert_eq!(stored, 5);

        // One user racing 8 uploads against a share of 3 (30% of 1000)
        let rows: Vec<ProtectedChannelBlob> = (0..8)
            .map(|_| blob(OTHER_CHANNEL, USER_A, DEVICE_1, 100))
            .collect();
        let results = futures::future::join_all(
            rows.iter()
                .map(|row| db.insert_protected_blob_reserved(row, 1_000, 30)),
        )
        .await;
        let won = results.iter().filter(|result| result.is_ok()).count();
        assert!(results.iter().all(|result| match result {
            Ok(()) => true,
            Err(error) => is_share_full(error, 300, 300),
        }));
        assert_eq!(won, 3);
        assert_eq!(
            db.fetch_protected_storage(OTHER_CHANNEL).await.unwrap().reserved,
            300
        );
    });
}

#[tokio::test]
async fn claim_is_all_or_nothing() {
    database_test!(|db| async move {
        let mine = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 10)).await;
        let mine_too = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 20)).await;
        let other_device = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_2, 10)).await;
        let other_user = uploaded(&db, blob(CHANNEL, USER_B, DEVICE_1, 10)).await;
        let other_channel = uploaded(&db, blob(OTHER_CHANNEL, USER_A, DEVICE_1, 10)).await;
        let not_uploaded = blob(CHANNEL, USER_A, DEVICE_1, 10);
        db.insert_protected_blob_reserved(&not_uploaded, LOTS, 100)
            .await
            .unwrap();
        let attached = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 10)).await;
        db.claim_protected_blobs(
            CHANNEL,
            USER_A,
            DEVICE_1,
            "01MESSAGE0",
            &[attached.clone()],
        )
        .await
        .unwrap();
        let deleted = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 10)).await;
        db.mark_protected_blob_deleted(
            &deleted,
            ProtectedBlobDeletedReason::Orphan,
        )
        .await
        .unwrap();
        let storage_before = db.fetch_protected_storage(CHANNEL).await.unwrap();

        for bad in [
            other_device,
            other_user,
            other_channel,
            not_uploaded.id.clone(),
            attached.clone(),
            deleted,
            "01UNKNOWN".to_string(),
            mine.clone(),
        ] {
            let error = db
                .claim_protected_blobs(
                    CHANNEL,
                    USER_A,
                    DEVICE_1,
                    "01MESSAGE1",
                    &[mine.clone(), mine_too.clone(), bad.clone()],
                )
                .await
                .unwrap_err();
            assert!(is_blob_invalid(&error), "{bad}: {error:?}");
            for id in [&mine, &mine_too] {
                let row = state_of(&db, CHANNEL, id).await;
                assert_eq!(row.state, ProtectedBlobState::Uploaded, "{bad}");
                assert_eq!(row.message_id, None, "{bad}");
            }
        }
        assert_eq!(
            state_of(&db, CHANNEL, &attached).await.message_id.as_deref(),
            Some("01MESSAGE0")
        );

        // Empty is a no-op; then both at once
        db.claim_protected_blobs(CHANNEL, USER_A, DEVICE_1, "01MESSAGE1", &[])
            .await
            .unwrap();
        db.claim_protected_blobs(
            CHANNEL,
            USER_A,
            DEVICE_1,
            "01MESSAGE1",
            &[mine.clone(), mine_too.clone()],
        )
        .await
        .unwrap();
        for id in [&mine, &mine_too] {
            let row = state_of(&db, CHANNEL, id).await;
            assert_eq!(row.state, ProtectedBlobState::Attached);
            assert_eq!(row.message_id.as_deref(), Some("01MESSAGE1"));
        }

        // One blob, one message
        let error = db
            .claim_protected_blobs(CHANNEL, USER_A, DEVICE_1, "01MESSAGE2", &[mine.clone()])
            .await
            .unwrap_err();
        assert!(is_blob_invalid(&error));

        // Attaching moves no bytes
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!(
            (storage.used, storage.reserved),
            (storage_before.used, storage_before.reserved)
        );
    });
}

#[tokio::test]
async fn deletes_release_bytes_skip_held_rows_and_are_idempotent() {
    database_test!(|db| async move {
        let held = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 10)).await;
        let plain = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 20)).await;
        db.claim_protected_blobs(
            CHANNEL,
            USER_A,
            DEVICE_1,
            "01MESSAGE1",
            &[held.clone(), plain.clone()],
        )
        .await
        .unwrap();
        let loose = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 40)).await;
        let pending = blob(CHANNEL, USER_A, DEVICE_1, 80);
        db.insert_protected_blob_reserved(&pending, LOTS, 100)
            .await
            .unwrap();
        let held_pending = blob(CHANNEL, USER_A, DEVICE_1, 160);
        db.insert_protected_blob_reserved(&held_pending, LOTS, 100)
            .await
            .unwrap();
        let elsewhere = uploaded(&db, blob(OTHER_CHANNEL, USER_A, DEVICE_1, 5)).await;
        set_held(&db, &held).await;
        set_held(&db, &held_pending.id).await;

        // Message delete: only the unheld blob of that message
        let message_ids = vec!["01MESSAGE1".to_string()];
        let moved = db
            .mark_protected_blobs_deleted_for_messages(
                &message_ids,
                ProtectedBlobDeletedReason::MessageGone,
            )
            .await
            .unwrap();
        assert_eq!(moved, 1);
        assert_eq!(
            state_of(&db, CHANNEL, &held).await.state,
            ProtectedBlobState::Attached
        );
        let row = state_of(&db, CHANNEL, &plain).await;
        assert_eq!(row.state, ProtectedBlobState::Deleted);
        assert_eq!(
            row.deleted_reason,
            Some(ProtectedBlobDeletedReason::MessageGone)
        );
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (50, 240));

        // Idempotent: nothing moves, not even the version
        let moved = db
            .mark_protected_blobs_deleted_for_messages(
                &message_ids,
                ProtectedBlobDeletedReason::MessageGone,
            )
            .await
            .unwrap();
        assert_eq!(moved, 0);
        assert_eq!(db.fetch_protected_storage(CHANNEL).await.unwrap(), storage);

        // The single-row move refuses a held row and changes nothing
        let error = db
            .mark_protected_blob_deleted(&held, ProtectedBlobDeletedReason::Orphan)
            .await
            .unwrap_err();
        assert!(is_blob_invalid(&error));
        assert_eq!(db.fetch_protected_storage(CHANNEL).await.unwrap(), storage);

        // Channel delete (and the S5 purge, the same call): every unheld
        // live row of that channel, Reserved included
        let moved = db
            .mark_protected_blobs_deleted_for_channel(
                CHANNEL,
                ProtectedBlobDeletedReason::ChannelDeleted,
            )
            .await
            .unwrap();
        assert_eq!(moved, 2);
        for id in [&loose, &pending.id] {
            let row = state_of(&db, CHANNEL, id).await;
            assert_eq!(row.state, ProtectedBlobState::Deleted);
            assert_eq!(
                row.deleted_reason,
                Some(ProtectedBlobDeletedReason::ChannelDeleted)
            );
        }
        assert_eq!(
            state_of(&db, CHANNEL, &held).await.state,
            ProtectedBlobState::Attached
        );
        assert_eq!(
            state_of(&db, CHANNEL, &held_pending.id).await.state,
            ProtectedBlobState::Reserved
        );
        // The message-gone reason of an earlier delete is kept
        assert_eq!(
            state_of(&db, CHANNEL, &plain).await.deleted_reason,
            Some(ProtectedBlobDeletedReason::MessageGone)
        );
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (10, 160));
        let moved = db
            .mark_protected_blobs_deleted_for_channel(CHANNEL, ProtectedBlobDeletedReason::Purged)
            .await
            .unwrap();
        assert_eq!(moved, 0);
        assert_eq!(db.fetch_protected_storage(CHANNEL).await.unwrap(), storage);

        // Another channel is untouched
        assert_eq!(
            state_of(&db, OTHER_CHANNEL, &elsewhere).await.state,
            ProtectedBlobState::Uploaded
        );
        assert_eq!(db.fetch_protected_storage(OTHER_CHANNEL).await.unwrap().used, 5);
    });
}

#[cfg(feature = "mongodb")]
#[test]
fn a_bulk_mark_moves_500_rows_per_transaction() {
    assert_eq!(super::ops::MARK_PAGE, 500);
    assert_eq!(super::ops::mark_page(), 500);
}

#[tokio::test]
async fn channel_mark_moves_every_page_and_counts_the_rows() {
    database_test!(|db| async move {
        // The held rows first, so every page meets them first
        let held_attached = attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 1_000), "01MSG0").await;
        let held_reserved = reserved(&db, blob(CHANNEL, USER_A, DEVICE_1, 2_000)).await;
        set_held(&db, &held_attached).await;
        set_held(&db, &held_reserved).await;
        let gone = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 4_000)).await;
        db.mark_protected_blob_deleted(&gone, ProtectedBlobDeletedReason::Aborted)
            .await
            .unwrap();

        // 7 live rows in all three live states
        let mut live = Vec::new();
        for n in 0..3 {
            let row = blob(CHANNEL, USER_A, DEVICE_1, 10 + n);
            live.push(attached(&db, row, &format!("01MSG{n}")).await);
        }
        for n in 0..2 {
            live.push(uploaded(&db, blob(CHANNEL, USER_B, DEVICE_2, 100 + n)).await);
            live.push(reserved(&db, blob(CHANNEL, USER_B, DEVICE_2, 200 + n)).await);
        }
        // 6 in another channel, a multiple of the page
        let mut elsewhere = Vec::new();
        for n in 0..6 {
            elsewhere.push(uploaded(&db, blob(OTHER_CHANNEL, USER_A, DEVICE_1, 1 + n)).await);
        }
        let other_before = db.fetch_protected_storage(OTHER_CHANNEL).await.unwrap();

        // Pages of 3: 3 + 3 + 1
        let before = db.fetch_protected_storage(CHANNEL).await.unwrap();
        let moved = with_mark_page(
            3,
            db.mark_protected_blobs_deleted_for_channel(
                CHANNEL,
                ProtectedBlobDeletedReason::Purged,
            ),
        )
        .await
        .unwrap();
        assert_eq!(moved, 7);
        for id in &live {
            let row = state_of(&db, CHANNEL, id).await;
            assert_eq!(row.state, ProtectedBlobState::Deleted);
            assert_eq!(row.deleted_reason, Some(ProtectedBlobDeletedReason::Purged));
        }

        // The held rows and the row deleted before are as they were
        let row = state_of(&db, CHANNEL, &held_attached).await;
        assert_eq!(row.state, ProtectedBlobState::Attached);
        assert_eq!(row.message_id.as_deref(), Some("01MSG0"));
        assert_eq!(
            state_of(&db, CHANNEL, &held_reserved).await.state,
            ProtectedBlobState::Reserved
        );
        assert_eq!(
            state_of(&db, CHANNEL, &gone).await.deleted_reason,
            Some(ProtectedBlobDeletedReason::Aborted)
        );

        // Only the held bytes are left, and no page moved more than 3 rows
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (1_000, 2_000));
        assert_eq!(storage.version, before.version + mark_bumps(&db, 7, 3));

        // Again: nothing, not even the version
        let moved = with_mark_page(
            3,
            db.mark_protected_blobs_deleted_for_channel(
                CHANNEL,
                ProtectedBlobDeletedReason::Purged,
            ),
        )
        .await
        .unwrap();
        assert_eq!(moved, 0);
        assert_eq!(db.fetch_protected_storage(CHANNEL).await.unwrap(), storage);
        assert_eq!(
            db.fetch_protected_storage(OTHER_CHANNEL).await.unwrap(),
            other_before
        );

        // The last page full: the one after it selects nothing
        let moved = with_mark_page(
            3,
            db.mark_protected_blobs_deleted_for_channel(
                OTHER_CHANNEL,
                ProtectedBlobDeletedReason::ChannelDeleted,
            ),
        )
        .await
        .unwrap();
        assert_eq!(moved, 6);
        for id in &elsewhere {
            assert_eq!(
                state_of(&db, OTHER_CHANNEL, id).await.state,
                ProtectedBlobState::Deleted
            );
        }
        let storage = db.fetch_protected_storage(OTHER_CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (0, 0));
        assert_eq!(
            storage.version,
            other_before.version + mark_bumps(&db, 6, 3)
        );
        // All of them wait for the sweep, with the row deleted before
        assert_eq!(
            db.fetch_protected_blobs_to_sweep(None, 100)
                .await
                .unwrap()
                .len(),
            7 + 6 + 1
        );
    });
}

#[tokio::test]
async fn held_rows_neither_stop_nor_spin_a_paged_mark() {
    database_test!(|db| async move {
        // More held rows than a page holds, all ahead of the others
        let mut held = Vec::new();
        for _ in 0..5 {
            let id = attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 10), "01MSG").await;
            set_held(&db, &id).await;
            held.push(id);
        }
        let mut live = Vec::new();
        for _ in 0..3 {
            live.push(attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 100), "01MSG").await);
        }

        let mark = || {
            tokio::time::timeout(
                std::time::Duration::from_secs(60),
                with_mark_page(
                    2,
                    db.mark_protected_blobs_deleted_for_channel(
                        CHANNEL,
                        ProtectedBlobDeletedReason::Purged,
                    ),
                ),
            )
        };
        let moved = mark().await.expect("the mark ends").unwrap();
        assert_eq!(moved, 3);
        for id in &live {
            assert_eq!(
                state_of(&db, CHANNEL, id).await.state,
                ProtectedBlobState::Deleted
            );
        }
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (50, 0));

        // Only held rows left: ends at once, by channel and by message
        let moved = mark().await.expect("the mark ends").unwrap();
        assert_eq!(moved, 0);
        let moved = with_mark_page(
            2,
            db.mark_protected_blobs_deleted_for_messages(
                &["01MSG".to_string()],
                ProtectedBlobDeletedReason::MessageGone,
            ),
        )
        .await
        .unwrap();
        assert_eq!(moved, 0);
        for id in &held {
            let row = state_of(&db, CHANNEL, id).await;
            assert_eq!(row.state, ProtectedBlobState::Attached);
            assert_eq!(row.deleted_reason, None);
        }
        assert_eq!(db.fetch_protected_storage(CHANNEL).await.unwrap(), storage);
    });
}

#[tokio::test]
async fn messages_mark_covers_every_listed_message() {
    database_test!(|db| async move {
        let first = attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 1), "01MSG1").await;
        let first_held = attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 2), "01MSG1").await;
        set_held(&db, &first_held).await;
        let second = attached(&db, blob(CHANNEL, USER_B, DEVICE_2, 4), "01MSG2").await;
        let third = attached(&db, blob(OTHER_CHANNEL, USER_A, DEVICE_1, 8), "01MSG3").await;
        let third_too = attached(&db, blob(OTHER_CHANNEL, USER_A, DEVICE_1, 16), "01MSG3").await;
        let unlisted = attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 32), "01MSG4").await;
        let loose = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 64)).await;
        let before = db.fetch_protected_storage(CHANNEL).await.unwrap();
        let other_before = db.fetch_protected_storage(OTHER_CHANNEL).await.unwrap();

        // No ids, or only unknown ones: nothing moves
        for ids in [vec![], vec!["01UNKNOWN".to_string()]] {
            let moved = db
                .mark_protected_blobs_deleted_for_messages(
                    &ids,
                    ProtectedBlobDeletedReason::MessageGone,
                )
                .await
                .unwrap();
            assert_eq!(moved, 0, "{ids:?}");
            assert_eq!(db.fetch_protected_storage(CHANNEL).await.unwrap(), before);
        }

        // Several messages, a repeat and unknown ids among them, over
        // two pages and two channels
        let ids: Vec<String> = ["01UNKNOWN", "01MSG1", "01MSG2", "01MSG3", "01MSG1", "01NONE"]
            .iter()
            .map(|id| id.to_string())
            .collect();
        let mark = || {
            with_mark_page(
                3,
                db.mark_protected_blobs_deleted_for_messages(
                    &ids,
                    ProtectedBlobDeletedReason::MessageGone,
                ),
            )
        };
        assert_eq!(mark().await.unwrap(), 4);
        for (channel_id, id) in [
            (CHANNEL, &first),
            (CHANNEL, &second),
            (OTHER_CHANNEL, &third),
            (OTHER_CHANNEL, &third_too),
        ] {
            let row = state_of(&db, channel_id, id).await;
            assert_eq!(row.state, ProtectedBlobState::Deleted);
            assert_eq!(
                row.deleted_reason,
                Some(ProtectedBlobDeletedReason::MessageGone)
            );
        }
        for (id, state) in [
            (&first_held, ProtectedBlobState::Attached),
            (&unlisted, ProtectedBlobState::Attached),
            (&loose, ProtectedBlobState::Uploaded),
        ] {
            let row = state_of(&db, CHANNEL, id).await;
            assert_eq!(row.state, state);
            assert_eq!(row.deleted_reason, None);
        }
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (2 + 32 + 64, 0));
        assert!(storage.version > before.version);
        let other = db.fetch_protected_storage(OTHER_CHANNEL).await.unwrap();
        assert_eq!((other.used, other.reserved), (0, 0));
        assert!(other.version > other_before.version);

        // Again: nothing, not even the versions
        assert_eq!(mark().await.unwrap(), 0);
        assert_eq!(db.fetch_protected_storage(CHANNEL).await.unwrap(), storage);
        assert_eq!(
            db.fetch_protected_storage(OTHER_CHANNEL).await.unwrap(),
            other
        );
    });
}

/// What is reported of a driver error names the index, never the key
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn a_reported_driver_error_carries_no_key_values() {
    database_test!(|db| async move {
        if let Database::MongoDb(mongo) = &db {
            let col = mongo.col::<bson::Document>("protected_channel_blobs");
            let row = doc! { "_id": "SECRETKEY", "path": "SECRETPATH" };
            col.insert_one(row.clone()).await.unwrap();
            let error = col.insert_one(row).await.unwrap_err();
            let summary = super::ops::mongodb::error_summary(&error);
            assert!(summary.contains("11000"), "{summary}");
            assert!(summary.contains("_id_"), "{summary}");
            assert!(!summary.contains("SECRET"), "{summary}");
        }
    });
}

#[tokio::test]
async fn single_delete_releases_its_bytes_once() {
    database_test!(|db| async move {
        let pending = blob(CHANNEL, USER_A, DEVICE_1, 7);
        db.insert_protected_blob_reserved(&pending, LOTS, 100)
            .await
            .unwrap();
        let stored = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 300)).await;
        let attached = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 50)).await;
        db.claim_protected_blobs(
            CHANNEL,
            USER_A,
            DEVICE_1,
            "01MESSAGE1",
            &[attached.clone()],
        )
        .await
        .unwrap();
        let held = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 2_000)).await;
        set_held(&db, &held).await;
        let start = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((start.used, start.reserved), (2_350, 7));

        // Reserved -> Deleted releases `reserved`
        db.mark_protected_blob_deleted(&pending.id, ProtectedBlobDeletedReason::Aborted)
            .await
            .unwrap();
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!(
            (storage.used, storage.reserved, storage.version),
            (2_350, 0, start.version + 1)
        );
        let row = state_of(&db, CHANNEL, &pending.id).await;
        assert_eq!(row.state, ProtectedBlobState::Deleted);
        assert_eq!(row.deleted_reason, Some(ProtectedBlobDeletedReason::Aborted));

        // Uploaded -> Deleted releases `used`
        db.mark_protected_blob_deleted(&stored, ProtectedBlobDeletedReason::Orphan)
            .await
            .unwrap();
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!(
            (storage.used, storage.reserved, storage.version),
            (2_050, 0, start.version + 2)
        );
        let row = state_of(&db, CHANNEL, &stored).await;
        assert_eq!(row.state, ProtectedBlobState::Deleted);
        assert_eq!(row.deleted_reason, Some(ProtectedBlobDeletedReason::Orphan));

        // Twice: a no-op, the first reason kept
        db.mark_protected_blob_deleted(&stored, ProtectedBlobDeletedReason::Aborted)
            .await
            .unwrap();
        db.mark_protected_blob_deleted(&pending.id, ProtectedBlobDeletedReason::Orphan)
            .await
            .unwrap();
        assert_eq!(db.fetch_protected_storage(CHANNEL).await.unwrap(), storage);
        assert_eq!(
            state_of(&db, CHANNEL, &stored).await.deleted_reason,
            Some(ProtectedBlobDeletedReason::Orphan)
        );

        // Attached and held are refused and nothing changes
        for id in [&attached, &held] {
            let error = db
                .mark_protected_blob_deleted(id, ProtectedBlobDeletedReason::Orphan)
                .await
                .unwrap_err();
            assert!(is_blob_invalid(&error), "{error:?}");
            let row = state_of(&db, CHANNEL, id).await;
            assert_ne!(row.state, ProtectedBlobState::Deleted);
            assert_eq!(row.deleted_reason, None);
        }
        assert_eq!(db.fetch_protected_storage(CHANNEL).await.unwrap(), storage);

        // Unknown id
        let error = db
            .mark_protected_blob_deleted("01UNKNOWN", ProtectedBlobDeletedReason::Orphan)
            .await
            .unwrap_err();
        assert!(matches!(error.error_type, ErrorType::NotFound));
    });
}

#[tokio::test]
async fn sweep_and_reconciler_listings_skip_held_rows() {
    database_test!(|db| async move {
        // Stale arm: Reserved / Uploaded last changed before the cutoff
        let old_reserved = blob_at(CHANNEL, USER_A, DEVICE_1, 1, ago(3 * 3600));
        let older_reserved = blob_at(CHANNEL, USER_A, DEVICE_1, 1, ago(4 * 3600));
        let held_reserved = blob_at(CHANNEL, USER_A, DEVICE_1, 1, ago(5 * 3600));
        let fresh_reserved = blob(CHANNEL, USER_A, DEVICE_1, 1);
        for row in [&old_reserved, &older_reserved, &held_reserved, &fresh_reserved] {
            db.insert_protected_blob_reserved(row, LOTS, 100)
                .await
                .unwrap();
        }
        set_held(&db, &held_reserved.id).await;

        let stale = db
            .fetch_stale_protected_blobs(ago(3600), None, 10)
            .await
            .unwrap();
        let ids: Vec<&str> = stale.iter().map(|row| row.id.as_str()).collect();
        assert_eq!(ids, vec![older_reserved.id.as_str(), old_reserved.id.as_str()]);
        let stale = db
            .fetch_stale_protected_blobs(ago(3600), None, 1)
            .await
            .unwrap();
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].id, older_reserved.id);
        assert!(db
            .fetch_stale_protected_blobs(ago(3600), None, 0)
            .await
            .unwrap()
            .is_empty());

        // Anti-join arm: Attached, by id, after the cursor, before the cutoff
        let mut attached = Vec::new();
        for _ in 0..3 {
            attached.push(uploaded(&db, blob(CHANNEL, USER_B, DEVICE_1, 1)).await);
        }
        let held_attached = uploaded(&db, blob(CHANNEL, USER_B, DEVICE_1, 1)).await;
        let mut all = attached.clone();
        all.push(held_attached.clone());
        db.claim_protected_blobs(CHANNEL, USER_B, DEVICE_1, "01MESSAGE1", &all)
            .await
            .unwrap();
        set_held(&db, &held_attached).await;
        attached.sort();

        assert!(db
            .fetch_attached_protected_blobs_page(None, ago(3600), 10)
            .await
            .unwrap()
            .is_empty());
        let first = db
            .fetch_attached_protected_blobs_page(None, later(60), 2)
            .await
            .unwrap();
        let first: Vec<String> = first.into_iter().map(|row| row.id).collect();
        assert_eq!(first, attached[..2].to_vec());
        let second = db
            .fetch_attached_protected_blobs_page(Some(first[1].clone()), later(60), 2)
            .await
            .unwrap();
        let second: Vec<String> = second.into_iter().map(|row| row.id).collect();
        assert_eq!(second, attached[2..].to_vec());

        // Sweep: unheld Deleted rows only
        db.mark_protected_blobs_deleted_for_channel(
            CHANNEL,
            ProtectedBlobDeletedReason::ChannelDeleted,
        )
        .await
        .unwrap();
        let held_deleted = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_2, 1)).await;
        db.mark_protected_blob_deleted(
            &held_deleted,
            ProtectedBlobDeletedReason::Orphan,
        )
        .await
        .unwrap();
        set_held(&db, &held_deleted).await;

        let sweep = db.fetch_protected_blobs_to_sweep(None, 100).await.unwrap();
        let mut swept: Vec<String> = sweep.iter().map(|row| row.id.clone()).collect();
        swept.sort();
        let mut expected = vec![
            old_reserved.id.clone(),
            older_reserved.id.clone(),
            fresh_reserved.id.clone(),
        ];
        expected.extend(attached.iter().cloned());
        expected.sort();
        assert_eq!(swept, expected);
        assert!(sweep
            .windows(2)
            .all(|pair| pair[0].updated_at <= pair[1].updated_at));
        assert_eq!(
            db.fetch_protected_blobs_to_sweep(None, 2)
                .await
                .unwrap()
                .len(),
            2
        );

        // Row delete: only an unheld Deleted row; repeatable
        db.delete_protected_blob_row(&held_deleted).await.unwrap();
        assert!(db.fetch_protected_blob(CHANNEL, &held_deleted).await.is_ok());
        db.delete_protected_blob_row(&held_attached).await.unwrap();
        assert!(db.fetch_protected_blob(CHANNEL, &held_attached).await.is_ok());
        db.delete_protected_blob_row(&held_reserved.id).await.unwrap();
        assert!(db.fetch_protected_blob(CHANNEL, &held_reserved.id).await.is_ok());
        for row in &sweep {
            db.delete_protected_blob_row(&row.id).await.unwrap();
            db.delete_protected_blob_row(&row.id).await.unwrap();
            assert!(db.fetch_protected_blob(CHANNEL, &row.id).await.is_err());
        }
        assert!(db
            .fetch_protected_blobs_to_sweep(None, 100)
            .await
            .unwrap()
            .is_empty());
    });
}

/// The reconciler's reason is stored by name, reads back, releases the bytes
/// like any other mark, and its row is listed for the sweep
#[tokio::test]
async fn a_reconciled_mark_round_trips_and_is_listed_for_the_sweep() {
    database_test!(|db| async move {
        let gone = attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 7), "01MESSAGE1").await;
        let kept = attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 5), "01MESSAGE2").await;

        let moved = db
            .mark_protected_blobs_deleted_for_messages(
                &["01MESSAGE1".to_string()],
                ProtectedBlobDeletedReason::Reconciled,
            )
            .await
            .unwrap();
        assert_eq!(moved, 1);

        let row = state_of(&db, CHANNEL, &gone).await;
        assert_eq!(row.state, ProtectedBlobState::Deleted);
        assert_eq!(
            row.deleted_reason,
            Some(ProtectedBlobDeletedReason::Reconciled)
        );
        assert_eq!(state_of(&db, CHANNEL, &kept).await.deleted_reason, None);
        assert_eq!(db.fetch_protected_storage(CHANNEL).await.unwrap().used, 5);

        let value = serde_json::to_value(&row).unwrap();
        assert_eq!(value["deleted_reason"], "Reconciled");
        let read: ProtectedChannelBlob = serde_json::from_value(value).unwrap();
        assert_eq!(read.deleted_reason, row.deleted_reason);

        #[cfg(feature = "mongodb")]
        if let Database::MongoDb(mongo) = &db {
            let stored = mongo
                .col::<bson::Document>("protected_channel_blobs")
                .find_one(doc! { "_id": &gone })
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.get_str("state").unwrap(), "Deleted");
            assert_eq!(stored.get_str("deleted_reason").unwrap(), "Reconciled");
        }

        let sweep = db.fetch_protected_blobs_to_sweep(None, 10).await.unwrap();
        assert_eq!(sweep, vec![row]);
    });
}

/// Whole milliseconds after an arbitrary point in the past
fn at_ms(ms: i64) -> Timestamp {
    Timestamp::UNIX_EPOCH
        .checked_add(Duration::milliseconds(1_700_000_000_000 + ms))
        .unwrap()
}

/// `at_ms`, and `us` more microseconds (below what is stored if `< 1000`)
fn at_us(ms: i64, us: i64) -> Timestamp {
    at_ms(ms).checked_add(Duration::microseconds(us)).unwrap()
}

/// A row of `CHANNEL` in any state, under the `n`th id
fn row_at(n: usize, state: ProtectedBlobState, at: Timestamp) -> ProtectedChannelBlob {
    let mut row = blob_at(CHANNEL, USER_A, DEVICE_1, 1, at);
    row.id = format!("01BLOB{n:020}");
    row.path = ProtectedChannelBlob::object_path(CHANNEL, &row.id);
    if state == ProtectedBlobState::Attached {
        row.message_id = Some("01MESSAGE1".to_string());
    }
    row.state = state;
    row
}

/// `row_at`, under a legal hold
fn held_row_at(n: usize, state: ProtectedBlobState, at: Timestamp) -> ProtectedChannelBlob {
    ProtectedChannelBlob {
        held: true,
        ..row_at(n, state, at)
    }
}

/// Write `row` as it is, over the stored one if there is one
async fn put_row(db: &Database, row: &ProtectedChannelBlob) {
    match db {
        Database::Reference(reference) => {
            reference
                .protected_channel_blobs
                .lock()
                .await
                .insert(row.id.clone(), row.clone());
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            mongo
                .col::<ProtectedChannelBlob>("protected_channel_blobs")
                .replace_one(doc! { "_id": &row.id }, row)
                .upsert(true)
                .await
                .unwrap();
        }
    }
}

/// The ids of `rows` in the order the listings promise
fn listing_order(rows: &[ProtectedChannelBlob]) -> Vec<String> {
    let mut order: Vec<(i64, String)> = rows
        .iter()
        .map(|row| (millis(&row.updated_at), row.id.clone()))
        .collect();
    order.sort();
    order.into_iter().map(|(_, id)| id).collect()
}

/// Every id of a listing in `(updated_at, _id)` order, read `limit` rows at
/// a time until a short page, after which nothing may be left. A row listed
/// twice fails at once, so a cursor that does not move fails instead of
/// spinning.
async fn walk<F, Fut>(limit: i64, page: F) -> Vec<String>
where
    F: Fn(Option<(Timestamp, String)>) -> Fut,
    Fut: Future<Output = Vec<ProtectedChannelBlob>>,
{
    let mut seen: Vec<String> = Vec::new();
    let mut after = None;
    loop {
        let rows = page(after).await;
        assert!(rows.len() as i64 <= limit);
        let Some(last) = rows.last() else {
            return seen;
        };
        after = Some((last.updated_at, last.id.clone()));
        let short = (rows.len() as i64) < limit;
        for row in rows {
            assert!(!seen.contains(&row.id), "{} listed twice", row.id);
            seen.push(row.id);
        }
        if short {
            assert!(page(after).await.is_empty(), "a short page is not the end");
            return seen;
        }
    }
}

#[tokio::test]
async fn sweep_cursor_walks_every_row_once() {
    database_test!(|db| async move {
        let db = &db;
        // 24 rows of one stored `updated_at` (their microseconds run against
        // their ids, and are not stored), and some on both sides of it.
        // Written from the last id to the first.
        let mut rows = Vec::new();
        for n in (10..34).rev() {
            let us = 990 - 10 * n as i64;
            rows.push(row_at(n, ProtectedBlobState::Deleted, at_us(1_000, us)));
        }
        for n in (40..43).rev() {
            rows.push(row_at(n, ProtectedBlobState::Deleted, at_ms(999)));
        }
        for n in (1..4).rev() {
            rows.push(row_at(n, ProtectedBlobState::Deleted, at_ms(1_001)));
        }
        for row in &rows {
            put_row(db, row).await;
        }
        // Never listed: held, or in another state
        for row in [
            held_row_at(50, ProtectedBlobState::Deleted, at_ms(999)),
            held_row_at(5, ProtectedBlobState::Deleted, at_ms(1_000)),
            held_row_at(51, ProtectedBlobState::Deleted, at_ms(1_001)),
            row_at(6, ProtectedBlobState::Reserved, at_ms(1_000)),
            row_at(52, ProtectedBlobState::Uploaded, at_ms(1_000)),
            row_at(53, ProtectedBlobState::Attached, at_ms(1_000)),
        ] {
            put_row(db, &row).await;
        }

        let expected = listing_order(&rows);
        for limit in [1, 2, 5, 7, 24, 30, 100] {
            let seen = walk(limit, |after| async move {
                db.fetch_protected_blobs_to_sweep(after, limit)
                    .await
                    .unwrap()
            })
            .await;
            assert_eq!(seen, expected, "limit {limit}");
        }

        // A cursor between two rows, at a place no row has
        let after = Some((at_us(1_000, 999), "01BLOB".to_string()));
        let page = db.fetch_protected_blobs_to_sweep(after, 2).await.unwrap();
        let ids: Vec<&str> = page.iter().map(|row| row.id.as_str()).collect();
        assert_eq!(ids, vec![expected[3].as_str(), expected[4].as_str()]);
    });
}

#[tokio::test]
async fn stale_cursor_walks_every_row_once() {
    database_test!(|db| async move {
        let db = &db;
        let mut rows = Vec::new();
        for n in (10..34).rev() {
            let state = if n % 2 == 0 {
                ProtectedBlobState::Reserved
            } else {
                ProtectedBlobState::Uploaded
            };
            let us = 990 - 10 * n as i64;
            rows.push(row_at(n, state, at_us(1_000, us)));
        }
        for n in (40..43).rev() {
            rows.push(row_at(n, ProtectedBlobState::Uploaded, at_ms(999)));
        }
        for n in (1..4).rev() {
            rows.push(row_at(n, ProtectedBlobState::Reserved, at_ms(1_001)));
        }
        for row in &rows {
            put_row(db, row).await;
        }
        // Never listed: held, in another state, or not before the cutoff (the
        // last two are inside its millisecond)
        for row in [
            held_row_at(50, ProtectedBlobState::Reserved, at_ms(999)),
            held_row_at(5, ProtectedBlobState::Uploaded, at_ms(1_000)),
            row_at(52, ProtectedBlobState::Attached, at_ms(1_000)),
            row_at(53, ProtectedBlobState::Deleted, at_ms(1_000)),
            row_at(54, ProtectedBlobState::Reserved, at_ms(3_000)),
            row_at(55, ProtectedBlobState::Reserved, at_ms(2_000)),
            row_at(56, ProtectedBlobState::Uploaded, at_us(2_000, 100)),
        ] {
            put_row(db, &row).await;
        }

        let cutoff = at_us(2_000, 500);
        let expected = listing_order(&rows);
        for limit in [1, 2, 5, 7, 24, 30, 100] {
            let seen = walk(limit, |after| async move {
                db.fetch_stale_protected_blobs(cutoff, after, limit)
                    .await
                    .unwrap()
            })
            .await;
            assert_eq!(seen, expected, "limit {limit}");
        }

        // The anti-join page cuts off at the same precision
        put_row(
            db,
            &row_at(57, ProtectedBlobState::Attached, at_us(2_000, 100)),
        )
        .await;
        let page = db
            .fetch_attached_protected_blobs_page(None, cutoff, 10)
            .await
            .unwrap();
        let ids: Vec<String> = page.into_iter().map(|row| row.id).collect();
        assert_eq!(ids, vec![format!("01BLOB{:020}", 52)]);
    });
}

#[tokio::test]
async fn listings_of_no_rows_are_empty() {
    database_test!(|db| async move {
        for n in 1..4_usize {
            let at = at_ms(n as i64);
            put_row(&db, &row_at(n, ProtectedBlobState::Deleted, at)).await;
            put_row(&db, &row_at(10 + n, ProtectedBlobState::Reserved, at)).await;
        }
        reserved(&db, blob(OTHER_CHANNEL, USER_A, DEVICE_1, 1)).await;

        for limit in [0, -1, i64::MIN] {
            for after in [None, Some((at_ms(1), "01BLOB".to_string()))] {
                assert!(db
                    .fetch_protected_blobs_to_sweep(after.clone(), limit)
                    .await
                    .unwrap()
                    .is_empty());
                assert!(db
                    .fetch_stale_protected_blobs(at_ms(1_000), after, limit)
                    .await
                    .unwrap()
                    .is_empty());
            }
            for after_id in [None, Some("0".to_string())] {
                assert!(db
                    .fetch_protected_storage_channels_page(after_id, limit)
                    .await
                    .unwrap()
                    .is_empty());
            }
        }

        // Past the last row
        let after = Some((at_ms(3), format!("01BLOB{:020}", 13)));
        assert!(db
            .fetch_protected_blobs_to_sweep(after.clone(), 10)
            .await
            .unwrap()
            .is_empty());
        assert!(db
            .fetch_stale_protected_blobs(at_ms(1_000), after, 10)
            .await
            .unwrap()
            .is_empty());
    });
}

/// Rows that go or move while a walk runs neither end it early nor keep it
/// going, and cost no other row its turn
#[tokio::test]
async fn rows_that_change_mid_walk_do_not_break_the_cursor() {
    database_test!(|db| async move {
        // The sweep: each page's rows are deleted, the cursor's own among
        // them, except the second row, which moves behind the others
        let ids: Vec<String> = (1..12).map(|n| format!("01BLOB{n:020}")).collect();
        for n in 1..12 {
            put_row(&db, &row_at(n, ProtectedBlobState::Deleted, at_ms(1_000))).await;
        }
        let mut seen: Vec<String> = Vec::new();
        let mut after = None;
        let mut pages = 0;
        loop {
            pages += 1;
            assert!(pages < 20, "the walk does not end: {seen:?}");
            let page = db.fetch_protected_blobs_to_sweep(after, 3).await.unwrap();
            let Some(last) = page.last() else {
                break;
            };
            after = Some((last.updated_at, last.id.clone()));
            for row in page {
                if row.id != ids[1] {
                    db.delete_protected_blob_row(&row.id).await.unwrap();
                } else if !seen.contains(&row.id) {
                    put_row(&db, &row_at(2, ProtectedBlobState::Deleted, at_ms(5_000))).await;
                }
                seen.push(row.id);
            }
        }
        let mut expected = ids.clone();
        // Once before it moved and once where it moved to
        expected.push(ids[1].clone());
        assert_eq!(seen, expected);

        // The stale walk: a row not reached yet moves back in the order (still
        // before the cutoff), one leaves it, and one already listed leaves too
        for n in 1..12 {
            put_row(&db, &row_at(n, ProtectedBlobState::Reserved, at_ms(1_000))).await;
        }
        let cutoff = at_ms(2_000);
        let first = db
            .fetch_stale_protected_blobs(cutoff, None, 3)
            .await
            .unwrap();
        let first_ids: Vec<String> = first.iter().map(|row| row.id.clone()).collect();
        assert_eq!(first_ids, ids[..3].to_vec());
        put_row(&db, &row_at(3, ProtectedBlobState::Uploaded, at_ms(9_000))).await;
        put_row(&db, &row_at(5, ProtectedBlobState::Uploaded, at_ms(1_500))).await;
        put_row(&db, &row_at(7, ProtectedBlobState::Uploaded, at_ms(9_000))).await;

        let mut seen = first_ids;
        let mut after = Some((first[2].updated_at, first[2].id.clone()));
        let mut pages = 0;
        loop {
            pages += 1;
            assert!(pages < 20, "the walk does not end: {seen:?}");
            let page = db
                .fetch_stale_protected_blobs(cutoff, after, 3)
                .await
                .unwrap();
            let Some(last) = page.last() else {
                break;
            };
            after = Some((last.updated_at, last.id.clone()));
            seen.extend(page.into_iter().map(|row| row.id));
        }
        let mut expected = ids.clone();
        // The seventh left; the fifth is last, where it moved to
        expected.remove(6);
        let moved = expected.remove(4);
        expected.push(moved);
        assert_eq!(seen, expected);
    });
}

#[tokio::test]
async fn storage_channels_page_walks_every_channel_once() {
    database_test!(|db| async move {
        assert!(db
            .fetch_protected_storage_channels_page(None, 10)
            .await
            .unwrap()
            .is_empty());

        let channel = |n: usize| format!("01CHANNEL{n:017}");
        for n in [5, 2, 7, 1, 6, 3, 4] {
            reserved(&db, blob(&channel(n), USER_A, DEVICE_1, 1)).await;
        }
        // A channel whose bytes are all released keeps its document; a
        // channel with rows and no document is not listed
        db.mark_protected_blobs_deleted_for_channel(
            &channel(3),
            ProtectedBlobDeletedReason::ChannelDeleted,
        )
        .await
        .unwrap();
        corrupt_storage(&db, &channel(4), None).await;

        let expected: Vec<String> = [1, 2, 3, 5, 6, 7].into_iter().map(channel).collect();
        for limit in [1, 2, 5, 6, 100] {
            let mut seen: Vec<String> = Vec::new();
            let mut after_id = None;
            loop {
                let page = db
                    .fetch_protected_storage_channels_page(after_id, limit)
                    .await
                    .unwrap();
                assert!(page.len() as i64 <= limit);
                let Some(last) = page.last() else {
                    break;
                };
                after_id = Some(last.clone());
                for id in page {
                    assert!(!seen.contains(&id), "{id} listed twice");
                    seen.push(id);
                }
            }
            assert_eq!(seen, expected, "limit {limit}");
        }

        // A cursor no channel has
        assert_eq!(
            db.fetch_protected_storage_channels_page(Some(channel(4)), 1)
                .await
                .unwrap(),
            vec![channel(5)]
        );
    });
}

/// The owner's list counts sent files only (B5-FR, owner: "Yes, sent files
/// only"): `Attached` rows, held ones included; never `Reserved`, `Uploaded`
/// or `Deleted`, and never another channel. The share check of a
/// reservation still counts every live row: it refuses by what it counted,
/// which is more than the list shows wherever an upload is under way.
#[tokio::test]
async fn storage_by_uploader_counts_sent_files_only() {
    database_test!(|db| async move {
        const USER_C: &str = "01USERC0000000000000000000";
        const USER_D: &str = "01USERD0000000000000000000";
        let db = &db;
        assert_eq!(
            db.fetch_protected_storage_by_uploader(CHANNEL, 100)
                .await
                .unwrap(),
            (vec![], 0)
        );

        // USER_A: sent 35, one upload under way of 100
        attached(db, blob(CHANNEL, USER_A, DEVICE_1, 35), "message-a1").await;
        reserved(db, blob(CHANNEL, USER_A, DEVICE_1, 100)).await;
        // USER_B: sent 30 and 5 held, uploads under way of 10 and 20
        reserved(db, blob(CHANNEL, USER_B, DEVICE_1, 10)).await;
        uploaded(db, blob(CHANNEL, USER_B, DEVICE_2, 20)).await;
        attached(db, blob(CHANNEL, USER_B, DEVICE_1, 30), "message-b1").await;
        let held = attached(db, blob(CHANNEL, USER_B, DEVICE_1, 5), "message-b2").await;
        set_held(db, &held).await;
        // USER_C: sent 36
        attached(db, blob(CHANNEL, USER_C, DEVICE_1, 36), "message-c1").await;
        // USER_D: nothing sent, uploads under way only
        reserved(db, blob(CHANNEL, USER_D, DEVICE_1, 7)).await;
        uploaded(db, blob(CHANNEL, USER_D, DEVICE_1, 8)).await;
        // Deleted, whatever they were before
        attached(db, blob(CHANNEL, USER_A, DEVICE_1, 500), "message-gone").await;
        db.mark_protected_blobs_deleted_for_messages(
            &["message-gone".to_string()],
            ProtectedBlobDeletedReason::MessageGone,
        )
        .await
        .unwrap();
        let orphans = [
            reserved(db, blob(CHANNEL, USER_A, DEVICE_1, 500)).await,
            uploaded(db, blob(CHANNEL, USER_A, DEVICE_1, 500)).await,
        ];
        for id in &orphans {
            db.mark_protected_blob_deleted(id, ProtectedBlobDeletedReason::Orphan)
                .await
                .unwrap();
        }
        // Another channel
        attached(db, blob(OTHER_CHANNEL, USER_A, DEVICE_1, 1_000), "message-o1").await;
        reserved(db, blob(OTHER_CHANNEL, USER_A, DEVICE_1, 2_000)).await;

        // The storage counters are not what is read
        corrupt_storage(db, CHANNEL, Some(9_999)).await;
        assert_eq!(
            db.fetch_protected_storage_by_uploader(CHANNEL, 100)
                .await
                .unwrap(),
            (
                vec![
                    (USER_C.to_string(), 36),
                    (USER_A.to_string(), 35),
                    (USER_B.to_string(), 35),
                ],
                0
            )
        );

        // One percent of LOTS is 10,000: the share refusal names what it
        // counted, the uploads under way included
        for (user_id, live) in [(USER_A, 135), (USER_B, 65), (USER_C, 36), (USER_D, 15)] {
            let error = db
                .insert_protected_blob_reserved(
                    &blob(CHANNEL, user_id, DEVICE_1, 10_000),
                    LOTS,
                    1,
                )
                .await
                .unwrap_err();
            assert!(is_share_full(&error, live, 10_000), "{user_id}: {error:?}");
        }

        assert_eq!(
            db.fetch_protected_storage_by_uploader(OTHER_CHANNEL, 100)
                .await
                .unwrap(),
            (vec![(USER_A.to_string(), 1_000)], 0)
        );
        for limit in [0, -1] {
            assert_eq!(
                db.fetch_protected_storage_by_uploader(CHANNEL, limit)
                    .await
                    .unwrap(),
                (vec![], 0)
            );
        }
    });
}

/// The largest `limit` uploaders, ties by ascending id
#[tokio::test]
async fn storage_by_uploader_is_cut_at_the_limit() {
    database_test!(|db| async move {
        let user = |n: usize| format!("01UPLOADER{n:016}");
        // 100 to 104 hold two bytes, the rest one; sent out of order
        for n in (0..105_usize).map(|n| (n * 2) % 105) {
            let size = if n >= 100 { 2 } else { 1 };
            let message_id = format!("message-{n}");
            attached(&db, blob(CHANNEL, &user(n), DEVICE_1, size), &message_id).await;
        }

        let all: Vec<(String, i64)> = (100..105_usize)
            .map(|n| (user(n), 2))
            .chain((0..100_usize).map(|n| (user(n), 1)))
            .collect();
        for limit in [1_usize, 5, 6, 100, 105, 1_000] {
            let expected: Vec<(String, i64)> = all.iter().take(limit).cloned().collect();
            assert_eq!(
                db.fetch_protected_storage_by_uploader(CHANNEL, limit as i64)
                    .await
                    .unwrap(),
                (expected, 0),
                "limit {limit}"
            );
        }
    });
}

/// A sent row that cannot be true is never served and never fails the list:
/// it is left out and counted. So is an uploader whose total reaches 2^53,
/// where the client could no longer read it exactly; one byte below is
/// served.
#[tokio::test]
async fn storage_by_uploader_skips_and_counts_corrupt_rows() {
    use super::ops::SERVABLE_TOTAL;

    database_test!(|db| async move {
        const USER_C: &str = "01USERC0000000000000000000";
        const USER_D: &str = "01USERD0000000000000000000";
        const USER_E: &str = "01USERE0000000000000000000";
        let db = &db;
        assert_eq!(SERVABLE_TOTAL, 9_007_199_254_740_992);
        // An `Attached` row written as given, its counters untouched
        let sent_raw = |user_id: &str, size: i64| {
            let mut row = blob(CHANNEL, user_id, DEVICE_1, 1);
            row.size = size;
            row.state = ProtectedBlobState::Attached;
            row.message_id = Some(format!("message-{}", row.id));
            row
        };

        // The real sends first: the share check of a reservation would
        // refuse them once the raw rows below are there
        attached(db, blob(CHANNEL, USER_A, DEVICE_1, 10), "message-a1").await;
        attached(db, blob(CHANNEL, USER_C, DEVICE_1, 1), "message-c1").await;
        // USER_A: 10 sent, and a row of a negative size beside it
        put_row(db, &sent_raw(USER_A, -5)).await;
        // USER_B: one byte under the cap, served
        put_row(db, &sent_raw(USER_B, SERVABLE_TOTAL - 1)).await;
        // USER_C: exactly the cap, with the byte sent above
        put_row(db, &sent_raw(USER_C, SERVABLE_TOTAL - 1)).await;
        // USER_D: past what an i64 holds
        put_row(db, &sent_raw(USER_D, i64::MAX)).await;
        put_row(db, &sent_raw(USER_D, i64::MAX)).await;
        // USER_E: nothing countable at all
        put_row(db, &sent_raw(USER_E, -1)).await;

        assert_eq!(
            db.fetch_protected_storage_by_uploader(CHANNEL, 100)
                .await
                .unwrap(),
            (
                vec![
                    (USER_B.to_string(), SERVABLE_TOTAL - 1),
                    (USER_A.to_string(), 10),
                ],
                // A's and E's rows, C's and D's totals
                4
            )
        );
        // The skips are counted whatever the cut
        assert_eq!(
            db.fetch_protected_storage_by_uploader(CHANNEL, 1)
                .await
                .unwrap(),
            (vec![(USER_B.to_string(), SERVABLE_TOTAL - 1)], 4)
        );
    });
}

/// The one place both drivers' lists are made: what is left out, what is
/// counted, the order and the cut
#[test]
fn uploader_list_leaves_out_and_counts() {
    use super::ops::{uploader_list, UploaderSum, SERVABLE_TOTAL};

    let sum = |user_id: Option<&str>, total: i64, counted: u64, skipped: u64| UploaderSum {
        user_id: user_id.map(str::to_string),
        total,
        counted,
        skipped,
    };
    let sums = || {
        vec![
            sum(Some("b"), 5, 1, 0),
            sum(Some("a"), 5, 2, 1),
            sum(Some("c"), 7, 1, 0),
            sum(Some("big"), SERVABLE_TOTAL, 1, 0),
            sum(Some("max"), SERVABLE_TOTAL - 1, 1, 0),
            sum(Some("negative"), -1, 1, 0),
            sum(Some("bad rows only"), 0, 0, 2),
            sum(None, 0, 0, 3),
        ]
    };
    let all = vec![
        ("max".to_string(), SERVABLE_TOTAL - 1),
        ("c".to_string(), 7),
        ("a".to_string(), 5),
        ("b".to_string(), 5),
    ];
    // 1 + 2 + 3 rows, the totals of "big" and "negative"
    assert_eq!(uploader_list(sums(), 100), (all.clone(), 8));
    assert_eq!(uploader_list(sums(), 2), (all[..2].to_vec(), 8));
    assert_eq!(uploader_list(sums(), 0), (vec![], 8));
    assert_eq!(uploader_list(sums(), -1), (vec![], 8));
    assert_eq!(uploader_list(vec![], 100), (vec![], 0));
    // A zero total from rows that counted is listed
    assert_eq!(
        uploader_list(vec![sum(Some("z"), 0, 1, 0)], 100),
        (vec![("z".to_string(), 0)], 0)
    );
}

/// Every scan of an explained `winningPlan`: `COLLSCAN`, or
/// `<stage>:<index name>` for an index scan
#[cfg(feature = "mongodb")]
pub(super) fn winning_scans(value: &bson::Bson, winning: bool, out: &mut Vec<String>) {
    match value {
        bson::Bson::Document(document) => {
            if let (true, Ok(stage)) = (winning, document.get_str("stage")) {
                if stage.ends_with("SCAN") {
                    match document.get_str("indexName") {
                        Ok(index) => out.push(format!("{stage}:{index}")),
                        Err(_) => out.push(stage.to_string()),
                    }
                }
            }
            for (key, value) in document {
                winning_scans(value, winning || key == "winningPlan", out);
            }
        }
        bson::Bson::Array(values) => {
            for value in values {
                winning_scans(value, winning, out);
            }
        }
        _ => {}
    }
}

/// Mongo: the read is served by an index that starts with the channel, and
/// never by a collection scan. Explained first, before any other assertion,
/// so a pipeline that lost its channel filter fails HERE. Then the rows the
/// server cannot count: a size that is no number and an uploader that is no
/// string add nothing and are counted.
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn storage_by_uploader_reads_the_channels_index() {
    use super::ops::mongodb::uploader_bytes_pipeline;

    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");
        let Database::MongoDb(mongo) = &db else {
            eprintln!("NOTE storage_by_uploader_reads_the_channels_index: Mongo only");
            return;
        };
        for n in 0..20_usize {
            let here = format!("message-here-{n}");
            let there = format!("message-there-{n}");
            attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 1), &here).await;
            let channel = format!("01CHANNEL{n:017}");
            attached(&db, blob(&channel, USER_B, DEVICE_1, 1), &there).await;
        }

        let explained = mongo
            .db()
            .run_command(doc! {
                "explain": {
                    "aggregate": "protected_channel_blobs",
                    "pipeline": uploader_bytes_pipeline(CHANNEL).unwrap(),
                    "cursor": {},
                },
                "verbosity": "queryPlanner",
            })
            .await
            .expect("explain");
        let mut scans = Vec::new();
        winning_scans(&bson::Bson::Document(explained.clone()), false, &mut scans);
        assert!(!scans.is_empty(), "no scan in the winning plan: {explained}");
        // A collection scan, or an index without the channel first (the
        // sweep's `state` index), is what a pipeline without the channel in
        // its `$match` gets
        assert!(
            scans
                .iter()
                .all(|scan| scan.starts_with("IXSCAN:protected_channel_blobs_channel_")),
            "no-COLLSCAN: the read must scan only an index that starts with the channel, \
             scanned {scans:?}"
        );

        let blobs = mongo.col::<bson::Document>("protected_channel_blobs");
        for (n, spoil) in [
            doc! { "$set": { "size": "ten" } },
            doc! { "$set": { "uploader_user_id": 5_i32 } },
        ]
        .into_iter()
        .enumerate()
        {
            let message_id = format!("message-spoiled-{n}");
            let id = attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 100), &message_id).await;
            let spoiled = blobs.update_one(doc! { "_id": &id }, spoil).await.unwrap();
            assert_eq!(spoiled.modified_count, 1);
        }
        assert_eq!(
            db.fetch_protected_storage_by_uploader(CHANNEL, 100)
                .await
                .unwrap(),
            (vec![(USER_A.to_string(), 20)], 2)
        );
    });
}

/// Mongo: the list's aggregate reaches the server with its time limit. Read
/// back from the database profiler, so it is the command as sent, not the
/// constant.
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn storage_by_uploader_sends_its_time_limit() {
    use super::ops::mongodb::BY_UPLOADER_MAX_TIME;

    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            eprintln!("NOTE storage_by_uploader_sends_its_time_limit: Mongo only");
            return;
        };
        let limit = BY_UPLOADER_MAX_TIME;
        assert!(
            limit > std::time::Duration::ZERO && limit <= std::time::Duration::from_secs(10),
            "{limit:?}"
        );
        attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 1), "message").await;

        mongo
            .db()
            .run_command(doc! { "profile": 2_i32 })
            .await
            .expect("profiler on");
        let read = db.fetch_protected_storage_by_uploader(CHANNEL, 100).await;
        mongo
            .db()
            .run_command(doc! { "profile": 0_i32 })
            .await
            .expect("profiler off");
        assert_eq!(read.unwrap(), (vec![(USER_A.to_string(), 1)], 0));

        let profiled = mongo
            .db()
            .collection::<bson::Document>("system.profile")
            .find_one(doc! { "command.aggregate": "protected_channel_blobs" })
            .await
            .expect("the profile")
            .expect("the list's aggregate in the profile");
        let sent = profiled
            .get_document("command")
            .ok()
            .and_then(|command| command.get("maxTimeMS"))
            .cloned();
        let expected = i64::try_from(limit.as_millis()).unwrap();
        let sent_ms = match sent {
            Some(bson::Bson::Int32(ms)) => Some(i64::from(ms)),
            Some(bson::Bson::Int64(ms)) => Some(ms),
            _ => None,
        };
        assert_eq!(sent_ms, Some(expected), "maxTimeMS as sent: {profiled}");
    });
}

/// Every document of `collection` as stored
#[cfg(feature = "mongodb")]
async fn stored_documents(mongo: &crate::MongoDb, collection: &str) -> Vec<bson::Document> {
    use futures::TryStreamExt;

    mongo
        .col::<bson::Document>(collection)
        .find(doc! {})
        .sort(doc! { "_id": 1_i32 })
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap()
}

/// Mongo: rows that cannot be decoded, alone or more of them than a page
/// holds, neither fail a listing nor hide a row behind them, and are left as
/// they are
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn undecodable_rows_are_read_past_and_left_alone() {
    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            eprintln!("NOTE undecodable_rows_are_read_past_and_left_alone: Mongo only");
            return;
        };
        let db = &db;

        // In each listing the good rows are 5, 6, 13, 14 and 15 of 18, all of
        // one `updated_at`; each bad one still matches the listing's filter
        let good = |n: usize| matches!(n, 5 | 6 | 13 | 14 | 15);
        let spoils = [
            doc! { "$set": { "size": "ten" } },
            doc! { "$unset": { "path": "" } },
            doc! { "$set": { "held": "yes" } },
            doc! { "$set": { "deleted_reason": "Unknown" } },
            doc! { "$set": { "server_id": 5_i32 } },
        ];
        let blobs = mongo.col::<bson::Document>("protected_channel_blobs");
        for (base, state) in [
            (100, ProtectedBlobState::Deleted),
            (200, ProtectedBlobState::Reserved),
            (300, ProtectedBlobState::Attached),
        ] {
            for n in 1..=18_usize {
                let row = row_at(base + n, state.clone(), at_ms(1_000));
                put_row(db, &row).await;
                if !good(n) {
                    let spoiled = blobs
                        .update_one(doc! { "_id": &row.id }, spoils[n % spoils.len()].clone())
                        .await
                        .unwrap();
                    assert_eq!(spoiled.modified_count, 1);
                }
            }
        }
        // An `updated_at` that decodes, to before all the others, but sorts
        // after them: a cursor from it would go back
        let row = row_at(150, ProtectedBlobState::Deleted, at_ms(1_000));
        put_row(db, &row).await;
        blobs
            .update_one(
                doc! { "_id": &row.id },
                doc! { "$set": { "updated_at": "2001-01-01T00:00:00.000Z" } },
            )
            .await
            .unwrap();
        // Storage documents whose id is no channel id, on both sides
        let storage = mongo.col::<bson::Document>("protected_channel_storage");
        for id in [
            bson::Bson::Int32(1),
            bson::Bson::Int32(2),
            bson::Bson::Int32(3),
            bson::Bson::Document(doc! { "a": 1_i32 }),
        ] {
            storage.insert_one(doc! { "_id": id }).await.unwrap();
        }
        let channels = ["01CHANNELA", "01CHANNELB", "01CHANNELC"];
        for channel in channels {
            storage.insert_one(doc! { "_id": channel }).await.unwrap();
        }
        let blobs_before = stored_documents(mongo, "protected_channel_blobs").await;
        let storage_before = stored_documents(mongo, "protected_channel_storage").await;
        assert_eq!(blobs_before.len(), 3 * 18 + 1);
        assert_eq!(storage_before.len(), 7);

        let expected = |base: usize| -> Vec<String> {
            (1..=18_usize)
                .filter(|n| good(*n))
                .map(|n| format!("01BLOB{:020}", base + n))
                .collect()
        };
        let cutoff = at_ms(2_000);
        for limit in [1, 2, 3, 4, 5, 6, 100] {
            let seen = walk(limit, |after| async move {
                db.fetch_protected_blobs_to_sweep(after, limit)
                    .await
                    .unwrap()
            })
            .await;
            assert_eq!(seen, expected(100), "sweep, limit {limit}");

            let seen = walk(limit, |after| async move {
                db.fetch_stale_protected_blobs(cutoff, after, limit)
                    .await
                    .unwrap()
            })
            .await;
            assert_eq!(seen, expected(200), "stale, limit {limit}");

            let seen = walk(limit, |after| async move {
                let after_id = after.map(|(_, id)| id);
                db.fetch_attached_protected_blobs_page(after_id, cutoff, limit)
                    .await
                    .unwrap()
            })
            .await;
            assert_eq!(seen, expected(300), "attached, limit {limit}");

            let mut seen: Vec<String> = Vec::new();
            loop {
                let page = db
                    .fetch_protected_storage_channels_page(seen.last().cloned(), limit)
                    .await
                    .unwrap();
                assert!(page.len() as i64 <= limit);
                let short = (page.len() as i64) < limit;
                seen.extend(page);
                assert!(seen.len() <= channels.len(), "{seen:?}");
                if short {
                    break;
                }
            }
            assert_eq!(seen, channels, "storage, limit {limit}");
        }

        assert_eq!(
            stored_documents(mongo, "protected_channel_blobs").await,
            blobs_before
        );
        assert_eq!(
            stored_documents(mongo, "protected_channel_storage").await,
            storage_before
        );
    });
}

/// Mongo explain: the sweep and stale listings, first page and later ones,
/// are served in order by `{ state, updated_at, _id }`, and the attached and
/// storage pages by `_id`: no collection scan and no blocking sort
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn listings_are_served_in_index_order() {
    use super::ops::mongodb::{listing_filter, update_sort};

    fn plan_names(value: &bson::Bson, out: &mut Vec<String>) {
        match value {
            bson::Bson::Document(document) => {
                for (key, value) in document {
                    if let (true, bson::Bson::String(name)) =
                        (key == "stage" || key == "indexName", value)
                    {
                        out.push(name.clone());
                    }
                    plan_names(value, out);
                }
            }
            bson::Bson::Array(values) => {
                for value in values {
                    plan_names(value, out);
                }
            }
            _ => {}
        }
    }
    async fn winning_plan(mongo: &crate::MongoDb, command: bson::Document) -> Vec<String> {
        let explained = mongo
            .db()
            .run_command(doc! { "explain": command, "verbosity": "queryPlanner" })
            .await
            .expect("explain");
        let mut out = Vec::new();
        plan_names(
            explained
                .get_document("queryPlanner")
                .expect("queryPlanner")
                .get("winningPlan")
                .expect("winningPlan"),
            &mut out,
        );
        out
    }

    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");
        let Database::MongoDb(mongo) = &db else {
            eprintln!("NOTE listings_are_served_in_index_order: Mongo only");
            return;
        };
        let mut rows = Vec::new();
        for n in 0..200_usize {
            let at = at_ms(n as i64 / 5);
            rows.push(row_at(n, ProtectedBlobState::Deleted, at));
            rows.push(row_at(1_000 + n, ProtectedBlobState::Reserved, at));
            rows.push(row_at(2_000 + n, ProtectedBlobState::Uploaded, at));
            rows.push(row_at(3_000 + n, ProtectedBlobState::Attached, at));
        }
        mongo
            .col::<ProtectedChannelBlob>("protected_channel_blobs")
            .insert_many(&rows)
            .await
            .unwrap();
        reserved(&db, blob(OTHER_CHANNEL, USER_A, DEVICE_1, 1)).await;

        let deleted = bson::Bson::String("Deleted".to_string());
        let stale = bson::Bson::Document(doc! { "$in": ["Reserved", "Uploaded"] });
        let cutoff = at_ms(30);
        let cursor = (at_ms(10), format!("01BLOB{:020}", 52));
        for (state, older_than, after) in [
            (&deleted, None, None),
            (&deleted, None, Some(&cursor)),
            (&stale, Some(&cutoff), None),
            (&stale, Some(&cutoff), Some(&cursor)),
        ] {
            let plan = winning_plan(
                mongo,
                doc! {
                    "find": "protected_channel_blobs",
                    "filter": listing_filter(state.clone(), older_than, after),
                    "sort": update_sort(),
                    "batchSize": 10_i32,
                },
            )
            .await;
            eprintln!("explain {state:?} {after:?}: {plan:?}");
            assert!(
                plan.iter()
                    .any(|name| name == "protected_channel_blobs_state_updated_id"),
                "{plan:?}"
            );
            assert!(
                !plan.iter().any(|name| name == "COLLSCAN" || name == "SORT"),
                "{plan:?}"
            );
        }

        for filter in [doc! {}, doc! { "_id": { "$gt": CHANNEL } }] {
            let plan = winning_plan(
                mongo,
                doc! {
                    "find": "protected_channel_storage",
                    "filter": filter,
                    "sort": { "_id": 1_i32 },
                    "projection": { "_id": 1_i32 },
                    "batchSize": 10_i32,
                },
            )
            .await;
            eprintln!("explain storage: {plan:?}");
            assert!(plan.iter().any(|name| name == "_id_"), "{plan:?}");
            assert!(
                !plan.iter().any(|name| name == "COLLSCAN" || name == "SORT"),
                "{plan:?}"
            );
        }

        // The attached page names its index. The finds explained are the
        // ones the driver sent, as the profiler recorded them.
        let database = mongo.db();
        let profile = |level: i32| database.run_command(doc! { "profile": level });
        profile(2).await.expect("profiler on");
        let first = db
            .fetch_attached_protected_blobs_page(None, cutoff, 10)
            .await;
        let cursor = format!("01BLOB{:020}", 3_020);
        let second = db
            .fetch_attached_protected_blobs_page(Some(cursor), cutoff, 10)
            .await;
        profile(0).await.expect("profiler off");
        for (page, from) in [(first, 3_000), (second, 3_021)] {
            let ids: Vec<String> = page.unwrap().into_iter().map(|row| row.id).collect();
            let expected: Vec<String> = (from..from + 10)
                .map(|n: usize| format!("01BLOB{n:020}"))
                .collect();
            assert_eq!(ids, expected);
        }

        let recorded = stored_documents(mongo, "system.profile").await;
        let sent: Vec<&bson::Document> = recorded
            .iter()
            .filter_map(|entry| entry.get_document("command").ok())
            .filter(|command| command.get_str("find").ok() == Some("protected_channel_blobs"))
            .collect();
        assert_eq!(sent.len(), 2, "{recorded:?}");
        for later_page in [false, true] {
            let sent = sent
                .iter()
                .find(|command| {
                    command.get_document("filter").unwrap().contains_key("_id") == later_page
                })
                .expect("the find of each page");
            assert_eq!(
                sent.get_document("hint").ok(),
                Some(&doc! { "_id": 1_i32 }),
                "{sent:?}"
            );

            let mut command = doc! {};
            for key in ["find", "filter", "sort", "hint", "batchSize"] {
                if let Some(value) = sent.get(key) {
                    command.insert(key, value.clone());
                }
            }
            let plan = winning_plan(mongo, command).await;
            eprintln!("explain attached {later_page}: {plan:?}");
            assert!(plan.iter().any(|name| name == "_id_"), "{plan:?}");
            assert!(
                !plan.iter().any(|name| name == "COLLSCAN" || name == "SORT"),
                "{plan:?}"
            );
        }
    });
}

#[tokio::test]
async fn recount_heals_the_counters() {
    database_test!(|db| async move {
        // No rows, no document: nothing written
        assert_eq!(
            db.recount_protected_storage(CHANNEL).await.unwrap(),
            ProtectedRecount::Unchanged
        );
        assert_eq!(
            db.fetch_protected_storage(CHANNEL).await.unwrap(),
            ProtectedChannelStorage::empty(CHANNEL)
        );

        uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 100)).await;
        db.insert_protected_blob_reserved(&blob(CHANNEL, USER_A, DEVICE_1, 50), LOTS, 100)
            .await
            .unwrap();
        let gone = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 1_000)).await;
        db.mark_protected_blob_deleted(
            &gone,
            ProtectedBlobDeletedReason::Orphan,
        )
        .await
        .unwrap();

        // A corrupted counter is healed and the version bumped
        corrupt_storage(&db, CHANNEL, Some(9_999)).await;
        let before = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!(
            db.recount_protected_storage(CHANNEL).await.unwrap(),
            ProtectedRecount::Healed
        );
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (100, 50));
        assert_eq!(storage.version, before.version + 1);

        // Already right: no write, and it says so
        assert_eq!(
            db.recount_protected_storage(CHANNEL).await.unwrap(),
            ProtectedRecount::Unchanged
        );
        assert_eq!(db.fetch_protected_storage(CHANNEL).await.unwrap(), storage);

        // A missing document reads as zeros and is recreated by the recount
        corrupt_storage(&db, CHANNEL, None).await;
        assert_eq!(
            db.fetch_protected_storage(CHANNEL).await.unwrap(),
            ProtectedChannelStorage::empty(CHANNEL)
        );
        assert_eq!(
            db.recount_protected_storage(CHANNEL).await.unwrap(),
            ProtectedRecount::Healed
        );
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!(
            (storage.used, storage.reserved, storage.version),
            (100, 50, 1)
        );
    });
}

#[tokio::test]
async fn recount_loses_to_a_concurrent_reservation() {
    database_test!(|db| async move {
        uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 100)).await;
        corrupt_storage(&db, CHANNEL, Some(9_999)).await;

        // A reservation lands between the recount's read and its write,
        // once: the first attempt loses the compare-and-set, the second
        // counts the new reservation too
        let calls = Arc::new(AtomicUsize::new(0));
        let hook: Hook = {
            let db = db.clone();
            let calls = calls.clone();
            Arc::new(move || {
                let db = db.clone();
                let calls = calls.clone();
                Box::pin(async move {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        db.insert_protected_blob_reserved(
                            &blob(CHANNEL, USER_B, DEVICE_1, 25),
                            LOTS,
                            100,
                        )
                        .await
                        .unwrap();
                    }
                })
            })
        };
        let recounted = with_recount_hook(hook, db.recount_protected_storage(CHANNEL))
            .await
            .unwrap();
        assert_eq!(recounted, ProtectedRecount::Healed);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (100, 25));

        // A reservation in every window: the recount gives up after three
        // attempts, says so, and never overwrites the counters
        corrupt_storage(&db, CHANNEL, Some(9_999)).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let hook: Hook = {
            let db = db.clone();
            let calls = calls.clone();
            Arc::new(move || {
                let db = db.clone();
                let calls = calls.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    db.insert_protected_blob_reserved(
                        &blob(CHANNEL, USER_B, DEVICE_1, 1),
                        LOTS,
                        100,
                    )
                    .await
                    .unwrap();
                })
            })
        };
        let recounted = with_recount_hook(hook, db.recount_protected_storage(CHANNEL))
            .await
            .unwrap();
        assert_eq!(recounted, ProtectedRecount::GaveUp);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (9_999, 28));

        // Left alone, the next tick heals it
        assert_eq!(
            db.recount_protected_storage(CHANNEL).await.unwrap(),
            ProtectedRecount::Healed
        );
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (100, 28));
    });
}

#[tokio::test]
async fn claim_races_an_orphan_delete() {
    database_test!(|db| async move {
        let (mut claims, mut orphans) = (0, 0);
        for round in 0..16 {
            let id = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 10)).await;
            let message = format!("01RACEMESSAGE{round:013}");
            let ids = vec![id.clone()];
            let claim = db.claim_protected_blobs(CHANNEL, USER_A, DEVICE_1, &message, &ids);
            let orphan = db.mark_protected_blob_deleted(&id, ProtectedBlobDeletedReason::Orphan);
            // Alternate which one is polled first
            let (claim, orphan) = if round % 2 == 0 {
                futures::future::join(claim, orphan).await
            } else {
                let (orphan, claim) = futures::future::join(orphan, claim).await;
                (claim, orphan)
            };

            // Exactly one wins; the loser is refused and changes nothing
            let row = state_of(&db, CHANNEL, &id).await;
            match (claim, orphan) {
                (Ok(()), Err(error)) => {
                    assert!(is_blob_invalid(&error), "round {round}: {error:?}");
                    assert_eq!(row.state, ProtectedBlobState::Attached);
                    assert_eq!(row.message_id.as_deref(), Some(message.as_str()));
                    assert_eq!(row.deleted_reason, None);
                    claims += 1;
                }
                (Err(error), Ok(())) => {
                    assert!(is_blob_invalid(&error), "round {round}: {error:?}");
                    assert_eq!(row.state, ProtectedBlobState::Deleted);
                    assert_eq!(row.message_id, None);
                    assert_eq!(row.deleted_reason, Some(ProtectedBlobDeletedReason::Orphan));
                    orphans += 1;
                }
                other => panic!("round {round}: not exactly one winner: {other:?}"),
            }
        }

        // Only the attached blobs still count
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (10 * claims, 0));
        assert_eq!(claims + orphans, 16);
        // The Reference driver serialises on its lock, so the poll order
        // decides and both outcomes must have been seen
        if matches!(db, Database::Reference(_)) {
            assert!(claims > 0 && orphans > 0, "claims {claims}, orphans {orphans}");
        }
    });
}

/// Two sends race for one blob: one message is stored with it, the other
/// send is refused and leaves nothing behind
#[tokio::test]
async fn two_sends_race_for_one_blob() {
    database_test!(|db| async move {
        protected_channel(&db).await;
        for round in 0..16 {
            let shared = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 10)).await;
            let own_a = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 10)).await;
            let own_b = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 10)).await;
            let a = files_message(&[&own_a, &shared]);
            let b = files_message(&[&shared, &own_b]);
            // Alternate which one is polled first
            let (sent_a, sent_b) = if round % 2 == 0 {
                futures::future::join(db.insert_message(&a), db.insert_message(&b)).await
            } else {
                let (sent_b, sent_a) =
                    futures::future::join(db.insert_message(&b), db.insert_message(&a)).await;
                (sent_a, sent_b)
            };
            let (won, won_own, lost, lost_own, error) = match (sent_a, sent_b) {
                (Ok(()), Err(error)) => (&a, &own_a, &b, &own_b, error),
                (Err(error), Ok(())) => (&b, &own_b, &a, &own_a, error),
                other => panic!("round {round}: not exactly one winner: {other:?}"),
            };
            assert!(is_blob_invalid(&error), "round {round}: {error:?}");

            assert!(is_stored(&db, won).await, "round {round}");
            assert_attached(&db, &shared, won).await;
            assert_attached(&db, won_own, won).await;
            assert!(!is_stored(&db, lost).await, "round {round}");
            assert_unclaimed(&db, lost_own).await;

            // The refused send used up neither its nonce nor its other blob
            let retry = Message {
                nonce: lost.nonce.clone(),
                ..files_message(&[lost_own])
            };
            db.insert_message(&retry)
                .await
                .unwrap_or_else(|error| panic!("round {round}: {error:?}"));
            assert_attached(&db, lost_own, &retry).await;
        }

        // A claim moves no bytes
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (16 * 30, 0));
    });
}

/// Two sends race under one nonce with a blob each: one message is stored,
/// the other send is a duplicate and its blob stays free
#[tokio::test]
async fn two_sends_race_under_one_nonce() {
    database_test!(|db| async move {
        protected_channel(&db).await;
        for round in 0..16 {
            let blob_a = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 10)).await;
            let blob_b = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 10)).await;
            let a = files_message(&[&blob_a]);
            let b = Message {
                nonce: a.nonce.clone(),
                ..files_message(&[&blob_b])
            };
            let (sent_a, sent_b) = if round % 2 == 0 {
                futures::future::join(db.insert_message(&a), db.insert_message(&b)).await
            } else {
                let (sent_b, sent_a) =
                    futures::future::join(db.insert_message(&b), db.insert_message(&a)).await;
                (sent_a, sent_b)
            };
            let (won, won_blob, lost, lost_blob, error) = match (sent_a, sent_b) {
                (Ok(()), Err(error)) => (&a, &blob_a, &b, &blob_b, error),
                (Err(error), Ok(())) => (&b, &blob_b, &a, &blob_a, error),
                other => panic!("round {round}: not exactly one winner: {other:?}"),
            };
            assert!(
                matches!(error.error_type, ErrorType::DuplicateNonce),
                "round {round}: {error:?}"
            );

            assert!(is_stored(&db, won).await, "round {round}");
            assert_attached(&db, won_blob, won).await;
            assert!(!is_stored(&db, lost).await, "round {round}");
            assert_unclaimed(&db, lost_blob).await;
        }
    });
}

/// A send races the abort of its blob: either the message is stored and the
/// blob attached, or neither, and the blob is deleted
#[tokio::test]
async fn a_send_races_an_aborted_delete() {
    database_test!(|db| async move {
        protected_channel(&db).await;
        let (mut sends, mut aborts) = (0, 0);
        for round in 0..16 {
            let id = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 10)).await;
            let message = files_message(&[&id]);
            let send = db.insert_message(&message);
            let abort = db.mark_protected_blob_deleted(&id, ProtectedBlobDeletedReason::Aborted);
            let (send, abort) = if round % 2 == 0 {
                futures::future::join(send, abort).await
            } else {
                let (abort, send) = futures::future::join(abort, send).await;
                (send, abort)
            };

            match (send, abort) {
                (Ok(()), Err(error)) => {
                    assert!(is_blob_invalid(&error), "round {round}: {error:?}");
                    assert!(is_stored(&db, &message).await, "round {round}");
                    assert_attached(&db, &id, &message).await;
                    sends += 1;
                }
                (Err(error), Ok(())) => {
                    assert!(is_blob_invalid(&error), "round {round}: {error:?}");
                    assert!(!is_stored(&db, &message).await, "round {round}");
                    let row = state_of(&db, CHANNEL, &id).await;
                    assert_eq!(row.state, ProtectedBlobState::Deleted);
                    assert_eq!(row.message_id, None);
                    assert_eq!(
                        row.deleted_reason,
                        Some(ProtectedBlobDeletedReason::Aborted)
                    );
                    aborts += 1;
                }
                other => panic!("round {round}: not exactly one winner: {other:?}"),
            }
        }

        // Only the attached blobs still count
        assert_eq!(sends + aborts, 16);
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (10 * sends, 0));
    });
}

#[tokio::test]
async fn upload_races_an_orphan_delete() {
    database_test!(|db| async move {
        let (mut uploaded_first, mut orphaned_first) = (0, 0);
        for round in 0..16 {
            let row = blob(CHANNEL, USER_A, DEVICE_1, 10);
            db.insert_protected_blob_reserved(&row, LOTS, 100)
                .await
                .unwrap();
            let upload = db.mark_protected_blob_uploaded(&row.id);
            let orphan =
                db.mark_protected_blob_deleted(&row.id, ProtectedBlobDeletedReason::Orphan);
            let (upload, orphan) = if round % 2 == 0 {
                futures::future::join(upload, orphan).await
            } else {
                let (orphan, upload) = futures::future::join(orphan, upload).await;
                (upload, orphan)
            };

            // The orphan always lands; the upload either lands first (and
            // its bytes are then released from `used`) or finds the row gone
            orphan.unwrap_or_else(|error| panic!("round {round}: {error:?}"));
            match upload {
                Ok(()) => uploaded_first += 1,
                Err(error) => {
                    assert!(
                        matches!(error.error_type, ErrorType::NotFound),
                        "round {round}: {error:?}"
                    );
                    orphaned_first += 1;
                }
            }
            let stored = state_of(&db, CHANNEL, &row.id).await;
            assert_eq!(stored.state, ProtectedBlobState::Deleted, "round {round}");
            assert_eq!(stored.deleted_reason, Some(ProtectedBlobDeletedReason::Orphan));

            // Released exactly once, from wherever the bytes were
            let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
            assert_eq!((storage.used, storage.reserved), (0, 0), "round {round}");
        }
        if matches!(db, Database::Reference(_)) {
            assert!(
                uploaded_first > 0 && orphaned_first > 0,
                "uploaded first {uploaded_first}, orphaned first {orphaned_first}"
            );
        }
    });
}

#[tokio::test]
async fn egress_budget_is_enforced_per_channel_and_day() {
    database_test!(|db| async move {
        let expires = later(3 * 86_400);
        assert_eq!(egress_row(&db, CHANNEL, DAY).await, None);

        // Up to the budget, exactly
        assert!(db
            .add_protected_channel_egress(CHANNEL, DAY, 600, 1_000, expires)
            .await
            .unwrap());
        assert_eq!(
            egress_row(&db, CHANNEL, DAY).await,
            Some((600, CHANNEL.to_string(), DAY, millis(&expires)))
        );
        assert!(db
            .add_protected_channel_egress(CHANNEL, DAY, 400, 1_000, later(9 * 86_400))
            .await
            .unwrap());

        // Over it: false and nothing changes (`expires_at` stays the first)
        assert!(!db
            .add_protected_channel_egress(CHANNEL, DAY, 1, 1_000, expires)
            .await
            .unwrap());
        assert_eq!(
            egress_row(&db, CHANNEL, DAY).await,
            Some((1_000, CHANNEL.to_string(), DAY, millis(&expires)))
        );

        // A first add larger than the budget creates nothing
        assert!(!db
            .add_protected_channel_egress(OTHER_CHANNEL, DAY, 1_001, 1_000, expires)
            .await
            .unwrap());
        assert_eq!(egress_row(&db, OTHER_CHANNEL, DAY).await, None);

        // Another day and another channel count apart
        assert!(db
            .add_protected_channel_egress(CHANNEL, NEXT_DAY, 1_000, 1_000, expires)
            .await
            .unwrap());
        assert!(db
            .add_protected_channel_egress(OTHER_CHANNEL, DAY, 1_000, 1_000, expires)
            .await
            .unwrap());

        // An overflowing total is over the budget, never wrapped
        assert!(!db
            .add_protected_channel_egress(CHANNEL, NEXT_DAY, i64::MAX, i64::MAX, expires)
            .await
            .unwrap());
        assert_eq!(egress_row(&db, CHANNEL, NEXT_DAY).await.unwrap().0, 1_000);

        // Not positive bytes, not a yyyymmdd day
        let bad = [
            (DAY, 0),
            (DAY, -1),
            (2026_13_01, 1),
            (2026_11_00, 1),
            (1, 1),
            (-DAY, 1),
        ];
        for (day, bytes) in bad {
            let error = db
                .add_protected_channel_egress(CHANNEL, day, bytes, 1_000, expires)
                .await
                .unwrap_err();
            assert!(
                matches!(error.error_type, ErrorType::InvalidOperation),
                "{day} {bytes}"
            );
        }
        assert_eq!(egress_row(&db, CHANNEL, DAY).await.unwrap().0, 1_000);
    });
}

#[tokio::test]
async fn racing_egress_adds_never_exceed_the_budget() {
    database_test!(|db| async move {
        // 12 fetches race for a fresh day with room for 5
        let expires = later(3 * 86_400);
        let results = futures::future::join_all(
            (0..12).map(|_| db.add_protected_channel_egress(CHANNEL, DAY, 100, 500, expires)),
        )
        .await;
        let won = results
            .into_iter()
            .map(|result| result.unwrap())
            .filter(|added| *added)
            .count();
        assert_eq!(won, 5);
        assert_eq!(egress_row(&db, CHANNEL, DAY).await.unwrap().0, 500);
    });
}

#[tokio::test]
async fn user_egress_refusal_leaves_the_channel_counter_unchanged() {
    database_test!(|db| async move {
        let expires = later(3 * 86_400);
        assert_eq!(user_egress_row(&db, CHANNEL, USER_A, DAY).await, None);

        // Up to the user's budget, exactly; both counters move
        assert!(db
            .add_protected_channel_egress_for_user(CHANNEL, USER_A, DAY, 600, 1_000, LOTS, expires)
            .await
            .unwrap());
        assert!(db
            .add_protected_channel_egress_for_user(
                CHANNEL,
                USER_A,
                DAY,
                400,
                1_000,
                LOTS,
                later(9 * 86_400)
            )
            .await
            .unwrap());
        let full = Some((1_000, CHANNEL.to_string(), DAY, millis(&expires)));
        assert_eq!(user_egress_row(&db, CHANNEL, USER_A, DAY).await, full);
        assert_eq!(egress_row(&db, CHANNEL, DAY).await, full);

        // Over the user's budget: false, and neither counter changes,
        // though the channel has room
        assert!(!db
            .add_protected_channel_egress_for_user(CHANNEL, USER_A, DAY, 1, 1_000, LOTS, expires)
            .await
            .unwrap());
        assert_eq!(user_egress_row(&db, CHANNEL, USER_A, DAY).await, full);
        assert_eq!(egress_row(&db, CHANNEL, DAY).await, full);

        // A first add over the user's budget creates nothing
        assert!(!db
            .add_protected_channel_egress_for_user(
                CHANNEL, USER_B, DAY, 1_001, 1_000, LOTS, expires
            )
            .await
            .unwrap());
        assert_eq!(user_egress_row(&db, CHANNEL, USER_B, DAY).await, None);
        assert_eq!(egress_row(&db, CHANNEL, DAY).await, full);
        assert_eq!(egress_count(&db).await, 2);

        // Bytes that can never fit the channel's budget write nothing,
        // not even the user's counter
        assert!(!db
            .add_protected_channel_egress_for_user(
                OTHER_CHANNEL,
                USER_A,
                DAY,
                300,
                1_000,
                299,
                expires
            )
            .await
            .unwrap());
        assert_eq!(egress_count(&db).await, 2);

        // The channel refuses (1 000 + 500 > 1 200): false, the channel
        // counter is unchanged and the user's keeps the refused bytes
        assert!(!db
            .add_protected_channel_egress_for_user(CHANNEL, USER_B, DAY, 500, 1_000, 1_200, expires)
            .await
            .unwrap());
        assert_eq!(egress_row(&db, CHANNEL, DAY).await, full);
        assert_eq!(
            user_egress_row(&db, CHANNEL, USER_B, DAY).await.unwrap().0,
            500
        );
        assert!(db
            .add_protected_channel_egress_for_user(CHANNEL, USER_B, DAY, 200, 1_000, 1_200, expires)
            .await
            .unwrap());
        assert_eq!(egress_row(&db, CHANNEL, DAY).await.unwrap().0, 1_200);
        assert_eq!(
            user_egress_row(&db, CHANNEL, USER_B, DAY).await.unwrap().0,
            700
        );
        assert_eq!(egress_count(&db).await, 3);
    });
}

#[tokio::test]
async fn users_within_their_share_succeed_until_the_channel_budget() {
    database_test!(|db| async move {
        // Each user may take 400 of a channel budget of 700
        let expires = later(3 * 86_400);
        assert!(db
            .add_protected_channel_egress_for_user(CHANNEL, USER_A, DAY, 400, 400, 700, expires)
            .await
            .unwrap());
        assert!(db
            .add_protected_channel_egress_for_user(CHANNEL, USER_B, DAY, 300, 400, 700, expires)
            .await
            .unwrap());
        assert_eq!(egress_row(&db, CHANNEL, DAY).await.unwrap().0, 700);

        // B is within its share, the channel is not
        assert!(!db
            .add_protected_channel_egress_for_user(CHANNEL, USER_B, DAY, 100, 400, 700, expires)
            .await
            .unwrap());
        // A is over its share
        assert!(!db
            .add_protected_channel_egress_for_user(CHANNEL, USER_A, DAY, 1, 400, 700, expires)
            .await
            .unwrap());
        assert_eq!(egress_row(&db, CHANNEL, DAY).await.unwrap().0, 700);
        assert_eq!(
            user_egress_row(&db, CHANNEL, USER_A, DAY).await.unwrap().0,
            400
        );

        // The plain method counts against the same channel document
        assert!(!db
            .add_protected_channel_egress(CHANNEL, DAY, 1, 700, expires)
            .await
            .unwrap());
        assert!(db
            .add_protected_channel_egress(CHANNEL, DAY, 1, 701, expires)
            .await
            .unwrap());
        assert_eq!(egress_row(&db, CHANNEL, DAY).await.unwrap().0, 701);

        // The next day starts over for both
        assert!(db
            .add_protected_channel_egress_for_user(
                CHANNEL, USER_A, NEXT_DAY, 400, 400, 700, expires
            )
            .await
            .unwrap());
        assert_eq!(egress_row(&db, CHANNEL, NEXT_DAY).await.unwrap().0, 400);
    });
}

#[tokio::test]
async fn racing_user_egress_adds_never_exceed_the_user_budget() {
    database_test!(|db| async move {
        // 12 fetches by one user race for a fresh day; the user's share
        // has room for 5, the channel for all
        let expires = later(3 * 86_400);
        let results = futures::future::join_all((0..12).map(|_| {
            db.add_protected_channel_egress_for_user(CHANNEL, USER_A, DAY, 100, 500, LOTS, expires)
        }))
        .await;
        let won = results
            .into_iter()
            .map(|result| result.unwrap())
            .filter(|added| *added)
            .count();
        assert_eq!(won, 5);
        assert_eq!(
            user_egress_row(&db, CHANNEL, USER_A, DAY).await.unwrap().0,
            500
        );
        assert_eq!(egress_row(&db, CHANNEL, DAY).await.unwrap().0, 500);

        // Two users race on another channel: 5 each pass their share, the
        // channel has room for 7 of those 10
        let results = futures::future::join_all((0..24).map(|i| {
            let user = if i % 2 == 0 { USER_A } else { USER_B };
            db.add_protected_channel_egress_for_user(
                OTHER_CHANNEL,
                user,
                DAY,
                100,
                500,
                700,
                expires,
            )
        }))
        .await;
        let won = results
            .into_iter()
            .map(|result| result.unwrap())
            .filter(|added| *added)
            .count();
        assert_eq!(won, 7);
        assert_eq!(egress_row(&db, OTHER_CHANNEL, DAY).await.unwrap().0, 700);
        for user in [USER_A, USER_B] {
            assert_eq!(
                user_egress_row(&db, OTHER_CHANNEL, user, DAY)
                    .await
                    .unwrap()
                    .0,
                500,
                "{user}"
            );
        }
    });
}

#[tokio::test]
async fn user_egress_documents_do_not_collide() {
    database_test!(|db| async move {
        let expires = later(3 * 86_400);
        let adds = [
            (CHANNEL, USER_A, DAY, 1),
            (CHANNEL, USER_B, DAY, 2),
            (OTHER_CHANNEL, USER_A, DAY, 4),
            (CHANNEL, USER_A, NEXT_DAY, 8),
        ];
        for (channel, user, day, bytes) in adds {
            assert!(db
                .add_protected_channel_egress_for_user(
                    channel, user, day, bytes, LOTS, LOTS, expires
                )
                .await
                .unwrap());
        }

        // Every user counter holds its own bytes only, and expires
        for (channel, user, day, bytes) in adds {
            assert_eq!(
                user_egress_row(&db, channel, user, day).await,
                Some((bytes, channel.to_string(), day, millis(&expires))),
                "{channel} {user} {day}"
            );
        }
        // Every channel counter holds the sum of its users, in the same
        // document the plain method writes
        for (channel, day, bytes) in [
            (CHANNEL, DAY, 3),
            (OTHER_CHANNEL, DAY, 4),
            (CHANNEL, NEXT_DAY, 8),
        ] {
            assert_eq!(
                egress_row(&db, channel, day).await,
                Some((bytes, channel.to_string(), day, millis(&expires))),
                "{channel} {day}"
            );
        }
        assert_eq!(egress_count(&db).await, 7);

        // Ids built to look like each other's keys: a channel named like
        // the user key of ("X", "Y"), and a user named like a day suffix
        let lookalike = "u:1:X:1:Y";
        assert!(db
            .add_protected_channel_egress(lookalike, DAY, 16, LOTS, expires)
            .await
            .unwrap());
        assert!(db
            .add_protected_channel_egress_for_user("X", "Y", DAY, 32, LOTS, LOTS, expires)
            .await
            .unwrap());
        assert!(db
            .add_protected_channel_egress_for_user("X", "Y:20261128", DAY, 64, LOTS, LOTS, expires)
            .await
            .unwrap());
        assert_eq!(egress_row(&db, lookalike, DAY).await.unwrap().0, 16);
        assert_eq!(user_egress_row(&db, "X", "Y", DAY).await.unwrap().0, 32);
        assert_eq!(
            user_egress_row(&db, "X", "Y:20261128", DAY)
                .await
                .unwrap()
                .0,
            64
        );
        assert_eq!(egress_row(&db, "X", DAY).await.unwrap().0, 96);
        assert_eq!(egress_count(&db).await, 11);
    });
}

#[tokio::test]
async fn user_egress_refuses_what_the_channel_method_refuses() {
    database_test!(|db| async move {
        let expires = later(3 * 86_400);

        // Not positive bytes, not a yyyymmdd day
        let bad = [
            (DAY, 0),
            (DAY, -1),
            (2026_13_01, 1),
            (2026_11_00, 1),
            (1, 1),
            (-DAY, 1),
        ];
        for (day, bytes) in bad {
            let error = db
                .add_protected_channel_egress_for_user(
                    CHANNEL, USER_A, day, bytes, 1_000, 1_000, expires,
                )
                .await
                .unwrap_err();
            assert!(
                matches!(error.error_type, ErrorType::InvalidOperation),
                "{day} {bytes}"
            );
        }

        // A budget the bytes can never fit is over the budget, as there
        let never = [
            (0, LOTS),
            (-1, LOTS),
            (LOTS, 0),
            (LOTS, -1),
            (i64::MIN, i64::MIN),
        ];
        for (user_budget, channel_budget) in never {
            assert!(
                !db.add_protected_channel_egress_for_user(
                    CHANNEL,
                    USER_A,
                    DAY,
                    1,
                    user_budget,
                    channel_budget,
                    expires
                )
                .await
                .unwrap(),
                "{user_budget} {channel_budget}"
            );
        }
        assert_eq!(egress_count(&db).await, 0);

        // An overflowing total is over the budget, never wrapped
        assert!(db
            .add_protected_channel_egress_for_user(
                CHANNEL,
                USER_A,
                DAY,
                1_000,
                i64::MAX,
                i64::MAX,
                expires
            )
            .await
            .unwrap());
        assert!(!db
            .add_protected_channel_egress_for_user(
                CHANNEL,
                USER_A,
                DAY,
                i64::MAX,
                i64::MAX,
                i64::MAX,
                expires
            )
            .await
            .unwrap());
        assert_eq!(
            user_egress_row(&db, CHANNEL, USER_A, DAY).await.unwrap().0,
            1_000
        );
        assert_eq!(egress_row(&db, CHANNEL, DAY).await.unwrap().0, 1_000);
    });
}

/// Mongo: a bulk mark moves the rows it cannot decode with the others, by
/// message and by channel, page after page. Such a row releases nothing:
/// its bytes stay in the counters until the recount.
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn a_bulk_mark_moves_rows_that_do_not_decode() {
    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            eprintln!("NOTE a_bulk_mark_moves_rows_that_do_not_decode: Mongo only");
            return;
        };
        let blobs = mongo.col::<bson::Document>("protected_channel_blobs");
        let spoil = |id: String, change: bson::Document| {
            let blobs = blobs.clone();
            async move {
                let spoiled = blobs
                    .update_one(doc! { "_id": &id }, change)
                    .await
                    .unwrap();
                assert_eq!(spoiled.modified_count, 1, "{id}");
            }
        };
        let assert_marked = |ids: Vec<String>, reason: &'static str| {
            let blobs = blobs.clone();
            async move {
                for id in ids {
                    let row = blobs.find_one(doc! { "_id": &id }).await.unwrap().unwrap();
                    assert_eq!(row.get_str("state").ok(), Some("Deleted"), "{row:?}");
                    assert_eq!(row.get_str("deleted_reason").ok(), Some(reason), "{row:?}");
                }
            }
        };

        // One message: a good row, three that do not say what they hold and
        // one that is broken elsewhere; and a message that is not named
        let good = attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 1), "01MSGBAD").await;
        let bad_size = attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 2), "01MSGBAD").await;
        let no_size = attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 4), "01MSGBAD").await;
        let no_channel = attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 8), "01MSGBAD").await;
        let no_path = attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 16), "01MSGBAD").await;
        let kept = attached(&db, blob(CHANNEL, USER_A, DEVICE_1, 32), "01MSGKEPT").await;
        spoil(bad_size.clone(), doc! { "$set": { "size": "ten" } }).await;
        spoil(no_size.clone(), doc! { "$unset": { "size": "" } }).await;
        spoil(no_channel.clone(), doc! { "$set": { "channel_id": 5_i32 } }).await;
        spoil(no_path.clone(), doc! { "$unset": { "path": "" } }).await;
        assert_eq!(
            db.fetch_protected_storage(CHANNEL).await.unwrap().used,
            63
        );

        let moved = with_mark_page(
            2,
            db.mark_protected_blobs_deleted_for_messages(
                &["01MSGBAD".to_string()],
                ProtectedBlobDeletedReason::MessageGone,
            ),
        )
        .await
        .expect("a row that does not decode must not fail the mark");
        assert_eq!(moved, 5);
        assert_marked(
            vec![
                good.clone(),
                bad_size.clone(),
                no_size.clone(),
                no_channel.clone(),
                no_path.clone(),
            ],
            "MessageGone",
        )
        .await;
        assert_eq!(
            state_of(&db, CHANNEL, &kept).await.state,
            ProtectedBlobState::Attached
        );
        // The two rows that say what they hold are released, the three
        // others are not
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (63 - 1 - 16, 0));
        // Again: nothing left to move
        let again = db
            .mark_protected_blobs_deleted_for_messages(
                &["01MSGBAD".to_string()],
                ProtectedBlobDeletedReason::MessageGone,
            )
            .await
            .unwrap();
        assert_eq!(again, 0);
        // The recount takes the rest out
        assert_eq!(
            db.recount_protected_storage(CHANNEL).await.unwrap(),
            ProtectedRecount::Healed
        );
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (32, 0));

        // The channel mark, as a channel delete and a purge run it
        let fine = uploaded(&db, blob(OTHER_CHANNEL, USER_A, DEVICE_1, 1)).await;
        let broken = uploaded(&db, blob(OTHER_CHANNEL, USER_A, DEVICE_1, 2)).await;
        spoil(broken.clone(), doc! { "$set": { "size": -7_i64 } }).await;
        let moved = db
            .mark_protected_blobs_deleted_for_channel(
                OTHER_CHANNEL,
                ProtectedBlobDeletedReason::Purged,
            )
            .await
            .expect("a row that does not decode must not fail the mark");
        assert_eq!(moved, 2);
        assert_marked(vec![fine, broken], "Purged").await;
        let storage = db.fetch_protected_storage(OTHER_CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (2, 0));
        db.recount_protected_storage(OTHER_CHANNEL).await.unwrap();
        let storage = db.fetch_protected_storage(OTHER_CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (0, 0));
    });
}

/// Mongo: a storage document with a counter that is not an integer, which
/// no typed read decodes, is rewritten by the recount from the rows
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn recount_repairs_a_storage_document_that_does_not_decode() {
    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            eprintln!("NOTE recount_repairs_a_storage_document_that_does_not_decode: Mongo only");
            return;
        };
        uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 100)).await;
        reserved(&db, blob(CHANNEL, USER_A, DEVICE_1, 50)).await;
        let storage = mongo.col::<bson::Document>("protected_channel_storage");

        // What is spoiled, and the `extra_bytes` the repair leaves
        let spoils = [
            (doc! { "$set": { "used": "many" } }, 7),
            (doc! { "$set": { "reserved": 1.5_f64 } }, 7),
            (doc! { "$set": { "version": "three" } }, 7),
            (doc! { "$set": { "extra_bytes": bson::Bson::Null } }, 0),
        ];
        for (spoil, extra_bytes) in spoils {
            set_storage_field(&db, CHANNEL, "extra_bytes", 7).await;
            storage
                .update_one(doc! { "_id": CHANNEL }, spoil.clone())
                .await
                .unwrap();
            assert!(
                db.fetch_protected_storage(CHANNEL).await.is_err(),
                "{spoil:?}: the setup needs a document that does not decode"
            );

            assert_eq!(
                db.recount_protected_storage(CHANNEL)
                    .await
                    .expect("the recount must repair the document"),
                ProtectedRecount::Healed,
                "{spoil:?}"
            );
            let healed = db.fetch_protected_storage(CHANNEL).await.unwrap();
            assert_eq!(
                (healed.used, healed.reserved, healed.extra_bytes),
                (100, 50, extra_bytes),
                "{spoil:?}"
            );
            assert!(healed.version >= 1, "{spoil:?}");
            assert_eq!(
                db.recount_protected_storage(CHANNEL).await.unwrap(),
                ProtectedRecount::Unchanged
            );
        }

        // A document without a version is healed too, not passed over
        storage
            .update_one(
                doc! { "_id": CHANNEL },
                doc! { "$unset": { "version": "" }, "$set": { "used": 9_999_i64 } },
            )
            .await
            .unwrap();
        assert_eq!(
            db.recount_protected_storage(CHANNEL).await.unwrap(),
            ProtectedRecount::Healed
        );
        let healed = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((healed.used, healed.reserved, healed.version), (100, 50, 1));

        // Reservations pass again
        db.insert_protected_blob_reserved(&blob(CHANNEL, USER_B, DEVICE_1, 1), LOTS, 100)
            .await
            .unwrap();
    });
}

/// The reconciler's reads answer as the plain reads do, on both drivers
#[tokio::test]
async fn the_reconcilers_reads_answer_as_the_plain_reads() {
    database_test!(|db| async move {
        protected_channel(&db).await;
        let id = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 10)).await;
        let message = files_message(&[&id]);
        db.insert_message(&message).await.unwrap();
        let not_found =
            |error: revolt_result::Error| matches!(error.error_type, ErrorType::NotFound);

        assert_eq!(
            db.fetch_protected_blob_majority(CHANNEL, &id).await.unwrap(),
            db.fetch_protected_blob(CHANNEL, &id).await.unwrap()
        );
        assert!(not_found(
            db.fetch_protected_blob_majority(OTHER_CHANNEL, &id)
                .await
                .unwrap_err()
        ));
        assert!(not_found(
            db.fetch_protected_blob_majority(CHANNEL, "01NONE")
                .await
                .unwrap_err()
        ));

        assert_eq!(
            db.fetch_message_majority(&message.id).await.unwrap(),
            db.fetch_message(&message.id).await.unwrap()
        );
        assert!(not_found(
            db.fetch_message_majority("01NONE").await.unwrap_err()
        ));

        assert_eq!(
            db.fetch_channel_majority(CHANNEL).await.unwrap(),
            db.fetch_channel(CHANNEL).await.unwrap()
        );
        assert!(not_found(
            db.fetch_channel_majority(OTHER_CHANNEL).await.unwrap_err()
        ));

        assert!(db
            .fetch_channel_entitlement_majority(CHANNEL)
            .await
            .unwrap()
            .is_none());

        assert!(db
            .fetch_server_legal_hold_majority(SERVER)
            .await
            .unwrap()
            .is_none());
        let hold = ServerLegalHold {
            id: SERVER.to_string(),
            set_at: Timestamp::now_utc(),
            set_by: USER_B.to_string(),
            note: None,
        };
        db.set_server_legal_hold(&hold).await.unwrap();
        assert_eq!(
            db.fetch_server_legal_hold_majority(SERVER).await.unwrap(),
            db.fetch_server_legal_hold(SERVER).await.unwrap()
        );
        assert!(db
            .fetch_server_legal_hold_majority(SERVER)
            .await
            .unwrap()
            .is_some());
    });
}

/// Mongo: each of the reconciler's reads reaches the server with read
/// concern `majority`, and the plain read of the same collection without
/// one. Read back from the database profiler, so it is the command as sent.
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn the_reconcilers_reads_are_sent_with_read_concern_majority() {
    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            eprintln!(
                "NOTE the_reconcilers_reads_are_sent_with_read_concern_majority: Mongo only"
            );
            return;
        };
        protected_channel(&db).await;
        let id = uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 10)).await;

        let database = mongo.db();
        let profile = |level: i32| database.run_command(doc! { "profile": level });
        profile(2).await.expect("profiler on");
        let pinned = (
            db.fetch_protected_blob_majority(CHANNEL, &id).await.is_ok(),
            db.fetch_message_majority("01NONE").await.is_err(),
            db.fetch_channel_majority(CHANNEL).await.is_ok(),
            db.fetch_channel_entitlement_majority(CHANNEL).await.is_ok(),
            db.fetch_server_legal_hold_majority(SERVER).await.is_ok(),
        );
        let plain = (
            db.fetch_protected_blob(CHANNEL, &id).await.is_ok(),
            db.fetch_message("01NONE").await.is_err(),
            db.fetch_channel(CHANNEL).await.is_ok(),
            db.fetch_channel_entitlement(CHANNEL).await.is_ok(),
            db.fetch_server_legal_hold(SERVER).await.is_ok(),
        );
        profile(0).await.expect("profiler off");
        assert_eq!(pinned, (true, true, true, true, true));
        assert_eq!(plain, (true, true, true, true, true));

        let recorded = stored_documents(mongo, "system.profile").await;
        for collection in [
            "protected_channel_blobs",
            "messages",
            "channels",
            "channel_entitlements",
            "server_legal_holds",
        ] {
            let levels: Vec<Option<&str>> = recorded
                .iter()
                .filter_map(|entry| entry.get_document("command").ok())
                .filter(|command| command.get_str("find").ok() == Some(collection))
                .map(|command| {
                    command
                        .get_document("readConcern")
                        .ok()
                        .and_then(|concern| concern.get_str("level").ok())
                })
                .collect();
            assert_eq!(levels.len(), 2, "{collection}: {recorded:?}");
            assert_eq!(
                levels
                    .iter()
                    .filter(|level| **level == Some("majority"))
                    .count(),
                1,
                "{collection}: {levels:?}"
            );
        }
    });
}

/// The fit check answers what the add would, on both counters, and writes
/// nothing
#[tokio::test]
async fn the_egress_fit_check_answers_as_the_add_and_writes_nothing() {
    database_test!(|db| async move {
        let expires = later(3 * 86_400);

        // No counter yet: only the budgets decide, and none is created
        for (bytes, fits) in [(1_000, true), (1_001, false)] {
            let answer = db
                .protected_channel_egress_fits_for_user(CHANNEL, USER_A, DAY, bytes, 1_000, 1_000)
                .await
                .unwrap();
            assert_eq!(answer, fits, "{bytes}");
        }
        assert_eq!(egress_count(&db).await, 0);

        assert!(db
            .add_protected_channel_egress_for_user(CHANNEL, USER_A, DAY, 600, 1_000, 1_000, expires)
            .await
            .unwrap());

        // (user, day, bytes, user budget, channel budget, fits)
        let cases = [
            // The channel's counter
            (USER_A, DAY, 400, 1_000, 1_000, true),
            (USER_A, DAY, 401, 1_000, 1_000, false),
            (USER_B, DAY, 400, 1_000, 1_000, true),
            (USER_B, DAY, 401, 1_000, 1_000, false),
            // The user's own
            (USER_A, DAY, 50, 650, 10_000, true),
            (USER_A, DAY, 51, 650, 10_000, false),
            (USER_B, DAY, 650, 650, 10_000, true),
            // Bytes that never fit, and a total that overflows
            (USER_B, DAY, 1, 0, 10_000, false),
            (USER_B, DAY, 1, 10_000, -1, false),
            (USER_A, DAY, i64::MAX, i64::MAX, i64::MAX, false),
            // Another day starts empty
            (USER_A, NEXT_DAY, 1_000, 1_000, 1_000, true),
        ];
        for (user_id, day, bytes, user_budget, channel_budget, fits) in cases {
            let answer = db
                .protected_channel_egress_fits_for_user(
                    CHANNEL,
                    user_id,
                    day,
                    bytes,
                    user_budget,
                    channel_budget,
                )
                .await
                .unwrap();
            assert_eq!(
                answer, fits,
                "{user_id} {day} {bytes} {user_budget} {channel_budget}"
            );
        }

        // Not positive bytes, not a yyyymmdd day, as for the add
        for (day, bytes) in [(DAY, 0), (DAY, -1), (2026_13_01, 1), (1, 1)] {
            let error = db
                .protected_channel_egress_fits_for_user(CHANNEL, USER_A, day, bytes, 1_000, 1_000)
                .await
                .unwrap_err();
            assert!(
                matches!(error.error_type, ErrorType::InvalidOperation),
                "{day} {bytes}"
            );
        }

        // Nothing was written by any of it
        assert_eq!(egress_count(&db).await, 2);
        assert_eq!(
            user_egress_row(&db, CHANNEL, USER_A, DAY).await.unwrap().0,
            600
        );
        assert_eq!(egress_row(&db, CHANNEL, DAY).await.unwrap().0, 600);
    });
}

// ---------------------------------------------------------------------------
// Chunked reservations (Phase 4 slice 2). Times are whole milliseconds
// (`at_ms`), the precision both drivers compare at.
// ---------------------------------------------------------------------------

const THIRD_CHANNEL: &str = "01PROTCHANNEL000000000000C";

/// The ciphertext of a 5 GB upload, the default tier's largest
const CIPHERTEXT_5GB: i64 = 5_000_076_316;

/// A chunked reservation of `channel_id` by `user_id` on `DEVICE_1`, live
/// until `until`
fn chunked(channel_id: &str, user_id: &str, size: i64, until: Timestamp) -> ProtectedChannelBlob {
    ProtectedChannelBlob {
        chunked: true,
        reserved_until: Some(until),
        ..blob(channel_id, user_id, DEVICE_1, size)
    }
}

/// Reserve a chunked row of `CHANNEL` by `USER_A`, live until `until`
async fn reserve_chunked(db: &Database, size: i64, until: Timestamp) -> ProtectedChannelBlob {
    let row = chunked(CHANNEL, USER_A, size, until);
    db.insert_protected_blob_reserved(&row, LOTS, 100)
        .await
        .unwrap();
    row
}

/// `at` moved by `ms` milliseconds
fn plus_ms(at: Timestamp, ms: i64) -> Timestamp {
    at.checked_add(Duration::milliseconds(ms)).unwrap()
}

fn chunked_ids(rows: &[ProtectedChannelBlob]) -> Vec<String> {
    rows.iter().map(|row| row.id.clone()).collect()
}

async fn reserved_bytes(db: &Database, channel_id: &str) -> i64 {
    db.fetch_protected_storage(channel_id)
        .await
        .unwrap()
        .reserved
}

async fn released_on(db: &Database, channel_id: &str, user_id: &str, day: i32) -> i64 {
    db.fetch_protected_upload_released_bytes(channel_id, user_id, day)
        .await
        .unwrap()
}

fn until_ms(row: &ProtectedChannelBlob) -> Option<i64> {
    row.reserved_until.as_ref().map(millis)
}

/// A one-shot row stores no `reserved_until` and an old row reads `None`;
/// such a row is never extended, idle or listed as a chunked reservation,
/// and the 6 h listing keeps it
#[tokio::test]
async fn reserved_until_absent_on_old_rows() {
    database_test!(|db| async move {
        let old = blob(CHANNEL, USER_A, DEVICE_1, 10);
        let mut value = serde_json::to_value(&old).unwrap();
        assert!(value.get("reserved_until").is_none());
        value.as_object_mut().unwrap().remove("reserved_until");
        let read: ProtectedChannelBlob = serde_json::from_value(value).unwrap();
        assert_eq!(read.reserved_until, None);

        let id = reserved(&db, old).await;
        assert_eq!(state_of(&db, CHANNEL, &id).await.reserved_until, None);

        let far = later(86_400);
        assert!(!db
            .extend_protected_blob_reservation(&id, ago(60), far)
            .await
            .unwrap());
        assert!(!db
            .mark_idle_protected_reservation(&id, far, DAY)
            .await
            .unwrap());
        assert!(!db
            .release_chunked_protected_reservation(&id, ProtectedBlobDeletedReason::Aborted, DAY)
            .await
            .unwrap());
        assert!(db
            .fetch_idle_chunked_reservations(far, None, 10)
            .await
            .unwrap()
            .is_empty());
        assert!(db
            .fetch_chunked_reservations_page(None, 10)
            .await
            .unwrap()
            .is_empty());
        let stale = db.fetch_stale_protected_blobs(far, None, 10).await.unwrap();
        assert_eq!(chunked_ids(&stale), vec![id.clone()]);
        assert_eq!(
            state_of(&db, CHANNEL, &id).await.state,
            ProtectedBlobState::Reserved
        );

        // Mongo: no field on the one-shot row, Int64 milliseconds on a
        // chunked one (what the hand-built filters compare against)
        #[cfg(feature = "mongodb")]
        if let Database::MongoDb(mongo) = &db {
            let until = at_ms(5_000);
            let live = reserve_chunked(&db, 10, until).await;
            let stored = stored_documents(mongo, "protected_channel_blobs").await;
            assert_eq!(stored.len(), 2);
            for row in &stored {
                let stored_id = row.get_str("_id").unwrap();
                if stored_id == id {
                    assert!(!row.contains_key("reserved_until"), "{row:?}");
                } else {
                    assert_eq!(stored_id, live.id);
                    assert_eq!(
                        row.get("reserved_until"),
                        Some(&bson::Bson::Int64(millis(&until)))
                    );
                }
            }
        }
    });
}

/// A chunked row must carry `reserved_until` and a one-shot row must not;
/// a refusal writes nothing
#[tokio::test]
async fn reservable_requires_reserved_until_iff_chunked() {
    database_test!(|db| async move {
        let until = later(7_200);
        let mut expected = 0;
        for (is_chunked, reserved_until, accepted) in [
            (false, None, true),
            (false, Some(until), false),
            (true, None, false),
            (true, Some(until), true),
        ] {
            let row = ProtectedChannelBlob {
                chunked: is_chunked,
                reserved_until,
                ..blob(CHANNEL, USER_A, DEVICE_1, 10)
            };
            let result = db.insert_protected_blob_reserved(&row, LOTS, 100).await;
            if accepted {
                result.unwrap();
                expected += 10;
                assert_eq!(state_of(&db, CHANNEL, &row.id).await.chunked, is_chunked);
            } else {
                let error = result.unwrap_err();
                assert!(
                    matches!(error.error_type, ErrorType::InvalidOperation),
                    "{is_chunked} {error:?}"
                );
                assert!(db.fetch_protected_blob(CHANNEL, &row.id).await.is_err());
            }
            assert_eq!(reserved_bytes(&db, CHANNEL).await, expected);
        }
    });
}

/// A part or a complete extends a live reservation (`reserved_until >=
/// now`, the boundary included) and never an idle one, a released one, an
/// uploaded, one-shot, held or unknown one
#[tokio::test]
async fn extend_refused_after_idle() {
    database_test!(|db| async move {
        let t = at_ms(10_000);
        let row = reserve_chunked(&db, 10, t).await;
        let window = 7_200_000;

        // One millisecond past `reserved_until` the row is idle
        assert!(!db
            .extend_protected_blob_reservation(&row.id, plus_ms(t, 1), plus_ms(t, window))
            .await
            .unwrap());
        assert_eq!(
            until_ms(&state_of(&db, CHANNEL, &row.id).await),
            Some(millis(&t))
        );

        // At `reserved_until` itself it is live, and below the stored
        // precision too
        let moved = plus_ms(t, window);
        assert!(db
            .extend_protected_blob_reservation(&row.id, t, moved)
            .await
            .unwrap());
        let stored = state_of(&db, CHANNEL, &row.id).await;
        assert_eq!(stored.state, ProtectedBlobState::Reserved);
        assert_eq!(until_ms(&stored), Some(millis(&moved)));
        // (Extended past `now`: an extension to `now` itself is refused,
        // `extend_refuses_a_deadline_not_after_now`)
        let last = plus_ms(moved, window);
        assert!(db
            .extend_protected_blob_reservation(&row.id, at_us(10_000 + window, 999), last)
            .await
            .unwrap());
        assert_eq!(
            until_ms(&state_of(&db, CHANNEL, &row.id).await),
            Some(millis(&last))
        );
        assert_eq!(reserved_bytes(&db, CHANNEL).await, 10);

        // Once the idle pass took it, nothing extends it
        assert!(db
            .mark_idle_protected_reservation(&row.id, plus_ms(last, 1), DAY)
            .await
            .unwrap());
        assert!(!db
            .extend_protected_blob_reservation(&row.id, t, plus_ms(last, window))
            .await
            .unwrap());
        let gone = state_of(&db, CHANNEL, &row.id).await;
        assert_eq!(gone.state, ProtectedBlobState::Deleted);
        assert_eq!(
            gone.deleted_reason,
            Some(ProtectedBlobDeletedReason::Orphan)
        );
        assert_eq!(until_ms(&gone), Some(millis(&last)));

        let done = reserve_chunked(&db, 10, later(7_200)).await;
        db.mark_protected_blob_uploaded(&done.id).await.unwrap();
        let one_shot = reserved(&db, blob(CHANNEL, USER_A, DEVICE_1, 10)).await;
        let held = reserve_chunked(&db, 10, later(7_200)).await;
        set_held(&db, &held.id).await;
        for id in [
            done.id.as_str(),
            one_shot.as_str(),
            held.id.as_str(),
            "01NOSUCHBLOB00000000000000",
        ] {
            assert!(
                !db.extend_protected_blob_reservation(id, ago(60), later(86_400))
                    .await
                    .unwrap(),
                "{id}"
            );
        }
        assert_eq!(
            until_ms(&state_of(&db, CHANNEL, &held.id).await),
            until_ms(&held)
        );
    });
}

/// An extension to a deadline at or before `now` (whole milliseconds) is
/// `false` and changes nothing, even on a live row that a later deadline
/// extends
#[tokio::test]
async fn extend_refuses_a_deadline_not_after_now() {
    database_test!(|db| async move {
        let t = at_ms(10_000);
        let window = 7_200_000;
        let row = reserve_chunked(&db, 10, plus_ms(t, window)).await;

        for until in [t, plus_ms(t, -1), at_us(10_000, 999), at_ms(0)] {
            assert!(
                !db.extend_protected_blob_reservation(&row.id, t, until)
                    .await
                    .unwrap(),
                "{until:?}"
            );
            let stored = state_of(&db, CHANNEL, &row.id).await;
            assert_eq!(stored.state, ProtectedBlobState::Reserved);
            assert_eq!(until_ms(&stored), Some(millis(&plus_ms(t, window))));
        }
        // Below the stored precision `now` is the same millisecond as `t`
        assert!(!db
            .extend_protected_blob_reservation(&row.id, at_us(10_000, 999), t)
            .await
            .unwrap());

        // Control: one millisecond later is a real deadline and is taken
        assert!(db
            .extend_protected_blob_reservation(&row.id, t, plus_ms(t, 1))
            .await
            .unwrap());
        assert_eq!(
            until_ms(&state_of(&db, CHANNEL, &row.id).await),
            Some(millis(&plus_ms(t, 1)))
        );
        assert_eq!(reserved_bytes(&db, CHANNEL).await, 10);
    });
}

/// The idle mark takes a row only strictly past `reserved_until` (at
/// stored precision), once, and never a held or one-shot row; a bad day
/// is refused before anything changes
#[tokio::test]
async fn idle_mark_refused_before_reserved_until() {
    database_test!(|db| async move {
        let t = at_ms(10_000);
        let row = reserve_chunked(&db, 70, t).await;
        for now in [plus_ms(t, -1), t, at_us(10_000, 999)] {
            assert!(!db
                .mark_idle_protected_reservation(&row.id, now, DAY)
                .await
                .unwrap());
            assert_eq!(
                state_of(&db, CHANNEL, &row.id).await.state,
                ProtectedBlobState::Reserved
            );
            assert_eq!(reserved_bytes(&db, CHANNEL).await, 70);
            assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 0);
        }

        assert!(db
            .mark_idle_protected_reservation(&row.id, plus_ms(t, 1), DAY)
            .await
            .unwrap());
        let stored = state_of(&db, CHANNEL, &row.id).await;
        assert_eq!(stored.state, ProtectedBlobState::Deleted);
        assert_eq!(
            stored.deleted_reason,
            Some(ProtectedBlobDeletedReason::Orphan)
        );
        assert_eq!(reserved_bytes(&db, CHANNEL).await, 0);
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 70);

        // A second mark finds nothing and charges nothing
        assert!(!db
            .mark_idle_protected_reservation(&row.id, plus_ms(t, 2), DAY)
            .await
            .unwrap());
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 70);

        let held = reserve_chunked(&db, 5, t).await;
        set_held(&db, &held.id).await;
        let one_shot = reserved(&db, blob(CHANNEL, USER_A, DEVICE_1, 5)).await;
        for id in [
            held.id.as_str(),
            one_shot.as_str(),
            "01NOSUCHBLOB00000000000000",
        ] {
            assert!(
                !db.mark_idle_protected_reservation(id, later(86_400), DAY)
                    .await
                    .unwrap(),
                "{id}"
            );
        }
        assert_eq!(reserved_bytes(&db, CHANNEL).await, 10);
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 70);

        let live = reserve_chunked(&db, 5, t).await;
        for day in [0, -1, 2026_13_01, 2026_11_32, 1_000_000_000] {
            let error = db
                .mark_idle_protected_reservation(&live.id, later(86_400), day)
                .await
                .unwrap_err();
            assert!(
                matches!(error.error_type, ErrorType::InvalidOperation),
                "{day}"
            );
        }
        assert_eq!(
            state_of(&db, CHANNEL, &live.id).await.state,
            ProtectedBlobState::Reserved
        );
        assert_eq!(reserved_bytes(&db, CHANNEL).await, 15);
    });
}

/// N3: a part's (or complete's) extension and the idle mark race over one
/// row whose `reserved_until` each alone would accept. Exactly one wins,
/// every round, and the counters follow the winner.
#[tokio::test]
async fn extend_vs_idle_mark_exactly_one_wins() {
    database_test!(|db| async move {
        let (mut extended, mut idled) = (0_u32, 0_u32);
        let (mut live_bytes, mut released) = (0_i64, 0_i64);
        for round in 0..200_i64 {
            let t = at_ms(round * 10);
            let size = round + 1;
            let row = reserve_chunked(&db, size, t).await;
            let until = plus_ms(t, 7_200_000);

            let extend = db.extend_protected_blob_reservation(&row.id, t, until);
            let idle = db.mark_idle_protected_reservation(&row.id, plus_ms(t, 1), DAY);
            // Who is polled first alternates
            let (extend_won, idle_won) = if round % 2 == 0 {
                let (extend, idle) = futures::future::join(extend, idle).await;
                (extend.unwrap(), idle.unwrap())
            } else {
                let (idle, extend) = futures::future::join(idle, extend).await;
                (extend.unwrap(), idle.unwrap())
            };
            assert!(
                extend_won != idle_won,
                "round {round}: extend {extend_won}, idle mark {idle_won}"
            );

            let stored = state_of(&db, CHANNEL, &row.id).await;
            if extend_won {
                extended += 1;
                live_bytes += size;
                assert_eq!(stored.state, ProtectedBlobState::Reserved, "round {round}");
                assert_eq!(until_ms(&stored), Some(millis(&until)), "round {round}");
            } else {
                idled += 1;
                released += size;
                assert_eq!(stored.state, ProtectedBlobState::Deleted, "round {round}");
                assert_eq!(
                    stored.deleted_reason,
                    Some(ProtectedBlobDeletedReason::Orphan),
                    "round {round}"
                );
                assert_eq!(until_ms(&stored), Some(millis(&t)), "round {round}");
            }
            assert_eq!(
                reserved_bytes(&db, CHANNEL).await,
                live_bytes,
                "round {round}"
            );
            assert_eq!(
                released_on(&db, CHANNEL, USER_A, DAY).await,
                released,
                "round {round}"
            );
        }
        eprintln!("extend_vs_idle_mark_exactly_one_wins: extend {extended}, idle mark {idled}");
        assert_eq!(extended + idled, 200);
        // The Reference driver finishes whichever is polled first, so both
        // outcomes must have happened there
        match &db {
            Database::Reference(_) => assert!(extended > 0 && idled > 0),
            #[cfg(feature = "mongodb")]
            Database::MongoDb(_) => {}
        }
    });
}

/// The 6 h listing never lists a chunked `Reserved` row, live or idle;
/// chunked `Uploaded` rows and one-shot rows stay in it
#[tokio::test]
async fn stale_listing_excludes_live_chunked_reserved() {
    database_test!(|db| async move {
        let old = at_ms(0);
        let one_shot_reserved = row_at(1, ProtectedBlobState::Reserved, old);
        let one_shot_uploaded = row_at(2, ProtectedBlobState::Uploaded, old);
        let chunked_live = ProtectedChannelBlob {
            chunked: true,
            reserved_until: Some(later(86_400)),
            ..row_at(3, ProtectedBlobState::Reserved, old)
        };
        let chunked_idle = ProtectedChannelBlob {
            chunked: true,
            reserved_until: Some(at_ms(1)),
            ..row_at(4, ProtectedBlobState::Reserved, old)
        };
        let chunked_uploaded = ProtectedChannelBlob {
            chunked: true,
            reserved_until: Some(at_ms(1)),
            ..row_at(5, ProtectedBlobState::Uploaded, old)
        };
        for row in [
            &one_shot_reserved,
            &one_shot_uploaded,
            &chunked_live,
            &chunked_idle,
            &chunked_uploaded,
        ] {
            put_row(&db, row).await;
        }

        let listed = db
            .fetch_stale_protected_blobs(at_ms(1_000), None, 100)
            .await
            .unwrap();
        assert_eq!(
            chunked_ids(&listed),
            vec![
                one_shot_reserved.id.clone(),
                one_shot_uploaded.id.clone(),
                chunked_uploaded.id.clone()
            ]
        );
        let after = (old, one_shot_reserved.id.clone());
        let listed = db
            .fetch_stale_protected_blobs(at_ms(1_000), Some(after), 100)
            .await
            .unwrap();
        assert_eq!(
            chunked_ids(&listed),
            vec![one_shot_uploaded.id.clone(), chunked_uploaded.id.clone()]
        );

        // The idle row is the idle listing's alone
        let idle = db
            .fetch_idle_chunked_reservations(at_ms(2), None, 100)
            .await
            .unwrap();
        assert_eq!(chunked_ids(&idle), vec![chunked_idle.id.clone()]);
    });
}

/// N2: a row created with no part after it is idle once the window has
/// passed (and not at its end), whatever its `updated_at`, and taking it
/// returns the pool. The listing pages by `(reserved_until, _id)` and
/// lists only unheld chunked `Reserved` rows; the access pass's page lists
/// every live chunked reservation by id.
#[tokio::test]
async fn idle_listing_finds_no_part_row_after_window() {
    database_test!(|db| async move {
        let created = at_ms(1_000_000);
        let window = 7_200_000;
        let deadline = plus_ms(created, window);
        let row = reserve_chunked(&db, 500, deadline).await;

        for now in [plus_ms(deadline, -1), deadline] {
            assert!(db
                .fetch_idle_chunked_reservations(now, None, 10)
                .await
                .unwrap()
                .is_empty());
        }
        let idle = db
            .fetch_idle_chunked_reservations(plus_ms(deadline, 1), None, 10)
            .await
            .unwrap();
        assert_eq!(chunked_ids(&idle), vec![row.id.clone()]);
        // The 6 h listing never sees it, however late
        assert!(db
            .fetch_stale_protected_blobs(later(86_400), None, 10)
            .await
            .unwrap()
            .is_empty());

        assert_eq!(reserved_bytes(&db, CHANNEL).await, 500);
        assert!(db
            .mark_idle_protected_reservation(&idle[0].id, plus_ms(deadline, 1), DAY)
            .await
            .unwrap());
        assert_eq!(reserved_bytes(&db, CHANNEL).await, 0);
        assert!(db
            .fetch_idle_chunked_reservations(later(86_400), None, 10)
            .await
            .unwrap()
            .is_empty());

        // Pairs share a `reserved_until`: the id breaks the tie
        let mut rows = Vec::new();
        for n in 0..6_usize {
            let row = ProtectedChannelBlob {
                chunked: true,
                reserved_until: Some(at_ms(100 + n as i64 / 2)),
                ..row_at(10 + n, ProtectedBlobState::Reserved, at_ms(0))
            };
            put_row(&db, &row).await;
            rows.push(row);
        }
        let held = ProtectedChannelBlob {
            held: true,
            chunked: true,
            reserved_until: Some(at_ms(100)),
            ..row_at(20, ProtectedBlobState::Reserved, at_ms(0))
        };
        let uploaded_row = ProtectedChannelBlob {
            chunked: true,
            reserved_until: Some(at_ms(100)),
            ..row_at(21, ProtectedBlobState::Uploaded, at_ms(0))
        };
        let one_shot = row_at(22, ProtectedBlobState::Reserved, at_ms(0));
        let live = ProtectedChannelBlob {
            chunked: true,
            reserved_until: Some(later(86_400)),
            ..row_at(23, ProtectedBlobState::Reserved, at_ms(0))
        };
        for row in [&held, &uploaded_row, &one_shot, &live] {
            put_row(&db, row).await;
        }

        let now = at_ms(1_000);
        let first = db
            .fetch_idle_chunked_reservations(now, None, 4)
            .await
            .unwrap();
        assert_eq!(chunked_ids(&first), chunked_ids(&rows[..4]));
        let last = first.last().unwrap();
        let cursor = (last.reserved_until.unwrap(), last.id.clone());
        let second = db
            .fetch_idle_chunked_reservations(now, Some(cursor), 4)
            .await
            .unwrap();
        assert_eq!(chunked_ids(&second), chunked_ids(&rows[4..]));
        assert!(db
            .fetch_idle_chunked_reservations(now, None, 0)
            .await
            .unwrap()
            .is_empty());

        let mut every: Vec<String> = chunked_ids(&rows);
        every.push(live.id.clone());
        let page = db.fetch_chunked_reservations_page(None, 100).await.unwrap();
        assert_eq!(chunked_ids(&page), every);
        let page = db
            .fetch_chunked_reservations_page(Some(rows[2].id.clone()), 2)
            .await
            .unwrap();
        assert_eq!(chunked_ids(&page), chunked_ids(&rows[3..5]));
    });
}

/// Racing chunked reservations, 5 GB ones included, never pass the pool
/// or an uploader's share: the declared size is reserved in full at create
#[tokio::test]
async fn racing_chunked_reservations_never_exceed_pool_or_share() {
    database_test!(|db| async move {
        let until = later(7_200);

        // 12 users race for room for 5
        let rows: Vec<ProtectedChannelBlob> = (0..12)
            .map(|n| chunked(CHANNEL, &format!("01RACEUSER{n:016}"), 100, until))
            .collect();
        let results = futures::future::join_all(
            rows.iter()
                .map(|row| db.insert_protected_blob_reserved(row, 500, 100)),
        )
        .await;
        for result in &results {
            if let Err(error) = result {
                assert!(
                    matches!(error.error_type, ErrorType::ProtectedStorageFull { .. }),
                    "{error:?}"
                );
            }
        }
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 5);
        assert_eq!(reserved_bytes(&db, CHANNEL).await, 500);

        // One uploader racing 8 against a share of 3 (30% of 1000)
        let rows: Vec<ProtectedChannelBlob> = (0..8)
            .map(|_| chunked(OTHER_CHANNEL, USER_A, 100, until))
            .collect();
        let results = futures::future::join_all(
            rows.iter()
                .map(|row| db.insert_protected_blob_reserved(row, 1_000, 30)),
        )
        .await;
        assert!(results.iter().all(|result| match result {
            Ok(()) => true,
            Err(error) => is_share_full(error, 300, 300),
        }));
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 3);
        assert_eq!(reserved_bytes(&db, OTHER_CHANNEL).await, 300);

        // Design 4.2.4: two 5 GB slots at a 50% share allow 5_000_000_000,
        // below one 5 GB upload's ciphertext; 4 GB uploads fit one at a time
        let pool = 2 * 5_000_000_000_i64;
        let rows: Vec<ProtectedChannelBlob> = (0..4)
            .map(|_| chunked(THIRD_CHANNEL, USER_B, CIPHERTEXT_5GB, until))
            .collect();
        let results = futures::future::join_all(
            rows.iter()
                .map(|row| db.insert_protected_blob_reserved(row, pool, 50)),
        )
        .await;
        for result in &results {
            let error = result.as_ref().unwrap_err();
            assert!(is_share_full(error, 0, 5_000_000_000), "{error:?}");
        }
        assert_eq!(reserved_bytes(&db, THIRD_CHANNEL).await, 0);

        let rows: Vec<ProtectedChannelBlob> = (0..4)
            .map(|_| chunked(THIRD_CHANNEL, USER_B, 4_000_000_000, until))
            .collect();
        let results = futures::future::join_all(
            rows.iter()
                .map(|row| db.insert_protected_blob_reserved(row, pool, 50)),
        )
        .await;
        assert!(results.iter().all(|result| match result {
            Ok(()) => true,
            Err(error) => is_share_full(error, 4_000_000_000, 5_000_000_000),
        }));
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(reserved_bytes(&db, THIRD_CHANNEL).await, 4_000_000_000);
    });
}

/// The idle, single and owner releases each charge the uploader's counter
/// for (channel, user, day); a self-abort (`mark_protected_blob_deleted`)
/// does not. The counter document expires at the end of the day plus two
/// days (a BSON date on Mongo).
#[tokio::test]
async fn releases_charge_daily_counter() {
    database_test!(|db| async move {
        let t = at_ms(10_000);

        let idle = reserve_chunked(&db, 100, t).await;
        assert!(db
            .mark_idle_protected_reservation(&idle.id, plus_ms(t, 1), DAY)
            .await
            .unwrap());
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 100);

        let expired = reserve_chunked(&db, 20, later(7_200)).await;
        assert!(db
            .release_chunked_protected_reservation(
                &expired.id,
                ProtectedBlobDeletedReason::Aborted,
                DAY
            )
            .await
            .unwrap());
        let stored = state_of(&db, CHANNEL, &expired.id).await;
        assert_eq!(stored.state, ProtectedBlobState::Deleted);
        assert_eq!(
            stored.deleted_reason,
            Some(ProtectedBlobDeletedReason::Aborted)
        );
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 120);
        // Released once
        assert!(!db
            .release_chunked_protected_reservation(
                &expired.id,
                ProtectedBlobDeletedReason::Aborted,
                DAY
            )
            .await
            .unwrap());

        // Nothing else is a chunked reservation to release
        let done = reserve_chunked(&db, 1, later(7_200)).await;
        db.mark_protected_blob_uploaded(&done.id).await.unwrap();
        let sent = reserve_chunked(&db, 2, later(7_200)).await;
        db.mark_protected_blob_uploaded(&sent.id).await.unwrap();
        db.claim_protected_blobs(
            CHANNEL,
            USER_A,
            DEVICE_1,
            "01MESSAGE1",
            std::slice::from_ref(&sent.id),
        )
        .await
        .unwrap();
        let one_shot = reserved(&db, blob(CHANNEL, USER_A, DEVICE_1, 4)).await;
        for id in [
            done.id.as_str(),
            sent.id.as_str(),
            one_shot.as_str(),
            "01NOSUCHBLOB00000000000000",
        ] {
            assert!(
                !db.release_chunked_protected_reservation(
                    id,
                    ProtectedBlobDeletedReason::Aborted,
                    DAY
                )
                .await
                .unwrap(),
                "{id}"
            );
        }
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 120);

        reserve_chunked(&db, 3, later(7_200)).await;
        assert_eq!(
            db.release_chunked_protected_reservations_for_channel(CHANNEL, DAY)
                .await
                .unwrap(),
            1
        );
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 123);

        // A self-abort releases the bytes and is not charged (OQ-5)
        let mine = reserve_chunked(&db, 1_000, later(7_200)).await;
        db.mark_protected_blob_deleted(&mine.id, ProtectedBlobDeletedReason::Aborted)
            .await
            .unwrap();
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 123);
        assert_eq!(reserved_bytes(&db, CHANNEL).await, 4);

        // One counter per uploader, channel and day
        let theirs = chunked(CHANNEL, USER_B, 7, later(7_200));
        db.insert_protected_blob_reserved(&theirs, LOTS, 100)
            .await
            .unwrap();
        assert!(db
            .release_chunked_protected_reservation(
                &theirs.id,
                ProtectedBlobDeletedReason::Aborted,
                NEXT_DAY
            )
            .await
            .unwrap());
        assert_eq!(released_on(&db, CHANNEL, USER_B, NEXT_DAY).await, 7);
        assert_eq!(released_on(&db, CHANNEL, USER_B, DAY).await, 0);
        assert_eq!(released_on(&db, CHANNEL, USER_A, NEXT_DAY).await, 0);
        assert_eq!(released_on(&db, OTHER_CHANNEL, USER_A, DAY).await, 0);

        // A day that is not a yyyymmdd
        for day in [0, 2026_00_01] {
            let error = db
                .fetch_protected_upload_released_bytes(CHANNEL, USER_A, day)
                .await
                .unwrap_err();
            assert!(matches!(error.error_type, ErrorType::InvalidOperation));
            let live = reserve_chunked(&db, 1, later(7_200)).await;
            let error = db
                .release_chunked_protected_reservation(
                    &live.id,
                    ProtectedBlobDeletedReason::Aborted,
                    day,
                )
                .await
                .unwrap_err();
            assert!(matches!(error.error_type, ErrorType::InvalidOperation));
            assert_eq!(
                state_of(&db, CHANNEL, &live.id).await.state,
                ProtectedBlobState::Reserved
            );
        }

        // The stored counter: 2026-11-28 expires at 2026-12-01T00:00:00Z
        let key = crate::ProtectedUploadRelease::key(CHANNEL, USER_A, DAY);
        let expires_ms = 1_796_083_200_000_i64;
        match &db {
            Database::Reference(reference) => {
                let counters = reference.protected_upload_releases.lock().await;
                let counter = counters.get(&key).unwrap();
                assert_eq!(counter.id, key);
                assert_eq!(counter.channel_id, CHANNEL);
                assert_eq!(counter.user_id, USER_A);
                assert_eq!(counter.day, DAY);
                assert_eq!(counter.bytes, 123);
                assert_eq!(millis(&counter.expires_at), expires_ms);
            }
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                let row = mongo
                    .col::<bson::Document>("protected_upload_releases")
                    .find_one(doc! { "_id": &key })
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(row.get_str("channel_id").unwrap(), CHANNEL);
                assert_eq!(row.get_str("user_id").unwrap(), USER_A);
                assert_eq!(row.get_i32("day").unwrap(), DAY);
                assert_eq!(row.get("bytes"), Some(&bson::Bson::Int64(123)));
                match row.get("expires_at") {
                    Some(bson::Bson::DateTime(at)) => {
                        assert_eq!(at.timestamp_millis(), expires_ms)
                    }
                    other => panic!("expires_at must be a BSON date for the TTL index: {other:?}"),
                }
            }
        }
    });
}

/// The owner's release moves exactly the unheld chunked `Reserved` rows of
/// its channel, in pages, releases their bytes and charges each uploader;
/// a second call moves nothing
#[tokio::test]
async fn owner_bulk_release_only_chunked_reserved_unheld() {
    database_test!(|db| async move {
        let until = later(7_200);
        let a1 = chunked(CHANNEL, USER_A, 10, until);
        let a2 = chunked(CHANNEL, USER_A, 20, until);
        let b1 = chunked(CHANNEL, USER_B, 40, until);
        for row in [&a1, &a2, &b1] {
            db.insert_protected_blob_reserved(row, LOTS, 100)
                .await
                .unwrap();
        }
        let held = reserve_chunked(&db, 1, until).await;
        set_held(&db, &held.id).await;
        let done = reserve_chunked(&db, 2, until).await;
        db.mark_protected_blob_uploaded(&done.id).await.unwrap();
        let sent = reserve_chunked(&db, 4, until).await;
        db.mark_protected_blob_uploaded(&sent.id).await.unwrap();
        db.claim_protected_blobs(
            CHANNEL,
            USER_A,
            DEVICE_1,
            "01MESSAGE1",
            std::slice::from_ref(&sent.id),
        )
        .await
        .unwrap();
        let one_shot = reserved(&db, blob(CHANNEL, USER_A, DEVICE_1, 8)).await;
        let elsewhere = chunked(OTHER_CHANNEL, USER_A, 16, until);
        db.insert_protected_blob_reserved(&elsewhere, LOTS, 100)
            .await
            .unwrap();

        let before = db.fetch_protected_storage(CHANNEL).await.unwrap();
        let moved = with_mark_page(
            2,
            db.release_chunked_protected_reservations_for_channel(CHANNEL, DAY),
        )
        .await
        .unwrap();
        assert_eq!(moved, 3);

        for row in [&a1, &a2, &b1] {
            let stored = state_of(&db, CHANNEL, &row.id).await;
            assert_eq!(stored.state, ProtectedBlobState::Deleted);
            assert_eq!(
                stored.deleted_reason,
                Some(ProtectedBlobDeletedReason::Aborted)
            );
        }
        for (id, channel_id, state) in [
            (&held.id, CHANNEL, ProtectedBlobState::Reserved),
            (&done.id, CHANNEL, ProtectedBlobState::Uploaded),
            (&sent.id, CHANNEL, ProtectedBlobState::Attached),
            (&one_shot, CHANNEL, ProtectedBlobState::Reserved),
            (&elsewhere.id, OTHER_CHANNEL, ProtectedBlobState::Reserved),
        ] {
            assert_eq!(state_of(&db, channel_id, id).await.state, state, "{id}");
        }

        let after = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!(after.reserved, before.reserved - 70);
        assert_eq!(after.used, before.used);
        assert_eq!(reserved_bytes(&db, OTHER_CHANNEL).await, 16);
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 30);
        assert_eq!(released_on(&db, CHANNEL, USER_B, DAY).await, 40);
        assert_eq!(released_on(&db, OTHER_CHANNEL, USER_A, DAY).await, 0);

        assert_eq!(
            db.release_chunked_protected_reservations_for_channel(CHANNEL, DAY)
                .await
                .unwrap(),
            0
        );
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 30);
        assert_eq!(reserved_bytes(&db, CHANNEL).await, after.reserved);
    });
}

/// A held chunked reservation past its time is never extended, marked
/// idle, released one by one or in bulk, or listed
#[tokio::test]
async fn held_chunked_row_never_released() {
    database_test!(|db| async move {
        let t = at_ms(10_000);
        let row = reserve_chunked(&db, 50, t).await;
        set_held(&db, &row.id).await;
        let late = later(86_400);

        assert!(!db
            .extend_protected_blob_reservation(&row.id, t, late)
            .await
            .unwrap());
        assert!(!db
            .mark_idle_protected_reservation(&row.id, late, DAY)
            .await
            .unwrap());
        assert!(!db
            .release_chunked_protected_reservation(
                &row.id,
                ProtectedBlobDeletedReason::Aborted,
                DAY
            )
            .await
            .unwrap());
        assert_eq!(
            db.release_chunked_protected_reservations_for_channel(CHANNEL, DAY)
                .await
                .unwrap(),
            0
        );
        assert!(db
            .fetch_idle_chunked_reservations(late, None, 10)
            .await
            .unwrap()
            .is_empty());
        assert!(db
            .fetch_chunked_reservations_page(None, 10)
            .await
            .unwrap()
            .is_empty());

        let stored = state_of(&db, CHANNEL, &row.id).await;
        assert_eq!(stored.state, ProtectedBlobState::Reserved);
        assert!(stored.held);
        assert_eq!(stored.deleted_reason, None);
        assert_eq!(until_ms(&stored), Some(millis(&t)));
        assert_eq!(reserved_bytes(&db, CHANNEL).await, 50);
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 0);
    });
}

#[test]
fn release_key_is_length_prefixed_and_expiry_is_day_end_plus_two() {
    use super::ops::release_expires_at;
    use crate::ProtectedUploadRelease as Release;

    assert_eq!(Release::key("C1", "U1", DAY), "r:2:C1:2:U1:20261128");
    let keys = [
        Release::key("A:1", "B", DAY),
        Release::key("A", "1:B", DAY),
        Release::key("A", "B", DAY),
        Release::key("B", "A", DAY),
        Release::key("A", "B", NEXT_DAY),
    ];
    let distinct: std::collections::BTreeSet<&String> = keys.iter().collect();
    assert_eq!(distinct.len(), keys.len(), "{keys:?}");

    // The day's midnight plus three days: 2026-11-28, a leap day, the epoch
    for (day, expected_ms) in [
        (2026_11_28, 1_796_083_200_000_i64),
        (2024_02_29, 1_709_424_000_000_i64),
        (1970_01_01, 259_200_000_i64),
    ] {
        assert_eq!(
            millis(&release_expires_at(day).unwrap()),
            expected_ms,
            "{day}"
        );
    }
    for day in [0, 2026_13_01, 2026_11_00, 2026_11_32] {
        assert!(release_expires_at(day).is_err(), "{day}");
    }
}

/// The shared UTC day: the last millisecond before a UTC midnight is the
/// old day and the midnight itself the new one, across a month, a year
/// and a leap day, and every day it gives is one the counters accept
#[test]
fn release_day_is_the_utc_day_across_midnight() {
    use super::ops::release_expires_at;
    use crate::release_day;

    let at = |ms: i64| {
        Timestamp::UNIX_EPOCH
            .checked_add(Duration::milliseconds(ms))
            .unwrap()
    };
    const DAY_MS: i64 = 86_400_000;

    // (UTC midnight in unix ms, the day before it, the day from it)
    for (midnight, before, from) in [
        (0_i64, None, 1970_01_01),
        (1_795_824_000_000, Some(2026_11_27), 2026_11_28),
        (1_796_083_200_000, Some(2026_11_30), 2026_12_01),
        (1_767_225_600_000, Some(2025_12_31), 2026_01_01),
        (1_709_164_800_000, Some(2024_02_28), 2024_02_29),
        (1_709_251_200_000, Some(2024_02_29), 2024_03_01),
    ] {
        if let Some(before) = before {
            assert_eq!(release_day(&at(midnight - 1)), before, "{midnight} - 1");
        }
        assert_eq!(release_day(&at(midnight)), from, "{midnight}");
        assert_eq!(release_day(&at(midnight + DAY_MS - 1)), from, "{midnight}");

        // The counter of that day expires three midnights on
        assert_eq!(
            millis(&release_expires_at(from).unwrap()),
            midnight + 3 * DAY_MS,
            "{from}"
        );
    }

    // Sub-millisecond time before a midnight is still the old day
    let just_before = at(1_795_824_000_000 - 1)
        .checked_add(Duration::microseconds(999))
        .unwrap();
    assert_eq!(release_day(&just_before), 2026_11_27);
    assert!(release_day(&Timestamp::now_utc()) >= 2026_01_01);
}

// ---------------------------------------------------------------------------
// Self-aborts (Phase 4 slice 3): the uploader's own abort of a chunked
// reservation, counted per (channel, user, day) and charged past the free
// allowance its caller passes
// ---------------------------------------------------------------------------

async fn self_abort(db: &Database, id: &str, day: i32, free_aborts: i64) -> bool {
    db.self_abort_chunked_protected_reservation(id, day, free_aborts)
        .await
        .unwrap()
}

async fn self_aborts_on(db: &Database, channel_id: &str, user_id: &str, day: i32) -> i64 {
    db.fetch_protected_upload_self_aborts(channel_id, user_id, day)
        .await
        .unwrap()
}

/// `(used, reserved, version)` of a channel's storage document
async fn storage_of(db: &Database, channel_id: &str) -> (i64, i64, i64) {
    let storage = db.fetch_protected_storage(channel_id).await.unwrap();
    (storage.used, storage.reserved, storage.version)
}

/// A counter without `self_aborts` (every one slice 2 wrote) reads 0, as a
/// struct and through both drivers, and its first self-abort is a free one
#[tokio::test]
async fn self_aborts_absent_on_old_rows() {
    database_test!(|db| async move {
        let key = crate::ProtectedUploadRelease::key(CHANNEL, USER_A, DAY);
        let counter = crate::ProtectedUploadRelease {
            id: key.clone(),
            channel_id: CHANNEL.to_string(),
            user_id: USER_A.to_string(),
            day: DAY,
            bytes: 5,
            self_aborts: 2,
            expires_at: at_ms(0),
        };
        let mut value = serde_json::to_value(&counter).unwrap();
        assert_eq!(value.get("self_aborts"), Some(&serde_json::json!(2)));
        value.as_object_mut().unwrap().remove("self_aborts");
        let read: crate::ProtectedUploadRelease = serde_json::from_value(value).unwrap();
        assert_eq!(read.self_aborts, 0);
        assert_eq!(read.bytes, 5);

        // Nothing stored
        assert_eq!(self_aborts_on(&db, CHANNEL, USER_A, DAY).await, 0);

        // A counter only another release wrote: on Mongo it has no field
        let old = reserve_chunked(&db, 100, later(7_200)).await;
        assert!(db
            .release_chunked_protected_reservation(
                &old.id,
                ProtectedBlobDeletedReason::Aborted,
                DAY
            )
            .await
            .unwrap());
        #[cfg(feature = "mongodb")]
        if let Database::MongoDb(mongo) = &db {
            let row = mongo
                .col::<bson::Document>("protected_upload_releases")
                .find_one(doc! { "_id": &key })
                .await
                .unwrap()
                .unwrap();
            assert!(row.get("self_aborts").is_none(), "{row}");
        }
        assert_eq!(self_aborts_on(&db, CHANNEL, USER_A, DAY).await, 0);
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 100);

        // Its first self-abort is free, the next one is charged
        let mine = reserve_chunked(&db, 30, later(7_200)).await;
        assert!(self_abort(&db, &mine.id, DAY, 1).await);
        assert_eq!(self_aborts_on(&db, CHANNEL, USER_A, DAY).await, 1);
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 100);
        let again = reserve_chunked(&db, 7, later(7_200)).await;
        assert!(self_abort(&db, &again.id, DAY, 1).await);
        assert_eq!(self_aborts_on(&db, CHANNEL, USER_A, DAY).await, 2);
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 107);

        // A day that is not a yyyymmdd
        for day in [0, 2026_00_01] {
            let error = db
                .fetch_protected_upload_self_aborts(CHANNEL, USER_A, day)
                .await
                .unwrap_err();
            assert!(matches!(error.error_type, ErrorType::InvalidOperation));
        }
    });
}

/// The first `free_aborts` self-aborts of a (channel, user, day) charge
/// nothing and every later one charges its row's size, into the same
/// `bytes` the other releases add to
#[tokio::test]
async fn self_abort_free_then_charged() {
    database_test!(|db| async move {
        let until = later(7_200);

        // One free a day
        let mut charged = 0;
        for (n, size) in [100_i64, 20, 3].into_iter().enumerate() {
            let row = reserve_chunked(&db, size, until).await;
            assert_eq!(reserved_bytes(&db, CHANNEL).await, size);
            assert!(self_abort(&db, &row.id, DAY, 1).await);
            let stored = state_of(&db, CHANNEL, &row.id).await;
            assert_eq!(stored.state, ProtectedBlobState::Deleted);
            assert_eq!(
                stored.deleted_reason,
                Some(ProtectedBlobDeletedReason::Aborted)
            );
            if n >= 1 {
                charged += size;
            }
            assert_eq!(reserved_bytes(&db, CHANNEL).await, 0);
            assert_eq!(
                self_aborts_on(&db, CHANNEL, USER_A, DAY).await,
                n as i64 + 1
            );
            assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, charged, "{n}");
        }
        assert_eq!(charged, 23);

        // The idle pass adds to the same bytes and is no self-abort
        let t = at_ms(10_000);
        let idle = reserve_chunked(&db, 1_000, t).await;
        assert!(db
            .mark_idle_protected_reservation(&idle.id, plus_ms(t, 1), DAY)
            .await
            .unwrap());
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 1_023);
        assert_eq!(self_aborts_on(&db, CHANNEL, USER_A, DAY).await, 3);

        // Three free: another uploader has a counter of their own
        let mut charged = 0;
        for (n, size) in [1_i64, 2, 4, 8, 16].into_iter().enumerate() {
            let row = chunked(CHANNEL, USER_B, size, until);
            db.insert_protected_blob_reserved(&row, LOTS, 100)
                .await
                .unwrap();
            assert!(self_abort(&db, &row.id, DAY, 3).await);
            if n >= 3 {
                charged += size;
            }
            assert_eq!(released_on(&db, CHANNEL, USER_B, DAY).await, charged, "{n}");
        }
        assert_eq!(charged, 24);
        assert_eq!(self_aborts_on(&db, CHANNEL, USER_B, DAY).await, 5);

        // None free: charged from the first, in another channel's counter
        for (free_aborts, total) in [(0, 9), (-1, 18)] {
            let row = chunked(OTHER_CHANNEL, USER_A, 9, until);
            db.insert_protected_blob_reserved(&row, LOTS, 100)
                .await
                .unwrap();
            assert!(self_abort(&db, &row.id, DAY, free_aborts).await);
            assert_eq!(released_on(&db, OTHER_CHANNEL, USER_A, DAY).await, total);
        }
        assert_eq!(self_aborts_on(&db, OTHER_CHANNEL, USER_A, DAY).await, 2);

        // The next day starts fresh
        let tomorrow = reserve_chunked(&db, 50, until).await;
        assert!(self_abort(&db, &tomorrow.id, NEXT_DAY, 1).await);
        assert_eq!(self_aborts_on(&db, CHANNEL, USER_A, NEXT_DAY).await, 1);
        assert_eq!(released_on(&db, CHANNEL, USER_A, NEXT_DAY).await, 0);
        assert_eq!(self_aborts_on(&db, CHANNEL, USER_A, DAY).await, 3);
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 1_023);

        // The counter a free abort created: 2026-11-29 expires at
        // 2026-12-02T00:00:00Z, and `bytes` is stored though nothing was
        // charged
        let key = crate::ProtectedUploadRelease::key(CHANNEL, USER_A, NEXT_DAY);
        let expires_ms = 1_796_169_600_000_i64;
        match &db {
            Database::Reference(reference) => {
                let counters = reference.protected_upload_releases.lock().await;
                let counter = counters.get(&key).unwrap();
                assert_eq!(counter.id, key);
                assert_eq!(counter.channel_id, CHANNEL);
                assert_eq!(counter.user_id, USER_A);
                assert_eq!(counter.day, NEXT_DAY);
                assert_eq!(counter.bytes, 0);
                assert_eq!(counter.self_aborts, 1);
                assert_eq!(millis(&counter.expires_at), expires_ms);
            }
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                let row = mongo
                    .col::<bson::Document>("protected_upload_releases")
                    .find_one(doc! { "_id": &key })
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(row.get_str("channel_id").unwrap(), CHANNEL);
                assert_eq!(row.get_str("user_id").unwrap(), USER_A);
                assert_eq!(row.get_i32("day").unwrap(), NEXT_DAY);
                assert_eq!(row.get("bytes"), Some(&bson::Bson::Int64(0)));
                assert_eq!(row.get("self_aborts"), Some(&bson::Bson::Int64(1)));
                match row.get("expires_at") {
                    Some(bson::Bson::DateTime(at)) => {
                        assert_eq!(at.timestamp_millis(), expires_ms)
                    }
                    other => panic!("expires_at must be a BSON date for the TTL index: {other:?}"),
                }
            }
        }
    });
}

/// A self-abort takes the row's bytes out of `reserved` once (one version
/// bump, `used` untouched); a second call, and every loser of a race over
/// the one row, changes nothing and counts nothing
#[tokio::test]
async fn self_abort_releases_reserved_exactly_once() {
    database_test!(|db| async move {
        let until = later(7_200);
        let first = reserve_chunked(&db, 50, until).await;
        let second = reserve_chunked(&db, 70, until).await;
        uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 5)).await;
        let (used, reserved_before, version) = storage_of(&db, CHANNEL).await;
        assert_eq!((used, reserved_before), (5, 120));

        assert!(self_abort(&db, &first.id, DAY, 1).await);
        assert_eq!(storage_of(&db, CHANNEL).await, (5, 70, version + 1));

        for free_aborts in [0, 1] {
            assert!(!self_abort(&db, &first.id, DAY, free_aborts).await);
        }
        assert_eq!(storage_of(&db, CHANNEL).await, (5, 70, version + 1));
        assert_eq!(self_aborts_on(&db, CHANNEL, USER_A, DAY).await, 1);
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 0);

        // Racing aborts of one row: one wins, and it is charged once
        let results = futures::future::join_all(
            (0..8).map(|_| db.self_abort_chunked_protected_reservation(&second.id, DAY, 0)),
        )
        .await;
        let won = results
            .into_iter()
            .filter(|result| *result.as_ref().unwrap())
            .count();
        assert_eq!(won, 1);
        assert_eq!(storage_of(&db, CHANNEL).await, (5, 0, version + 2));
        assert_eq!(self_aborts_on(&db, CHANNEL, USER_A, DAY).await, 2);
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 70);

        // Nothing is left for the other releases
        assert!(!db
            .release_chunked_protected_reservation(
                &second.id,
                ProtectedBlobDeletedReason::Aborted,
                DAY
            )
            .await
            .unwrap());
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 70);
        assert_eq!(storage_of(&db, CHANNEL).await, (5, 0, version + 2));
    });
}

/// Only a `Reserved`, chunked, unheld row is self-aborted: an uploaded, an
/// attached, a held, a one-shot, a deleted and an unknown one are `false`
/// with the row, the storage counters and the release counter untouched
#[tokio::test]
async fn self_abort_refuses_uploaded_attached_held_and_one_shot() {
    database_test!(|db| async move {
        let until = later(7_200);
        let done = reserve_chunked(&db, 1, until).await;
        db.mark_protected_blob_uploaded(&done.id).await.unwrap();
        let sent = reserve_chunked(&db, 2, until).await;
        db.mark_protected_blob_uploaded(&sent.id).await.unwrap();
        db.claim_protected_blobs(
            CHANNEL,
            USER_A,
            DEVICE_1,
            "01MESSAGE1",
            std::slice::from_ref(&sent.id),
        )
        .await
        .unwrap();
        let held = reserve_chunked(&db, 4, until).await;
        set_held(&db, &held.id).await;
        let one_shot = reserved(&db, blob(CHANNEL, USER_A, DEVICE_1, 8)).await;
        let gone = reserve_chunked(&db, 16, until).await;
        db.mark_protected_blob_deleted(&gone.id, ProtectedBlobDeletedReason::Orphan)
            .await
            .unwrap();

        let before = storage_of(&db, CHANNEL).await;
        assert_eq!((before.0, before.1), (3, 12));

        for (id, state, reason) in [
            (done.id.as_str(), ProtectedBlobState::Uploaded, None),
            (sent.id.as_str(), ProtectedBlobState::Attached, None),
            (held.id.as_str(), ProtectedBlobState::Reserved, None),
            (one_shot.as_str(), ProtectedBlobState::Reserved, None),
            (
                gone.id.as_str(),
                ProtectedBlobState::Deleted,
                Some(ProtectedBlobDeletedReason::Orphan),
            ),
        ] {
            for free_aborts in [0, 1] {
                assert!(!self_abort(&db, id, DAY, free_aborts).await, "{id}");
            }
            let stored = state_of(&db, CHANNEL, id).await;
            assert_eq!(stored.state, state, "{id}");
            assert_eq!(stored.deleted_reason, reason, "{id}");
        }
        assert!(!self_abort(&db, "01NOSUCHBLOB00000000000000", DAY, 0).await);
        assert!(state_of(&db, CHANNEL, &held.id).await.held);

        assert_eq!(storage_of(&db, CHANNEL).await, before);
        assert_eq!(self_aborts_on(&db, CHANNEL, USER_A, DAY).await, 0);
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 0);

        // No counter document was written by a refusal
        let key = crate::ProtectedUploadRelease::key(CHANNEL, USER_A, DAY);
        match &db {
            Database::Reference(reference) => {
                assert!(!reference
                    .protected_upload_releases
                    .lock()
                    .await
                    .contains_key(&key));
            }
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                let row = mongo
                    .col::<bson::Document>("protected_upload_releases")
                    .find_one(doc! { "_id": &key })
                    .await
                    .unwrap();
                assert!(row.is_none(), "{row:?}");
            }
        }

        // A day that is not a yyyymmdd: refused before anything is read
        let live = reserve_chunked(&db, 32, until).await;
        for day in [0, 2026_00_01] {
            let error = db
                .self_abort_chunked_protected_reservation(&live.id, day, 1)
                .await
                .unwrap_err();
            assert!(matches!(error.error_type, ErrorType::InvalidOperation));
            assert_eq!(
                state_of(&db, CHANNEL, &live.id).await.state,
                ProtectedBlobState::Reserved
            );
        }
        assert_eq!(reserved_bytes(&db, CHANNEL).await, 44);
        assert!(self_abort(&db, &live.id, DAY, 1).await);
        assert_eq!(reserved_bytes(&db, CHANNEL).await, 12);
    });
}

/// Racing self-aborts of distinct reservations of one member: every one is
/// counted, and exactly those past the free allowance are charged
#[tokio::test]
async fn self_abort_count_is_exact_under_races() {
    database_test!(|db| async move {
        const RACERS: usize = 8;
        let until = later(7_200);

        // Equal sizes, three free: five are charged
        let rows: Vec<ProtectedChannelBlob> = (0..RACERS)
            .map(|_| chunked(CHANNEL, USER_A, 7, until))
            .collect();
        for row in &rows {
            db.insert_protected_blob_reserved(row, LOTS, 100)
                .await
                .unwrap();
        }
        assert_eq!(reserved_bytes(&db, CHANNEL).await, 56);
        let results = futures::future::join_all(
            rows.iter()
                .map(|row| db.self_abort_chunked_protected_reservation(&row.id, DAY, 3)),
        )
        .await;
        assert!(results.into_iter().all(|result| result.unwrap()));
        assert_eq!(self_aborts_on(&db, CHANNEL, USER_A, DAY).await, 8);
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 35);
        assert_eq!(reserved_bytes(&db, CHANNEL).await, 0);

        // Sizes that are distinct powers of two, one free: whichever abort
        // came first, the bytes left uncharged are exactly one row's
        let rows: Vec<ProtectedChannelBlob> = (0..RACERS)
            .map(|n| chunked(OTHER_CHANNEL, USER_B, 1_i64 << n, until))
            .collect();
        for row in &rows {
            db.insert_protected_blob_reserved(row, LOTS, 100)
                .await
                .unwrap();
        }
        let total: i64 = rows.iter().map(|row| row.size).sum();
        assert_eq!(total, 255);
        let results = futures::future::join_all(
            rows.iter()
                .map(|row| db.self_abort_chunked_protected_reservation(&row.id, DAY, 1)),
        )
        .await;
        assert!(results.into_iter().all(|result| result.unwrap()));
        assert_eq!(self_aborts_on(&db, OTHER_CHANNEL, USER_B, DAY).await, 8);
        let free = total - released_on(&db, OTHER_CHANNEL, USER_B, DAY).await;
        assert_eq!(free.count_ones(), 1, "{free}");
        assert!((1..=128).contains(&free), "{free}");
        assert_eq!(reserved_bytes(&db, OTHER_CHANNEL).await, 0);
        for row in &rows {
            let stored = state_of(&db, OTHER_CHANNEL, &row.id).await;
            assert_eq!(stored.state, ProtectedBlobState::Deleted);
            assert_eq!(
                stored.deleted_reason,
                Some(ProtectedBlobDeletedReason::Aborted)
            );
        }

        // Against the other release of the same member, which adds to the
        // same counter document: no add is lost on either field
        let mine: Vec<ProtectedChannelBlob> = (0..4)
            .map(|_| chunked(THIRD_CHANNEL, USER_A, 10, until))
            .collect();
        let reaped: Vec<ProtectedChannelBlob> = (0..4)
            .map(|_| chunked(THIRD_CHANNEL, USER_A, 100, until))
            .collect();
        for row in mine.iter().chain(&reaped) {
            db.insert_protected_blob_reserved(row, LOTS, 100)
                .await
                .unwrap();
        }
        let (aborts, releases) = futures::future::join(
            futures::future::join_all(
                mine.iter()
                    .map(|row| db.self_abort_chunked_protected_reservation(&row.id, DAY, 0)),
            ),
            futures::future::join_all(reaped.iter().map(|row| {
                db.release_chunked_protected_reservation(
                    &row.id,
                    ProtectedBlobDeletedReason::Orphan,
                    DAY,
                )
            })),
        )
        .await;
        assert!(aborts.into_iter().all(|result| result.unwrap()));
        assert!(releases.into_iter().all(|result| result.unwrap()));
        assert_eq!(self_aborts_on(&db, THIRD_CHANNEL, USER_A, DAY).await, 4);
        assert_eq!(released_on(&db, THIRD_CHANNEL, USER_A, DAY).await, 440);
        assert_eq!(reserved_bytes(&db, THIRD_CHANNEL).await, 0);

        // The first counter was not touched by the later races
        assert_eq!(self_aborts_on(&db, CHANNEL, USER_A, DAY).await, 8);
        assert_eq!(released_on(&db, CHANNEL, USER_A, DAY).await, 35);
    });
}

/// Mongo explain: the idle listing, first page and later ones, is served in
/// order by the partial chunked reservation index alone: no collection scan,
/// no other index and no blocking sort
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn idle_listing_is_served_by_the_chunked_index() {
    use super::ops::mongodb::{idle_filter, idle_sort};

    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");
        let Database::MongoDb(mongo) = &db else {
            eprintln!("NOTE idle_listing_is_served_by_the_chunked_index: Mongo only");
            return;
        };
        let mut rows = Vec::new();
        for n in 0..200_usize {
            let at = at_ms(n as i64 / 5);
            rows.push(row_at(n, ProtectedBlobState::Deleted, at));
            rows.push(row_at(1_000 + n, ProtectedBlobState::Reserved, at));
            rows.push(ProtectedChannelBlob {
                chunked: true,
                reserved_until: Some(at),
                ..row_at(2_000 + n, ProtectedBlobState::Reserved, at)
            });
        }
        mongo
            .col::<ProtectedChannelBlob>("protected_channel_blobs")
            .insert_many(&rows)
            .await
            .unwrap();

        let now = at_ms(30);
        let cursor = (at_ms(10), format!("01BLOB{:020}", 2_052));
        for after in [None, Some(&cursor)] {
            let explained = mongo
                .db()
                .run_command(doc! {
                    "explain": {
                        "find": "protected_channel_blobs",
                        "filter": idle_filter(&now, after).unwrap(),
                        "sort": idle_sort(),
                        "batchSize": 10_i32,
                    },
                    "verbosity": "queryPlanner",
                })
                .await
                .expect("explain");
            let mut scans = Vec::new();
            winning_scans(&bson::Bson::Document(explained.clone()), false, &mut scans);
            eprintln!("explain idle {after:?}: {scans:?}");
            assert!(
                !scans.is_empty(),
                "no scan in the winning plan: {explained}"
            );
            assert!(
                scans
                    .iter()
                    .all(|scan| scan == "IXSCAN:protected_channel_blobs_chunked_reserved_until"),
                "{scans:?}"
            );
            let winning = explained
                .get_document("queryPlanner")
                .and_then(|planner| planner.get_document("winningPlan"))
                .expect("winningPlan");
            assert!(!format!("{winning}").contains("\"SORT\""), "{winning}");
        }
    });
}

/// The blob rows, the storage documents and the release counters as stored
#[cfg(feature = "mongodb")]
async fn stored_self_abort_state(mongo: &crate::MongoDb) -> [Vec<bson::Document>; 3] {
    [
        stored_documents(mongo, "protected_channel_blobs").await,
        stored_documents(mongo, "protected_channel_storage").await,
        stored_documents(mongo, "protected_upload_releases").await,
    ]
}

/// MONGODB only (the Reference maps are typed and can hold neither): a
/// self-abort that meets a release counter whose `self_aborts` is not an
/// integer `>= 0`, or a row whose channel, uploader or size it cannot read,
/// is `InternalError` whatever the free allowance, with nothing changed: the
/// row is still `Reserved`, `(used, reserved, version)` and the counter
/// document are as they were. The counter is refused after the row and the
/// storage counters were written inside the transaction, so this rests on
/// the abort. Control: read a malformed `self_aborts` as 0.
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn self_abort_fails_closed_on_malformed_counter_or_unreadable_row() {
    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            eprintln!(
                "NOTE self_abort_fails_closed_on_malformed_counter_or_unreadable_row: Mongo only"
            );
            return;
        };
        let db = &db;
        let blobs = mongo.col::<bson::Document>("protected_channel_blobs");
        let releases = mongo.col::<bson::Document>("protected_upload_releases");
        let key = crate::ProtectedUploadRelease::key(CHANNEL, USER_A, DAY);
        let expires_at = bson::DateTime::from_millis(4_102_444_800_000);

        // Bytes in `used` too, so a release into the wrong counter shows
        uploaded(db, blob(CHANNEL, USER_A, DEVICE_1, 5)).await;
        let row = reserve_chunked(db, 40, later(7_200)).await;

        // A counter that is not a count
        let malformed = [
            ("string", bson::Bson::String("3".to_string())),
            ("double", bson::Bson::Double(1.5)),
            ("whole double", bson::Bson::Double(1.0)),
            ("negative", bson::Bson::Int64(-1)),
            ("negative narrow", bson::Bson::Int32(-1)),
            ("null", bson::Bson::Null),
        ];
        for (shape, self_aborts) in malformed {
            releases.delete_one(doc! { "_id": &key }).await.unwrap();
            releases
                .insert_one(doc! {
                    "_id": &key,
                    "channel_id": CHANNEL,
                    "user_id": USER_A,
                    "day": DAY,
                    "bytes": 5_i64,
                    "self_aborts": self_aborts,
                    "expires_at": expires_at
                })
                .await
                .unwrap();
            let before = stored_self_abort_state(mongo).await;
            let counters = storage_of(db, CHANNEL).await;
            assert_eq!((counters.0, counters.1), (5, 40), "{shape}");

            let error = db
                .fetch_protected_upload_self_aborts(CHANNEL, USER_A, DAY)
                .await
                .expect_err(shape);
            assert!(
                matches!(error.error_type, ErrorType::InternalError),
                "{shape}: {error:?}"
            );
            for free_aborts in [0, 1, LOTS] {
                let error = db
                    .self_abort_chunked_protected_reservation(&row.id, DAY, free_aborts)
                    .await
                    .expect_err(shape);
                assert!(
                    matches!(error.error_type, ErrorType::InternalError),
                    "{shape} {free_aborts}: {error:?}"
                );
            }

            let stored = state_of(db, CHANNEL, &row.id).await;
            assert_eq!(stored.state, ProtectedBlobState::Reserved, "{shape}");
            assert_eq!(stored.deleted_reason, None, "{shape}");
            assert_eq!(storage_of(db, CHANNEL).await, counters, "{shape}");
            assert_eq!(
                stored_self_abort_state(mongo).await,
                before,
                "{shape}: a refused self-abort wrote something"
            );
        }

        // Only the counter stood in the way: as a count of either width the
        // same row is aborted, and charged from that count
        let counters = storage_of(db, CHANNEL).await;
        let result = releases
            .update_one(doc! { "_id": &key }, doc! { "$set": { "self_aborts": 1_i32 } })
            .await
            .unwrap();
        assert_eq!(result.matched_count, 1);
        assert!(self_abort(db, &row.id, DAY, 1).await);
        assert_eq!(self_aborts_on(db, CHANNEL, USER_A, DAY).await, 2);
        assert_eq!(released_on(db, CHANNEL, USER_A, DAY).await, 45);
        assert_eq!(storage_of(db, CHANNEL).await, (5, 0, counters.2 + 1));

        // A row whose channel, uploader or size cannot be read: refused
        // before anything is written
        let live = reserve_chunked(db, 30, later(7_200)).await;
        let original = blobs
            .find_one(doc! { "_id": &live.id })
            .await
            .unwrap()
            .unwrap();
        let spoils = [
            ("size string", doc! { "$set": { "size": "ten" } }),
            ("size double", doc! { "$set": { "size": 1.5_f64 } }),
            ("size negative", doc! { "$set": { "size": -30_i64 } }),
            ("size null", doc! { "$set": { "size": bson::Bson::Null } }),
            ("no size", doc! { "$unset": { "size": "" } }),
            ("channel number", doc! { "$set": { "channel_id": 5_i32 } }),
            ("no channel", doc! { "$unset": { "channel_id": "" } }),
            ("uploader number", doc! { "$set": { "uploader_user_id": 5_i32 } }),
            ("no uploader", doc! { "$unset": { "uploader_user_id": "" } }),
        ];
        for (shape, spoil) in spoils {
            blobs.delete_one(doc! { "_id": &live.id }).await.unwrap();
            blobs.insert_one(original.clone()).await.unwrap();
            let result = blobs
                .update_one(doc! { "_id": &live.id }, spoil)
                .await
                .unwrap();
            assert_eq!(result.matched_count, 1, "{shape}");
            let before = stored_self_abort_state(mongo).await;
            let counters = storage_of(db, CHANNEL).await;
            assert_eq!((counters.0, counters.1), (5, 30), "{shape}");

            for free_aborts in [0, 1, LOTS] {
                let error = db
                    .self_abort_chunked_protected_reservation(&live.id, DAY, free_aborts)
                    .await
                    .expect_err(shape);
                assert!(
                    matches!(error.error_type, ErrorType::InternalError),
                    "{shape} {free_aborts}: {error:?}"
                );
            }

            let stored = blobs
                .find_one(doc! { "_id": &live.id })
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.get("state"), original.get("state"), "{shape}");
            assert!(stored.get("deleted_reason").is_none(), "{shape}: {stored}");
            assert_eq!(storage_of(db, CHANNEL).await, counters, "{shape}");
            assert_eq!(
                stored_self_abort_state(mongo).await,
                before,
                "{shape}: a refused self-abort wrote something"
            );
        }

        // Only the row stood in the way: as first stored it is aborted
        blobs.delete_one(doc! { "_id": &live.id }).await.unwrap();
        blobs.insert_one(original).await.unwrap();
        assert_eq!(
            state_of(db, CHANNEL, &live.id).await.state,
            ProtectedBlobState::Reserved
        );
        assert!(self_abort(db, &live.id, DAY, 1).await);
        assert_eq!(self_aborts_on(db, CHANNEL, USER_A, DAY).await, 3);
        assert_eq!(released_on(db, CHANNEL, USER_A, DAY).await, 75);
        assert_eq!(reserved_bytes(db, CHANNEL).await, 0);
    });
}
