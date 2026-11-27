use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use iso8601_timestamp::{Duration, Timestamp};
use revolt_result::ErrorType;

use crate::{
    Database, ProtectedBlobDeletedReason, ProtectedBlobState, ProtectedChannelBlob,
    ProtectedChannelStorage,
};

const CHANNEL: &str = "01PROTCHANNEL000000000000A";
const OTHER_CHANNEL: &str = "01PROTCHANNEL000000000000B";
const USER_A: &str = "01USERA0000000000000000000";
const USER_B: &str = "01USERB0000000000000000000";
const DEVICE_1: &str = "00000000000000000000000000000001";
const DEVICE_2: &str = "00000000000000000000000000000002";

/// Plenty, where a test is not about the allowance or the share
const LOTS: i64 = 1_000_000;

type Hook = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

tokio::task_local! {
    /// What `recount_window` runs inside `with_recount_hook`
    static RECOUNT_HOOK: Hook;
}

/// Called by `ops::recount_window` (`#[cfg(test)]` only)
pub(super) fn recount_hook() -> Option<Hook> {
    RECOUNT_HOOK.try_with(|hook| hook.clone()).ok()
}

/// Run `test` with `hook` called between every recount read and its
/// compare-and-set (task-local, so other tests are unaffected)
async fn with_recount_hook<F: Future>(hook: Hook, test: F) -> F::Output {
    RECOUNT_HOOK.scope(hook, test).await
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
        uploader_user_id: user_id.to_string(),
        uploader_device_id: device_id.to_string(),
        size,
        bucket_id: "attachments".to_string(),
        chunked: false,
        state: ProtectedBlobState::Reserved,
        message_id: None,
        deleted_reason: None,
        held: false,
        created_at: at,
        updated_at: at,
    }
}

fn blob(channel_id: &str, user_id: &str, device_id: &str, size: i64) -> ProtectedChannelBlob {
    blob_at(channel_id, user_id, device_id, size, Timestamp::now_utc())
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
    db.insert_protected_blob_reserved(&blob, LOTS, LOTS)
        .await
        .unwrap();
    db.mark_protected_blob_uploaded(&blob.id).await.unwrap();
    blob.id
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
        db.insert_protected_blob_reserved(&row, 1_000, 1_000)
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
        db.insert_protected_blob_reserved(&late, 1_000, 1_000)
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

        for row in [wrong_path, empty, not_reserved, attached, held] {
            let error = db
                .insert_protected_blob_reserved(&row, LOTS, LOTS)
                .await
                .unwrap_err();
            assert!(matches!(error.error_type, ErrorType::InvalidOperation));
            assert!(db.fetch_protected_blob(CHANNEL, &row.id).await.is_err());
        }
        assert_eq!(
            db.fetch_protected_storage(CHANNEL).await.unwrap(),
            ProtectedChannelStorage::empty(CHANNEL)
        );

        // A taken id
        let row = blob(CHANNEL, USER_A, DEVICE_1, 10);
        db.insert_protected_blob_reserved(&row, LOTS, LOTS)
            .await
            .unwrap();
        let error = db
            .insert_protected_blob_reserved(&row, LOTS, LOTS)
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
        db.insert_protected_blob_reserved(&pending, 1_000, LOTS)
            .await
            .unwrap();

        // Allowance: 400 + 601 > 1000; refused with used + reserved
        let error = db
            .insert_protected_blob_reserved(&blob(CHANNEL, USER_B, DEVICE_1, 601), 1_000, LOTS)
            .await
            .unwrap_err();
        assert!(is_storage_full(&error, 400, 1_000), "{error:?}");
        // Exactly at the allowance passes
        let fits = blob(CHANNEL, USER_B, DEVICE_2, 600);
        db.insert_protected_blob_reserved(&fits, 1_000, LOTS)
            .await
            .unwrap();
        let error = db
            .insert_protected_blob_reserved(&blob(CHANNEL, USER_B, DEVICE_1, 1), 1_000, LOTS)
            .await
            .unwrap_err();
        assert!(is_storage_full(&error, 1_000, 1_000));

        // Share: A holds 300 (live), cap 400
        let error = db
            .insert_protected_blob_reserved(&blob(CHANNEL, USER_A, DEVICE_2, 101), LOTS, 400)
            .await
            .unwrap_err();
        assert!(is_storage_full(&error, 1_000, LOTS), "{error:?}");
        db.insert_protected_blob_reserved(&blob(CHANNEL, USER_A, DEVICE_2, 100), LOTS, 400)
            .await
            .unwrap();

        // The share counts the user over every device, in this channel only
        db.insert_protected_blob_reserved(&blob(OTHER_CHANNEL, USER_A, DEVICE_1, 400), LOTS, 400)
            .await
            .unwrap();

        // Deleted bytes free the share and the allowance
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (300, 800));
        db.mark_protected_blob_deleted(
            &fits.id,
            ProtectedBlobDeletedReason::Aborted,
        )
        .await
        .unwrap();
        db.insert_protected_blob_reserved(&blob(CHANNEL, USER_B, DEVICE_1, 500), 1_000, 600)
            .await
            .unwrap();
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (300, 700));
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
                .map(|row| db.insert_protected_blob_reserved(row, 500, LOTS)),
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

        // One user racing 8 uploads against a share of 3
        let rows: Vec<ProtectedChannelBlob> = (0..8)
            .map(|_| blob(OTHER_CHANNEL, USER_A, DEVICE_1, 100))
            .collect();
        let results = futures::future::join_all(
            rows.iter()
                .map(|row| db.insert_protected_blob_reserved(row, LOTS, 300)),
        )
        .await;
        let won = results.iter().filter(|result| result.is_ok()).count();
        assert!(results.iter().all(|result| match result {
            Ok(()) => true,
            Err(error) => matches!(error.error_type, ErrorType::ProtectedStorageFull { .. }),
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
        db.insert_protected_blob_reserved(&not_uploaded, LOTS, LOTS)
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
        db.insert_protected_blob_reserved(&pending, LOTS, LOTS)
            .await
            .unwrap();
        let held_pending = blob(CHANNEL, USER_A, DEVICE_1, 160);
        db.insert_protected_blob_reserved(&held_pending, LOTS, LOTS)
            .await
            .unwrap();
        let elsewhere = uploaded(&db, blob(OTHER_CHANNEL, USER_A, DEVICE_1, 5)).await;
        set_held(&db, &held).await;
        set_held(&db, &held_pending.id).await;

        // Message delete: only the unheld blob of that message
        db.mark_protected_blobs_deleted_for_message(
            "01MESSAGE1",
            ProtectedBlobDeletedReason::MessageGone,
        )
        .await
        .unwrap();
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
        db.mark_protected_blobs_deleted_for_message(
            "01MESSAGE1",
            ProtectedBlobDeletedReason::MessageGone,
        )
        .await
        .unwrap();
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
        db.mark_protected_blobs_deleted_for_channel(
            CHANNEL,
            ProtectedBlobDeletedReason::ChannelDeleted,
        )
        .await
        .unwrap();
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
        db.mark_protected_blobs_deleted_for_channel(CHANNEL, ProtectedBlobDeletedReason::Purged)
            .await
            .unwrap();
        assert_eq!(db.fetch_protected_storage(CHANNEL).await.unwrap(), storage);

        // Another channel is untouched
        assert_eq!(
            state_of(&db, OTHER_CHANNEL, &elsewhere).await.state,
            ProtectedBlobState::Uploaded
        );
        assert_eq!(db.fetch_protected_storage(OTHER_CHANNEL).await.unwrap().used, 5);
    });
}

#[tokio::test]
async fn single_delete_releases_its_bytes_once() {
    database_test!(|db| async move {
        let pending = blob(CHANNEL, USER_A, DEVICE_1, 7);
        db.insert_protected_blob_reserved(&pending, LOTS, LOTS)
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
            db.insert_protected_blob_reserved(row, LOTS, LOTS)
                .await
                .unwrap();
        }
        set_held(&db, &held_reserved.id).await;

        let stale = db.fetch_stale_protected_blobs(ago(3600), 10).await.unwrap();
        let ids: Vec<&str> = stale.iter().map(|row| row.id.as_str()).collect();
        assert_eq!(ids, vec![older_reserved.id.as_str(), old_reserved.id.as_str()]);
        let stale = db.fetch_stale_protected_blobs(ago(3600), 1).await.unwrap();
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].id, older_reserved.id);
        assert!(db
            .fetch_stale_protected_blobs(ago(3600), 0)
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

        let sweep = db.fetch_protected_blobs_to_sweep(100).await.unwrap();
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
        assert_eq!(db.fetch_protected_blobs_to_sweep(2).await.unwrap().len(), 2);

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
            .fetch_protected_blobs_to_sweep(100)
            .await
            .unwrap()
            .is_empty());
    });
}

#[tokio::test]
async fn recount_heals_the_counters() {
    database_test!(|db| async move {
        // No rows, no document: nothing written
        db.recount_protected_storage(CHANNEL).await.unwrap();
        assert_eq!(
            db.fetch_protected_storage(CHANNEL).await.unwrap(),
            ProtectedChannelStorage::empty(CHANNEL)
        );

        uploaded(&db, blob(CHANNEL, USER_A, DEVICE_1, 100)).await;
        db.insert_protected_blob_reserved(&blob(CHANNEL, USER_A, DEVICE_1, 50), LOTS, LOTS)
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
        db.recount_protected_storage(CHANNEL).await.unwrap();
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (100, 50));
        assert_eq!(storage.version, before.version + 1);

        // Already right: no write
        db.recount_protected_storage(CHANNEL).await.unwrap();
        assert_eq!(db.fetch_protected_storage(CHANNEL).await.unwrap(), storage);

        // A missing document reads as zeros and is recreated by the recount
        corrupt_storage(&db, CHANNEL, None).await;
        assert_eq!(
            db.fetch_protected_storage(CHANNEL).await.unwrap(),
            ProtectedChannelStorage::empty(CHANNEL)
        );
        db.recount_protected_storage(CHANNEL).await.unwrap();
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
                            LOTS,
                        )
                        .await
                        .unwrap();
                    }
                })
            })
        };
        with_recount_hook(hook, db.recount_protected_storage(CHANNEL))
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (100, 25));

        // A reservation in every window: the recount gives up quietly
        // after three attempts and never overwrites the counters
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
                        LOTS,
                    )
                    .await
                    .unwrap();
                })
            })
        };
        with_recount_hook(hook, db.recount_protected_storage(CHANNEL))
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (9_999, 28));

        // Left alone, the next tick heals it
        db.recount_protected_storage(CHANNEL).await.unwrap();
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        assert_eq!((storage.used, storage.reserved), (100, 28));
    });
}
