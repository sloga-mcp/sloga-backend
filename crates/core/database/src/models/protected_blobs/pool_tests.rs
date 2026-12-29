//! Tests of the limits a Protected server's channels share. Every one must
//! pass under both `TEST_DB=REFERENCE` and `TEST_DB=MONGODB` (never run
//! without `TEST_DB`: that is production).

use iso8601_timestamp::{Duration, Timestamp};
use revolt_result::{ErrorType, Result};

use crate::models::prot::test_rows::protect_server;
use crate::{
    BlobPool, ChannelEntitlement, ChannelEntitlementSource, ChannelEntitlementState, Database,
    PoolKey, ProtectedBlobDeletedReason, ProtectedBlobState, ProtectedChannelBlob,
    ProtectedRecount, Server,
};

const SERVER: &str = "01POOLSERVER000000000000A";
const X: &str = "01POOLCHANNEL00000000000X";
const Y: &str = "01POOLCHANNEL00000000000Y";
const USER_A: &str = "01USERA0000000000000000000";
const USER_B: &str = "01USERB0000000000000000000";
const USER_C: &str = "01USERC0000000000000000000";
const DEVICE: &str = "00000000000000000000000000000001";
const DAY: i32 = 2026_11_28;
const LOTS: i64 = 1_000_000;

fn pool() -> PoolKey {
    PoolKey::Server(SERVER.to_string())
}

fn now_plus(seconds: i64) -> Timestamp {
    Timestamp::now_utc()
        .checked_add(Duration::seconds(seconds))
        .expect("timestamp")
}

/// A fresh reservation in a channel of `SERVER`, counted in its pool
fn blob(channel_id: &str, user_id: &str, size: i64) -> ProtectedChannelBlob {
    let id = ulid::Ulid::new().to_string();
    let now = Timestamp::now_utc();
    ProtectedChannelBlob {
        path: ProtectedChannelBlob::object_path(channel_id, &id),
        id,
        channel_id: channel_id.to_string(),
        server_id: SERVER.to_string(),
        uploader_user_id: user_id.to_string(),
        uploader_device_id: DEVICE.to_string(),
        size,
        bucket_id: "attachments".to_string(),
        chunked: false,
        state: ProtectedBlobState::Reserved,
        message_id: None,
        deleted_reason: None,
        held: false,
        reserved_until: None,
        created_at: now,
        updated_at: now,
        pool: Some(BlobPool::Server),
    }
}

fn chunked(channel_id: &str, user_id: &str, size: i64, until: Timestamp) -> ProtectedChannelBlob {
    ProtectedChannelBlob {
        chunked: true,
        reserved_until: Some(until),
        ..blob(channel_id, user_id, size)
    }
}

async fn reserved(db: &Database, row: ProtectedChannelBlob) -> String {
    db.insert_protected_blob_reserved(&row, LOTS, 100)
        .await
        .expect("reserve");
    row.id
}

async fn uploaded(db: &Database, row: ProtectedChannelBlob) -> String {
    let id = reserved(db, row).await;
    db.mark_protected_blob_uploaded(&id).await.expect("upload");
    id
}

async fn attached(db: &Database, row: ProtectedChannelBlob, message_id: &str) -> String {
    let (channel_id, user_id) = (row.channel_id.clone(), row.uploader_user_id.clone());
    let id = uploaded(db, row).await;
    db.claim_protected_blobs(
        &channel_id,
        &user_id,
        DEVICE,
        message_id,
        std::slice::from_ref(&id),
    )
    .await
    .expect("attach");
    id
}

/// `(used, reserved)` of a pool
async fn counters(db: &Database, pool: &PoolKey) -> (i64, i64) {
    let storage = db
        .fetch_protected_pool_storage(pool)
        .await
        .expect("the counters");
    (storage.used, storage.reserved)
}

/// The pool's stored row, if there is one
async fn has_pool_row(db: &Database) -> bool {
    match db {
        Database::Reference(reference) => reference
            .protected_server_storage
            .lock()
            .await
            .contains_key(SERVER),
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => mongo
            .col::<bson::Document>("protected_server_storage")
            .find_one(doc! { "_id": SERVER })
            .await
            .expect("find")
            .is_some(),
    }
}

/// Write the pool's `used` as it is, or delete the row
async fn set_pool_used(db: &Database, used: Option<i64>) {
    match db {
        Database::Reference(reference) => {
            let mut storage = reference.protected_server_storage.lock().await;
            match used {
                Some(used) => storage.get_mut(SERVER).expect("the pool row").used = used,
                None => {
                    storage.remove(SERVER);
                }
            }
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let rows = mongo.col::<bson::Document>("protected_server_storage");
            match used {
                Some(used) => {
                    let result = rows
                        .update_one(doc! { "_id": SERVER }, doc! { "$set": { "used": used } })
                        .await
                        .expect("update");
                    assert_eq!(result.matched_count, 1);
                }
                None => {
                    rows.delete_one(doc! { "_id": SERVER })
                        .await
                        .expect("delete");
                }
            }
        }
    }
}

fn server(protected_mode: bool) -> Server {
    let mut server: Server = serde_json::from_value(serde_json::json!({
        "_id": SERVER,
        "owner": USER_A,
        "name": "protected",
        "channels": [],
        "default_permissions": 0,
    }))
    .expect("a server");
    server.protected_mode = protected_mode;
    server
}

async fn insert_server(db: &Database, protected: bool) {
    db.insert_server(&server(false)).await.expect("the server");
    if protected {
        protect_server(db, SERVER).await;
    }
}

/// Give a stored file a pool that this build does not know
async fn set_unknown_pool(db: &Database, id: &str) {
    match db {
        Database::Reference(reference) => {
            let mut blobs = reference.protected_channel_blobs.lock().await;
            blobs.get_mut(id).expect("the file").pool = Some(BlobPool::Unknown);
        }
        #[cfg(feature = "mongodb")]
        Database::MongoDb(mongo) => {
            let result = mongo
                .col::<bson::Document>("protected_channel_blobs")
                .update_one(doc! { "_id": id }, doc! { "$set": { "pool": "region" } })
                .await
                .expect("update");
            assert_eq!(result.matched_count, 1);
        }
    }
}

/// The live bytes of the pool, summed from the files of the three people
async fn live_bytes(db: &Database) -> i64 {
    let mut sum = 0;
    for user in [USER_A, USER_B, USER_C] {
        sum += db
            .fetch_protected_pool_uploader_bytes(&pool(), user)
            .await
            .expect("their bytes");
    }
    sum
}

/// Two calls at the same time. In two rounds of three one of them starts
/// well after the other, so that each order happens
#[allow(clippy::disallowed_methods)]
async fn race_in_turn<A: Send + 'static, B: Send + 'static>(
    round: usize,
    first: impl std::future::Future<Output = A> + Send + 'static,
    second: impl std::future::Future<Output = B> + Send + 'static,
) -> (A, B) {
    let wait = |late| std::time::Duration::from_millis(if late { 60 } else { 0 });
    let (first_waits, second_waits) = (wait(round % 3 == 1), wait(round % 3 == 2));
    let first = tokio::spawn(async move {
        tokio::time::sleep(first_waits).await;
        first.await
    });
    let second = tokio::spawn(async move {
        tokio::time::sleep(second_waits).await;
        second.await
    });
    (
        first.await.expect("the first call"),
        second.await.expect("the second call"),
    )
}

fn error_of<T: std::fmt::Debug>(result: Result<T>) -> ErrorType {
    result.expect_err("a refusal").error_type
}

/// Control: `of_blob` treating an unknown pool as the channel's
#[test]
fn a_file_counts_where_its_row_says() {
    let row = blob(X, USER_A, 1);
    let of = |pool| {
        PoolKey::of_blob(&ProtectedChannelBlob {
            pool,
            ..row.clone()
        })
    };
    assert_eq!(of(Some(BlobPool::Server)), pool());
    assert_eq!(of(Some(BlobPool::Unknown)), pool());
    assert_eq!(of(None), PoolKey::Channel(X.to_string()));

    assert_eq!(pool().blob_pool(), Some(BlobPool::Server));
    let channel = PoolKey::Channel(SERVER.to_string());
    assert_eq!(channel.blob_pool(), None);
    assert_ne!(channel.counter_id(), pool().counter_id());
    assert_eq!(channel.id(), pool().id());
}

/// The server says whose limits apply in its channels, and so does the
/// channel's entitlement while there is one.
/// Control: either constructor ignoring its flag
#[test]
fn a_channel_has_the_limits_its_server_says() {
    let entitlement = |server_scope| ChannelEntitlement {
        id: "01ENTITLEMENT".to_string(),
        channel_id: X.to_string(),
        server_id: SERVER.to_string(),
        source: ChannelEntitlementSource::AdminGrant,
        slot_cap: 10,
        device_cap: Some(4),
        state: ChannelEntitlementState::Active,
        granted_by: "01ADMIN".to_string(),
        created_at: Timestamp::now_utc(),
        server_scope,
    };
    for (protected, expected) in [(true, pool()), (false, PoolKey::Channel(X.to_string()))] {
        assert_eq!(PoolKey::of_channel(&server(protected), X), expected);
        assert_eq!(PoolKey::of_entitlement(&entitlement(protected)), expected);
    }
}

/// A file whose pool this build does not know is the server's in every sum
/// and for every move, so none of its bytes is ever missing there and none is
/// taken from another counter.
/// Control: any one of these taking it for the channel's: the counters made
/// from the rows, the upload, the release, or the recount of either kind
#[tokio::test]
async fn a_file_of_an_unknown_pool_is_the_servers() {
    database_test!(|db| async move {
        insert_server(&db, true).await;
        let own = PoolKey::Channel(X.to_string());
        let sent = uploaded(&db, blob(X, USER_A, 40)).await;
        let sending = reserved(&db, blob(X, USER_A, 10)).await;
        let given_up = reserved(&db, chunked(X, USER_A, 3, now_plus(600))).await;
        for id in [&sent, &sending, &given_up] {
            set_unknown_pool(&db, id).await;
        }

        db.mark_protected_blob_uploaded(&sending)
            .await
            .expect("upload");
        assert_eq!(counters(&db, &pool()).await, (50, 3));
        for (key, bytes) in [(pool(), (50, 3)), (own.clone(), (0, 0))] {
            assert_eq!(
                db.recount_protected_pool(&key).await.expect("recount"),
                ProtectedRecount::Unchanged,
                "{key:?}"
            );
            assert_eq!(counters(&db, &key).await, bytes, "{key:?}");
        }

        // Counted from the rows, as in the first reservation
        set_pool_used(&db, None).await;
        assert!(matches!(
            error_of(
                db.insert_protected_blob_reserved(&blob(Y, USER_B, 48), 100, 100)
                    .await
            ),
            ErrorType::ProtectedStorageFull { .. }
        ));
        db.insert_protected_blob_reserved(&blob(Y, USER_B, 47), 100, 100)
            .await
            .expect("what is left");
        assert_eq!(counters(&db, &pool()).await, (50, 50));

        let reason = ProtectedBlobDeletedReason::Aborted;
        db.mark_protected_blob_deleted(&sent, reason.clone())
            .await
            .expect("release");
        assert_eq!(counters(&db, &pool()).await, (10, 50));
        db.release_chunked_protected_reservation(&given_up, reason, DAY)
            .await
            .expect("release");
        assert_eq!(counters(&db, &pool()).await, (10, 47));
        assert_eq!(counters(&db, &own).await, (0, 0));
        assert_eq!(
            db.fetch_protected_pool_released_bytes(&pool(), USER_A, DAY)
                .await
                .expect("bytes"),
            3
        );
    });
}

/// Two channels reserve the server's last bytes at the same time: exactly
/// one lands, with a storage row and without one (the first upload of a
/// server).
/// Control: storage counters kept by channel, or a reservation that does not
/// write the row it read
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::disallowed_methods)]
async fn two_channels_race_for_the_last_bytes() {
    database_test!(|db| async move {
        for round in 0..100 {
            if round % 2 == 0 {
                set_pool_used(&db, None).await;
            }
            let rows = [blob(X, USER_A, 60), blob(Y, USER_B, 60)];
            let calls = rows.clone().map(|row| {
                let db = db.clone();
                tokio::spawn(async move { db.insert_protected_blob_reserved(&row, 100, 100).await })
            });
            let mut won = Vec::new();
            for (call, row) in calls.into_iter().zip(&rows) {
                match call.await.expect("the call") {
                    Ok(()) => won.push(row),
                    Err(error) => {
                        // The loser is told their own numbers
                        assert!(
                            matches!(
                                error.error_type,
                                ErrorType::ProtectedStorageFull {
                                    used: 0,
                                    allowance: 100
                                }
                            ),
                            "round {round}: {error:?}"
                        );
                        assert!(matches!(
                            error_of(db.fetch_protected_blob(&row.channel_id, &row.id).await),
                            ErrorType::NotFound
                        ));
                    }
                }
            }
            assert_eq!(won.len(), 1, "round {round}");
            assert_eq!(counters(&db, &pool()).await, (0, 60), "round {round}");
            db.mark_protected_blob_deleted(&won[0].id, ProtectedBlobDeletedReason::Aborted)
                .await
                .expect("release");
            assert_eq!(counters(&db, &pool()).await, (0, 0), "round {round}");
        }
    });
}

/// One person's files in two channels count together against their share,
/// and every number a person is told about a full pool is their own.
/// Control: the share summed by channel; or the pool's totals in the refusal
#[tokio::test]
async fn one_share_across_the_channels_and_only_own_numbers() {
    database_test!(|db| async move {
        let reserve = |row: ProtectedChannelBlob| {
            let db = db.clone();
            async move { db.insert_protected_blob_reserved(&row, 1_000, 50).await }
        };
        reserve(blob(X, USER_A, 300)).await.expect("in one channel");
        assert!(matches!(
            error_of(reserve(blob(Y, USER_A, 300)).await),
            ErrorType::ProtectedStorageShareFull {
                used: 300,
                max_share: 500
            }
        ));
        reserve(blob(Y, USER_A, 200))
            .await
            .expect("up to the share");
        reserve(blob(Y, USER_B, 400)).await.expect("someone else");
        reserve(blob(X, USER_C, 50)).await.expect("someone else");

        // 950 of 1,000 are taken; the refusal says only what C holds
        let read = db
            .fetch_protected_pool_uploader_bytes(&pool(), USER_C)
            .await
            .expect("their bytes");
        assert_eq!(read, 50);
        assert!(matches!(
            error_of(reserve(blob(Y, USER_C, 100)).await),
            ErrorType::ProtectedStorageFull {
                used,
                allowance: 500
            } if used == read
        ));

        // What a channel's own pool answers does not change
        let own = ProtectedChannelBlob {
            pool: None,
            server_id: "01OTHER".to_string(),
            ..blob("01ORDINARYCHANNEL00000000", USER_A, 600)
        };
        db.insert_protected_blob_reserved(&own, 1_000, 100)
            .await
            .expect("an ordinary channel");
        let next = ProtectedChannelBlob {
            path: ProtectedChannelBlob::object_path(&own.channel_id, "01NEXT"),
            id: "01NEXT".to_string(),
            uploader_user_id: USER_B.to_string(),
            ..own
        };
        assert!(matches!(
            error_of(db.insert_protected_blob_reserved(&next, 1_000, 100).await),
            ErrorType::ProtectedStorageFull {
                used: 600,
                allowance: 1_000
            }
        ));
    });
}

/// Deleting a channel gives its bytes back to the pool once, however often
/// it is repeated, and another channel's files are untouched.
/// Control: finding the pool through the channel's entitlement, which is
/// gone by then
#[tokio::test]
async fn deleting_a_channel_returns_its_bytes_once() {
    database_test!(|db| async move {
        attached(&db, blob(X, USER_A, 100), "01MESSAGEX").await;
        reserved(&db, blob(X, USER_B, 20)).await;
        let kept = attached(&db, blob(Y, USER_A, 7), "01MESSAGEY").await;
        assert_eq!(counters(&db, &pool()).await, (107, 20));

        for _ in 0..2 {
            // What a channel delete runs; there is no entitlement to look at
            db.delete_protected_channel_data(X).await.expect("delete");
            let reason = ProtectedBlobDeletedReason::ChannelDeleted;
            assert_eq!(
                db.mark_protected_blobs_deleted_for_channel(X, reason)
                    .await
                    .expect("mark"),
                0,
                "the delete marked them"
            );
            assert_eq!(counters(&db, &pool()).await, (7, 0));
        }
        let row = db.fetch_protected_blob(Y, &kept).await.expect("the file");
        assert_eq!(row.state, ProtectedBlobState::Attached);
        assert_eq!(row.message_id.as_deref(), Some("01MESSAGEY"));
        assert!(matches!(
            error_of(db.fetch_protected_blob(X, &kept).await),
            ErrorType::NotFound
        ));
    });
}

/// An upload racing the deletion of its channel. Whichever comes first, the
/// pool counts exactly the files that are there, and marking the channel's
/// files again, as the next attempt or the hourly check does, takes the rest.
/// Control: a deletion that gives the bytes back to the channel
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_races_the_deletion_of_its_channel() {
    database_test!(|db| async move {
        insert_server(&db, true).await;
        attached(&db, blob(Y, USER_B, 7), "01MESSAGEY").await;
        let (mut before, mut after) = (0, 0);
        for round in 0..60 {
            let (uploading, deleting) = (db.clone(), db.clone());
            let (upload, deleted) = race_in_turn(
                round,
                async move {
                    let row = blob(X, USER_A, 5);
                    uploading
                        .insert_protected_blob_reserved(&row, LOTS, 100)
                        .await
                },
                async move { deleting.delete_protected_channel_data(X).await },
            )
            .await;
            upload.expect("reserve");
            deleted.expect("delete");
            let (used, reserved) = counters(&db, &pool()).await;
            assert_eq!(used + reserved, live_bytes(&db).await, "round {round}");

            let reason = ProtectedBlobDeletedReason::ChannelDeleted;
            match db
                .mark_protected_blobs_deleted_for_channel(X, reason)
                .await
                .expect("mark")
            {
                0 => before += 1,
                _ => after += 1,
            }
            assert_eq!(counters(&db, &pool()).await, (7, 0), "round {round}");
        }
        assert!(before > 0 && after > 0, "{before} before, {after} after");
    });
}

/// A release racing the first reservation of a pool that has files and no
/// row. The two share no file and no counters, so they must meet elsewhere,
/// or the new row counts the file that has just gone.
/// Control: a reservation that makes the row without writing the server
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_races_the_reservation_that_makes_the_pool_row() {
    database_test!(|db| async move {
        insert_server(&db, true).await;
        for round in 0..100 {
            let file = uploaded(&db, blob(X, USER_A, 7)).await;
            set_pool_used(&db, None).await;

            let row = blob(Y, USER_B, 5);
            let (releasing, uploading) = (db.clone(), db.clone());
            let (goes, comes) = (file.clone(), row.clone());
            // Always at the same time
            let (released, upload) = race_in_turn(
                0,
                async move {
                    let reason = ProtectedBlobDeletedReason::Aborted;
                    releasing.mark_protected_blob_deleted(&goes, reason).await
                },
                async move {
                    uploading
                        .insert_protected_blob_reserved(&comes, LOTS, 100)
                        .await
                },
            )
            .await;
            released.expect("release");
            upload.expect("reserve");
            assert_eq!(counters(&db, &pool()).await, (0, 5), "round {round}");

            db.mark_protected_blob_deleted(&row.id, ProtectedBlobDeletedReason::Aborted)
                .await
                .expect("clear");
        }
    });
}

/// An upload racing the deletion of the whole server, in the order a server
/// is deleted. A file that comes late is found by the hourly checks, and
/// nothing is left of the pool.
/// Control: a release that makes the pool's row again. A recount that keeps
/// the row of a server that is gone shows only when the upload is the very
/// last; `a_late_release_leaves_no_pool_row` always shows it
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_races_the_deletion_of_its_server() {
    database_test!(|db| async move {
        let (mut before, mut after) = (0, 0);
        for round in 0..30 {
            insert_server(&db, true).await;
            let (uploading, deleting) = (db.clone(), db.clone());
            let (upload, deleted) = race_in_turn(
                round,
                async move {
                    let row = blob(X, USER_A, 5);
                    uploading
                        .insert_protected_blob_reserved(&row, LOTS, 100)
                        .await
                },
                async move {
                    deleting
                        .begin_server_ending(SERVER, Timestamp::now_utc())
                        .await?;
                    deleting.delete_protected_channel_data(X).await?;
                    deleting.delete_server_protection_data(SERVER).await?;
                    deleting.delete_server(SERVER).await?;
                    deleting.delete_server_protection_data(SERVER).await
                },
            )
            .await;
            upload.expect("reserve");
            deleted.expect("delete");
            if has_pool_row(&db).await {
                let (used, reserved) = counters(&db, &pool()).await;
                assert_eq!(used + reserved, live_bytes(&db).await, "round {round}");
            }

            db.recount_protected_pool(&pool()).await.expect("recount");
            assert!(!has_pool_row(&db).await, "round {round}");
            let reason = ProtectedBlobDeletedReason::ChannelDeleted;
            match db
                .mark_protected_blobs_deleted_for_channel(X, reason)
                .await
                .expect("mark")
            {
                0 => before += 1,
                _ => after += 1,
            }
            assert!(!has_pool_row(&db).await, "round {round}");
            assert_eq!(live_bytes(&db).await, 0, "round {round}");
        }
        assert!(before > 0 && after > 0, "{before} before, {after} after");
    });
}

/// The pool's bytes are right after every way a file goes, and a channel
/// never gets counters of its own.
/// Control: any one of these ways moving the channel's counters
#[tokio::test]
async fn every_way_of_releasing_returns_the_bytes() {
    database_test!(|db| async move {
        const WAYS: i64 = 8;
        for way in 0..WAYS {
            let base = attached(&db, blob(Y, USER_B, 1_000), &format!("01BASE{way}")).await;
            assert_eq!(counters(&db, &pool()).await, (1_000, 0), "way {way}");
            let reason = ProtectedBlobDeletedReason::Aborted;
            match way {
                0 => {
                    let id = reserved(&db, blob(X, USER_A, 5)).await;
                    assert_eq!(counters(&db, &pool()).await, (1_000, 5));
                    db.mark_protected_blob_deleted(&id, reason)
                        .await
                        .expect("release");
                }
                1 => {
                    let id = uploaded(&db, blob(X, USER_A, 5)).await;
                    assert_eq!(counters(&db, &pool()).await, (1_005, 0));
                    db.mark_protected_blob_deleted(&id, reason)
                        .await
                        .expect("release");
                }
                2 => {
                    // One message delete over two channels
                    for (channel, message) in [(X, "01M1"), (Y, "01M2")] {
                        attached(&db, blob(channel, USER_A, 5), message).await;
                    }
                    let messages = ["01M1".to_string(), "01M2".to_string()];
                    let reason = ProtectedBlobDeletedReason::MessageGone;
                    assert_eq!(
                        db.mark_protected_blobs_deleted_for_messages(&messages, reason)
                            .await
                            .expect("release"),
                        2
                    );
                }
                3 => {
                    uploaded(&db, blob(X, USER_A, 5)).await;
                    let reason = ProtectedBlobDeletedReason::ChannelDeleted;
                    db.mark_protected_blobs_deleted_for_channel(X, reason)
                        .await
                        .expect("release");
                }
                4 => {
                    let id = reserved(&db, chunked(X, USER_A, 5, now_plus(-60))).await;
                    assert!(db
                        .mark_idle_protected_reservation(&id, Timestamp::now_utc(), DAY)
                        .await
                        .expect("release"));
                }
                5 => {
                    let id = reserved(&db, chunked(X, USER_A, 5, now_plus(600))).await;
                    assert!(db
                        .release_chunked_protected_reservation(&id, reason, DAY)
                        .await
                        .expect("release"));
                }
                6 => {
                    let id = reserved(&db, chunked(X, USER_A, 5, now_plus(600))).await;
                    assert!(db
                        .self_abort_chunked_protected_reservation(&id, DAY, 1)
                        .await
                        .expect("release"));
                }
                _ => {
                    for channel in [X, Y] {
                        reserved(&db, chunked(channel, USER_A, 5, now_plus(600))).await;
                    }
                    assert_eq!(
                        db.release_chunked_protected_reservations_for_pool(&pool(), DAY)
                            .await
                            .expect("release"),
                        2
                    );
                }
            }
            assert_eq!(counters(&db, &pool()).await, (1_000, 0), "way {way}");
            for channel in [X, Y] {
                let own = PoolKey::Channel(channel.to_string());
                assert_eq!(counters(&db, &own).await, (0, 0), "way {way}");
            }
            let reason = ProtectedBlobDeletedReason::MessageGone;
            db.mark_protected_blobs_deleted_for_messages(&[format!("01BASE{way}")], reason)
                .await
                .expect("clear");
            assert_eq!(counters(&db, &pool()).await, (0, 0), "way {way}: {base}");
        }
    });
}

/// Unfinished uploads given up in two channels count together, towards the
/// free ones and towards the bytes.
/// Control: the daily counter keyed by channel
#[tokio::test]
async fn releases_in_two_channels_count_together() {
    database_test!(|db| async move {
        let abort = |channel: &'static str| {
            let db = db.clone();
            async move {
                let id = reserved(&db, chunked(channel, USER_A, 10, now_plus(600))).await;
                assert!(db
                    .self_abort_chunked_protected_reservation(&id, DAY, 1)
                    .await
                    .expect("abort"));
            }
        };
        // One is free
        abort(X).await;
        abort(Y).await;
        let id = reserved(&db, chunked(X, USER_A, 5, now_plus(600))).await;
        let reason = ProtectedBlobDeletedReason::Aborted;
        db.release_chunked_protected_reservation(&id, reason, DAY)
            .await
            .expect("release");

        let read = |pool: PoolKey, user: &'static str| {
            let db = db.clone();
            async move {
                (
                    db.fetch_protected_pool_released_bytes(&pool, user, DAY)
                        .await
                        .expect("bytes"),
                    db.fetch_protected_pool_self_aborts(&pool, user, DAY)
                        .await
                        .expect("aborts"),
                )
            }
        };
        assert_eq!(read(pool(), USER_A).await, (15, 2));
        assert_eq!(read(pool(), USER_B).await, (0, 0));
        for channel in [X, Y] {
            let own = PoolKey::Channel(channel.to_string());
            assert_eq!(read(own, USER_A).await, (0, 0));
        }
    });
}

/// One person downloading in four channels has one daily part, and the
/// server one budget.
/// Control: the download counters keyed by channel
#[tokio::test]
async fn one_daily_download_part_across_the_channels() {
    database_test!(|db| async move {
        let end = now_plus(172_800);
        // Each file comes from a channel of its own; what is charged is what
        // their server says
        let server = server(true);
        let mut fetched = Vec::new();
        for channel in ["01C1", "01C2", "01C3", "01C4"] {
            let from = PoolKey::of_channel(&server, channel);
            let fits = db
                .protected_pool_egress_fits_for_user(&from, USER_A, DAY, 10, 25, 60)
                .await
                .expect("fits");
            let added = db
                .add_protected_pool_egress_for_user(&from, USER_A, DAY, 10, 25, 60, end)
                .await
                .expect("add");
            assert_eq!(fits, added);
            fetched.push(added);
        }
        assert_eq!(fetched, [true, true, false, false]);

        // Someone else has their own part, and the server's budget ends both
        for (user, bytes, fits) in [(USER_B, 25, true), (USER_C, 20, false)] {
            assert_eq!(
                db.protected_pool_egress_fits_for_user(&pool(), user, DAY, bytes, 25, 60)
                    .await
                    .expect("fits"),
                fits
            );
            assert_eq!(
                db.add_protected_pool_egress_for_user(&pool(), user, DAY, bytes, 25, 60, end)
                    .await
                    .expect("add"),
                fits,
                "{user}"
            );
        }
        // Another day, and a channel with the server's id, are not touched
        for (pool, day) in [
            (pool(), DAY + 1),
            (PoolKey::Channel(SERVER.to_string()), DAY),
        ] {
            assert!(db
                .add_protected_pool_egress(&pool, day, 60, 60, end)
                .await
                .expect("add"));
            assert!(!db
                .add_protected_pool_egress(&pool, day, 1, 60, end)
                .await
                .expect("add"));
        }
    });
}

/// Rows that a release without pools wrote are found by the server, given
/// their pool and counted, by a recount and by the first reservation.
/// Control: summing only the rows with a pool
#[tokio::test]
async fn rows_without_a_pool_are_found() {
    database_test!(|db| async move {
        insert_server(&db, true).await;
        let unstamped = |channel, size| ProtectedChannelBlob {
            pool: None,
            ..blob(channel, USER_A, size)
        };
        let id = attached(&db, unstamped(X, 30), "01M1").await;
        assert_eq!(counters(&db, &pool()).await, (0, 0));

        // The first reservation counts them, and refuses over them
        assert!(matches!(
            error_of(
                db.insert_protected_blob_reserved(&blob(Y, USER_B, 80), 100, 100)
                    .await
            ),
            ErrorType::ProtectedStorageFull {
                used: 0,
                allowance: 100
            }
        ));
        assert!(!has_pool_row(&db).await, "a refusal writes nothing");
        reserved(&db, blob(Y, USER_B, 5)).await;
        assert_eq!(counters(&db, &pool()).await, (30, 5));
        let row = db.fetch_protected_blob(X, &id).await.expect("the row");
        assert_eq!(row.pool, Some(BlobPool::Server));

        // One written later is found by the recount
        let late = uploaded(&db, unstamped(Y, 4)).await;
        assert_eq!(
            db.recount_protected_pool(&pool()).await.expect("recount"),
            ProtectedRecount::Healed
        );
        assert_eq!(counters(&db, &pool()).await, (34, 5));
        let row = db.fetch_protected_blob(Y, &late).await.expect("the row");
        assert_eq!(row.pool, Some(BlobPool::Server));
        assert_eq!(
            db.recount_protected_pool(&pool()).await.expect("recount"),
            ProtectedRecount::Unchanged
        );

        // They are no longer the channels' own
        for channel in [X, Y] {
            let own = PoolKey::Channel(channel.to_string());
            db.recount_protected_pool(&own).await.expect("recount");
            assert_eq!(counters(&db, &own).await, (0, 0));
        }
        db.mark_protected_blob_deleted(&late, ProtectedBlobDeletedReason::Orphan)
            .await
            .expect("release");
        assert_eq!(counters(&db, &pool()).await, (30, 5));
    });
}

/// However many old rows a server has, no transaction gives a pool to more
/// than a page of them: the time a transaction may take does not depend on
/// their number. Seen in the stream of changes, where one transaction has one
/// time. The counters are right after the recount and after the first
/// reservation.
/// Control: giving all of them their pool in the transaction that counts
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn old_rows_are_given_their_pool_page_by_page() {
    use std::collections::BTreeMap;

    use futures::StreamExt;
    use mongodb::change_stream::event::OperationType;

    use super::tests::with_mark_page;

    const PAGE: u32 = 3;

    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            return;
        };
        insert_server(&db, true).await;
        for (recounts, expected) in [(true, (70, 0)), (false, (140, 5))] {
            for _ in 0..7 {
                let old = ProtectedChannelBlob {
                    pool: None,
                    ..blob(X, USER_A, 10)
                };
                uploaded(&db, old).await;
            }
            set_pool_used(&db, None).await;

            let blobs = mongo.col::<bson::Document>("protected_channel_blobs");
            let mut changes = blobs.watch().await.expect("a change stream");
            if recounts {
                let recounted = with_mark_page(PAGE, db.recount_protected_pool(&pool())).await;
                assert_eq!(recounted.expect("recount"), ProtectedRecount::Healed);
            } else {
                let row = blob(Y, USER_B, 5);
                with_mark_page(PAGE, db.insert_protected_blob_reserved(&row, LOTS, 100))
                    .await
                    .expect("reserve");
            }
            assert_eq!(counters(&db, &pool()).await, expected);
            // Something to end the stream with
            let last = blob("01ELSEWHERE", USER_C, 1);
            mongo
                .col::<ProtectedChannelBlob>("protected_channel_blobs")
                .insert_one(&last)
                .await
                .expect("the last change");

            let mut pages = BTreeMap::new();
            loop {
                let next = tokio::time::timeout(std::time::Duration::from_secs(60), changes.next());
                let change = next
                    .await
                    .expect("the next change")
                    .expect("the stream goes on")
                    .expect("a change");
                match change.operation_type {
                    OperationType::Update => {
                        let updated = change.update_description.expect("what changed");
                        assert!(updated.updated_fields.contains_key("pool"));
                        let at = change.cluster_time.expect("its time");
                        *pages.entry((at.time, at.increment)).or_insert(0) += 1;
                    }
                    _ => {
                        let row = change.full_document.expect("the inserted row");
                        if row.get_str("_id").ok() == Some(last.id.as_str()) {
                            break;
                        }
                    }
                }
            }
            let sizes: Vec<u32> = pages.into_values().collect();
            assert_eq!(sizes, vec![3, 3, 1], "recount {recounts}");
            blobs
                .delete_one(doc! { "_id": &last.id })
                .await
                .expect("delete");
        }
    });
}

/// A page of old rows adds their bytes to counters that are there: a release
/// between the pages and the count takes out what was put in. Counters that
/// can't be trusted are left to the count.
/// Control: with a page that only stamps, the bytes are not there in
/// between; one that adds to a negative counter hides that it is wrong, and
/// one that adds to a counter that is no number fails
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn a_page_of_old_rows_brings_its_bytes() {
    use std::sync::{Arc, Mutex};

    use super::tests::{with_mark_page, with_recount_hook, Hook};

    database_test!(|db| async move {
        let Database::MongoDb(mongo) = &db else {
            return;
        };
        insert_server(&db, true).await;
        reserved(&db, blob(X, USER_B, 4)).await;
        let storage = mongo.col::<bson::Document>("protected_server_storage");
        // What the counters are when the files come, what is seen of them
        // before the count, and the bytes there are at the end
        for (used, seen, total) in [
            (bson::Bson::Int64(0), (Some(30), Some(4)), 30),
            (bson::Bson::Int64(-5), (Some(-5), Some(4)), 60),
            (bson::Bson::String("many".to_string()), (None, Some(4)), 90),
        ] {
            for _ in 0..3 {
                let old = ProtectedChannelBlob {
                    pool: None,
                    ..blob(X, USER_A, 10)
                };
                uploaded(&db, old).await;
            }
            storage
                .update_one(doc! { "_id": SERVER }, doc! { "$set": { "used": used } })
                .await
                .expect("update");

            let read = Arc::new(Mutex::new(Vec::new()));
            let hook: Hook = {
                let (mongo, read) = (mongo.clone(), read.clone());
                Arc::new(move || {
                    let (mongo, read) = (mongo.clone(), read.clone());
                    Box::pin(async move {
                        let row = mongo
                            .col::<bson::Document>("protected_server_storage")
                            .find_one(doc! { "_id": SERVER })
                            .await
                            .expect("find")
                            .expect("the pool's row");
                        let bytes = |field| row.get_i64(field).ok();
                        read.lock()
                            .expect("lock")
                            .push((bytes("used"), bytes("reserved")));
                    })
                })
            };
            let pool_key = pool();
            let recount = with_recount_hook(hook, db.recount_protected_pool(&pool_key));
            let recounted = with_mark_page(1, recount).await.expect("recount");
            assert_eq!(*read.lock().expect("lock"), vec![seen]);
            let expected = if seen.0 == Some(total) {
                ProtectedRecount::Unchanged
            } else {
                ProtectedRecount::Healed
            };
            assert_eq!(recounted, expected);
            assert_eq!(counters(&db, &pool()).await, (total, 4));
        }
    });
}

/// An upload or a release while the pool is recounted is in the counters
/// afterwards, with a storage row and without one.
/// Control: a recount that writes what it read outside its transaction; for
/// the release without a storage row, a release that does not write the
/// server
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn a_recount_keeps_what_happens_meanwhile() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::tests::{with_recount_hook, Hook};

    database_test!(|db| async move {
        if !matches!(db, Database::MongoDb(_)) {
            // Under its locks there is no such moment
            return;
        }
        insert_server(&db, true).await;
        for (used, uploads) in [
            (Some(9_999), true),
            (Some(9_999), false),
            (None, true),
            (None, false),
        ] {
            let what = format!("used {used:?}, uploads {uploads}");
            let kept = uploaded(&db, blob(X, USER_A, 10)).await;
            let file = uploaded(&db, blob(Y, USER_B, 5)).await;
            set_pool_used(&db, used).await;

            let calls = Arc::new(AtomicUsize::new(0));
            let hook: Hook = {
                let (db, file, calls) = (db.clone(), file.clone(), calls.clone());
                Arc::new(move || {
                    let (db, file, calls) = (db.clone(), file.clone(), calls.clone());
                    Box::pin(async move {
                        if calls.fetch_add(1, Ordering::SeqCst) > 0 {
                            return;
                        }
                        if uploads {
                            reserved(&db, blob(X, USER_C, 2)).await;
                        } else {
                            let reason = ProtectedBlobDeletedReason::Aborted;
                            db.mark_protected_blob_deleted(&file, reason)
                                .await
                                .expect("release");
                        }
                    })
                })
            };
            with_recount_hook(hook, db.recount_protected_pool(&pool()))
                .await
                .expect("recount");
            assert_eq!(calls.load(Ordering::SeqCst), 2, "{what}: it starts again");
            let expected = if uploads { (15, 2) } else { (10, 0) };
            assert_eq!(counters(&db, &pool()).await, expected, "{what}");

            let reason = ProtectedBlobDeletedReason::ChannelDeleted;
            for channel in [X, Y] {
                db.mark_protected_blobs_deleted_for_channel(channel, reason.clone())
                    .await
                    .expect("clear");
            }
            assert_eq!(counters(&db, &pool()).await, (0, 0), "{what}: {kept}");
        }
    });
}

/// The share check of an upload reads one person's files in one server, from
/// the index made for it.
/// Control: a sum without the server in its filter, or without the person
#[cfg(feature = "mongodb")]
#[tokio::test]
async fn a_persons_bytes_are_read_from_the_servers_index() {
    use super::ops::mongodb::uploader_live_pipeline;
    use super::tests::winning_scans;

    database_test!(|db| async move {
        db.migrate_database().await.expect("schema");
        let Database::MongoDb(mongo) = &db else {
            return;
        };
        for n in 0..20 {
            reserved(&db, blob(X, USER_A, 1)).await;
            reserved(&db, blob(Y, USER_B, 1)).await;
            let elsewhere = ProtectedChannelBlob {
                server_id: format!("01SERVER{n:017}"),
                ..blob(&format!("01CHANNEL{n:016}"), USER_A, 1)
            };
            reserved(&db, elsewhere).await;
        }
        let explained = mongo
            .db()
            .run_command(doc! {
                "explain": {
                    "aggregate": "protected_channel_blobs",
                    "pipeline": uploader_live_pipeline(&pool(), USER_A).expect("a pipeline"),
                    "cursor": {},
                },
                "verbosity": "executionStats",
            })
            .await
            .expect("explain");
        let mut scans = Vec::new();
        winning_scans(&bson::Bson::Document(explained.clone()), false, &mut scans);
        assert!(
            !scans.is_empty()
                && scans
                    .iter()
                    .all(|scan| scan == "IXSCAN:protected_channel_blobs_server_uploader_state"),
            "scanned {scans:?}: {explained}"
        );
        // And only their rows of it
        let read = docs_examined(&bson::Bson::Document(explained.clone()));
        assert_eq!(read, Some(20), "{explained}");
        assert_eq!(
            db.fetch_protected_pool_uploader_bytes(&pool(), USER_A)
                .await
                .expect("bytes"),
            20
        );
    });
}

/// The first `totalDocsExamined` of an explained command
#[cfg(feature = "mongodb")]
fn docs_examined(value: &bson::Bson) -> Option<i64> {
    match value {
        bson::Bson::Document(document) => match document.get("totalDocsExamined") {
            Some(bson::Bson::Int32(read)) => Some(i64::from(*read)),
            Some(bson::Bson::Int64(read)) => Some(*read),
            _ => document.values().find_map(docs_examined),
        },
        bson::Bson::Array(values) => values.iter().find_map(docs_examined),
        _ => None,
    }
}

/// A counter below zero is not trusted: the next reservation and the recount
/// both take the sum over every channel.
/// Control: a repair that sums one channel only
#[tokio::test]
async fn a_negative_pool_counter_is_repaired_from_every_channel() {
    database_test!(|db| async move {
        insert_server(&db, true).await;
        uploaded(&db, blob(X, USER_A, 40)).await;
        uploaded(&db, blob(Y, USER_B, 50)).await;

        set_pool_used(&db, Some(-5)).await;
        assert!(matches!(
            error_of(
                db.insert_protected_blob_reserved(&blob(X, USER_C, 20), 100, 100)
                    .await
            ),
            ErrorType::ProtectedStorageFull { used: 0, .. }
        ));
        db.insert_protected_blob_reserved(&blob(X, USER_C, 10), 100, 100)
            .await
            .expect("what is left");
        assert_eq!(counters(&db, &pool()).await, (90, 10));

        for used in [-5, 12] {
            set_pool_used(&db, Some(used)).await;
            assert_eq!(
                db.recount_protected_pool(&pool()).await.expect("recount"),
                ProtectedRecount::Healed
            );
            assert_eq!(counters(&db, &pool()).await, (90, 10));
        }
    });
}

/// A file released after its server is gone does not bring the storage row
/// back, and a row that is there without its server goes at the recount.
/// Control: a release that upserts the pool's row
#[tokio::test]
async fn a_late_release_leaves_no_pool_row() {
    database_test!(|db| async move {
        let late = [
            uploaded(&db, blob(X, USER_A, 5)).await,
            reserved(&db, blob(X, USER_A, 5)).await,
        ];
        let session = reserved(&db, chunked(Y, USER_A, 5, now_plus(600))).await;
        db.delete_server_protection_data(SERVER)
            .await
            .expect("the server is gone");
        assert!(!has_pool_row(&db).await);

        let reason = ProtectedBlobDeletedReason::Orphan;
        for id in &late {
            db.mark_protected_blob_deleted(id, reason.clone())
                .await
                .expect("release");
        }
        db.release_chunked_protected_reservation(&session, reason, DAY)
            .await
            .expect("release");
        assert!(!has_pool_row(&db).await);

        reserved(&db, blob(X, USER_A, 5)).await;
        assert!(has_pool_row(&db).await);
        for recounted in [ProtectedRecount::Healed, ProtectedRecount::Unchanged] {
            assert_eq!(
                db.recount_protected_pool(&pool()).await.expect("recount"),
                recounted
            );
            assert!(!has_pool_row(&db).await);
        }
    });
}

/// A recount of an ordinary server's pool is refused, and the files of its
/// channels stay the channels' own.
/// Control: a recount that does not ask whether the server is a Protected
/// one gives them a pool
#[tokio::test]
async fn an_ordinary_server_has_no_pool() {
    database_test!(|db| async move {
        insert_server(&db, false).await;
        let own = ProtectedChannelBlob {
            pool: None,
            ..blob(X, USER_A, 5)
        };
        let id = uploaded(&db, own).await;
        assert!(matches!(
            error_of(db.recount_protected_pool(&pool()).await),
            ErrorType::InvalidOperation
        ));
        assert!(!has_pool_row(&db).await);
        let row = db.fetch_protected_blob(X, &id).await.expect("the file");
        assert_eq!(row.pool, None);
        let channel = PoolKey::Channel(X.to_string());
        assert_eq!(counters(&db, &channel).await, (5, 0));
    });
}

/// The owner's list sums a person's sent files over the server's channels.
/// Control: the list of one channel
#[tokio::test]
async fn the_owners_list_covers_every_channel() {
    database_test!(|db| async move {
        attached(&db, blob(X, USER_A, 30), "01M1").await;
        attached(&db, blob(Y, USER_A, 40), "01M2").await;
        attached(&db, blob(Y, USER_B, 50), "01M3").await;
        uploaded(&db, blob(Y, USER_C, 60)).await;
        let (list, corrupt) = db
            .fetch_protected_pool_storage_by_uploader(&pool(), 10)
            .await
            .expect("the list");
        assert_eq!(
            list,
            vec![(USER_A.to_string(), 70), (USER_B.to_string(), 50)]
        );
        assert_eq!(corrupt, 0);
        assert_eq!(
            db.fetch_protected_pool_uploader_bytes(&pool(), USER_C)
                .await
                .expect("bytes"),
            60
        );
    });
}
