//! Every way a protected-channel file is deleted, end to end: the real delete
//! of each path, then the reconciler as production runs it (`Live`,
//! `LIMITS`), then a look at the object store itself. A path passes when the
//! object is gone from the store, the row is gone and the storage counters
//! are right, while the control files keep their bytes.
//!
//! Every delete path marks its files (design 7.7.5). It is checked at once
//! and must be through `SWEEP_MIN_AGE` later, long before the reconciler's
//! own mark could have finished the job, so a mark that is lost fails the
//! test instead of being made up for. What no path marked is the
//! anti-join's: a message row removed with no delete path stands for it, and
//! its objects must outlast a day.
//!
//! The tests run on the driver `TEST_DB` names, REFERENCE and MONGODB, in a
//! throwaway database, and against the scratch bucket autumn's store tests
//! use on the dev MinIO. `check_store` refuses any other store before a
//! byte is written. Every id is fresh, a test deletes what it stored, and it
//! only reads the keys of its own channels. Time passes by moving the rows'
//! `updated_at` back.

use std::{
    collections::BTreeSet,
    time::{Duration as StdDuration, SystemTime},
};

use iso8601_timestamp::{Duration, Timestamp};
use revolt_config::{FilesS3, ProtectedChannelFeatures};
use revolt_database::{
    mongodb::bson::{doc, Document},
    now_ms, prot_tank_account, prot_tank_target_key, release_day,
    test_teardown::TestDatabaseGuard,
    Channel, ChannelEntitlement, ChannelEntitlementSource, ChannelEntitlementState, Database,
    DatabaseInfo, EncryptedPayload, Message, ProtAccount, ProtTank, ProtTankTarget,
    ProtectedBlobDeletedReason, ProtectedBlobState, ProtectedChannelBlob, Server, ServerLegalHold,
    UploadSession, UploadSessionKind, UploadSessionState,
};
use revolt_files::{
    abort_multipart_in_s3, create_multipart_in_s3, delete_from_s3, fetch_stream_from_s3,
    list_multipart_uploads_in_s3, list_objects_in_s3, upload_raw_stream_to_s3, EncryptionKey,
    FileStorageRepository, S3Storage,
};
use revolt_models::v0;
use revolt_payments::engine;

use super::prune_protected_blobs::{tick, Cursors, Live, Report, LIMITS};
use super::prune_upload_sessions;

/// The scratch bucket of the S3-backed tests; never the prod one. Rows carry
/// their bucket, so no config override is needed.
const TEST_BUCKET: &str = "autumn-upload-tests";

/// The key id of the dev MinIO in the committed `Revolt.toml` and
/// `compose.yml`
const DEV_KEY_ID: &str = "minioautumn";

const ADMIN: &str = "01PCBE2EADMIN0000000000000";
const DEVICE: &str = "ffeeddccbbaa99887766554433221100";

/// Minutes past `SWEEP_MIN_AGE` (15) and the anti-join's grace (10), and far
/// short of the day a reconciled row waits and of the orphan age
const SHORTLY: i64 = 20;

/// Minutes past the day a reconciled row waits
const A_DAY: i64 = 25 * 60;

/// Minutes past the orphan age (6 hours)
const ORPHAN: i64 = 7 * 60;

/// Whether the configured store is the dev one. The crond tests of the
/// other E2EE sweeps that reach the store go through it as well.
pub(super) fn check_store(s3: &FilesS3) -> Result<(), String> {
    let url = reqwest::Url::parse(&s3.endpoint)
        .map_err(|error| format!("endpoint {:?}: {error}", s3.endpoint))?;
    let local = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    if url.scheme() != "http" || !local {
        return Err(format!("endpoint {:?} is not local", s3.endpoint));
    }
    if s3.access_key_id != DEV_KEY_ID {
        return Err("the store key is not the dev one".to_string());
    }
    Ok(())
}

fn new_id() -> String {
    ulid::Ulid::new().to_string()
}

fn minutes_before(at: &Timestamp, minutes: i64) -> Timestamp {
    at.checked_sub(Duration::minutes(minutes))
        .expect("timestamp")
}

/// Unpadded base64 of `bytes` zero bytes
fn zeros(bytes: usize) -> String {
    "A".repeat((bytes * 8).div_ceil(6))
}

/// The objects a test stored. Deletes them when a test fails; a test that
/// ends well has deleted them itself (`World::finish`).
#[derive(Default)]
struct Litter {
    paths: Vec<String>,
}

impl Drop for Litter {
    fn drop(&mut self) {
        let paths = std::mem::take(&mut self.paths);
        if paths.is_empty() {
            return;
        }
        // A thread and a runtime of its own, as `TestDatabaseGuard` does:
        // this may run while the test's runtime unwinds. Never panics.
        let _ = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async move {
                let _ = tokio::time::timeout(StdDuration::from_secs(10), async move {
                    for path in paths {
                        let _ = delete_from_s3(TEST_BUCKET, &path).await;
                    }
                })
                .await;
            });
        })
        .join();
    }
}

/// One member of one protected channel
#[derive(Clone)]
struct Place {
    server: String,
    channel: String,
    author: String,
}

/// A file as it was stored
struct File {
    row: ProtectedChannelBlob,
    data: Vec<u8>,
}

impl File {
    fn id(&self) -> &str {
        &self.row.id
    }
}

/// What a delete does to its rows by itself
enum How {
    /// Marks them with this reason
    Marked(ProtectedBlobDeletedReason),
    /// Nothing: the anti-join finds them
    Unmarked,
}

struct World {
    db: Database,
    _guard: TestDatabaseGuard,
    cursors: Cursors,
    litter: Litter,
    channels: BTreeSet<String>,
}

/// A throwaway database on the driver `TEST_DB` names, and the dev store.
/// Panics before it touches either when `TEST_DB` is not set or the store is
/// not the dev one.
async fn world() -> World {
    let driver = std::env::var("TEST_DB").expect("`TEST_DB` must be REFERENCE or MONGODB");
    assert!(
        matches!(driver.as_str(), "REFERENCE" | "MONGODB"),
        "`TEST_DB` must be REFERENCE or MONGODB"
    );
    if let Err(refusal) = check_store(&revolt_config::config().await.files.s3) {
        panic!("not the dev object store, nothing was written: {refusal}");
    }

    // The harness name shape the guard drops, panics included
    let suffix = 1_000_000 + (ulid::Ulid::new().random() % 9_000_000);
    let db = DatabaseInfo::Test(format!("revolt_test_{suffix}"))
        .connect()
        .await
        .expect("test database");
    let guard = TestDatabaseGuard::arm(&db).await;

    let storage = S3Storage::from_config(EncryptionKey::from_config().await).await;
    // Already-exists is fine
    let _ = storage.create_bucket(TEST_BUCKET).await;

    World {
        db,
        _guard: guard,
        cursors: Cursors::default(),
        litter: Litter::default(),
        channels: BTreeSet::new(),
    }
}

impl World {
    // -----------------------------------------------------------------
    // What is there before a delete
    // -----------------------------------------------------------------

    /// A server that lists `channels`
    async fn server(&self, channels: &[&str]) -> String {
        let id = new_id();
        let server: Server = serde_json::from_value(serde_json::json!({
            "_id": id,
            "owner": new_id(),
            "name": "files",
            "channels": channels,
            "default_permissions": 0,
        }))
        .expect("server");
        self.db.insert_server(&server).await.expect("server");
        id
    }

    /// The protected, paid channel `channel` of `server`, and a fresh member
    async fn place_at(&mut self, server: &str, channel: &str) -> Place {
        let row: Channel = serde_json::from_value(serde_json::json!({
            "channel_type": "TextChannel",
            "_id": channel,
            "server": server,
            "name": "files",
            "protected": true,
        }))
        .expect("channel");
        self.db.insert_channel(&row).await.expect("channel");

        let entitlement = ChannelEntitlement {
            id: new_id(),
            channel_id: channel.to_string(),
            server_id: server.to_string(),
            source: ChannelEntitlementSource::Crowdfund,
            slot_cap: 10,
            device_cap: None,
            state: ChannelEntitlementState::Active,
            granted_by: ADMIN.to_string(),
            created_at: minutes_before(&Timestamp::now_utc(), A_DAY),
            server_scope: false,
        };
        match &self.db {
            Database::Reference(reference) => {
                reference
                    .channel_entitlements
                    .lock()
                    .await
                    .insert(entitlement.id.clone(), entitlement);
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<ChannelEntitlement>("channel_entitlements")
                    .insert_one(&entitlement)
                    .await
                    .expect("entitlement");
            }
        }

        self.channels.insert(channel.to_string());
        Place {
            server: server.to_string(),
            channel: channel.to_string(),
            author: new_id(),
        }
    }

    /// A fresh channel of a fresh server
    async fn place(&mut self) -> Place {
        let channel = new_id();
        let server = self.server(&[&channel]).await;
        self.place_at(&server, &channel).await
    }

    /// Another channel of the same server, the same member
    async fn neighbour(&mut self, of: &Place) -> Place {
        let place = self.place_at(&of.server, &new_id()).await;
        Place {
            author: of.author.clone(),
            ..place
        }
    }

    /// Reserve the row and store the object, as an upload does up to its
    /// last write
    async fn reserved(&mut self, place: &Place, size: usize) -> File {
        self.reserve(place, size, false).await
    }

    /// A chunked upload that has assembled its object and not yet marked
    /// its row: the row is still the live reservation
    async fn assembled(&mut self, place: &Place, size: usize) -> File {
        self.reserve(place, size, true).await
    }

    async fn reserve(&mut self, place: &Place, size: usize, chunked: bool) -> File {
        let file = self.reservation(place, size, chunked).await;
        self.store(&file).await;
        file
    }

    /// Reserve the row and store nothing yet: a chunked upload whose object
    /// is not assembled
    async fn reservation(&mut self, place: &Place, size: usize, chunked: bool) -> File {
        let id = new_id();
        let now = Timestamp::now_utc();
        let row = ProtectedChannelBlob {
            path: ProtectedChannelBlob::object_path(&place.channel, &id),
            channel_id: place.channel.clone(),
            server_id: place.server.clone(),
            uploader_user_id: place.author.clone(),
            uploader_device_id: DEVICE.to_string(),
            size: size as i64,
            bucket_id: TEST_BUCKET.to_string(),
            chunked,
            state: ProtectedBlobState::Reserved,
            message_id: None,
            deleted_reason: None,
            held: false,
            reserved_until: chunked
                .then(|| now.checked_add(Duration::hours(2)).expect("timestamp")),
            created_at: now,
            updated_at: now,
            id,
            pool: None,
        };
        // No two files share their bytes
        let data: Vec<u8> = row.id.bytes().cycle().take(size).collect();

        self.db
            .insert_protected_blob_reserved(&row, 1_000_000, 100)
            .await
            .expect("reserve");
        self.litter.paths.push(row.path.clone());

        File { row, data }
    }

    /// Store the object of `file` at its row's path, as the last write of an
    /// upload or a chunked assembly does
    async fn store(&self, file: &File) {
        let size = file.data.len() as u64;
        upload_raw_stream_to_s3(
            &file.row.bucket_id,
            &file.row.path,
            futures::stream::iter([Ok::<_, revolt_result::Error>(file.data.clone())]),
            size,
            size,
        )
        .await
        .expect("store the object");
    }

    /// A finished upload
    async fn uploaded(&mut self, place: &Place, size: usize) -> File {
        let file = self.reserved(place, size).await;
        self.db
            .mark_protected_blob_uploaded(file.id())
            .await
            .expect("uploaded");
        file
    }

    /// A message of `place` that claims `files` in its own insert
    async fn send(&self, place: &Place, files: &[&File]) -> Message {
        let message = Message {
            id: new_id(),
            nonce: Some(new_id()),
            channel: place.channel.clone(),
            author: place.author.clone(),
            encrypted: Some(EncryptedPayload {
                v: EncryptedPayload::VERSION,
                group_id: "ab".repeat(32),
                epoch: 0,
                sender_device_id: DEVICE.to_string(),
                nonce: zeros(EncryptedPayload::NONCE_BYTES),
                ciphertext: zeros(EncryptedPayload::CIPHERTEXT_MIN_BYTES),
                sig: zeros(EncryptedPayload::SIG_BYTES),
                franking: None,
            }),
            blob_ids: Some(files.iter().map(|file| file.id().to_string()).collect()),
            ..Default::default()
        };
        self.db.insert_message(&message).await.expect("message");

        for file in files {
            let row = self.row(file).await.expect("row");
            assert_eq!(row.state, ProtectedBlobState::Attached);
            assert_eq!(row.message_id.as_ref(), Some(&message.id));
        }
        message
    }

    /// A file of `size` bytes, sent in a message of its own
    async fn sent(&mut self, place: &Place, size: usize) -> File {
        let file = self.uploaded(place, size).await;
        self.send(place, &[&file]).await;
        file
    }

    /// Remove the message of `file` and nothing else: the driver's row
    /// delete, which marks no file. It leaves what a send that lost its race
    /// with a delete leaves, an attached file whose message is gone.
    async fn unsend(&self, file: &File) {
        let row = self.row(file).await.expect("row");
        let message_id = row.message_id.expect("a sent file");
        self.db
            .delete_message(&message_id)
            .await
            .expect("remove the message");
    }

    // -----------------------------------------------------------------
    // Time and the reconciler
    // -----------------------------------------------------------------

    /// Let `minutes` pass for every row
    async fn pass(&self, minutes: i64) {
        match &self.db {
            Database::Reference(reference) => {
                for row in reference.protected_channel_blobs.lock().await.values_mut() {
                    row.updated_at = minutes_before(&row.updated_at, minutes);
                }
            }
            Database::MongoDb(mongo) => {
                let rows: Vec<ProtectedChannelBlob> = mongo
                    .find("protected_channel_blobs", doc! {})
                    .await
                    .expect("rows");
                for mut row in rows {
                    row.updated_at = minutes_before(&row.updated_at, minutes);
                    // The typed write stores the Int64 every driver write does
                    let result = mongo
                        .col::<ProtectedChannelBlob>("protected_channel_blobs")
                        .replace_one(doc! { "_id": &row.id }, &row)
                        .await
                        .expect("updated_at");
                    assert_eq!(result.matched_count, 1);
                }
            }
        }
    }

    /// One tick of the production reconciler; nothing in it may fail
    async fn tick(&mut self) -> Report {
        let report = tick(
            &Live { db: &self.db },
            &ProtectedChannelFeatures::default(),
            &LIMITS,
            &mut self.cursors,
        )
        .await;
        for counts in [
            &report.orphans,
            &report.idle,
            &report.access,
            &report.attached,
            &report.sweep,
            &report.recount,
        ] {
            assert_eq!((counts.failed, counts.corrupt), (0, 0), "{report:?}");
        }
        report
    }

    // -----------------------------------------------------------------
    // What is left
    // -----------------------------------------------------------------

    /// The stored row, by id alone
    async fn row(&self, file: &File) -> Option<ProtectedChannelBlob> {
        match &self.db {
            Database::Reference(reference) => reference
                .protected_channel_blobs
                .lock()
                .await
                .get(file.id())
                .cloned(),
            Database::MongoDb(mongo) => mongo
                .col::<ProtectedChannelBlob>("protected_channel_blobs")
                .find_one(doc! { "_id": file.id() })
                .await
                .expect("row"),
        }
    }

    /// Every object the store has for `channel`
    async fn objects(&self, channel: &str) -> BTreeSet<String> {
        list_objects_in_s3(TEST_BUCKET, Some(&format!("e2ee_pc/{channel}/")))
            .await
            .expect("list")
            .into_iter()
            .map(|object| object.key)
            .collect()
    }

    /// The store holds exactly the objects of `files`, over every channel
    /// of this test
    async fn assert_objects(&self, files: &[&File], when: &str) {
        for channel in &self.channels {
            let expected: BTreeSet<String> = files
                .iter()
                .filter(|file| file.row.channel_id == *channel)
                .map(|file| file.row.path.clone())
                .collect();
            assert_eq!(self.objects(channel).await, expected, "{when}");
        }
    }

    /// The objects of `files` are stored byte for byte
    async fn assert_bytes(&self, files: &[&File]) {
        for file in files {
            let stored = fetch_stream_from_s3(TEST_BUCKET, &file.row.path)
                .await
                .expect("object")
                .collect()
                .await
                .expect("object")
                .into_bytes();
            assert!(stored[..] == file.data[..], "{} changed", file.id());
        }
    }

    /// The counters of every channel count `used` and `reserved`, no more
    async fn assert_counters(&self, used: &[&File], reserved: &[&File], when: &str) {
        for channel in &self.channels {
            let sum = |files: &[&File]| -> i64 {
                files
                    .iter()
                    .filter(|file| file.row.channel_id == *channel)
                    .map(|file| file.row.size)
                    .sum()
            };
            let storage = self
                .db
                .fetch_protected_storage(channel)
                .await
                .expect("storage");
            assert_eq!(
                (storage.used, storage.reserved),
                (sum(used), sum(reserved)),
                "{when}"
            );
        }
    }

    async fn assert_marked(&self, files: &[&File], reason: &ProtectedBlobDeletedReason) {
        for file in files {
            let row = self.row(file).await.expect("row");
            assert_eq!(row.state, ProtectedBlobState::Deleted);
            assert_eq!(row.deleted_reason.as_ref(), Some(reason));
        }
    }

    async fn assert_attached(&self, files: &[&File], when: &str) {
        for file in files {
            let row = self.row(file).await.expect("row");
            assert_eq!(row.state, ProtectedBlobState::Attached, "{when}");
            assert_eq!(row.deleted_reason, None, "{when}");
        }
    }

    async fn assert_no_rows(&self, files: &[&File]) {
        for file in files {
            assert_eq!(self.row(file).await, None);
        }
    }

    /// Follow a delete to its end: what it did at once, when its files are
    /// destroyed, and that the attached files of `kept` are not
    async fn assert_destroyed(&mut self, how: How, gone: &[&File], kept: &[&File]) {
        let all: Vec<&File> = gone.iter().chain(kept).copied().collect();
        // Vacuous with nothing on one of the sides
        assert!(!gone.is_empty() && !kept.is_empty());

        match &how {
            How::Marked(reason) => {
                self.assert_marked(gone, reason).await;
                self.assert_counters(kept, &[], "marked").await;
            }
            How::Unmarked => {
                self.assert_attached(gone, "not marked").await;
                self.assert_counters(&all, &[], "not marked").await;
            }
        }

        // Too young for anything
        let report = self.tick().await;
        assert_eq!(report.sweep.done, 0);
        self.assert_objects(&all, "at once").await;

        self.pass(SHORTLY).await;
        if let How::Unmarked = how {
            // The anti-join finds them and marks them, no more
            let report = self.tick().await;
            assert_eq!(report.attached.done, gone.len() as u64);
            self.assert_marked(gone, &ProtectedBlobDeletedReason::Reconciled)
                .await;
            self.assert_counters(kept, &[], "reconciled").await;
            self.assert_objects(&all, "reconciled").await;

            // The age that is enough for a delete of its own is not
            self.pass(SHORTLY).await;
            let report = self.tick().await;
            assert_eq!(report.sweep.done, 0);
            self.assert_objects(&all, "reconciled, not a day old").await;

            self.pass(A_DAY).await;
        }
        let report = self.tick().await;
        assert_eq!(report.sweep.done, gone.len() as u64);

        self.assert_no_rows(gone).await;
        self.assert_objects(kept, "swept").await;

        // Nothing is left to do, however late
        self.pass(A_DAY).await;
        let report = self.tick().await;
        assert_eq!((report.attached.done, report.sweep.done), (0, 0));
        self.assert_attached(kept, "kept").await;
        self.assert_objects(kept, "kept").await;
        self.assert_bytes(kept).await;
        self.assert_counters(kept, &[], "kept").await;
    }

    /// Delete what is still stored. Not reached by a test that fails: its
    /// objects go with `Litter`.
    async fn finish(mut self) {
        for path in &self.litter.paths {
            delete_from_s3(TEST_BUCKET, path).await.expect("clean up");
        }
        self.assert_objects(&[], "cleaned up").await;
        self.litter.paths.clear();
    }
}

/// `Message::delete` marks the message's files
#[tokio::test]
async fn a_message_delete_destroys_its_files() {
    let mut world = world().await;
    let place = world.place().await;
    let first = world.uploaded(&place, 1_000).await;
    let second = world.uploaded(&place, 2_000).await;
    let message = world.send(&place, &[&first, &second]).await;

    // A message of the same channel, a channel of the same server and
    // member, a channel of another server
    let beside = world.sent(&place, 300).await;
    let neighbour = world.neighbour(&place).await;
    let neighbour = world.sent(&neighbour, 400).await;
    let elsewhere = world.place().await;
    let elsewhere = world.sent(&elsewhere, 500).await;

    message.delete(&world.db).await.expect("delete");

    world
        .assert_destroyed(
            How::Marked(ProtectedBlobDeletedReason::MessageGone),
            &[&first, &second],
            &[&beside, &neighbour, &elsewhere],
        )
        .await;
    world.finish().await;
}

/// `Message::bulk_delete` marks the files of every message it deletes
#[tokio::test]
async fn a_bulk_delete_destroys_its_files() {
    let mut world = world().await;
    let place = world.place().await;
    let first = world.uploaded(&place, 1_000).await;
    let second = world.uploaded(&place, 2_000).await;
    let third = world.uploaded(&place, 3_000).await;
    let message = world.send(&place, &[&first, &second]).await;
    let other = world.send(&place, &[&third]).await;

    let beside = world.sent(&place, 300).await;
    let neighbour = world.neighbour(&place).await;
    let neighbour = world.sent(&neighbour, 400).await;
    // Named in the call, but in another channel than the one given
    let elsewhere = world.place().await;
    let foreign_file = world.uploaded(&elsewhere, 500).await;
    let foreign = world.send(&elsewhere, &[&foreign_file]).await;

    Message::bulk_delete(
        &world.db,
        &place.channel,
        vec![message.id, other.id, foreign.id],
    )
    .await
    .expect("bulk delete");

    world
        .assert_destroyed(
            How::Marked(ProtectedBlobDeletedReason::MessageGone),
            &[&first, &second, &third],
            &[&beside, &neighbour, &foreign_file],
        )
        .await;
    world.finish().await;
}

/// `Message::bulk_delete_by_author_since` (a ban) marks the files of the
/// messages it deletes
#[tokio::test]
async fn a_delete_by_author_destroys_its_files() {
    let mut world = world().await;
    let place = world.place().await;
    let first = world.sent(&place, 1_000).await;
    let second = world.sent(&place, 2_000).await;

    let other_author = Place {
        author: new_id(),
        ..place.clone()
    };
    let beside = world.sent(&other_author, 300).await;
    // The same author, in a channel that was not named
    let neighbour = world.neighbour(&place).await;
    let neighbour = world.sent(&neighbour, 400).await;
    let elsewhere = world.place().await;
    let elsewhere = world.sent(&elsewhere, 500).await;

    Message::bulk_delete_by_author_since(
        &world.db,
        std::slice::from_ref(&place.channel),
        &place.author,
        SystemTime::now() - StdDuration::from_secs(3_600),
    )
    .await
    .expect("delete by author");

    world
        .assert_destroyed(
            How::Marked(ProtectedBlobDeletedReason::MessageGone),
            &[&first, &second],
            &[&beside, &neighbour, &elsewhere],
        )
        .await;
    world.finish().await;
}

/// A message whose row went without any delete path marks nothing: the
/// anti-join finds its file, and the file waits its day
#[tokio::test]
async fn a_message_gone_without_a_mark_loses_its_files() {
    let mut world = world().await;
    let place = world.place().await;
    let first = world.sent(&place, 1_000).await;
    let second = world.sent(&place, 2_000).await;

    let beside = world.sent(&place, 300).await;
    let neighbour = world.neighbour(&place).await;
    let neighbour = world.sent(&neighbour, 400).await;
    let elsewhere = world.place().await;
    let elsewhere = world.sent(&elsewhere, 500).await;

    world.unsend(&first).await;
    world.unsend(&second).await;

    world
        .assert_destroyed(
            How::Unmarked,
            &[&first, &second],
            &[&beside, &neighbour, &elsewhere],
        )
        .await;
    world.finish().await;
}

/// `delete_messages_by_user` (an account deletion) marks the files of the
/// user's messages, in every channel. Both drivers delete the messages; what
/// Reference leaves to do there is the ordinary attachments.
#[tokio::test]
async fn a_delete_by_user_destroys_its_files() {
    let mut world = world().await;
    let place = world.place().await;
    let first = world.sent(&place, 1_000).await;
    let neighbour = world.neighbour(&place).await;
    let second = world.sent(&neighbour, 2_000).await;

    let other_author = Place {
        author: new_id(),
        ..place.clone()
    };
    let beside = world.sent(&other_author, 300).await;
    let elsewhere = world.place().await;
    let elsewhere = world.sent(&elsewhere, 500).await;

    world
        .db
        .delete_messages_by_user(&place.author)
        .await
        .expect("delete by user");

    world
        .assert_destroyed(
            How::Marked(ProtectedBlobDeletedReason::MessageGone),
            &[&first, &second],
            &[&beside, &elsewhere],
        )
        .await;
    world.finish().await;
}

/// `Channel::delete` marks every file of the channel, sent or not
#[tokio::test]
async fn a_channel_delete_destroys_its_files() {
    let mut world = world().await;
    let place = world.place().await;
    let first = world.sent(&place, 1_000).await;
    let second = world.sent(&place, 2_000).await;
    let unsent = world.uploaded(&place, 30).await;
    let unfinished = world.reserved(&place, 40).await;

    let neighbour = world.neighbour(&place).await;
    let neighbour = world.sent(&neighbour, 400).await;
    let elsewhere = world.place().await;
    let elsewhere = world.sent(&elsewhere, 500).await;

    world
        .db
        .fetch_channel(&place.channel)
        .await
        .expect("channel")
        .delete(&world.db)
        .await
        .expect("channel delete");

    world
        .assert_destroyed(
            How::Marked(ProtectedBlobDeletedReason::ChannelDeleted),
            &[&first, &second, &unsent, &unfinished],
            &[&neighbour, &elsewhere],
        )
        .await;
    world.finish().await;
}

/// `Server::delete` marks the files of every channel it lists and of every
/// channel with an entitlement
#[tokio::test]
async fn a_server_delete_destroys_its_files() {
    let mut world = world().await;
    let listed_id = new_id();
    let server = world.server(&[&listed_id]).await;
    let listed = world.place_at(&server, &listed_id).await;
    let unlisted = world.place_at(&server, &new_id()).await;
    let first = world.sent(&listed, 1_000).await;
    let second = world.sent(&unlisted, 2_000).await;
    let unsent = world.uploaded(&listed, 30).await;

    let elsewhere = world.place().await;
    let elsewhere = world.sent(&elsewhere, 500).await;

    world
        .db
        .fetch_server(&server)
        .await
        .expect("server")
        .delete(&world.db)
        .await
        .expect("server delete");

    world
        .assert_destroyed(
            How::Marked(ProtectedBlobDeletedReason::ChannelDeleted),
            &[&first, &second, &unsent],
            &[&elsewhere],
        )
        .await;
    world.finish().await;
}

/// The entitlement of `channel` becomes the Deleted tombstone
async fn entitlement_deleted(db: &Database, channel: &str) {
    match db {
        Database::Reference(reference) => {
            let mut entitlements = reference.channel_entitlements.lock().await;
            let entitlement = entitlements
                .values_mut()
                .find(|entitlement| entitlement.channel_id == channel)
                .expect("entitlement");
            entitlement.state = ChannelEntitlementState::Deleted;
        }
        Database::MongoDb(mongo) => {
            let result = mongo
                .col::<Document>("channel_entitlements")
                .update_one(
                    doc! { "channel_id": channel },
                    doc! { "$set": { "state": "Deleted" } },
                )
                .await
                .expect("entitlement");
            assert_eq!(result.matched_count, 1);
        }
    }
}

/// The S5 purge of an ended channel marks every file of the channel
#[tokio::test]
async fn a_purge_destroys_the_channels_files() {
    let mut world = world().await;
    let place = world.place().await;
    let first = world.sent(&place, 1_000).await;
    let second = world.sent(&place, 2_000).await;
    let unsent = world.uploaded(&place, 30).await;

    let neighbour = world.neighbour(&place).await;
    let neighbour = world.sent(&neighbour, 400).await;
    let elsewhere = world.place().await;
    let elsewhere = world.sent(&elsewhere, 500).await;

    entitlement_deleted(&world.db, &place.channel).await;
    let counts = world
        .db
        .purge_protected_channel_content(&place.channel)
        .await
        .expect("purge")
        .expect("no legal hold");
    assert_eq!((counts.messages, counts.blobs), (2, 3));

    world
        .assert_destroyed(
            How::Marked(ProtectedBlobDeletedReason::Purged),
            &[&first, &second, &unsent],
            &[&neighbour, &elsewhere],
        )
        .await;
    world.finish().await;
}

/// The abuse termination staff run (`engine::tank::terminate_prot_tank`, the
/// body of the admin route) purges the channel itself
#[tokio::test]
async fn a_termination_destroys_the_channels_files() {
    let mut world = world().await;
    let place = world.place().await;
    let first = world.sent(&place, 1_000).await;
    let second = world.sent(&place, 2_000).await;

    let neighbour = world.neighbour(&place).await;
    let neighbour = world.sent(&neighbour, 400).await;
    let elsewhere = world.place().await;
    let elsewhere = world.sent(&elsewhere, 500).await;

    // A launched tank with nothing in it, so nothing is posted
    let now = now_ms();
    let tank = ProtTank {
        id: new_id(),
        target: ProtTankTarget::Channel {
            channel_id: place.channel.clone(),
        },
        target_key: prot_tank_target_key(&place.channel),
        server_id: place.server.clone(),
        created_by: place.author.clone(),
        plan: v0::ProtPlan::Channel,
        slot_tier: 10,
        pending_slot_tier: None,
        daily_cost: 40,
        rate_card: "40/90/160/280".to_string(),
        stage: v0::ProtTankStage::Active,
        exhausted_at: None,
        next_burn_day: None,
        launched_at: Some(now),
        final_warning_at: None,
        warnings_epoch: 0,
        pause_shift_for: None,
        settle_cause: None,
        ended_at: None,
        terminated_by: None,
        purged_at: None,
        purge_passes: 0,
        version: 1,
        created_at: now,
        updated_at: now,
    };
    let account = ProtAccount {
        id: prot_tank_account(&tank.id),
        currency: v0::ProtCurrency::Prot,
        balance: 0,
        version: 1,
        updated_at: now,
    };
    match &world.db {
        Database::Reference(reference) => {
            reference
                .prot_tanks
                .lock()
                .await
                .insert(tank.id.clone(), tank.clone());
            reference
                .prot_accounts
                .lock()
                .await
                .insert(account.id.clone(), account);
        }
        Database::MongoDb(mongo) => {
            mongo
                .col::<ProtTank>("prot_tanks")
                .insert_one(&tank)
                .await
                .expect("tank");
            mongo
                .col::<ProtAccount>("prot_accounts")
                .insert_one(&account)
                .await
                .expect("account");
        }
    }

    engine::tank::terminate_prot_tank(&world.db, ADMIN, &tank.id, "abuse report", now)
        .await
        .expect("terminate");
    // It purged now, and did not leave it to the clock
    let ended = world
        .db
        .fetch_prot_tank(&tank.id)
        .await
        .expect("tank")
        .expect("tank");
    assert_eq!(ended.stage, v0::ProtTankStage::Terminated);
    assert_eq!(ended.purge_passes, 1);

    world
        .assert_destroyed(
            How::Marked(ProtectedBlobDeletedReason::Purged),
            &[&first, &second],
            &[&neighbour, &elsewhere],
        )
        .await;
    world.finish().await;
}

/// An upload that was never sent, and one whose last write was lost after
/// its object was stored, go after the orphan age. A younger upload stays.
#[tokio::test]
async fn orphan_uploads_are_destroyed() {
    let mut world = world().await;
    let place = world.place().await;
    let unsent = world.uploaded(&place, 1_000).await;
    let unfinished = world.reserved(&place, 2_000).await;
    let sent = world.sent(&place, 300).await;
    let elsewhere = world.place().await;
    let elsewhere = world.sent(&elsewhere, 500).await;

    let report = world.tick().await;
    assert_eq!(report.orphans.done, 0);
    world
        .assert_counters(&[&unsent, &sent, &elsewhere], &[&unfinished], "uploaded")
        .await;

    world.pass(ORPHAN).await;
    let young = world.uploaded(&place, 70).await;
    let all = [&unsent, &unfinished, &sent, &young, &elsewhere];
    let kept = [&sent, &young, &elsewhere];

    let report = world.tick().await;
    assert_eq!((report.orphans.done, report.sweep.done), (2, 0));
    world
        .assert_marked(&[&unsent, &unfinished], &ProtectedBlobDeletedReason::Orphan)
        .await;
    world.assert_objects(&all, "marked").await;
    world.assert_counters(&kept, &[], "marked").await;

    world.pass(SHORTLY).await;
    let report = world.tick().await;
    assert_eq!((report.orphans.done, report.sweep.done), (0, 2));
    world.assert_no_rows(&[&unsent, &unfinished]).await;
    world.assert_attached(&[&sent, &elsewhere], "kept").await;
    let row = world.row(&young).await.expect("row");
    assert_eq!(row.state, ProtectedBlobState::Uploaded);
    world.assert_objects(&kept, "swept").await;
    world.assert_bytes(&kept).await;
    world.assert_counters(&kept, &[], "swept").await;

    world.finish().await;
}

/// S9 sets `held`; there is no driver method for it yet, so write it directly
async fn set_held(db: &Database, file: &File, held: bool) {
    match db {
        Database::Reference(reference) => {
            reference
                .protected_channel_blobs
                .lock()
                .await
                .get_mut(file.id())
                .expect("row")
                .held = held;
        }
        Database::MongoDb(mongo) => {
            let result = mongo
                .col::<Document>("protected_channel_blobs")
                .update_one(
                    doc! { "_id": file.id() },
                    doc! { "$set": { "held": held } },
                )
                .await
                .expect("held");
            assert_eq!(result.matched_count, 1);
        }
    }
}

/// A held row keeps its object through the delete of its message, a single
/// delete or a ban's, both of which pass over it, and loses it once the hold
/// is off
#[tokio::test]
async fn a_held_row_keeps_its_object() {
    let mut world = world().await;
    let place = world.place().await;
    let held = world.uploaded(&place, 1_000).await;
    let free = world.uploaded(&place, 2_000).await;
    let message = world.send(&place, &[&held, &free]).await;
    let by_author = world.neighbour(&place).await;
    let held_too = world.sent(&by_author, 300).await;
    set_held(&world.db, &held, true).await;
    set_held(&world.db, &held_too, true).await;

    message.delete(&world.db).await.expect("delete");
    Message::bulk_delete_by_author_since(
        &world.db,
        std::slice::from_ref(&by_author.channel),
        &by_author.author,
        SystemTime::now() - StdDuration::from_secs(3_600),
    )
    .await
    .expect("delete by author");
    world
        .assert_marked(&[&free], &ProtectedBlobDeletedReason::MessageGone)
        .await;

    world.pass(SHORTLY).await;
    let report = world.tick().await;
    assert_eq!((report.attached.done, report.sweep.done), (0, 1));
    for _ in 0..3 {
        world.pass(A_DAY).await;
        let report = world.tick().await;
        assert_eq!((report.attached.done, report.sweep.done), (0, 0));
    }
    let kept = [&held, &held_too];
    world.assert_no_rows(&[&free]).await;
    world.assert_attached(&kept, "held").await;
    world.assert_objects(&kept, "held").await;
    world.assert_bytes(&kept).await;
    // Held files still count
    world.assert_counters(&kept, &[], "held").await;

    // Nothing but the hold kept them
    set_held(&world.db, &held, false).await;
    set_held(&world.db, &held_too, false).await;
    let report = world.tick().await;
    assert_eq!((report.attached.done, report.sweep.done), (2, 0));
    world.pass(A_DAY).await;
    let report = world.tick().await;
    assert_eq!(report.sweep.done, 2);
    world.assert_no_rows(&kept).await;
    world.assert_objects(&[], "hold off").await;
    world.assert_counters(&[], &[], "hold off").await;

    world.finish().await;
}

/// The sweep destroys nothing of a server under legal hold, marked by the
/// delete or by the anti-join, and catches up once the hold is cleared.
/// Another server's files go meanwhile.
#[tokio::test]
async fn a_server_under_legal_hold_keeps_its_objects() {
    let mut world = world().await;
    let place = world.place().await;
    let marked = world.uploaded(&place, 1_000).await;
    let message = world.send(&place, &[&marked]).await;
    let by_author = world.neighbour(&place).await;
    let unmarked = world.sent(&by_author, 2_000).await;
    let elsewhere = world.place().await;
    let free = world.uploaded(&elsewhere, 300).await;
    let free_message = world.send(&elsewhere, &[&free]).await;

    world
        .db
        .set_server_legal_hold(&ServerLegalHold {
            id: place.server.clone(),
            set_at: Timestamp::now_utc(),
            set_by: ADMIN.to_string(),
            note: None,
        })
        .await
        .expect("hold");

    message.delete(&world.db).await.expect("delete");
    free_message.delete(&world.db).await.expect("delete");
    // No delete path leaves a file unmarked any more: only the row goes
    world.unsend(&unmarked).await;

    world.pass(SHORTLY).await;
    let report = world.tick().await;
    assert_eq!((report.attached.done, report.sweep.done), (1, 1));
    assert_eq!(report.sweep.held, 1);
    for _ in 0..3 {
        world.pass(A_DAY).await;
        let report = world.tick().await;
        assert_eq!((report.sweep.done, report.sweep.held), (0, 2));
    }
    let kept = [&marked, &unmarked];
    world.assert_no_rows(&[&free]).await;
    world
        .assert_marked(&[&marked], &ProtectedBlobDeletedReason::MessageGone)
        .await;
    world
        .assert_marked(&[&unmarked], &ProtectedBlobDeletedReason::Reconciled)
        .await;
    world.assert_objects(&kept, "held").await;
    world.assert_bytes(&kept).await;
    // The mark released the bytes, hold or not
    world.assert_counters(&[], &[], "held").await;

    world
        .db
        .clear_server_legal_hold(&place.server)
        .await
        .expect("clear");
    let report = world.tick().await;
    assert_eq!((report.sweep.done, report.sweep.held), (2, 0));
    world.assert_no_rows(&kept).await;
    world.assert_objects(&[], "hold cleared").await;

    world.finish().await;
}

/// M5: a chunked upload that assembled its object and never marked its row
/// is reaped unowned. Its upload is aborted, its row marked `Aborted` and
/// its bytes released, and its object stays: the session reaper never
/// deletes an `e2ee_pc/` object. The reconciler's sweep does, and keeps it
/// while the server is under legal hold.
#[tokio::test]
async fn m5_pc_unowned_under_server_hold_object_stays() {
    let mut world = world().await;
    let place = world.place().await;
    let file = world.assembled(&place, 1_000).await;
    world.assert_counters(&[], &[&file], "reserved").await;

    let mut session = UploadSession::new_e2ee(
        place.author.clone(),
        UploadSessionKind::ProtectedChannel {
            channel_id: place.channel.clone(),
            server_id: place.server.clone(),
            blob_id: file.id().to_string(),
            sender_device_id: DEVICE.to_string(),
        },
        file.row.size,
        file.row.size,
        TEST_BUCKET.to_string(),
        Duration::hours(48),
    );
    assert_eq!(session.path, file.row.path);
    session.state = UploadSessionState::Completing;
    session.expires_at = minutes_before(&Timestamp::now_utc(), 2 * 60);
    session.s3_upload_id = create_multipart_in_s3(TEST_BUCKET, &session.path)
        .await
        .expect("open an upload");
    world
        .db
        .insert_upload_session(&session)
        .await
        .expect("session");

    world
        .db
        .set_server_legal_hold(&ServerLegalHold {
            id: place.server.clone(),
            set_at: Timestamp::now_utc(),
            set_by: ADMIN.to_string(),
            note: None,
        })
        .await
        .expect("hold");

    let reaped = prune_upload_sessions::reap(
        &prune_upload_sessions::Live { db: &world.db },
        &session,
        Timestamp::now_utc(),
        Duration::hours(1),
    )
    .await;
    // The upload goes whatever the assertions find
    let left = list_multipart_uploads_in_s3(TEST_BUCKET, &session.path)
        .await
        .expect("list by exact key");
    for upload in &left {
        let _ = abort_multipart_in_s3(TEST_BUCKET, &upload.key, &upload.upload_id).await;
    }
    assert_eq!(
        reaped.expect("reap"),
        prune_upload_sessions::Reaped::Removed
    );
    assert!(left.is_empty(), "the upload was not aborted: {left:?}");
    assert!(world.db.fetch_upload_session(&session.id).await.is_err());
    world
        .assert_marked(&[&file], &ProtectedBlobDeletedReason::Aborted)
        .await;
    world.assert_objects(&[&file], "reaped").await;
    world.assert_bytes(&[&file]).await;
    world.assert_counters(&[], &[], "released").await;

    // A chunked row waits the day, hold or not (wave-3 audit item 1)
    world.pass(SHORTLY).await;
    let report = world.tick().await;
    assert_eq!((report.sweep.done, report.sweep.held), (0, 0));
    world
        .assert_objects(&[&file], "a chunked row waits a day")
        .await;

    world.pass(A_DAY).await;
    for _ in 0..2 {
        let report = world.tick().await;
        assert_eq!((report.sweep.done, report.sweep.held), (0, 1));
        world.assert_objects(&[&file], "held").await;
    }

    world
        .db
        .clear_server_legal_hold(&place.server)
        .await
        .expect("clear");
    let report = world.tick().await;
    assert_eq!((report.sweep.done, report.sweep.held), (1, 0));
    world.assert_no_rows(&[&file]).await;
    world.assert_objects(&[], "hold cleared").await;

    world.finish().await;
}

/// Wave-3 audit item 1: a chunked upload's row is released (the owner's
/// release, the access pass) while its complete is between the extend and
/// the mark. The assembly lands after the release and the mark misses. The
/// row outlasts the 15 minutes of a one-shot row, so arm (c) finds it again
/// once the late object is there, and deletes the object, then the row. A
/// server under legal hold keeps both until the hold is cleared.
#[tokio::test]
async fn late_assembly_after_release_object_reaped_by_arm_c() {
    let mut world = world().await;
    let place = world.place().await;
    let held_place = world.place().await;
    let late = world.reservation(&place, 1_000, true).await;
    let held = world.reservation(&held_place, 2_000, true).await;
    world
        .assert_counters(&[], &[&late, &held], "reserved")
        .await;
    world
        .db
        .set_server_legal_hold(&ServerLegalHold {
            id: held_place.server.clone(),
            set_at: Timestamp::now_utc(),
            set_by: ADMIN.to_string(),
            note: None,
        })
        .await
        .expect("hold");

    // Released mid-commit: after the extend, before the assembly lands
    let day = release_day(&Timestamp::now_utc());
    for file in [&late, &held] {
        let released = world
            .db
            .release_chunked_protected_reservation(
                file.id(),
                ProtectedBlobDeletedReason::Aborted,
                day,
            )
            .await
            .expect("release");
        assert!(released, "{}", file.id());
    }
    world
        .assert_marked(&[&late, &held], &ProtectedBlobDeletedReason::Aborted)
        .await;
    world.assert_counters(&[], &[], "released").await;
    world.assert_objects(&[], "nothing assembled yet").await;

    // Past the 15 minutes of a one-shot row: both rows stay
    world.pass(SHORTLY).await;
    let report = world.tick().await;
    assert_eq!(report.sweep.done, 0);
    world
        .assert_marked(&[&late, &held], &ProtectedBlobDeletedReason::Aborted)
        .await;

    // The assembly lands; the mark misses
    for file in [&late, &held] {
        world.store(file).await;
        let mark = world.db.mark_protected_blob_uploaded(file.id()).await;
        assert!(mark.is_err(), "{}", file.id());
    }
    world
        .assert_objects(&[&late, &held], "assembled after the release")
        .await;
    let report = world.tick().await;
    assert_eq!(report.sweep.done, 0);
    world.assert_counters(&[], &[], "assembled").await;

    // A day on: the late object goes with its row; the hold keeps both
    world.pass(A_DAY).await;
    let report = world.tick().await;
    assert_eq!((report.sweep.done, report.sweep.held), (1, 1));
    world.assert_no_rows(&[&late]).await;
    world
        .assert_marked(&[&held], &ProtectedBlobDeletedReason::Aborted)
        .await;
    world.assert_objects(&[&held], "held").await;
    world.assert_bytes(&[&held]).await;

    // Nothing but the hold kept it
    world
        .db
        .clear_server_legal_hold(&held_place.server)
        .await
        .expect("clear");
    let report = world.tick().await;
    assert_eq!((report.sweep.done, report.sweep.held), (1, 0));
    world.assert_no_rows(&[&held]).await;
    world.assert_objects(&[], "hold cleared").await;

    world.finish().await;
}

/// An object that is already missing is a success: its row goes too
#[tokio::test]
async fn a_missing_object_still_loses_its_row() {
    let mut world = world().await;
    let place = world.place().await;
    let missing = world.uploaded(&place, 1_000).await;
    let stored = world.uploaded(&place, 2_000).await;
    let message = world.send(&place, &[&missing, &stored]).await;
    let beside = world.sent(&place, 300).await;

    delete_from_s3(TEST_BUCKET, &missing.row.path)
        .await
        .expect("remove the object");
    world
        .assert_objects(&[&stored, &beside], "one is missing")
        .await;
    message.delete(&world.db).await.expect("delete");

    world.pass(SHORTLY).await;
    let report = world.tick().await;
    assert_eq!(report.sweep.done, 2);
    world.assert_no_rows(&[&missing, &stored]).await;
    world.assert_objects(&[&beside], "swept").await;
    world.assert_bytes(&[&beside]).await;
    world.assert_counters(&[&beside], &[], "swept").await;

    world.finish().await;
}

/// The store check lets the dev store through and nothing else
#[test]
fn only_the_dev_store_is_written() {
    let store = |endpoint: &str, key: &str| FilesS3 {
        endpoint: endpoint.to_string(),
        path_style_buckets: false,
        region: "minio".to_string(),
        access_key_id: key.to_string(),
        secret_access_key: "secret".to_string(),
        default_bucket: "revolt-uploads".to_string(),
    };

    for endpoint in [
        "http://127.0.0.1:14009",
        "http://localhost:14009/",
        "http://[::1]:14009",
    ] {
        assert_eq!(check_store(&store(endpoint, DEV_KEY_ID)), Ok(()));
    }
    for endpoint in [
        "",
        "127.0.0.1:14009",
        "https://127.0.0.1:14009",
        "http://minio:9000",
        "http://192.0.2.10:9000",
        "http://127.0.0.1.store.example:14009",
        "http://127.0.0.1:14009@store.example",
        "http://localhost@store.example/",
        "https://account.r2.cloudflarestorage.com",
    ] {
        assert!(
            check_store(&store(endpoint, DEV_KEY_ID)).is_err(),
            "{endpoint:?}"
        );
    }
    assert!(check_store(&store("http://127.0.0.1:14009", "AKIAOTHER")).is_err());
}
