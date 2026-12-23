//! TTL sweep of the E2EE attachment blobs, hourly.
//!
//! E2EE attachment blobs are transit storage, not history (slice 3.5 blob
//! lifecycle). The primary deletion happens on the last recipient fetch (a
//! chunked blob: on the last ack); these TTLs are the absolute backstop,
//! enforced even under partial delivery. A device that missed the window
//! sees "attachment expired before delivery" (honesty about loss), devices
//! that fetched keep their local copy.
//!
//! Four passes, in this order (Phase 4 slice 3):
//!
//! 1. One-shot large: a blob over 10 MiB expires 24 hours after upload.
//!    Never a chunked blob, and never a row over the one-shot cap (F5): a
//!    row that large can only come from a chunked upload, whose delivery
//!    window the 24 hours would cut short.
//! 2. Chunked: a chunked blob carries its own retention, `expires_at` (the
//!    sender's tier: 48 hours or 6 days), and goes once that has passed. Read
//!    in batches; the pass goes on only while a full batch lost a row, so a
//!    store that refuses every delete ends it until the next tick. It logs
//!    how many went, and how many of those a device had started to download
//!    and never finished.
//! 3. Backstop: every blob, chunked ones included, 30 days after upload.
//! 4. Orphan objects (F2): the objects under `e2ee_chunked/` that neither an
//!    upload session nor a blob row owns, in the default bucket and, when
//!    that is another one, in the bucket new chunked objects are stored in
//!    (slice 3b). This pass never fails the sweep.
//!
//! Passes 1 to 3 delete the object first and the row second (a failed store
//! delete keeps the row for the next sweep instead of orphaning the object),
//! always at `object_path()`: a chunked blob's object is at its stored path.
//!
//! Passes 1 to 3 read stored fields only, never
//! `[features.e2ee_attachments]`: blobs outlive a flag flip and a bad block.
//! Pass 4 reads one value of it, the chunked bucket's name, through
//! `chunked_bucket()` and whatever the switches and the block's faults say;
//! never through `for_autumn` (crond holds no signing credentials).

use std::time::Duration as StdDuration;

use iso8601_timestamp::{Duration, Timestamp};
use log::{error, info, warn};
use revolt_config::{E2eeAttachmentFeatures, FilesS3};
use revolt_database::{
    Database, E2EEBlob, UploadSession, AMQP, E2EE_CHUNKED_PREFIX, E2EE_LARGE_BLOB_SIZE,
    E2EE_ONE_SHOT_SWEEP_MAX,
};
use revolt_files::{delete_from_s3, list_objects_in_s3, S3ObjectInfo};
use revolt_result::{ErrorType, Result};
use tokio::time::{sleep, timeout};
use ulid::Ulid;

use super::prune_upload_sessions::sweep_buckets;

/// Time between two sweeps
const TICK: StdDuration = StdDuration::from_secs(60 * 60);

/// Pass 1: how long after upload a one-shot blob over 10 MiB goes
const LARGE_BLOB_TTL: Duration = Duration::hours(24);

/// Pass 3: how long after upload every blob goes
const BLOB_TTL: Duration = Duration::days(30);

/// F5: the largest row pass 1 takes. Above the one-shot cap a row is a
/// chunked upload, whatever its flag says; it waits for pass 2 or pass 3.
const LARGE_PASS_MAX_SIZE: Option<i64> = Some(E2EE_ONE_SHOT_SWEEP_MAX);

/// F5: pass 1 never takes a chunked blob, expired or not
const LARGE_PASS_TAKES_CHUNKED: bool = false;

/// Pass 2: rows per read
const CHUNKED_BATCH: i64 = 500;

/// The one prefix pass 4 lists. Never `chunked/` (the plaintext uploads),
/// never the whole bucket.
const ORPHAN_PREFIX: &str = E2EE_CHUNKED_PREFIX;

/// Pass 4: an object the store last wrote not more than this long before
/// the sweep is kept, owned or not. Extra to the ownership reads, which are
/// the guard.
const ORPHAN_OBJECT_MIN_AGE: Duration = Duration::hours(24);

/// Pass 4: how long the whole listing (every page) may take. A store that
/// accepts the request and never answers would otherwise hold the task at
/// this await for good, and passes 1 to 3 with it on every later tick.
const ORPHAN_LIST_TIMEOUT: StdDuration = StdDuration::from_secs(5 * 60);

/// Pass 4: ownership is read this many times, back to back, before a delete
const OWNERSHIP_READS: usize = 2;

/// `NotFound` is an answer; every other error stays an error
fn found<T>(read: Result<T>) -> Result<Option<T>> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Everything the sweep does outside the blob rows. Tests override single
/// calls (`tests::Fake`).
trait Backend {
    fn db(&self) -> &Database;

    fn now(&self) -> Timestamp {
        Timestamp::now_utc()
    }

    /// The default bucket. Pass 4 lists it: chunked uploads assembled in
    /// it before the chunked bucket was set, and do while it is not set.
    fn bucket(&self) -> &str;

    /// The bucket new chunked uploads assemble in (slice 3b). Pass 4 lists
    /// it as well when it is another one.
    fn chunked_bucket(&self) -> &str {
        self.bucket()
    }

    /// How long pass 4 waits for its listing
    fn list_timeout(&self) -> StdDuration {
        ORPHAN_LIST_TIMEOUT
    }

    async fn list(&self, bucket_id: &str, prefix: &str) -> Result<Vec<S3ObjectInfo>> {
        list_objects_in_s3(bucket_id, Some(prefix)).await
    }

    /// An object already gone is a success
    async fn delete(&self, bucket_id: &str, path: &str) -> Result<()> {
        delete_from_s3(bucket_id, path).await
    }

    async fn session_by_path(&self, path: &str) -> Result<Option<UploadSession>> {
        self.db().fetch_upload_session_by_path(path).await
    }

    async fn e2ee_blob(&self, id: &str) -> Result<Option<E2EEBlob>> {
        found(self.db().fetch_e2ee_blob(id).await)
    }

    /// Passes 1 to 3: whether the row was there
    async fn delete_row(&self, id: &str) -> Result<bool> {
        self.db().delete_e2ee_blob(id).await
    }
}

/// Production
struct Live<'a> {
    db: &'a Database,
    bucket: &'a str,
    chunked_bucket: &'a str,
}

impl<'a> Live<'a> {
    /// The buckets of the config as loaded. The plain helper, never
    /// `for_autumn`: the chunked bucket is swept with the switches at any
    /// word, with a faulty block and without signing credentials.
    fn new(db: &'a Database, files: &'a FilesS3, block: &'a E2eeAttachmentFeatures) -> Live<'a> {
        Live {
            db,
            bucket: &files.default_bucket,
            chunked_bucket: block.chunked_bucket(files),
        }
    }
}

impl Backend for Live<'_> {
    fn db(&self) -> &Database {
        self.db
    }

    fn bucket(&self) -> &str {
        self.bucket
    }

    fn chunked_bucket(&self) -> &str {
        self.chunked_bucket
    }
}

/// What pass 4 did
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct OrphanCounts {
    listed: u64,
    deleted: u64,
    /// Kept without an ownership read: last written inside
    /// `ORPHAN_OBJECT_MIN_AGE`
    young: u64,
    /// Kept for any other reason: owned, no time from the store, outside
    /// the prefix, a failed read or delete
    kept: u64,
    /// Failed listings, ownership reads and deletes
    failed: u64,
}

/// What one sweep removed, by pass
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Counts {
    large: u64,
    chunked: u64,
    backstop: u64,
    orphans: OrphanCounts,
}

pub async fn task(db: Database, _: AMQP) -> Result<()> {
    loop {
        let config = revolt_config::config().await;
        let backend = Live::new(&db, &config.files.s3, &config.features.e2ee_attachments);

        let counts = sweep_all(&backend, backend.now()).await?;
        info!(
            "Swept {} expired E2EE blobs ({} one-shot large, {} chunked, {} at 30 days); \
             e2ee_chunked/ objects: {} listed, {} unowned deleted, {} too young, {} kept, {} \
             failed",
            counts.large + counts.chunked + counts.backstop,
            counts.large,
            counts.chunked,
            counts.backstop,
            counts.orphans.listed,
            counts.orphans.deleted,
            counts.orphans.young,
            counts.orphans.kept,
            counts.orphans.failed
        );

        sleep(TICK).await
    }
}

/// One sweep at `now`: the four passes. A failed row listing or row delete
/// of passes 1 to 3 is the error; pass 4 never is one.
async fn sweep_all<B: Backend>(backend: &B, now: Timestamp) -> Result<Counts> {
    let large = sweep_large(backend, now).await?;
    let chunked = sweep_chunked(backend, now, CHUNKED_BATCH).await?;
    let backstop = sweep_backstop(backend, now).await?;
    let orphans = sweep_orphans(backend, now).await;

    Ok(Counts {
        large,
        chunked,
        backstop,
        orphans,
    })
}

/// The smallest ULID of the millisecond `ttl` before `now`: every id below
/// it was minted earlier. A time out of range gives the smallest ULID,
/// which no id is below.
fn ulid_before(now: Timestamp, ttl: Duration) -> String {
    let millis = now
        .checked_sub(ttl)
        .map(|at| at.duration_since(Timestamp::UNIX_EPOCH).whole_milliseconds())
        .unwrap_or(0);
    Ulid::from_parts(u64::try_from(millis).unwrap_or(0), 0).to_string()
}

fn unix_seconds(at: Timestamp) -> i64 {
    at.duration_since(Timestamp::UNIX_EPOCH).whole_seconds()
}

/// What became of one blob
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Removal {
    /// The object and the row are deleted
    Removed,
    /// The object is deleted; the row was gone already (its last device
    /// acked since the listing, or another replica took it)
    AlreadyGone,
    /// The store refused the delete; both stay for the next sweep
    Kept,
}

/// Delete one blob: the object first, at `object_path()`, the row second.
/// A failed store delete keeps the row for the next sweep.
async fn remove<B: Backend>(backend: &B, blob: &E2EEBlob) -> Result<Removal> {
    match backend.delete(&blob.bucket_id, &blob.object_path()).await {
        Ok(()) => {
            if backend.delete_row(&blob.id).await? {
                Ok(Removal::Removed)
            } else {
                Ok(Removal::AlreadyGone)
            }
        }
        Err(error) => {
            error!(
                "failed to delete expired E2EE blob {} from S3 bucket={} (will retry next sweep): \
                 {error:?}",
                blob.id, blob.bucket_id
            );
            Ok(Removal::Kept)
        }
    }
}

/// What `remove_all` did
#[derive(Default)]
struct RemovedAll<'a> {
    /// How many blobs went, those whose row was gone already included
    swept: u64,
    /// The rows deleted here, as listed
    rows: Vec<&'a E2EEBlob>,
}

/// Delete every blob of `due`, added to `all`. A failed row delete ends it;
/// `all` then holds what went before it.
async fn remove_all<'a, B: Backend>(
    backend: &B,
    due: &'a [E2EEBlob],
    all: &mut RemovedAll<'a>,
) -> Result<()> {
    for blob in due {
        match remove(backend, blob).await? {
            Removal::Removed => {
                all.swept += 1;
                all.rows.push(blob);
            }
            Removal::AlreadyGone => all.swept += 1,
            Removal::Kept => {}
        }
    }
    Ok(())
}

/// Pass 1: the one-shot blobs over 10 MiB uploaded more than 24 hours ago
async fn sweep_large<B: Backend>(backend: &B, now: Timestamp) -> Result<u64> {
    let threshold = ulid_before(now, LARGE_BLOB_TTL);
    let due = backend
        .db()
        .fetch_expired_e2ee_blobs(
            &threshold,
            E2EE_LARGE_BLOB_SIZE as i64,
            LARGE_PASS_MAX_SIZE,
            LARGE_PASS_TAKES_CHUNKED,
        )
        .await?;
    let mut removed = RemovedAll::default();
    remove_all(backend, &due, &mut removed).await?;
    Ok(removed.swept)
}

/// What pass 2 logs about the rows it removed
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ExpiredCounts {
    expired: u64,
    /// Those that at least one device started to download and never finished
    unfinished: u64,
}

impl ExpiredCounts {
    fn of(removed: &[&E2EEBlob]) -> ExpiredCounts {
        let unfinished = removed
            .iter()
            .filter(|blob| {
                blob.recipients
                    .iter()
                    .any(|device| device.served > 0 && !device.fetched)
            })
            .count();
        ExpiredCounts {
            expired: removed.len() as u64,
            unfinished: unfinished as u64,
        }
    }

    fn add(&mut self, other: ExpiredCounts) {
        self.expired += other.expired;
        self.unfinished += other.unfinished;
    }

    /// The two totals, never an id
    fn summary(&self) -> String {
        format!(
            "E2EE_CHUNKED_EXPIRED expired={} started_not_finished={}",
            self.expired, self.unfinished
        )
    }
}

/// Pass 2: the chunked blobs whose `expires_at` has passed. The counts are
/// logged when it fails as well: the rows it deleted by then are not listed
/// again.
async fn sweep_chunked<B: Backend>(backend: &B, now: Timestamp, limit: i64) -> Result<u64> {
    let mut counts = ExpiredCounts::default();
    let swept = expire_chunked(backend, now, limit, &mut counts).await;
    info!("{}", counts.summary());
    swept
}

/// Pass 2, `limit` rows a read: how many blobs went; the rows it deleted are
/// added to `counts`, up to the error if there is one. Goes on while a read
/// was full and lost a row; a full read that lost none (the store refuses
/// the deletes) would come back unchanged.
async fn expire_chunked<B: Backend>(
    backend: &B,
    now: Timestamp,
    limit: i64,
    counts: &mut ExpiredCounts,
) -> Result<u64> {
    let db = backend.db();
    let mut swept = 0;

    loop {
        let batch = db.fetch_expired_chunked_e2ee_blobs(now, limit).await?;
        let full = batch.len() as i64 >= limit;
        let mut removed = RemovedAll::default();
        let done = remove_all(backend, &batch, &mut removed).await;
        counts.add(ExpiredCounts::of(&removed.rows));
        done?;
        swept += removed.swept;

        if !full || removed.swept == 0 {
            return Ok(swept);
        }
    }
}

/// Pass 3: every blob uploaded more than 30 days ago
async fn sweep_backstop<B: Backend>(backend: &B, now: Timestamp) -> Result<u64> {
    let threshold = ulid_before(now, BLOB_TTL);
    let due = backend
        .db()
        .fetch_expired_e2ee_blobs(&threshold, 0, None, true)
        .await?;
    let mut removed = RemovedAll::default();
    remove_all(backend, &due, &mut removed).await?;
    Ok(removed.swept)
}

/// Whether the object at `key` has an owner: the upload session at that
/// path (any state), or the blob row named by the key's last part, stored
/// at that path. Neither's stored bucket is compared: an object at an owned
/// key is kept in whichever bucket it was listed.
///
/// The session is read first and the row second, and the order matters. A
/// complete mints the blob row before it touches the session, and the
/// reaper removes a session only later, so the object passes from session
/// to row with both stored in between. Read in this order, a handoff that
/// lands between the two reads shows the session (still there at the first
/// read) or the row (already there at the second), never neither. Row
/// first, it could show neither.
async fn owned<B: Backend>(backend: &B, key: &str, id: &str) -> Result<bool> {
    if backend.session_by_path(key).await?.is_some() {
        return Ok(true);
    }
    Ok(backend
        .e2ee_blob(id)
        .await?
        .is_some_and(|blob| blob.object_path() == key))
}

/// What pass 4 does with one listed object
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Keep,
    /// Kept because the store wrote it inside `ORPHAN_OBJECT_MIN_AGE`
    Young,
    /// Kept because an ownership read failed
    Unreadable,
    Delete,
}

/// Whether pass 4 deletes `object`, listed in `bucket_id`. Every doubt keeps
/// it.
async fn judge_object<B: Backend>(
    backend: &B,
    bucket_id: &str,
    object: &S3ObjectInfo,
    now: Timestamp,
) -> Verdict {
    // Never outside `e2ee_chunked/`, whatever the store was asked or answered
    let Some(id) = object.key.strip_prefix(E2EE_CHUNKED_PREFIX) else {
        warn!(
            "E2EE_CHUNKED_ORPHAN_OUTSIDE_PREFIX key={} bucket={bucket_id}: left alone",
            object.key
        );
        return Verdict::Keep;
    };
    // The age is the store's; an object without one stays
    let Some(modified) = object.last_modified_unix else {
        return Verdict::Keep;
    };
    let age = unix_seconds(now).saturating_sub(modified);
    if age <= ORPHAN_OBJECT_MIN_AGE.whole_seconds() {
        return Verdict::Young;
    }

    // The session row is stored before the object is assembled and stays
    // until after the blob row is minted, so an object in use always has
    // one of the two
    for _ in 0..OWNERSHIP_READS {
        match owned(backend, &object.key, id).await {
            Ok(false) => {}
            Ok(true) => return Verdict::Keep,
            Err(error) => {
                error!(
                    "E2EE_CHUNKED_ORPHAN_KEPT key={} bucket={bucket_id}: ownership unreadable: \
                     {error:?}",
                    object.key
                );
                return Verdict::Unreadable;
            }
        }
    }

    Verdict::Delete
}

/// Pass 4: delete the objects under `e2ee_chunked/` that nothing owns, in
/// the default bucket and, when it is another one, in the chunked bucket
/// (`sweep_buckets`). A listing that fails, or does not answer within
/// `list_timeout`, ends the pass over that bucket and is counted; the next
/// bucket is still listed. A failed read or delete keeps that object and
/// goes on.
async fn sweep_orphans<B: Backend>(backend: &B, now: Timestamp) -> OrphanCounts {
    let mut counts = OrphanCounts::default();
    for bucket_id in sweep_buckets(backend.bucket(), backend.chunked_bucket()) {
        sweep_orphans_in(backend, bucket_id, now, &mut counts).await;
    }
    counts
}

/// Pass 4 over one bucket, added to `counts`. Each listing has its own
/// `list_timeout`.
async fn sweep_orphans_in<B: Backend>(
    backend: &B,
    bucket_id: &str,
    now: Timestamp,
    counts: &mut OrphanCounts,
) {
    let waits = backend.list_timeout();
    let listing = backend.list(bucket_id, ORPHAN_PREFIX);
    let objects = match timeout(waits, listing).await {
        Ok(Ok(objects)) => objects,
        Ok(Err(error)) => {
            error!(
                "E2EE_CHUNKED_ORPHAN_LIST_FAILED prefix={ORPHAN_PREFIX} bucket={bucket_id}: \
                 {error:?}"
            );
            counts.failed += 1;
            return;
        }
        Err(_) => {
            error!(
                "E2EE_CHUNKED_ORPHAN_LIST_FAILED prefix={ORPHAN_PREFIX} bucket={bucket_id}: timed \
                 out after {} s",
                waits.as_secs()
            );
            counts.failed += 1;
            return;
        }
    };

    for object in objects {
        counts.listed += 1;
        match judge_object(backend, bucket_id, &object, now).await {
            Verdict::Keep => counts.kept += 1,
            Verdict::Young => counts.young += 1,
            Verdict::Unreadable => {
                counts.kept += 1;
                counts.failed += 1;
            }
            Verdict::Delete => match backend.delete(bucket_id, &object.key).await {
                Ok(()) => {
                    counts.deleted += 1;
                    info!(
                        "E2EE_CHUNKED_ORPHAN_DELETED key={} bucket={bucket_id}",
                        object.key
                    );
                }
                Err(error) => {
                    counts.kept += 1;
                    counts.failed += 1;
                    error!(
                        "E2EE_CHUNKED_ORPHAN_KEPT key={} bucket={bucket_id}: delete failed, \
                         retrying next sweep: {error:?}",
                        object.key
                    );
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    //! Database tests run on the driver `TEST_DB` names, REFERENCE and
    //! MONGODB, in a throwaway database (`DatabaseInfo::Test` panics without
    //! `TEST_DB`). Time is the `now` handed to the sweep; nothing sleeps.
    //! Decisions go through `Fake`, an object store in memory. The tests
    //! named for MinIO use the dev store and the scratch bucket, behind
    //! `check_store`, through `Store`, and remove what they stored.

    use std::{
        cell::{Cell, RefCell},
        collections::{BTreeMap, BTreeSet, HashSet},
        sync::Once,
    };

    use revolt_config::TransferMode;
    use revolt_database::{
        test_teardown::TestDatabaseGuard, DatabaseInfo, E2EEBlobRecipient, UploadSessionKind,
    };
    use revolt_files::{
        object_exists_in_s3, upload_raw_stream_to_s3, EncryptionKey, FileStorageRepository,
        S3Storage,
    };
    use revolt_result::create_error;

    use super::*;
    use crate::tasks::prune_protected_blobs_e2e::check_store;

    const BUCKET: &str = "autumn-upload-tests";
    const USER: &str = "01PEBUSER00000000000000000";
    const DEVICE: &str = "00000000000000000000000000000001";
    /// The largest ciphertext of the default tier and of the developer tier
    const DEFAULT_MAX: i64 = 5_000_076_316;
    const DEVELOPER_MAX: i64 = 100_001_525_900;

    async fn test_db() -> (Database, TestDatabaseGuard) {
        let suffix = 1_000_000 + (Ulid::new().random() % 9_000_000);
        let db = DatabaseInfo::Test(format!("revolt_test_{suffix}"))
            .connect()
            .await
            .expect("test database");
        let guard = TestDatabaseGuard::arm(&db).await;
        (db, guard)
    }

    fn after(at: Timestamp, by: Duration) -> Timestamp {
        at.checked_add(by).expect("timestamp")
    }

    fn before(at: Timestamp, by: Duration) -> Timestamp {
        at.checked_sub(by).expect("timestamp")
    }

    /// A fresh id minted at `at`
    fn id_at(at: Timestamp) -> String {
        let millis = at.duration_since(Timestamp::UNIX_EPOCH).whole_milliseconds();
        Ulid::from_parts(millis as u64, Ulid::new().random()).to_string()
    }

    /// A key under `e2ee_chunked/` that no row names
    fn stray_key() -> String {
        format!("{E2EE_CHUNKED_PREFIX}{}", Ulid::new())
    }

    /// A blob uploaded at `uploaded`. A chunked one is at its session's path.
    fn blob(
        uploaded: Timestamp,
        size: i64,
        chunked: bool,
        expires_at: Option<Timestamp>,
    ) -> E2EEBlob {
        let id = id_at(uploaded);
        E2EEBlob {
            path: chunked.then(|| format!("{E2EE_CHUNKED_PREFIX}{id}")),
            id,
            uploader_user_id: USER.to_string(),
            uploader_device_id: DEVICE.to_string(),
            size,
            bucket_id: BUCKET.to_string(),
            iv: String::new(),
            key_id: None,
            chunked,
            expires_at,
            recipients: Vec::new(),
        }
    }

    /// A DM upload session, at its own path under `e2ee_chunked/`
    fn dm_session() -> UploadSession {
        let session = UploadSession::new_e2ee(
            USER.to_string(),
            UploadSessionKind::E2ee {
                sender_device_id: DEVICE.to_string(),
                recipients: Vec::new(),
            },
            200_000_000,
            33_554_432,
            BUCKET.to_string(),
            Duration::hours(48),
        );
        assert_eq!(session.path, format!("{E2EE_CHUNKED_PREFIX}{}", session.id));
        session
    }

    async fn has_row(db: &Database, blob: &E2EEBlob) -> bool {
        found(db.fetch_e2ee_blob(&blob.id).await)
            .expect("blob read")
            .is_some()
    }

    fn rows_swept(counts: &Counts) -> (u64, u64, u64) {
        (counts.large, counts.chunked, counts.backstop)
    }

    fn orphans(listed: u64, deleted: u64, young: u64, kept: u64, failed: u64) -> OrphanCounts {
        OrphanCounts {
            listed,
            deleted,
            young,
            kept,
            failed,
        }
    }

    // -----------------------------------------------------------------
    // The object store in memory
    // -----------------------------------------------------------------

    /// A sweep that calls the store's delete more often than this never ends
    const DELETE_CALLS_MAX: usize = 100;

    struct Fake<'a> {
        db: &'a Database,
        now: Cell<Timestamp>,
        /// Key to last-modified time, in seconds
        objects: RefCell<BTreeMap<String, Option<i64>>>,
        /// Every store call, in order, as `<call>:<key>`
        calls: RefCell<Vec<String>>,
        /// Calls that fail, as `<call>:<key>`; `session:<key>` and
        /// `blob:<id>` fail those database reads, `row:<id>` a blob row's
        /// delete
        bad: RefCell<HashSet<String>>,
        every_delete_fails: Cell<bool>,
        /// The store answers a listing with every object it holds
        lists_everything: Cell<bool>,
        /// The store takes the listing request and never answers
        list_hangs: Cell<bool>,
        /// A session stored right after the first read of its path
        late: RefCell<Option<UploadSession>>,
        /// A complete, then the reaper, right after the first ownership
        /// read of the session's path or of its blob: the row is minted
        /// and the session removed
        handoff: RefCell<Option<(UploadSession, E2EEBlob)>>,
        /// A blob whose row goes while the store deletes its object: the
        /// last ack, or another replica
        gone_meanwhile: RefCell<Option<E2EEBlob>>,
    }

    impl<'a> Fake<'a> {
        fn new(db: &'a Database, now: Timestamp) -> Fake<'a> {
            Fake {
                db,
                now: Cell::new(now),
                objects: Default::default(),
                calls: Default::default(),
                bad: Default::default(),
                every_delete_fails: Cell::new(false),
                lists_everything: Cell::new(false),
                list_hangs: Cell::new(false),
                late: Default::default(),
                handoff: Default::default(),
                gone_meanwhile: Default::default(),
            }
        }

        fn at(&self, now: Timestamp) {
            self.now.set(now);
        }

        /// An object at `key`, last written at `modified`
        fn object(&self, key: &str, modified: Option<Timestamp>) {
            self.objects
                .borrow_mut()
                .insert(key.to_string(), modified.map(unix_seconds));
        }

        fn has_object(&self, key: &str) -> bool {
            self.objects.borrow().contains_key(key)
        }

        /// The row of `blob` and its object, written at `modified`
        async fn store(&self, blob: &E2EEBlob, modified: Timestamp) {
            self.db.insert_e2ee_blob(blob).await.expect("blob row");
            self.object(&blob.object_path(), Some(modified));
        }

        /// Whether the row and the object of `blob` are there
        async fn stored(&self, blob: &E2EEBlob) -> (bool, bool) {
            let row = has_row(self.db, blob).await;
            (row, self.has_object(&blob.object_path()))
        }

        fn fail(&self, call: impl Into<String>) {
            self.bad.borrow_mut().insert(call.into());
        }

        fn heal(&self) {
            self.bad.borrow_mut().clear();
        }

        /// The keys of the store calls of one kind, in order
        fn calls_of(&self, call: &str) -> Vec<String> {
            let prefix = format!("{call}:");
            self.calls
                .borrow()
                .iter()
                .filter_map(|made| made.strip_prefix(&prefix).map(str::to_string))
                .collect()
        }

        fn record(&self, call: &str, key: &str) -> Result<()> {
            let call = format!("{call}:{key}");
            self.calls.borrow_mut().push(call.clone());
            if self.bad.borrow().contains(&call) {
                return Err(create_error!(InternalError));
            }
            Ok(())
        }

        /// The handoff, if `path` is the one it waits at: the row first,
        /// the session second, as complete and the reaper do
        async fn hand_off(&self, path: &str) {
            let handoff = self.handoff.borrow_mut().take();
            match handoff {
                Some((session, blob)) if session.path == path => {
                    self.db.insert_e2ee_blob(&blob).await.expect("minted row");
                    self.db
                        .delete_upload_session(&session.id)
                        .await
                        .expect("session removed");
                }
                other => *self.handoff.borrow_mut() = other,
            }
        }

        /// One sweep at the fake's time
        async fn sweep(&self) -> Counts {
            sweep_all(self, self.now()).await.expect("sweep")
        }
    }

    impl Backend for Fake<'_> {
        fn db(&self) -> &Database {
            self.db
        }

        fn now(&self) -> Timestamp {
            self.now.get()
        }

        fn bucket(&self) -> &str {
            BUCKET
        }

        /// Short: the listing here answers at once or never
        fn list_timeout(&self) -> StdDuration {
            StdDuration::from_millis(50)
        }

        /// A true prefix listing, as R2 and S3 answer
        async fn list(&self, bucket_id: &str, prefix: &str) -> Result<Vec<S3ObjectInfo>> {
            assert_eq!(bucket_id, BUCKET);
            self.record("list", prefix)?;
            if self.list_hangs.get() {
                std::future::pending::<()>().await;
            }
            Ok(self
                .objects
                .borrow()
                .iter()
                .filter(|(key, _)| self.lists_everything.get() || key.starts_with(prefix))
                .map(|(key, modified)| S3ObjectInfo {
                    key: key.clone(),
                    size: 512,
                    last_modified_unix: *modified,
                })
                .collect())
        }

        /// An object already gone is a success, as on the store
        async fn delete(&self, bucket_id: &str, path: &str) -> Result<()> {
            assert_eq!(bucket_id, BUCKET);
            let made = self.calls_of("delete").len();
            assert!(made < DELETE_CALLS_MAX, "the sweep does not stop");
            self.record("delete", path)?;
            if self.every_delete_fails.get() {
                return Err(create_error!(InternalError));
            }
            self.objects.borrow_mut().remove(path);

            let gone = self.gone_meanwhile.borrow_mut().take();
            match gone {
                Some(blob) if blob.object_path() == path => {
                    assert!(self.db.delete_e2ee_blob(&blob.id).await.expect("row gone"));
                }
                other => *self.gone_meanwhile.borrow_mut() = other,
            }
            Ok(())
        }

        async fn session_by_path(&self, path: &str) -> Result<Option<UploadSession>> {
            if self.bad.borrow().contains(&format!("session:{path}")) {
                return Err(create_error!(InternalError));
            }
            let read = self.db.fetch_upload_session_by_path(path).await;

            let late = self.late.borrow_mut().take();
            match late {
                Some(session) if session.path == path => self
                    .db
                    .insert_upload_session(&session)
                    .await
                    .expect("late session"),
                other => *self.late.borrow_mut() = other,
            }
            self.hand_off(path).await;
            read
        }

        async fn e2ee_blob(&self, id: &str) -> Result<Option<E2EEBlob>> {
            if self.bad.borrow().contains(&format!("blob:{id}")) {
                return Err(create_error!(InternalError));
            }
            let read = found(self.db.fetch_e2ee_blob(id).await);
            self.hand_off(&format!("{E2EE_CHUNKED_PREFIX}{id}")).await;
            read
        }

        async fn delete_row(&self, id: &str) -> Result<bool> {
            if self.bad.borrow().contains(&format!("row:{id}")) {
                return Err(create_error!(InternalError));
            }
            self.db.delete_e2ee_blob(id).await
        }
    }

    // -----------------------------------------------------------------
    // The dev store
    // -----------------------------------------------------------------

    /// Panics before anything is written unless the store is the dev one
    async fn dev_store() {
        if let Err(refusal) = check_store(&revolt_config::config().await.files.s3) {
            panic!("not the dev object store, nothing was written: {refusal}");
        }
        let storage = S3Storage::from_config(EncryptionKey::from_config().await).await;
        // Already-exists is fine
        let _ = storage.create_bucket(BUCKET).await;
    }

    /// The objects a test stored; deleted when it ends, panics included
    #[derive(Default)]
    struct Objects(RefCell<Vec<String>>);

    impl Objects {
        async fn put(&self, key: &str) {
            self.0.borrow_mut().push(key.to_string());
            upload_raw_stream_to_s3(
                BUCKET,
                key,
                futures::stream::iter([Ok::<_, revolt_result::Error>(vec![9u8; 512])]),
                512,
                512,
            )
            .await
            .expect("store the object");
        }
    }

    impl Drop for Objects {
        fn drop(&mut self) {
            let keys = std::mem::take(self.0.get_mut());
            // A runtime of its own: this may run while the test's unwinds
            let _ = std::thread::spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                runtime.block_on(async move {
                    let _ = tokio::time::timeout(StdDuration::from_secs(20), async move {
                        for key in keys {
                            let _ = delete_from_s3(BUCKET, &key).await;
                        }
                    })
                    .await;
                });
            })
            .join();
        }
    }

    /// The dev store and the database. The scratch bucket is shared with
    /// the tests of other tasks and crates that run at the same moment, in
    /// databases of their own, and these sweeps run hours or days ahead of
    /// the clock: every object of theirs under `e2ee_chunked/` would read as
    /// old and unowned. So the listing is the store's, cut down to the keys
    /// this test stored.
    struct Store<'a> {
        db: &'a Database,
        objects: &'a Objects,
    }

    impl Store<'_> {
        async fn sweep(&self, now: Timestamp) -> Counts {
            sweep_all(self, now).await.expect("sweep")
        }
    }

    impl Backend for Store<'_> {
        fn db(&self) -> &Database {
            self.db
        }

        fn bucket(&self) -> &str {
            BUCKET
        }

        async fn list(&self, bucket_id: &str, prefix: &str) -> Result<Vec<S3ObjectInfo>> {
            let mine: HashSet<String> = self.objects.0.borrow().iter().cloned().collect();
            let listed = list_objects_in_s3(bucket_id, Some(prefix)).await?;
            Ok(listed
                .into_iter()
                .filter(|object| mine.contains(&object.key))
                .collect())
        }
    }

    /// Whether the row and the object of `blob` are there, on the dev store
    async fn stored(db: &Database, blob: &E2EEBlob) -> (bool, bool) {
        let object = object_exists_in_s3(BUCKET, &blob.object_path())
            .await
            .expect("exists");
        (has_row(db, blob).await, object)
    }

    // -----------------------------------------------------------------
    // Passes 1 to 3
    // -----------------------------------------------------------------

    /// MinIO. The sweep deletes a chunked blob's object at its stored path
    /// (never at the legacy `e2ee_{id}`), once its `expires_at` has passed;
    /// one still inside its retention stays, unless the 30-day backstop has
    /// it. A one-shot blob still goes at `e2ee_{id}`.
    #[tokio::test]
    async fn ttl_sweep_deletes_chunked_object_at_stored_path() {
        dev_store().await;
        let (db, _guard) = test_db().await;
        let objects = Objects::default();
        let now = Timestamp::now_utc();

        let day = before(now, Duration::hours(25));
        let soon = Some(after(now, Duration::hours(20)));
        let expired = blob(day, 200_000_000, true, Some(before(now, Duration::hours(1))));
        let retained = blob(day, 200_000_000, true, soon);
        let unstamped = blob(day, 200_000_000, true, None);
        let one_shot = blob(day, 50_000_000, false, None);
        let backstop = blob(before(now, Duration::days(31)), 200_000_000, true, soon);
        for blob in [&expired, &retained, &unstamped, &one_shot, &backstop] {
            db.insert_e2ee_blob(blob).await.unwrap();
            objects.put(&blob.object_path()).await;
        }
        assert_eq!(one_shot.object_path(), E2EEBlob::s3_path(&one_shot.id));
        // An object at the legacy key of the expired chunked blob: not its
        let decoy = E2EEBlob::s3_path(&expired.id);
        assert_ne!(decoy, expired.object_path());
        objects.put(&decoy).await;

        let store = Store {
            db: &db,
            objects: &objects,
        };
        let counts = store.sweep(now).await;

        // The one-shot blob, the expired chunked one, the month-old one
        assert_eq!(rows_swept(&counts), (1, 1, 1));
        assert_eq!(stored(&db, &expired).await, (false, false));
        assert_eq!(stored(&db, &one_shot).await, (false, false));
        assert_eq!(stored(&db, &backstop).await, (false, false));
        assert!(object_exists_in_s3(BUCKET, &decoy).await.unwrap());
        for kept in [&retained, &unstamped] {
            assert_eq!(stored(&db, kept).await, (true, true), "{}", kept.id);
        }
        // Both were written a moment ago
        assert_eq!(counts.orphans, orphans(2, 0, 2, 0, 0));
    }

    /// MinIO. Gate 3: a default-tier chunked blob (48 hours) is still there
    /// 25 hours after upload, where the one-shot tier would have taken it,
    /// and goes once its `expires_at` has passed
    #[tokio::test]
    async fn default_tier_blob_survives_25h_dies_after_48h() {
        dev_store().await;
        let (db, _guard) = test_db().await;
        let objects = Objects::default();
        let t0 = Timestamp::now_utc();

        let expires_at = after(t0, Duration::hours(48));
        let blob = blob(t0, DEFAULT_MAX, true, Some(expires_at));
        db.insert_e2ee_blob(&blob).await.unwrap();
        objects.put(&blob.object_path()).await;
        let store = Store {
            db: &db,
            objects: &objects,
        };

        for hours in [25, 47] {
            let counts = store.sweep(after(t0, Duration::hours(hours))).await;
            assert_eq!(rows_swept(&counts), (0, 0, 0), "after {hours} h");
            assert_eq!(counts.orphans, orphans(1, 0, 0, 1, 0), "after {hours} h");
            assert_eq!(stored(&db, &blob).await, (true, true), "after {hours} h");
        }

        let counts = store.sweep(after(expires_at, Duration::minutes(1))).await;
        assert_eq!(rows_swept(&counts), (0, 1, 0));
        assert_eq!(stored(&db, &blob).await, (false, false));
    }

    /// MinIO. Gate 3: a developer-tier chunked blob (6 days) is still there
    /// after 5 days and goes after 6: its `expires_at` decides, never its age
    #[tokio::test]
    async fn developer_blob_survives_5_days_dies_after_6() {
        dev_store().await;
        let (db, _guard) = test_db().await;
        let objects = Objects::default();
        let t0 = Timestamp::now_utc();

        let expires_at = after(t0, Duration::days(6));
        let blob = blob(t0, DEVELOPER_MAX, true, Some(expires_at));
        db.insert_e2ee_blob(&blob).await.unwrap();
        objects.put(&blob.object_path()).await;
        let store = Store {
            db: &db,
            objects: &objects,
        };

        for hours in [25, 49, 5 * 24] {
            let counts = store.sweep(after(t0, Duration::hours(hours))).await;
            assert_eq!(rows_swept(&counts), (0, 0, 0), "after {hours} h");
            assert_eq!(stored(&db, &blob).await, (true, true), "after {hours} h");
        }

        let counts = store.sweep(after(expires_at, Duration::minutes(1))).await;
        assert_eq!(rows_swept(&counts), (0, 1, 0));
        assert_eq!(stored(&db, &blob).await, (false, false));
    }

    /// F5: the 24-hour pass takes one-shot blobs only. A chunked blob, of
    /// any size, stamped or not, and a row over the one-shot cap whose flag
    /// is not set all stay; the chunked pass and the backstop take them.
    #[tokio::test]
    async fn large_tier_never_takes_a_chunked_blob() {
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        let fake = Fake::new(&db, t0);

        let in_two_days = Some(after(t0, Duration::hours(48)));
        let chunked_small = blob(t0, 50_000_000, true, in_two_days);
        let chunked_large = blob(t0, 200_000_000, true, in_two_days);
        let unstamped = blob(t0, 50_000_000, true, None);
        let over_cap = blob(t0, E2EE_ONE_SHOT_SWEEP_MAX + 1, false, None);
        let one_shot = blob(t0, 50_000_000, false, None);
        let kept = [&chunked_small, &chunked_large, &unstamped, &over_cap];
        for blob in kept {
            fake.store(blob, t0).await;
        }
        fake.store(&one_shot, t0).await;

        fake.at(after(t0, Duration::hours(25)));
        let counts = fake.sweep().await;
        assert_eq!(rows_swept(&counts), (1, 0, 0));
        assert_eq!(fake.stored(&one_shot).await, (false, false));
        for blob in kept {
            assert_eq!(fake.stored(blob).await, (true, true), "{}", blob.id);
        }
        assert_eq!(fake.calls_of("delete"), vec![one_shot.object_path()]);

        // The stamped ones by their `expires_at`, the other two at 30 days
        fake.at(after(t0, Duration::days(30) + Duration::hours(1)));
        let counts = fake.sweep().await;
        assert_eq!(rows_swept(&counts), (0, 2, 2));
        for blob in kept {
            assert_eq!(fake.stored(blob).await, (false, false), "{}", blob.id);
        }
    }

    /// The one-shot tiers are what they were: over 10 MiB goes 24 hours
    /// after upload, everything else after 30 days, the object first (at
    /// `e2ee_{id}`) and the row only once the store deleted it
    #[tokio::test]
    async fn one_shot_tiers_unchanged_24h_and_30d() {
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        let fake = Fake::new(&db, t0);

        let edge = E2EE_LARGE_BLOB_SIZE as i64;
        assert_eq!(edge, 10 * 1024 * 1024);
        let small = blob(t0, 1_000, false, None);
        let at_edge = blob(t0, edge, false, None);
        let large = blob(t0, edge + 1, false, None);
        let at_cap = blob(t0, E2EE_ONE_SHOT_SWEEP_MAX, false, None);
        for blob in [&small, &at_edge, &large, &at_cap] {
            assert_eq!(blob.object_path(), E2EEBlob::s3_path(&blob.id));
            fake.store(blob, t0).await;
        }

        fake.at(after(t0, Duration::hours(23)));
        let counts = fake.sweep().await;
        assert_eq!(rows_swept(&counts), (0, 0, 0));
        assert!(fake.calls_of("delete").is_empty());

        // A store that refuses the delete keeps the row for the next sweep
        fake.at(after(t0, Duration::hours(25)));
        fake.fail(format!("delete:{}", large.object_path()));
        let counts = fake.sweep().await;
        assert_eq!(rows_swept(&counts), (1, 0, 0));
        assert_eq!(fake.stored(&at_cap).await, (false, false));
        assert_eq!(fake.stored(&large).await, (true, true));

        fake.heal();
        let counts = fake.sweep().await;
        assert_eq!(rows_swept(&counts), (1, 0, 0));
        assert_eq!(fake.stored(&large).await, (false, false));
        assert_eq!(
            fake.calls_of("delete").into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([large.object_path(), at_cap.object_path()])
        );

        fake.at(after(t0, Duration::days(29)));
        let counts = fake.sweep().await;
        assert_eq!(rows_swept(&counts), (0, 0, 0));
        for blob in [&small, &at_edge] {
            assert_eq!(fake.stored(blob).await, (true, true), "{}", blob.id);
        }

        fake.at(after(t0, Duration::days(30) + Duration::hours(1)));
        let counts = fake.sweep().await;
        assert_eq!(rows_swept(&counts), (0, 0, 2));
        for blob in [&small, &at_edge] {
            assert_eq!(fake.stored(blob).await, (false, false), "{}", blob.id);
        }
        // Nothing of a one-shot blob is under `e2ee_chunked/`
        assert_eq!(counts.orphans, OrphanCounts::default());
    }

    /// Seven chunked blobs past their `expires_at` at 49 hours, in the
    /// order the listing gives them
    fn seven_expired(t0: Timestamp) -> Vec<E2EEBlob> {
        (0..7)
            .map(|minute| {
                let expires_at = after(t0, Duration::hours(48) + Duration::minutes(minute));
                blob(t0, 200_000_000, true, Some(expires_at))
            })
            .collect()
    }

    /// 9.2: the chunked pass reads on only while a full batch lost a row.
    /// A full batch that lost none ends it; `Fake::delete` panics if it
    /// does not end.
    #[tokio::test]
    async fn chunked_pass_stops_when_a_full_batch_removes_nothing() {
        assert_eq!(CHUNKED_BATCH, 500);
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        let now = after(t0, Duration::hours(49));

        // The store refuses every delete: one batch, then the pass ends
        let fake = Fake::new(&db, now);
        let stuck = seven_expired(t0);
        for blob in &stuck {
            fake.store(blob, t0).await;
        }
        fake.every_delete_fails.set(true);
        assert_eq!(sweep_chunked(&fake, now, 3).await.unwrap(), 0);
        assert_eq!(
            fake.calls_of("delete"),
            stuck[..3]
                .iter()
                .map(E2EEBlob::object_path)
                .collect::<Vec<_>>()
        );
        for blob in &stuck {
            assert_eq!(fake.stored(blob).await, (true, true), "{}", blob.id);
        }

        // A healthy store: full batches follow each other until a short one
        fake.every_delete_fails.set(false);
        assert_eq!(sweep_chunked(&fake, now, 3).await.unwrap(), 7);
        assert_eq!(fake.calls_of("delete").len(), 3 + 7);
        for blob in &stuck {
            assert_eq!(fake.stored(blob).await, (false, false), "{}", blob.id);
        }

        // Two rows the store never lets go do not hold the others back
        let fake = Fake::new(&db, now);
        let mixed = seven_expired(t0);
        for blob in &mixed {
            fake.store(blob, t0).await;
        }
        for blob in &mixed[..2] {
            fake.fail(format!("delete:{}", blob.object_path()));
        }
        assert_eq!(sweep_chunked(&fake, now, 3).await.unwrap(), 5);
        for blob in &mixed[..2] {
            assert_eq!(fake.stored(blob).await, (true, true), "{}", blob.id);
        }
        for blob in &mixed[2..] {
            assert_eq!(fake.stored(blob).await, (false, false), "{}", blob.id);
        }
    }

    /// A chunked row every device has fetched stays until its `expires_at`
    /// (the last ack could not delete its object) and goes then, the object
    /// first, whether the object is still there or already gone
    #[tokio::test]
    async fn fully_fetched_chunked_row_is_swept_at_expires_at() {
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        let fake = Fake::new(&db, t0);

        let expires_at = after(t0, Duration::hours(48));
        let fetched = || {
            let mut blob = blob(t0, 200_000_000, true, Some(expires_at));
            blob.recipients = vec![E2EEBlobRecipient {
                user_id: "01PEBBOB000000000000000000".to_string(),
                device_id: "00000000000000000000000000000002".to_string(),
                fetched: true,
                served: 200_000_000,
            }];
            assert!(blob.fully_fetched());
            blob
        };
        let with_object = fetched();
        fake.store(&with_object, t0).await;
        let without_object = fetched();
        db.insert_e2ee_blob(&without_object).await.unwrap();

        fake.at(after(t0, Duration::hours(47)));
        let counts = fake.sweep().await;
        assert_eq!(rows_swept(&counts), (0, 0, 0));
        assert_eq!(fake.stored(&with_object).await, (true, true));
        assert_eq!(fake.stored(&without_object).await, (true, false));
        // The object is its row's, however old
        assert_eq!(counts.orphans, orphans(1, 0, 0, 1, 0));

        fake.at(after(expires_at, Duration::minutes(1)));
        let counts = fake.sweep().await;
        assert_eq!(rows_swept(&counts), (0, 2, 0));
        assert_eq!(fake.stored(&with_object).await, (false, false));
        assert_eq!(fake.stored(&without_object).await, (false, false));
        assert_eq!(
            fake.calls_of("delete").into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([with_object.object_path(), without_object.object_path()])
        );
    }

    // -----------------------------------------------------------------
    // Pass 2, the two numbers it logs
    // -----------------------------------------------------------------

    /// A chunked blob that expired an hour after its upload at `t0`, with
    /// one device per (`served`, `fetched`)
    fn expired_for(t0: Timestamp, devices: &[(i64, bool)]) -> E2EEBlob {
        let mut blob = blob(t0, 200_000_000, true, Some(after(t0, Duration::hours(1))));
        blob.recipients = devices
            .iter()
            .enumerate()
            .map(|(n, (served, fetched))| E2EEBlobRecipient {
                user_id: "01PEBBOB000000000000000000".to_string(),
                device_id: format!("{n:032}"),
                fetched: *fetched,
                served: *served,
            })
            .collect();
        blob
    }

    fn expired_counts(expired: u64, unfinished: u64) -> ExpiredCounts {
        ExpiredCounts {
            expired,
            unfinished,
        }
    }

    /// Pass 2, without its line: how many blobs went, and the counts
    async fn expire(fake: &Fake<'_>, now: Timestamp, limit: i64) -> (u64, ExpiredCounts) {
        let mut counts = ExpiredCounts::default();
        let swept = expire_chunked(fake, now, limit, &mut counts)
            .await
            .expect("pass 2");
        (swept, counts)
    }

    thread_local! {
        /// The lines logged on this thread. A `#[tokio::test]` runs on one
        /// thread, so a test sees its own lines only.
        static LINES: RefCell<Vec<(log::Level, String)>> = const { RefCell::new(Vec::new()) };
    }

    struct CaptureLog;

    impl log::Log for CaptureLog {
        fn enabled(&self, _: &log::Metadata) -> bool {
            true
        }

        fn log(&self, record: &log::Record) {
            let line = (record.level(), record.args().to_string());
            let _ = LINES.try_with(|lines| lines.borrow_mut().push(line));
        }

        fn flush(&self) {}
    }

    /// Start capturing log lines (once per test binary). Panics if another
    /// logger is installed: the assertions would see nothing.
    fn capture_log() {
        static LOGGER: CaptureLog = CaptureLog;
        static INSTALL: Once = Once::new();
        INSTALL.call_once(|| {
            log::set_logger(&LOGGER).expect("no other logger in this test binary");
            log::set_max_level(log::LevelFilter::Info);
        });
        LINES.with(|lines| lines.borrow_mut().clear());
    }

    /// The captured pass 2 lines
    fn expired_lines() -> Vec<(log::Level, String)> {
        LINES.with(|lines| {
            lines
                .borrow()
                .iter()
                .filter(|(_, line)| line.starts_with("E2EE_CHUNKED_EXPIRED"))
                .cloned()
                .collect()
        })
    }

    /// Five expired blobs in the order they are listed. A device started
    /// the first three and never finished; the fourth's row delete fails.
    async fn five_with_a_failing_row(fake: &Fake<'_>, t0: Timestamp) -> Vec<E2EEBlob> {
        let mut blobs = Vec::new();
        for n in 0..5 {
            let mut blob = expired_for(t0, &[(if n < 3 { 5 } else { 0 }, false)]);
            blob.expires_at = Some(after(t0, Duration::minutes(60 + n)));
            fake.store(&blob, t0).await;
            blobs.push(blob);
        }
        fake.fail(format!("row:{}", blobs[3].id));
        blobs
    }

    /// The counts of one removed blob with these devices
    fn counts_for(devices: &[(i64, bool)]) -> ExpiredCounts {
        ExpiredCounts::of(&[&expired_for(Timestamp::now_utc(), devices)])
    }

    #[test]
    fn expired_count_takes_a_device_that_started_and_never_finished() {
        assert_eq!(counts_for(&[(1, false)]), expired_counts(1, 1));
        // Every byte handed out, and no ack: not finished
        assert_eq!(counts_for(&[(200_000_000, false)]), expired_counts(1, 1));
    }

    #[test]
    fn expired_count_leaves_out_a_device_that_finished() {
        assert_eq!(counts_for(&[(200_000_000, true)]), expired_counts(1, 0));
    }

    #[test]
    fn expired_count_leaves_out_a_device_that_never_started() {
        assert_eq!(counts_for(&[(0, false)]), expired_counts(1, 0));
        assert_eq!(counts_for(&[(0, true)]), expired_counts(1, 0));
        assert_eq!(counts_for(&[]), expired_counts(1, 0));
        // One device finished, the other never started: nobody stopped midway
        assert_eq!(
            counts_for(&[(200_000_000, true), (0, false)]),
            expired_counts(1, 0)
        );
    }

    #[test]
    fn expired_count_takes_a_blob_once_however_many_devices() {
        assert_eq!(
            counts_for(&[(5, false), (7, false), (9, false)]),
            expired_counts(1, 1)
        );
        // One of its devices is enough
        assert_eq!(
            counts_for(&[(200_000_000, true), (0, false), (7, false)]),
            expired_counts(1, 1)
        );

        // Blobs are counted, never devices
        let t0 = Timestamp::now_utc();
        let started = expired_for(t0, &[(5, false), (7, false)]);
        let started_too = expired_for(t0, &[(1, false)]);
        let finished = expired_for(t0, &[(200_000_000, true)]);
        assert_eq!(
            ExpiredCounts::of(&[&started, &started_too, &finished]),
            expired_counts(3, 2)
        );
        assert_eq!(ExpiredCounts::of(&[]), expired_counts(0, 0));
    }

    /// Only the rows this pass deleted are counted: not one the store kept,
    /// not one that went on its own since the listing, not one that has not
    /// expired. The one already gone is still swept, as before.
    #[tokio::test]
    async fn expired_count_leaves_out_a_row_it_did_not_remove() {
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        let now = after(t0, Duration::hours(2));
        let fake = Fake::new(&db, now);

        let removed = expired_for(t0, &[(5, false)]);
        let refused = expired_for(t0, &[(5, false)]);
        let gone = expired_for(t0, &[(5, false)]);
        let mut live = expired_for(t0, &[(5, false)]);
        live.expires_at = Some(after(now, Duration::hours(1)));
        for blob in [&removed, &refused, &gone, &live] {
            fake.store(blob, t0).await;
        }
        fake.fail(format!("delete:{}", refused.object_path()));
        *fake.gone_meanwhile.borrow_mut() = Some(gone.clone());

        let swept = expire(&fake, now, CHUNKED_BATCH).await;
        assert_eq!(swept, (2, expired_counts(1, 1)));
        assert!(fake.gone_meanwhile.borrow().is_none());
        assert_eq!(fake.stored(&removed).await, (false, false));
        assert_eq!(fake.stored(&gone).await, (false, false));
        assert_eq!(fake.stored(&refused).await, (true, true));
        assert_eq!(fake.stored(&live).await, (true, true));

        // The refused one counts in the sweep that removes it
        fake.heal();
        let swept = expire(&fake, now, CHUNKED_BATCH).await;
        assert_eq!(swept, (1, expired_counts(1, 1)));
    }

    /// A row that went on its own since the listing still counts as swept,
    /// so a full batch of nothing else does not end the pass
    #[tokio::test]
    async fn chunked_pass_goes_on_after_a_row_already_gone() {
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        let now = after(t0, Duration::hours(2));
        let fake = Fake::new(&db, now);

        let first = expired_for(t0, &[(5, false)]);
        let mut second = expired_for(t0, &[(5, false)]);
        second.expires_at = Some(after(t0, Duration::minutes(61)));
        fake.store(&first, t0).await;
        fake.store(&second, t0).await;
        *fake.gone_meanwhile.borrow_mut() = Some(first.clone());

        let swept = expire(&fake, now, 1).await;
        assert_eq!(swept, (2, expired_counts(1, 1)));
        assert_eq!(fake.stored(&second).await, (false, false));
    }

    #[tokio::test]
    async fn expired_count_adds_up_every_batch() {
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        let now = after(t0, Duration::hours(2));
        let fake = Fake::new(&db, now);

        for n in 0..5 {
            let served = if n < 3 { 5 } else { 0 };
            fake.store(&expired_for(t0, &[(served, false)]), t0).await;
        }
        let swept = expire(&fake, now, 2).await;
        assert_eq!(swept, (5, expired_counts(5, 3)));

        // Nothing left: a sweep that removes nothing counts nothing
        let swept = expire(&fake, now, 2).await;
        assert_eq!(swept, (0, expired_counts(0, 0)));
    }

    /// A row delete that fails ends the pass with that error, as before, and
    /// what went by then is counted: the batch before it, and the row before
    /// it in its own batch
    #[tokio::test]
    async fn expired_counts_survive_a_database_error() {
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        let now = after(t0, Duration::hours(2));
        let fake = Fake::new(&db, now);
        let blobs = five_with_a_failing_row(&fake, t0).await;

        let mut counts = ExpiredCounts::default();
        let error = expire_chunked(&fake, now, 2, &mut counts)
            .await
            .expect_err("the row delete failed");
        assert!(matches!(error.error_type, ErrorType::InternalError));
        assert_eq!(counts, expired_counts(3, 3));
        for blob in &blobs[..3] {
            assert_eq!(fake.stored(blob).await, (false, false), "{}", blob.id);
        }
        // Its object went first; the one behind it was not touched
        assert_eq!(fake.stored(&blobs[3]).await, (true, false));
        assert_eq!(fake.stored(&blobs[4]).await, (true, true));

        // The next sweep counts those two, and none of the three again
        fake.heal();
        assert_eq!(expire(&fake, now, 2).await, (2, expired_counts(2, 0)));
    }

    #[tokio::test]
    async fn chunked_pass_logs_its_two_numbers_once() {
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        let now = after(t0, Duration::hours(2));
        let fake = Fake::new(&db, now);
        five_with_a_failing_row(&fake, t0).await;
        fake.heal();

        capture_log();
        assert_eq!(sweep_chunked(&fake, now, 2).await.unwrap(), 5);
        let line = "E2EE_CHUNKED_EXPIRED expired=5 started_not_finished=3".to_string();
        assert_eq!(expired_lines(), vec![(log::Level::Info, line)]);
    }

    #[tokio::test]
    async fn chunked_pass_logs_its_two_numbers_when_it_fails() {
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        let now = after(t0, Duration::hours(2));
        let fake = Fake::new(&db, now);
        five_with_a_failing_row(&fake, t0).await;

        capture_log();
        let error = sweep_chunked(&fake, now, 2)
            .await
            .expect_err("the row delete failed");
        assert!(matches!(error.error_type, ErrorType::InternalError));
        let line = "E2EE_CHUNKED_EXPIRED expired=3 started_not_finished=3".to_string();
        assert_eq!(expired_lines(), vec![(log::Level::Info, line)]);
    }

    #[test]
    fn expired_line_has_the_two_numbers_and_nothing_else() {
        assert_eq!(
            expired_counts(7, 3).summary(),
            "E2EE_CHUNKED_EXPIRED expired=7 started_not_finished=3"
        );
    }

    // -----------------------------------------------------------------
    // Pass 4, the orphan objects
    // -----------------------------------------------------------------

    /// MinIO. F2: an object under `e2ee_chunked/` that no session and no
    /// blob row owns is deleted once the store's own time says it is old; a
    /// blob row of that id stored elsewhere does not own it
    #[tokio::test]
    async fn orphan_check_deletes_unowned_e2ee_chunked_object() {
        dev_store().await;
        let (db, _guard) = test_db().await;
        let objects = Objects::default();
        let t0 = Timestamp::now_utc();

        let unowned = stray_key();
        // A one-shot row: its object is at `e2ee_{id}`
        let elsewhere = blob(t0, 1_000, false, None);
        let not_its = format!("{E2EE_CHUNKED_PREFIX}{}", elsewhere.id);
        let by_blob = blob(t0, 200_000_000, true, Some(after(t0, Duration::hours(48))));
        let by_session = dm_session();
        db.insert_e2ee_blob(&elsewhere).await.unwrap();
        db.insert_e2ee_blob(&by_blob).await.unwrap();
        db.insert_upload_session(&by_session).await.unwrap();
        let own = elsewhere.object_path();
        let (of_blob, of_session) = (by_blob.object_path(), by_session.path.clone());
        for key in [&unowned, &not_its, &own, &of_blob, &of_session] {
            objects.put(key).await;
        }
        let store = Store {
            db: &db,
            objects: &objects,
        };

        // Written less than a day ago: too young, owned or not
        for hours in [0, 23] {
            let counts = store.sweep(after(t0, Duration::hours(hours))).await;
            assert_eq!(counts.orphans, orphans(4, 0, 4, 0, 0), "after {hours} h");
        }

        let counts = store.sweep(after(t0, Duration::hours(25))).await;
        assert_eq!(rows_swept(&counts), (0, 0, 0));
        assert_eq!(counts.orphans, orphans(4, 2, 0, 2, 0));
        for key in [&unowned, &not_its] {
            assert!(!object_exists_in_s3(BUCKET, key).await.unwrap(), "{key}");
        }
        for key in [&own, &of_blob, &of_session] {
            assert!(object_exists_in_s3(BUCKET, key).await.unwrap(), "{key}");
        }
        assert!(has_row(&db, &elsewhere).await);
        assert!(has_row(&db, &by_blob).await);
    }

    /// An object is kept while a session is stored at its path, while its
    /// blob row is stored there, while it is not older than 24 hours by
    /// the store's time, and when the store gave no time. Ownership is read
    /// twice: a session that lands after the first read keeps it too.
    #[tokio::test]
    async fn orphan_check_keeps_session_owned_blob_owned_and_young() {
        assert_eq!(ORPHAN_OBJECT_MIN_AGE, Duration::hours(24));
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        // Thirty hours on: what was written at `t0` is old
        let now = after(t0, Duration::hours(30));
        let fake = Fake::new(&db, now);

        let by_session = dm_session();
        db.insert_upload_session(&by_session).await.unwrap();
        fake.object(&by_session.path, Some(t0));

        let by_blob = blob(t0, 200_000_000, true, Some(after(t0, Duration::hours(48))));
        fake.store(&by_blob, t0).await;

        let late = dm_session();
        fake.object(&late.path, Some(t0));
        *fake.late.borrow_mut() = Some(late.clone());

        // Nobody's: written 23 h 59 min ago, 24 h ago to the second, at no
        // time the store gave, and 24 h 1 min ago
        let (young, at_edge, untimed, stale) = (stray_key(), stray_key(), stray_key(), stray_key());
        let a_day = Duration::hours(24);
        fake.object(&young, Some(before(now, a_day - Duration::minutes(1))));
        fake.object(&at_edge, Some(before(now, a_day)));
        fake.object(&untimed, None);
        fake.object(&stale, Some(before(now, a_day + Duration::minutes(1))));

        let counts = fake.sweep().await;
        assert_eq!(rows_swept(&counts), (0, 0, 0));
        // Too young: `young` and `at_edge`. Only `stale` goes.
        assert_eq!(counts.orphans, orphans(7, 1, 2, 4, 0));
        assert_eq!(fake.calls_of("delete"), vec![stale.clone()]);
        let of_blob = by_blob.object_path();
        for key in [
            &by_session.path,
            &of_blob,
            &late.path,
            &young,
            &at_edge,
            &untimed,
        ] {
            assert!(fake.has_object(key), "{key}");
        }
        assert!(fake.late.borrow().is_none());
        assert!(db
            .fetch_upload_session_by_path(&late.path)
            .await
            .unwrap()
            .is_some());
    }

    /// An old object stays owned through a complete that lands in the
    /// middle of the pass (the session is there at the first read; right
    /// after it the row is minted and the session removed), and once the
    /// session is gone and only the row is left
    #[tokio::test]
    async fn orphan_check_keeps_object_when_pass_interleaves_with_complete() {
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        let fake = Fake::new(&db, after(t0, Duration::hours(46)));
        let in_two_days = Some(after(t0, Duration::hours(48)));

        let session = dm_session();
        db.insert_upload_session(&session).await.unwrap();
        fake.object(&session.path, Some(t0));
        let mut minted = blob(t0, 200_000_000, true, in_two_days);
        minted.id = session.id.clone();
        minted.path = Some(session.path.clone());
        *fake.handoff.borrow_mut() = Some((session.clone(), minted.clone()));

        // Mirrored: the session went long ago, the row is there
        let done = blob(t0, 200_000_000, true, in_two_days);
        fake.store(&done, t0).await;

        // The pass the handoff lands in, then one that finds the row alone
        for pass in ["handoff", "after"] {
            let counts = fake.sweep().await;
            assert_eq!(rows_swept(&counts), (0, 0, 0), "{pass}");
            assert_eq!(counts.orphans, orphans(2, 0, 0, 2, 0), "{pass}");
            assert!(fake.calls_of("delete").is_empty(), "{pass}");
            assert!(fake.has_object(&session.path), "{pass}");
            assert!(fake.has_object(&done.object_path()), "{pass}");

            assert!(fake.handoff.borrow().is_none(), "{pass}");
            assert!(has_row(&db, &minted).await, "{pass}");
            let left = db.fetch_upload_session_by_path(&session.path).await;
            assert!(left.unwrap().is_none(), "{pass}");
        }
    }

    /// A failed session read, a failed blob read and a failed delete each
    /// keep their object, and the pass goes on to the next one
    #[tokio::test]
    async fn orphan_check_keeps_on_read_error() {
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        let fake = Fake::new(&db, after(t0, Duration::hours(25)));

        let (no_session_read, no_blob_read, no_delete, readable) =
            (stray_key(), stray_key(), stray_key(), stray_key());
        for key in [&no_session_read, &no_blob_read, &no_delete, &readable] {
            fake.object(key, Some(t0));
        }
        let blob_id = no_blob_read
            .strip_prefix(E2EE_CHUNKED_PREFIX)
            .expect("under the prefix");
        fake.fail(format!("session:{no_session_read}"));
        fake.fail(format!("blob:{blob_id}"));
        fake.fail(format!("delete:{no_delete}"));

        let counts = fake.sweep().await;
        assert_eq!(counts.orphans, orphans(4, 1, 0, 3, 3));
        for key in [&no_session_read, &no_blob_read, &no_delete] {
            assert!(fake.has_object(key), "{key}");
        }
        assert!(!fake.has_object(&readable));

        fake.heal();
        let counts = fake.sweep().await;
        assert_eq!(counts.orphans, orphans(3, 3, 0, 0, 0));
        assert!(fake.objects.borrow().is_empty());
    }

    /// The pass lists `e2ee_chunked/` and nothing else, and deletes nothing
    /// outside it even when the store answers with more than it was asked
    #[tokio::test]
    async fn orphan_check_never_lists_other_prefixes() {
        assert_eq!(ORPHAN_PREFIX, "e2ee_chunked/");
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        let fake = Fake::new(&db, after(t0, Duration::hours(25)));

        let id = Ulid::new().to_string();
        let others = [
            format!("chunked/{id}"),
            format!("e2ee_pc/{}/{id}", Ulid::new()),
            E2EEBlob::s3_path(&id),
            format!("e2ee_chunkedx/{id}"),
            format!("attachments/{id}"),
            id.clone(),
        ];
        let orphan = format!("{E2EE_CHUNKED_PREFIX}{id}");
        for key in &others {
            fake.object(key, Some(t0));
        }
        fake.object(&orphan, Some(t0));

        let counts = fake.sweep().await;
        assert_eq!(fake.calls_of("list"), vec!["e2ee_chunked/".to_string()]);
        assert_eq!(counts.orphans, orphans(1, 1, 0, 0, 0));
        assert_eq!(fake.calls_of("delete"), vec![orphan.clone()]);
        for key in &others {
            assert!(fake.has_object(key), "{key}");
        }

        // A store that answers outside the prefix
        fake.object(&orphan, Some(t0));
        fake.lists_everything.set(true);
        let counts = fake.sweep().await;
        assert_eq!(counts.orphans, orphans(7, 1, 0, 6, 0));
        assert_eq!(fake.calls_of("delete"), vec![orphan.clone(), orphan.clone()]);
        for key in &others {
            assert!(fake.has_object(key), "{key}");
        }
    }

    /// 9.3: a failed listing ends the orphan pass and nothing else. The
    /// row passes before it did their work and the sweep is no error.
    #[tokio::test]
    async fn orphan_list_failure_never_fails_the_sweep() {
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        let fake = Fake::new(&db, after(t0, Duration::hours(49)));

        let expired = blob(t0, 200_000_000, true, Some(after(t0, Duration::hours(48))));
        fake.store(&expired, t0).await;
        let orphan = stray_key();
        fake.object(&orphan, Some(t0));
        fake.fail(format!("list:{ORPHAN_PREFIX}"));

        let counts = sweep_all(&fake, fake.now())
            .await
            .expect("the sweep is no error");
        assert_eq!(rows_swept(&counts), (0, 1, 0));
        assert_eq!(fake.stored(&expired).await, (false, false));
        assert_eq!(counts.orphans, orphans(0, 0, 0, 0, 1));
        assert!(fake.has_object(&orphan));

        fake.heal();
        let counts = fake.sweep().await;
        assert_eq!(counts.orphans, orphans(1, 1, 0, 0, 0));
        assert!(!fake.has_object(&orphan));
    }

    /// A store that takes the listing request and never answers: the wait
    /// ends at `list_timeout`, as a failed listing. The row passes of that
    /// same sweep did their work and the sweep is no error. The outer
    /// timeout turns a sweep that hangs into a failure.
    #[tokio::test]
    async fn orphan_list_hang_times_out_and_never_fails_the_sweep() {
        assert_eq!(ORPHAN_LIST_TIMEOUT, StdDuration::from_secs(5 * 60));
        let (db, _guard) = test_db().await;
        let live = Live {
            db: &db,
            bucket: BUCKET,
            chunked_bucket: BUCKET,
        };
        assert_eq!(live.list_timeout(), ORPHAN_LIST_TIMEOUT);

        let t0 = Timestamp::now_utc();
        let fake = Fake::new(&db, after(t0, Duration::hours(49)));
        let one_shot = blob(t0, 50_000_000, false, None);
        let expired = blob(t0, 200_000_000, true, Some(after(t0, Duration::hours(48))));
        fake.store(&one_shot, t0).await;
        fake.store(&expired, t0).await;
        let orphan = stray_key();
        fake.object(&orphan, Some(t0));
        fake.list_hangs.set(true);

        let swept = timeout(StdDuration::from_secs(20), sweep_all(&fake, fake.now()))
            .await
            .expect("the sweep hangs on the listing");
        let counts = swept.expect("the sweep is no error");
        assert_eq!(rows_swept(&counts), (1, 1, 0));
        assert_eq!(fake.stored(&one_shot).await, (false, false));
        assert_eq!(fake.stored(&expired).await, (false, false));
        assert_eq!(counts.orphans, orphans(0, 0, 0, 0, 1));
        assert_eq!(fake.calls_of("list"), vec![ORPHAN_PREFIX.to_string()]);
        // Only the two rows' objects went
        assert_eq!(
            fake.calls_of("delete").into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([one_shot.object_path(), expired.object_path()])
        );
        assert!(fake.has_object(&orphan));

        // A store that answers again
        fake.list_hangs.set(false);
        let counts = fake.sweep().await;
        assert_eq!(counts.orphans, orphans(1, 1, 0, 0, 0));
        assert!(!fake.has_object(&orphan));
    }

    // -----------------------------------------------------------------
    // Pass 4 and the chunked bucket (slice 3b)
    // -----------------------------------------------------------------

    /// A second bucket. Never created: only `Buckets` holds it.
    const CHUNKED_BUCKET: &str = "autumn-chunked-tests";

    fn files_config() -> FilesS3 {
        FilesS3 {
            endpoint: "http://127.0.0.1:14009".to_string(),
            path_style_buckets: false,
            region: "minio".to_string(),
            access_key_id: "unused".to_string(),
            secret_access_key: "unused".to_string(),
            default_bucket: BUCKET.to_string(),
        }
    }

    /// The block as crond loads it once both switches say `direct`: the
    /// bucket, and none of the signing credentials autumn needs
    fn direct_block(chunked_bucket: &str) -> E2eeAttachmentFeatures {
        let mut block = E2eeAttachmentFeatures::default();
        block.enabled = true;
        block.download_transfer = TransferMode::Direct;
        block.upload_transfer = TransferMode::Direct;
        block.chunked_bucket = chunked_bucket.to_string();
        // The autumn-only rule does apply to it
        assert!(!block.signing_faults().is_empty());
        block
    }

    /// The objects of several buckets, in memory. `BUCKET` is the default
    /// one.
    struct Buckets<'a> {
        db: &'a Database,
        chunked_bucket: String,
        /// Bucket and key to last-modified time, in seconds
        objects: RefCell<BTreeMap<(String, String), i64>>,
        /// Every store call, in order, as `<call>:<bucket>:<key>`
        calls: RefCell<Vec<String>>,
        /// Calls that fail, in that form
        bad: RefCell<HashSet<String>>,
    }

    impl<'a> Buckets<'a> {
        fn new(db: &'a Database, chunked_bucket: &str) -> Buckets<'a> {
            Buckets {
                db,
                chunked_bucket: chunked_bucket.to_string(),
                objects: Default::default(),
                calls: Default::default(),
                bad: Default::default(),
            }
        }

        /// An object at `key` of `bucket`, last written at `modified`
        fn object(&self, bucket: &str, key: &str, modified: Timestamp) {
            self.objects.borrow_mut().insert(
                (bucket.to_string(), key.to_string()),
                unix_seconds(modified),
            );
        }

        fn has_object(&self, bucket: &str, key: &str) -> bool {
            self.objects
                .borrow()
                .contains_key(&(bucket.to_string(), key.to_string()))
        }

        fn fail(&self, call: impl Into<String>) {
            self.bad.borrow_mut().insert(call.into());
        }

        fn heal(&self) {
            self.bad.borrow_mut().clear();
        }

        /// The `<bucket>:<key>` of the store calls of one kind, in order
        fn calls_of(&self, call: &str) -> Vec<String> {
            let prefix = format!("{call}:");
            self.calls
                .borrow()
                .iter()
                .filter_map(|made| made.strip_prefix(&prefix).map(str::to_string))
                .collect()
        }

        fn record(&self, call: &str, bucket: &str, key: &str) -> Result<()> {
            let call = format!("{call}:{bucket}:{key}");
            self.calls.borrow_mut().push(call.clone());
            if self.bad.borrow().contains(&call) {
                return Err(create_error!(InternalError));
            }
            Ok(())
        }

        /// One sweep at `now`
        async fn sweep(&self, now: Timestamp) -> Counts {
            sweep_all(self, now).await.expect("sweep")
        }
    }

    impl Backend for Buckets<'_> {
        fn db(&self) -> &Database {
            self.db
        }

        fn bucket(&self) -> &str {
            BUCKET
        }

        fn chunked_bucket(&self) -> &str {
            &self.chunked_bucket
        }

        /// A true prefix listing of one bucket
        async fn list(&self, bucket_id: &str, prefix: &str) -> Result<Vec<S3ObjectInfo>> {
            self.record("list", bucket_id, prefix)?;
            Ok(self
                .objects
                .borrow()
                .iter()
                .filter(|((bucket, key), _)| bucket == bucket_id && key.starts_with(prefix))
                .map(|((_, key), modified)| S3ObjectInfo {
                    key: key.clone(),
                    size: 512,
                    last_modified_unix: Some(*modified),
                })
                .collect())
        }

        async fn delete(&self, bucket_id: &str, path: &str) -> Result<()> {
            self.record("delete", bucket_id, path)?;
            self.objects
                .borrow_mut()
                .remove(&(bucket_id.to_string(), path.to_string()));
            Ok(())
        }
    }

    /// Gate 13 (3b contract 2.11): pass 4 lists `e2ee_chunked/` in the
    /// default bucket and in the chunked bucket, and deletes an unowned
    /// object in the bucket it was listed in. The ownership and age rules
    /// are the same in both. The bucket comes from the block with the
    /// switches at `direct` and no signing credentials. A bucket whose
    /// listing fails is counted, the other one is still swept and the sweep
    /// is no error. Pass 2 deletes at its row's stored bucket, as before.
    #[tokio::test]
    async fn orphan_pass_covers_both_buckets() {
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        let now = after(t0, Duration::hours(25));

        // The task's backend, from the config as crond loads it
        let files = files_config();
        let block = direct_block(CHUNKED_BUCKET);
        let live = Live::new(&db, &files, &block);
        assert_eq!(
            (live.bucket(), live.chunked_bucket()),
            (BUCKET, CHUNKED_BUCKET)
        );
        let fake = Buckets::new(&db, live.chunked_bucket());

        // Nobody's, one in each bucket
        let (stray_default, stray_chunked) = (stray_key(), stray_key());
        fake.object(BUCKET, &stray_default, t0);
        fake.object(CHUNKED_BUCKET, &stray_chunked, t0);
        // In the chunked bucket: a blob row's, a session's, a young one
        let mut by_blob = blob(t0, 200_000_000, true, Some(after(t0, Duration::hours(48))));
        by_blob.bucket_id = CHUNKED_BUCKET.to_string();
        db.insert_e2ee_blob(&by_blob).await.unwrap();
        let of_blob = by_blob.object_path();
        fake.object(CHUNKED_BUCKET, &of_blob, t0);
        let mut by_session = dm_session();
        by_session.bucket_id = CHUNKED_BUCKET.to_string();
        db.insert_upload_session(&by_session).await.unwrap();
        fake.object(CHUNKED_BUCKET, &by_session.path, t0);
        let young = stray_key();
        fake.object(CHUNKED_BUCKET, &young, before(now, Duration::hours(1)));
        // Never listed, in the chunked bucket either
        let others = [
            format!("chunked/{}", Ulid::new()),
            format!("e2ee_pc/{}/{}", Ulid::new(), Ulid::new()),
        ];
        for key in &others {
            fake.object(CHUNKED_BUCKET, key, t0);
        }
        // A chunked row of the chunked bucket, past its `expires_at`
        let mut expired = blob(t0, 200_000_000, true, Some(after(t0, Duration::hours(1))));
        expired.bucket_id = CHUNKED_BUCKET.to_string();
        db.insert_e2ee_blob(&expired).await.unwrap();
        let of_expired = expired.object_path();
        fake.object(CHUNKED_BUCKET, &of_expired, t0);

        let counts = fake.sweep(now).await;
        assert_eq!(rows_swept(&counts), (0, 1, 0));
        assert!(!has_row(&db, &expired).await);
        assert_eq!(counts.orphans, orphans(5, 2, 1, 2, 0));
        assert_eq!(
            fake.calls_of("list"),
            vec![
                format!("{BUCKET}:{ORPHAN_PREFIX}"),
                format!("{CHUNKED_BUCKET}:{ORPHAN_PREFIX}"),
            ]
        );
        // Each delete went to the row's bucket, or to the bucket the object
        // was listed in
        assert_eq!(
            fake.calls_of("delete"),
            vec![
                format!("{CHUNKED_BUCKET}:{of_expired}"),
                format!("{BUCKET}:{stray_default}"),
                format!("{CHUNKED_BUCKET}:{stray_chunked}"),
            ]
        );
        for key in [&of_blob, &by_session.path, &young, &others[0], &others[1]] {
            assert!(fake.has_object(CHUNKED_BUCKET, key), "{key}");
        }
        assert!(has_row(&db, &by_blob).await);

        // The default bucket cannot be listed: counted, the chunked bucket
        // is swept all the same, and the sweep is no error
        let (unlisted, second) = (stray_key(), stray_key());
        fake.object(BUCKET, &unlisted, t0);
        fake.object(CHUNKED_BUCKET, &second, t0);
        fake.fail(format!("list:{BUCKET}:{ORPHAN_PREFIX}"));
        let counts = sweep_all(&fake, now).await.expect("the sweep is no error");
        assert_eq!(counts.orphans, orphans(4, 1, 1, 2, 1));
        assert!(fake.has_object(BUCKET, &unlisted));
        assert!(!fake.has_object(CHUNKED_BUCKET, &second));

        // And the other way round
        fake.heal();
        let third = stray_key();
        fake.object(CHUNKED_BUCKET, &third, t0);
        fake.fail(format!("list:{CHUNKED_BUCKET}:{ORPHAN_PREFIX}"));
        let counts = sweep_all(&fake, now).await.expect("the sweep is no error");
        assert_eq!(counts.orphans, orphans(1, 1, 0, 0, 1));
        assert!(!fake.has_object(BUCKET, &unlisted));
        assert!(fake.has_object(CHUNKED_BUCKET, &third));

        // The key removed (3b contract 10.4: the last one, once the bucket
        // is empty): the default bucket alone is listed, and what the
        // chunked bucket still held is not swept by crond
        let unset = E2eeAttachmentFeatures::default();
        let live = Live::new(&db, &files, &unset);
        let after_removal = Buckets::new(&db, live.chunked_bucket());
        after_removal.object(CHUNKED_BUCKET, &third, t0);
        let counts = after_removal.sweep(now).await;
        assert_eq!(
            after_removal.calls_of("list"),
            vec![format!("{BUCKET}:{ORPHAN_PREFIX}")]
        );
        assert_eq!(counts.orphans, OrphanCounts::default());
        assert!(after_removal.has_object(CHUNKED_BUCKET, &third));
    }

    /// Gate 13, and the flag-off row of 3b contract 2.12: with
    /// `chunked_bucket` empty, or naming the default bucket, pass 4 is the
    /// one before slice 3b: one listing, of the default bucket
    #[tokio::test]
    async fn same_bucket_is_listed_once() {
        let files = files_config();
        let (db, _guard) = test_db().await;
        let t0 = Timestamp::now_utc();
        let now = after(t0, Duration::hours(25));

        for block in [E2eeAttachmentFeatures::default(), direct_block(BUCKET)] {
            let live = Live::new(&db, &files, &block);
            assert_eq!((live.bucket(), live.chunked_bucket()), (BUCKET, BUCKET));

            let fake = Buckets::new(&db, live.chunked_bucket());
            let orphan = stray_key();
            fake.object(BUCKET, &orphan, t0);
            let counts = fake.sweep(now).await;
            assert_eq!(
                fake.calls_of("list"),
                vec![format!("{BUCKET}:{ORPHAN_PREFIX}")]
            );
            assert_eq!(counts.orphans, orphans(1, 1, 0, 0, 0));
            assert_eq!(fake.calls_of("delete"), vec![format!("{BUCKET}:{orphan}")]);
        }

        // An empty name is the default bucket
        let fake = Buckets::new(&db, "");
        fake.sweep(now).await;
        assert_eq!(
            fake.calls_of("list"),
            vec![format!("{BUCKET}:{ORPHAN_PREFIX}")]
        );

        // A backend that names one bucket has no other. `Fake` refuses
        // every bucket but `BUCKET`.
        let fake = Fake::new(&db, now);
        assert_eq!(fake.chunked_bucket(), fake.bucket());
        let orphan = stray_key();
        fake.object(&orphan, Some(t0));
        let counts = fake.sweep().await;
        assert_eq!(fake.calls_of("list"), vec![ORPHAN_PREFIX.to_string()]);
        assert_eq!(counts.orphans, orphans(1, 1, 0, 0, 0));
        assert_eq!(fake.calls_of("delete"), vec![orphan]);
    }
}
