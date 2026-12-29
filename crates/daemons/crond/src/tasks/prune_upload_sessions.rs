//! Reaper of chunked-upload sessions, and the orphan-multipart sweep (the
//! primary cleanup; the store's stale-upload expiry is only the backstop
//! behind this). Hourly. Phase 4 slice 2, contract 2.9.
//!
//! The reaper takes the sessions of all three kinds. S3 work first, the row
//! second: a failed store call keeps the row for the next sweep instead of
//! orphaning parts or objects.
//!
//! It reads one listing (`fetch_reapable_upload_sessions`, slice 3): the
//! expired sessions of every kind, and the live `ProtectedChannel` ones that
//! are `Pending` or `Completing`. A live plaintext or DM session is never
//! read. Neither is a live `Aborted` protected one: if the abort of its
//! upload failed, the parts wait for its expiry.
//!
//! - `Attachment` (plaintext): as before slice 2.
//! - `E2ee` (DM): `Pending`/`Aborted` abort the multipart upload. A
//!   `Completing` session waits until `expires_at + grace` (autumn re-enters
//!   one until half the grace past its expiry). Its object is owned iff the
//!   blob row named by the session id is stored at the session's path; an
//!   unowned object is deleted. Ownership is read again right before the
//!   delete and once more after it, so a re-entry that mints the row in
//!   between never leaves a blob row whose object is gone (MINOR 3).
//! - `ProtectedChannel`: `Pending`/`Aborted` abort the multipart upload,
//!   then release the reservation (`Aborted`, charged to the day's release
//!   counter; for a Protected server's file both the bytes and the charge
//!   are the server's, which the driver reads from the row). A `Completing`
//!   session is owned iff its row is `Uploaded`, `Attached` or held. An
//!   unowned one has its upload aborted and its reservation released; its
//!   object is NEVER deleted here (M5): arm (c) of the reconciler deletes
//!   `e2ee_pc/` objects, with their rows and under the legal hold. A live
//!   session whose row is gone (`Deleted` by the idle pass, the access pass
//!   or the owner, or already swept) is taken at once rather than at its
//!   expiry (MINOR 2, MINOR 4).
//! - `Completed`: the row is dropped at expiry.
//!
//! The reaper deletes an object only at the path its session's kind and id
//! give (`UploadSession::path_for`). A stored path that says otherwise (a
//! corrupt or hand-edited row) could name any object of the bucket, a
//! channel file under `e2ee_pc/` included: it is logged and its object kept.
//!
//! The multipart sweep lists exactly `e2ee_chunked/` and `e2ee_pc/`, never
//! `chunked/` (the plaintext uploads), and aborts an upload only when it was
//! initiated more than `MULTIPART_SWEEP_MIN_AGE` ago AND no session owns it
//! (none at its key, or one with another upload id). A failed session read
//! or a missing initiated time keeps the upload. It lists them in the default
//! bucket and, when that is another one, in the bucket new chunked E2EE
//! objects are stored in (slice 3b, `sweep_buckets`). A failed listing of
//! one bucket or prefix is counted and the others are still listed.
//!
//! crond reads two values of `[features.e2ee_attachments]`: the grace,
//! through the validated accessor, and the chunked bucket, through
//! `chunked_bucket()`, whatever the switches and the block's faults say:
//! sessions and uploads outlive a flag flip and a bad block. Never through
//! `for_autumn`: crond holds no signing credentials and needs none.
//! Multi-replica safety: every step is idempotent (an abort of a
//! missing upload and a delete of a missing object are successes, the
//! releases are compare-and-sets).

use std::time::Duration as StdDuration;

use iso8601_timestamp::{Duration, Timestamp};
use log::{error, info, warn};
use revolt_config::{E2eeAttachmentFeatures, FilesS3};
use revolt_database::{
    release_day, Database, E2EEBlob, ProtectedBlobDeletedReason, ProtectedBlobState,
    ProtectedChannelBlob, UploadSession, UploadSessionKind, UploadSessionState, AMQP,
    E2EE_CHUNKED_PREFIX,
};
use revolt_files::{
    abort_multipart_in_s3, delete_from_s3, list_multipart_uploads_in_s3, object_exists_in_s3,
    S3MultipartUpload,
};
use revolt_result::{ErrorType, Result};
use tokio::time::sleep;

/// Time between two sweeps
const TICK: StdDuration = StdDuration::from_secs(60 * 60);

/// m5: how long ago an in-progress multipart upload must have been
/// initiated before the sweep may abort it. A constant, never config: it
/// outlasts by far the gap between autumn opening an upload and storing the
/// session that owns it, and an in-flight one-shot `e2ee_pc/` upload (whose
/// body is read for at most 10 minutes).
pub(super) const MULTIPART_SWEEP_MIN_AGE: StdDuration = StdDuration::from_secs(2 * 60 * 60);

/// The key prefix of every protected-channel object
/// (`ProtectedChannelBlob::object_path`)
pub(super) const PROTECTED_PREFIX: &str = "e2ee_pc/";

/// m5: the prefixes the multipart sweep lists, exactly. Never `chunked/`:
/// the store holds live plaintext uploads there.
pub(super) const MULTIPART_SWEEP_PREFIXES: [&str; 2] = [E2EE_CHUNKED_PREFIX, PROTECTED_PREFIX];

/// The buckets a sweep of the chunked E2EE objects lists: the default one
/// and, when it is another, the one new chunked objects are stored in
/// (slice 3b). What was stored before that bucket was set, and every
/// one-shot `e2ee_pc/` upload, is in the default bucket. The same bucket is
/// listed once.
pub(super) fn sweep_buckets<'a>(default_bucket: &'a str, chunked_bucket: &'a str) -> Vec<&'a str> {
    let mut buckets = vec![default_bucket];
    if !chunked_bucket.is_empty() && chunked_bucket != default_bucket {
        buckets.push(chunked_bucket);
    }
    buckets
}

/// `sweep_buckets` of the config as loaded. The plain helper, never
/// `for_autumn`: the bucket is swept with the switches at any word, with a
/// faulty block and without signing credentials.
pub(super) fn configured_sweep_buckets<'a>(
    files: &'a FilesS3,
    block: &'a E2eeAttachmentFeatures,
) -> Vec<&'a str> {
    sweep_buckets(&files.default_bucket, block.chunked_bucket(files))
}

/// `NotFound` is an answer; every other error stays an error
fn found<T>(read: Result<T>) -> Result<Option<T>> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Everything the reaper and the sweep do outside the session rows. Tests
/// override single calls (`tests::Fake`).
pub(super) trait Backend {
    fn db(&self) -> &Database;

    fn now(&self) -> Timestamp {
        Timestamp::now_utc()
    }

    async fn list(&self, bucket_id: &str, prefix: &str) -> Result<Vec<S3MultipartUpload>> {
        list_multipart_uploads_in_s3(bucket_id, prefix).await
    }

    /// An upload already gone is a success
    async fn abort(&self, bucket_id: &str, path: &str, upload_id: &str) -> Result<()> {
        abort_multipart_in_s3(bucket_id, path, upload_id).await
    }

    /// An object already gone is a success
    async fn delete(&self, bucket_id: &str, path: &str) -> Result<()> {
        delete_from_s3(bucket_id, path).await
    }

    async fn exists(&self, bucket_id: &str, path: &str) -> Result<bool> {
        object_exists_in_s3(bucket_id, path).await
    }

    async fn session_by_path(&self, path: &str) -> Result<Option<UploadSession>> {
        self.db().fetch_upload_session_by_path(path).await
    }

    async fn e2ee_blob(&self, id: &str) -> Result<Option<E2EEBlob>> {
        found(self.db().fetch_e2ee_blob(id).await)
    }

    /// Read from the primary: its answer decides an abort
    async fn protected_row(
        &self,
        channel_id: &str,
        blob_id: &str,
    ) -> Result<Option<ProtectedChannelBlob>> {
        found(
            self.db()
                .fetch_protected_blob_majority(channel_id, blob_id)
                .await,
        )
    }
}

/// Production
pub(super) struct Live<'a> {
    pub(super) db: &'a Database,
}

impl Backend for Live<'_> {
    fn db(&self) -> &Database {
        self.db
    }
}

pub async fn task(db: Database, _: AMQP) -> Result<()> {
    loop {
        let config = revolt_config::config().await;
        let grace = Duration::seconds(i64::from(
            config
                .features
                .e2ee_attachments
                .effective_complete_grace_secs(),
        ));
        let backend = Live { db: &db };

        let sessions = reap_sessions(&backend, grace).await;
        let buckets = configured_sweep_buckets(&config.files.s3, &config.features.e2ee_attachments);
        let multipart =
            sweep_multipart_buckets(&backend, &buckets, &MULTIPART_SWEEP_PREFIXES).await;
        multipart.log();

        // A failed listing restarts the task (and reaches Sentry), after the
        // multipart sweep had its turn
        let sessions = sessions?;
        info!(
            "Reaped {} of {} listed upload sessions ({} taken before expiry, {} inside their \
             grace, {} failed)",
            sessions.removed + sessions.released,
            sessions.listed,
            sessions.released,
            sessions.waiting,
            sessions.failed
        );

        sleep(TICK).await
    }
}

/// What the reaper did with one session
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reaped {
    /// Resolved: the store work done, the row deleted
    Removed,
    /// Not expired, its reservation gone: the multipart upload aborted now,
    /// the row kept (`Aborted`) until it expires (MINOR 4)
    Released,
    /// An E2EE session in `Completing` inside its grace: left for a later
    /// sweep
    Waiting,
    /// Not expired: nothing to do
    Live,
}

/// What one pass of the reaper did
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct SessionCounts {
    /// The sessions the listing returned
    pub(super) listed: u64,
    pub(super) removed: u64,
    pub(super) released: u64,
    pub(super) waiting: u64,
    pub(super) failed: u64,
}

/// One pass over the reapable sessions: the expired ones of every kind and
/// the live `Pending`/`Completing` protected ones (MINOR 2, 4). Only a
/// failed listing is an error; a session that fails is logged and kept for
/// the next pass. The listing leaves out a row that does not decode.
pub(super) async fn reap_sessions<B: Backend>(
    backend: &B,
    grace: Duration,
) -> Result<SessionCounts> {
    let now = backend.now();
    let sessions = backend.db().fetch_reapable_upload_sessions(now).await?;
    let mut counts = SessionCounts {
        listed: sessions.len() as u64,
        ..Default::default()
    };

    for session in sessions {
        match reap(backend, &session, now, grace).await {
            Ok(Reaped::Removed) => counts.removed += 1,
            Ok(Reaped::Released) => counts.released += 1,
            Ok(Reaped::Waiting) => counts.waiting += 1,
            Ok(Reaped::Live) => {}
            Err(error) => {
                counts.failed += 1;
                error!(
                    "failed to reap upload session {} (kind {}, state {:?}, bucket={}, will retry \
                     next sweep): {error:?}",
                    session.id,
                    session.kind.as_variant_str(),
                    session.state,
                    session.bucket_id
                );
            }
        }
    }

    Ok(counts)
}

fn is_expired(session: &UploadSession, now: Timestamp) -> bool {
    session.expires_at < now
}

/// Whether the grace after the session's expiry has run out. An expiry the
/// grace cannot be added to never runs out: the session stays.
fn past_grace(session: &UploadSession, now: Timestamp, grace: Duration) -> bool {
    session
        .expires_at
        .checked_add(grace)
        .is_some_and(|end| end < now)
}

/// Whether the session's stored path is the one its kind and id give, the
/// only object the reaper may delete
fn path_is_its_own(session: &UploadSession) -> bool {
    session.path == UploadSession::path_for(&session.kind, &session.id)
}

/// A stored path that is not the session's own: the object there is kept
fn keep_foreign_object(session: &UploadSession) {
    error!(
        "UPLOAD_SESSION_PATH_NOT_ITS_OWN session={} kind={} bucket={}: the stored path is not the \
         one its kind and id give; the object there is kept",
        session.id,
        session.kind.as_variant_str(),
        session.bucket_id
    );
}

/// Abort the session's multipart upload. A session that never stored one
/// has nothing to abort.
async fn abort<B: Backend>(backend: &B, session: &UploadSession) -> Result<()> {
    if session.s3_upload_id.is_empty() {
        return Ok(());
    }
    backend
        .abort(&session.bucket_id, &session.path, &session.s3_upload_id)
        .await
}

/// Reap one session, at `now`
pub(super) async fn reap<B: Backend>(
    backend: &B,
    session: &UploadSession,
    now: Timestamp,
    grace: Duration,
) -> Result<Reaped> {
    match &session.kind {
        UploadSessionKind::Attachment => {
            if !is_expired(session, now) {
                return Ok(Reaped::Live);
            }
            resolve_attachment(backend, session).await?;
        }
        UploadSessionKind::E2ee { .. } => {
            if !is_expired(session, now) {
                return Ok(Reaped::Live);
            }
            match session.state {
                UploadSessionState::Completed => {}
                UploadSessionState::Pending | UploadSessionState::Aborted => {
                    abort(backend, session).await?
                }
                UploadSessionState::Completing => {
                    if !past_grace(session, now, grace) {
                        return Ok(Reaped::Waiting);
                    }
                    resolve_dm_completing(backend, session).await?;
                }
            }
        }
        UploadSessionKind::ProtectedChannel {
            channel_id,
            blob_id,
            ..
        } => {
            return reap_protected(backend, session, channel_id, blob_id, now, grace).await;
        }
    }

    backend.db().delete_upload_session(&session.id).await?;
    Ok(Reaped::Removed)
}

/// The plaintext kind, as before slice 2:
///
/// - `Completed`: the object belongs to a live `FileHash`; only the row
///   (kept until now for complete-retry idempotency) is deleted.
/// - `Completing`: a `complete` crashed. If the composite hash row exists,
///   the object is owned and live. If instead an assembled object exists
///   with NO hash row, it is invisible to every pruner and is deleted here,
///   with the multipart state. Otherwise plain abort.
/// - `Pending`/`Aborted`: abort the multipart upload.
async fn resolve_attachment<B: Backend>(backend: &B, session: &UploadSession) -> Result<()> {
    match session.state {
        UploadSessionState::Completed => Ok(()),
        UploadSessionState::Completing => {
            let hash_owned = match &session.composite_hash {
                Some(composite) => backend
                    .db()
                    .fetch_attachment_hash(composite)
                    .await
                    .map(|hash| !hash.iv.is_empty())
                    .unwrap_or(false),
                None => false,
            };

            if !hash_owned {
                if !path_is_its_own(session) {
                    keep_foreign_object(session);
                } else if backend.exists(&session.bucket_id, &session.path).await? {
                    // Assembled but never registered: nothing else can ever
                    // find or delete this object
                    backend.delete(&session.bucket_id, &session.path).await?;
                }
                abort(backend, session).await?;
            }
            Ok(())
        }
        UploadSessionState::Pending | UploadSessionState::Aborted => abort(backend, session).await,
    }
}

/// Whether the blob a DM session mints (its id is the session id) is stored
/// and lives at the session's path
async fn dm_blob_owns<B: Backend>(backend: &B, session: &UploadSession) -> Result<bool> {
    Ok(backend
        .e2ee_blob(&session.id)
        .await?
        .is_some_and(|blob| blob.object_path() == session.path))
}

/// A blob row whose object this reaper deleted can never be served, so it
/// goes too. Its recipients read "expired before delivery".
async fn drop_blob_without_object<B: Backend>(backend: &B, session: &UploadSession) -> Result<()> {
    error!(
        "E2EE_CHUNKED_BLOB_WITHOUT_OBJECT blob={} bucket={}: a complete minted it while its \
         session was reaped; the row goes as well",
        session.id, session.bucket_id
    );
    backend.db().delete_e2ee_blob(&session.id).await.map(|_| ())
}

/// A DM session in `Completing` past its grace. Autumn assembles the object
/// BEFORE it mints the row, so a row at the path always had its object.
async fn resolve_dm_completing<B: Backend>(backend: &B, session: &UploadSession) -> Result<()> {
    let (bucket_id, path) = (&session.bucket_id, &session.path);

    if dm_blob_owns(backend, session).await? {
        // The blob's object. A row without one is left over from a pass
        // that failed between its delete and its last read (below).
        if !backend.exists(bucket_id, path).await? {
            drop_blob_without_object(backend, session).await?;
        }
        return Ok(());
    }

    if !path_is_its_own(session) {
        keep_foreign_object(session);
    } else if backend.exists(bucket_id, path).await? {
        // MINOR 3: a late re-entry may mint the row at any moment. Read
        // again right before the delete...
        if dm_blob_owns(backend, session).await? {
            return Ok(());
        }
        backend.delete(bucket_id, path).await?;
        // ...and after it: a row minted in between has lost its object
        if dm_blob_owns(backend, session).await? {
            drop_blob_without_object(backend, session).await?;
        }
    }

    abort(backend, session).await
}

/// Whether a session's reservation is gone: its row released (`Deleted`,
/// unheld), or already swept
fn reservation_gone(row: Option<&ProtectedChannelBlob>) -> bool {
    match row {
        None => true,
        Some(row) => row.state == ProtectedBlobState::Deleted && !row.held,
    }
}

/// A `ProtectedChannel` session
async fn reap_protected<B: Backend>(
    backend: &B,
    session: &UploadSession,
    channel_id: &str,
    blob_id: &str,
    now: Timestamp,
    grace: Duration,
) -> Result<Reaped> {
    let expired = is_expired(session, now);
    let day = release_day(&now);

    match session.state {
        UploadSessionState::Completed => {
            if !expired {
                return Ok(Reaped::Live);
            }
        }
        UploadSessionState::Pending | UploadSessionState::Aborted if expired => {
            abort(backend, session).await?;
            // `false` for a row that is no reservation any more: nothing to do
            backend
                .db()
                .release_chunked_protected_reservation(
                    blob_id,
                    ProtectedBlobDeletedReason::Aborted,
                    day,
                )
                .await?;
        }
        UploadSessionState::Pending | UploadSessionState::Aborted => {
            let row = backend.protected_row(channel_id, blob_id).await?;
            if !reservation_gone(row.as_ref()) {
                return Ok(Reaped::Live);
            }
            // MINOR 4: no part is recorded after the flip, then the parts
            // go. The row stays, `Aborted`, until it expires.
            if session.state == UploadSessionState::Pending {
                backend.db().set_upload_session_aborted(&session.id).await?;
            }
            abort(backend, session).await?;
            return Ok(Reaped::Released);
        }
        UploadSessionState::Completing => {
            let row = backend.protected_row(channel_id, blob_id).await?;
            // MINOR 2: a row that is gone is taken at once. No database
            // call flips a `Completing` session, so it is removed.
            if !reservation_gone(row.as_ref()) {
                if !expired {
                    return Ok(Reaped::Live);
                }
                if !past_grace(session, now, grace) {
                    return Ok(Reaped::Waiting);
                }
            }

            let owned = row.as_ref().is_some_and(|row| {
                row.held
                    || matches!(
                        row.state,
                        ProtectedBlobState::Uploaded | ProtectedBlobState::Attached
                    )
            });
            if !owned {
                // M5: never the object. Arm (c) deletes it with its row.
                abort(backend, session).await?;
                backend
                    .db()
                    .release_chunked_protected_reservation(
                        blob_id,
                        ProtectedBlobDeletedReason::Aborted,
                        day,
                    )
                    .await?;
            }
        }
    }

    backend.db().delete_upload_session(&session.id).await?;
    Ok(Reaped::Removed)
}

/// What the multipart sweep did
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct MultipartCounts {
    pub(super) listed: u64,
    pub(super) aborted: u64,
    pub(super) kept: u64,
    /// Failed listings, session reads and aborts
    pub(super) failed: u64,
}

impl MultipartCounts {
    fn add(&mut self, other: MultipartCounts) {
        self.listed += other.listed;
        self.aborted += other.aborted;
        self.kept += other.kept;
        self.failed += other.failed;
    }

    fn log(&self) {
        let MultipartCounts {
            listed,
            aborted,
            kept,
            failed,
        } = self;
        let summary = format!(
            "E2EE multipart sweep: {listed} listed, {aborted} aborted, {kept} kept, {failed} failed"
        );
        if *failed > 0 {
            error!("{summary}");
        } else {
            info!("{summary}");
        }
    }
}

/// What the sweep does with one listed upload
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Abort,
    Keep,
    /// Its session could not be read: kept
    Unreadable,
}

fn unix_seconds(at: Timestamp) -> i64 {
    at.duration_since(Timestamp::UNIX_EPOCH).whole_seconds()
}

/// Whether the sweep aborts `upload`, listed under `prefix`. Every doubt
/// keeps it.
async fn judge_upload<B: Backend>(
    backend: &B,
    prefix: &str,
    upload: &S3MultipartUpload,
    now: Timestamp,
) -> Verdict {
    // The store answered outside the prefix it was asked for
    if !upload.key.starts_with(prefix) {
        warn!(
            "E2EE_MULTIPART_OUTSIDE_PREFIX prefix={prefix} key={}: left alone",
            upload.key
        );
        return Verdict::Keep;
    }
    // The age is the store's alone, never a session's TTL
    let Some(initiated) = upload.initiated_unix else {
        return Verdict::Keep;
    };
    let age = unix_seconds(now).saturating_sub(initiated);
    if age <= MULTIPART_SWEEP_MIN_AGE.as_secs() as i64 {
        return Verdict::Keep;
    }

    match backend.session_by_path(&upload.key).await {
        Ok(None) => Verdict::Abort,
        Ok(Some(session)) if session.s3_upload_id != upload.upload_id => Verdict::Abort,
        Ok(Some(_)) => Verdict::Keep,
        Err(error) => {
            error!(
                "E2EE_MULTIPART_SESSION_UNREADABLE key={}: kept: {error:?}",
                upload.key
            );
            Verdict::Unreadable
        }
    }
}

/// The multipart sweep over each of `buckets` in turn. Production passes
/// `configured_sweep_buckets`. A bucket whose listings fail adds to `failed`
/// and the next one is still swept.
pub(super) async fn sweep_multipart_buckets<B: Backend>(
    backend: &B,
    buckets: &[&str],
    prefixes: &[&str],
) -> MultipartCounts {
    let mut counts = MultipartCounts::default();
    for bucket_id in buckets {
        counts.add(sweep_multipart(backend, bucket_id, prefixes).await);
    }
    counts
}

/// Abort the in-progress uploads of one bucket under `prefixes` that no
/// session owns. Production passes `MULTIPART_SWEEP_PREFIXES`.
pub(super) async fn sweep_multipart<B: Backend>(
    backend: &B,
    bucket_id: &str,
    prefixes: &[&str],
) -> MultipartCounts {
    let now = backend.now();
    let mut counts = MultipartCounts::default();

    for prefix in prefixes {
        let uploads = match backend.list(bucket_id, prefix).await {
            Ok(uploads) => uploads,
            Err(error) => {
                error!("E2EE_MULTIPART_LIST_FAILED prefix={prefix} bucket={bucket_id}: {error:?}");
                counts.failed += 1;
                continue;
            }
        };

        for upload in uploads {
            counts.listed += 1;
            match judge_upload(backend, prefix, &upload, now).await {
                Verdict::Keep => counts.kept += 1,
                Verdict::Unreadable => {
                    counts.kept += 1;
                    counts.failed += 1;
                }
                Verdict::Abort => match backend
                    .abort(bucket_id, &upload.key, &upload.upload_id)
                    .await
                {
                    Ok(()) => {
                        counts.aborted += 1;
                        info!(
                            "E2EE_MULTIPART_ABORTED key={} upload={} bucket={bucket_id}",
                            upload.key, upload.upload_id
                        );
                    }
                    Err(error) => {
                        counts.failed += 1;
                        error!(
                            "E2EE_MULTIPART_ABORT_FAILED key={} upload={} bucket={bucket_id}, \
                             retrying next sweep: {error:?}",
                            upload.key, upload.upload_id
                        );
                    }
                },
            }
        }
    }

    counts
}

#[cfg(test)]
mod tests {
    //! Database tests run on the driver `TEST_DB` names, REFERENCE and
    //! MONGODB, in a throwaway database (`DatabaseInfo::Test` panics without
    //! `TEST_DB`). Ordering and decisions go through `Fake`, an object store
    //! in memory. The tests named for MinIO use the dev store and the scratch
    //! bucket, behind `check_store`, and remove what they stored.

    use std::{
        cell::{Cell, RefCell},
        collections::{BTreeSet, HashSet},
    };

    use revolt_config::TransferMode;
    use revolt_database::{
        mongodb::bson::doc, test_teardown::TestDatabaseGuard, DatabaseInfo, E2EEBlobRecipient,
        PoolKey,
    };
    use revolt_files::{
        complete_multipart_in_s3, create_multipart_in_s3, upload_part_to_s3,
        upload_raw_stream_to_s3, EncryptionKey, FileStorageRepository, S3Storage,
    };
    use revolt_result::create_error;

    use super::*;
    use crate::tasks::prune_protected_blobs_e2e::check_store;

    const BUCKET: &str = "autumn-upload-tests";
    const USER: &str = "01UPSUSER00000000000000000";
    const DEVICE: &str = "00000000000000000000000000000001";
    const CHUNK: i64 = 33_554_432;
    /// The shipped `complete_grace_secs`
    const GRACE: Duration = Duration::hours(1);

    async fn test_db() -> (Database, TestDatabaseGuard) {
        let suffix = 1_000_000 + (ulid::Ulid::new().random() % 9_000_000);
        let db = DatabaseInfo::Test(format!("revolt_test_{suffix}"))
            .connect()
            .await
            .expect("test database");
        let guard = TestDatabaseGuard::arm(&db).await;
        (db, guard)
    }

    fn new_id() -> String {
        ulid::Ulid::new().to_string()
    }

    fn ago(by: Duration) -> Timestamp {
        Timestamp::now_utc().checked_sub(by).expect("timestamp")
    }

    fn ahead(by: Duration) -> Timestamp {
        Timestamp::now_utc().checked_add(by).expect("timestamp")
    }

    /// A DM session in `state`, expiring at `expires_at`
    fn dm_session(state: UploadSessionState, expires_at: Timestamp) -> UploadSession {
        let mut session = UploadSession::new_e2ee(
            USER.to_string(),
            UploadSessionKind::E2ee {
                sender_device_id: DEVICE.to_string(),
                recipients: vec![E2EEBlobRecipient {
                    user_id: "01UPSBOB000000000000000000".to_string(),
                    device_id: "00000000000000000000000000000002".to_string(),
                    fetched: false,
                    served: 0,
                }],
            },
            200_000_000,
            CHUNK,
            BUCKET.to_string(),
            Duration::hours(48),
        );
        session.s3_upload_id = format!("mpu-{}", session.id);
        session.state = state;
        session.expires_at = expires_at;
        session
    }

    /// The blob a complete of `session` mints
    fn minted(session: &UploadSession) -> E2EEBlob {
        E2EEBlob {
            id: session.id.clone(),
            uploader_user_id: USER.to_string(),
            uploader_device_id: DEVICE.to_string(),
            size: session.total_size,
            bucket_id: session.bucket_id.clone(),
            iv: String::new(),
            key_id: None,
            path: Some(session.path.clone()),
            chunked: true,
            expires_at: Some(ahead(Duration::hours(48))),
            recipients: Vec::new(),
        }
    }

    /// A chunked row of a fresh channel in `state`
    fn chunked_row(state: ProtectedBlobState) -> ProtectedChannelBlob {
        let (channel_id, id) = (new_id(), new_id());
        let now = Timestamp::now_utc();
        ProtectedChannelBlob {
            path: ProtectedChannelBlob::object_path(&channel_id, &id),
            id,
            channel_id,
            server_id: "01UPSSERVER000000000000000".to_string(),
            uploader_user_id: USER.to_string(),
            uploader_device_id: DEVICE.to_string(),
            size: 150_000_000,
            bucket_id: BUCKET.to_string(),
            chunked: true,
            deleted_reason: (state == ProtectedBlobState::Deleted)
                .then_some(ProtectedBlobDeletedReason::Orphan),
            state,
            message_id: None,
            held: false,
            reserved_until: Some(ahead(Duration::hours(2))),
            created_at: now,
            updated_at: now,
            pool: None,
        }
    }

    /// A `Reserved` chunked row, reserved through the driver (counters too)
    async fn reserved_row(db: &Database) -> ProtectedChannelBlob {
        let row = chunked_row(ProtectedBlobState::Reserved);
        db.insert_protected_blob_reserved(&row, 1_000_000_000, 100)
            .await
            .expect("reserve");
        row
    }

    /// The session that assembles into `row`
    fn pc_session(
        row: &ProtectedChannelBlob,
        state: UploadSessionState,
        expires_at: Timestamp,
    ) -> UploadSession {
        let mut session = UploadSession::new_e2ee(
            USER.to_string(),
            UploadSessionKind::ProtectedChannel {
                channel_id: row.channel_id.clone(),
                server_id: row.server_id.clone(),
                blob_id: row.id.clone(),
                sender_device_id: DEVICE.to_string(),
            },
            row.size,
            CHUNK,
            row.bucket_id.clone(),
            Duration::hours(48),
        );
        assert_eq!(session.path, row.path);
        session.s3_upload_id = format!("mpu-{}", session.id);
        session.state = state;
        session.expires_at = expires_at;
        session
    }

    /// A row as it is, straight into the store (no counters)
    async fn put_row(db: &Database, row: &ProtectedChannelBlob) {
        match db {
            Database::Reference(reference) => {
                reference
                    .protected_channel_blobs
                    .lock()
                    .await
                    .insert(row.id.clone(), row.clone());
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<ProtectedChannelBlob>("protected_channel_blobs")
                    .insert_one(row)
                    .await
                    .expect("row");
            }
        }
    }

    /// The stored row's state, reason and hold, by id alone (timestamps
    /// come back at stored precision, so rows are not compared whole)
    async fn shape(
        db: &Database,
        id: &str,
    ) -> Option<(ProtectedBlobState, Option<ProtectedBlobDeletedReason>, bool)> {
        let row = match db {
            Database::Reference(reference) => reference
                .protected_channel_blobs
                .lock()
                .await
                .get(id)
                .cloned(),
            Database::MongoDb(mongo) => mongo
                .col::<ProtectedChannelBlob>("protected_channel_blobs")
                .find_one(doc! { "_id": id })
                .await
                .expect("row"),
        };
        row.map(|row| (row.state, row.deleted_reason, row.held))
    }

    fn shape_of(
        row: &ProtectedChannelBlob,
    ) -> Option<(ProtectedBlobState, Option<ProtectedBlobDeletedReason>, bool)> {
        Some((row.state.clone(), row.deleted_reason.clone(), row.held))
    }

    /// `Deleted { Aborted }`, unheld
    fn aborted_shape() -> Option<(ProtectedBlobState, Option<ProtectedBlobDeletedReason>, bool)> {
        Some((
            ProtectedBlobState::Deleted,
            Some(ProtectedBlobDeletedReason::Aborted),
            false,
        ))
    }

    async fn session_row(db: &Database, id: &str) -> Option<UploadSession> {
        found(db.fetch_upload_session(id).await).expect("session read")
    }

    async fn blob_row(db: &Database, id: &str) -> Option<E2EEBlob> {
        found(db.fetch_e2ee_blob(id).await).expect("blob read")
    }

    // -----------------------------------------------------------------
    // The object store in memory
    // -----------------------------------------------------------------

    /// One in-progress multipart upload
    struct Upload {
        key: String,
        upload_id: String,
        initiated_unix: Option<i64>,
    }

    /// A complete that mints the DM blob while its session is reaped
    enum Race {
        /// The row lands as the reaper asks whether the object exists
        OnExists(E2EEBlob),
        /// The row lands as the reaper's delete goes out
        OnDelete(E2EEBlob),
    }

    struct Fake<'a> {
        db: &'a Database,
        /// How far the clock is ahead
        ahead: Cell<Duration>,
        objects: RefCell<BTreeSet<String>>,
        uploads: RefCell<Vec<Upload>>,
        /// Every store call, in order, as `<call>:<key>`
        calls: RefCell<Vec<String>>,
        /// Calls that fail, as `<call>:<key>`; `session:<key>` and
        /// `row:<blob id>` fail those database reads
        bad: RefCell<HashSet<String>>,
        race: RefCell<Option<Race>>,
    }

    impl<'a> Fake<'a> {
        fn new(db: &'a Database) -> Fake<'a> {
            Fake {
                db,
                ahead: Cell::new(Duration::ZERO),
                objects: Default::default(),
                uploads: Default::default(),
                calls: Default::default(),
                bad: Default::default(),
                race: Default::default(),
            }
        }

        fn object(&self, key: &str) {
            self.objects.borrow_mut().insert(key.to_string());
        }

        fn has_object(&self, key: &str) -> bool {
            self.objects.borrow().contains(key)
        }

        /// An upload at `key`, initiated `age` ago
        fn upload(&self, key: &str, upload_id: &str, age: Option<Duration>) {
            self.uploads.borrow_mut().push(Upload {
                key: key.to_string(),
                upload_id: upload_id.to_string(),
                initiated_unix: age.map(|age| unix_seconds(ago(age))),
            });
        }

        fn has_upload(&self, upload_id: &str) -> bool {
            self.uploads
                .borrow()
                .iter()
                .any(|upload| upload.upload_id == upload_id)
        }

        fn fail(&self, call: impl Into<String>) {
            self.bad.borrow_mut().insert(call.into());
        }

        fn heal(&self) {
            self.bad.borrow_mut().clear();
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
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

        /// Mint the racing row if `on` is the call it waits for
        async fn race(&self, on_delete: bool) {
            let race = self.race.borrow_mut().take();
            match race {
                Some(Race::OnDelete(blob)) if on_delete => {
                    self.db.insert_e2ee_blob(&blob).await.expect("mint")
                }
                Some(Race::OnExists(blob)) if !on_delete => {
                    self.db.insert_e2ee_blob(&blob).await.expect("mint")
                }
                other => *self.race.borrow_mut() = other,
            }
        }

        async fn sweep(&self) -> MultipartCounts {
            sweep_multipart(self, BUCKET, &MULTIPART_SWEEP_PREFIXES).await
        }
    }

    impl Backend for Fake<'_> {
        fn db(&self) -> &Database {
            self.db
        }

        fn now(&self) -> Timestamp {
            ahead(self.ahead.get())
        }

        /// A true prefix listing, as R2 and S3 answer
        async fn list(&self, bucket_id: &str, prefix: &str) -> Result<Vec<S3MultipartUpload>> {
            assert_eq!(bucket_id, BUCKET);
            self.record("list", prefix)?;
            Ok(self
                .uploads
                .borrow()
                .iter()
                .filter(|upload| upload.key.starts_with(prefix))
                .map(|upload| S3MultipartUpload {
                    key: upload.key.clone(),
                    upload_id: upload.upload_id.clone(),
                    initiated_unix: upload.initiated_unix,
                })
                .collect())
        }

        async fn abort(&self, bucket_id: &str, path: &str, upload_id: &str) -> Result<()> {
            assert_eq!(bucket_id, BUCKET);
            self.record("abort", &format!("{path}#{upload_id}"))?;
            self.uploads
                .borrow_mut()
                .retain(|upload| !(upload.key == path && upload.upload_id == upload_id));
            Ok(())
        }

        async fn delete(&self, bucket_id: &str, path: &str) -> Result<()> {
            assert_eq!(bucket_id, BUCKET);
            self.record("delete", path)?;
            self.race(true).await;
            self.objects.borrow_mut().remove(path);
            Ok(())
        }

        async fn exists(&self, bucket_id: &str, path: &str) -> Result<bool> {
            assert_eq!(bucket_id, BUCKET);
            self.record("exists", path)?;
            self.race(false).await;
            Ok(self.has_object(path))
        }

        async fn session_by_path(&self, path: &str) -> Result<Option<UploadSession>> {
            if self.bad.borrow().contains(&format!("session:{path}")) {
                return Err(create_error!(InternalError));
            }
            self.db.fetch_upload_session_by_path(path).await
        }

        async fn protected_row(
            &self,
            channel_id: &str,
            blob_id: &str,
        ) -> Result<Option<ProtectedChannelBlob>> {
            if self.bad.borrow().contains(&format!("row:{blob_id}")) {
                return Err(create_error!(InternalError));
            }
            found(
                self.db
                    .fetch_protected_blob_majority(channel_id, blob_id)
                    .await,
            )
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

    /// What a MinIO test stored. Removed when the test ends, panics
    /// included; deleting or aborting what is gone already is a success.
    #[derive(Default)]
    struct Scratch {
        objects: RefCell<Vec<String>>,
        uploads: RefCell<Vec<(String, String)>>,
    }

    impl Scratch {
        async fn object(&self, key: &str) {
            self.objects.borrow_mut().push(key.to_string());
            let data = vec![7u8; 1_024];
            upload_raw_stream_to_s3(
                BUCKET,
                key,
                futures::stream::iter([Ok::<_, revolt_result::Error>(data)]),
                1_024,
                1_024,
            )
            .await
            .expect("store the object");
        }

        async fn upload(&self, key: &str) -> String {
            let upload_id = create_multipart_in_s3(BUCKET, key)
                .await
                .expect("open an upload");
            self.uploads
                .borrow_mut()
                .push((key.to_string(), upload_id.clone()));
            upload_id
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let objects = std::mem::take(self.objects.get_mut());
            let uploads = std::mem::take(self.uploads.get_mut());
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
                        for key in objects {
                            let _ = delete_from_s3(BUCKET, &key).await;
                        }
                        for (key, upload_id) in uploads {
                            let _ = abort_multipart_in_s3(BUCKET, &key, &upload_id).await;
                        }
                    })
                    .await;
                });
            })
            .join();
        }
    }

    /// The uploads in progress at exactly `key` (MinIO lists exact keys)
    async fn upload_ids(key: &str) -> BTreeSet<String> {
        list_multipart_uploads_in_s3(BUCKET, key)
            .await
            .expect("list by exact key")
            .into_iter()
            .map(|upload| upload.upload_id)
            .collect()
    }

    /// The real store and the database, with the clock set ahead
    struct Later<'a> {
        db: &'a Database,
        by: Duration,
    }

    impl Backend for Later<'_> {
        fn db(&self) -> &Database {
            self.db
        }

        fn now(&self) -> Timestamp {
            ahead(self.by)
        }
    }

    // -----------------------------------------------------------------
    // The plaintext kind
    // -----------------------------------------------------------------

    fn expired_attachment(state: UploadSessionState, s3_upload_id: String) -> UploadSession {
        let mut session = UploadSession::new(
            new_id(),
            "attachments".into(),
            "swept.bin".into(),
            "application/octet-stream".into(),
            64 * 1024 * 1024,
            32 * 1024 * 1024,
            BUCKET.into(),
            s3_upload_id,
            "bm9uY2U3Nzc=".into(),
        );
        session.state = state;
        session.expires_at = Timestamp::UNIX_EPOCH;
        session
    }

    /// MinIO. The plaintext kind as before slice 2: a pending upload is
    /// aborted, an assembled object no hash row owns is deleted, a
    /// completed session loses only its row
    #[tokio::test]
    async fn sweep_aborts_pending_and_deletes_orphaned_completing_objects() {
        dev_store().await;
        let (db, _guard) = test_db().await;
        let live = Live { db: &db };
        let scratch = Scratch::default();
        let now = Timestamp::now_utc();

        let key = format!("chunked/{}", new_id());
        let upload_id = scratch.upload(&key).await;
        let mut pending = expired_attachment(UploadSessionState::Pending, upload_id);
        pending.path = key.clone();
        db.insert_upload_session(&pending).await.unwrap();

        assert_eq!(
            reap(&live, &pending, now, GRACE).await.unwrap(),
            Reaped::Removed
        );
        assert!(session_row(&db, &pending.id).await.is_none());
        // `chunked/` cannot be listed (the listing takes `e2ee_` only); a
        // part sent to an aborted upload is refused
        let refused = upload_part_to_s3(BUCKET, &key, &pending.s3_upload_id, 1, vec![1u8; 8]).await;
        assert!(refused.is_err(), "the pending upload was not aborted");

        // A completing session whose assembled object was never registered:
        // the object is invisible to every pruner, so the sweep deletes it.
        // It is at the session's own path, the only one the reaper deletes.
        let mut orphan = expired_attachment(UploadSessionState::Completing, String::new());
        let key = orphan.path.clone();
        assert_eq!(key, format!("chunked/{}", orphan.id));
        let upload_id = scratch.upload(&key).await;
        orphan.s3_upload_id = upload_id.clone();
        scratch.objects.borrow_mut().push(key.clone());
        let etag = upload_part_to_s3(BUCKET, &key, &upload_id, 1, vec![7u8; 5 * 1024 * 1024])
            .await
            .unwrap();
        complete_multipart_in_s3(BUCKET, &key, &upload_id, &[(1, etag)])
            .await
            .unwrap();
        assert!(object_exists_in_s3(BUCKET, &key).await.unwrap());

        orphan.composite_hash = Some("no-such-hash-row".into());
        db.insert_upload_session(&orphan).await.unwrap();

        assert_eq!(
            reap(&live, &orphan, now, GRACE).await.unwrap(),
            Reaped::Removed
        );
        assert!(session_row(&db, &orphan.id).await.is_none());
        assert!(
            !object_exists_in_s3(BUCKET, &key).await.unwrap(),
            "orphaned assembled object must be deleted by the sweep"
        );

        // Completed rows are metadata-only deletions
        let done = expired_attachment(UploadSessionState::Completed, "gone".into());
        db.insert_upload_session(&done).await.unwrap();
        assert_eq!(
            reap(&live, &done, now, GRACE).await.unwrap(),
            Reaped::Removed
        );
        assert!(session_row(&db, &done.id).await.is_none());
    }

    // -----------------------------------------------------------------
    // The `Completing` probes
    // -----------------------------------------------------------------

    /// MinIO. A DM session whose blob row is stored at its path owns the
    /// object: the reaper drops the session and nothing else
    #[tokio::test]
    async fn e2ee_completing_owned_by_blob_keeps_object() {
        dev_store().await;
        let (db, _guard) = test_db().await;
        let scratch = Scratch::default();

        let session = dm_session(UploadSessionState::Completing, ago(Duration::hours(2)));
        scratch.object(&session.path).await;
        db.insert_upload_session(&session).await.unwrap();
        db.insert_e2ee_blob(&minted(&session)).await.unwrap();

        let reaped = reap(&Live { db: &db }, &session, Timestamp::now_utc(), GRACE).await;
        assert_eq!(reaped.unwrap(), Reaped::Removed);

        assert!(session_row(&db, &session.id).await.is_none());
        assert!(object_exists_in_s3(BUCKET, &session.path).await.unwrap());
        assert_eq!(
            blob_row(&db, &session.id)
                .await
                .map(|blob| blob.object_path()),
            Some(session.path.clone())
        );
    }

    /// MinIO. A DM session with no blob row, or one stored elsewhere, owns
    /// nothing: its assembled object is deleted and its upload aborted
    #[tokio::test]
    async fn e2ee_completing_unowned_deletes_object() {
        dev_store().await;
        let (db, _guard) = test_db().await;
        let scratch = Scratch::default();
        let live = Live { db: &db };

        for elsewhere in [false, true] {
            let mut session = dm_session(UploadSessionState::Completing, ago(Duration::hours(2)));
            session.s3_upload_id = scratch.upload(&session.path).await;
            scratch.object(&session.path).await;
            db.insert_upload_session(&session).await.unwrap();
            if elsewhere {
                // The row of this id, at another key: not this object's
                let blob = E2EEBlob {
                    path: Some(format!("{E2EE_CHUNKED_PREFIX}{}", new_id())),
                    ..minted(&session)
                };
                db.insert_e2ee_blob(&blob).await.unwrap();
            }
            assert_eq!(upload_ids(&session.path).await.len(), 1);

            let reaped = reap(&live, &session, Timestamp::now_utc(), GRACE).await;
            assert_eq!(reaped.unwrap(), Reaped::Removed, "{elsewhere}");

            assert!(session_row(&db, &session.id).await.is_none());
            assert!(
                !object_exists_in_s3(BUCKET, &session.path).await.unwrap(),
                "elsewhere={elsewhere}: the unowned object stays"
            );
            assert!(upload_ids(&session.path).await.is_empty(), "{elsewhere}");
            // A row stored elsewhere is not touched
            assert_eq!(blob_row(&db, &session.id).await.is_some(), elsewhere);
        }
    }

    /// A protected session whose row is `Uploaded`, `Attached` or held owns
    /// its object: the reaper drops the session and makes no store call.
    /// Unowned, it is aborted and released, and the object still stays.
    #[tokio::test]
    async fn pc_completing_owned_uploaded_attached_or_held() {
        let (db, _guard) = test_db().await;
        let fake = Fake::new(&db);

        let uploaded = ProtectedChannelBlob {
            reserved_until: None,
            ..chunked_row(ProtectedBlobState::Uploaded)
        };
        let attached = ProtectedChannelBlob {
            message_id: Some(new_id()),
            reserved_until: None,
            ..chunked_row(ProtectedBlobState::Attached)
        };
        let held = ProtectedChannelBlob {
            held: true,
            ..chunked_row(ProtectedBlobState::Reserved)
        };
        let held_deleted = ProtectedChannelBlob {
            held: true,
            ..chunked_row(ProtectedBlobState::Deleted)
        };
        for row in [&uploaded, &attached, &held, &held_deleted] {
            put_row(&db, row).await;
            fake.object(&row.path);
            let session = pc_session(row, UploadSessionState::Completing, ago(Duration::hours(2)));
            db.insert_upload_session(&session).await.unwrap();

            let reaped = reap(&fake, &session, Timestamp::now_utc(), GRACE).await;
            assert_eq!(reaped.unwrap(), Reaped::Removed, "{:?}", row.state);
            assert!(session_row(&db, &session.id).await.is_none());
            assert_eq!(shape(&db, &row.id).await, shape_of(row));
            assert!(fake.has_object(&row.path));
        }
        assert!(fake.calls().is_empty(), "{:?}", fake.calls());

        let reserved = reserved_row(&db).await;
        fake.object(&reserved.path);
        let session = pc_session(
            &reserved,
            UploadSessionState::Completing,
            ago(Duration::hours(2)),
        );
        db.insert_upload_session(&session).await.unwrap();
        let reaped = reap(&fake, &session, Timestamp::now_utc(), GRACE).await;
        assert_eq!(reaped.unwrap(), Reaped::Removed);
        assert_eq!(
            fake.calls(),
            vec![format!("abort:{}#{}", session.path, session.s3_upload_id)]
        );
        assert_eq!(shape(&db, &reserved.id).await, aborted_shape());
        assert!(fake.has_object(&reserved.path));
    }

    /// Wave-3 audit item 2: the reaper deletes an object only at the path
    /// the session's kind and id give. A corrupt DM row whose stored path
    /// names a channel file under `e2ee_pc/`, and a plaintext row that names
    /// another session's key, leave those objects; their uploads are still
    /// aborted and the rows go. The control, an unowned object at its own
    /// session's path, is deleted.
    #[tokio::test]
    async fn reaper_keeps_object_when_path_not_its_own() {
        let (db, _guard) = test_db().await;
        let fake = Fake::new(&db);
        let channel_file = ProtectedChannelBlob::object_path(&new_id(), &new_id());
        let other_key = format!("chunked/{}", new_id());

        let mut dm = dm_session(UploadSessionState::Completing, ago(Duration::hours(2)));
        dm.path = channel_file.clone();
        let mut plaintext =
            expired_attachment(UploadSessionState::Completing, "mpu-plain".to_string());
        plaintext.path = other_key.clone();
        let own = dm_session(UploadSessionState::Completing, ago(Duration::hours(2)));

        for (session, object) in [
            (&dm, &channel_file),
            (&plaintext, &other_key),
            (&own, &own.path),
        ] {
            fake.object(object);
            db.insert_upload_session(session).await.unwrap();
            let label = session.kind.as_variant_str();
            let reaped = reap(&fake, session, Timestamp::now_utc(), GRACE).await;
            assert_eq!(reaped.unwrap(), Reaped::Removed, "{label}");
            assert!(session_row(&db, &session.id).await.is_none(), "{label}");
            let abort = format!("{}#{}", session.path, session.s3_upload_id);
            assert!(fake.calls_of("abort").contains(&abort), "{label}");
        }

        assert!(
            fake.has_object(&channel_file),
            "the reaper deleted an e2ee_pc/ object a corrupt row named"
        );
        assert!(fake.has_object(&other_key));
        // The control: at its own path the same unowned object goes
        assert!(!fake.has_object(&own.path));
        assert_eq!(fake.calls_of("delete"), vec![own.path.clone()]);
    }

    /// MinIO, M5. An unowned protected session is aborted and its row
    /// marked `Aborted`; its assembled `e2ee_pc/` object is never deleted
    /// by the reaper, and its bytes go back to the pool
    #[tokio::test]
    async fn m5_pc_unowned_marked_aborted_object_kept() {
        dev_store().await;
        let (db, _guard) = test_db().await;
        let scratch = Scratch::default();

        let row = reserved_row(&db).await;
        scratch.object(&row.path).await;
        let mut session = pc_session(
            &row,
            UploadSessionState::Completing,
            ago(Duration::hours(2)),
        );
        session.s3_upload_id = scratch.upload(&session.path).await;
        db.insert_upload_session(&session).await.unwrap();
        let storage = db.fetch_protected_storage(&row.channel_id).await.unwrap();
        assert_eq!(storage.reserved, row.size);

        let now = Timestamp::now_utc();
        let reaped = reap(&Live { db: &db }, &session, now, GRACE).await;
        assert_eq!(reaped.unwrap(), Reaped::Removed);

        assert!(
            object_exists_in_s3(BUCKET, &row.path).await.unwrap(),
            "M5: the reaper deleted an e2ee_pc/ object"
        );
        assert_eq!(shape(&db, &row.id).await, aborted_shape());
        assert!(upload_ids(&session.path).await.is_empty());
        assert!(session_row(&db, &session.id).await.is_none());
        let storage = db.fetch_protected_storage(&row.channel_id).await.unwrap();
        assert_eq!(storage.reserved, 0);
        assert_eq!(
            db.fetch_protected_upload_released_bytes(&row.channel_id, USER, release_day(&now))
                .await
                .unwrap(),
            row.size
        );
    }

    // -----------------------------------------------------------------
    // Expiry
    // -----------------------------------------------------------------

    /// An expired pending protected session: its upload is aborted first,
    /// then its reservation released and charged, then its row deleted. A
    /// failed abort keeps the reservation and the session.
    #[tokio::test]
    async fn pc_pending_expired_releases_reservation() {
        let (db, _guard) = test_db().await;
        let fake = Fake::new(&db);
        let row = reserved_row(&db).await;
        let session = pc_session(&row, UploadSessionState::Pending, ago(Duration::minutes(1)));
        fake.upload(
            &session.path,
            &session.s3_upload_id,
            Some(Duration::hours(49)),
        );
        db.insert_upload_session(&session).await.unwrap();

        // S3 first: a failed abort releases nothing
        fake.fail(format!("abort:{}#{}", session.path, session.s3_upload_id));
        let counts = reap_sessions(&fake, GRACE).await.unwrap();
        assert_eq!((counts.removed, counts.failed), (0, 1));
        assert_eq!(shape(&db, &row.id).await, shape_of(&row));
        assert!(session_row(&db, &session.id).await.is_some());

        fake.heal();
        let counts = reap_sessions(&fake, GRACE).await.unwrap();
        assert_eq!((counts.removed, counts.failed), (1, 0));
        assert!(!fake.has_upload(&session.s3_upload_id));
        assert_eq!(shape(&db, &row.id).await, aborted_shape());
        let storage = db.fetch_protected_storage(&row.channel_id).await.unwrap();
        assert_eq!(storage.reserved, 0);
        let day = release_day(&fake.now());
        assert_eq!(
            db.fetch_protected_upload_released_bytes(&row.channel_id, USER, day)
                .await
                .unwrap(),
            row.size
        );
        assert!(session_row(&db, &session.id).await.is_none());
        // Never the object
        assert!(fake.calls_of("delete").is_empty());
    }

    /// M4: an E2EE session in `Completing` of either kind is left alone
    /// until its expiry plus the grace, then taken
    #[tokio::test]
    async fn completing_skipped_until_expires_plus_grace() {
        let (db, _guard) = test_db().await;
        let fake = Fake::new(&db);

        let dm = dm_session(UploadSessionState::Completing, ago(Duration::minutes(10)));
        fake.object(&dm.path);
        let row = reserved_row(&db).await;
        let pc = pc_session(
            &row,
            UploadSessionState::Completing,
            ago(Duration::minutes(10)),
        );
        for session in [&dm, &pc] {
            db.insert_upload_session(session).await.unwrap();
        }

        // 10 and 50 minutes past the expiry
        for by in [Duration::ZERO, Duration::minutes(40)] {
            fake.ahead.set(by);
            let counts = reap_sessions(&fake, GRACE).await.unwrap();
            assert_eq!((counts.waiting, counts.removed), (2, 0), "{by:?}");
            assert!(fake.calls().is_empty(), "{:?}", fake.calls());
            assert!(session_row(&db, &dm.id).await.is_some());
            assert!(session_row(&db, &pc.id).await.is_some());
            assert_eq!(shape(&db, &row.id).await, shape_of(&row));
            assert!(fake.has_object(&dm.path));
        }

        // 65 minutes past it
        fake.ahead.set(Duration::minutes(55));
        let counts = reap_sessions(&fake, GRACE).await.unwrap();
        assert_eq!((counts.waiting, counts.removed), (0, 2));
        assert!(!fake.has_object(&dm.path));
        assert_eq!(shape(&db, &row.id).await, aborted_shape());
    }

    /// MINOR 2: a live protected session in `Completing` whose row was
    /// released (owner, access pass, idle pass) or already swept is taken at
    /// once, inside its grace too: upload aborted, session removed, object
    /// never touched. A row still reserved keeps its session.
    #[tokio::test]
    async fn completing_session_with_deleted_row_reaped_at_once() {
        let (db, _guard) = test_db().await;
        let fake = Fake::new(&db);
        let later = ahead(Duration::hours(48));

        let released = chunked_row(ProtectedBlobState::Deleted);
        put_row(&db, &released).await;
        let swept = chunked_row(ProtectedBlobState::Deleted);
        let reserved = reserved_row(&db).await;
        let in_grace_row = chunked_row(ProtectedBlobState::Deleted);
        put_row(&db, &in_grace_row).await;

        let mut sessions = Vec::new();
        for (row, expires_at) in [
            (&released, later),
            (&swept, later),
            (&reserved, later),
            (&in_grace_row, ago(Duration::minutes(5))),
        ] {
            let session = pc_session(row, UploadSessionState::Completing, expires_at);
            fake.object(&row.path);
            fake.upload(
                &session.path,
                &session.s3_upload_id,
                Some(Duration::hours(3)),
            );
            db.insert_upload_session(&session).await.unwrap();
            sessions.push(session);
        }

        let counts = reap_sessions(&fake, GRACE).await.unwrap();
        assert_eq!((counts.removed, counts.waiting, counts.failed), (3, 0, 0));
        for (index, session) in sessions.iter().enumerate() {
            let live = index == 2;
            assert_eq!(session_row(&db, &session.id).await.is_some(), live);
            assert_eq!(fake.has_upload(&session.s3_upload_id), live);
        }
        assert_eq!(shape(&db, &reserved.id).await, shape_of(&reserved));
        // M5: no object deleted
        assert!(fake.calls_of("delete").is_empty());
        for row in [&released, &swept, &reserved, &in_grace_row] {
            assert!(fake.has_object(&row.path));
        }
    }

    /// MINOR 4: a live pending protected session whose row is gone has its
    /// upload aborted at once, not at its expiry. The session is flipped
    /// `Aborted` and kept until it expires; nothing else live is touched,
    /// and a failed read of the row aborts nothing. Slice 3 (contract 2.11):
    /// a live session that is `Aborted` already is not listed any more, so
    /// its upload goes at its expiry and no pass visits it twice.
    #[tokio::test]
    async fn released_reservation_multipart_aborted_without_waiting_for_expiry() {
        let (db, _guard) = test_db().await;
        let fake = Fake::new(&db);
        let later = ahead(Duration::hours(40));

        let deleted = chunked_row(ProtectedBlobState::Deleted);
        put_row(&db, &deleted).await;
        let swept = chunked_row(ProtectedBlobState::Deleted);
        let reserved = reserved_row(&db).await;

        let pending = pc_session(&deleted, UploadSessionState::Pending, later);
        let aborted = pc_session(&swept, UploadSessionState::Aborted, later);
        let live = pc_session(&reserved, UploadSessionState::Pending, later);
        let dm = dm_session(UploadSessionState::Pending, later);
        let mut plain = expired_attachment(UploadSessionState::Pending, "plain".into());
        plain.expires_at = later;
        for session in [&pending, &aborted, &live, &dm, &plain] {
            fake.upload(
                &session.path,
                &session.s3_upload_id,
                Some(Duration::hours(3)),
            );
            db.insert_upload_session(session).await.unwrap();
        }

        let counts = reap_sessions(&fake, GRACE).await.unwrap();
        assert_eq!((counts.released, counts.removed, counts.failed), (1, 0, 0));
        assert!(!fake.has_upload(&pending.s3_upload_id));
        // Not listed while live: its upload waits for its expiry
        assert!(fake.has_upload(&aborted.s3_upload_id));
        for session in [&pending, &aborted] {
            let kept = session_row(&db, &session.id).await.expect("kept");
            assert_eq!(kept.state, UploadSessionState::Aborted);
        }
        for session in [&live, &dm, &plain] {
            assert!(fake.has_upload(&session.s3_upload_id));
            assert_eq!(
                session_row(&db, &session.id).await.map(|row| row.state),
                Some(UploadSessionState::Pending)
            );
        }

        let unread_row = chunked_row(ProtectedBlobState::Deleted);
        put_row(&db, &unread_row).await;
        let unread = pc_session(&unread_row, UploadSessionState::Pending, later);
        fake.upload(&unread.path, &unread.s3_upload_id, Some(Duration::hours(3)));
        db.insert_upload_session(&unread).await.unwrap();
        fake.fail(format!("row:{}", unread_row.id));
        let counts = reap_sessions(&fake, GRACE).await.unwrap();
        // `pending` is `Aborted` now: not visited a second time
        assert_eq!((counts.released, counts.failed), (0, 1));
        assert!(fake.has_upload(&unread.s3_upload_id));

        // At expiry every row goes, with nothing left to release but the
        // live reservation
        fake.heal();
        fake.ahead.set(Duration::hours(41));
        let counts = reap_sessions(&fake, GRACE).await.unwrap();
        assert_eq!((counts.removed, counts.failed), (6, 0));
        for session in [&pending, &aborted, &live, &dm, &plain, &unread] {
            assert!(session_row(&db, &session.id).await.is_none());
            assert!(!fake.has_upload(&session.s3_upload_id));
        }
        assert_eq!(shape(&db, &reserved.id).await, aborted_shape());
        assert!(fake.calls_of("delete").is_empty());
    }

    /// Slice 3: the listing leaves out every live plaintext and DM session,
    /// whatever its state. The expired ones of both kinds are still taken
    /// (an expired pending DM session counts toward its uploader's budget
    /// until its row goes), and the live ones once their expiry has passed.
    #[tokio::test]
    async fn reaper_skips_live_attachment_and_dm_sessions() {
        let (db, _guard) = test_db().await;
        let fake = Fake::new(&db);
        let later = ahead(Duration::hours(40));

        let mut live = Vec::new();
        for state in [
            UploadSessionState::Pending,
            UploadSessionState::Completing,
            UploadSessionState::Completed,
            UploadSessionState::Aborted,
        ] {
            let mut plain = expired_attachment(state.clone(), format!("mpu-{}", new_id()));
            plain.expires_at = later;
            live.push(plain);
            live.push(dm_session(state, later));
        }
        let expired = [
            expired_attachment(UploadSessionState::Pending, "mpu-expired-plain".to_string()),
            dm_session(UploadSessionState::Pending, ago(Duration::minutes(1))),
        ];
        for session in live.iter().chain(&expired) {
            fake.upload(
                &session.path,
                &session.s3_upload_id,
                Some(Duration::hours(3)),
            );
            db.insert_upload_session(session).await.unwrap();
        }

        let counts = reap_sessions(&fake, GRACE).await.unwrap();
        assert_eq!(
            counts.listed, 2,
            "a live plaintext or DM session was listed"
        );
        assert_eq!(
            (
                counts.removed,
                counts.released,
                counts.waiting,
                counts.failed
            ),
            (2, 0, 0, 0)
        );
        for session in &expired {
            let label = session.kind.as_variant_str();
            assert!(session_row(&db, &session.id).await.is_none(), "{label}");
            assert!(!fake.has_upload(&session.s3_upload_id), "{label}");
        }
        for session in &live {
            let label = format!("{} {:?}", session.kind.as_variant_str(), session.state);
            assert!(fake.has_upload(&session.s3_upload_id), "{label}");
            assert_eq!(
                session_row(&db, &session.id).await.map(|row| row.state),
                Some(session.state.clone()),
                "{label}"
            );
        }
        // Two aborts, and no other store call
        assert_eq!(fake.calls().len(), 2, "{:?}", fake.calls());
        assert_eq!(fake.calls_of("abort").len(), 2);

        // Past their expiry and the grace, all eight are listed and taken
        fake.ahead.set(Duration::hours(42));
        let counts = reap_sessions(&fake, GRACE).await.unwrap();
        assert_eq!(
            (
                counts.listed,
                counts.removed,
                counts.waiting,
                counts.failed
            ),
            (8, 8, 0, 0)
        );
        for session in &live {
            let label = format!("{} {:?}", session.kind.as_variant_str(), session.state);
            assert!(session_row(&db, &session.id).await.is_none(), "{label}");
            // A completed session has no upload left to abort
            assert_eq!(
                fake.has_upload(&session.s3_upload_id),
                session.state == UploadSessionState::Completed,
                "{label}"
            );
        }
        assert!(fake.calls_of("delete").is_empty());
    }

    /// Slice 3: the listing still carries the live protected sessions that
    /// are `Pending` or `Completing`, so one whose row was released is taken
    /// before its expiry (MINOR 2, MINOR 4) while the live plaintext and DM
    /// sessions beside it are not read. A live `Aborted` one is not listed
    /// (contract 2.11): its upload goes at its expiry.
    #[tokio::test]
    async fn reaper_still_takes_live_protected_with_released_row() {
        let (db, _guard) = test_db().await;
        let fake = Fake::new(&db);
        let later = ahead(Duration::hours(40));

        let mut released_rows = Vec::new();
        for _ in 0..3 {
            let row = chunked_row(ProtectedBlobState::Deleted);
            put_row(&db, &row).await;
            released_rows.push(row);
        }
        let reserved = reserved_row(&db).await;

        let pending = pc_session(&released_rows[0], UploadSessionState::Pending, later);
        let completing = pc_session(&released_rows[1], UploadSessionState::Completing, later);
        let aborted = pc_session(&released_rows[2], UploadSessionState::Aborted, later);
        let kept = pc_session(&reserved, UploadSessionState::Pending, later);
        let dm = dm_session(UploadSessionState::Pending, later);
        let mut plain = expired_attachment(UploadSessionState::Pending, "plain".into());
        plain.expires_at = later;
        for session in [&pending, &completing, &aborted, &kept, &dm, &plain] {
            fake.object(&session.path);
            fake.upload(
                &session.path,
                &session.s3_upload_id,
                Some(Duration::hours(3)),
            );
            db.insert_upload_session(session).await.unwrap();
        }

        let counts = reap_sessions(&fake, GRACE).await.unwrap();
        assert_eq!(
            counts.listed, 3,
            "the live pending and completing protected sessions, and no other"
        );
        assert_eq!(
            (
                counts.released,
                counts.removed,
                counts.waiting,
                counts.failed
            ),
            (1, 1, 0, 0)
        );
        // MINOR 4: aborted now, the session kept `Aborted` until it expires
        assert!(!fake.has_upload(&pending.s3_upload_id));
        assert_eq!(
            session_row(&db, &pending.id).await.map(|row| row.state),
            Some(UploadSessionState::Aborted)
        );
        // MINOR 2: aborted and removed
        assert!(!fake.has_upload(&completing.s3_upload_id));
        assert!(session_row(&db, &completing.id).await.is_none());
        // Not listed: nothing of it is touched
        assert!(fake.has_upload(&aborted.s3_upload_id));
        assert_eq!(
            session_row(&db, &aborted.id).await.map(|row| row.state),
            Some(UploadSessionState::Aborted)
        );
        // A reservation that still stands keeps its session
        for session in [&kept, &dm, &plain] {
            assert!(fake.has_upload(&session.s3_upload_id));
            assert_eq!(
                session_row(&db, &session.id).await.map(|row| row.state),
                Some(UploadSessionState::Pending)
            );
        }
        assert_eq!(shape(&db, &reserved.id).await, shape_of(&reserved));
        for row in &released_rows {
            assert_eq!(shape(&db, &row.id).await, shape_of(row));
        }
        assert_eq!(fake.calls_of("abort").len(), 2);

        // The next pass lists the standing reservation alone
        let counts = reap_sessions(&fake, GRACE).await.unwrap();
        assert_eq!(
            (counts.listed, counts.released, counts.removed),
            (1, 0, 0)
        );
        assert_eq!(fake.calls_of("abort").len(), 2);

        // At expiry the five rows left go, the live `Aborted` one's upload
        // with them
        fake.ahead.set(Duration::hours(41));
        let counts = reap_sessions(&fake, GRACE).await.unwrap();
        assert_eq!(
            (counts.listed, counts.removed, counts.failed),
            (5, 5, 0)
        );
        for session in [&pending, &aborted, &kept, &dm, &plain] {
            assert!(session_row(&db, &session.id).await.is_none());
            assert!(!fake.has_upload(&session.s3_upload_id));
        }
        assert_eq!(shape(&db, &reserved.id).await, aborted_shape());
        // M5: never an object
        assert!(fake.calls_of("delete").is_empty());
        for session in [&pending, &completing, &aborted, &kept, &dm, &plain] {
            assert!(fake.has_object(&session.path));
        }
    }

    /// MINOR 3: a late re-entry that mints the DM blob while the reaper
    /// takes its session never leaves a blob row whose object is gone
    #[tokio::test]
    async fn dm_completing_reentry_race_leaves_no_dangling_row() {
        let (db, _guard) = test_db().await;

        for during_delete in [false, true] {
            let fake = Fake::new(&db);
            let session = dm_session(UploadSessionState::Completing, ago(Duration::hours(2)));
            fake.object(&session.path);
            fake.upload(
                &session.path,
                &session.s3_upload_id,
                Some(Duration::hours(50)),
            );
            db.insert_upload_session(&session).await.unwrap();
            let blob = minted(&session);
            *fake.race.borrow_mut() = Some(if during_delete {
                Race::OnDelete(blob)
            } else {
                Race::OnExists(blob)
            });

            let reaped = reap(&fake, &session, Timestamp::now_utc(), GRACE).await;
            assert_eq!(reaped.unwrap(), Reaped::Removed);
            assert!(fake.race.borrow().is_none(), "the race never ran");

            let row = blob_row(&db, &session.id).await;
            let object = fake.has_object(&session.path);
            assert!(
                row.is_none() || object,
                "during_delete={during_delete}: a blob row outlived its object"
            );
            // Before the delete the re-entry wins and keeps both; during it,
            // the object is gone and so is the row
            assert_eq!(
                (row.is_some(), object),
                (!during_delete, !during_delete),
                "during_delete={during_delete}"
            );
            assert!(session_row(&db, &session.id).await.is_none());
        }

        // A row left without its object by a pass that failed after its
        // delete is dropped by the next one
        let fake = Fake::new(&db);
        let session = dm_session(UploadSessionState::Completing, ago(Duration::hours(2)));
        db.insert_upload_session(&session).await.unwrap();
        db.insert_e2ee_blob(&minted(&session)).await.unwrap();
        let reaped = reap(&fake, &session, Timestamp::now_utc(), GRACE).await;
        assert_eq!(reaped.unwrap(), Reaped::Removed);
        assert!(blob_row(&db, &session.id).await.is_none());
    }

    // -----------------------------------------------------------------
    // The multipart sweep
    // -----------------------------------------------------------------

    /// An old upload under either E2EE prefix that no session owns is
    /// aborted: no session at its key, or one with another upload id
    #[tokio::test]
    async fn multipart_sweep_aborts_sessionless_e2ee_upload() {
        let (db, _guard) = test_db().await;
        let fake = Fake::new(&db);
        let old = Some(Duration::hours(3));

        let dm_orphan = format!("{E2EE_CHUNKED_PREFIX}{}", new_id());
        fake.upload(&dm_orphan, "dm-orphan", old);
        let pc_orphan = ProtectedChannelBlob::object_path(&new_id(), &new_id());
        fake.upload(&pc_orphan, "pc-orphan", old);

        // A session at the key that owns another upload: this one is a
        // leftover, and the session's own is kept
        let session = dm_session(UploadSessionState::Pending, ahead(Duration::hours(40)));
        db.insert_upload_session(&session).await.unwrap();
        fake.upload(&session.path, "leftover", old);
        fake.upload(&session.path, &session.s3_upload_id, old);

        let counts = fake.sweep().await;
        assert_eq!(
            (counts.listed, counts.aborted, counts.kept, counts.failed),
            (4, 3, 1, 0)
        );
        for gone in ["dm-orphan", "pc-orphan", "leftover"] {
            assert!(!fake.has_upload(gone), "{gone}");
        }
        assert!(fake.has_upload(&session.s3_upload_id));
    }

    /// m5: the sweep lists exactly `e2ee_chunked/` and `e2ee_pc/`; an old
    /// sessionless plaintext upload under `chunked/` is never touched
    #[tokio::test]
    async fn multipart_sweep_ignores_plaintext_chunked_prefix() {
        assert_eq!(MULTIPART_SWEEP_PREFIXES, ["e2ee_chunked/", "e2ee_pc/"]);
        assert!(ProtectedChannelBlob::object_path("c", "b").starts_with(PROTECTED_PREFIX));
        let dm = UploadSessionKind::E2ee {
            sender_device_id: DEVICE.to_string(),
            recipients: Vec::new(),
        };
        assert!(UploadSession::path_for(&dm, "x").starts_with(E2EE_CHUNKED_PREFIX));

        let (db, _guard) = test_db().await;
        let fake = Fake::new(&db);
        let plain = format!("chunked/{}", new_id());
        fake.upload(&plain, "plaintext", Some(Duration::days(5)));
        let dm = format!("{E2EE_CHUNKED_PREFIX}{}", new_id());
        fake.upload(&dm, "e2ee", Some(Duration::days(5)));

        let counts = fake.sweep().await;
        assert_eq!(fake.calls_of("list"), vec!["e2ee_chunked/", "e2ee_pc/"]);
        assert_eq!((counts.listed, counts.aborted), (1, 1));
        assert!(fake.has_upload("plaintext"));
        assert!(!fake.has_upload("e2ee"));
    }

    /// A young upload, one its session owns, one with no initiated time and
    /// one whose session cannot be read are all kept; a failed listing of
    /// one prefix does not stop the other
    #[tokio::test]
    async fn multipart_sweep_keeps_young_and_owned() {
        let (db, _guard) = test_db().await;
        let fake = Fake::new(&db);

        let young = format!("{E2EE_CHUNKED_PREFIX}{}", new_id());
        fake.upload(&young, "young", Some(Duration::minutes(90)));
        let session = dm_session(UploadSessionState::Pending, ahead(Duration::hours(40)));
        db.insert_upload_session(&session).await.unwrap();
        fake.upload(
            &session.path,
            &session.s3_upload_id,
            Some(Duration::hours(30)),
        );
        let undated = format!("{E2EE_CHUNKED_PREFIX}{}", new_id());
        fake.upload(&undated, "undated", None);
        let unreadable = format!("{E2EE_CHUNKED_PREFIX}{}", new_id());
        fake.upload(&unreadable, "unreadable", Some(Duration::hours(30)));
        fake.fail(format!("session:{unreadable}"));
        let pc = ProtectedChannelBlob::object_path(&new_id(), &new_id());
        fake.upload(&pc, "pc", Some(Duration::hours(30)));
        fake.fail(format!("list:{PROTECTED_PREFIX}"));

        let counts = fake.sweep().await;
        assert_eq!(
            (counts.listed, counts.aborted, counts.kept, counts.failed),
            (4, 0, 4, 2)
        );
        for kept in [
            "young",
            "undated",
            "unreadable",
            "pc",
            session.s3_upload_id.as_str(),
        ] {
            assert!(fake.has_upload(kept), "{kept}");
        }
        assert!(fake.calls_of("abort").is_empty());
    }

    /// A one-shot `e2ee_pc/` upload has no session while its body is read
    /// (at most 10 minutes): the sweep leaves it, and takes it once it is
    /// past the age
    #[tokio::test]
    async fn multipart_sweep_keeps_inflight_one_shot_pc() {
        let (db, _guard) = test_db().await;
        let fake = Fake::new(&db);
        let key = ProtectedChannelBlob::object_path(&new_id(), &new_id());
        fake.upload(&key, "one-shot", Some(Duration::minutes(10)));

        let counts = fake.sweep().await;
        assert_eq!((counts.listed, counts.aborted), (1, 0));
        assert!(fake.has_upload("one-shot"));

        fake.ahead.set(Duration::minutes(111));
        assert_eq!(fake.sweep().await.aborted, 1);
        assert!(!fake.has_upload("one-shot"));
    }

    /// m5: the age is a fixed two hours, read from the store's initiated
    /// time: kept under it, aborted past it, whatever the session TTL or
    /// the grace
    #[tokio::test]
    async fn m5_multipart_sweep_age_fixed_two_hours() {
        assert_eq!(MULTIPART_SWEEP_MIN_AGE, StdDuration::from_secs(7_200));

        let (db, _guard) = test_db().await;
        let fake = Fake::new(&db);
        // A minute of slack each side of the line, for the clock
        for (age, aborted) in [
            (Duration::minutes(61), false),
            (Duration::minutes(119), false),
            (Duration::minutes(121), true),
            (Duration::hours(47), true),
        ] {
            let key = format!("{E2EE_CHUNKED_PREFIX}{}", new_id());
            let upload_id = format!("{age:?}");
            fake.upload(&key, &upload_id, Some(age));
            fake.sweep().await;
            assert_eq!(!fake.has_upload(&upload_id), aborted, "{age:?}");
        }
    }

    /// MinIO: the sweep against the real store, by exact key (the dev MinIO
    /// lists exact keys only; prefix listing is R2's). Young uploads stay;
    /// two hours on, the sessionless one is aborted and the owned one kept.
    #[tokio::test]
    async fn multipart_sweep_minio_wiring_by_exact_key() {
        dev_store().await;
        let (db, _guard) = test_db().await;
        let scratch = Scratch::default();

        let orphan = format!("{E2EE_CHUNKED_PREFIX}{}", new_id());
        let orphan_id = scratch.upload(&orphan).await;
        let mut session = dm_session(UploadSessionState::Pending, ahead(Duration::hours(40)));
        session.s3_upload_id = scratch.upload(&session.path).await;
        db.insert_upload_session(&session).await.unwrap();
        let keys = [orphan.as_str(), session.path.as_str()];

        let young = Later {
            db: &db,
            by: Duration::ZERO,
        };
        let counts = sweep_multipart(&young, BUCKET, &keys).await;
        assert_eq!((counts.listed, counts.aborted, counts.failed), (2, 0, 0));
        assert_eq!(upload_ids(&orphan).await, BTreeSet::from([orphan_id]));

        let later = Later {
            db: &db,
            by: Duration::minutes(125),
        };
        let counts = sweep_multipart(&later, BUCKET, &keys).await;
        assert_eq!((counts.listed, counts.aborted, counts.failed), (2, 1, 0));
        assert!(upload_ids(&orphan).await.is_empty());
        assert_eq!(
            upload_ids(&session.path).await,
            BTreeSet::from([session.s3_upload_id.clone()])
        );
    }

    // -----------------------------------------------------------------
    // The chunked bucket (slice 3b)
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

    fn dm_key() -> String {
        format!("{E2EE_CHUNKED_PREFIX}{}", new_id())
    }

    fn pc_key() -> String {
        ProtectedChannelBlob::object_path(&new_id(), &new_id())
    }

    /// The in-progress multipart uploads of several buckets, in memory, at
    /// a fixed time. The multipart sweep makes no other store call.
    struct Buckets<'a> {
        db: &'a Database,
        now: Timestamp,
        /// Bucket and upload
        uploads: RefCell<Vec<(String, Upload)>>,
        /// Every store call, in order, as `<call>:<bucket>:<key>`
        calls: RefCell<Vec<String>>,
        /// Calls that fail, in that form
        bad: RefCell<HashSet<String>>,
    }

    impl<'a> Buckets<'a> {
        fn new(db: &'a Database, now: Timestamp) -> Buckets<'a> {
            Buckets {
                db,
                now,
                uploads: Default::default(),
                calls: Default::default(),
                bad: Default::default(),
            }
        }

        /// An upload at `key` of `bucket`, initiated `age` before `now`
        fn upload(&self, bucket: &str, key: &str, upload_id: &str, age: Duration) {
            let initiated = self.now.checked_sub(age).expect("timestamp");
            self.uploads.borrow_mut().push((
                bucket.to_string(),
                Upload {
                    key: key.to_string(),
                    upload_id: upload_id.to_string(),
                    initiated_unix: Some(unix_seconds(initiated)),
                },
            ));
        }

        fn has_upload(&self, bucket: &str, upload_id: &str) -> bool {
            self.uploads
                .borrow()
                .iter()
                .any(|(of, upload)| of == bucket && upload.upload_id == upload_id)
        }

        fn fail(&self, call: impl Into<String>) {
            self.bad.borrow_mut().insert(call.into());
        }

        fn heal(&self) {
            self.bad.borrow_mut().clear();
        }

        fn forget_calls(&self) {
            self.calls.borrow_mut().clear();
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

        /// The sweep as the task runs it, over the buckets `block` gives
        async fn sweep(&self, block: &E2eeAttachmentFeatures) -> MultipartCounts {
            let files = files_config();
            let buckets = configured_sweep_buckets(&files, block);
            sweep_multipart_buckets(self, &buckets, &MULTIPART_SWEEP_PREFIXES).await
        }
    }

    impl Backend for Buckets<'_> {
        fn db(&self) -> &Database {
            self.db
        }

        fn now(&self) -> Timestamp {
            self.now
        }

        /// A true prefix listing of one bucket
        async fn list(&self, bucket_id: &str, prefix: &str) -> Result<Vec<S3MultipartUpload>> {
            self.record("list", bucket_id, prefix)?;
            Ok(self
                .uploads
                .borrow()
                .iter()
                .filter(|(of, upload)| of == bucket_id && upload.key.starts_with(prefix))
                .map(|(_, upload)| S3MultipartUpload {
                    key: upload.key.clone(),
                    upload_id: upload.upload_id.clone(),
                    initiated_unix: upload.initiated_unix,
                })
                .collect())
        }

        async fn abort(&self, bucket_id: &str, path: &str, upload_id: &str) -> Result<()> {
            self.record("abort", bucket_id, &format!("{path}#{upload_id}"))?;
            self.uploads.borrow_mut().retain(|(of, upload)| {
                !(of == bucket_id && upload.key == path && upload.upload_id == upload_id)
            });
            Ok(())
        }

        async fn delete(&self, bucket_id: &str, path: &str) -> Result<()> {
            panic!("the multipart sweep deleted {path} of {bucket_id}");
        }

        async fn exists(&self, bucket_id: &str, path: &str) -> Result<bool> {
            panic!("the multipart sweep read {path} of {bucket_id}");
        }
    }

    fn tally(counts: &MultipartCounts) -> (u64, u64, u64, u64) {
        (counts.listed, counts.aborted, counts.kept, counts.failed)
    }

    /// Gate 13 (3b contract 2.11): the sweep lists both E2EE prefixes in
    /// the default bucket and in the chunked bucket, and aborts an upload in
    /// the bucket it was listed in. The bucket comes from the block with the
    /// switches at `direct` and no signing credentials. A bucket that cannot
    /// be listed is counted and the other one is still swept. With the key
    /// removed the chunked bucket is not listed any more.
    #[tokio::test]
    async fn multipart_sweep_covers_both_buckets() {
        let (db, _guard) = test_db().await;
        let fake = Buckets::new(&db, Timestamp::now_utc());
        let block = direct_block(CHUNKED_BUCKET);
        let old = Duration::hours(3);

        // Nobody's, under each prefix of each bucket
        fake.upload(BUCKET, &dm_key(), "dm-default", old);
        fake.upload(BUCKET, &pc_key(), "pc-default", old);
        fake.upload(CHUNKED_BUCKET, &dm_key(), "dm-chunked", old);
        fake.upload(CHUNKED_BUCKET, &pc_key(), "pc-chunked", old);
        // A session of the chunked bucket owns its upload there. One at the
        // same key of the default bucket, under another id, is nobody's.
        let mut session = dm_session(UploadSessionState::Pending, ahead(Duration::hours(40)));
        session.bucket_id = CHUNKED_BUCKET.to_string();
        db.insert_upload_session(&session).await.unwrap();
        fake.upload(CHUNKED_BUCKET, &session.path, &session.s3_upload_id, old);
        fake.upload(BUCKET, &session.path, "leftover", old);
        fake.upload(CHUNKED_BUCKET, &dm_key(), "young", Duration::minutes(90));
        // Plaintext: never listed, in the chunked bucket either
        let plain = format!("chunked/{}", new_id());
        fake.upload(CHUNKED_BUCKET, &plain, "plaintext", Duration::days(5));

        let counts = fake.sweep(&block).await;
        assert_eq!(
            fake.calls_of("list"),
            vec![
                format!("{BUCKET}:e2ee_chunked/"),
                format!("{BUCKET}:e2ee_pc/"),
                format!("{CHUNKED_BUCKET}:e2ee_chunked/"),
                format!("{CHUNKED_BUCKET}:e2ee_pc/"),
            ]
        );
        assert_eq!(tally(&counts), (7, 5, 2, 0));
        for (bucket, gone) in [
            (BUCKET, "dm-default"),
            (BUCKET, "pc-default"),
            (BUCKET, "leftover"),
            (CHUNKED_BUCKET, "dm-chunked"),
            (CHUNKED_BUCKET, "pc-chunked"),
        ] {
            assert!(!fake.has_upload(bucket, gone), "{bucket} {gone}");
        }
        for kept in [session.s3_upload_id.as_str(), "young", "plaintext"] {
            assert!(fake.has_upload(CHUNKED_BUCKET, kept), "{kept}");
        }
        // Each abort went to the bucket its upload was listed in
        let aborts = fake.calls_of("abort");
        let aborts_in = |bucket: &str| {
            let prefix = format!("{bucket}:");
            aborts
                .iter()
                .filter(|call| call.starts_with(&prefix))
                .count()
        };
        assert_eq!((aborts_in(BUCKET), aborts_in(CHUNKED_BUCKET)), (3, 2));

        // The default bucket cannot be listed: counted, and the chunked
        // bucket is swept all the same
        fake.upload(BUCKET, &dm_key(), "unlisted", old);
        fake.upload(CHUNKED_BUCKET, &dm_key(), "late", old);
        fake.fail(format!("list:{BUCKET}:{E2EE_CHUNKED_PREFIX}"));
        fake.fail(format!("list:{BUCKET}:{PROTECTED_PREFIX}"));
        let counts = fake.sweep(&block).await;
        assert_eq!(tally(&counts), (3, 1, 2, 2));
        assert!(fake.has_upload(BUCKET, "unlisted"));
        assert!(!fake.has_upload(CHUNKED_BUCKET, "late"));

        // And the other way round
        fake.heal();
        fake.fail(format!("list:{CHUNKED_BUCKET}:{E2EE_CHUNKED_PREFIX}"));
        fake.fail(format!("list:{CHUNKED_BUCKET}:{PROTECTED_PREFIX}"));
        let counts = fake.sweep(&block).await;
        assert_eq!(tally(&counts), (1, 1, 0, 2));
        assert!(!fake.has_upload(BUCKET, "unlisted"));

        // The key removed (3b contract 10.4: the last one, once the bucket
        // is empty): the default bucket alone is listed, and what the
        // chunked bucket still held is not swept by crond
        fake.heal();
        fake.forget_calls();
        fake.upload(CHUNKED_BUCKET, &dm_key(), "stranded", old);
        let counts = fake.sweep(&E2eeAttachmentFeatures::default()).await;
        assert_eq!(
            fake.calls_of("list"),
            vec![
                format!("{BUCKET}:e2ee_chunked/"),
                format!("{BUCKET}:e2ee_pc/"),
            ]
        );
        assert_eq!(tally(&counts), (0, 0, 0, 0));
        assert!(fake.has_upload(CHUNKED_BUCKET, "stranded"));
    }

    /// Gate 13, and the flag-off row of 3b contract 2.12: with
    /// `chunked_bucket` empty, or naming the default bucket, the sweep is the
    /// one before slice 3b: each prefix listed once, in the default bucket
    #[tokio::test]
    async fn same_bucket_is_listed_once() {
        assert_eq!(sweep_buckets(BUCKET, ""), vec![BUCKET]);
        assert_eq!(sweep_buckets(BUCKET, BUCKET), vec![BUCKET]);
        assert_eq!(
            sweep_buckets(BUCKET, CHUNKED_BUCKET),
            vec![BUCKET, CHUNKED_BUCKET]
        );

        let files = files_config();
        let (db, _guard) = test_db().await;
        for block in [E2eeAttachmentFeatures::default(), direct_block(BUCKET)] {
            let buckets = configured_sweep_buckets(&files, &block);
            assert_eq!(buckets, vec![BUCKET]);

            // `Fake` refuses every bucket but `BUCKET`
            let fake = Fake::new(&db);
            let key = dm_key();
            fake.upload(&key, "orphan", Some(Duration::hours(3)));
            let counts = sweep_multipart_buckets(&fake, &buckets, &MULTIPART_SWEEP_PREFIXES).await;
            assert_eq!(fake.calls_of("list"), vec!["e2ee_chunked/", "e2ee_pc/"]);
            assert_eq!(tally(&counts), (1, 1, 0, 0));
            assert_eq!(fake.calls_of("abort"), vec![format!("{key}#orphan")]);
        }
    }

    /// An expired chunked upload into a Protected server gives its bytes back
    /// to the server's pool and is charged to the server's daily counter,
    /// also when the channel and its entitlement are already gone, as they
    /// are in this test.
    ///
    /// Control: a driver release that takes the counter from the row's
    /// channel (`PoolKey::Channel` in `PoolKey::of_blob`): the pool stays
    /// full.
    #[tokio::test]
    async fn an_expired_upload_is_released_into_the_servers_pool() {
        let (db, _guard) = test_db().await;
        let fake = Fake::new(&db);

        let row = chunked_row(ProtectedBlobState::Reserved);
        let pool = PoolKey::Server(row.server_id.clone());
        let row = ProtectedChannelBlob {
            pool: pool.blob_pool(),
            ..row
        };
        let server: revolt_database::Server = serde_json::from_value(serde_json::json!({
            "_id": row.server_id,
            "owner": USER,
            "name": "protected",
            "channels": [],
            "default_permissions": 0,
            "protected_mode": true,
        }))
        .unwrap();
        db.insert_server(&server).await.unwrap();
        db.insert_protected_blob_reserved(&row, 1_000_000_000, 100)
            .await
            .unwrap();
        assert_eq!(
            db.fetch_protected_pool_storage(&pool)
                .await
                .unwrap()
                .reserved,
            row.size
        );

        let session = pc_session(&row, UploadSessionState::Pending, ago(Duration::minutes(1)));
        fake.upload(
            &session.path,
            &session.s3_upload_id,
            Some(Duration::hours(49)),
        );
        db.insert_upload_session(&session).await.unwrap();
        let day = release_day(&fake.now());
        let counts = reap_sessions(&fake, GRACE).await.unwrap();
        assert_eq!((counts.removed, counts.failed), (1, 0));

        assert_eq!(shape(&db, &row.id).await, aborted_shape());
        assert_eq!(
            db.fetch_protected_pool_storage(&pool)
                .await
                .unwrap()
                .reserved,
            0
        );
        assert_eq!(
            db.fetch_protected_pool_released_bytes(&pool, USER, day)
                .await
                .unwrap(),
            row.size
        );
        assert_eq!(
            db.fetch_protected_upload_released_bytes(&row.channel_id, USER, day)
                .await
                .unwrap(),
            0
        );
    }
}
