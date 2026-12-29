//! Reconciler of protected-channel files (protected channels design 7.7.5 to
//! 7.7.7, #358). This job deletes users' encrypted files for good, so every
//! doubt keeps the file: a read that fails is never "gone", and a row that
//! does not add up is left alone and logged.
//!
//! Each tick runs four arms in order. An arm that fails never stops the next:
//!
//! - (a) orphans: `Reserved` and `Uploaded` rows idle for longer than
//!   `blob_orphan_hours` become `Deleted { Orphan }`. A claim that landed
//!   first wins. Autumn reads an upload's body for at most 10 minutes; that
//!   bounds the body only, and the store call after it can end later. The
//!   limit is at least an hour, and a row marked here still waits
//!   `SWEEP_MIN_AGE` before its object goes. A chunked `Reserved` row (a
//!   live chunked upload, Phase 4 slice 2) is never in that listing,
//!   whatever its age: a second pass lists the chunked reservations whose
//!   `reserved_until` has passed (N2, M3) and takes each only through the
//!   idle compare-and-set (`mark_idle_protected_reservation`, N3), which
//!   loses to a part or a complete that extended the row first. It becomes
//!   `Deleted { Orphan }`, its bytes are released and charged to the
//!   uploader's daily release counter.
//! - (a2) access: every chunked reservation whose uploader no longer
//!   passes steps 3 to 5 of the file routes (`chunked_uploader_keeps_access`,
//!   asked once per tick) is released `Deleted { Aborted }` and charged,
//!   once the loss was seen on two ticks at least `ACCESS_SUSPECT_GAP`
//!   apart. The first loss only records the row as a suspect, in this
//!   task's memory (`Cursors::access_suspects`), never in the database: a
//!   restart forgets every suspect and so only delays a release. An answer
//!   that the uploader keeps access forgets the suspect. A read that fails
//!   keeps the reservation and is no observation. The session reaper
//!   (`prune_upload_sessions`) aborts the upload of a released row.
//! - (b) anti-join: an `Attached` row older than
//!   `blob_reconcile_grace_minutes` whose message, channel or entitlement is
//!   gone (`Cause`) is marked `Deleted { Reconciled }` through its message
//!   id, never by channel. It is judged again right before the mark, and the
//!   cause is logged. A run that judges an unusually large share gone raises
//!   one alert and goes on: a ban or an account deletion may empty a page.
//! - (c) sweep: the object of a `Deleted` row is deleted FIRST, then the row.
//!   A crash in between leaves a row whose next sweep succeeds, since
//!   deleting a missing object is a success. A row waits `SWEEP_MIN_AGE`
//!   after its mark, and `RECONCILED_SWEEP_AGE` when arm (b) marked it, its
//!   reason is missing or it is chunked, so nothing is marked and destroyed
//!   in one tick. A chunked row waits the day because its release can land
//!   while a complete is between its extend and its mark: the object that
//!   complete assembles after the release must still find its row, or
//!   nothing would ever delete it (nothing lists `e2ee_pc/`). A row
//!   whose reason does not decode is never listed, so never deleted. A legal
//!   hold on the row's server, or a failed read of it, deletes nothing of
//!   that server; it is read again for every page, and again right before an
//!   object delete once the answer is `Limits::hold_age` old.
//! - (d) recount: the storage counters of the channels are rebuilt from the
//!   rows. A file of a Protected server counts in its server's pool, which
//!   `protected_server_repair` recounts; here such a channel's own counters
//!   only ever come out as nothing. A channel whose recount lost every
//!   compare-and-set is counted apart (`busy`), and raises an alert when that
//!   happens on two walks in a row.
//!
//! Held rows (S9) are skipped by every arm: the driver never lists them, and
//! the sweep reads each row again before it deletes the object.
//!
//! Every release here is of one row or of a message's rows, and the driver
//! takes the counter from the row itself (`PoolKey::of_blob`): the bytes and
//! the uploader's daily charge of a Protected server's file go to the
//! server's pool, also when its channel or its entitlement is gone. (A file
//! stored before servers had a pool counts as its channel's until the repair
//! gives it one.)
//!
//! Why the grace is enough for (b): a send inserts its message and claims its
//! files in ONE transaction, on a channel whose entitlement and `protected`
//! flag it checked first, and the claim sets `updated_at`. So there is no
//! moment when a row is `Attached` and its message is not stored yet. The
//! grace only has to outlast a read served by a primary that just lost an
//! election, and the clock skew between the host that set `updated_at` and
//! this one. An entitlement is written before its channel can be protected,
//! replaced in place by a new grant, and removed only with its channel or
//! (a launch that never happened) while the channel is not protected, so
//! protecting a channel never leaves `Attached` rows without one. `Deleted`
//! is terminal. The reads a row is judged gone on (message, channel,
//! entitlement) and the sweep's last reads (the row again, the legal hold) go
//! to the primary with read concern `majority`, set in the driver
//! (`fetch_*_majority`) and not left to the connection string.
//!
//! Messages and channels are read one at a time: the `$in` reads drop a row
//! that does not decode, which here would read as "gone".
//!
//! Multi-replica safety: crond has no leader election, so every replica runs
//! this. The marks are idempotent transactions, an object deleted twice is a
//! success, a row is removed only while `Deleted` and unheld, blob ids are
//! never reused, and the recount is a compare-and-set.
//!
//! Work per tick is capped per arm. An arm that hits its cap goes on from its
//! cursor next tick, so rows that cannot be deleted (held servers, a failing
//! object) never pin the ones behind them. Rows the sweep passes over, held
//! or too young, take nothing from its cap; how many it lists is capped apart
//! (`Limits::listed`). Arms (a), (b) and (c) stop for the tick after
//! `DB_FAILURES` failed database calls in a row. The task reads no feature
//! flag: removal always works.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    time::{Duration as StdDuration, Instant},
};

use iso8601_timestamp::{Duration, Timestamp};
use log::{debug, error, info, warn};
use revolt_config::ProtectedChannelFeatures;
use revolt_database::{
    release_day, util::protected_access::chunked_uploader_keeps_access, Channel,
    ChannelEntitlement, ChannelEntitlementState, Database, Message, PoolKey,
    ProtectedBlobDeletedReason, ProtectedBlobState, ProtectedChannelBlob, ProtectedRecount,
    ServerLegalHold, AMQP,
};
use revolt_files::delete_from_s3;
use revolt_result::{create_error, Error, ErrorType, Result};
use tokio::time::{sleep, timeout};

/// Time between two ticks
const TICK: StdDuration = StdDuration::from_secs(10 * 60);

/// Every object of a channel file lives under this prefix
const OBJECT_PREFIX: &str = "e2ee_pc/";

/// How long a row is `Deleted` before the sweep may destroy its object,
/// whatever the reason. It outlasts a mark an election rolls back and a store
/// call that ends after the mark.
pub(super) const SWEEP_MIN_AGE: Duration = Duration::minutes(15);

/// The same for a row arm (b) marked, or whose reason is missing: nobody
/// asked for that file to go, so somebody gets a day to notice that the
/// database is wrong (a partial restore, a clone). A chunked row waits it
/// too, whatever its reason (`sweep_age`).
pub(super) const RECONCILED_SWEEP_AGE: Duration = Duration::hours(24);

/// The most message ids one mark takes
const MARK_BATCH: usize = 20;

/// Failed marks in a row, within one page, before a failed batch is no longer
/// tried message by message: a database that is down must not multiply the
/// work. A mark that lands starts the count again.
const MARK_FAILURES: u32 = 5;

/// Failed database calls of one kind (reads, writes) in a row before an arm
/// stops for the tick. A call to a database that is down can take 30 seconds,
/// so this is some 5 minutes of waiting per kind.
const DB_FAILURES: u32 = 10;

/// Arm (b) alerts when a run judges at least this many rows gone, and at
/// least one in `ALERT_SHARE` of those it judged. Most delete paths mark
/// their own files, so arm (b) normally finds a handful (a send that raced a
/// delete). 100 is far above that; a tenth, and not a half, because the rows
/// come in id order: a restore that lost its newest messages shows up as one
/// piece at the end of a run of up to 5,000.
const ALERT_GONE: u64 = 100;
const ALERT_SHARE: u64 = 10;

/// Arm (a2): the least time between the tick that first saw an uploader
/// without access and the tick that may release the reservation. Half a
/// `TICK`: two ticks of one task are a whole `TICK` apart, so the next tick
/// always passes it, while a second pass at the same time, or one that
/// follows too soon, never counts as the second tick. Compared on the `now`
/// of the ticks.
const ACCESS_SUSPECT_GAP: Duration = Duration::seconds(TICK.as_secs() as i64 / 2);

/// How much one arm does per tick
pub(super) struct Limits {
    /// Rows read per page
    pub(super) page: i64,
    /// Rows acted on per tick
    pub(super) cap: i64,
    /// Rows the sweep lists per tick, the held and too young ones it passes
    /// over included
    pub(super) listed: i64,
    /// Object deletes failing in a row before the sweep takes the store to be
    /// down and waits for the next tick (it goes on after them)
    pub(super) failures: u32,
    /// How long one object delete may take
    pub(super) object_timeout: StdDuration,
    /// How old the answer of a legal hold read may be at an object delete
    pub(super) hold_age: StdDuration,
}

pub(super) const LIMITS: Limits = Limits {
    page: 200,
    cap: 5_000,
    listed: 50_000,
    failures: 25,
    object_timeout: StdDuration::from_secs(30),
    hold_age: StdDuration::from_secs(30),
};

impl Limits {
    /// The size of the next page after `seen` rows; `None` at the cap
    fn next(&self, seen: i64) -> Option<i64> {
        let left = self.cap - seen;
        (left > 0).then(|| left.min(self.page))
    }

    /// The same for the sweep's listing, after `listed` rows
    fn next_listing(&self, listed: i64) -> Option<i64> {
        let left = self.listed - listed;
        (left > 0).then(|| left.min(self.page))
    }
}

/// Where each arm goes on next tick; `None` starts over
#[derive(Default)]
pub(super) struct Cursors {
    orphans: Option<(Timestamp, String)>,
    /// `(reserved_until, id)` of the idle pass
    idle: Option<(Timestamp, String)>,
    access: Option<String>,
    /// Arm (a2): the chunked reservations whose uploader was seen without
    /// access, each with the time of the tick that first saw it. Kept here
    /// and nowhere else, so a task that starts again starts with none. It
    /// holds only ids the listing returned, and every walk drops the ones
    /// it no longer returns, so it is never larger than the number of
    /// chunked reservations.
    access_suspects: HashMap<String, Timestamp>,
    attached: Option<String>,
    sweep: Option<(Timestamp, String)>,
    recount: Option<String>,
    /// The channels whose last recount gave up
    busy: HashSet<String>,
    /// How many walks arm (b) has ended. It marks the gone rows of a page
    /// from this one on, so message ids that can never be marked do not use
    /// up the tries of the ones behind them on every walk.
    turn: usize,
}

/// What one arm did in one tick
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Counts {
    /// Rows (or channels) looked at
    pub(super) seen: i64,
    /// Rows marked, swept, or channels recounted
    pub(super) done: u64,
    /// Rows a legal hold kept
    pub(super) held: u64,
    /// Rows deleted too recently to sweep
    pub(super) young: u64,
    /// Rows that do not add up; left alone
    pub(super) corrupt: u64,
    /// Channels whose recount lost every compare-and-set; not recounted
    pub(super) busy: u64,
    /// Failed reads, writes and object deletes
    pub(super) failed: u64,
}

impl Counts {
    /// Count a failure; the first of an arm's run goes to Sentry
    fn fail(&mut self, error: &Error) {
        if self.failed == 0 {
            revolt_config::capture_error(error);
        }
        self.failed += 1;
    }

    fn log(&self, arm: &str) {
        let Counts {
            seen,
            done,
            held,
            young,
            corrupt,
            busy,
            failed,
        } = self;
        let summary = format!(
            "protected blobs, {arm}: {seen} seen, {done} done, {held} held, {young} young, \
             {corrupt} corrupt, {busy} busy, {failed} failed"
        );
        if *failed > 0 || *corrupt > 0 {
            error!("{summary}");
        } else if *busy > 0 {
            warn!("{summary}");
        } else if *done > 0 {
            info!("{summary}");
        } else {
            debug!("{summary}");
        }
    }
}

/// What one tick did
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Report {
    pub(super) orphans: Counts,
    /// Arm (a), its pass over idle chunked reservations
    pub(super) idle: Counts,
    /// Arm (a2)
    pub(super) access: Counts,
    pub(super) attached: Counts,
    pub(super) sweep: Counts,
    pub(super) recount: Counts,
}

/// Database calls of one kind that failed in a row
#[derive(Default)]
struct Breaker(u32);

impl Breaker {
    /// A call answered, whatever the answer
    fn ok(&mut self) {
        self.0 = 0;
    }

    fn failed(&mut self) {
        self.0 += 1;
    }

    /// Whether the arm stops for the tick
    fn open(&self) -> bool {
        self.0 >= DB_FAILURES
    }
}

/// What one arm carries through one tick. Reads and writes fail apart: a
/// database that answers reads and refuses writes stops an arm as well.
#[derive(Default)]
struct Run {
    counts: Counts,
    reads: Breaker,
    writes: Breaker,
}

impl Run {
    fn read_failed(&mut self, error: &Error) {
        self.reads.failed();
        self.counts.fail(error);
    }

    fn write_failed(&mut self, error: &Error) {
        self.writes.failed();
        self.counts.fail(error);
    }
}

fn log_stopped(arm: &str) {
    error!(
        "PROTECTED_BLOB_DATABASE_PAUSED arm={arm}: {DB_FAILURES} database calls failed in a row; \
         the rest waits for the next tick"
    );
}

/// `NotFound` is an answer; every other error stays an error
fn found<T>(read: Result<T>) -> Result<Option<T>> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Everything the arms read and write. Tests override single calls.
pub(super) trait Backend {
    fn db(&self) -> &Database;

    fn now(&self) -> Timestamp {
        Timestamp::now_utc()
    }

    /// Raise an error report
    fn alert(&self, message: &str) {
        error!("{message}");
        revolt_config::capture_message(message, revolt_config::Level::Error);
    }

    async fn stale_page(
        &self,
        older_than: Timestamp,
        after: Option<(Timestamp, String)>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        self.db()
            .fetch_stale_protected_blobs(older_than, after, limit)
            .await
    }

    async fn attached_page(
        &self,
        older_than: Timestamp,
        after: Option<String>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        self.db()
            .fetch_attached_protected_blobs_page(after, older_than, limit)
            .await
    }

    async fn sweep_page(
        &self,
        after: Option<(Timestamp, String)>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        self.db().fetch_protected_blobs_to_sweep(after, limit).await
    }

    async fn storage_page(&self, after: Option<String>, limit: i64) -> Result<Vec<String>> {
        self.db()
            .fetch_protected_storage_channels_page(after, limit)
            .await
    }

    async fn mark_orphan(&self, id: &str) -> Result<()> {
        self.db()
            .mark_protected_blob_deleted(id, ProtectedBlobDeletedReason::Orphan)
            .await
    }

    async fn idle_page(
        &self,
        now: Timestamp,
        after: Option<(Timestamp, String)>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        self.db()
            .fetch_idle_chunked_reservations(now, after, limit)
            .await
    }

    /// The idle compare-and-set: `false` when a part or a complete extended
    /// the row first, or it is no idle reservation any more
    async fn mark_idle(&self, id: &str, now: Timestamp, day: i32) -> Result<bool> {
        self.db()
            .mark_idle_protected_reservation(id, now, day)
            .await
    }

    async fn chunked_page(
        &self,
        after_id: Option<String>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        self.db()
            .fetch_chunked_reservations_page(after_id, limit)
            .await
    }

    async fn keeps_access(&self, row: &ProtectedChannelBlob) -> Result<bool> {
        chunked_uploader_keeps_access(self.db(), row).await
    }

    async fn release_chunked(
        &self,
        id: &str,
        reason: ProtectedBlobDeletedReason,
        day: i32,
    ) -> Result<bool> {
        self.db()
            .release_chunked_protected_reservation(id, reason, day)
            .await
    }

    async fn mark(
        &self,
        message_ids: &[String],
        reason: ProtectedBlobDeletedReason,
    ) -> Result<u64> {
        self.db()
            .mark_protected_blobs_deleted_for_messages(message_ids, reason)
            .await
    }

    // The five reads below decide what is destroyed: each goes to the
    // primary with read concern `majority`, never through the plain read

    async fn blob(&self, row: &ProtectedChannelBlob) -> Result<Option<ProtectedChannelBlob>> {
        found(
            self.db()
                .fetch_protected_blob_majority(&row.channel_id, &row.id)
                .await,
        )
    }

    async fn message(&self, id: &str) -> Result<Option<Message>> {
        found(self.db().fetch_message_majority(id).await)
    }

    async fn channel(&self, id: &str) -> Result<Option<Channel>> {
        found(self.db().fetch_channel_majority(id).await)
    }

    async fn entitlement(&self, channel_id: &str) -> Result<Option<ChannelEntitlement>> {
        self.db()
            .fetch_channel_entitlement_majority(channel_id)
            .await
    }

    async fn legal_hold(&self, server_id: &str) -> Result<Option<ServerLegalHold>> {
        self.db().fetch_server_legal_hold_majority(server_id).await
    }

    async fn delete_object(&self, bucket_id: &str, path: &str) -> Result<()> {
        delete_from_s3(bucket_id, path).await
    }

    async fn delete_row(&self, id: &str) -> Result<()> {
        self.db().delete_protected_blob_row(id).await
    }

    async fn recount(&self, channel_id: &str) -> Result<ProtectedRecount> {
        self.db()
            .recount_protected_pool(&PoolKey::Channel(channel_id.to_string()))
            .await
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

/// Reconcile every `TICK`, for as long as crond runs
pub async fn task(db: Database, _: AMQP) -> Result<()> {
    let mut cursors = Cursors::default();

    loop {
        let features = revolt_config::config()
            .await
            .features
            .protected_channels
            .clone();

        tick(&Live { db: &db }, &features, &LIMITS, &mut cursors).await;

        sleep(TICK).await;
    }
}

/// Run the four arms. Every failure is logged here; nothing propagates out of
/// the loop.
pub(super) async fn tick<B: Backend>(
    backend: &B,
    features: &ProtectedChannelFeatures,
    limits: &Limits,
    cursors: &mut Cursors,
) -> Report {
    // One time for the whole tick: a row marked in it is never old enough to
    // be swept in it, however long the tick takes
    let now = backend.now();
    let orphan_age = Duration::hours(i64::from(features.blob_orphan_hours));
    let grace = Duration::minutes(i64::from(features.blob_reconcile_grace_minutes));
    let mut report = Report::default();

    // An age before the calendar begins: no row is that old
    if let Some(older_than) = now.checked_sub(orphan_age) {
        report.orphans = reap_orphans(backend, older_than, limits, &mut cursors.orphans).await;
    }
    report.idle = reap_idle(backend, now, limits, &mut cursors.idle).await;
    report.access = check_access(
        backend,
        now,
        limits,
        &mut cursors.access,
        &mut cursors.access_suspects,
    )
    .await;
    if let Some(older_than) = now.checked_sub(grace) {
        let turn = cursors.turn;
        report.attached = anti_join(backend, older_than, limits, &mut cursors.attached, turn).await;
        if cursors.attached.is_none() {
            cursors.turn = turn.wrapping_add(1);
        }
    }
    report.sweep = sweep(backend, now, limits, &mut cursors.sweep).await;
    report.recount = recount(
        backend,
        limits,
        &mut cursors.recount,
        &mut cursors.busy,
    )
    .await;

    report.orphans.log("orphans");
    report.idle.log("idle");
    report.access.log("access");
    report.attached.log("anti-join");
    report.sweep.log("sweep");
    report.recount.log("recount");
    report
}

/// Arm (a)
async fn reap_orphans<B: Backend>(
    backend: &B,
    older_than: Timestamp,
    limits: &Limits,
    cursor: &mut Option<(Timestamp, String)>,
) -> Counts {
    let mut run = Run::default();

    while let Some(limit) = limits.next(run.counts.seen) {
        let page = match backend.stale_page(older_than, cursor.clone(), limit).await {
            Ok(page) => page,
            Err(error) => {
                error!("PROTECTED_BLOB_ORPHAN_PAGE_FAILED: {error:?}");
                run.read_failed(&error);
                *cursor = None;
                return run.counts;
            }
        };
        let last_page = (page.len() as i64) < limit;

        for row in page {
            run.counts.seen += 1;
            match backend.mark_orphan(&row.id).await {
                Ok(()) => {
                    run.counts.done += 1;
                    run.writes.ok();
                }
                // Claimed, held or gone since it was listed
                Err(error)
                    if matches!(
                        error.error_type,
                        ErrorType::ProtectedBlobInvalid | ErrorType::NotFound
                    ) =>
                {
                    debug!("protected blob {} is no orphan any more", row.id);
                    run.writes.ok();
                }
                Err(error) => {
                    error!(
                        "PROTECTED_BLOB_ORPHAN_FAILED blob={}, retrying next tick: {error:?}",
                        row.id
                    );
                    run.write_failed(&error);
                }
            }
            *cursor = Some((row.updated_at, row.id));

            if run.writes.open() {
                log_stopped("orphans");
                return run.counts;
            }
        }

        if last_page {
            *cursor = None;
            break;
        }
    }

    run.counts
}

/// Arm (a), its second pass: the chunked reservations idle at `now`, each
/// taken only through the idle compare-and-set, never `mark_orphan`. A row
/// a part or a complete extended since it was listed is lost to it and
/// stays (N3).
async fn reap_idle<B: Backend>(
    backend: &B,
    now: Timestamp,
    limits: &Limits,
    cursor: &mut Option<(Timestamp, String)>,
) -> Counts {
    let mut run = Run::default();
    let day = release_day(&now);

    while let Some(limit) = limits.next(run.counts.seen) {
        let page = match backend.idle_page(now, cursor.clone(), limit).await {
            Ok(page) => page,
            Err(error) => {
                error!("PROTECTED_BLOB_IDLE_PAGE_FAILED: {error:?}");
                run.read_failed(&error);
                *cursor = None;
                return run.counts;
            }
        };
        run.reads.ok();
        let last_page = (page.len() as i64) < limit;

        for row in page {
            run.counts.seen += 1;
            match backend.mark_idle(&row.id, now, day).await {
                Ok(true) => {
                    run.counts.done += 1;
                    run.writes.ok();
                }
                // Extended, uploaded, released or held since it was listed
                Ok(false) => {
                    debug!("protected blob {} is no idle reservation any more", row.id);
                    run.writes.ok();
                }
                Err(error) => {
                    error!(
                        "PROTECTED_BLOB_IDLE_FAILED blob={}, retrying next tick: {error:?}",
                        row.id
                    );
                    run.write_failed(&error);
                }
            }
            match row.reserved_until {
                Some(until) => *cursor = Some((until, row.id)),
                // The listing only returns rows that have one
                None => run.counts.corrupt += 1,
            }

            if run.writes.open() {
                log_stopped("idle");
                return run.counts;
            }
        }

        if last_page {
            *cursor = None;
            break;
        }
    }

    run.counts
}

/// Arm (a2): release the chunked reservations whose uploader lost access,
/// once two ticks at least `ACCESS_SUSPECT_GAP` apart both saw the loss
/// (`suspects`). Asked once per row per tick; an error is never "lost
/// access".
async fn check_access<B: Backend>(
    backend: &B,
    now: Timestamp,
    limits: &Limits,
    cursor: &mut Option<String>,
    suspects: &mut HashMap<String, Timestamp>,
) -> Counts {
    let mut run = Run::default();
    let day = release_day(&now);

    while let Some(limit) = limits.next(run.counts.seen) {
        let from = cursor.clone();
        let page = match backend.chunked_page(from.clone(), limit).await {
            Ok(page) => page,
            Err(error) => {
                error!("PROTECTED_BLOB_ACCESS_PAGE_FAILED: {error:?}");
                run.read_failed(&error);
                *cursor = None;
                return run.counts;
            }
        };
        run.reads.ok();
        let last_page = (page.len() as i64) < limit;
        forget_unlisted(suspects, from.as_ref(), &page, last_page);

        for row in page {
            run.counts.seen += 1;
            if !lost_access(backend, &row, now, suspects, &mut run).await {
                *cursor = Some(row.id);
                if run.reads.open() {
                    log_stopped("access");
                    return run.counts;
                }
                continue;
            }

            match backend
                .release_chunked(&row.id, ProtectedBlobDeletedReason::Aborted, day)
                .await
            {
                Ok(true) => {
                    info!(
                        "PROTECTED_BLOB_ACCESS_RELEASED blob={} channel={}: the uploader lost \
                         access",
                        row.id, row.channel_id
                    );
                    run.counts.done += 1;
                    run.writes.ok();
                    suspects.remove(&row.id);
                }
                // Uploaded, released or held since it was listed
                Ok(false) => {
                    run.writes.ok();
                    suspects.remove(&row.id);
                }
                // Still a suspect: the next tick asks again and releases
                Err(error) => {
                    error!(
                        "PROTECTED_BLOB_ACCESS_RELEASE_FAILED blob={}, retrying next tick: \
                         {error:?}",
                        row.id
                    );
                    run.write_failed(&error);
                }
            }
            *cursor = Some(row.id);

            if run.writes.open() {
                log_stopped("access");
                return run.counts;
            }
        }

        if last_page {
            *cursor = None;
            break;
        }
    }

    run.counts
}

/// Drop the suspects this part of the walk passed and the listing did not
/// return: gone, released, uploaded or held since. `page` is what the
/// listing returned after `from`, in id order. It covers the ids up to its
/// last row, and every id after `from` when it is the last page. A suspect
/// outside of that is one the walk has not reached; it stays.
fn forget_unlisted(
    suspects: &mut HashMap<String, Timestamp>,
    from: Option<&String>,
    page: &[ProtectedChannelBlob],
    last_page: bool,
) {
    if suspects.is_empty() {
        return;
    }
    let to = if last_page {
        None
    } else {
        page.last().map(|row| &row.id)
    };
    let passed = |id: &String| from.is_none_or(|from| id > from) && to.is_none_or(|to| id <= to);
    let listed: HashSet<&String> = page.iter().map(|row| &row.id).collect();
    suspects.retain(|id, _| listed.contains(id) || !passed(id));
}

/// Whether the reservation `row` is released in this tick: its uploader is
/// without access now, and was already on an earlier tick (`second_tick`).
/// The first loss records the row in `suspects` and keeps it. An uploader
/// who keeps access is forgotten, so a later loss starts again from one. A
/// read that fails keeps the row and leaves `suspects` as it is.
async fn lost_access<B: Backend>(
    backend: &B,
    row: &ProtectedChannelBlob,
    now: Timestamp,
    suspects: &mut HashMap<String, Timestamp>,
    run: &mut Run,
) -> bool {
    match backend.keeps_access(row).await {
        Ok(true) => {
            run.reads.ok();
            suspects.remove(&row.id);
            false
        }
        Ok(false) => {
            run.reads.ok();
            let first = suspects.get(&row.id).copied();
            if first.is_none() {
                info!(
                    "PROTECTED_BLOB_ACCESS_SUSPECT blob={} channel={}: the uploader is without \
                     access; released if the next tick finds the same",
                    row.id, row.channel_id
                );
                suspects.insert(row.id.clone(), now);
            }
            first.is_some_and(|first| second_tick(first, now))
        }
        Err(error) => {
            error!(
                "PROTECTED_BLOB_ACCESS_UNREADABLE blob={}, kept: {error:?}",
                row.id
            );
            run.read_failed(&error);
            false
        }
    }
}

/// Whether `now` is the time of a later tick than the one at `first`: at
/// least `ACCESS_SUSPECT_GAP` after it. A time that cannot be computed is
/// not.
fn second_tick(first: Timestamp, now: Timestamp) -> bool {
    first
        .checked_add(ACCESS_SUSPECT_GAP)
        .is_some_and(|due| now >= due)
}

/// Why an `Attached` row is gone (#358). The row's reason is `Reconciled`
/// whatever the cause; the cause is in the log and in the alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Cause {
    /// Its message does not exist
    NoMessage,
    /// Its channel does not exist
    NoChannel,
    /// Its channel exists and has no entitlement
    NoEntitlement,
    /// Its channel's entitlement is the Deleted tombstone
    EntitlementDeleted,
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Kept,
    /// The row and its message do not agree. Never gone, whatever the state
    /// of the channel (BE-FR3 re-review ruling)
    Mismatch,
    Gone(Cause),
}

/// Judge one `Attached` row. An error means "not known", never "gone".
async fn judge<B: Backend>(backend: &B, row: &ProtectedChannelBlob) -> Result<Verdict> {
    let Some(message_id) = row.message_id.as_deref() else {
        return Ok(Verdict::Mismatch);
    };

    let Some(message) = backend.message(message_id).await? else {
        return Ok(Verdict::Gone(Cause::NoMessage));
    };
    let listed = message
        .blob_ids
        .as_ref()
        .is_some_and(|ids| ids.contains(&row.id));
    if !listed || message.channel != row.channel_id {
        return Ok(Verdict::Mismatch);
    }

    let channel = backend.channel(&row.channel_id).await?;
    if channel.is_none() {
        return Ok(Verdict::Gone(Cause::NoChannel));
    }

    let entitlement = backend.entitlement(&row.channel_id).await?;
    Ok(match entitlement.map(|entitlement| entitlement.state) {
        None => Verdict::Gone(Cause::NoEntitlement),
        Some(ChannelEntitlementState::Deleted) => Verdict::Gone(Cause::EntitlementDeleted),
        Some(
            ChannelEntitlementState::Active
            | ChannelEntitlementState::Grace
            | ChannelEntitlementState::Frozen,
        ) => Verdict::Kept,
    })
}

/// What `gone_rows` found
struct Judged<'a> {
    gone: Vec<(&'a ProtectedChannelBlob, Cause)>,
    /// Rows with a verdict
    known: u64,
    /// The row at which the database failed too often; the rows after it
    /// were not judged
    stopped_at: Option<&'a ProtectedChannelBlob>,
}

/// The rows of `rows` that are gone. The mark works by message id, so a row
/// that was not judged gone keeps every other row of its message too.
async fn gone_rows<'a, B: Backend>(
    backend: &B,
    rows: &[&'a ProtectedChannelBlob],
    run: &mut Run,
) -> Judged<'a> {
    let mut gone = Vec::new();
    let mut kept = HashSet::new();
    let mut known = 0;
    let mut stopped_at = None;

    for (index, row) in rows.iter().copied().enumerate() {
        let verdict = judge(backend, row).await;
        if verdict.is_ok() {
            run.reads.ok();
            known += 1;
        }
        match verdict {
            Ok(Verdict::Gone(cause)) => {
                gone.push((row, cause));
                continue;
            }
            Ok(Verdict::Kept) => {}
            Ok(Verdict::Mismatch) => {
                error!(
                    "PROTECTED_BLOB_MISMATCH blob={} message={:?}: the message does not list the \
                     blob or is in another channel; left alone",
                    row.id, row.message_id
                );
                run.counts.corrupt += 1;
            }
            Err(error) => {
                error!(
                    "PROTECTED_BLOB_JUDGE_FAILED blob={} message={:?}, retrying next tick: \
                     {error:?}",
                    row.id, row.message_id
                );
                run.read_failed(&error);
            }
        }
        kept.insert(row.message_id.as_deref());

        if run.reads.open() {
            // Not judged, so not gone, and they keep their messages
            kept.extend(rows[index..].iter().map(|row| row.message_id.as_deref()));
            stopped_at = Some(row);
            break;
        }
    }

    gone.retain(|(row, _)| !kept.contains(&row.message_id.as_deref()));
    Judged {
        gone,
        known,
        stopped_at,
    }
}

/// What one run of arm (b) judged, for the alert
#[derive(Default)]
struct Verdicts {
    judged: u64,
    gone: BTreeMap<Cause, u64>,
}

impl Verdicts {
    fn add(&mut self, judged: &Judged) {
        self.judged += judged.known;
        for (_, cause) in &judged.gone {
            *self.gone.entry(*cause).or_default() += 1;
        }
    }

    /// Whether `gone` of `judged` rows is more than a run should find
    fn is_unusual(gone: u64, judged: u64) -> bool {
        gone >= ALERT_GONE && gone.saturating_mul(ALERT_SHARE) >= judged
    }

    /// No brake: a ban or an account deletion can empty a page for good
    /// reason, and the sweep waits a day for somebody to look
    fn alert<B: Backend>(&self, backend: &B) {
        let gone: u64 = self.gone.values().sum();
        if Verdicts::is_unusual(gone, self.judged) {
            backend.alert(&format!(
                "PROTECTED_BLOB_MASS_GONE: {gone} of {} files judged gone in one run ({:?}). Is \
                 the database whole? They are destroyed in 24 hours unless crond is stopped",
                self.judged, self.gone
            ));
        }
    }
}

/// Arm (b)
async fn anti_join<B: Backend>(
    backend: &B,
    older_than: Timestamp,
    limits: &Limits,
    cursor: &mut Option<String>,
    turn: usize,
) -> Counts {
    let mut run = Run::default();
    let mut verdicts = Verdicts::default();
    walk_attached(
        backend,
        older_than,
        limits,
        cursor,
        turn,
        &mut run,
        &mut verdicts,
    )
    .await;
    verdicts.alert(backend);
    run.counts
}

async fn walk_attached<B: Backend>(
    backend: &B,
    older_than: Timestamp,
    limits: &Limits,
    cursor: &mut Option<String>,
    turn: usize,
    run: &mut Run,
    verdicts: &mut Verdicts,
) {
    while let Some(limit) = limits.next(run.counts.seen) {
        let page = match backend
            .attached_page(older_than, cursor.clone(), limit)
            .await
        {
            Ok(page) => page,
            Err(error) => {
                error!("PROTECTED_BLOB_ATTACHED_PAGE_FAILED: {error:?}");
                run.read_failed(&error);
                *cursor = None;
                return;
            }
        };
        run.reads.ok();
        let last_page = (page.len() as i64) < limit;
        run.counts.seen += page.len() as i64;

        let rows: Vec<&ProtectedChannelBlob> = page.iter().collect();
        let judged = gone_rows(backend, &rows, run).await;
        verdicts.add(&judged);

        let mut candidates: Vec<&ProtectedChannelBlob> =
            judged.gone.iter().map(|(row, _)| *row).collect();
        // Another one first on every walk (`Cursors::turn`)
        let first = turn.checked_rem(candidates.len()).unwrap_or_default();
        candidates.rotate_left(first);

        let mut stopped = judged.stopped_at.is_some();
        let mut failures_in_a_row = 0;
        for batch in candidates.chunks(MARK_BATCH) {
            // Read it all again right before the mark
            let again = gone_rows(backend, batch, run).await;
            mark_gone(backend, &again.gone, &mut failures_in_a_row, run).await;
            if again.stopped_at.is_some() || run.writes.open() {
                stopped = true;
                break;
            }
        }

        // A read that stopped the page goes on behind its row next tick
        if let Some(row) = judged.stopped_at.or(page.last()) {
            *cursor = Some(row.id.clone());
        }
        if last_page && judged.stopped_at.is_none() {
            *cursor = None;
        }
        if stopped {
            log_stopped("anti-join");
            return;
        }
        if last_page {
            return;
        }
    }
}

/// A message arm (b) marks, and the gone rows it was found by
struct GoneMessage<'a> {
    id: &'a str,
    cause: Cause,
    rows: Vec<&'a ProtectedChannelBlob>,
}

impl GoneMessage<'_> {
    /// The only record of the cause: the row says `Reconciled`
    fn log_marked(&self) {
        for row in &self.rows {
            info!(
                "PROTECTED_BLOB_RECONCILED cause={:?} message={} channel={} blob={}",
                self.cause, self.id, row.channel_id, row.id
            );
        }
    }
}

/// Mark the messages of at most `MARK_BATCH` gone rows, in that order. The
/// mark reads its rows strictly, so one row that does not decode fails the
/// whole call: a failed call is made again message by message.
async fn mark_gone<B: Backend>(
    backend: &B,
    gone: &[(&ProtectedChannelBlob, Cause)],
    failures_in_a_row: &mut u32,
    run: &mut Run,
) {
    let mut messages: Vec<GoneMessage> = Vec::new();
    for (row, cause) in gone.iter().copied() {
        let Some(id) = row.message_id.as_deref() else {
            continue;
        };
        if cause == Cause::NoEntitlement {
            warn!(
                "PROTECTED_BLOB_CHANNEL_WITHOUT_ENTITLEMENT channel={} blob={}",
                row.channel_id, row.id
            );
        }
        match messages.iter_mut().find(|message| message.id == id) {
            Some(message) => message.rows.push(row),
            None => messages.push(GoneMessage {
                id,
                cause,
                rows: vec![row],
            }),
        }
    }
    if messages.is_empty() {
        return;
    }

    let message_ids: Vec<String> = messages
        .iter()
        .map(|message| message.id.to_string())
        .collect();
    let causes: BTreeMap<&str, Cause> = messages
        .iter()
        .map(|message| (message.id, message.cause))
        .collect();
    match backend
        .mark(&message_ids, ProtectedBlobDeletedReason::Reconciled)
        .await
    {
        Ok(moved) => {
            run.counts.done += moved;
            run.writes.ok();
            *failures_in_a_row = 0;
            for message in &messages {
                message.log_marked();
            }
        }
        Err(error) if message_ids.len() > 1 && *failures_in_a_row < MARK_FAILURES => {
            warn!("PROTECTED_BLOB_MARK_FAILED {causes:?}, marking one by one: {error:?}");
            mark_one_by_one(backend, &messages, failures_in_a_row, run).await;
        }
        Err(error) => {
            error!("PROTECTED_BLOB_MARK_FAILED {causes:?}, retrying next walk: {error:?}");
            run.write_failed(&error);
            *failures_in_a_row += 1;
        }
    }
}

/// The messages of a failed mark, one call each and no second try. Each is
/// judged once more, since the failed call may have taken a while.
async fn mark_one_by_one<B: Backend>(
    backend: &B,
    messages: &[GoneMessage<'_>],
    failures_in_a_row: &mut u32,
    run: &mut Run,
) {
    for message in messages {
        let again = gone_rows(backend, &message.rows, run).await;
        let Some((_, cause)) = again.gone.first() else {
            if again.stopped_at.is_some() {
                return;
            }
            continue;
        };
        let message = GoneMessage {
            id: message.id,
            cause: *cause,
            rows: again.gone.iter().map(|(row, _)| *row).collect(),
        };
        let message_ids = [message.id.to_string()];
        match backend
            .mark(&message_ids, ProtectedBlobDeletedReason::Reconciled)
            .await
        {
            Ok(moved) => {
                run.counts.done += moved;
                run.writes.ok();
                *failures_in_a_row = 0;
                message.log_marked();
            }
            Err(error) => {
                error!(
                    "PROTECTED_BLOB_MARK_FAILED cause={cause:?} message={}, retrying next walk: \
                     {error:?}",
                    message.id
                );
                run.write_failed(&error);
                *failures_in_a_row += 1;
                if *failures_in_a_row >= MARK_FAILURES {
                    error!(
                        "PROTECTED_BLOB_MARK_PAUSED: {failures_in_a_row} marks failed in a row; \
                         the rest of the batch waits for the next walk"
                    );
                    return;
                }
                if run.writes.open() {
                    return;
                }
            }
        }
    }
}

/// Whether a server is under legal hold
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hold {
    Clear,
    Set,
    /// The read failed: nothing of the server is deleted on this answer
    Unreadable,
}

/// The answers of one page, with the time each read began
type Holds = HashMap<String, (Hold, Instant)>;

async fn server_hold<B: Backend>(
    backend: &B,
    server_id: &str,
    limits: &Limits,
    holds: &mut Holds,
    run: &mut Run,
) -> Hold {
    if let Some((hold, read_at)) = holds.get(server_id) {
        if read_at.elapsed() < limits.hold_age {
            return *hold;
        }
    }

    let read_at = Instant::now();
    let hold = if server_id.is_empty() {
        error!("PROTECTED_BLOB_WITHOUT_SERVER: no hold can be read, nothing is deleted");
        run.counts.corrupt += 1;
        Hold::Unreadable
    } else {
        match backend.legal_hold(server_id).await {
            Ok(hold) => {
                run.reads.ok();
                hold.map_or(Hold::Clear, |_| Hold::Set)
            }
            Err(error) => {
                error!("PROTECTED_BLOB_HOLD_UNREADABLE server={server_id}: {error:?}");
                run.read_failed(&error);
                Hold::Unreadable // fail closed
            }
        }
    };
    holds.insert(server_id.to_string(), (hold, read_at));
    hold
}

/// Whether nothing of the server may be deleted now
async fn is_held<B: Backend>(
    backend: &B,
    server_id: &str,
    limits: &Limits,
    holds: &mut Holds,
    run: &mut Run,
) -> bool {
    let hold = server_hold(backend, server_id, limits, holds, run).await;
    hold != Hold::Clear
}

/// How long a `Deleted` row waits. A reason nobody has thought about does
/// not compile here.
///
/// A chunked row waits the day whatever its reason (wave-3 audit item 1).
/// The owner's release, the access pass or the reaper can release it while
/// a complete is between its extend and its mark; the assembly can then
/// land after the release, and its object has no other way out than this
/// row: arm (c) deletes it with the row, under the same hold checks.
/// Autumn refuses a `Completing` re-entry past half the grace after the
/// session's expiry, and the reaper aborts the upload of a released row
/// within the hour, so a day outlasts any late assembly.
fn sweep_age(row: &ProtectedChannelBlob) -> Duration {
    if row.chunked {
        return RECONCILED_SWEEP_AGE;
    }
    match &row.deleted_reason {
        None => RECONCILED_SWEEP_AGE,
        Some(ProtectedBlobDeletedReason::Reconciled) => RECONCILED_SWEEP_AGE,
        Some(
            ProtectedBlobDeletedReason::Orphan
            | ProtectedBlobDeletedReason::MessageGone
            | ProtectedBlobDeletedReason::ChannelDeleted
            | ProtectedBlobDeletedReason::Purged
            | ProtectedBlobDeletedReason::StorageLimit
            | ProtectedBlobDeletedReason::Aborted,
        ) => SWEEP_MIN_AGE,
    }
}

/// How long ago the row was marked: nothing changes a `Deleted` row after
/// that. Negative when the clock that marked it is ahead, which reads as
/// young.
fn deleted_for(row: &ProtectedChannelBlob, now: Timestamp) -> Duration {
    now.duration_since(row.updated_at)
}

fn old_enough(row: &ProtectedChannelBlob, now: Timestamp) -> bool {
    deleted_for(row, now) >= sweep_age(row)
}

/// What the sweep did with one row
enum Swept {
    Deleted,
    /// A legal hold covers it, or could not be read
    Held,
    /// Deleted too recently
    Young,
    /// Its path is not its own object's
    Corrupt,
    /// Not the row that was listed any more (swept by another replica, held)
    Changed,
    /// The object was not deleted, or not in time; the row stays
    ObjectFailed(Error),
    /// The row could not be read again; it stays
    ReadFailed(Error),
    /// The object is gone and the row could not be removed; it stays
    RowFailed(Error),
}

/// Whether the row's path is the one object it may delete
fn owns_its_object(row: &ProtectedChannelBlob) -> bool {
    row.path.starts_with(OBJECT_PREFIX)
        && row.path == ProtectedChannelBlob::object_path(&row.channel_id, &row.id)
}

/// Delete the row's object, within `limits.object_timeout`.
///
/// Dropping the delete at the timeout is safe: it is one idempotent request
/// with nothing to finish or undo (no lock, no session, no multipart upload),
/// made on a client of its own. The row is still `Deleted`, so a later sweep
/// asks again. Should the store carry the request out after all, it removes
/// an object nothing may read any more: `Deleted` is terminal, and a blob id,
/// so a path, is never used twice. A hold set in between comes too late for
/// it, as for any delete already on its way.
async fn delete_object<B: Backend>(
    backend: &B,
    row: &ProtectedChannelBlob,
    limits: &Limits,
) -> Result<()> {
    let delete = backend.delete_object(&row.bucket_id, &row.path);
    match timeout(limits.object_timeout, delete).await {
        Ok(result) => result,
        Err(_) => {
            error!(
                "PROTECTED_BLOB_OBJECT_DELETE_TIMEOUT blob={} bucket={}",
                row.id, row.bucket_id
            );
            Err(create_error!(InternalError))
        }
    }
}

/// Arm (c) for one row: its age, the legal hold, the row again, then the
/// object, then the row
async fn sweep_row<B: Backend>(
    backend: &B,
    row: &ProtectedChannelBlob,
    now: Timestamp,
    limits: &Limits,
    holds: &mut Holds,
    run: &mut Run,
) -> Swept {
    if !old_enough(row, now) {
        return Swept::Young;
    }
    if !owns_its_object(row) {
        return Swept::Corrupt;
    }
    if is_held(backend, &row.server_id, limits, holds, run).await {
        return Swept::Held;
    }

    // Listed rows are `Deleted` and unheld. A page takes a while, and S9 may
    // have put this row under hold since.
    let current = match backend.blob(row).await {
        Ok(current) => current,
        Err(error) => return Swept::ReadFailed(error),
    };
    run.reads.ok();
    if row.state != ProtectedBlobState::Deleted || current.as_ref() != Some(row) {
        return Swept::Changed;
    }
    if !current.is_some_and(|current| old_enough(&current, now)) {
        return Swept::Young;
    }

    // Reads again only when the answer above is `hold_age` old
    let held_now = is_held(backend, &row.server_id, limits, holds, run).await;
    if held_now {
        return Swept::Held;
    }
    if let Err(error) = delete_object(backend, row, limits).await {
        return Swept::ObjectFailed(error);
    }
    match backend.delete_row(&row.id).await {
        Ok(()) => Swept::Deleted,
        Err(error) => Swept::RowFailed(error),
    }
}

/// Arm (c)
async fn sweep<B: Backend>(
    backend: &B,
    now: Timestamp,
    limits: &Limits,
    cursor: &mut Option<(Timestamp, String)>,
) -> Counts {
    let mut run = Run::default();
    let mut holds = Holds::new();
    let mut failures_in_a_row = 0;
    // Rows acted on; those passed over are not
    let mut acted = 0;

    while let Some(limit) = limits.next_listing(run.counts.seen) {
        let page = match backend.sweep_page(cursor.clone(), limit).await {
            Ok(page) => page,
            Err(error) => {
                error!("PROTECTED_BLOB_SWEEP_PAGE_FAILED: {error:?}");
                run.read_failed(&error);
                *cursor = None;
                return run.counts;
            }
        };
        run.reads.ok();
        let last_page = (page.len() as i64) < limit;
        // A hold set since the last page counts
        holds.clear();

        for row in page {
            run.counts.seen += 1;
            // Oldest first: every row behind this one is too young as well
            if deleted_for(&row, now) < SWEEP_MIN_AGE {
                run.counts.young += 1;
                *cursor = None;
                return run.counts;
            }

            let swept = sweep_row(backend, &row, now, limits, &mut holds, &mut run).await;
            if !matches!(swept, Swept::Held | Swept::Young) {
                acted += 1;
            }
            match swept {
                Swept::Deleted => {
                    run.counts.done += 1;
                    run.writes.ok();
                    failures_in_a_row = 0;
                }
                Swept::Held => run.counts.held += 1,
                Swept::Young => run.counts.young += 1,
                Swept::Corrupt => {
                    error!(
                        "PROTECTED_BLOB_PATH_MISMATCH blob={} channel={}: the path is not the \
                         row's own object; nothing deleted",
                        row.id, row.channel_id
                    );
                    run.counts.corrupt += 1;
                }
                Swept::Changed => {}
                Swept::ObjectFailed(error) => {
                    error!(
                        "PROTECTED_BLOB_OBJECT_DELETE_FAILED blob={} bucket={}, the row stays: \
                         {error:?}",
                        row.id, row.bucket_id
                    );
                    run.counts.fail(&error);
                    failures_in_a_row += 1;
                }
                Swept::ReadFailed(error) => {
                    error!(
                        "PROTECTED_BLOB_SWEEP_FAILED blob={}, nothing deleted: {error:?}",
                        row.id
                    );
                    run.read_failed(&error);
                }
                Swept::RowFailed(error) => {
                    error!(
                        "PROTECTED_BLOB_SWEEP_FAILED blob={} bucket={}, the row stays: {error:?}",
                        row.id, row.bucket_id
                    );
                    run.write_failed(&error);
                }
            }
            *cursor = Some((row.updated_at, row.id));

            if failures_in_a_row >= limits.failures {
                error!(
                    "PROTECTED_BLOB_SWEEP_PAUSED: {failures_in_a_row} object deletes failed in a \
                     row; the rest waits for the next tick"
                );
                return run.counts;
            }
            if run.reads.open() || run.writes.open() {
                log_stopped("sweep");
                return run.counts;
            }
            if acted >= limits.cap {
                return run.counts;
            }
        }

        if last_page {
            *cursor = None;
            break;
        }
    }

    run.counts
}

/// Arm (d). `busy` holds the channels whose last recount gave up: one that
/// gives up again raises an alert, since its counters have then gone a whole
/// walk without the rows being asked.
async fn recount<B: Backend>(
    backend: &B,
    limits: &Limits,
    cursor: &mut Option<String>,
    busy: &mut HashSet<String>,
) -> Counts {
    let mut counts = Counts::default();

    while let Some(limit) = limits.next(counts.seen) {
        let page = match backend.storage_page(cursor.clone(), limit).await {
            Ok(page) => page,
            Err(error) => {
                error!("PROTECTED_STORAGE_PAGE_FAILED: {error:?}");
                counts.fail(&error);
                *cursor = None;
                return counts;
            }
        };
        let last_page = (page.len() as i64) < limit;

        for channel_id in page {
            counts.seen += 1;
            match backend.recount(&channel_id).await {
                Ok(ProtectedRecount::Unchanged | ProtectedRecount::Healed) => {
                    busy.remove(&channel_id);
                    counts.done += 1;
                }
                Ok(ProtectedRecount::GaveUp) => {
                    counts.busy += 1;
                    if busy.insert(channel_id.clone()) {
                        warn!(
                            "PROTECTED_STORAGE_RECOUNT_BUSY channel={channel_id}: not recounted, \
                             retrying next tick"
                        );
                    } else {
                        backend.alert(&format!(
                            "PROTECTED_STORAGE_RECOUNT_BUSY channel={channel_id}: not recounted \
                             on two walks in a row"
                        ));
                    }
                }
                Err(error) => {
                    error!(
                        "PROTECTED_STORAGE_RECOUNT_FAILED channel={channel_id}, retrying next \
                         tick: {error:?}"
                    );
                    counts.fail(&error);
                }
            }
            *cursor = Some(channel_id);
        }

        if last_page {
            *cursor = None;
            break;
        }
    }

    counts
}

#[cfg(test)]
mod tests {
    //! Database tests run on the driver `TEST_DB` names, REFERENCE and
    //! MONGODB (never without it: `DatabaseInfo::Test` panics rather than
    //! reach the configured database). No test reaches an object store.

    use std::cell::{Cell, RefCell};

    use revolt_database::{
        mongodb::bson::{doc, Document},
        test_teardown::TestDatabaseGuard,
        ChannelEntitlementSource, DatabaseInfo, ProtectedChannelStorage,
    };

    use super::*;

    const SERVER: &str = "01PCBSERVER0000000000000A0";
    const OTHER_SERVER: &str = "01PCBSERVER0000000000000B0";
    const CHANNEL: &str = "01PCBCHANNEL000000000000A0";
    const OTHER_CHANNEL: &str = "01PCBCHANNEL000000000000B0";
    /// Never stored: the channel of a deleted channel's rows
    const GONE_CHANNEL: &str = "01PCBCHANNEL000000000000C0";
    const USER: &str = "01PCBUSER00000000000000000";
    const DEVICE: &str = "00000000000000000000000000000001";

    /// Older than every age the default settings name (6 hours, 10 minutes)
    const OLD: i64 = 24 * 60;

    /// Small pages, so the tests walk more than one
    const SMALL: Limits = Limits {
        page: 2,
        cap: 1_000,
        ..LIMITS
    };

    /// One page holds every row
    const WIDE: Limits = Limits { page: 50, ..SMALL };

    /// Past every age of the sweep
    const LATER: Duration = Duration::hours(25);

    /// A fresh test database on the driver `TEST_DB` names, in the harness
    /// name shape the guard drops when the test ends, panics included
    async fn test_db() -> (Database, TestDatabaseGuard) {
        let suffix = 1_000_000 + (ulid::Ulid::new().random() % 9_000_000);
        let db = DatabaseInfo::Test(format!("revolt_test_{suffix}"))
            .connect()
            .await
            .expect("test database");
        let guard = TestDatabaseGuard::arm(&db).await;
        (db, guard)
    }

    fn minutes_ago(minutes: i64) -> Timestamp {
        Timestamp::now_utc()
            .checked_sub(Duration::minutes(minutes))
            .expect("timestamp")
    }

    fn new_id() -> String {
        ulid::Ulid::new().to_string()
    }

    /// `row` with the id `n`, which puts it at that place of the walk
    fn numbered(n: usize, row: ProtectedChannelBlob) -> ProtectedChannelBlob {
        let id = format!("01PCBROW{n:018}");
        ProtectedChannelBlob {
            path: ProtectedChannelBlob::object_path(&row.channel_id, &id),
            id,
            ..row
        }
    }

    /// A `Deleted` row with this reason, deleted `age` minutes ago
    fn deleted(reason: Option<ProtectedBlobDeletedReason>, age: i64) -> ProtectedChannelBlob {
        ProtectedChannelBlob {
            deleted_reason: reason,
            ..blob(CHANNEL, ProtectedBlobState::Deleted, age)
        }
    }

    /// A row of `channel_id` in `state`, last changed `age` minutes ago
    fn blob(channel_id: &str, state: ProtectedBlobState, age: i64) -> ProtectedChannelBlob {
        let id = new_id();
        let deleted_reason =
            (state == ProtectedBlobState::Deleted).then_some(ProtectedBlobDeletedReason::Purged);
        ProtectedChannelBlob {
            path: ProtectedChannelBlob::object_path(channel_id, &id),
            id,
            channel_id: channel_id.to_string(),
            server_id: SERVER.to_string(),
            uploader_user_id: USER.to_string(),
            uploader_device_id: DEVICE.to_string(),
            size: 10,
            bucket_id: "test-bucket".to_string(),
            chunked: false,
            state,
            message_id: None,
            deleted_reason,
            held: false,
            reserved_until: None,
            created_at: minutes_ago(age),
            updated_at: minutes_ago(age),
            pool: None,
        }
    }

    /// An `Attached` row
    fn attached(channel_id: &str, message_id: &str, age: i64) -> ProtectedChannelBlob {
        ProtectedChannelBlob {
            message_id: Some(message_id.to_string()),
            ..blob(channel_id, ProtectedBlobState::Attached, age)
        }
    }

    async fn put(db: &Database, row: &ProtectedChannelBlob) {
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
                    .expect("blob");
            }
        }
    }

    async fn set_held(db: &Database, id: &str) {
        match db {
            Database::Reference(reference) => {
                reference
                    .protected_channel_blobs
                    .lock()
                    .await
                    .get_mut(id)
                    .expect("blob")
                    .held = true;
            }
            Database::MongoDb(mongo) => {
                let result = mongo
                    .col::<Document>("protected_channel_blobs")
                    .update_one(doc! { "_id": id }, doc! { "$set": { "held": true } })
                    .await
                    .expect("held");
                assert_eq!(result.matched_count, 1);
            }
        }
    }

    async fn remove(db: &Database, id: &str) {
        match db {
            Database::Reference(reference) => {
                reference.protected_channel_blobs.lock().await.remove(id);
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<Document>("protected_channel_blobs")
                    .delete_one(doc! { "_id": id })
                    .await
                    .expect("remove");
            }
        }
    }

    /// The stored row, by id alone
    async fn stored(db: &Database, id: &str) -> Option<ProtectedChannelBlob> {
        match db {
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
                .expect("blob"),
        }
    }

    async fn state(db: &Database, row: &ProtectedChannelBlob) -> Option<ProtectedBlobState> {
        stored(db, &row.id).await.map(|row| row.state)
    }

    async fn reason(
        db: &Database,
        row: &ProtectedChannelBlob,
    ) -> Option<ProtectedBlobDeletedReason> {
        stored(db, &row.id).await.and_then(|row| row.deleted_reason)
    }

    /// `(used, reserved)` of a channel
    async fn counters(db: &Database, channel_id: &str) -> (i64, i64) {
        let storage = db
            .fetch_protected_storage(channel_id)
            .await
            .expect("storage");
        (storage.used, storage.reserved)
    }

    /// A message of `channel_id` listing `blob_ids`, straight into the store
    async fn message(db: &Database, id: &str, channel_id: &str, blob_ids: &[&str]) {
        let message = Message {
            id: id.to_string(),
            channel: channel_id.to_string(),
            author: USER.to_string(),
            blob_ids: Some(blob_ids.iter().map(|id| id.to_string()).collect()),
            ..Default::default()
        };
        match db {
            Database::Reference(reference) => {
                reference
                    .messages
                    .lock()
                    .await
                    .insert(message.id.clone(), message);
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<Message>("messages")
                    .insert_one(&message)
                    .await
                    .expect("message");
            }
        }
    }

    async fn channel(db: &Database, id: &str) {
        let channel: Channel = serde_json::from_value(serde_json::json!({
            "channel_type": "TextChannel",
            "_id": id,
            "server": SERVER,
            "name": "files",
            "protected": true,
        }))
        .expect("channel");
        db.insert_channel(&channel).await.expect("channel");
    }

    async fn entitlement(db: &Database, channel_id: &str, state: ChannelEntitlementState) {
        let entitlement = ChannelEntitlement {
            id: new_id(),
            channel_id: channel_id.to_string(),
            server_id: SERVER.to_string(),
            source: ChannelEntitlementSource::Crowdfund,
            slot_cap: 10,
            device_cap: None,
            state,
            granted_by: USER.to_string(),
            created_at: minutes_ago(OLD),
            server_scope: false,
        };
        match db {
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
    }

    /// `CHANNEL`, protected and paid for
    async fn live_channel(db: &Database) {
        channel(db, CHANNEL).await;
        entitlement(db, CHANNEL, ChannelEntitlementState::Active).await;
    }

    async fn hold(db: &Database, server_id: &str) {
        db.set_server_legal_hold(&ServerLegalHold {
            id: server_id.to_string(),
            set_at: minutes_ago(1),
            set_by: USER.to_string(),
            note: None,
        })
        .await
        .expect("hold");
    }

    /// Overwrite the channel's storage counters
    async fn corrupt_storage(db: &Database, channel_id: &str, used: i64) {
        let storage = ProtectedChannelStorage {
            used,
            ..ProtectedChannelStorage::empty(channel_id)
        };
        match db {
            Database::Reference(reference) => {
                reference
                    .protected_channel_storage
                    .lock()
                    .await
                    .insert(storage.id.clone(), storage);
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<ProtectedChannelStorage>("protected_channel_storage")
                    .replace_one(doc! { "_id": channel_id }, &storage)
                    .upsert(true)
                    .await
                    .expect("storage");
            }
        }
    }

    /// What happens once an object is deleted
    enum AfterObject {
        /// This server goes under legal hold
        Hold(&'static str),
        /// The hold of this server cannot be read any more
        HoldUnreadable(&'static str),
    }

    /// The database as it is, an object store that records, a clock to set,
    /// and failures on demand
    struct Fake<'a> {
        live: Live<'a>,
        /// How far the clock is ahead
        ahead: Cell<Duration>,
        /// Every alert raised
        alerts: RefCell<Vec<String>>,
        /// Objects whose delete never returns
        hung: RefCell<HashSet<String>>,
        after_object: Option<AfterObject>,
        /// This server goes under legal hold when a row is read again
        hold_on_read: Option<&'static str>,
        /// Calls that fail, as `<call>:<id>`
        bad: RefCell<HashSet<String>>,
        /// Calls that fail the first time only
        bad_once: RefCell<HashSet<String>>,
        /// Messages the first read misses
        absent_once: RefCell<HashSet<String>>,
        /// Every object deleted, and whether its row was still stored
        objects: RefCell<Vec<(String, bool)>>,
        /// The messages of every mark, failed or not
        marks: RefCell<Vec<Vec<String>>>,
        /// Store this message, listing this blob, once a batch mark failed
        appears: Option<(String, String)>,
        /// Every legal hold read
        hold_reads: RefCell<Vec<String>>,
        /// Claim this row for this message once it has been listed as stale
        claim_listed: Option<(ProtectedChannelBlob, String)>,
        /// Remove this row once its page has been listed
        remove_listed: Option<String>,
        /// Put this row under hold once it has been listed for the sweep
        hold_listed: Option<String>,
        /// Channels whose recount gives up
        busy: RefCell<HashSet<String>>,
        /// Extend this chunked row to this deadline once the idle pass has
        /// listed it, as a complete does (N3)
        extend_listed: Option<(String, Timestamp)>,
        /// The access answer for every chunked row; `None` asks the store
        keeps: Cell<Option<bool>>,
        /// The access answer for single rows, before `keeps`
        access: RefCell<HashMap<String, bool>>,
    }

    impl<'a> Fake<'a> {
        fn new(db: &'a Database) -> Fake<'a> {
            Fake {
                live: Live { db },
                ahead: Cell::new(Duration::ZERO),
                alerts: Default::default(),
                hung: Default::default(),
                after_object: None,
                hold_on_read: None,
                bad: Default::default(),
                bad_once: Default::default(),
                absent_once: Default::default(),
                objects: Default::default(),
                marks: Default::default(),
                appears: None,
                hold_reads: Default::default(),
                claim_listed: None,
                remove_listed: None,
                hold_listed: None,
                busy: Default::default(),
                extend_listed: None,
                keeps: Cell::new(None),
                access: Default::default(),
            }
        }

        fn fail(&self, call: impl Into<String>) {
            self.bad.borrow_mut().insert(call.into());
        }

        fn heal(&self) {
            self.bad.borrow_mut().clear();
        }

        /// Set the clock this far ahead of the real one
        fn later(&self, by: Duration) {
            self.ahead.set(by);
        }

        fn check(&self, call: String) -> Result<()> {
            if self.bad.borrow().contains(&call) || self.bad_once.borrow_mut().remove(&call) {
                return Err(create_error!(InternalError));
            }
            Ok(())
        }

        /// The paths deleted, in order
        fn deleted(&self) -> Vec<String> {
            self.objects
                .borrow()
                .iter()
                .map(|(path, _)| path.clone())
                .collect()
        }

        async fn tick(&self) -> Report {
            self.tick_from(&SMALL, &mut Cursors::default()).await
        }

        async fn tick_from(&self, limits: &Limits, cursors: &mut Cursors) -> Report {
            tick(self, &ProtectedChannelFeatures::default(), limits, cursors).await
        }
    }

    impl Backend for Fake<'_> {
        fn db(&self) -> &Database {
            self.live.db
        }

        fn now(&self) -> Timestamp {
            Timestamp::now_utc()
                .checked_add(self.ahead.get())
                .expect("timestamp")
        }

        fn alert(&self, message: &str) {
            self.alerts.borrow_mut().push(message.to_string());
        }

        async fn stale_page(
            &self,
            older_than: Timestamp,
            after: Option<(Timestamp, String)>,
            limit: i64,
        ) -> Result<Vec<ProtectedChannelBlob>> {
            self.check("page:stale".to_string())?;
            let page = self.live.stale_page(older_than, after, limit).await?;
            if let Some((row, message_id)) = &self.claim_listed {
                if page.iter().any(|listed| listed.id == row.id) {
                    self.db()
                        .claim_protected_blobs(
                            &row.channel_id,
                            &row.uploader_user_id,
                            &row.uploader_device_id,
                            message_id,
                            std::slice::from_ref(&row.id),
                        )
                        .await
                        .expect("claim");
                }
            }
            if let Some(id) = &self.remove_listed {
                remove(self.db(), id).await;
            }
            Ok(page)
        }

        async fn attached_page(
            &self,
            older_than: Timestamp,
            after: Option<String>,
            limit: i64,
        ) -> Result<Vec<ProtectedChannelBlob>> {
            self.check("page:attached".to_string())?;
            self.live.attached_page(older_than, after, limit).await
        }

        async fn sweep_page(
            &self,
            after: Option<(Timestamp, String)>,
            limit: i64,
        ) -> Result<Vec<ProtectedChannelBlob>> {
            self.check("page:sweep".to_string())?;
            let page = self.live.sweep_page(after, limit).await?;
            if let Some(id) = &self.hold_listed {
                if page.iter().any(|listed| &listed.id == id) {
                    set_held(self.db(), id).await;
                }
            }
            if let Some(id) = &self.remove_listed {
                remove(self.db(), id).await;
            }
            Ok(page)
        }

        async fn mark_orphan(&self, id: &str) -> Result<()> {
            self.check(format!("orphan:{id}"))?;
            self.live.mark_orphan(id).await
        }

        async fn idle_page(
            &self,
            now: Timestamp,
            after: Option<(Timestamp, String)>,
            limit: i64,
        ) -> Result<Vec<ProtectedChannelBlob>> {
            self.check("page:idle".to_string())?;
            let page = self.live.idle_page(now, after, limit).await?;
            if let Some((id, until)) = &self.extend_listed {
                if page.iter().any(|listed| &listed.id == id) {
                    let extended = self
                        .db()
                        .extend_protected_blob_reservation(id, Timestamp::now_utc(), *until)
                        .await
                        .expect("extend");
                    assert!(extended, "the extension lost");
                }
            }
            Ok(page)
        }

        async fn mark_idle(&self, id: &str, now: Timestamp, day: i32) -> Result<bool> {
            self.check(format!("idle:{id}"))?;
            self.live.mark_idle(id, now, day).await
        }

        async fn chunked_page(
            &self,
            after_id: Option<String>,
            limit: i64,
        ) -> Result<Vec<ProtectedChannelBlob>> {
            self.check("page:access".to_string())?;
            self.live.chunked_page(after_id, limit).await
        }

        async fn keeps_access(&self, row: &ProtectedChannelBlob) -> Result<bool> {
            self.check(format!("access:{}", row.id))?;
            if let Some(keeps) = self.access.borrow().get(&row.id) {
                return Ok(*keeps);
            }
            if let Some(keeps) = self.keeps.get() {
                return Ok(keeps);
            }
            self.live.keeps_access(row).await
        }

        async fn release_chunked(
            &self,
            id: &str,
            reason: ProtectedBlobDeletedReason,
            day: i32,
        ) -> Result<bool> {
            self.check(format!("release:{id}"))?;
            self.live.release_chunked(id, reason, day).await
        }

        /// Fails whole when one of its messages is bad, as the driver does
        async fn mark(
            &self,
            message_ids: &[String],
            reason: ProtectedBlobDeletedReason,
        ) -> Result<u64> {
            self.marks.borrow_mut().push(message_ids.to_vec());
            for id in message_ids {
                if let Err(error) = self.check(format!("mark:{id}")) {
                    if let Some((message_id, blob_id)) = &self.appears {
                        if message_ids.len() > 1 {
                            message(self.db(), message_id, CHANNEL, &[blob_id]).await;
                        }
                    }
                    return Err(error);
                }
            }
            self.live.mark(message_ids, reason).await
        }

        async fn blob(&self, row: &ProtectedChannelBlob) -> Result<Option<ProtectedChannelBlob>> {
            self.check(format!("blob:{}", row.id))?;
            if let Some(server_id) = self.hold_on_read {
                hold(self.db(), server_id).await;
            }
            self.live.blob(row).await
        }

        async fn message(&self, id: &str) -> Result<Option<Message>> {
            self.check(format!("message:{id}"))?;
            if self.absent_once.borrow_mut().remove(id) {
                return Ok(None);
            }
            self.live.message(id).await
        }

        async fn channel(&self, id: &str) -> Result<Option<Channel>> {
            self.check(format!("channel:{id}"))?;
            self.live.channel(id).await
        }

        async fn entitlement(&self, channel_id: &str) -> Result<Option<ChannelEntitlement>> {
            self.check(format!("entitlement:{channel_id}"))?;
            self.live.entitlement(channel_id).await
        }

        async fn legal_hold(&self, server_id: &str) -> Result<Option<ServerLegalHold>> {
            self.hold_reads.borrow_mut().push(server_id.to_string());
            self.check(format!("hold:{server_id}"))?;
            self.live.legal_hold(server_id).await
        }

        async fn delete_object(&self, bucket_id: &str, path: &str) -> Result<()> {
            assert_eq!(bucket_id, "test-bucket");
            self.check(format!("object:{path}"))?;
            let hung = self.hung.borrow().contains(path);
            if hung {
                std::future::pending::<()>().await;
            }
            let id = path.rsplit('/').next().unwrap_or_default();
            let row_stored = stored(self.db(), id).await.is_some();
            self.objects
                .borrow_mut()
                .push((path.to_string(), row_stored));
            match self.after_object {
                Some(AfterObject::Hold(server_id)) => hold(self.db(), server_id).await,
                Some(AfterObject::HoldUnreadable(server_id)) => {
                    self.fail(format!("hold:{server_id}"))
                }
                None => {}
            }
            Ok(())
        }

        async fn delete_row(&self, id: &str) -> Result<()> {
            self.check(format!("row:{id}"))?;
            self.live.delete_row(id).await
        }

        async fn recount(&self, channel_id: &str) -> Result<ProtectedRecount> {
            self.check(format!("recount:{channel_id}"))?;
            if self.busy.borrow().contains(channel_id) {
                return Ok(ProtectedRecount::GaveUp);
            }
            self.live.recount(channel_id).await
        }
    }

    /// Arm (a): idle `Reserved` and `Uploaded` rows past the 6 hours go, the
    /// younger ones stay, and the bytes of the gone are released
    #[tokio::test]
    async fn orphans_go_only_past_the_limit() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;

        let old = [
            blob(CHANNEL, ProtectedBlobState::Reserved, 6 * 60 + 1),
            blob(CHANNEL, ProtectedBlobState::Uploaded, 6 * 60 + 1),
            blob(CHANNEL, ProtectedBlobState::Uploaded, OLD),
        ];
        let young = [
            blob(CHANNEL, ProtectedBlobState::Reserved, 6 * 60 - 1),
            blob(CHANNEL, ProtectedBlobState::Uploaded, 6 * 60 - 1),
            blob(CHANNEL, ProtectedBlobState::Uploaded, 0),
        ];
        for row in old.iter().chain(&young) {
            put(&db, row).await;
        }
        corrupt_storage(&db, CHANNEL, 999).await;

        let fake = Fake::new(&db);
        fake.fail("page:sweep");
        let report = fake.tick().await;

        assert_eq!((report.orphans.seen, report.orphans.done), (3, 3));
        assert_eq!(report.orphans.failed, 0);
        for row in &old {
            assert_eq!(
                reason(&db, row).await,
                Some(ProtectedBlobDeletedReason::Orphan)
            );
        }
        for row in &young {
            assert_eq!(state(&db, row).await, Some(row.state.clone()));
        }
        assert_eq!(counters(&db, CHANNEL).await, (20, 10));
    }

    /// A claim that lands after the row was listed wins, quietly
    #[tokio::test]
    async fn an_orphan_claimed_first_survives() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;

        let row = blob(CHANNEL, ProtectedBlobState::Uploaded, OLD);
        put(&db, &row).await;
        let message_id = new_id();
        message(&db, &message_id, CHANNEL, &[&row.id]).await;

        let mut fake = Fake::new(&db);
        fake.claim_listed = Some((row.clone(), message_id.clone()));
        let report = fake.tick().await;

        assert_eq!((report.orphans.seen, report.orphans.done), (1, 0));
        assert_eq!(report.orphans.failed, 0);
        let kept = stored(&db, &row.id).await.expect("row");
        assert_eq!(kept.state, ProtectedBlobState::Attached);
        assert_eq!(kept.message_id, Some(message_id));
        assert_eq!(kept.deleted_reason, None);

        // Nor is it taken once the sweep could
        fake.claim_listed = None;
        fake.later(LATER);
        fake.tick().await;
        assert!(fake.deleted().is_empty());
    }

    /// A row gone since it was listed is no failure
    #[tokio::test]
    async fn an_orphan_gone_first_is_skipped() {
        let (db, _guard) = test_db().await;
        let gone = blob(CHANNEL, ProtectedBlobState::Reserved, OLD);
        let orphan = blob(CHANNEL, ProtectedBlobState::Reserved, OLD - 1);
        put(&db, &gone).await;
        put(&db, &orphan).await;

        let mut fake = Fake::new(&db);
        fake.remove_listed = Some(gone.id.clone());
        fake.fail("page:sweep");
        let report = fake.tick().await;

        assert_eq!((report.orphans.seen, report.orphans.done), (2, 1));
        assert_eq!(report.orphans.failed, 0);
        assert_eq!(
            reason(&db, &orphan).await,
            Some(ProtectedBlobDeletedReason::Orphan)
        );
    }

    /// Arm (b): each cause, and one reason for all of them
    #[tokio::test]
    async fn each_gone_cause_marks_as_reconciled() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let (no_entitlement, tombstone) = (new_id(), new_id());
        channel(&db, &no_entitlement).await;
        channel(&db, &tombstone).await;
        entitlement(&db, &tombstone, ChannelEntitlementState::Deleted).await;

        let mut rows = vec![(attached(CHANNEL, &new_id(), OLD), Cause::NoMessage)];
        for (channel_id, cause) in [
            (GONE_CHANNEL, Cause::NoChannel),
            (no_entitlement.as_str(), Cause::NoEntitlement),
            (tombstone.as_str(), Cause::EntitlementDeleted),
        ] {
            let message_id = new_id();
            let row = attached(channel_id, &message_id, OLD);
            message(&db, &message_id, channel_id, &[&row.id]).await;
            rows.push((row, cause));
        }
        let message_id = new_id();
        let kept = attached(CHANNEL, &message_id, OLD);
        message(&db, &message_id, CHANNEL, &[&kept.id]).await;
        put(&db, &kept).await;
        for (row, _) in &rows {
            put(&db, row).await;
        }

        let fake = Fake::new(&db);
        fake.fail("page:sweep");
        for (row, cause) in &rows {
            let verdict = judge(&fake, row).await.expect("a verdict");
            assert_eq!(verdict, Verdict::Gone(*cause));
        }
        let report = fake.tick().await;

        assert_eq!((report.attached.seen, report.attached.done), (5, 4));
        assert_eq!((report.attached.failed, report.attached.corrupt), (0, 0));
        for (row, _) in &rows {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Deleted));
            assert_eq!(
                reason(&db, row).await,
                Some(ProtectedBlobDeletedReason::Reconciled)
            );
        }
        assert_eq!(state(&db, &kept).await, Some(ProtectedBlobState::Attached));
    }

    /// Every live entitlement state keeps a listed blob
    #[tokio::test]
    async fn a_listed_blob_is_kept_in_every_live_state() {
        let (db, _guard) = test_db().await;
        let mut rows = Vec::new();
        for live in [
            ChannelEntitlementState::Active,
            ChannelEntitlementState::Grace,
            ChannelEntitlementState::Frozen,
        ] {
            let channel_id = new_id();
            channel(&db, &channel_id).await;
            entitlement(&db, &channel_id, live).await;
            let message_id = new_id();
            let row = attached(&channel_id, &message_id, OLD);
            message(&db, &message_id, &channel_id, &[&row.id]).await;
            put(&db, &row).await;
            rows.push(row);
        }

        let fake = Fake::new(&db);
        let report = fake.tick().await;

        assert_eq!((report.attached.seen, report.attached.done), (3, 0));
        assert_eq!((report.attached.failed, report.attached.corrupt), (0, 0));
        for row in &rows {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Attached));
        }

        fake.later(LATER);
        fake.tick().await;
        assert!(fake.deleted().is_empty());
    }

    /// A row its message does not list is left alone and counted
    #[tokio::test]
    async fn a_blob_its_message_does_not_list_is_kept() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;

        let message_id = new_id();
        let row = attached(CHANNEL, &message_id, OLD);
        message(&db, &message_id, CHANNEL, &[&new_id()]).await;
        put(&db, &row).await;

        let fake = Fake::new(&db);
        let report = fake.tick().await;

        assert_eq!((report.attached.done, report.attached.corrupt), (0, 1));
        assert_eq!(report.attached.failed, 0);
        assert_eq!(state(&db, &row).await, Some(ProtectedBlobState::Attached));
    }

    /// So is a row whose message is in another channel, also when the row's
    /// own channel is gone, and a row with no message id
    #[tokio::test]
    async fn a_blob_of_another_channel_than_its_message_is_kept() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        channel(&db, OTHER_CHANNEL).await;
        entitlement(&db, OTHER_CHANNEL, ChannelEntitlementState::Active).await;

        let message_id = new_id();
        let here = attached(OTHER_CHANNEL, &message_id, OLD);
        let gone = attached(GONE_CHANNEL, &message_id, OLD);
        message(&db, &message_id, CHANNEL, &[&here.id, &gone.id]).await;
        let unbound = blob(CHANNEL, ProtectedBlobState::Attached, OLD);
        for row in [&here, &gone, &unbound] {
            put(&db, row).await;
        }

        let fake = Fake::new(&db);
        let report = fake.tick().await;

        assert_eq!((report.attached.done, report.attached.corrupt), (0, 3));
        for row in [&here, &gone, &unbound] {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Attached));
        }
    }

    /// A failed message read is not "gone"; the rest of the page is judged,
    /// and the row is taken once the read works
    #[tokio::test]
    async fn a_failed_message_read_is_not_gone() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let message_id = new_id();
        let unread = attached(CHANNEL, &message_id, OLD);
        let gone = attached(CHANNEL, &new_id(), OLD);
        put(&db, &unread).await;
        put(&db, &gone).await;

        let fake = Fake::new(&db);
        fake.fail("page:sweep");
        fake.fail(format!("message:{message_id}"));
        let report = fake.tick().await;

        assert_eq!((report.attached.done, report.attached.failed), (1, 1));
        assert_eq!(
            state(&db, &unread).await,
            Some(ProtectedBlobState::Attached)
        );
        assert_eq!(state(&db, &gone).await, Some(ProtectedBlobState::Deleted));

        fake.heal();
        fake.tick().await;
        assert_eq!(state(&db, &unread).await, Some(ProtectedBlobState::Deleted));
        fake.later(LATER);
        fake.tick().await;
        assert_eq!(state(&db, &unread).await, None);
    }

    /// Nor is a failed channel read, nor a failed entitlement read
    #[tokio::test]
    async fn a_failed_channel_or_entitlement_read_is_not_gone() {
        let (db, _guard) = test_db().await;
        channel(&db, OTHER_CHANNEL).await;

        let mut rows = Vec::new();
        for channel_id in [GONE_CHANNEL, OTHER_CHANNEL] {
            let message_id = new_id();
            let row = attached(channel_id, &message_id, OLD);
            message(&db, &message_id, channel_id, &[&row.id]).await;
            put(&db, &row).await;
            rows.push(row);
        }

        let fake = Fake::new(&db);
        fake.fail(format!("channel:{GONE_CHANNEL}"));
        fake.fail(format!("entitlement:{OTHER_CHANNEL}"));
        let report = fake.tick().await;

        assert_eq!((report.attached.done, report.attached.failed), (0, 2));
        for row in &rows {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Attached));
        }

        // Both are gone once they can be read
        fake.heal();
        assert_eq!(fake.tick().await.attached.done, 2);
    }

    /// The mark works by message: a row whose read failed keeps its sibling
    #[tokio::test]
    async fn an_unread_row_keeps_the_others_of_its_message() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let message_id = new_id();
        let rows = [
            attached(CHANNEL, &message_id, OLD),
            attached(CHANNEL, &message_id, OLD),
        ];
        for row in &rows {
            put(&db, row).await;
        }

        let fake = Fake::new(&db);
        fake.bad_once
            .borrow_mut()
            .insert(format!("message:{message_id}"));
        let report = fake.tick().await;

        assert_eq!((report.attached.done, report.attached.failed), (0, 1));
        for row in &rows {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Attached));
        }
    }

    /// A row that is not gone any more right before the mark is kept
    #[tokio::test]
    async fn a_row_is_judged_again_before_the_mark() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let message_id = new_id();
        let row = attached(CHANNEL, &message_id, OLD);
        message(&db, &message_id, CHANNEL, &[&row.id]).await;
        put(&db, &row).await;

        let fake = Fake::new(&db);
        fake.absent_once.borrow_mut().insert(message_id);
        let report = fake.tick().await;

        assert!(fake.absent_once.borrow().is_empty(), "the miss was read");
        assert_eq!(report.attached.done, 0);
        assert_eq!(state(&db, &row).await, Some(ProtectedBlobState::Attached));
    }

    /// `n` gone rows of `CHANNEL`, each of its own missing message
    async fn gone_messages(db: &Database, n: usize) -> Vec<ProtectedChannelBlob> {
        live_channel(db).await;
        let mut rows = Vec::new();
        for _ in 0..n {
            let row = attached(CHANNEL, &new_id(), OLD);
            put(db, &row).await;
            rows.push(row);
        }
        rows
    }

    fn message_of(row: &ProtectedChannelBlob) -> String {
        row.message_id.clone().expect("a message id")
    }

    /// One message that cannot be marked does not block the rest of its batch
    #[tokio::test]
    async fn a_bad_message_does_not_block_its_batch() {
        let (db, _guard) = test_db().await;
        let rows = gone_messages(&db, 4).await;

        let fake = Fake::new(&db);
        fake.fail("page:sweep");
        fake.fail(format!("mark:{}", message_of(&rows[1])));
        let report = fake.tick_from(&WIDE, &mut Cursors::default()).await;

        assert_eq!((report.attached.done, report.attached.failed), (3, 1));
        for (index, row) in rows.iter().enumerate() {
            let expected = match index {
                1 => ProtectedBlobState::Attached,
                _ => ProtectedBlobState::Deleted,
            };
            assert_eq!(state(&db, row).await, Some(expected), "row {index}");
            let why = (index != 1).then_some(ProtectedBlobDeletedReason::Reconciled);
            assert_eq!(reason(&db, row).await, why, "row {index}");
        }
        let sizes: Vec<usize> = fake.marks.borrow().iter().map(Vec::len).collect();
        assert_eq!(sizes, [4, 1, 1, 1, 1]);

        fake.heal();
        assert_eq!(fake.tick().await.attached.done, 1);
    }

    /// Marks that all fail stop the one-by-one calls after 5, and the next
    /// batch of the tick is tried whole only
    #[tokio::test]
    async fn marks_that_all_fail_are_not_multiplied() {
        let (db, _guard) = test_db().await;
        let rows = gone_messages(&db, MARK_BATCH + 3).await;

        let fake = Fake::new(&db);
        for row in &rows {
            fake.fail(format!("mark:{}", message_of(row)));
        }
        let report = fake.tick_from(&WIDE, &mut Cursors::default()).await;

        let sizes: Vec<usize> = fake.marks.borrow().iter().map(Vec::len).collect();
        assert_eq!(sizes, [MARK_BATCH, 1, 1, 1, 1, 1, 3]);
        assert_eq!((report.attached.done, report.attached.failed), (0, 6));
        for row in &rows {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Attached));
        }
    }

    /// A row that is not gone any more when its batch has failed is kept
    #[tokio::test]
    async fn a_row_is_judged_again_after_its_batch_failed() {
        let (db, _guard) = test_db().await;
        let rows = gone_messages(&db, 2).await;

        let mut fake = Fake::new(&db);
        fake.fail("page:sweep");
        fake.fail(format!("mark:{}", message_of(&rows[0])));
        fake.appears = Some((message_of(&rows[1]), rows[1].id.clone()));
        let report = fake.tick().await;

        assert_eq!((report.attached.done, report.attached.failed), (0, 1));
        for row in &rows {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Attached));
        }
    }

    /// A row younger than the grace (10 minutes) is never judged
    #[tokio::test]
    async fn the_grace_is_respected() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let young = attached(CHANNEL, &new_id(), 9);
        let old = attached(CHANNEL, &new_id(), 11);
        put(&db, &young).await;
        put(&db, &old).await;

        let fake = Fake::new(&db);
        fake.fail("page:sweep");
        let report = fake.tick().await;

        assert_eq!((report.attached.seen, report.attached.done), (1, 1));
        assert_eq!(state(&db, &young).await, Some(ProtectedBlobState::Attached));
        assert_eq!(state(&db, &old).await, Some(ProtectedBlobState::Deleted));
    }

    /// Every arm leaves a held row as it is
    #[tokio::test]
    async fn held_rows_are_untouched_by_every_arm() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let rows = [
            blob(CHANNEL, ProtectedBlobState::Reserved, OLD),
            blob(CHANNEL, ProtectedBlobState::Uploaded, OLD),
            attached(CHANNEL, &new_id(), OLD),
            attached(GONE_CHANNEL, &new_id(), OLD),
            blob(CHANNEL, ProtectedBlobState::Deleted, OLD),
        ];
        for row in &rows {
            put(&db, row).await;
            set_held(&db, &row.id).await;
        }
        // The held sibling of an unheld row of the same message
        let message_id = new_id();
        let held = attached(CHANNEL, &message_id, OLD);
        let unheld = attached(CHANNEL, &message_id, OLD);
        put(&db, &held).await;
        set_held(&db, &held.id).await;
        put(&db, &unheld).await;

        let fake = Fake::new(&db);
        let report = fake.tick().await;

        assert_eq!(report.orphans, Counts::default());
        assert_eq!((report.attached.seen, report.attached.done), (1, 1));
        fake.later(LATER);
        let report = fake.tick().await;

        assert_eq!(report.orphans, Counts::default());
        assert_eq!(report.attached, Counts::default());
        assert_eq!((report.sweep.seen, report.sweep.done), (1, 1));
        for row in rows.iter().chain([&held]) {
            let kept = stored(&db, &row.id).await.expect("a held row stays");
            assert_eq!(kept.state, row.state);
            assert_eq!(kept.deleted_reason, row.deleted_reason);
        }
        assert_eq!(state(&db, &unheld).await, None);
        assert_eq!(fake.deleted(), vec![unheld.path.clone()]);
        // Reserved 10; Uploaded 10 and the two held Attached rows
        assert_eq!(counters(&db, CHANNEL).await, (30, 10));
    }

    /// A hold (S9) set after the row was listed stops the sweep of that row
    #[tokio::test]
    async fn a_row_held_since_it_was_listed_is_not_swept() {
        let (db, _guard) = test_db().await;
        let held = blob(CHANNEL, ProtectedBlobState::Deleted, OLD);
        let other = blob(CHANNEL, ProtectedBlobState::Deleted, OLD - 1);
        put(&db, &held).await;
        put(&db, &other).await;

        let mut fake = Fake::new(&db);
        fake.hold_listed = Some(held.id.clone());
        let report = fake.tick().await;

        assert_eq!((report.sweep.seen, report.sweep.done), (2, 1));
        assert_eq!(report.sweep.failed, 0);
        assert!(stored(&db, &held.id).await.is_some());
        assert_eq!(fake.deleted(), vec![other.path.clone()]);
    }

    /// A row another replica swept since it was listed is skipped quietly
    #[tokio::test]
    async fn a_row_swept_by_another_replica_is_skipped() {
        let (db, _guard) = test_db().await;
        let gone = blob(CHANNEL, ProtectedBlobState::Deleted, OLD);
        let other = blob(CHANNEL, ProtectedBlobState::Deleted, OLD - 1);
        put(&db, &gone).await;
        put(&db, &other).await;

        let mut fake = Fake::new(&db);
        fake.remove_listed = Some(gone.id.clone());
        // Only the sweep's listing may remove it
        fake.fail("page:stale");
        let report = fake.tick().await;

        assert_eq!((report.sweep.seen, report.sweep.done), (2, 1));
        assert_eq!(report.sweep.failed, 0);
        assert_eq!(fake.deleted(), vec![other.path.clone()]);
    }

    /// Oldest first; each object goes while its row is still stored
    #[tokio::test]
    async fn the_object_goes_before_its_row() {
        let (db, _guard) = test_db().await;
        let rows = [
            blob(CHANNEL, ProtectedBlobState::Deleted, 30),
            blob(GONE_CHANNEL, ProtectedBlobState::Deleted, 20),
            blob(CHANNEL, ProtectedBlobState::Deleted, 0),
        ];
        for row in &rows {
            put(&db, row).await;
        }

        let fake = Fake::new(&db);
        fake.later(Duration::minutes(15));
        let report = fake.tick().await;

        assert_eq!((report.sweep.seen, report.sweep.done), (3, 3));
        assert_eq!(
            *fake.objects.borrow(),
            rows.iter()
                .map(|row| (row.path.clone(), true))
                .collect::<Vec<_>>()
        );
        for row in &rows {
            assert_eq!(state(&db, row).await, None);
        }
    }

    /// 7.7.6: a hold keeps the objects and rows of its server, the rows of a
    /// deleted channel included, until it is cleared. One read per server and
    /// page.
    #[tokio::test]
    async fn a_legal_hold_pauses_the_sweep_of_its_server() {
        let (db, _guard) = test_db().await;
        channel(&db, CHANNEL).await;
        let held = [
            blob(CHANNEL, ProtectedBlobState::Deleted, OLD),
            blob(GONE_CHANNEL, ProtectedBlobState::Deleted, OLD),
            blob(GONE_CHANNEL, ProtectedBlobState::Deleted, OLD - 1),
        ];
        let free = ProtectedChannelBlob {
            server_id: OTHER_SERVER.to_string(),
            ..blob(OTHER_CHANNEL, ProtectedBlobState::Deleted, 0)
        };
        for row in held.iter().chain([&free]) {
            put(&db, row).await;
        }
        hold(&db, SERVER).await;

        let fake = Fake::new(&db);
        fake.later(Duration::minutes(15));
        let report = fake.tick().await;

        assert_eq!((report.sweep.held, report.sweep.done), (3, 1));
        assert_eq!(fake.deleted(), vec![free.path.clone()]);
        for row in &held {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Deleted));
        }
        let mut reads = fake.hold_reads.borrow().clone();
        reads.sort();
        // Pages of two: two of the held rows, then the third and the free one
        assert_eq!(reads, [SERVER, SERVER, OTHER_SERVER]);

        db.clear_server_legal_hold(SERVER).await.expect("clear");
        let report = fake.tick().await;

        assert_eq!((report.sweep.held, report.sweep.done), (0, 3));
        for row in &held {
            assert_eq!(state(&db, row).await, None);
            assert!(fake.deleted().contains(&row.path));
        }
    }

    /// 7.7.6: the hold pauses the sweep only; marking goes on
    #[tokio::test]
    async fn a_legal_hold_does_not_stop_the_marks() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        hold(&db, SERVER).await;
        let orphan = blob(CHANNEL, ProtectedBlobState::Uploaded, OLD);
        let gone = attached(CHANNEL, &new_id(), OLD);
        put(&db, &orphan).await;
        put(&db, &gone).await;

        let fake = Fake::new(&db);
        let report = fake.tick().await;

        assert_eq!((report.orphans.done, report.attached.done), (1, 1));
        fake.later(LATER);
        let report = fake.tick().await;
        assert_eq!((report.sweep.held, report.sweep.done), (2, 0));
        for row in [&orphan, &gone] {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Deleted));
        }
        assert!(fake.deleted().is_empty());
    }

    /// A hold that cannot be read deletes nothing of its server
    #[tokio::test]
    async fn an_unreadable_hold_deletes_nothing_of_its_server() {
        let (db, _guard) = test_db().await;
        let unread = [
            blob(CHANNEL, ProtectedBlobState::Deleted, OLD),
            blob(GONE_CHANNEL, ProtectedBlobState::Deleted, OLD),
        ];
        let free = ProtectedChannelBlob {
            server_id: OTHER_SERVER.to_string(),
            ..blob(OTHER_CHANNEL, ProtectedBlobState::Deleted, 0)
        };
        // No server, no hold to read
        let nowhere = ProtectedChannelBlob {
            server_id: String::new(),
            ..blob(CHANNEL, ProtectedBlobState::Deleted, 0)
        };
        for row in unread.iter().chain([&free, &nowhere]) {
            put(&db, row).await;
        }

        let fake = Fake::new(&db);
        fake.later(Duration::minutes(15));
        fake.fail(format!("hold:{SERVER}"));
        let report = fake.tick().await;

        assert_eq!((report.sweep.held, report.sweep.done), (3, 1));
        // Read once, and not again for the second row
        assert_eq!(report.sweep.failed, 1);
        assert_eq!(fake.deleted(), vec![free.path.clone()]);
        for row in unread.iter().chain([&nowhere]) {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Deleted));
        }

        fake.heal();
        let report = fake.tick().await;
        assert_eq!((report.sweep.held, report.sweep.done), (1, 2));
        assert!(stored(&db, &nowhere.id).await.is_some());
    }

    /// A failing object keeps its row and stops nobody else
    #[tokio::test]
    async fn a_failing_object_keeps_its_row_and_the_sweep_goes_on() {
        let (db, _guard) = test_db().await;
        let rows: Vec<_> = (0..5)
            .map(|n| blob(CHANNEL, ProtectedBlobState::Deleted, OLD - n))
            .collect();
        for row in &rows {
            put(&db, row).await;
        }

        let fake = Fake::new(&db);
        for row in &rows[..2] {
            fake.fail(format!("object:{}", row.path));
        }
        let report = fake.tick().await;

        assert_eq!((report.sweep.done, report.sweep.failed), (3, 2));
        for row in &rows[..2] {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Deleted));
        }
        for row in &rows[2..] {
            assert_eq!(state(&db, row).await, None);
        }

        fake.heal();
        assert_eq!(fake.tick().await.sweep.done, 2);
        for row in &rows {
            assert_eq!(state(&db, row).await, None);
        }
    }

    /// A row that cannot be read again is not swept on the listing's word
    #[tokio::test]
    async fn a_row_that_cannot_be_read_again_is_not_swept() {
        let (db, _guard) = test_db().await;
        let row = blob(CHANNEL, ProtectedBlobState::Deleted, OLD);
        put(&db, &row).await;

        let fake = Fake::new(&db);
        fake.fail(format!("blob:{}", row.id));
        let report = fake.tick().await;

        assert_eq!((report.sweep.done, report.sweep.failed), (0, 1));
        assert!(fake.deleted().is_empty());
        assert!(stored(&db, &row.id).await.is_some());
    }

    /// A row whose path is not its own object's deletes nothing
    #[tokio::test]
    async fn a_corrupt_path_is_never_deleted() {
        let (db, _guard) = test_db().await;
        let other = blob(CHANNEL, ProtectedBlobState::Deleted, 0);
        let with_path = |path: String| ProtectedChannelBlob {
            path,
            ..blob(CHANNEL, ProtectedBlobState::Deleted, OLD)
        };
        let corrupt = [
            with_path(String::new()),
            with_path("attachments/secret".to_string()),
            with_path(OBJECT_PREFIX.to_string()),
            with_path(other.path.clone()),
            with_path(format!("e2ee_pc/{OTHER_CHANNEL}/{}", new_id())),
        ];
        for row in corrupt.iter().chain([&other]) {
            put(&db, row).await;
        }

        let fake = Fake::new(&db);
        fake.later(Duration::minutes(15));
        let report = fake.tick().await;

        assert_eq!((report.sweep.corrupt, report.sweep.done), (5, 1));
        assert_eq!(fake.deleted(), vec![other.path.clone()]);
        for row in &corrupt {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Deleted));
        }
    }

    /// The second of two ticks at one time finds nothing to do, and so does
    /// the one after the sweep has taken the marked rows
    #[tokio::test]
    async fn two_ticks_back_to_back_are_idempotent() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let message_id = new_id();
        let kept = attached(CHANNEL, &message_id, OLD);
        message(&db, &message_id, CHANNEL, &[&kept.id]).await;
        let rows = [
            blob(CHANNEL, ProtectedBlobState::Uploaded, OLD),
            attached(CHANNEL, &new_id(), OLD),
            blob(CHANNEL, ProtectedBlobState::Deleted, OLD),
        ];
        for row in rows.iter().chain([&kept]) {
            put(&db, row).await;
        }

        let fake = Fake::new(&db);
        let first = fake.tick().await;
        assert_eq!((first.orphans.done, first.attached.done), (1, 1));
        assert_eq!(first.sweep.done, 1);
        let before = db.fetch_protected_storage(CHANNEL).await.expect("storage");

        let second = fake.tick().await;
        assert_eq!(second.orphans, Counts::default());
        assert_eq!((second.attached.seen, second.attached.done), (1, 0));
        assert_eq!((second.sweep.done, second.sweep.failed), (0, 0));
        assert_eq!(fake.deleted().len(), 1);

        fake.later(LATER);
        assert_eq!(fake.tick().await.sweep.done, 2);

        let last = fake.tick().await;
        assert_eq!(last.orphans, Counts::default());
        assert_eq!((last.attached.seen, last.attached.done), (1, 0));
        assert_eq!(last.sweep, Counts::default());
        assert_eq!(fake.deleted().len(), 3);
        assert_eq!(state(&db, &kept).await, Some(ProtectedBlobState::Attached));
        let after = db.fetch_protected_storage(CHANNEL).await.expect("storage");
        assert_eq!((after.used, after.reserved), (10, 0));
        assert_eq!(after, before);
    }

    /// Arm (d): a counter the rows contradict is healed, and a failing
    /// channel does not stop the rest
    #[tokio::test]
    async fn recount_heals_every_channel_it_can() {
        let (db, _guard) = test_db().await;
        for channel_id in [CHANNEL, OTHER_CHANNEL] {
            channel(&db, channel_id).await;
            entitlement(&db, channel_id, ChannelEntitlementState::Active).await;
            put(&db, &blob(channel_id, ProtectedBlobState::Uploaded, 0)).await;
            corrupt_storage(&db, channel_id, 999).await;
        }
        put(&db, &blob(CHANNEL, ProtectedBlobState::Reserved, 0)).await;
        corrupt_storage(&db, GONE_CHANNEL, -5).await;

        let fake = Fake::new(&db);
        fake.fail(format!("recount:{CHANNEL}"));
        let report = fake.tick().await;

        assert_eq!(report.recount.seen, 3);
        assert_eq!((report.recount.done, report.recount.failed), (2, 1));
        assert_eq!(counters(&db, CHANNEL).await, (999, 0));
        assert_eq!(counters(&db, OTHER_CHANNEL).await, (10, 0));
        assert_eq!(counters(&db, GONE_CHANNEL).await, (0, 0));

        fake.heal();
        fake.tick().await;
        assert_eq!(counters(&db, CHANNEL).await, (10, 10));
    }

    /// Arm (d): a recount that gave up is not counted as done, and one that
    /// gives up on the next walk too raises an alert. Once it lands the
    /// channel is healed and forgotten.
    #[tokio::test]
    async fn a_recount_that_gives_up_is_counted_and_then_alerts() {
        let (db, _guard) = test_db().await;
        for channel_id in [CHANNEL, OTHER_CHANNEL] {
            channel(&db, channel_id).await;
            entitlement(&db, channel_id, ChannelEntitlementState::Active).await;
            put(&db, &blob(channel_id, ProtectedBlobState::Uploaded, 0)).await;
            corrupt_storage(&db, channel_id, 999).await;
        }

        let fake = Fake::new(&db);
        fake.busy.borrow_mut().insert(CHANNEL.to_string());
        let mut cursors = Cursors::default();

        let report = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!(report.recount.seen, 2);
        assert_eq!(
            (report.recount.done, report.recount.busy, report.recount.failed),
            (1, 1, 0)
        );
        assert_eq!(counters(&db, CHANNEL).await, (999, 0));
        assert_eq!(counters(&db, OTHER_CHANNEL).await, (10, 0));
        assert!(fake.alerts.borrow().is_empty(), "{:?}", fake.alerts);

        // Again on the next walk: somebody is told, once per walk
        let report = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!((report.recount.done, report.recount.busy), (1, 1));
        {
            let alerts = fake.alerts.borrow();
            assert_eq!(alerts.len(), 1, "{alerts:?}");
            assert!(alerts[0].contains("PROTECTED_STORAGE_RECOUNT_BUSY"));
            assert!(alerts[0].contains(CHANNEL));
        }

        // It lands: healed, and a later miss starts over without an alert
        fake.busy.borrow_mut().clear();
        let report = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!((report.recount.done, report.recount.busy), (2, 0));
        assert_eq!(counters(&db, CHANNEL).await, (10, 0));
        fake.busy.borrow_mut().insert(CHANNEL.to_string());
        fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!(fake.alerts.borrow().len(), 1);
    }

    /// An arm whose listing fails does not stop the next ones
    #[tokio::test]
    async fn a_failing_arm_does_not_stop_the_next() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let gone = attached(CHANNEL, &new_id(), OLD);
        let orphan = blob(CHANNEL, ProtectedBlobState::Uploaded, OLD);
        let swept = blob(CHANNEL, ProtectedBlobState::Deleted, OLD);
        for row in [&gone, &orphan, &swept] {
            put(&db, row).await;
        }
        corrupt_storage(&db, CHANNEL, 999).await;

        // (a) and (c) fail, (b) and (d) run
        let fake = Fake::new(&db);
        fake.fail("page:stale");
        fake.fail("page:sweep");
        let report = fake.tick().await;
        assert_eq!((report.orphans.failed, report.attached.done), (1, 1));
        assert_eq!((report.sweep.failed, report.recount.done), (1, 1));
        assert_eq!(counters(&db, CHANNEL).await, (10, 0));

        // (a) and (b) fail, (c) and (d) run
        fake.heal();
        fake.later(LATER);
        fake.fail("page:stale");
        fake.fail("page:attached");
        let report = fake.tick().await;
        assert_eq!((report.orphans.failed, report.attached.failed), (1, 1));
        assert_eq!((report.sweep.done, report.recount.done), (2, 1));
        assert_eq!(state(&db, &swept).await, None);
        assert_eq!(state(&db, &gone).await, None);
    }

    /// Rows that cannot be deleted fill a whole tick and still do not pin the
    /// ones behind them: the next tick goes on after them, and then the walk
    /// starts over
    #[tokio::test]
    async fn a_capped_sweep_goes_on_where_it_stopped() {
        let (db, _guard) = test_db().await;
        let rows: Vec<_> = (0..5)
            .map(|n| blob(CHANNEL, ProtectedBlobState::Deleted, OLD - n))
            .collect();
        for row in &rows {
            put(&db, row).await;
        }
        let limits = Limits { cap: 3, ..SMALL };

        let fake = Fake::new(&db);
        for row in &rows[..3] {
            fake.fail(format!("object:{}", row.path));
        }
        let mut cursors = Cursors::default();

        let first = fake.tick_from(&limits, &mut cursors).await;
        assert_eq!((first.sweep.seen, first.sweep.failed), (3, 3));
        let second = fake.tick_from(&limits, &mut cursors).await;
        assert_eq!((second.sweep.seen, second.sweep.done), (2, 2));
        assert!(cursors.sweep.is_none());

        fake.heal();
        let third = fake.tick_from(&limits, &mut cursors).await;
        assert_eq!((third.sweep.seen, third.sweep.done), (3, 3));
    }

    /// The anti-join goes on where it stopped as well
    #[tokio::test]
    async fn a_capped_anti_join_goes_on_where_it_stopped() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        for _ in 0..3 {
            let message_id = new_id();
            let row = attached(CHANNEL, &message_id, OLD);
            message(&db, &message_id, CHANNEL, &[&row.id]).await;
            put(&db, &row).await;
        }
        let gone = ProtectedChannelBlob {
            // After every ULID of today
            id: "7ZZZZZZZZZZZZZZZZZZZZZZZZZ".to_string(),
            ..attached(CHANNEL, &new_id(), OLD)
        };
        put(&db, &gone).await;
        let limits = Limits { cap: 3, ..SMALL };

        let fake = Fake::new(&db);
        fake.fail("page:sweep");
        let mut cursors = Cursors::default();
        let first = fake.tick_from(&limits, &mut cursors).await;
        assert_eq!((first.attached.seen, first.attached.done), (3, 0));
        let second = fake.tick_from(&limits, &mut cursors).await;
        assert_eq!((second.attached.seen, second.attached.done), (1, 1));
        assert!(cursors.attached.is_none());
        assert_eq!(state(&db, &gone).await, Some(ProtectedBlobState::Deleted));
    }

    /// A store that fails every delete pauses the sweep for the tick, and the
    /// next one goes on after the rows it tried
    #[tokio::test]
    async fn a_failing_store_pauses_the_sweep() {
        let (db, _guard) = test_db().await;
        let rows: Vec<_> = (0..4)
            .map(|n| blob(CHANNEL, ProtectedBlobState::Deleted, OLD - n))
            .collect();
        for row in &rows {
            put(&db, row).await;
        }
        let limits = Limits {
            failures: 3,
            ..SMALL
        };

        let fake = Fake::new(&db);
        for row in &rows[..3] {
            fake.fail(format!("object:{}", row.path));
        }
        let mut cursors = Cursors::default();

        let first = fake.tick_from(&limits, &mut cursors).await;
        assert_eq!((first.sweep.seen, first.sweep.failed), (3, 3));
        assert!(fake.deleted().is_empty());

        let second = fake.tick_from(&limits, &mut cursors).await;
        assert_eq!((second.sweep.seen, second.sweep.done), (1, 1));
        assert_eq!(fake.deleted(), vec![rows[3].path.clone()]);
    }

    /// The numbers the safety of this job rests on
    #[test]
    fn the_production_bounds() {
        assert_eq!(SWEEP_MIN_AGE, Duration::seconds(15 * 60));
        assert_eq!(RECONCILED_SWEEP_AGE, Duration::seconds(24 * 60 * 60));
        assert_eq!((MARK_FAILURES, DB_FAILURES), (5, 10));
        assert_eq!((ALERT_GONE, ALERT_SHARE), (100, 10));
        assert_eq!((LIMITS.page, LIMITS.cap), (200, 5_000));
        assert_eq!((LIMITS.listed, LIMITS.failures), (50_000, 25));
        assert_eq!(LIMITS.object_timeout, StdDuration::from_secs(30));
        assert_eq!(LIMITS.hold_age, StdDuration::from_secs(30));
        // Half the 10 minutes between two ticks
        assert_eq!(TICK, StdDuration::from_secs(10 * 60));
        assert_eq!(ACCESS_SUSPECT_GAP, Duration::seconds(5 * 60));
    }

    /// `n` rows of `SERVER` old enough to sweep, oldest first
    async fn put_deleted(db: &Database, n: i64) -> Vec<ProtectedChannelBlob> {
        let rows: Vec<_> = (0..n)
            .map(|n| blob(CHANNEL, ProtectedBlobState::Deleted, OLD - n))
            .collect();
        for row in &rows {
            put(db, row).await;
        }
        rows
    }

    /// A hold set during the sweep stops it at the next page, however fresh
    /// the last answer is
    #[tokio::test]
    async fn a_hold_set_mid_sweep_is_seen_at_the_next_page() {
        let (db, _guard) = test_db().await;
        let rows = put_deleted(&db, 3).await;

        let mut fake = Fake::new(&db);
        fake.after_object = Some(AfterObject::Hold(SERVER));
        let limits = Limits {
            hold_age: StdDuration::from_secs(60 * 60),
            ..SMALL
        };
        let report = fake.tick_from(&limits, &mut Cursors::default()).await;

        assert_eq!((report.sweep.done, report.sweep.held), (2, 1));
        assert_eq!(fake.deleted(), [rows[0].path.clone(), rows[1].path.clone()]);
        let kept = state(&db, &rows[2]).await;
        assert_eq!(kept, Some(ProtectedBlobState::Deleted));
    }

    /// Within a page, an answer that is too old is read again
    #[tokio::test]
    async fn an_old_hold_answer_is_read_again_before_the_delete() {
        for after in [
            AfterObject::Hold(SERVER),
            AfterObject::HoldUnreadable(SERVER),
        ] {
            let (db, _guard) = test_db().await;
            let rows = put_deleted(&db, 3).await;

            let mut fake = Fake::new(&db);
            fake.after_object = Some(after);
            let limits = Limits {
                hold_age: StdDuration::ZERO,
                ..WIDE
            };
            let report = fake.tick_from(&limits, &mut Cursors::default()).await;

            assert_eq!((report.sweep.done, report.sweep.held), (1, 2));
            assert_eq!(fake.deleted(), [rows[0].path.clone()]);
            for row in &rows[1..] {
                assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Deleted));
            }
        }
    }

    /// The last thing before the delete is the hold, not the row
    #[tokio::test]
    async fn a_hold_set_while_the_row_is_read_again_stops_the_delete() {
        let (db, _guard) = test_db().await;
        let rows = put_deleted(&db, 3).await;

        let mut fake = Fake::new(&db);
        fake.hold_on_read = Some(SERVER);
        let limits = Limits {
            hold_age: StdDuration::ZERO,
            ..WIDE
        };
        let report = fake.tick_from(&limits, &mut Cursors::default()).await;

        assert_eq!((report.sweep.done, report.sweep.held), (0, 3));
        assert!(fake.deleted().is_empty());
        for row in &rows {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Deleted));
        }
    }

    /// An object delete that never returns is a failed one: the sweep goes on
    /// to the next row, the pause counts it, and the last arm runs. In real
    /// time: the driver's own timers would race a paused clock.
    #[tokio::test]
    async fn a_hung_object_delete_times_out() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let rows = put_deleted(&db, 5).await;
        corrupt_storage(&db, CHANNEL, 999).await;

        let fake = Fake::new(&db);
        for index in [0, 2, 3] {
            fake.hung.borrow_mut().insert(rows[index].path.clone());
        }
        let limits = Limits {
            failures: 2,
            object_timeout: StdDuration::from_millis(50),
            ..WIDE
        };
        let mut cursors = Cursors::default();
        let report = timeout(
            StdDuration::from_secs(30),
            fake.tick_from(&limits, &mut cursors),
        )
        .await
        .expect("the tick ends");

        // Paused behind row 3, the second failure in a row
        assert_eq!((report.sweep.seen, report.sweep.done), (4, 1));
        assert_eq!(report.sweep.failed, 3);
        assert_eq!(fake.deleted(), [rows[1].path.clone()]);
        for index in [0, 2, 3, 4] {
            let kept = state(&db, &rows[index]).await;
            assert_eq!(kept, Some(ProtectedBlobState::Deleted));
        }
        assert_eq!(report.recount.done, 1);
        assert_eq!(counters(&db, CHANNEL).await, (0, 0));

        // They go once the store answers
        fake.hung.borrow_mut().clear();
        fake.tick_from(&WIDE, &mut cursors).await;
        fake.tick_from(&WIDE, &mut cursors).await;
        for row in &rows {
            assert_eq!(state(&db, row).await, None);
        }
    }

    /// 15 minutes between the mark and the sweep for every ordinary reason
    #[tokio::test]
    async fn a_young_row_is_kept_and_an_old_one_is_swept() {
        for why in [
            ProtectedBlobDeletedReason::Orphan,
            ProtectedBlobDeletedReason::MessageGone,
            ProtectedBlobDeletedReason::ChannelDeleted,
            ProtectedBlobDeletedReason::Purged,
            ProtectedBlobDeletedReason::StorageLimit,
            ProtectedBlobDeletedReason::Aborted,
        ] {
            let (db, _guard) = test_db().await;
            let old = deleted(Some(why.clone()), 16);
            let young = deleted(Some(why.clone()), 13);
            let ahead = deleted(Some(why), -60);
            for row in [&old, &young, &ahead] {
                put(&db, row).await;
            }

            let fake = Fake::new(&db);
            let report = fake.tick().await;
            assert_eq!((report.sweep.done, report.sweep.young), (1, 1));
            assert_eq!(fake.deleted(), [old.path.clone()]);
            assert!(stored(&db, &young.id).await.is_some());

            // The young one has aged. One marked by a clock ahead waits too.
            fake.later(Duration::minutes(3));
            let report = fake.tick().await;
            assert_eq!((report.sweep.done, report.sweep.young), (1, 1));
            assert_eq!(state(&db, &young).await, None);
            assert!(stored(&db, &ahead.id).await.is_some());
        }
    }

    /// A day for a row arm (b) marked, and for one with no reason
    #[tokio::test]
    async fn a_reconciled_row_waits_a_day() {
        waits_a_day(Some(ProtectedBlobDeletedReason::Reconciled)).await;
    }

    #[tokio::test]
    async fn a_row_with_no_reason_waits_a_day() {
        waits_a_day(None).await;
    }

    async fn waits_a_day(why: Option<ProtectedBlobDeletedReason>) {
        let (db, _guard) = test_db().await;
        let kept = deleted(why.clone(), 23 * 60);
        let swept = deleted(why, 24 * 60 + 1);
        put(&db, &kept).await;
        put(&db, &swept).await;

        let fake = Fake::new(&db);
        let report = fake.tick().await;
        assert_eq!((report.sweep.done, report.sweep.young), (1, 1));
        assert_eq!(fake.deleted(), [swept.path.clone()]);
        assert!(stored(&db, &kept.id).await.is_some());

        fake.later(Duration::minutes(61));
        assert_eq!(fake.tick().await.sweep.done, 1);
        assert_eq!(state(&db, &kept).await, None);
    }

    /// Wave-3 audit item 1, mutation 1a: a chunked row waits the day
    /// whatever its reason, where a one-shot row of the same reason and age
    /// goes at 15 minutes. An object assembled after the release finds its
    /// row there, and goes with it.
    #[tokio::test]
    async fn chunked_deleted_row_not_swept_at_15_min() {
        let (db, _guard) = test_db().await;
        let chunked_rows: Vec<ProtectedChannelBlob> = [
            ProtectedBlobDeletedReason::Orphan,
            ProtectedBlobDeletedReason::MessageGone,
            ProtectedBlobDeletedReason::ChannelDeleted,
            ProtectedBlobDeletedReason::Purged,
            ProtectedBlobDeletedReason::StorageLimit,
            ProtectedBlobDeletedReason::Aborted,
        ]
        .into_iter()
        .map(|why| ProtectedChannelBlob {
            chunked: true,
            reserved_until: Some(minutes_ago(16)),
            ..deleted(Some(why), 16)
        })
        .collect();
        let one_shot = deleted(Some(ProtectedBlobDeletedReason::Aborted), 16);
        for row in chunked_rows.iter().chain([&one_shot]) {
            put(&db, row).await;
        }
        let waiting = chunked_rows.len() as u64;

        let fake = Fake::new(&db);
        let report = fake.tick().await;
        assert_eq!((report.sweep.done, report.sweep.young), (1, waiting));
        assert_eq!(fake.deleted(), [one_shot.path.clone()]);

        fake.later(Duration::hours(23));
        let report = fake.tick().await;
        assert_eq!((report.sweep.done, report.sweep.young), (0, waiting));
        for row in &chunked_rows {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Deleted));
        }

        // A day after the mark, each goes, its object first
        fake.later(Duration::hours(24));
        let report = fake.tick().await;
        assert_eq!(report.sweep.done, waiting);
        for row in &chunked_rows {
            assert_eq!(state(&db, row).await, None);
        }
        assert_eq!(fake.deleted().len(), chunked_rows.len() + 1);
        assert!(fake
            .objects
            .borrow()
            .iter()
            .all(|(_, row_stored)| *row_stored));
    }

    /// A reason that does not decode: the row is never listed, so it outlasts
    /// the day as well (Mongo only, the Reference rows are typed)
    #[tokio::test]
    async fn a_row_with_an_unreadable_reason_is_never_swept() {
        let (db, _guard) = test_db().await;
        let rows = put_deleted(&db, 2).await;
        let Database::MongoDb(mongo) = &db else {
            return;
        };
        let stored_rows = mongo.col::<Document>("protected_channel_blobs");
        stored_rows
            .update_one(
                doc! { "_id": &rows[0].id },
                doc! { "$set": { "deleted_reason": "SomethingElse" } },
            )
            .await
            .expect("reason");

        let fake = Fake::new(&db);
        fake.later(Duration::days(30));
        fake.tick().await;

        assert_eq!(fake.deleted(), [rows[1].path.clone()]);
        let left = stored_rows.count_documents(doc! {}).await.expect("count");
        assert_eq!(left, 1);
    }

    /// Nothing is marked and destroyed in one tick: an orphan waits 15
    /// minutes, a row arm (b) marked a day
    #[tokio::test]
    async fn a_marked_row_is_not_swept_in_its_tick() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let orphan = blob(CHANNEL, ProtectedBlobState::Uploaded, OLD);
        let gone = attached(CHANNEL, &new_id(), OLD);
        put(&db, &orphan).await;
        put(&db, &gone).await;

        let fake = Fake::new(&db);
        let report = fake.tick().await;
        assert_eq!((report.orphans.done, report.attached.done), (1, 1));
        for minutes in [0, 14] {
            fake.later(Duration::minutes(minutes));
            fake.tick().await;
            assert!(fake.deleted().is_empty(), "at {minutes} minutes");
        }
        assert_eq!(
            reason(&db, &gone).await,
            Some(ProtectedBlobDeletedReason::Reconciled)
        );

        for (hours, swept) in [(1, 1), (23, 1), (24, 2)] {
            fake.later(Duration::hours(hours));
            fake.tick().await;
            assert_eq!(fake.deleted().len(), swept, "at {hours} hours");
            assert_eq!(fake.deleted()[0], orphan.path);
        }
        assert_eq!(state(&db, &gone).await, None);
    }

    /// The alert looks at the number and at the share
    #[test]
    fn an_unusual_run_is_a_number_and_a_share() {
        for (gone, judged, unusual) in [
            (0, 0, false),
            (99, 99, false),
            (100, 100, true),
            (100, 1_000, true),
            (100, 1_001, false),
            (500, 5_000, true),
            (499, 5_000, false),
            (u64::MAX, u64::MAX, true),
        ] {
            let found = Verdicts::is_unusual(gone, judged);
            assert_eq!(found, unusual, "{gone} of {judged}");
        }
    }

    /// A run that judges 100 rows gone raises one alert with the causes, and
    /// every row is marked all the same
    #[tokio::test]
    async fn a_mass_of_gone_rows_alerts_once_and_is_marked() {
        let (db, _guard) = test_db().await;
        let few = gone_messages(&db, 99).await;

        let fake = Fake::new(&db);
        fake.fail("page:sweep");
        let report = fake.tick_from(&WIDE, &mut Cursors::default()).await;
        assert_eq!(report.attached.done, 99);
        assert!(fake.alerts.borrow().is_empty(), "99 are no alert");

        // One more than that, on two pages, of two causes
        let mut mass = Vec::new();
        for _ in 0..97 {
            mass.push(attached(CHANNEL, &new_id(), OLD));
        }
        for _ in 0..3 {
            let message_id = new_id();
            let row = attached(GONE_CHANNEL, &message_id, OLD);
            message(&db, &message_id, GONE_CHANNEL, &[&row.id]).await;
            mass.push(row);
        }
        for row in &mass {
            put(&db, row).await;
        }
        let report = fake.tick_from(&WIDE, &mut Cursors::default()).await;

        assert_eq!((report.attached.done, report.attached.failed), (100, 0));
        for row in few.iter().chain(&mass) {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Deleted));
        }
        let alerts = fake.alerts.borrow().clone();
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        for part in ["100 of 100", "NoMessage: 97", "NoChannel: 3"] {
            assert!(alerts[0].contains(part), "{part}: {alerts:?}");
        }

        // Nothing new, no new alert
        fake.tick_from(&WIDE, &mut Cursors::default()).await;
        assert_eq!(fake.alerts.borrow().len(), 1);
    }

    /// Rows the sweep passes over take nothing from its cap
    #[tokio::test]
    async fn held_and_young_rows_do_not_starve_the_others() {
        let (db, _guard) = test_db().await;
        hold(&db, SERVER).await;
        put_deleted(&db, 5).await;
        let elsewhere = |row: ProtectedChannelBlob| ProtectedChannelBlob {
            server_id: OTHER_SERVER.to_string(),
            ..row
        };
        for _ in 0..3 {
            let reconciled = Some(ProtectedBlobDeletedReason::Reconciled);
            put(&db, &elsewhere(deleted(reconciled, 23 * 60))).await;
        }
        let free: Vec<_> = (0..3)
            .map(|n| elsewhere(blob(OTHER_CHANNEL, ProtectedBlobState::Deleted, 100 - n)))
            .collect();
        for row in &free {
            put(&db, row).await;
        }
        let limits = Limits { cap: 2, ..SMALL };

        let fake = Fake::new(&db);
        let mut cursors = Cursors::default();
        let first = fake.tick_from(&limits, &mut cursors).await;
        assert_eq!((first.sweep.held, first.sweep.young), (5, 3));
        assert_eq!(first.sweep.done, 2);

        // The cap kept its place
        let second = fake.tick_from(&limits, &mut cursors).await;
        assert_eq!((second.sweep.seen, second.sweep.done), (1, 1));
        let paths: Vec<_> = free.iter().map(|row| row.path.clone()).collect();
        assert_eq!(fake.deleted(), paths);
        assert!(cursors.sweep.is_none());
    }

    /// A tick of nothing but held rows ends, and the next one goes on
    #[tokio::test]
    async fn the_listing_of_a_tick_is_bounded() {
        let (db, _guard) = test_db().await;
        hold(&db, SERVER).await;
        put_deleted(&db, 5).await;
        let free = ProtectedChannelBlob {
            server_id: OTHER_SERVER.to_string(),
            ..blob(OTHER_CHANNEL, ProtectedBlobState::Deleted, 100)
        };
        put(&db, &free).await;
        let limits = Limits { listed: 3, ..SMALL };

        let fake = Fake::new(&db);
        let mut cursors = Cursors::default();
        let first = fake.tick_from(&limits, &mut cursors).await;
        assert_eq!((first.sweep.seen, first.sweep.held), (3, 3));
        assert!(cursors.sweep.is_some());

        let second = fake.tick_from(&limits, &mut cursors).await;
        assert_eq!((second.sweep.seen, second.sweep.held), (3, 2));
        assert_eq!(second.sweep.done, 1);
        assert_eq!(fake.deleted(), [free.path.clone()]);
    }

    /// An answer starts the count again
    #[test]
    fn a_breaker_counts_failures_in_a_row() {
        let mut breaker = Breaker::default();
        for _ in 0..3 {
            for _ in 0..9 {
                breaker.failed();
                assert!(!breaker.open());
            }
            breaker.ok();
        }
        for _ in 0..10 {
            assert!(!breaker.open());
            breaker.failed();
        }
        assert!(breaker.open());
    }

    /// Arm (a) stops after 10 failed marks in a row, the last arm runs, and
    /// the next tick goes on behind them
    #[tokio::test]
    async fn arm_a_stops_on_a_failing_database() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let rows: Vec<_> = (0..15)
            .map(|n| blob(CHANNEL, ProtectedBlobState::Uploaded, OLD - n))
            .collect();
        for row in &rows {
            put(&db, row).await;
        }
        corrupt_storage(&db, CHANNEL, 999).await;

        let fake = Fake::new(&db);
        for row in &rows {
            fake.fail(format!("orphan:{}", row.id));
        }
        let mut cursors = Cursors::default();
        let first = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!((first.orphans.seen, first.orphans.failed), (10, 10));
        assert_eq!(first.recount.done, 1);
        assert_eq!(counters(&db, CHANNEL).await, (150, 0));

        let second = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!((second.orphans.seen, second.orphans.failed), (5, 5));

        fake.heal();
        let third = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!((third.orphans.done, third.orphans.failed), (15, 0));
    }

    /// `n` gone rows of `CHANNEL` at the places 0 to `n` of the walk
    async fn numbered_gone(db: &Database, n: usize) -> Vec<ProtectedChannelBlob> {
        live_channel(db).await;
        let rows: Vec<_> = (0..n)
            .map(|n| numbered(n, attached(CHANNEL, &new_id(), OLD)))
            .collect();
        for row in &rows {
            put(db, row).await;
        }
        rows
    }

    /// Arm (b) stops after 10 rows in a row it cannot read
    #[tokio::test]
    async fn arm_b_stops_on_failing_reads() {
        let (db, _guard) = test_db().await;
        let rows = numbered_gone(&db, 15).await;
        corrupt_storage(&db, CHANNEL, 999).await;

        let fake = Fake::new(&db);
        for row in &rows[..12] {
            fake.fail(format!("message:{}", message_of(row)));
        }
        let mut cursors = Cursors::default();
        let first = fake.tick_from(&WIDE, &mut cursors).await;
        assert_eq!((first.attached.done, first.attached.failed), (0, 10));
        assert_eq!(first.recount.done, 1);
        for row in &rows {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Attached));
        }

        // Behind them: two more that cannot be read, and three gone ones
        let second = fake.tick_from(&WIDE, &mut cursors).await;
        assert_eq!((second.attached.seen, second.attached.failed), (5, 2));
        assert_eq!(second.attached.done, 3);

        fake.heal();
        let third = fake.tick_from(&WIDE, &mut cursors).await;
        assert_eq!((third.attached.done, third.attached.failed), (12, 0));
    }

    /// A row the stopped arm did not come to is not gone, so it keeps the
    /// others of its message; a gone row with a message of its own goes
    #[tokio::test]
    async fn a_row_behind_the_stop_keeps_its_message() {
        let (db, _guard) = test_db().await;
        let rows = numbered_gone(&db, 12).await;
        let shared = ProtectedChannelBlob {
            message_id: rows[0].message_id.clone(),
            ..numbered(20, attached(CHANNEL, &new_id(), OLD))
        };
        put(&db, &shared).await;

        let fake = Fake::new(&db);
        for row in &rows[2..] {
            fake.fail(format!("message:{}", message_of(row)));
        }
        let report = fake.tick_from(&WIDE, &mut Cursors::default()).await;

        assert_eq!((report.attached.done, report.attached.failed), (1, 10));
        for row in [&rows[0], &shared] {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Attached));
        }
        let alone = state(&db, &rows[1]).await;
        assert_eq!(alone, Some(ProtectedBlobState::Deleted));
    }

    /// Arm (b) stops after 10 marks in a row that fail, whatever its reads do
    #[tokio::test]
    async fn arm_b_stops_on_failing_marks() {
        let (db, _guard) = test_db().await;
        let rows = numbered_gone(&db, 14).await;

        let fake = Fake::new(&db);
        for row in &rows {
            fake.fail(format!("mark:{}", message_of(row)));
        }
        let mut cursors = Cursors::default();
        let first = fake.tick_from(&SMALL, &mut cursors).await;

        // Five pages of two
        assert_eq!((first.attached.seen, first.attached.failed), (10, 10));
        let sizes: Vec<usize> = fake.marks.borrow().iter().map(Vec::len).collect();
        assert_eq!(sizes, [2, 1, 1].repeat(5));

        let second = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!((second.attached.seen, second.attached.failed), (4, 4));

        fake.heal();
        let third = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!((third.attached.done, third.attached.failed), (14, 0));
    }

    /// The sweep stops after 10 rows in a row it cannot read again
    #[tokio::test]
    async fn the_sweep_stops_on_failing_reads() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let rows = put_deleted(&db, 15).await;
        corrupt_storage(&db, CHANNEL, 999).await;

        let fake = Fake::new(&db);
        for row in &rows[..12] {
            fake.fail(format!("blob:{}", row.id));
        }
        let mut cursors = Cursors::default();
        let first = fake.tick_from(&WIDE, &mut cursors).await;
        assert_eq!((first.sweep.seen, first.sweep.failed), (10, 10));
        assert_eq!(first.recount.done, 1);
        assert!(fake.deleted().is_empty());

        let second = fake.tick_from(&WIDE, &mut cursors).await;
        assert_eq!((second.sweep.seen, second.sweep.failed), (5, 2));
        assert_eq!(second.sweep.done, 3);

        fake.heal();
        let third = fake.tick_from(&WIDE, &mut cursors).await;
        assert_eq!((third.sweep.done, third.sweep.failed), (12, 0));
    }

    /// And after 10 rows in a row it cannot remove, though it can read them
    #[tokio::test]
    async fn the_sweep_stops_on_failing_row_deletes() {
        let (db, _guard) = test_db().await;
        let rows = put_deleted(&db, 15).await;

        let fake = Fake::new(&db);
        for row in &rows {
            fake.fail(format!("row:{}", row.id));
        }
        let mut cursors = Cursors::default();
        let first = fake.tick_from(&WIDE, &mut cursors).await;
        assert_eq!((first.sweep.seen, first.sweep.failed), (10, 10));
        assert_eq!(fake.deleted().len(), 10);
        for row in &rows {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Deleted));
        }

        // The rows of the objects that are gone go as well
        fake.heal();
        fake.tick_from(&WIDE, &mut cursors).await;
        fake.tick_from(&WIDE, &mut cursors).await;
        for row in &rows {
            assert_eq!(state(&db, row).await, None);
        }
    }

    /// Message ids that can never be marked, first in the page, use up the
    /// tries of one tick. Another one is first on the next walk, so the good
    /// ones behind them are marked all the same.
    #[tokio::test]
    async fn bad_ids_first_do_not_starve_the_good_ones() {
        let (db, _guard) = test_db().await;
        let rows = numbered_gone(&db, 9).await;
        let (bad, good) = rows.split_at(7);

        let fake = Fake::new(&db);
        for row in bad {
            fake.fail(format!("mark:{}", message_of(row)));
        }
        let mut cursors = Cursors::default();
        let first = fake.tick_from(&WIDE, &mut cursors).await;
        assert_eq!((first.attached.done, first.attached.failed), (0, 5));

        for _ in &rows {
            fake.tick_from(&WIDE, &mut cursors).await;
        }
        for row in good {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Deleted));
        }
        for row in bad {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Attached));
        }
    }

    /// Each page has tries of its own
    #[tokio::test]
    async fn a_page_of_bad_ids_does_not_starve_the_next_page() {
        let (db, _guard) = test_db().await;
        let rows = numbered_gone(&db, 8).await;

        let fake = Fake::new(&db);
        for row in &rows[..7] {
            fake.fail(format!("mark:{}", message_of(row)));
        }
        let limits = Limits { page: 6, ..SMALL };
        let report = fake.tick_from(&limits, &mut Cursors::default()).await;

        assert_eq!((report.attached.done, report.attached.failed), (1, 6));
        let good = state(&db, &rows[7]).await;
        assert_eq!(good, Some(ProtectedBlobState::Deleted));
    }

    // -----------------------------------------------------------------
    // Chunked reservations (Phase 4 slice 2): the idle pass and arm (a2)
    // -----------------------------------------------------------------

    /// The owner of `SERVER` in the access test, and a second uploader
    const OTHER_USER: &str = "01PCBUSER00000000000000001";

    /// `minutes` from now
    fn in_minutes(minutes: i64) -> Timestamp {
        Timestamp::now_utc()
            .checked_add(Duration::minutes(minutes))
            .expect("timestamp")
    }

    /// A chunked `Reserved` row of `CHANNEL`, last changed `age` minutes
    /// ago, live until `until`
    fn chunked(age: i64, until: Timestamp) -> ProtectedChannelBlob {
        ProtectedChannelBlob {
            chunked: true,
            reserved_until: Some(until),
            ..blob(CHANNEL, ProtectedBlobState::Reserved, age)
        }
    }

    /// Reserve `row` through the driver, so the counters hold it
    async fn reserve(db: &Database, row: &ProtectedChannelBlob) {
        db.insert_protected_blob_reserved(row, 1_000_000, 100)
            .await
            .expect("reserve");
    }

    async fn released_today(db: &Database, user_id: &str, now: Timestamp) -> i64 {
        db.fetch_protected_upload_released_bytes(CHANNEL, user_id, release_day(&now))
            .await
            .expect("released")
    }

    /// A Fake on which every uploader keeps access and the sweep never runs
    fn idle_fake(db: &Database) -> Fake<'_> {
        let fake = Fake::new(db);
        fake.keeps.set(Some(true));
        fake.fail("page:sweep");
        fake
    }

    /// Mutation 4: a live chunked upload is older than the orphan age long
    /// before it ends. The stale listing never offers it, while a one-shot
    /// reservation as old goes.
    #[tokio::test]
    async fn arm_a_leaves_7h_old_live_chunked_reserved_row() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let live = chunked(7 * 60, in_minutes(60));
        let one_shot = blob(CHANNEL, ProtectedBlobState::Reserved, 7 * 60);
        put(&db, &live).await;
        put(&db, &one_shot).await;

        let fake = idle_fake(&db);
        for _ in 0..3 {
            let report = fake.tick().await;
            assert_eq!(report.idle.done, 0);
            assert_eq!(state(&db, &live).await, Some(ProtectedBlobState::Reserved));
        }
        assert_eq!(
            reason(&db, &one_shot).await,
            Some(ProtectedBlobDeletedReason::Orphan)
        );
    }

    /// N2: a reservation no part ever moved is taken two hours after its
    /// create, not at the six-hour orphan age; its bytes go back to the
    /// pool and are charged to the uploader's day
    #[tokio::test]
    async fn n2_no_part_row_reaped_at_2h_pool_returns() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let row = chunked(0, in_minutes(120));
        reserve(&db, &row).await;
        assert_eq!(counters(&db, CHANNEL).await, (0, row.size));

        let fake = idle_fake(&db);
        fake.later(Duration::minutes(119));
        let report = fake.tick().await;
        assert_eq!((report.idle.done, report.orphans.done), (0, 0));
        assert_eq!(state(&db, &row).await, Some(ProtectedBlobState::Reserved));

        fake.later(Duration::minutes(121));
        let report = fake.tick().await;
        assert_eq!((report.idle.seen, report.idle.done), (1, 1));
        assert_eq!(report.idle.failed, 0);
        assert_eq!(
            reason(&db, &row).await,
            Some(ProtectedBlobDeletedReason::Orphan)
        );
        assert_eq!(counters(&db, CHANNEL).await, (0, 0));
        assert_eq!(released_today(&db, USER, fake.now()).await, row.size);
    }

    /// M3: a part moves the deadline on; the row lives past its first
    /// deadline and is taken once it idles past the moved one
    #[tokio::test]
    async fn m3_row_idle_past_2h_reaped() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let row = chunked(0, in_minutes(10));
        reserve(&db, &row).await;
        let moved = db
            .extend_protected_blob_reservation(&row.id, Timestamp::now_utc(), in_minutes(120))
            .await
            .expect("extend");
        assert!(moved);

        let fake = idle_fake(&db);
        fake.later(Duration::minutes(60));
        assert_eq!(fake.tick().await.idle.done, 0);
        assert_eq!(state(&db, &row).await, Some(ProtectedBlobState::Reserved));

        fake.later(Duration::minutes(121));
        assert_eq!(fake.tick().await.idle.done, 1);
        assert_eq!(
            reason(&db, &row).await,
            Some(ProtectedBlobDeletedReason::Orphan)
        );
        assert_eq!(counters(&db, CHANNEL).await, (0, 0));
    }

    /// N3, mutation 3: a complete that extends a listed row past the pass's
    /// time wins; the idle pass takes the rows through its own
    /// compare-and-set only, so the extended row stays and the other goes
    #[tokio::test]
    async fn n3_arm_a_cannot_take_row_after_complete_extension() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let extended = chunked(0, in_minutes(1));
        let idle = chunked(0, in_minutes(1));
        reserve(&db, &extended).await;
        reserve(&db, &idle).await;

        // Three hours on, both are listed as idle; the complete then moves
        // one past the pass's own time, before the mark
        let mut fake = idle_fake(&db);
        fake.extend_listed = Some((extended.id.clone(), in_minutes(180 + 75)));
        fake.later(Duration::minutes(180));
        let report = fake.tick().await;

        assert_eq!((report.idle.seen, report.idle.done), (2, 1));
        assert_eq!(report.idle.failed, 0);
        assert_eq!(
            state(&db, &extended).await,
            Some(ProtectedBlobState::Reserved)
        );
        assert_eq!(reason(&db, &extended).await, None);
        assert_eq!(
            reason(&db, &idle).await,
            Some(ProtectedBlobDeletedReason::Orphan)
        );
        assert_eq!(counters(&db, CHANNEL).await, (0, extended.size));
    }

    /// The ids arm (a2) holds as suspects, in id order
    fn suspects(cursors: &Cursors) -> Vec<String> {
        let mut ids: Vec<String> = cursors.access_suspects.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// M3: the reservation of an uploader who left the server is released
    /// `Aborted` and charged on the second tick that finds it so; one whose
    /// uploader keeps access stays
    #[tokio::test]
    async fn m3_removed_member_reservation_released() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let server: revolt_database::Server = serde_json::from_value(serde_json::json!({
            "_id": SERVER,
            "owner": OTHER_USER,
            "name": "files",
            "channels": [CHANNEL],
            "default_permissions": 0,
        }))
        .expect("server");
        db.insert_server(&server).await.expect("server");
        // The uploader's account is there; its membership is not
        db.insert_user(&revolt_database::User {
            id: USER.to_string(),
            username: "uploader".to_string(),
            discriminator: "0001".to_string(),
            ..Default::default()
        })
        .await
        .expect("user");

        let removed = chunked(0, in_minutes(120));
        let kept = ProtectedChannelBlob {
            uploader_user_id: OTHER_USER.to_string(),
            ..chunked(0, in_minutes(120))
        };
        reserve(&db, &removed).await;
        reserve(&db, &kept).await;
        // The store's own answer, not the Fake's
        let keeps = chunked_uploader_keeps_access(&db, &removed).await;
        assert!(!keeps.expect("read"));

        let fake = Fake::new(&db);
        fake.fail("page:sweep");
        fake.access.borrow_mut().insert(kept.id.clone(), true);
        let mut cursors = Cursors::default();

        // The first tick only suspects: nothing is released or charged
        let report = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!(
            (report.access.seen, report.access.done, report.access.failed),
            (2, 0, 0)
        );
        assert_eq!(
            state(&db, &removed).await,
            Some(ProtectedBlobState::Reserved)
        );
        assert_eq!(counters(&db, CHANNEL).await, (0, removed.size + kept.size));
        assert_eq!(released_today(&db, USER, fake.now()).await, 0);

        // The next tick, one `TICK` on, finds the same and releases
        fake.later(Duration::minutes(10));
        let report = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!(
            (report.access.seen, report.access.done, report.access.failed),
            (2, 1, 0)
        );
        assert_eq!(
            reason(&db, &removed).await,
            Some(ProtectedBlobDeletedReason::Aborted)
        );
        assert_eq!(state(&db, &kept).await, Some(ProtectedBlobState::Reserved));
        assert_eq!(counters(&db, CHANNEL).await, (0, kept.size));
        assert_eq!(released_today(&db, USER, fake.now()).await, removed.size);
        assert_eq!(released_today(&db, OTHER_USER, fake.now()).await, 0);

        // A third tick releases nothing more and charges nothing twice
        let report = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!((report.access.done, report.access.failed), (0, 0));
        assert_eq!(released_today(&db, USER, fake.now()).await, removed.size);
        assert_eq!(released_today(&db, OTHER_USER, fake.now()).await, 0);
        assert_eq!(counters(&db, CHANNEL).await, (0, kept.size));
    }

    /// A failed access read is never "lost access": the reservation stays
    /// and the failure is counted. It is no observation either: it neither
    /// makes a suspect nor moves one on. Once the reads answer, the row is
    /// judged on them, on two ticks.
    #[tokio::test]
    async fn access_arm_keeps_on_read_error() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let row = chunked(0, in_minutes(120));
        reserve(&db, &row).await;

        let fake = Fake::new(&db);
        fake.fail("page:sweep");
        fake.fail(format!("access:{}", row.id));
        let mut cursors = Cursors::default();
        let report = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!(
            (report.access.seen, report.access.done, report.access.failed),
            (1, 0, 1)
        );
        assert_eq!(state(&db, &row).await, Some(ProtectedBlobState::Reserved));
        assert_eq!(counters(&db, CHANNEL).await, (0, row.size));
        assert!(cursors.access_suspects.is_empty());

        // Healed, the reads answer: no server, no seat. The failed read did
        // not count, so this is the first loss
        fake.heal();
        fake.fail("page:sweep");
        fake.later(ACCESS_SUSPECT_GAP);
        let report = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!((report.access.done, report.access.failed), (0, 0));
        assert_eq!(state(&db, &row).await, Some(ProtectedBlobState::Reserved));
        let first = cursors.access_suspects.get(&row.id).copied();
        assert!(first.is_some());

        // A read that fails on a suspect keeps it, and keeps it a suspect
        fake.fail(format!("access:{}", row.id));
        fake.later(ACCESS_SUSPECT_GAP * 2);
        let report = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!((report.access.done, report.access.failed), (0, 1));
        assert_eq!(state(&db, &row).await, Some(ProtectedBlobState::Reserved));
        assert_eq!(counters(&db, CHANNEL).await, (0, row.size));
        assert_eq!(cursors.access_suspects.get(&row.id).copied(), first);

        // The second loss the reads answer releases
        fake.heal();
        fake.fail("page:sweep");
        let report = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!((report.access.done, report.access.failed), (1, 0));
        assert_eq!(
            reason(&db, &row).await,
            Some(ProtectedBlobDeletedReason::Aborted)
        );
        assert_eq!(counters(&db, CHANNEL).await, (0, 0));
        assert!(cursors.access_suspects.is_empty());
    }

    /// Mutation 18: one tick that finds an uploader without access releases
    /// nothing. Neither does a second pass at the same time, one that
    /// follows inside `ACCESS_SUSPECT_GAP`, or the first tick of a task
    /// that started again. The tick `ACCESS_SUSPECT_GAP` on releases.
    #[tokio::test]
    async fn access_arm_needs_loss_on_two_separate_ticks() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let lost = chunked(0, in_minutes(120));
        let kept = ProtectedChannelBlob {
            uploader_user_id: OTHER_USER.to_string(),
            ..chunked(0, in_minutes(120))
        };
        reserve(&db, &lost).await;
        reserve(&db, &kept).await;

        let fake = Fake::new(&db);
        fake.fail("page:sweep");
        fake.access.borrow_mut().insert(lost.id.clone(), false);
        fake.access.borrow_mut().insert(kept.id.clone(), true);
        let mut cursors = Cursors::default();

        let report = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!(
            (report.access.seen, report.access.done, report.access.failed),
            (2, 0, 0)
        );
        assert_eq!(suspects(&cursors), vec![lost.id.clone()]);
        let first = cursors.access_suspects.get(&lost.id).copied();

        // A second pass right away, then one inside the gap: neither is the
        // second tick, and neither moves the first time
        for ahead in [Duration::ZERO, ACCESS_SUSPECT_GAP - Duration::minutes(2)] {
            fake.later(ahead);
            let report = fake.tick_from(&SMALL, &mut cursors).await;
            assert_eq!((report.access.seen, report.access.done), (2, 0));
            assert_eq!(state(&db, &lost).await, Some(ProtectedBlobState::Reserved));
            assert_eq!(cursors.access_suspects.get(&lost.id).copied(), first);
        }

        // A task that started again knows no suspect: its first tick, even
        // this late, is one observation
        fake.later(ACCESS_SUSPECT_GAP);
        let report = fake.tick_from(&SMALL, &mut Cursors::default()).await;
        assert_eq!((report.access.seen, report.access.done), (2, 0));
        assert_eq!(state(&db, &lost).await, Some(ProtectedBlobState::Reserved));
        assert_eq!(counters(&db, CHANNEL).await, (0, lost.size + kept.size));
        assert_eq!(released_today(&db, USER, fake.now()).await, 0);

        // The task that saw the first loss sees it again, the gap on
        let report = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!(
            (report.access.seen, report.access.done, report.access.failed),
            (2, 1, 0)
        );
        assert_eq!(
            reason(&db, &lost).await,
            Some(ProtectedBlobDeletedReason::Aborted)
        );
        assert_eq!(state(&db, &kept).await, Some(ProtectedBlobState::Reserved));
        assert_eq!(counters(&db, CHANNEL).await, (0, kept.size));
        assert_eq!(released_today(&db, USER, fake.now()).await, lost.size);
        assert!(cursors.access_suspects.is_empty());
    }

    /// A suspect whose uploader is seen with access again is forgotten: a
    /// later loss is a first loss
    #[tokio::test]
    async fn access_arm_forgets_a_suspect_that_regains_access() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let row = chunked(0, in_minutes(120));
        reserve(&db, &row).await;

        let fake = Fake::new(&db);
        fake.fail("page:sweep");
        fake.access.borrow_mut().insert(row.id.clone(), false);
        let mut cursors = Cursors::default();
        assert_eq!(fake.tick_from(&SMALL, &mut cursors).await.access.done, 0);
        assert_eq!(suspects(&cursors), vec![row.id.clone()]);

        // Access is back on the tick that would have released
        fake.access.borrow_mut().insert(row.id.clone(), true);
        fake.later(ACCESS_SUSPECT_GAP);
        assert_eq!(fake.tick_from(&SMALL, &mut cursors).await.access.done, 0);
        assert!(cursors.access_suspects.is_empty());

        // Lost again, long after the first loss: this one counts as the
        // first, and a pass right after it changes nothing
        fake.access.borrow_mut().insert(row.id.clone(), false);
        fake.later(ACCESS_SUSPECT_GAP * 2);
        for _ in 0..2 {
            let report = fake.tick_from(&SMALL, &mut cursors).await;
            assert_eq!((report.access.seen, report.access.done), (1, 0));
            assert_eq!(state(&db, &row).await, Some(ProtectedBlobState::Reserved));
            assert_eq!(suspects(&cursors), vec![row.id.clone()]);
        }
        assert_eq!(counters(&db, CHANNEL).await, (0, row.size));
        assert_eq!(released_today(&db, USER, fake.now()).await, 0);

        // Seen again the gap after that, it is released
        fake.later(ACCESS_SUSPECT_GAP * 3);
        let report = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!((report.access.done, report.access.failed), (1, 0));
        assert_eq!(
            reason(&db, &row).await,
            Some(ProtectedBlobDeletedReason::Aborted)
        );
        assert_eq!(counters(&db, CHANNEL).await, (0, 0));
    }

    /// `n` chunked reservations in id order, live for two hours
    async fn reserved_rows(db: &Database, n: usize) -> Vec<ProtectedChannelBlob> {
        let mut rows = Vec::new();
        for place in 1..=n {
            let row = numbered(place, chunked(0, in_minutes(120)));
            reserve(db, &row).await;
            rows.push(row);
        }
        rows
    }

    /// A suspect the listing no longer returns (its row gone, uploaded or
    /// released) is dropped by the walk that passes its place, so the map
    /// holds live chunked reservations only. A row that comes back under
    /// the id starts again from one.
    #[tokio::test]
    async fn access_arm_suspects_dropped_when_row_gone() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let rows = reserved_rows(&db, 5).await;
        let ids: Vec<String> = rows.iter().map(|row| row.id.clone()).collect();

        let fake = Fake::new(&db);
        fake.fail("page:sweep");
        fake.keeps.set(Some(false));
        let mut cursors = Cursors::default();
        let report = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!((report.access.seen, report.access.done), (5, 0));
        assert_eq!(suspects(&cursors), ids);

        // The first is gone, the third uploaded, the last released
        remove(&db, &ids[0]).await;
        remove(&db, &ids[2]).await;
        let uploaded = ProtectedChannelBlob {
            state: ProtectedBlobState::Uploaded,
            reserved_until: None,
            ..rows[2].clone()
        };
        put(&db, &uploaded).await;
        let released = db
            .release_chunked_protected_reservation(
                &ids[4],
                ProtectedBlobDeletedReason::Aborted,
                release_day(&fake.now()),
            )
            .await
            .expect("release");
        assert!(released);

        // A pass at the same time releases nothing, and forgets the three
        let report = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!(
            (report.access.seen, report.access.done, report.access.failed),
            (2, 0, 0)
        );
        assert_eq!(suspects(&cursors), vec![ids[1].clone(), ids[3].clone()]);

        // The first row is a reservation again, under its old id. The two
        // suspects go; its own loss is a first one
        put(&db, &rows[0]).await;
        fake.later(ACCESS_SUSPECT_GAP);
        let report = fake.tick_from(&SMALL, &mut cursors).await;
        assert_eq!(
            (report.access.seen, report.access.done, report.access.failed),
            (3, 2, 0)
        );
        assert_eq!(
            state(&db, &rows[0]).await,
            Some(ProtectedBlobState::Reserved)
        );
        for row in [&rows[1], &rows[3]] {
            assert_eq!(
                reason(&db, row).await,
                Some(ProtectedBlobDeletedReason::Aborted)
            );
        }
        assert_eq!(
            state(&db, &uploaded).await,
            Some(ProtectedBlobState::Uploaded)
        );
        assert_eq!(suspects(&cursors), vec![ids[0].clone()]);
    }

    /// A walk the cap stops forgets none of the suspects it has not come
    /// back to: they are released when it reaches them again
    #[tokio::test]
    async fn access_arm_keeps_suspects_a_capped_walk_did_not_reach() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let rows = reserved_rows(&db, 4).await;
        let ids: Vec<String> = rows.iter().map(|row| row.id.clone()).collect();
        let limits = Limits {
            page: 2,
            cap: 2,
            ..LIMITS
        };

        let fake = Fake::new(&db);
        fake.fail("page:sweep");
        fake.keeps.set(Some(false));
        let mut cursors = Cursors::default();

        // Two ticks to see the four, a third to find the end of the walk
        for (seen, known) in [(2, 2), (2, 4), (0, 4)] {
            let report = fake.tick_from(&limits, &mut cursors).await;
            assert_eq!((report.access.seen, report.access.done), (seen, 0));
            assert_eq!(suspects(&cursors).len(), known);
        }
        assert!(cursors.access.is_none());

        // The gap on, each half is released by the tick that reaches it
        fake.later(ACCESS_SUSPECT_GAP);
        let report = fake.tick_from(&limits, &mut cursors).await;
        assert_eq!((report.access.seen, report.access.done), (2, 2));
        assert_eq!(suspects(&cursors), vec![ids[2].clone(), ids[3].clone()]);
        let report = fake.tick_from(&limits, &mut cursors).await;
        assert_eq!((report.access.seen, report.access.done), (2, 2));
        assert!(cursors.access_suspects.is_empty());
        for row in &rows {
            assert_eq!(
                reason(&db, row).await,
                Some(ProtectedBlobDeletedReason::Aborted)
            );
        }
    }

    // -----------------------------------------------------------------
    // Files of a Protected server
    // -----------------------------------------------------------------

    fn server_pool() -> PoolKey {
        PoolKey::Server(SERVER.to_string())
    }

    /// `SERVER` as a Protected server with two protected channels
    async fn protected_server(db: &Database) {
        for channel_id in [CHANNEL, OTHER_CHANNEL] {
            channel(db, channel_id).await;
            entitlement(db, channel_id, ChannelEntitlementState::Active).await;
        }
        // Last: a stored Protected server takes no such channel
        let server: revolt_database::Server = serde_json::from_value(serde_json::json!({
            "_id": SERVER,
            "owner": OTHER_USER,
            "name": "protected",
            "channels": [CHANNEL, OTHER_CHANNEL],
            "default_permissions": 0,
            "protected_mode": true,
        }))
        .expect("server");
        db.insert_server(&server).await.expect("server");
    }

    /// `row` as an upload into a Protected server reserves it
    fn pooled(channel_id: &str, row: ProtectedChannelBlob) -> ProtectedChannelBlob {
        ProtectedChannelBlob {
            path: ProtectedChannelBlob::object_path(channel_id, &row.id),
            channel_id: channel_id.to_string(),
            pool: server_pool().blob_pool(),
            ..row
        }
    }

    /// `(used, reserved)` of the pool of `SERVER`
    async fn pool_counters(db: &Database) -> (i64, i64) {
        let storage = db
            .fetch_protected_pool_storage(&server_pool())
            .await
            .expect("storage");
        (storage.used, storage.reserved)
    }

    async fn pool_released(db: &Database, now: Timestamp) -> i64 {
        db.fetch_protected_pool_released_bytes(&server_pool(), USER, release_day(&now))
            .await
            .expect("released")
    }

    /// Every arm that lets a file go gives its bytes back to the server's
    /// pool, once: an orphan, an idle chunked upload, one whose uploader lost
    /// access and a file whose message is gone, in either channel. The two
    /// chunked releases are charged to the server's daily counter. The
    /// channels' own counters are never written, and the recount arm leaves
    /// the pool alone.
    ///
    /// Control: a driver release that takes the counter from the row's
    /// channel (`PoolKey::Channel` in `PoolKey::of_blob`): the pool keeps
    /// all its bytes.
    #[tokio::test]
    async fn every_arm_releases_into_the_servers_pool() {
        let (db, _guard) = test_db().await;
        protected_server(&db).await;

        let idle = pooled(CHANNEL, chunked(0, in_minutes(-1)));
        let lost = pooled(OTHER_CHANNEL, chunked(0, in_minutes(60)));
        let kept = pooled(CHANNEL, blob(CHANNEL, ProtectedBlobState::Reserved, 0));
        for row in [&idle, &lost, &kept] {
            reserve(&db, row).await;
        }
        assert_eq!(pool_counters(&db).await, (0, 30));

        // Old enough for their arms, and counted
        let orphan = pooled(
            OTHER_CHANNEL,
            blob(CHANNEL, ProtectedBlobState::Uploaded, OLD),
        );
        let gone = pooled(OTHER_CHANNEL, attached(CHANNEL, &new_id(), OLD));
        for row in [&orphan, &gone] {
            put(&db, row).await;
        }
        assert_eq!(
            db.recount_protected_pool(&server_pool())
                .await
                .expect("recount"),
            ProtectedRecount::Healed
        );
        assert_eq!(pool_counters(&db).await, (20, 30));

        let fake = idle_fake(&db);
        fake.access.borrow_mut().insert(lost.id.clone(), false);
        let mut cursors = Cursors::default();
        let report = fake.tick_from(&WIDE, &mut cursors).await;
        assert_eq!(
            (
                report.orphans.done,
                report.idle.done,
                report.access.done,
                report.attached.done
            ),
            (1, 1, 0, 1)
        );
        assert_eq!(pool_counters(&db).await, (0, 20));

        fake.later(ACCESS_SUSPECT_GAP);
        let report = fake.tick_from(&WIDE, &mut cursors).await;
        assert_eq!(report.access.done, 1);
        assert_eq!(pool_counters(&db).await, (0, 10));

        for row in [&idle, &lost, &orphan, &gone] {
            assert_eq!(
                state(&db, row).await,
                Some(ProtectedBlobState::Deleted),
                "{}",
                row.id
            );
        }
        assert_eq!(state(&db, &kept).await, Some(ProtectedBlobState::Reserved));
        // Two releases of ten bytes, unless midnight came between the ticks
        let (first, second) = (Timestamp::now_utc(), fake.now());
        let charged = if release_day(&first) == release_day(&second) {
            pool_released(&db, first).await
        } else {
            pool_released(&db, first).await + pool_released(&db, second).await
        };
        assert_eq!(charged, 20);
        for channel_id in [CHANNEL, OTHER_CHANNEL] {
            assert_eq!(counters(&db, channel_id).await, (0, 0), "{channel_id}");
        }
        assert_eq!(released_today(&db, USER, Timestamp::now_utc()).await, 0);
    }
}
