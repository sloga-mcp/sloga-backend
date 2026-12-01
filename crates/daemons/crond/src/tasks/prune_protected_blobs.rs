//! Reconciler of protected-channel files (protected channels design 7.7.5 to
//! 7.7.7, #358). This job deletes users' encrypted files for good, so every
//! doubt keeps the file: a read that fails is never "gone", and a row that
//! does not add up is left alone and logged.
//!
//! Each tick runs four arms in order. An arm that fails never stops the next:
//!
//! - (a) orphans: `Reserved` and `Uploaded` rows idle for longer than
//!   `blob_orphan_hours` become `Deleted { Orphan }`. A claim that landed
//!   first wins. An upload runs for at most 10 minutes (autumn), far inside
//!   the limit, whose minimum is an hour.
//! - (b) anti-join: an `Attached` row older than
//!   `blob_reconcile_grace_minutes` whose message, channel or entitlement is
//!   gone (`Cause`) is marked through its message id, never by channel. It
//!   is judged again right before the mark.
//! - (c) sweep: the object of a `Deleted` row is deleted FIRST, then the row.
//!   A crash in between leaves a row whose next sweep succeeds, since
//!   deleting a missing object is a success. A legal hold on the row's
//!   server, or a failed read of it, deletes nothing of that server.
//! - (d) recount: the storage counters are rebuilt from the rows.
//!
//! Held rows (S9) are skipped by every arm: the driver never lists them, and
//! the sweep reads each row again before it deletes the object.
//!
//! Why the grace is enough for (b): a send inserts its message and claims its
//! files in ONE transaction, on a channel whose entitlement and `protected`
//! flag it checked first, and the claim sets `updated_at`. So there is no
//! moment when a row is `Attached` and its message is not stored yet; the
//! grace only has to outlast a read served by a primary that just lost an
//! election. An entitlement is written before its channel can be protected,
//! replaced in place by a new grant, and removed only with its channel or
//! (a launch that never happened) while the channel is not protected, so
//! protecting a channel never leaves `Attached` rows without one. `Deleted`
//! is terminal. The reads use the client's read preference, which is primary
//! unless the connection string says otherwise.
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
//! object) never pin the ones behind them. The task reads no feature flag:
//! removal always works.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    time::Duration as StdDuration,
};

use iso8601_timestamp::{Duration, Timestamp};
use log::{debug, error, info, warn};
use revolt_config::ProtectedChannelFeatures;
use revolt_database::{
    Channel, ChannelEntitlement, ChannelEntitlementState, Database, Message,
    ProtectedBlobDeletedReason, ProtectedBlobState, ProtectedChannelBlob, ServerLegalHold, AMQP,
};
use revolt_files::delete_from_s3;
use revolt_result::{Error, ErrorType, Result};
use tokio::time::sleep;

/// Time between two ticks
const TICK: StdDuration = StdDuration::from_secs(10 * 60);

/// Every object of a channel file lives under this prefix
const OBJECT_PREFIX: &str = "e2ee_pc/";

/// The most message ids one mark takes
const MARK_BATCH: usize = 20;

/// Failed marks in a row before a failed batch is no longer tried message by
/// message: a database that is down must not multiply the work. A mark that
/// lands starts the count again.
const MARK_FAILURES: u32 = 5;

/// How much one arm does per tick
struct Limits {
    /// Rows read per page
    page: i64,
    /// Rows looked at per tick
    cap: i64,
    /// Object deletes failing in a row before the sweep takes the store to be
    /// down and waits for the next tick (it goes on after them)
    failures: u32,
}

const LIMITS: Limits = Limits {
    page: 200,
    cap: 5_000,
    failures: 25,
};

impl Limits {
    /// The size of the next page after `seen` rows; `None` at the cap
    fn next(&self, seen: i64) -> Option<i64> {
        let left = self.cap - seen;
        (left > 0).then(|| left.min(self.page))
    }
}

/// Where each arm goes on next tick; `None` starts over
#[derive(Default)]
struct Cursors {
    orphans: Option<(Timestamp, String)>,
    attached: Option<String>,
    sweep: Option<(Timestamp, String)>,
    recount: Option<String>,
}

/// What one arm did in one tick
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Counts {
    /// Rows (or channels) looked at
    seen: i64,
    /// Rows marked, swept, or channels recounted
    done: u64,
    /// Rows a legal hold kept
    held: u64,
    /// Rows that do not add up; left alone
    corrupt: u64,
    /// Failed reads, writes and object deletes
    failed: u64,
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
            corrupt,
            failed,
        } = self;
        let summary = format!(
            "protected blobs, {arm}: {seen} seen, {done} done, {held} held, {corrupt} corrupt, \
             {failed} failed"
        );
        if *failed > 0 || *corrupt > 0 {
            error!("{summary}");
        } else if *done > 0 {
            info!("{summary}");
        } else {
            debug!("{summary}");
        }
    }
}

/// What one tick did
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Report {
    orphans: Counts,
    attached: Counts,
    sweep: Counts,
    recount: Counts,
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
trait Backend {
    fn db(&self) -> &Database;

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

    async fn mark(
        &self,
        message_ids: &[String],
        reason: ProtectedBlobDeletedReason,
    ) -> Result<u64> {
        self.db()
            .mark_protected_blobs_deleted_for_messages(message_ids, reason)
            .await
    }

    async fn blob(&self, row: &ProtectedChannelBlob) -> Result<Option<ProtectedChannelBlob>> {
        found(
            self.db()
                .fetch_protected_blob(&row.channel_id, &row.id)
                .await,
        )
    }

    async fn message(&self, id: &str) -> Result<Option<Message>> {
        found(self.db().fetch_message(id).await)
    }

    async fn channel(&self, id: &str) -> Result<Option<Channel>> {
        found(self.db().fetch_channel(id).await)
    }

    async fn entitlement(&self, channel_id: &str) -> Result<Option<ChannelEntitlement>> {
        self.db().fetch_channel_entitlement(channel_id).await
    }

    async fn legal_hold(&self, server_id: &str) -> Result<Option<ServerLegalHold>> {
        self.db().fetch_server_legal_hold(server_id).await
    }

    async fn delete_object(&self, bucket_id: &str, path: &str) -> Result<()> {
        delete_from_s3(bucket_id, path).await
    }

    async fn recount(&self, channel_id: &str) -> Result<()> {
        self.db().recount_protected_storage(channel_id).await
    }
}

/// Production
struct Live<'a> {
    db: &'a Database,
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
async fn tick<B: Backend>(
    backend: &B,
    features: &ProtectedChannelFeatures,
    limits: &Limits,
    cursors: &mut Cursors,
) -> Report {
    let now = Timestamp::now_utc();
    let orphan_age = Duration::hours(i64::from(features.blob_orphan_hours));
    let grace = Duration::minutes(i64::from(features.blob_reconcile_grace_minutes));
    let mut report = Report::default();

    // An age before the calendar begins: no row is that old
    if let Some(older_than) = now.checked_sub(orphan_age) {
        report.orphans = reap_orphans(backend, older_than, limits, &mut cursors.orphans).await;
    }
    if let Some(older_than) = now.checked_sub(grace) {
        report.attached = anti_join(backend, older_than, limits, &mut cursors.attached).await;
    }
    report.sweep = sweep(backend, limits, &mut cursors.sweep).await;
    report.recount = recount(backend, limits, &mut cursors.recount).await;

    report.orphans.log("orphans");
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
    let mut counts = Counts::default();

    while let Some(limit) = limits.next(counts.seen) {
        let page = match backend.stale_page(older_than, cursor.clone(), limit).await {
            Ok(page) => page,
            Err(error) => {
                error!("PROTECTED_BLOB_ORPHAN_PAGE_FAILED: {error:?}");
                counts.fail(&error);
                *cursor = None;
                return counts;
            }
        };
        let last_page = (page.len() as i64) < limit;

        for row in page {
            counts.seen += 1;
            let marked = backend
                .db()
                .mark_protected_blob_deleted(&row.id, ProtectedBlobDeletedReason::Orphan)
                .await;
            match marked {
                Ok(()) => counts.done += 1,
                // Claimed, held or gone since it was listed
                Err(error)
                    if matches!(
                        error.error_type,
                        ErrorType::ProtectedBlobInvalid | ErrorType::NotFound
                    ) =>
                {
                    debug!("protected blob {} is no orphan any more", row.id)
                }
                Err(error) => {
                    error!(
                        "PROTECTED_BLOB_ORPHAN_FAILED blob={}, retrying next tick: {error:?}",
                        row.id
                    );
                    counts.fail(&error);
                }
            }
            *cursor = Some((row.updated_at, row.id));
        }

        if last_page {
            *cursor = None;
            break;
        }
    }

    counts
}

/// Why an `Attached` row is gone (#358)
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

impl Cause {
    fn reason(self) -> ProtectedBlobDeletedReason {
        match self {
            Cause::NoMessage => ProtectedBlobDeletedReason::MessageGone,
            Cause::NoChannel | Cause::NoEntitlement => ProtectedBlobDeletedReason::ChannelDeleted,
            Cause::EntitlementDeleted => ProtectedBlobDeletedReason::Purged,
        }
    }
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

/// The rows of `rows` that are gone. The mark works by message id, so a row
/// that was not judged gone keeps every other row of its message too.
async fn gone_rows<'a, B: Backend>(
    backend: &B,
    rows: &[&'a ProtectedChannelBlob],
    counts: &mut Counts,
) -> Vec<(&'a ProtectedChannelBlob, Cause)> {
    let mut gone = Vec::new();
    let mut kept = HashSet::new();

    for row in rows.iter().copied() {
        match judge(backend, row).await {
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
                counts.corrupt += 1;
            }
            Err(error) => {
                error!(
                    "PROTECTED_BLOB_JUDGE_FAILED blob={} message={:?}, retrying next tick: \
                     {error:?}",
                    row.id, row.message_id
                );
                counts.fail(&error);
            }
        }
        kept.insert(row.message_id.as_deref());
    }

    gone.retain(|(row, _)| !kept.contains(&row.message_id.as_deref()));
    gone
}

/// Arm (b)
async fn anti_join<B: Backend>(
    backend: &B,
    older_than: Timestamp,
    limits: &Limits,
    cursor: &mut Option<String>,
) -> Counts {
    let mut counts = Counts::default();
    let mut failures_in_a_row = 0;

    while let Some(limit) = limits.next(counts.seen) {
        let page = match backend
            .attached_page(older_than, cursor.clone(), limit)
            .await
        {
            Ok(page) => page,
            Err(error) => {
                error!("PROTECTED_BLOB_ATTACHED_PAGE_FAILED: {error:?}");
                counts.fail(&error);
                *cursor = None;
                return counts;
            }
        };
        let last_page = (page.len() as i64) < limit;
        counts.seen += page.len() as i64;

        let rows: Vec<&ProtectedChannelBlob> = page.iter().collect();
        let candidates: Vec<&ProtectedChannelBlob> = gone_rows(backend, &rows, &mut counts)
            .await
            .into_iter()
            .map(|(row, _)| row)
            .collect();

        for batch in candidates.chunks(MARK_BATCH) {
            // Read it all again right before the mark
            let gone = gone_rows(backend, batch, &mut counts).await;
            mark_gone(backend, &gone, &mut failures_in_a_row, &mut counts).await;
        }

        if let Some(row) = page.last() {
            *cursor = Some(row.id.clone());
        }
        if last_page {
            *cursor = None;
            break;
        }
    }

    counts
}

/// Mark the messages of at most `MARK_BATCH` gone rows, one call per cause.
/// The mark reads its rows strictly, so one row that does not decode fails
/// the whole call: a failed call is made again message by message.
async fn mark_gone<B: Backend>(
    backend: &B,
    gone: &[(&ProtectedChannelBlob, Cause)],
    failures_in_a_row: &mut u32,
    counts: &mut Counts,
) {
    let mut by_cause: BTreeMap<Cause, BTreeMap<String, Vec<&ProtectedChannelBlob>>> =
        BTreeMap::new();
    for (row, cause) in gone.iter().copied() {
        let Some(message_id) = &row.message_id else {
            continue;
        };
        if cause == Cause::NoEntitlement {
            warn!(
                "PROTECTED_BLOB_CHANNEL_WITHOUT_ENTITLEMENT channel={} blob={}",
                row.channel_id, row.id
            );
        }
        by_cause
            .entry(cause)
            .or_default()
            .entry(message_id.clone())
            .or_default()
            .push(row);
    }

    for (cause, messages) in by_cause {
        let message_ids: Vec<String> = messages.keys().cloned().collect();
        match backend.mark(&message_ids, cause.reason()).await {
            Ok(moved) => {
                counts.done += moved;
                *failures_in_a_row = 0;
            }
            Err(error) if message_ids.len() > 1 && *failures_in_a_row < MARK_FAILURES => {
                warn!(
                    "PROTECTED_BLOB_MARK_FAILED cause={cause:?} messages={message_ids:?}, marking \
                     one by one: {error:?}"
                );
                mark_one_by_one(backend, &messages, failures_in_a_row, counts).await;
            }
            Err(error) => {
                error!(
                    "PROTECTED_BLOB_MARK_FAILED cause={cause:?} messages={message_ids:?}, \
                     retrying next tick: {error:?}"
                );
                counts.fail(&error);
                *failures_in_a_row += 1;
            }
        }
    }
}

/// The messages of a failed mark, one call each and no second try. Each is
/// judged once more, since the failed call may have taken a while.
async fn mark_one_by_one<B: Backend>(
    backend: &B,
    messages: &BTreeMap<String, Vec<&ProtectedChannelBlob>>,
    failures_in_a_row: &mut u32,
    counts: &mut Counts,
) {
    for (message_id, rows) in messages {
        let gone = gone_rows(backend, rows, counts).await;
        let Some((_, cause)) = gone.first() else {
            continue;
        };
        match backend
            .mark(std::slice::from_ref(message_id), cause.reason())
            .await
        {
            Ok(moved) => {
                counts.done += moved;
                *failures_in_a_row = 0;
            }
            Err(error) => {
                error!(
                    "PROTECTED_BLOB_MARK_FAILED cause={cause:?} message={message_id}, retrying \
                     next tick: {error:?}"
                );
                counts.fail(&error);
                *failures_in_a_row += 1;
                if *failures_in_a_row >= MARK_FAILURES {
                    error!(
                        "PROTECTED_BLOB_MARK_PAUSED: {failures_in_a_row} marks failed in a row; \
                         the rest of the batch waits for the next tick"
                    );
                    return;
                }
            }
        }
    }
}

/// Whether a server is under legal hold, as read once per tick
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hold {
    Clear,
    Set,
    /// The read failed: nothing of the server is deleted this tick
    Unreadable,
}

async fn server_hold<B: Backend>(
    backend: &B,
    server_id: &str,
    holds: &mut HashMap<String, Hold>,
    counts: &mut Counts,
) -> Hold {
    if let Some(hold) = holds.get(server_id) {
        return *hold;
    }

    let hold = if server_id.is_empty() {
        error!("PROTECTED_BLOB_WITHOUT_SERVER: no hold can be read, nothing is deleted");
        counts.corrupt += 1;
        Hold::Unreadable
    } else {
        match backend.legal_hold(server_id).await {
            Ok(None) => Hold::Clear,
            Ok(Some(_)) => Hold::Set,
            Err(error) => {
                error!("PROTECTED_BLOB_HOLD_UNREADABLE server={server_id}: {error:?}");
                counts.fail(&error);
                Hold::Unreadable // fail closed
            }
        }
    };
    holds.insert(server_id.to_string(), hold);
    hold
}

/// What the sweep did with one row
enum Swept {
    Deleted,
    /// A legal hold covers it, or could not be read
    Held,
    /// Its path is not its own object's
    Corrupt,
    /// Not the row that was listed any more (swept by another replica, held)
    Changed,
    /// The object was not deleted; the row stays
    ObjectFailed(Error),
    /// A database call failed; the row stays
    Failed(Error),
}

/// Whether the row's path is the one object it may delete
fn owns_its_object(row: &ProtectedChannelBlob) -> bool {
    row.path.starts_with(OBJECT_PREFIX)
        && row.path == ProtectedChannelBlob::object_path(&row.channel_id, &row.id)
}

/// Arm (c) for one row: the legal hold, then the object, then the row
async fn sweep_row<B: Backend>(
    backend: &B,
    row: &ProtectedChannelBlob,
    holds: &mut HashMap<String, Hold>,
    counts: &mut Counts,
) -> Swept {
    if !owns_its_object(row) {
        return Swept::Corrupt;
    }
    let hold = server_hold(backend, &row.server_id, holds, counts).await;
    if hold != Hold::Clear {
        return Swept::Held;
    }

    // Listed rows are `Deleted` and unheld. A page takes a while, and S9 may
    // have put this row under hold since.
    let current = match backend.blob(row).await {
        Ok(current) => current,
        Err(error) => return Swept::Failed(error),
    };
    if row.state != ProtectedBlobState::Deleted || current.as_ref() != Some(row) {
        return Swept::Changed;
    }

    if let Err(error) = backend.delete_object(&row.bucket_id, &row.path).await {
        return Swept::ObjectFailed(error);
    }
    match backend.db().delete_protected_blob_row(&row.id).await {
        Ok(()) => Swept::Deleted,
        Err(error) => Swept::Failed(error),
    }
}

/// Arm (c)
async fn sweep<B: Backend>(
    backend: &B,
    limits: &Limits,
    cursor: &mut Option<(Timestamp, String)>,
) -> Counts {
    let mut counts = Counts::default();
    let mut holds = HashMap::new();
    let mut failures_in_a_row = 0;

    while let Some(limit) = limits.next(counts.seen) {
        let page = match backend.sweep_page(cursor.clone(), limit).await {
            Ok(page) => page,
            Err(error) => {
                error!("PROTECTED_BLOB_SWEEP_PAGE_FAILED: {error:?}");
                counts.fail(&error);
                *cursor = None;
                return counts;
            }
        };
        let last_page = (page.len() as i64) < limit;

        for row in page {
            counts.seen += 1;
            match sweep_row(backend, &row, &mut holds, &mut counts).await {
                Swept::Deleted => {
                    counts.done += 1;
                    failures_in_a_row = 0;
                }
                Swept::Held => counts.held += 1,
                Swept::Corrupt => {
                    error!(
                        "PROTECTED_BLOB_PATH_MISMATCH blob={} channel={}: the path is not the \
                         row's own object; nothing deleted",
                        row.id, row.channel_id
                    );
                    counts.corrupt += 1;
                }
                Swept::Changed => {}
                Swept::ObjectFailed(error) => {
                    error!(
                        "PROTECTED_BLOB_OBJECT_DELETE_FAILED blob={}, the row stays: {error:?}",
                        row.id
                    );
                    counts.fail(&error);
                    failures_in_a_row += 1;
                }
                Swept::Failed(error) => {
                    error!(
                        "PROTECTED_BLOB_SWEEP_FAILED blob={}, the row stays: {error:?}",
                        row.id
                    );
                    counts.fail(&error);
                }
            }
            *cursor = Some((row.updated_at, row.id));

            if failures_in_a_row >= limits.failures {
                error!(
                    "PROTECTED_BLOB_SWEEP_PAUSED: {failures_in_a_row} object deletes failed in a \
                     row; the rest waits for the next tick"
                );
                return counts;
            }
        }

        if last_page {
            *cursor = None;
            break;
        }
    }

    counts
}

/// Arm (d)
async fn recount<B: Backend>(backend: &B, limits: &Limits, cursor: &mut Option<String>) -> Counts {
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
                Ok(()) => counts.done += 1,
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

    use std::cell::RefCell;

    use revolt_database::{
        mongodb::bson::{doc, Document},
        test_teardown::TestDatabaseGuard,
        ChannelEntitlementSource, DatabaseInfo, ProtectedChannelStorage,
    };
    use revolt_result::create_error;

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
        failures: 25,
    };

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
            created_at: minutes_ago(age),
            updated_at: minutes_ago(age),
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

    /// The database as it is, an object store that records, and failures on
    /// demand
    struct Fake<'a> {
        live: Live<'a>,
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
    }

    impl<'a> Fake<'a> {
        fn new(db: &'a Database) -> Fake<'a> {
            Fake {
                live: Live { db },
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
            }
        }

        fn fail(&self, call: impl Into<String>) {
            self.bad.borrow_mut().insert(call.into());
        }

        fn heal(&self) {
            self.bad.borrow_mut().clear();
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
            let id = path.rsplit('/').next().unwrap_or_default();
            let row_stored = stored(self.db(), id).await.is_some();
            self.objects
                .borrow_mut()
                .push((path.to_string(), row_stored));
            Ok(())
        }

        async fn recount(&self, channel_id: &str) -> Result<()> {
            self.check(format!("recount:{channel_id}"))?;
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

    /// Arm (b): each cause, with its reason
    #[tokio::test]
    async fn each_gone_cause_marks_with_its_reason() {
        let (db, _guard) = test_db().await;
        live_channel(&db).await;
        let (no_entitlement, tombstone) = (new_id(), new_id());
        channel(&db, &no_entitlement).await;
        channel(&db, &tombstone).await;
        entitlement(&db, &tombstone, ChannelEntitlementState::Deleted).await;

        let mut rows = vec![(
            attached(CHANNEL, &new_id(), OLD),
            ProtectedBlobDeletedReason::MessageGone,
        )];
        for (channel_id, expected) in [
            (GONE_CHANNEL, ProtectedBlobDeletedReason::ChannelDeleted),
            (
                no_entitlement.as_str(),
                ProtectedBlobDeletedReason::ChannelDeleted,
            ),
            (tombstone.as_str(), ProtectedBlobDeletedReason::Purged),
        ] {
            let message_id = new_id();
            let row = attached(channel_id, &message_id, OLD);
            message(&db, &message_id, channel_id, &[&row.id]).await;
            rows.push((row, expected));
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
        let report = fake.tick().await;

        assert_eq!((report.attached.seen, report.attached.done), (5, 4));
        assert_eq!((report.attached.failed, report.attached.corrupt), (0, 0));
        for (row, expected) in rows {
            assert_eq!(state(&db, &row).await, Some(ProtectedBlobState::Deleted));
            assert_eq!(reason(&db, &row).await, Some(expected));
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
        let limits = Limits { page: 50, ..SMALL };
        let report = fake.tick_from(&limits, &mut Cursors::default()).await;

        assert_eq!((report.attached.done, report.attached.failed), (3, 1));
        for (index, row) in rows.iter().enumerate() {
            let expected = match index {
                1 => ProtectedBlobState::Attached,
                _ => ProtectedBlobState::Deleted,
            };
            assert_eq!(state(&db, row).await, Some(expected), "row {index}");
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
        let limits = Limits { page: 50, ..SMALL };
        let report = fake.tick_from(&limits, &mut Cursors::default()).await;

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
    /// deleted channel included, until it is cleared. One read per server.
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
        let report = fake.tick().await;

        assert_eq!((report.sweep.held, report.sweep.done), (3, 1));
        assert_eq!(fake.deleted(), vec![free.path.clone()]);
        for row in &held {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Deleted));
        }
        let mut reads = fake.hold_reads.borrow().clone();
        reads.sort();
        assert_eq!(reads, [SERVER, OTHER_SERVER]);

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
        let report = fake.tick().await;

        assert_eq!((report.sweep.corrupt, report.sweep.done), (5, 1));
        assert_eq!(fake.deleted(), vec![other.path.clone()]);
        for row in &corrupt {
            assert_eq!(state(&db, row).await, Some(ProtectedBlobState::Deleted));
        }
    }

    /// The second of two ticks finds nothing to do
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
        assert_eq!(first.sweep.done, 3);
        let before = db.fetch_protected_storage(CHANNEL).await.expect("storage");

        let second = fake.tick().await;
        assert_eq!(second.orphans, Counts::default());
        assert_eq!((second.attached.seen, second.attached.done), (1, 0));
        assert_eq!(second.sweep, Counts::default());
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
        let limits = Limits {
            page: 2,
            cap: 3,
            failures: 25,
        };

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
        let limits = Limits {
            page: 2,
            cap: 3,
            failures: 25,
        };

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
            page: 2,
            cap: 1_000,
            failures: 3,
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
}
