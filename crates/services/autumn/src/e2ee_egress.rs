//! Egress metering for E2EE attachment fetches (phase 4, slice 3).
//!
//! A chunked DM fetch is charged before its first byte, by the length of the
//! response, to three counters, narrowest first: the calling device's
//! `served` on the blob row (F15, at most `E2EE_SERVED_FACTOR` times the
//! size), the sender's day and the recipient's day (M6). The bytes a device
//! has not been served before are the sender's; anything it fetches again is
//! its own.
//!
//! The fleet counter (OD-R5-13) is different: it counts the bytes that were
//! really streamed (`meter_fleet`), so declaring a length moves nothing. Only
//! chunked fetches are refused at the fleet cap. One-shot fetches are counted
//! while `[features.e2ee_attachments]` is on and are never refused.
//!
//! Chunked fetches fail closed: a counter that cannot be read or written
//! serves nothing. The fleet count itself never fails a fetch. A metered
//! stream is cut short once its own add finds the day at the fleet cap, so
//! the cap bounds a burst to about `FLEET_FLUSH_BYTES` per open stream.

use futures::{Stream, StreamExt};
use revolt_config::E2eeEgressLimits;
use revolt_database::{
    iso8601_timestamp::{Duration, Timestamp},
    release_day, Database, E2EEBlob, E2eeDayScope, E2eeServedCharge,
};
use revolt_result::{create_error, Error, ErrorType, Result};

use crate::protected_blobs::{egress_window, EgressWindow};

/// Un-flushed bytes at which a metered stream adds them to the fleet counter
pub(crate) const FLEET_FLUSH_BYTES: u64 = 33_554_432;

/// The F15 wait for a blob that has no `expires_at`
const SERVED_CAP_RETRY_SECS: u64 = 86_400;

/// The day limits of a fetch of `sender_user_id`'s blob: from the block when
/// it is valid (whatever `enabled` says), else the defaults
pub(crate) async fn limits_for(sender_user_id: &str) -> E2eeEgressLimits {
    crate::e2ee_upload::e2ee_attachments()
        .await
        .egress_limits_for(sender_user_id)
}

/// Who pays for `length` bytes of a blob of `size` to a device that was
/// served `served_before` bytes of it: `(sender_part, slop)`. The first
/// `size` bytes a device is served are the sender's; the rest is the
/// recipient's own.
pub(crate) fn split_delivery(size: i64, served_before: i64, length: i64) -> (i64, i64) {
    let length = length.max(0);
    let sender_part = size.saturating_sub(served_before).clamp(0, length);

    (sender_part, length - sender_part)
}

/// A counter fault serves nothing. A counter call the data layer refuses is
/// a server bug, not the caller's request.
fn fault(error: Error) -> Error {
    if matches!(error.error_type, ErrorType::InvalidOperation) {
        create_error!(InternalError)
    } else {
        error
    }
}

/// The UTC day of `now_secs` and the wait to its end. The day every counter
/// is keyed by comes from `release_day`, the one shared helper.
fn day_window(now_secs: i64) -> Result<EgressWindow> {
    let mut window = egress_window(now_secs).ok_or_else(|| create_error!(InternalError))?;
    let now = Timestamp::UNIX_EPOCH
        .checked_add(Duration::seconds(now_secs))
        .ok_or_else(|| create_error!(InternalError))?;
    window.day = release_day(&now);

    Ok(window)
}

fn unix_seconds(now: &Timestamp) -> i64 {
    now.duration_since(Timestamp::UNIX_EPOCH).whole_seconds()
}

/// The F15 refusal: this device is at its cap on this blob until the blob
/// is gone
fn served_cap_refusal(blob: &E2EEBlob, now: &Timestamp) -> Error {
    let retry_after = match blob.expires_at {
        Some(expires_at) => {
            u64::try_from(expires_at.duration_since(*now).whole_seconds().max(1)).unwrap_or(1)
        }
        None => SERVED_CAP_RETRY_SECS,
    };

    create_error!(InSlowmode { retry_after })
}

/// Read one day counter. A stored counter that cannot be trusted is an
/// error, never 0.
async fn day_bytes(
    db: &Database,
    scope: E2eeDayScope,
    user_id: Option<&str>,
    day: i32,
) -> Result<i64> {
    let held = db.fetch_e2ee_day_bytes(scope, user_id, day).await;
    held.map_err(fault)
}

/// Add `bytes` to one user's day counter unless that passes `budget`; a
/// refusal is a 429 until the next UTC midnight and changes nothing
async fn add_day_bytes(
    db: &Database,
    scope: E2eeDayScope,
    user_id: &str,
    day: i32,
    bytes: i64,
    budget: Option<i64>,
    retry_after: u64,
) -> Result<()> {
    match db
        .add_e2ee_day_bytes(scope, Some(user_id), day, bytes, budget)
        .await
    {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(create_error!(InSlowmode { retry_after })),
        Err(error) => Err(fault(error)),
    }
}

/// Chunked DM GET, step 4: whether `length` more bytes of `blob` still fit
/// every limit of this device. Reads only, asked before the store, so a
/// caller over a limit costs no store call. Its answer can be old;
/// `charge_dm_chunked` decides. Order: this device's served cap (from the
/// row just read), the sender's day, the recipient's day, the fleet.
pub(crate) async fn check_dm_chunked(
    db: &Database,
    blob: &E2EEBlob,
    user_id: &str,
    device_id: &str,
    length: u64,
    now: Timestamp,
    limits: &E2eeEgressLimits,
) -> Result<()> {
    let bytes = i64::try_from(length).map_err(|_| create_error!(InternalError))?;
    let now_secs = unix_seconds(&now);
    let window = day_window(now_secs)?;
    let day = release_day(&now);

    // A device that is not listed, or that released the blob, learns nothing
    let served = match blob.served_by(user_id, device_id) {
        Some(served) if blob.authorizes_chunked_fetch(user_id, device_id) => served,
        _ => return Err(create_error!(NotFound)),
    };
    if served < 0 {
        return Err(create_error!(InternalError));
    }
    match served.checked_add(bytes) {
        Some(total) if total <= blob.served_cap() => {}
        _ => return Err(served_cap_refusal(blob, &now)),
    }

    let (sender_part, slop) = split_delivery(blob.size, served, bytes);
    if sender_part > 0 {
        let sender = Some(blob.uploader_user_id.as_str());
        let held = day_bytes(db, E2eeDayScope::Sender, sender, day).await?;
        if held.saturating_add(sender_part) > limits.sender_bytes_per_day {
            return Err(create_error!(InSlowmode {
                retry_after: window.retry_after
            }));
        }
    }
    if slop > 0 {
        let held = day_bytes(db, E2eeDayScope::Recipient, Some(user_id), day).await?;
        if held.saturating_add(slop) > limits.recipient_bytes_per_day {
            return Err(create_error!(InSlowmode {
                retry_after: window.retry_after
            }));
        }
    }

    check_fleet_chunked(db, length, now_secs, limits.fleet_bytes_per_day).await
}

/// Chunked DM GET, step 6: charge `length` bytes before the first one is
/// sent, never refunded. Each add is atomic and decides for itself: this
/// device's `served` on the row, then the sender's day with the bytes the
/// device had not been served before, then the caller's own day with the
/// rest. A refusal leaves the earlier charges standing. The fleet is not
/// charged here; `meter_fleet` counts what is streamed.
pub(crate) async fn charge_dm_chunked(
    db: &Database,
    blob: &E2EEBlob,
    user_id: &str,
    device_id: &str,
    length: u64,
    now: Timestamp,
    limits: &E2eeEgressLimits,
) -> Result<()> {
    let bytes = i64::try_from(length).map_err(|_| create_error!(InternalError))?;
    let retry_after = day_window(unix_seconds(&now))?.retry_after;
    let day = release_day(&now);

    let charge = db
        .charge_e2ee_blob_served(&blob.id, user_id, device_id, bytes, blob.served_cap())
        .await
        .map_err(fault)?;
    let served_before = match charge {
        E2eeServedCharge::Charged { served_before } => served_before,
        E2eeServedCharge::OverCap => return Err(served_cap_refusal(blob, &now)),
        // Gone, not listed, or released since the row was read
        E2eeServedCharge::NotRecipient => return Err(create_error!(NotFound)),
    };

    let (sender_part, slop) = split_delivery(blob.size, served_before, bytes);
    if sender_part > 0 {
        let sender = blob.uploader_user_id.as_str();
        let budget = Some(limits.sender_bytes_per_day);
        let scope = E2eeDayScope::Sender;
        add_day_bytes(db, scope, sender, day, sender_part, budget, retry_after).await?;
    }
    if slop > 0 {
        let budget = Some(limits.recipient_bytes_per_day);
        let scope = E2eeDayScope::Recipient;
        add_day_bytes(db, scope, user_id, day, slop, budget, retry_after).await?;
    }

    Ok(())
}

/// One of the day's two fleet alerts
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FleetAlert {
    /// The day's total reached half the cap
    Half { day: i32, bytes: i64, cap: i64 },
    /// The day's total reached the cap, or a chunked fetch was refused at it
    CapReached { day: i32, cap: i64 },
}

impl FleetAlert {
    fn line(&self) -> String {
        match self {
            FleetAlert::Half { day, bytes, cap } => {
                format!("E2EE_EGRESS_HALF day={day} bytes={bytes} cap={cap}")
            }
            FleetAlert::CapReached { day, cap } => {
                format!("E2EE_EGRESS_CAP_REACHED day={day} cap={cap}")
            }
        }
    }

    /// Log the alert and hand it to error reporting
    fn raise(&self) {
        let line = self.line();
        tracing::error!("{line}");
        revolt_config::capture_message(&line, revolt_config::Level::Error);
    }
}

/// Claim one of the day's fleet alerts; true for one caller per day per
/// mark across every instance. A claim that fails is logged and not raised.
async fn claim_fleet_alert(db: &Database, day: i32, full: bool, threshold: i64) -> bool {
    match db.claim_e2ee_fleet_alert(day, full, threshold).await {
        Ok(claimed) => claimed,
        Err(error) => {
            tracing::error!("E2EE_EGRESS_ALERT_FAILED day={day} full={full} error={error:?}");
            false
        }
    }
}

/// Whether `bytes` more streamed bytes may start now: refused, with a 429
/// until the next UTC midnight, once the day's fleet counter is at
/// `fleet_bytes_per_day`. Reads only and fails closed. The fleet is counted
/// as it is streamed, so the request's own `length` is not part of the
/// test; the overshoot is what `meter_fleet` lets each open stream send
/// before it cuts it, about `FLEET_FLUSH_BYTES`.
pub(crate) async fn check_fleet_chunked(
    db: &Database,
    _length: u64,
    now_secs: i64,
    fleet_bytes_per_day: i64,
) -> Result<()> {
    let window = day_window(now_secs)?;
    let held = day_bytes(db, E2eeDayScope::Fleet, None, window.day).await?;
    if held < fleet_bytes_per_day {
        return Ok(());
    }

    // Raised once a day, also when no add saw the total cross the cap
    if claim_fleet_alert(db, window.day, true, 0).await {
        FleetAlert::CapReached {
            day: window.day,
            cap: fleet_bytes_per_day,
        }
        .raise();
    }

    Err(create_error!(InSlowmode {
        retry_after: window.retry_after
    }))
}

/// The fleet counter after one add: the UTC day and the bytes it holds
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FleetTotal {
    day: i32,
    bytes: i64,
}

/// Add `bytes` to the fleet counter of `now_secs`' day, whatever it holds,
/// and raise the alerts whose mark this add crossed. Returns those alerts.
async fn add_fleet(db: &Database, bytes: u64, now_secs: i64, cap: i64) -> Result<Vec<FleetAlert>> {
    let (_, alerts) = add_fleet_counted(db, bytes, now_secs, cap).await?;

    Ok(alerts)
}

/// `add_fleet`, with the day's total after the add; `None` when there was
/// nothing to add
async fn add_fleet_counted(
    db: &Database,
    bytes: u64,
    now_secs: i64,
    cap: i64,
) -> Result<(Option<FleetTotal>, Vec<FleetAlert>)> {
    let day = day_window(now_secs)?.day;
    let bytes = i64::try_from(bytes).map_err(|_| create_error!(InternalError))?;
    // An add of nothing would still create the day's counter
    if bytes == 0 {
        return Ok((None, Vec::new()));
    }

    // Never conditional: the fleet count only measures, the check refuses
    let budget = None;
    let total = db
        .add_e2ee_day_bytes(E2eeDayScope::Fleet, None, day, bytes, budget)
        .await?
        .ok_or_else(|| create_error!(InternalError))?;
    let before = total.saturating_sub(bytes);

    // Only the add that crosses a mark tries to claim it, so a day past
    // the half mark costs no write per fetch
    let mut alerts = Vec::new();
    let half = cap / 2;
    if before < half && total >= half && claim_fleet_alert(db, day, false, half).await {
        alerts.push(FleetAlert::Half {
            day,
            bytes: total,
            cap,
        });
    }
    if before < cap && total >= cap && claim_fleet_alert(db, day, true, cap).await {
        alerts.push(FleetAlert::CapReached { day, cap });
    }
    for alert in &alerts {
        alert.raise();
    }

    Ok((Some(FleetTotal { day, bytes: total }), alerts))
}

/// `add_fleet` for callers that must not fail: a fault is logged. Returns
/// the day's total after the add, `None` when the add failed or was empty.
async fn record_fleet(db: Database, bytes: u64, now_secs: i64, cap: i64) -> Option<FleetTotal> {
    match add_fleet_counted(&db, bytes, now_secs, cap).await {
        Ok((counted, _)) => counted,
        Err(error) => {
            tracing::error!("E2EE_EGRESS_COUNT_FAILED bytes={bytes} error={error:?}");
            None
        }
    }
}

/// The day an in-stream add ends its stream for: the add went through and
/// left that day's total at or over the cap. A failed add ends nothing.
fn cut_day(counted: Option<FleetTotal>, cap: i64) -> Option<i32> {
    match counted {
        Some(total) if total.bytes >= cap => Some(total.day),
        Some(_) => None,
        None => None,
    }
}

/// Count a one-shot E2EE fetch of `length` bytes toward the fleet counter.
/// With `[features.e2ee_attachments]` off or invalid it returns before any
/// database call. It never refuses and never fails the fetch.
pub(crate) async fn count_fleet_one_shot(db: &Database, length: u64, now_secs: i64) {
    let block = crate::e2ee_upload::e2ee_attachments().await;
    if !block.is_enabled() {
        return;
    }

    // The fleet cap is the same for every tier
    let cap = block.egress_limits_for("").fleet_bytes_per_day;
    record_fleet(db.clone(), length, now_secs, cap).await;
}

/// The bytes a metered stream has yielded and not yet added to the fleet
/// counter. Dropping it adds them.
struct FleetTally {
    db: Database,
    /// The request clock, and the monotonic clock when it was read
    now_secs: i64,
    started: tokio::time::Instant,
    cap: i64,
    pending: u64,
}

impl FleetTally {
    /// Start adding what is pending, in a task of its own: the add runs to
    /// its end even when the stream is dropped meanwhile, so it is neither
    /// lost nor made twice. The add goes to the UTC day of the moment it is
    /// started, which is not the stream's first day once midnight has passed.
    fn flush(&mut self) -> Option<tokio::task::JoinHandle<Option<FleetTotal>>> {
        let bytes = std::mem::take(&mut self.pending);
        if bytes == 0 {
            return None;
        }

        let elapsed = i64::try_from(self.started.elapsed().as_secs()).unwrap_or(i64::MAX);
        let flush_secs = self.now_secs.saturating_add(elapsed);
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                Some(runtime.spawn(record_fleet(self.db.clone(), bytes, flush_secs, self.cap)))
            }
            Err(_) => {
                tracing::error!("E2EE_EGRESS_COUNT_FAILED bytes={bytes} error=no runtime");
                None
            }
        }
    }
}

impl Drop for FleetTally {
    fn drop(&mut self) {
        // The rest of a stream that was dropped early. Nobody waits for it.
        self.flush();
    }
}

/// Wraps a chunked response stream and counts the bytes it yields toward the
/// fleet counter (an unconditional add). The bytes are added each time
/// `FLEET_FLUSH_BYTES` of them are un-flushed, and once more when the stream
/// ends or is dropped; the drop path adds from a spawned task. After each add
/// the alert rule runs against `fleet_bytes_per_day`. Items pass through
/// untouched.
///
/// Each add goes to the UTC day of the moment it is made: `now_secs` is the
/// request clock, advanced by the monotonic time since this call. A stream
/// that runs past midnight counts its later bytes toward the new day.
///
/// Cut at the cap: when an add made mid-stream leaves its day's total at or
/// over `fleet_bytes_per_day`, the chunk that crossed the flush mark is still
/// yielded (it is in that total), the inner stream is dropped, and the next
/// poll ends the stream. No error item is made. The body is then shorter
/// than its Content-Length, so the client sees a failed transfer, and its
/// resume is refused by `check_fleet_chunked`. Logged once per cut stream
/// as `E2EE_EGRESS_STREAM_CUT`. The adds at the end and on drop cut nothing.
///
/// So once the counter is at the cap, a stream sends at most what it had not
/// yet added: under `FLEET_FLUSH_BYTES` plus one chunk. The overshoot of the
/// cap is bounded by about `FLEET_FLUSH_BYTES` per concurrent stream, not by
/// the length of those streams. (One-shot fetches are never refused and are
/// outside this bound.)
///
/// A failed add logs `E2EE_EGRESS_COUNT_FAILED` and neither cuts nor breaks
/// the stream.
pub(crate) fn meter_fleet<S, B, E>(
    stream: S,
    db: Database,
    now_secs: i64,
    fleet_bytes_per_day: i64,
) -> impl Stream<Item = std::result::Result<B, E>> + Send + 'static
where
    S: Stream<Item = std::result::Result<B, E>> + Send + 'static,
    B: AsRef<[u8]> + Send + 'static,
    E: Send + 'static,
{
    let tally = FleetTally {
        db,
        now_secs,
        started: tokio::time::Instant::now(),
        cap: fleet_bytes_per_day,
        pending: 0,
    };

    futures::stream::unfold(
        (Some(Box::pin(stream)), tally),
        |(stream, mut tally)| async move {
            // `None` after a cut: the inner stream is gone, nothing is pending
            let mut stream = stream?;
            let Some(item) = stream.next().await else {
                if let Some(add) = tally.flush() {
                    let _ = add.await;
                }
                return None;
            };

            let yielded = match &item {
                Ok(chunk) => chunk.as_ref().len() as u64,
                Err(_) => 0,
            };
            tally.pending = tally.pending.saturating_add(yielded);
            let mut cut = None;
            if tally.pending >= FLEET_FLUSH_BYTES {
                if let Some(add) = tally.flush() {
                    // An add that failed, or whose task did, counts as none
                    cut = cut_day(add.await.ok().flatten(), tally.cap);
                }
            }
            if let Some(day) = cut {
                let cap = tally.cap;
                tracing::warn!("E2EE_EGRESS_STREAM_CUT day={day} cap={cap}");
                // This chunk is counted and is the last one
                return Some((item, (None, tally)));
            }

            Some((item, (Some(stream), tally)))
        },
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration as StdDuration;

    use axum::body::Bytes;
    use revolt_config::E2eeAttachmentFeatures;
    use revolt_database::E2EEBlobRecipient;

    use super::*;
    use crate::e2ee::tests::{device, with_db, ALICE, BOB, CAROL};
    use crate::e2ee_upload::tests::{override_block, switched_on};

    /// 2026-12-01 12:00:00 UTC
    const NOW_SECS: i64 = 1_796_126_400;
    const DAY: i32 = 20_261_201;
    /// From `NOW_SECS` to the next UTC midnight
    const TO_MIDNIGHT: u64 = 43_200;

    const MIB: usize = 1024 * 1024;

    fn at(secs: i64) -> Timestamp {
        Timestamp::UNIX_EPOCH
            .checked_add(Duration::seconds(secs))
            .unwrap()
    }

    /// The block switched on with the fleet cap at `cap`
    fn block_with_fleet_cap(cap: u64) -> E2eeAttachmentFeatures {
        let mut block = switched_on();
        block.e2ee_egress_bytes_per_day = cap;
        assert!(block.is_enabled(), "{}", block.startup_report());
        block
    }

    async fn fleet(db: &Database, day: i32) -> i64 {
        db.fetch_e2ee_day_bytes(E2eeDayScope::Fleet, None, day)
            .await
            .unwrap()
    }

    async fn sender(db: &Database, user_id: &str) -> i64 {
        db.fetch_e2ee_day_bytes(E2eeDayScope::Sender, Some(user_id), DAY)
            .await
            .unwrap()
    }

    async fn recipient(db: &Database, user_id: &str) -> i64 {
        db.fetch_e2ee_day_bytes(E2eeDayScope::Recipient, Some(user_id), DAY)
            .await
            .unwrap()
    }

    /// No fleet counter of `day` was ever written: a claim at threshold 0
    /// finds nothing to claim
    async fn assert_no_fleet_counter(db: &Database, day: i32) {
        assert_eq!(fleet(db, day).await, 0);
        assert!(
            !db.claim_e2ee_fleet_alert(day, false, 0).await.unwrap(),
            "a fleet counter was written"
        );
    }

    #[track_caller]
    fn retry_after_of(result: Result<()>) -> u64 {
        match result {
            Err(error) => match error.error_type {
                ErrorType::InSlowmode { retry_after } => retry_after,
                other => panic!("expected InSlowmode, got {other:?}"),
            },
            Ok(()) => panic!("expected InSlowmode, got Ok"),
        }
    }

    /// `count` chunks of `len` bytes, then the end
    fn chunks(len: usize, count: usize) -> impl Stream<Item = std::io::Result<Bytes>> + Send {
        let chunk = Bytes::from(vec![7u8; len]);
        futures::stream::iter((0..count).map(move |_| Ok(chunk.clone())))
    }

    /// `chunks`, and the number of chunks the stream has handed out. The
    /// stream holds the only other reference to that number.
    fn counted_chunks(
        len: usize,
        count: usize,
    ) -> (
        impl Stream<Item = std::io::Result<Bytes>> + Send,
        Arc<AtomicUsize>,
    ) {
        let handed_out = Arc::new(AtomicUsize::new(0));
        let counter = handed_out.clone();
        let chunk = Bytes::from(vec![7u8; len]);
        let stream = futures::stream::iter((0..count).map(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(chunk.clone())
        }));

        (stream, handed_out)
    }

    /// Read a metered stream of sixteen 8 MiB chunks (128 MiB) until it
    /// ends: the lengths that arrived, and the chunks the inner stream
    /// handed out. The inner stream is dropped by then.
    async fn read_metered(db: &Database, now_secs: i64, cap: i64) -> (Vec<usize>, usize) {
        let (source, handed_out) = counted_chunks(8 * MIB, 16);
        let mut stream = Box::pin(meter_fleet(source, db.clone(), now_secs, cap));
        let mut lengths = Vec::new();
        while let Some(chunk) = stream.next().await {
            lengths.push(chunk.unwrap().len());
        }
        assert_eq!(Arc::strong_count(&handed_out), 1, "inner stream is held");
        drop(stream);

        // Nothing is asked of the inner stream, or added, afterwards
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        (lengths, handed_out.load(Ordering::SeqCst))
    }

    /// Wait, without sleeping, until the fleet counter of `DAY` holds
    /// `expected`; the add of a dropped stream runs in a task of its own
    async fn fleet_settles_at(db: &Database, expected: i64) {
        let settled = tokio::time::timeout(StdDuration::from_secs(2), async {
            while fleet(db, DAY).await != expected {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(
            settled.is_ok(),
            "fleet counter is {}, expected {expected}",
            fleet(db, DAY).await
        );
    }

    #[test]
    fn split_delivery_table() {
        // (size, served_before, length) -> (sender_part, slop)
        for ((size, served_before, length), expected) in [
            // The first pass over a blob is the sender's
            ((1_000, 0, 1_000), (1_000, 0)),
            ((1_000, 0, 400), (400, 0)),
            ((1_000, 400, 600), (600, 0)),
            // A request that runs past the first pass is split
            ((1_000, 400, 1_000), (600, 400)),
            ((1_000, 999, 2), (1, 1)),
            // Everything after the first pass is the recipient's own
            ((1_000, 1_000, 1), (0, 1)),
            ((1_000, 1_000, 1_000), (0, 1_000)),
            ((1_000, 3_000, 1_000), (0, 1_000)),
            // Nothing asked, nothing charged
            ((1_000, 0, 0), (0, 0)),
            ((1_000, 2_000, 0), (0, 0)),
            // Values no row should hold never go negative or overflow
            ((1_000, -5, 1_000), (1_000, 0)),
            ((1_000, 0, -1), (0, 0)),
            ((-1, 0, 10), (0, 10)),
            ((i64::MAX, i64::MIN, 10), (10, 0)),
            ((i64::MIN, i64::MAX, 10), (0, 10)),
            ((i64::MAX, 0, i64::MAX), (i64::MAX, 0)),
        ] {
            let split = split_delivery(size, served_before, length);
            assert_eq!(split, expected, "{size} {served_before} {length}");
            assert_eq!(split.0 + split.1, length.max(0));
            assert!(split.0 >= 0 && split.1 >= 0);
        }
    }

    #[test]
    fn test_clock_is_one_utc_day() {
        let window = egress_window(NOW_SECS).unwrap();
        assert_eq!((window.day, window.retry_after), (DAY, TO_MIDNIGHT));
        assert_eq!(release_day(&at(NOW_SECS)), DAY);
        assert_eq!(release_day(&at(NOW_SECS + 86_400)), DAY + 1);
        assert_eq!(FLEET_FLUSH_BYTES, 33_554_432);
    }

    /// D8: with the block off, absent or invalid a one-shot fetch reads and
    /// writes no counter; switched on, each one is added by its length
    #[tokio::test]
    async fn fleet_counts_one_shot_only_when_enabled() {
        with_db(true, |db| async move {
            let mut invalid = switched_on();
            invalid.default_budget_bytes = 1;
            assert!(!invalid.is_enabled() && invalid.has_faults());

            for off in [E2eeAttachmentFeatures::default(), invalid] {
                let _block = override_block(off);
                count_fleet_one_shot(&db, 1_000, NOW_SECS).await;
                assert_no_fleet_counter(&db, DAY).await;
            }

            let _block = override_block(switched_on());
            count_fleet_one_shot(&db, 1_000, NOW_SECS).await;
            assert_eq!(fleet(&db, DAY).await, 1_000);
            count_fleet_one_shot(&db, 500, NOW_SECS).await;
            assert_eq!(fleet(&db, DAY).await, 1_500);

            // The next UTC day has its own counter
            count_fleet_one_shot(&db, 7, NOW_SECS + 86_400).await;
            assert_eq!(fleet(&db, DAY + 1).await, 7);
            assert_eq!(fleet(&db, DAY).await, 1_500);
        })
        .await;
    }

    /// OD-R5-13: at the cap a chunked fetch is refused until the next UTC
    /// midnight, while a one-shot fetch is still counted and never refused
    #[tokio::test]
    async fn fleet_chunked_refused_at_cap_one_shot_still_counts() {
        with_db(true, |db| async move {
            const CAP: i64 = 1_000;
            let _block = override_block(block_with_fleet_cap(CAP as u64));

            // Under the cap: served, whatever the request's own length
            count_fleet_one_shot(&db, 600, NOW_SECS).await;
            for length in [1, 400, 401, 5_000_000_000] {
                check_fleet_chunked(&db, length, NOW_SECS, CAP)
                    .await
                    .unwrap();
            }
            count_fleet_one_shot(&db, 399, NOW_SECS).await;
            check_fleet_chunked(&db, 1, NOW_SECS, CAP).await.unwrap();
            // The check itself counts nothing
            assert_eq!(fleet(&db, DAY).await, 999);

            // At the cap: refused until midnight, nothing added
            count_fleet_one_shot(&db, 1, NOW_SECS).await;
            assert_eq!(fleet(&db, DAY).await, CAP);
            for (now_secs, wait) in [(NOW_SECS, TO_MIDNIGHT), (NOW_SECS + 43_199, 1)] {
                let refused = check_fleet_chunked(&db, 1, now_secs, CAP).await;
                assert_eq!(retry_after_of(refused), wait);
            }
            assert_eq!(fleet(&db, DAY).await, CAP);

            // One-shot fetches still count, past the cap
            count_fleet_one_shot(&db, 250, NOW_SECS).await;
            assert_eq!(fleet(&db, DAY).await, 1_250);
            assert_eq!(
                retry_after_of(check_fleet_chunked(&db, 1, NOW_SECS, CAP).await),
                TO_MIDNIGHT
            );

            // The cap is the caller's: a larger one still has room
            check_fleet_chunked(&db, 1, NOW_SECS, 1_251).await.unwrap();

            // The next UTC day starts from zero
            check_fleet_chunked(&db, 1, NOW_SECS + 43_200, CAP)
                .await
                .unwrap();
            assert_eq!(fleet(&db, DAY + 1).await, 0);
        })
        .await;
    }

    /// Each alert is raised by the add that crosses its mark, once per UTC
    /// day; a refusal at the cap raises the cap alert if no add did
    #[tokio::test]
    async fn fleet_half_alert_fires_once() {
        with_db(true, |db| async move {
            const CAP: i64 = 1_000;
            let half = FleetAlert::Half {
                day: DAY,
                bytes: 500,
                cap: CAP,
            };
            let full = FleetAlert::CapReached { day: DAY, cap: CAP };
            assert_eq!(
                half.line(),
                "E2EE_EGRESS_HALF day=20261201 bytes=500 cap=1000"
            );
            assert_eq!(full.line(), "E2EE_EGRESS_CAP_REACHED day=20261201 cap=1000");

            // Below the half mark: nothing
            assert_eq!(add_fleet(&db, 499, NOW_SECS, CAP).await.unwrap(), vec![]);
            // The add that reaches it
            assert_eq!(add_fleet(&db, 1, NOW_SECS, CAP).await.unwrap(), vec![half]);
            // Past it: never again that day
            assert_eq!(add_fleet(&db, 100, NOW_SECS, CAP).await.unwrap(), vec![]);
            // The add that reaches the cap
            assert_eq!(
                add_fleet(&db, 400, NOW_SECS, CAP).await.unwrap(),
                vec![full]
            );
            assert_eq!(add_fleet(&db, 10, NOW_SECS, CAP).await.unwrap(), vec![]);
            assert_eq!(fleet(&db, DAY).await, 1_010);

            // Both flags are stored, so no other instance raises them either
            for is_full in [false, true] {
                assert!(!db.claim_e2ee_fleet_alert(DAY, is_full, 0).await.unwrap());
            }
            // A refusal that day raises nothing more, and still refuses
            assert_eq!(
                retry_after_of(check_fleet_chunked(&db, 1, NOW_SECS, CAP).await),
                TO_MIDNIGHT
            );

            // One add over both marks raises both, on a day of its own
            let tomorrow = NOW_SECS + 86_400;
            assert_eq!(
                add_fleet(&db, 1_000, tomorrow, CAP).await.unwrap(),
                vec![
                    FleetAlert::Half {
                        day: DAY + 1,
                        bytes: 1_000,
                        cap: CAP
                    },
                    FleetAlert::CapReached {
                        day: DAY + 1,
                        cap: CAP
                    },
                ]
            );

            // A counter at the cap whose add never claimed (another build,
            // a failed claim): the first refusal claims the cap alert
            let later = NOW_SECS + 2 * 86_400;
            db.add_e2ee_day_bytes(E2eeDayScope::Fleet, None, DAY + 2, CAP, None)
                .await
                .unwrap();
            assert_eq!(
                retry_after_of(check_fleet_chunked(&db, 1, later, CAP).await),
                TO_MIDNIGHT
            );
            assert!(!db.claim_e2ee_fleet_alert(DAY + 2, true, 0).await.unwrap());
            // The half mark of that day was nobody's to raise
            assert!(db.claim_e2ee_fleet_alert(DAY + 2, false, 0).await.unwrap());
        })
        .await;
    }

    /// D8: a counter that cannot take the add, or a clock no day fits,
    /// leaves the one-shot fetch as it was
    #[tokio::test]
    async fn one_shot_count_failure_never_fails_the_fetch() {
        with_db(true, |db| async move {
            let _block = override_block(switched_on());
            let cap = limits_for(ALICE).await.fleet_bytes_per_day;

            // A counter that is full: one more byte cannot be added
            db.add_e2ee_day_bytes(E2eeDayScope::Fleet, None, DAY, i64::MAX, None)
                .await
                .unwrap();
            assert!(
                add_fleet(&db, 1, NOW_SECS, cap).await.is_err(),
                "setup: the add must fail"
            );
            count_fleet_one_shot(&db, 1, NOW_SECS).await;
            count_fleet_one_shot(&db, u64::MAX, NOW_SECS).await;

            // A clock before 1970 has no day
            assert!(add_fleet(&db, 1, -1, cap).await.is_err());
            count_fleet_one_shot(&db, 1, -1).await;

            // Another day is not affected
            count_fleet_one_shot(&db, 5, NOW_SECS + 86_400).await;
            assert_eq!(fleet(&db, DAY + 1).await, 5);
        })
        .await;
    }

    /// 9.5: the fleet counter holds the bytes that left the stream, not the
    /// length that was declared
    #[tokio::test]
    async fn fleet_counts_only_bytes_streamed() {
        with_db(true, |db| async move {
            const CAP: i64 = 1_000_000_000;

            // Five chunks of 1000 bytes on offer; nothing is counted for
            // building the stream
            let mut stream = Box::pin(meter_fleet(chunks(1_000, 5), db.clone(), NOW_SECS, CAP));
            assert_no_fleet_counter(&db, DAY).await;

            // Two are taken, then the client goes away
            for _ in 0..2 {
                assert_eq!(stream.next().await.unwrap().unwrap().len(), 1_000);
            }
            assert_eq!(fleet(&db, DAY).await, 0);
            drop(stream);
            fleet_settles_at(&db, 2_000).await;

            // A stream nobody reads counts nothing
            drop(meter_fleet(chunks(1_000, 5), db.clone(), NOW_SECS, CAP));
            // A store error is passed on and is no byte
            let failing = futures::stream::iter(vec![
                Ok(Bytes::from_static(b"abc")),
                Err(std::io::Error::other("store")),
                Ok(Bytes::from_static(b"de")),
            ]);
            let mut stream = Box::pin(meter_fleet(failing, db.clone(), NOW_SECS, CAP));
            assert_eq!(&stream.next().await.unwrap().unwrap()[..], b"abc");
            assert!(stream.next().await.unwrap().is_err());
            drop(stream);
            fleet_settles_at(&db, 2_003).await;

            // Read to its end, a stream counts every byte before it ends
            let mut stream = Box::pin(meter_fleet(chunks(1_000, 5), db.clone(), NOW_SECS, CAP));
            let mut read = 0;
            while let Some(chunk) = stream.next().await {
                read += chunk.unwrap().len();
            }
            assert_eq!(read, 5_000);
            assert_eq!(fleet(&db, DAY).await, 7_003);
            drop(stream);

            // Nothing is added twice once the tasks have run
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }
            assert_eq!(fleet(&db, DAY).await, 7_003);
        })
        .await;
    }

    /// The bytes are added each time 32 MiB of them are un-flushed, before
    /// the chunk that crossed the mark is handed on, and the rest at the end
    #[tokio::test]
    async fn fleet_meter_flushes_every_32_mib_and_at_end() {
        with_db(true, |db| async move {
            const CAP: i64 = i64::MAX;
            let flush = FLEET_FLUSH_BYTES as i64;

            // Nine chunks of 8 MiB and a short last one
            let source = chunks(8 * MIB, 9).chain(chunks(5, 1));
            let mut stream = Box::pin(meter_fleet(source, db.clone(), NOW_SECS, CAP));

            // (chunks taken, bytes the counter holds by then)
            for (taken, counted) in [
                (1, 0),
                (2, 0),
                (3, 0),
                (4, flush),
                (5, flush),
                (6, flush),
                (7, flush),
                (8, 2 * flush),
                (9, 2 * flush),
            ] {
                assert_eq!(stream.next().await.unwrap().unwrap().len(), 8 * MIB);
                assert_eq!(fleet(&db, DAY).await, counted, "after chunk {taken}");
            }
            assert_eq!(stream.next().await.unwrap().unwrap().len(), 5);
            assert_eq!(fleet(&db, DAY).await, 2 * flush);

            // The end adds the rest before the stream reports it
            assert!(stream.next().await.is_none());
            let total = 9 * 8 * MIB as i64 + 5;
            assert_eq!(fleet(&db, DAY).await, total);
            drop(stream);

            // One chunk larger than the mark is one add
            let mut stream = Box::pin(meter_fleet(
                chunks(33 * MIB, 1),
                db.clone(),
                NOW_SECS + 86_400,
                CAP,
            ));
            assert_eq!(stream.next().await.unwrap().unwrap().len(), 33 * MIB);
            assert_eq!(fleet(&db, DAY + 1).await, 33 * MIB as i64);
            assert!(stream.next().await.is_none());
            assert_eq!(fleet(&db, DAY + 1).await, 33 * MIB as i64);
            assert_eq!(fleet(&db, DAY).await, total);
        })
        .await;
    }

    /// The meter raises the alerts of the adds it makes
    #[tokio::test]
    async fn fleet_meter_crossing_the_cap_claims_both_alerts() {
        with_db(true, |db| async move {
            const CAP: i64 = 4_000;
            let mut stream = Box::pin(meter_fleet(chunks(1_000, 5), db.clone(), NOW_SECS, CAP));
            while let Some(chunk) = stream.next().await {
                chunk.unwrap();
            }
            assert_eq!(fleet(&db, DAY).await, 5_000);
            for is_full in [false, true] {
                assert!(!db.claim_e2ee_fleet_alert(DAY, is_full, 0).await.unwrap());
            }

            // No add was made mid-stream, so nothing was cut; the check
            // refuses what comes next
            assert_eq!(
                retry_after_of(check_fleet_chunked(&db, 1, NOW_SECS, CAP).await),
                TO_MIDNIGHT
            );
        })
        .await;
    }

    /// A counter that cannot take the add, or a clock no day fits, costs the
    /// count and nothing else: every chunk still arrives, then the end
    #[tokio::test]
    async fn fleet_meter_add_failure_never_breaks_the_stream() {
        with_db(true, |db| async move {
            const CAP: i64 = 1_000;
            db.add_e2ee_day_bytes(E2eeDayScope::Fleet, None, DAY, i64::MAX, None)
                .await
                .unwrap();
            assert!(
                add_fleet(&db, 1, NOW_SECS, CAP).await.is_err(),
                "setup: the add must fail"
            );

            // The meter's clock moves on from `now_secs`, so the clock no
            // day fits is a day before 1970, not a second
            for now_secs in [NOW_SECS, -86_400] {
                // The second chunk crosses the flush mark: one failed add
                // mid-stream and one at the end
                let source = chunks(16 * MIB, 2).chain(chunks(9, 1));
                let mut stream = Box::pin(meter_fleet(source, db.clone(), now_secs, CAP));
                let mut lengths = Vec::new();
                while let Some(chunk) = stream.next().await {
                    lengths.push(chunk.unwrap().len());
                }
                assert_eq!(lengths, vec![16 * MIB, 16 * MIB, 9]);
                drop(stream);

                // And one from the drop path
                let mut stream = Box::pin(meter_fleet(chunks(9, 2), db.clone(), now_secs, CAP));
                assert_eq!(stream.next().await.unwrap().unwrap().len(), 9);
                drop(stream);
                for _ in 0..64 {
                    tokio::task::yield_now().await;
                }
            }

            // A working day beside it still counts
            let mut stream = Box::pin(meter_fleet(
                chunks(9, 2),
                db.clone(),
                NOW_SECS + 86_400,
                CAP,
            ));
            while let Some(chunk) = stream.next().await {
                chunk.unwrap();
            }
            assert_eq!(fleet(&db, DAY + 1).await, 18);
        })
        .await;
    }

    /// The add made at a 32 MiB mark that leaves the day at or over the cap
    /// ends the stream: the chunk that crossed the mark arrives, then the
    /// end, the inner stream is asked for nothing more, and the counter
    /// holds exactly the bytes that arrived
    #[tokio::test]
    async fn fleet_meter_cuts_the_stream_at_the_cap() {
        with_db(true, |db| async move {
            const SEED: i64 = 10 * MIB as i64;
            const CAP: i64 = 40 * MIB as i64;
            let flush = FLEET_FLUSH_BYTES as i64;

            // 10 MiB under a cap of 40 MiB: the fetch is admitted
            db.add_e2ee_day_bytes(E2eeDayScope::Fleet, None, DAY, SEED, None)
                .await
                .unwrap();
            check_fleet_chunked(&db, 1, NOW_SECS, CAP).await.unwrap();

            let (source, handed_out) = counted_chunks(8 * MIB, 16);
            let mut stream = Box::pin(meter_fleet(source, db.clone(), NOW_SECS, CAP));
            for taken in 1..=3 {
                assert_eq!(stream.next().await.unwrap().unwrap().len(), 8 * MIB);
                assert_eq!(fleet(&db, DAY).await, SEED, "after chunk {taken}");
            }
            // The fourth chunk crosses the mark: 42 MiB, over the cap. It
            // still arrives, and the inner stream is dropped with it
            assert_eq!(stream.next().await.unwrap().unwrap().len(), 8 * MIB);
            assert_eq!(fleet(&db, DAY).await, SEED + flush);
            assert_eq!(Arc::strong_count(&handed_out), 1, "inner stream is held");
            // Then the end, 96 MiB early
            assert!(stream.next().await.is_none());
            drop(stream);
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }
            assert_eq!(handed_out.load(Ordering::SeqCst), 4);
            assert_eq!(fleet(&db, DAY).await, SEED + flush);

            // The add that crossed the cap claimed its alert, and the resume
            // is refused
            assert!(!db.claim_e2ee_fleet_alert(DAY, true, 0).await.unwrap());
            assert_eq!(
                retry_after_of(check_fleet_chunked(&db, 1, NOW_SECS, CAP).await),
                TO_MIDNIGHT
            );

            // A total that only reaches the cap cuts too: the second add of
            // a day that began empty, with the cap at 64 MiB
            let tomorrow = NOW_SECS + 86_400;
            let (lengths, handed_out) = read_metered(&db, tomorrow, 2 * flush).await;
            assert_eq!(lengths, vec![8 * MIB; 8]);
            assert_eq!(handed_out, 8);
            assert_eq!(fleet(&db, DAY + 1).await, 2 * flush);
            assert_eq!(fleet(&db, DAY).await, SEED + flush);
        })
        .await;
    }

    /// The control of the test above: one byte of cap more than the stream
    /// can reach, and the same stream runs to its end
    #[tokio::test]
    async fn fleet_meter_below_cap_runs_to_the_end() {
        with_db(true, |db| async move {
            const SEED: i64 = 10 * MIB as i64;
            const LENGTH: i64 = 128 * MIB as i64;

            db.add_e2ee_day_bytes(E2eeDayScope::Fleet, None, DAY, SEED, None)
                .await
                .unwrap();
            // The last 32 MiB add leaves the day one byte under this cap
            let cap = SEED + LENGTH + 1;
            let (lengths, handed_out) = read_metered(&db, NOW_SECS, cap).await;
            assert_eq!(lengths, vec![8 * MIB; 16]);
            assert_eq!(handed_out, 16);
            assert_eq!(fleet(&db, DAY).await, SEED + LENGTH);
            check_fleet_chunked(&db, 1, NOW_SECS, cap).await.unwrap();

            // And with no cap to speak of
            let tomorrow = NOW_SECS + 86_400;
            let (lengths, handed_out) = read_metered(&db, tomorrow, i64::MAX).await;
            assert_eq!((lengths.len(), handed_out), (16, 16));
            assert_eq!(fleet(&db, DAY + 1).await, LENGTH);
        })
        .await;
    }

    /// Only an add that went through can cut. A counter far over the cap
    /// that cannot take the add leaves the stream whole and without an error
    /// item; a counter at the cap that takes it cuts the same stream.
    #[tokio::test]
    async fn fleet_meter_failed_add_does_not_cut() {
        with_db(true, |db| async move {
            const CAP: i64 = 1_000;
            db.add_e2ee_day_bytes(E2eeDayScope::Fleet, None, DAY, i64::MAX, None)
                .await
                .unwrap();
            assert!(
                add_fleet(&db, 1, NOW_SECS, CAP).await.is_err(),
                "setup: the add must fail"
            );

            // Four failed adds mid-stream, on a day far over the cap, and
            // on a clock no day fits (a day before 1970: the meter's clock
            // moves on from `now_secs`)
            for now_secs in [NOW_SECS, -86_400] {
                let (lengths, handed_out) = read_metered(&db, now_secs, CAP).await;
                assert_eq!(lengths, vec![8 * MIB; 16]);
                assert_eq!(handed_out, 16);
            }

            // The same stream and cap on a day whose counter works
            let tomorrow = NOW_SECS + 86_400;
            db.add_e2ee_day_bytes(E2eeDayScope::Fleet, None, DAY + 1, CAP, None)
                .await
                .unwrap();
            let (lengths, handed_out) = read_metered(&db, tomorrow, CAP).await;
            assert_eq!(lengths, vec![8 * MIB; 4]);
            assert_eq!(handed_out, 4);
            assert_eq!(fleet(&db, DAY + 1).await, CAP + FLEET_FLUSH_BYTES as i64);
        })
        .await;
    }

    /// Each add goes to the UTC day it is made in: a stream that starts two
    /// seconds before midnight and makes its second add after it
    ///
    /// The clock is not paused for the whole test: a paused clock jumps to
    /// the next timer whenever the runtime waits, and a database round trip
    /// is such a wait. It is frozen only around the one `advance`.
    #[tokio::test]
    async fn fleet_meter_books_each_flush_to_its_own_day() {
        with_db(true, |db| async move {
            const CAP: i64 = i64::MAX;
            const BEFORE_MIDNIGHT: u64 = 2;
            let flush = FLEET_FLUSH_BYTES as i64;
            let start = NOW_SECS + (TO_MIDNIGHT - BEFORE_MIDNIGHT) as i64;
            assert_eq!(egress_window(start).unwrap().day, DAY);

            // Nine chunks of 8 MiB
            let mut stream = Box::pin(meter_fleet(chunks(8 * MIB, 9), db.clone(), start, CAP));
            for _ in 0..4 {
                assert_eq!(stream.next().await.unwrap().unwrap().len(), 8 * MIB);
            }
            // The first add, made on the day the stream began
            assert_eq!(fleet(&db, DAY).await, flush);
            assert_eq!(fleet(&db, DAY + 1).await, 0);

            // Midnight passes
            tokio::time::pause();
            tokio::time::advance(StdDuration::from_secs(BEFORE_MIDNIGHT)).await;
            tokio::time::resume();

            // The second add, and the one at the end, are the new day's
            for _ in 0..4 {
                assert_eq!(stream.next().await.unwrap().unwrap().len(), 8 * MIB);
            }
            assert_eq!(fleet(&db, DAY + 1).await, flush);
            assert_eq!(stream.next().await.unwrap().unwrap().len(), 8 * MIB);
            assert!(stream.next().await.is_none());
            assert_eq!(fleet(&db, DAY + 1).await, flush + 8 * MIB as i64);
            assert_eq!(fleet(&db, DAY).await, flush);
            drop(stream);

            // The drop path uses the same clock: a stream begun before
            // midnight and dropped after it
            let mut stream = Box::pin(meter_fleet(chunks(9, 2), db.clone(), start, CAP));
            assert_eq!(stream.next().await.unwrap().unwrap().len(), 9);
            tokio::time::pause();
            tokio::time::advance(StdDuration::from_secs(BEFORE_MIDNIGHT)).await;
            tokio::time::resume();
            drop(stream);
            let expected = flush + 8 * MIB as i64 + 9;
            let settled = tokio::time::timeout(StdDuration::from_secs(2), async {
                while fleet(&db, DAY + 1).await != expected {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            assert!(settled.is_ok(), "the dropped stream's add is missing");
            assert_eq!(fleet(&db, DAY).await, flush);
        })
        .await;
    }

    /// A chunked blob of Alice's: 1000 bytes, rows only (no fetch here
    /// reaches the store)
    fn chunked_blob(recipients: &[(&str, u32)], expires_at: Option<Timestamp>) -> E2EEBlob {
        let id = ulid::Ulid::new().to_string();
        E2EEBlob {
            uploader_user_id: ALICE.to_string(),
            uploader_device_id: device(1),
            size: 1_000,
            bucket_id: "autumn-upload-tests".to_string(),
            iv: String::new(),
            key_id: None,
            path: Some(format!("e2ee_chunked/{id}")),
            chunked: true,
            expires_at,
            recipients: recipients
                .iter()
                .map(|(user_id, n)| E2EEBlobRecipient {
                    user_id: user_id.to_string(),
                    device_id: device(*n),
                    fetched: false,
                    served: 0,
                })
                .collect(),
            id,
        }
    }

    fn limits(sender: i64, recipient: i64, fleet: i64) -> E2eeEgressLimits {
        E2eeEgressLimits {
            sender_bytes_per_day: sender,
            recipient_bytes_per_day: recipient,
            fleet_bytes_per_day: fleet,
        }
    }

    /// The row as stored now, then the check and the charge of `length`
    /// bytes for one device, as the fetch route runs them
    async fn check_then_charge(
        db: &Database,
        blob_id: &str,
        (user_id, n): (&str, u32),
        length: u64,
        limits: &E2eeEgressLimits,
    ) -> Result<()> {
        let blob = db.fetch_e2ee_blob(blob_id).await?;
        let now = at(NOW_SECS);
        check_dm_chunked(db, &blob, user_id, &device(n), length, now, limits).await?;
        charge_dm_chunked(db, &blob, user_id, &device(n), length, now, limits).await
    }

    /// F15 and M6 on the counters alone: the first pass of each device is
    /// the sender's, a second pass is the recipient's own, the device stops
    /// at four times the size, and nothing here touches the fleet counter
    #[tokio::test]
    async fn dm_chunked_charges_sender_first_pass_then_recipient() {
        with_db(true, |db| async move {
            let open = limits(1_000_000, 1_000_000, 1_000_000);
            let expires_at = at(NOW_SECS + 3_600);
            let blob = chunked_blob(&[(BOB, 1), (BOB, 2), (CAROL, 1)], Some(expires_at));
            db.insert_e2ee_blob(&blob).await.unwrap();
            let served = |n: u32| {
                let (db, id) = (db.clone(), blob.id.clone());
                async move {
                    let row = db.fetch_e2ee_blob(&id).await.unwrap();
                    row.served_by(BOB, &device(n)).unwrap()
                }
            };

            // The check alone charges nothing
            let now = at(NOW_SECS);
            check_dm_chunked(&db, &blob, BOB, &device(1), 1_000, now, &open)
                .await
                .unwrap();
            assert_eq!((served(1).await, sender(&db, ALICE).await), (0, 0));

            // First pass, in two ranges: all of it is the sender's
            for length in [400, 600] {
                check_then_charge(&db, &blob.id, (BOB, 1), length, &open)
                    .await
                    .unwrap();
            }
            assert_eq!(served(1).await, 1_000);
            assert_eq!(sender(&db, ALICE).await, 1_000);
            assert_eq!(recipient(&db, BOB).await, 0);

            // Bob's other device has a first pass of its own; the range
            // that runs past it is split
            check_then_charge(&db, &blob.id, (BOB, 2), 700, &open)
                .await
                .unwrap();
            check_then_charge(&db, &blob.id, (BOB, 2), 500, &open)
                .await
                .unwrap();
            assert_eq!(served(2).await, 1_200);
            assert_eq!(sender(&db, ALICE).await, 2_000);
            assert_eq!(recipient(&db, BOB).await, 200);

            // Again from device 1: the recipient's own, up to 4 x size
            for _ in 0..3 {
                check_then_charge(&db, &blob.id, (BOB, 1), 1_000, &open)
                    .await
                    .unwrap();
            }
            assert_eq!(served(1).await, 4_000);
            assert_eq!(sender(&db, ALICE).await, 2_000);
            assert_eq!(recipient(&db, BOB).await, 3_200);

            // At the cap: refused until the blob expires, by the check and
            // by the charge alone, and nothing moves
            let row = db.fetch_e2ee_blob(&blob.id).await.unwrap();
            let checked = check_dm_chunked(&db, &row, BOB, &device(1), 1, now, &open).await;
            assert_eq!(retry_after_of(checked), 3_600);
            let charged = charge_dm_chunked(&db, &row, BOB, &device(1), 1, now, &open).await;
            assert_eq!(retry_after_of(charged), 3_600);
            assert_eq!(served(1).await, 4_000);
            assert_eq!(recipient(&db, BOB).await, 3_200);

            // Carol is not held back by Bob
            check_then_charge(&db, &blob.id, (CAROL, 1), 1_000, &open)
                .await
                .unwrap();
            assert_eq!(sender(&db, ALICE).await, 3_000);
            assert_eq!(recipient(&db, CAROL).await, 0);

            // An unlisted device and a device that released the blob are
            // the same miss
            for unlisted in [(BOB, 3), (CAROL, 2)] {
                let refused = check_then_charge(&db, &blob.id, unlisted, 1, &open).await;
                assert!(
                    matches!(refused.unwrap_err().error_type, ErrorType::NotFound),
                    "{unlisted:?}"
                );
            }
            db.mark_e2ee_blob_fetched(&blob.id, BOB, &device(2))
                .await
                .unwrap();
            let refused = check_then_charge(&db, &blob.id, (BOB, 2), 1, &open).await;
            assert!(matches!(
                refused.unwrap_err().error_type,
                ErrorType::NotFound
            ));
            // A row read before the release: the charge still refuses
            let stale = charge_dm_chunked(&db, &row, BOB, &device(2), 1, now, &open).await;
            assert!(matches!(stale.unwrap_err().error_type, ErrorType::NotFound));

            // The fleet is counted by the stream, never here
            assert_no_fleet_counter(&db, DAY).await;
        })
        .await;
    }

    /// The day budgets: each refusal is a 429 until the next UTC midnight
    /// that adds nothing to the counter that refused, and a blob without an
    /// `expires_at` waits a day at its served cap
    #[tokio::test]
    async fn dm_chunked_day_budgets_refuse_until_midnight() {
        with_db(true, |db| async move {
            let blob = chunked_blob(&[(BOB, 1), (CAROL, 1)], None);
            db.insert_e2ee_blob(&blob).await.unwrap();
            let now = at(NOW_SECS);

            // Sender budget 1500: Bob's first pass fits, Carol's does not
            let tight_sender = limits(1_500, 1_000_000, 1_000_000);
            check_then_charge(&db, &blob.id, (BOB, 1), 1_000, &tight_sender)
                .await
                .unwrap();
            let refused = check_then_charge(&db, &blob.id, (CAROL, 1), 1_000, &tight_sender).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
            assert_eq!(sender(&db, ALICE).await, 1_000);
            // The charge alone refuses too; the device's own charge stands
            let row = db.fetch_e2ee_blob(&blob.id).await.unwrap();
            let charged =
                charge_dm_chunked(&db, &row, CAROL, &device(1), 1_000, now, &tight_sender).await;
            assert_eq!(retry_after_of(charged), TO_MIDNIGHT);
            assert_eq!(sender(&db, ALICE).await, 1_000);
            let row = db.fetch_e2ee_blob(&blob.id).await.unwrap();
            assert_eq!(row.served_by(CAROL, &device(1)), Some(1_000));

            // Recipient budget 300: Bob's second pass stops there, and it
            // is Bob's alone
            let tight_recipient = limits(1_000_000, 300, 1_000_000);
            check_then_charge(&db, &blob.id, (BOB, 1), 300, &tight_recipient)
                .await
                .unwrap();
            assert_eq!(recipient(&db, BOB).await, 300);
            assert_eq!(sender(&db, ALICE).await, 1_000);
            let refused = check_then_charge(&db, &blob.id, (BOB, 1), 1, &tight_recipient).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
            let row = db.fetch_e2ee_blob(&blob.id).await.unwrap();
            let charged =
                charge_dm_chunked(&db, &row, BOB, &device(1), 1, now, &tight_recipient).await;
            assert_eq!(retry_after_of(charged), TO_MIDNIGHT);
            assert_eq!(recipient(&db, BOB).await, 300);
            assert_eq!(recipient(&db, CAROL).await, 0);

            // The fleet at its cap refuses the check before any charge
            db.add_e2ee_day_bytes(E2eeDayScope::Fleet, None, DAY, 50, None)
                .await
                .unwrap();
            let fleet_full = limits(1_000_000, 1_000_000, 50);
            let before = db.fetch_e2ee_blob(&blob.id).await.unwrap();
            let refused = check_then_charge(&db, &blob.id, (CAROL, 1), 1, &fleet_full).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
            assert_eq!(db.fetch_e2ee_blob(&blob.id).await.unwrap(), before);
            assert_eq!(fleet(&db, DAY).await, 50);

            // No `expires_at`: the served cap waits a day
            let open = limits(1_000_000, 1_000_000, 1_000_000);
            let refused = check_then_charge(&db, &blob.id, (CAROL, 1), 3_001, &open).await;
            assert_eq!(retry_after_of(refused), 86_400);
        })
        .await;
    }
}
