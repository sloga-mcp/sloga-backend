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
//!
//! A direct download link (slice 3b) is charged like the fetch it replaces,
//! by its signed range, to the same three counters. Its bytes never pass
//! through this process, so the fleet counter is neither asked nor moved;
//! they are added to the `Direct` day counter instead (`count_direct`),
//! which raises one alert a day and refuses nothing.
//!
//! Links are signed on the store's clock. The offset of that clock from
//! this process's is noted from the `Date` of a HeadObject answer
//! (`note_store_clock`). A link is refused, before any charge, while the
//! two are more than `STORE_CLOCK_MAX_SKEW_SECS` apart.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration as StdDuration, SystemTime, UNIX_EPOCH};

use futures::{Stream, StreamExt};
use revolt_config::E2eeEgressLimits;
use revolt_database::{
    iso8601_timestamp::{Duration, Timestamp},
    release_day, Database, E2EEBlob, E2eeDayScope, E2eeServedCharge,
};
use revolt_files::HeadAnswer;
use revolt_result::{create_error, Error, ErrorType, Result};

use crate::protected_blobs::{egress_window, EgressWindow};

/// Un-flushed bytes at which a metered stream adds them to the fleet counter
pub(crate) const FLEET_FLUSH_BYTES: u64 = 33_554_432;

/// Largest offset between the store's clock and this process's under which
/// a link is signed, in seconds
const STORE_CLOCK_MAX_SKEW_SECS: i64 = 30;

/// Age from which a noted store-clock offset is no longer used, in seconds
const STORE_CLOCK_MAX_AGE_SECS: i64 = 600;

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

/// Whether a range precheck also asks the fleet counter. The proxied GET
/// streams the bytes itself and passes `Check`; a direct link streams
/// nothing through this process and passes `Skip`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // 3b: lane R removes
pub(crate) enum FleetStep {
    Check,
    Skip,
}

/// What a range precheck found: the day limits it checked against and the
/// store's answer for the object. Nothing is charged yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // 3b: lane R removes
pub(crate) struct Prechecked {
    pub(crate) limits: E2eeEgressLimits,
    pub(crate) head: HeadAnswer,
}

/// Whether `length` more bytes of `blob` still fit this device's served cap
/// (from the row just read), the sender's day and the recipient's day, in
/// that order. Reads only, and the fleet counter is neither read nor
/// written. Its answer can be old; `charge_dm_chunked` decides.
pub(crate) async fn check_dm_chunked_budgets(
    db: &Database,
    blob: &E2EEBlob,
    user_id: &str,
    device_id: &str,
    length: u64,
    now: Timestamp,
    limits: &E2eeEgressLimits,
) -> Result<()> {
    let bytes = i64::try_from(length).map_err(|_| create_error!(InternalError))?;
    let window = day_window(unix_seconds(&now))?;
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

    Ok(())
}

/// Chunked DM GET, step 4: whether `length` more bytes of `blob` still fit
/// every limit of this device. Reads only, asked before the store, so a
/// caller over a limit costs no store call. Its answer can be old;
/// `charge_dm_chunked` decides. Order: `check_dm_chunked_budgets`, then the
/// fleet.
pub(crate) async fn check_dm_chunked(
    db: &Database,
    blob: &E2EEBlob,
    user_id: &str,
    device_id: &str,
    length: u64,
    now: Timestamp,
    limits: &E2eeEgressLimits,
) -> Result<()> {
    check_dm_chunked_budgets(db, blob, user_id, device_id, length, now, limits).await?;

    let now_secs = unix_seconds(&now);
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

/// The day's alert of the `Direct` counter: the bytes signed into download
/// links reached the mark
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirectAlert {
    day: i32,
    bytes: i64,
    mark: i64,
}

impl DirectAlert {
    fn line(&self) -> String {
        let DirectAlert { day, bytes, mark } = self;
        format!("E2EE_DIRECT_ALERT day={day} bytes={bytes} mark={mark}")
    }

    /// Log the alert and hand it to error reporting
    fn raise(&self) {
        let line = self.line();
        tracing::error!("{line}");
        revolt_config::capture_message(&line, revolt_config::Level::Error);
    }
}

/// Add `bytes` to the `Direct` counter of `now_secs`' day, whatever it
/// holds, and raise the day's alert when the total is at or over
/// `alert_mark` and no instance raised it yet. Returns that alert.
async fn add_direct(
    db: &Database,
    bytes: u64,
    now_secs: i64,
    alert_mark: u64,
) -> Result<Option<DirectAlert>> {
    let day = day_window(now_secs)?.day;
    let bytes = i64::try_from(bytes).map_err(|_| create_error!(InternalError))?;
    // An add of nothing would still create the day's counter
    if bytes == 0 {
        return Ok(None);
    }
    let mark = i64::try_from(alert_mark).unwrap_or(i64::MAX);

    // Never conditional: this counter measures and can refuse nothing
    let never_refused: Option<i64> = None;
    let scope = E2eeDayScope::Direct;
    let total = db
        .add_e2ee_day_bytes(scope, None, day, bytes, never_refused)
        .await?
        .ok_or_else(|| create_error!(InternalError))?;
    if total < mark {
        return Ok(None);
    }

    // The mark's flag is the counter's `full` one; the half flag is unused.
    // Asked by every add at or over the mark, so a claim that failed is
    // made by the next link.
    if !db.claim_e2ee_day_alert(scope, day, true, mark).await? {
        return Ok(None);
    }
    let alert = DirectAlert {
        day,
        bytes: total,
        mark,
    };
    alert.raise();

    Ok(Some(alert))
}

/// Count `bytes` signed into a direct download link toward the day's
/// `Direct` counter, and raise `E2EE_DIRECT_ALERT` once a day when the
/// total is at or over `alert_mark` (`direct_alert_bytes_per_day`). Called
/// after the charge. It refuses nothing and returns nothing: a fault is
/// logged and the link is signed all the same.
#[allow(dead_code)] // 3b: lane R removes
pub(crate) async fn count_direct(db: &Database, bytes: u64, now_secs: i64, alert_mark: u64) {
    if let Err(error) = add_direct(db, bytes, now_secs, alert_mark).await {
        tracing::error!("E2EE_DIRECT_COUNT_FAILED bytes={bytes} error={error:?}");
    }
}

/// The store's clock as last seen: its offset from this process's clock in
/// whole seconds, and the local second that was noted at, in one word, so a
/// reader never pairs one note's offset with another's age. 0 is "nothing
/// noted", which reads as an offset of 0.
struct StoreClock(AtomicU64);

impl StoreClock {
    const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// Keep the offset of `store_date_unix` from `local_now_secs`. A local
    /// clock the word cannot hold forgets the last offset.
    fn note(&self, local_now_secs: i64, store_date_unix: i64) {
        let packed = match u32::try_from(local_now_secs) {
            Ok(noted_at) => {
                let offset = store_date_unix
                    .saturating_sub(local_now_secs)
                    .clamp(i64::from(i32::MIN), i64::from(i32::MAX))
                    as i32;
                (u64::from(offset as u32) << 32) | u64::from(noted_at)
            }
            Err(_) => 0,
        };
        self.0.store(packed, Ordering::Relaxed);
    }

    /// The last offset while it is younger than `STORE_CLOCK_MAX_AGE_SECS`
    /// on the local clock, else 0: the local clock itself
    fn recent_offset(&self, local_now_secs: i64) -> i64 {
        let packed = self.0.load(Ordering::Relaxed);
        let offset = i64::from((packed >> 32) as u32 as i32);
        let noted_at = i64::from(packed as u32);
        let age = local_now_secs.saturating_sub(noted_at);
        if (0..STORE_CLOCK_MAX_AGE_SECS).contains(&age) {
            offset
        } else {
            0
        }
    }
}

#[cfg(not(test))]
static STORE_CLOCK: StoreClock = StoreClock::new();

// One per thread in test builds, so tests of one process share no offset
#[cfg(test)]
thread_local! {
    static STORE_CLOCK: StoreClock = const { StoreClock::new() };
}

/// The process-wide store clock
fn with_store_clock<T>(read: impl FnOnce(&StoreClock) -> T) -> T {
    #[cfg(not(test))]
    {
        read(&STORE_CLOCK)
    }
    #[cfg(test)]
    {
        STORE_CLOCK.with(read)
    }
}

/// The `Date` of a HeadObject answer as the clock helpers read it
fn store_date_of(head_date: Option<i64>) -> Option<i64> {
    #[cfg(test)]
    if let Some(forced) = tests::forced_store_date() {
        return forced;
    }

    head_date
}

/// The time a link is signed at: `local_now_secs` moved by `offset_secs`.
/// An offset over `STORE_CLOCK_MAX_SKEW_SECS` either way signs nothing: a
/// 500, logged `E2EE_LINK_CLOCK_SKEW`.
fn signing_time(local_now_secs: i64, offset_secs: i64) -> Result<SystemTime> {
    // A clock before 1970 has no day either
    if local_now_secs < 0 {
        return Err(create_error!(InternalError));
    }
    if offset_secs.saturating_abs() > STORE_CLOCK_MAX_SKEW_SECS {
        tracing::error!("E2EE_LINK_CLOCK_SKEW offset_secs={offset_secs}");
        return Err(create_error!(InternalError));
    }

    local_now_secs
        .checked_add(offset_secs)
        .and_then(|secs| u64::try_from(secs).ok())
        .and_then(|secs| UNIX_EPOCH.checked_add(StdDuration::from_secs(secs)))
        .ok_or_else(|| create_error!(InternalError))
}

/// Note the store's clock from the `Date` of a HeadObject answer
/// (`HeadAnswer::store_date_unix`) read at `local_now_secs`. An answer
/// without a `Date` leaves the last offset as it is. It never refuses: the
/// proxied GET notes the clock and serves whatever the skew.
#[allow(dead_code)] // 3b: lane R removes
pub(crate) fn note_store_clock(local_now_secs: i64, store_date_unix: Option<i64>) {
    if let Some(store_date) = store_date_of(store_date_unix) {
        with_store_clock(|clock| clock.note(local_now_secs, store_date));
    }
}

/// The time a part link is signed at: the local clock moved by the last
/// noted offset while that is younger than ten minutes, else the local
/// clock. A recent offset over 30 s is the 500 of `signing_time`. Reads
/// only; call it before the intent is written.
#[allow(dead_code)] // 3b: lane R removes
pub(crate) fn store_now(local_now_secs: i64) -> Result<SystemTime> {
    let offset = with_store_clock(|clock| clock.recent_offset(local_now_secs));

    signing_time(local_now_secs, offset)
}

/// The time a download link is signed at, from the `Date` of the link's
/// own HeadObject answer: notes the offset, then refuses as `signing_time`
/// does. An answer without a `Date` leaves the clock unknown and is a 500
/// too, logged `E2EE_LINK_CLOCK_UNKNOWN`. Called after the precheck and
/// before the charge, so a refusal here charges nothing.
#[allow(dead_code)] // 3b: lane R removes
pub(crate) fn link_store_now(
    local_now_secs: i64,
    store_date_unix: Option<i64>,
) -> Result<SystemTime> {
    let Some(store_date) = store_date_of(store_date_unix) else {
        tracing::error!("E2EE_LINK_CLOCK_UNKNOWN");
        return Err(create_error!(InternalError));
    };
    with_store_clock(|clock| clock.note(local_now_secs, store_date));

    signing_time(local_now_secs, store_date.saturating_sub(local_now_secs))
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
pub(crate) mod tests {
    use std::cell::Cell;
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

    thread_local! {
        static STORE_DATE: Cell<Option<Option<i64>>> = const { Cell::new(None) };
    }

    /// The store `Date` forced on this thread, if one is
    pub(super) fn forced_store_date() -> Option<Option<i64>> {
        STORE_DATE.with(|slot| slot.get())
    }

    /// Puts the store's own `Date` back when dropped
    pub(crate) struct StoreDateOverride(());

    impl Drop for StoreDateOverride {
        fn drop(&mut self) {
            STORE_DATE.with(|slot| slot.set(None));
        }
    }

    /// On this thread `note_store_clock` and `link_store_now` read `date`
    /// as the store's `Date` (`None`: the store sent none), whatever the
    /// HeadObject answer says. A test with a fixed clock uses it to put the
    /// store on that clock, or a known distance from it.
    pub(crate) fn override_store_date(date: Option<i64>) -> StoreDateOverride {
        STORE_DATE.with(|slot| slot.set(Some(date)));
        StoreDateOverride(())
    }

    fn at(secs: i64) -> Timestamp {
        Timestamp::UNIX_EPOCH
            .checked_add(Duration::seconds(secs))
            .unwrap()
    }

    /// `secs` on the clock links are signed at
    fn clock(secs: i64) -> SystemTime {
        UNIX_EPOCH + StdDuration::from_secs(u64::try_from(secs).unwrap())
    }

    async fn direct(db: &Database, day: i32) -> i64 {
        db.fetch_e2ee_day_bytes(E2eeDayScope::Direct, None, day)
            .await
            .unwrap()
    }

    #[track_caller]
    fn assert_internal<T: std::fmt::Debug>(result: Result<T>) {
        match result {
            Err(error) => assert!(
                matches!(error.error_type, ErrorType::InternalError),
                "expected InternalError, got {:?}",
                error.error_type
            ),
            Ok(value) => panic!("expected InternalError, got {value:?}"),
        }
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

    /// The budgets half of the DM check passes with the fleet at its cap
    /// and claims no fleet alert; the whole check, as the GET makes it,
    /// refuses there and claims it
    #[tokio::test]
    async fn dm_budgets_check_skips_the_fleet() {
        with_db(true, |db| async move {
            let blob = chunked_blob(&[(BOB, 1)], None);
            db.insert_e2ee_blob(&blob).await.unwrap();
            let fleet_full = limits(1_000_000, 1_000_000, 50);
            for day in [DAY, DAY + 1] {
                db.add_e2ee_day_bytes(E2eeDayScope::Fleet, None, day, 50, None)
                    .await
                    .unwrap();
            }

            // Tomorrow: the budgets pass, and the cap alert is still there
            // for this test to claim
            let tomorrow = at(NOW_SECS + 86_400);
            check_dm_chunked_budgets(&db, &blob, BOB, &device(1), 1_000, tomorrow, &fleet_full)
                .await
                .unwrap();
            assert!(
                db.claim_e2ee_fleet_alert(DAY + 1, true, 0).await.unwrap(),
                "the budgets check claimed the cap alert"
            );

            // Today: the same budgets pass, the whole check refuses at the
            // fleet and claims the alert
            let now = at(NOW_SECS);
            check_dm_chunked_budgets(&db, &blob, BOB, &device(1), 1_000, now, &fleet_full)
                .await
                .unwrap();
            let refused =
                check_dm_chunked(&db, &blob, BOB, &device(1), 1_000, now, &fleet_full).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
            assert!(!db.claim_e2ee_fleet_alert(DAY, true, 0).await.unwrap());
            assert_eq!(fleet(&db, DAY).await, 50);

            // A fleet cap of 0 refuses the whole check on a day without a
            // counter; the budgets pass and create none
            let no_fleet = limits(1_000_000, 1_000_000, 0);
            let later = at(NOW_SECS + 2 * 86_400);
            check_dm_chunked_budgets(&db, &blob, BOB, &device(1), 1_000, later, &no_fleet)
                .await
                .unwrap();
            assert_no_fleet_counter(&db, DAY + 2).await;
            let refused =
                check_dm_chunked(&db, &blob, BOB, &device(1), 1_000, later, &no_fleet).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);

            // The budgets still refuse what is theirs: an unlisted device,
            // and a sender's day that is spent
            let unlisted =
                check_dm_chunked_budgets(&db, &blob, CAROL, &device(1), 1, now, &fleet_full).await;
            assert!(matches!(
                unlisted.unwrap_err().error_type,
                ErrorType::NotFound
            ));
            db.add_e2ee_day_bytes(E2eeDayScope::Sender, Some(ALICE), DAY, 999_999, None)
                .await
                .unwrap();
            let spent =
                check_dm_chunked_budgets(&db, &blob, BOB, &device(1), 1_000, now, &fleet_full)
                    .await;
            assert_eq!(retry_after_of(spent), TO_MIDNIGHT);
        })
        .await;
    }

    /// Gate 3: a link's bytes go to the `Direct` counter and nowhere else,
    /// and the alert is raised once a day, by the add that finds the total
    /// at or over the mark
    #[tokio::test]
    async fn link_counts_direct_alert_only() {
        with_db(true, |db| async move {
            const MARK: u64 = 1_000;
            let alert = DirectAlert {
                day: DAY,
                bytes: 1_000,
                mark: 1_000,
            };
            assert_eq!(
                alert.line(),
                "E2EE_DIRECT_ALERT day=20261201 bytes=1000 mark=1000"
            );

            // Below the mark: counted, nothing raised
            assert_eq!(add_direct(&db, 999, NOW_SECS, MARK).await.unwrap(), None);
            // The add that reaches it
            assert_eq!(
                add_direct(&db, 1, NOW_SECS, MARK).await.unwrap(),
                Some(alert)
            );
            // Past it: counted, never raised again that day
            assert_eq!(add_direct(&db, 500, NOW_SECS, MARK).await.unwrap(), None);
            assert_eq!(direct(&db, DAY).await, 1_500);

            // The flag is stored, so no other instance raises it either;
            // the half flag is nobody's
            let scope = E2eeDayScope::Direct;
            assert!(!db.claim_e2ee_day_alert(scope, DAY, true, 0).await.unwrap());
            assert!(db.claim_e2ee_day_alert(scope, DAY, false, 0).await.unwrap());

            // One add far over the mark raises it, on a day of its own
            let tomorrow = NOW_SECS + 86_400;
            assert_eq!(
                add_direct(&db, 5_000, tomorrow, MARK).await.unwrap(),
                Some(DirectAlert {
                    day: DAY + 1,
                    bytes: 5_000,
                    mark: 1_000
                })
            );

            // A counter over the mark whose add never claimed (a claim that
            // failed): the next link claims
            let later = NOW_SECS + 2 * 86_400;
            db.add_e2ee_day_bytes(scope, None, DAY + 2, 2_000, None)
                .await
                .unwrap();
            assert_eq!(
                add_direct(&db, 1, later, MARK).await.unwrap(),
                Some(DirectAlert {
                    day: DAY + 2,
                    bytes: 2_001,
                    mark: 1_000
                })
            );
            assert_eq!(add_direct(&db, 1, later, MARK).await.unwrap(), None);

            // An add of nothing creates no counter
            let empty_day = NOW_SECS + 3 * 86_400;
            assert_eq!(add_direct(&db, 0, empty_day, MARK).await.unwrap(), None);
            assert!(!db
                .claim_e2ee_day_alert(scope, DAY + 3, false, 0)
                .await
                .unwrap());

            // Nothing else moved: no fleet counter was written on any of
            // those days, and no user's day
            for day in [DAY, DAY + 1, DAY + 2, DAY + 3] {
                assert_no_fleet_counter(&db, day).await;
            }
            assert_eq!(sender(&db, ALICE).await, 0);
            assert_eq!(recipient(&db, BOB).await, 0);
        })
        .await;
    }

    /// Gate 3: the `Direct` counter takes every add, under, at and far past
    /// the mark, and no fault of it reaches the link
    #[tokio::test]
    async fn direct_alert_never_refuses() {
        with_db(true, |db| async move {
            const MARK: u64 = 1_000;

            for (bytes, total) in [(600, 600), (600, 1_200), (5_000, 6_200), (1, 6_201)] {
                count_direct(&db, bytes, NOW_SECS, MARK).await;
                assert_eq!(direct(&db, DAY).await, total, "after {bytes}");
            }
            // The alert was raised on the way
            let scope = E2eeDayScope::Direct;
            assert!(!db.claim_e2ee_day_alert(scope, DAY, true, 0).await.unwrap());

            // The smallest mark the block allows, and the largest link
            let tomorrow = NOW_SECS + 86_400;
            for _ in 0..2 {
                count_direct(&db, 33_554_432, tomorrow, 1).await;
            }
            assert_eq!(direct(&db, DAY + 1).await, 2 * 33_554_432);
            // A mark no counter reaches
            count_direct(&db, 1, tomorrow, u64::MAX).await;
            assert_eq!(direct(&db, DAY + 1).await, 2 * 33_554_432 + 1);

            // A counter that cannot take the add, a length no counter
            // holds and a clock no day fits: logged, and the caller goes on
            let later = NOW_SECS + 2 * 86_400;
            db.add_e2ee_day_bytes(scope, None, DAY + 2, i64::MAX, None)
                .await
                .unwrap();
            assert!(
                add_direct(&db, 1, later, MARK).await.is_err(),
                "setup: the add must fail"
            );
            count_direct(&db, 1, later, MARK).await;
            count_direct(&db, u64::MAX, NOW_SECS, MARK).await;
            assert!(add_direct(&db, 1, -1, MARK).await.is_err());
            count_direct(&db, 1, -1, MARK).await;

            // The other days are as they were
            assert_eq!(direct(&db, DAY).await, 6_201);
            assert_eq!(direct(&db, DAY + 1).await, 2 * 33_554_432 + 1);
        })
        .await;
    }

    /// The offset is kept with the local second it was noted at and is
    /// used for ten minutes of the local clock
    #[test]
    fn store_clock_keeps_the_last_offset_for_ten_minutes() {
        let store = StoreClock::new();
        // Nothing noted: the local clock
        assert_eq!(store.recent_offset(NOW_SECS), 0);
        assert_eq!(store.recent_offset(0), 0);

        for offset in [12, -12, 30, -30, 31, -31, 86_400, -86_400] {
            store.note(NOW_SECS, NOW_SECS + offset);
            for age in [0, 1, 599] {
                assert_eq!(
                    store.recent_offset(NOW_SECS + age),
                    offset,
                    "{offset} {age}"
                );
            }
            // Ten minutes old, or noted after the local clock's now
            for age in [600, 601, 86_400, -1] {
                assert_eq!(store.recent_offset(NOW_SECS + age), 0, "{offset} {age}");
            }
        }

        // The last note wins, with its own age
        store.note(NOW_SECS, NOW_SECS + 5);
        store.note(NOW_SECS + 60, NOW_SECS + 53);
        assert_eq!(store.recent_offset(NOW_SECS + 60), -7);
        assert_eq!(store.recent_offset(NOW_SECS + 659), -7);
        assert_eq!(store.recent_offset(NOW_SECS + 660), 0);

        // A store date no offset fits is clamped, never wrapped
        store.note(NOW_SECS, i64::MAX);
        assert_eq!(store.recent_offset(NOW_SECS), i64::from(i32::MAX));
        store.note(NOW_SECS, i64::MIN);
        assert_eq!(store.recent_offset(NOW_SECS), i64::from(i32::MIN));

        // A local clock the word cannot hold forgets the offset
        store.note(NOW_SECS, NOW_SECS + 5);
        store.note(-1, 4);
        assert_eq!(store.recent_offset(NOW_SECS), 0);
        store.note(NOW_SECS, NOW_SECS + 5);
        store.note(i64::from(u32::MAX) + 1, 0);
        assert_eq!(store.recent_offset(NOW_SECS), 0);
    }

    /// 30 s either way signs at the store's time; one more signs nothing
    #[test]
    fn signing_time_refuses_past_thirty_seconds() {
        assert_eq!(STORE_CLOCK_MAX_SKEW_SECS, 30);
        assert_eq!(STORE_CLOCK_MAX_AGE_SECS, 600);

        for offset in [0, 1, -1, 30, -30] {
            assert_eq!(
                signing_time(NOW_SECS, offset).unwrap(),
                clock(NOW_SECS + offset),
                "{offset}"
            );
        }
        for offset in [31, -31, 3_600, -3_600, i64::MAX, i64::MIN] {
            assert_internal(signing_time(NOW_SECS, offset));
        }

        // A clock before 1970, or a time before it, signs nothing
        assert_eq!(signing_time(0, 0).unwrap(), UNIX_EPOCH);
        assert_internal(signing_time(-1, 0));
        assert_internal(signing_time(-1, 30));
        assert_internal(signing_time(10, -30));
    }

    /// The part link's clock: the last noted offset while it is younger
    /// than ten minutes, else the local clock. Noting never refuses; a
    /// recent offset over 30 s refuses the link.
    #[test]
    fn store_now_uses_recent_offset_else_local_clock() {
        // Nothing noted
        assert_eq!(store_now(NOW_SECS).unwrap(), clock(NOW_SECS));

        // The store is 12 s ahead
        note_store_clock(NOW_SECS, Some(NOW_SECS + 12));
        assert_eq!(store_now(NOW_SECS).unwrap(), clock(NOW_SECS + 12));
        assert_eq!(store_now(NOW_SECS + 599).unwrap(), clock(NOW_SECS + 611));
        assert_eq!(store_now(NOW_SECS + 600).unwrap(), clock(NOW_SECS + 600));

        // An answer without a Date changes nothing
        note_store_clock(NOW_SECS + 100, None);
        assert_eq!(store_now(NOW_SECS + 100).unwrap(), clock(NOW_SECS + 112));

        // An hour behind: noted without a refusal, and no link is signed
        // on it until it is ten minutes old
        note_store_clock(NOW_SECS, Some(NOW_SECS - 3_600));
        assert_internal(store_now(NOW_SECS));
        assert_internal(store_now(NOW_SECS + 599));
        assert_eq!(store_now(NOW_SECS + 600).unwrap(), clock(NOW_SECS + 600));

        // A download link's own answer is the note the next part link uses
        link_store_now(NOW_SECS, Some(NOW_SECS - 9)).unwrap();
        assert_eq!(store_now(NOW_SECS + 1).unwrap(), clock(NOW_SECS - 8));
        assert_internal(link_store_now(NOW_SECS, Some(NOW_SECS + 31)));
        assert_internal(store_now(NOW_SECS + 1));
    }

    /// The test seam: a forced store date replaces the answer's, in both
    /// helpers that read one, and goes when its guard does
    #[test]
    fn forced_store_date_replaces_the_answers() {
        {
            let _date = override_store_date(Some(NOW_SECS + 3));
            note_store_clock(NOW_SECS, Some(NOW_SECS + 3_600));
            assert_eq!(store_now(NOW_SECS).unwrap(), clock(NOW_SECS + 3));
            assert_eq!(link_store_now(NOW_SECS, None).unwrap(), clock(NOW_SECS + 3));
        }
        {
            let _date = override_store_date(None);
            note_store_clock(NOW_SECS, Some(NOW_SECS + 20));
            assert_eq!(store_now(NOW_SECS).unwrap(), clock(NOW_SECS + 3));
            assert_internal(link_store_now(NOW_SECS, Some(NOW_SECS)));
        }

        // The answer's own date again
        assert_eq!(forced_store_date(), None);
        assert_eq!(
            link_store_now(NOW_SECS, Some(NOW_SECS + 20)).unwrap(),
            clock(NOW_SECS + 20)
        );
    }

    /// The download link's steps that live in this file, in the order of
    /// contract 10.1: the budgets, the store clock, the charge, the direct
    /// count. The route's own order is tested where the route lives.
    async fn link_steps(
        db: &Database,
        blob_id: &str,
        store_date: Option<i64>,
        length: u64,
    ) -> Result<SystemTime> {
        let open = limits(1_000_000, 1_000_000, 1_000_000);
        let blob = db.fetch_e2ee_blob(blob_id).await?;
        let now = at(NOW_SECS);
        check_dm_chunked_budgets(db, &blob, BOB, &device(1), length, now, &open).await?;
        let signed_at = link_store_now(NOW_SECS, store_date)?;
        charge_dm_chunked(db, &blob, BOB, &device(1), length, now, &open).await?;
        count_direct(db, length, NOW_SECS, 1_000_000).await;

        Ok(signed_at)
    }

    /// Gate 12: a store clock more than 30 s from this one, or a store
    /// answer without a `Date`, is a 500 that charged nothing
    #[tokio::test]
    async fn link_clock_helpers_refuse_before_charge() {
        with_db(true, |db| async move {
            let blob = chunked_blob(&[(BOB, 1)], None);
            db.insert_e2ee_blob(&blob).await.unwrap();
            // (this device's served, the sender's day, the direct day)
            let charged = || {
                let (db, id) = (db.clone(), blob.id.clone());
                async move {
                    let row = db.fetch_e2ee_blob(&id).await.unwrap();
                    (
                        row.served_by(BOB, &device(1)).unwrap(),
                        sender(&db, ALICE).await,
                        direct(&db, DAY).await,
                    )
                }
            };

            for store_date in [Some(NOW_SECS + 31), Some(NOW_SECS - 31), Some(0), None] {
                assert_internal(link_steps(&db, &blob.id, store_date, 400).await);
                assert_eq!(charged().await, (0, 0, 0), "{store_date:?}");
            }

            // Within 30 s the link is charged, and signed at the store's time
            for (store_date, total) in [
                (NOW_SECS + 30, 400_i64),
                (NOW_SECS - 30, 800),
                (NOW_SECS, 1_200),
            ] {
                let signed_at = link_steps(&db, &blob.id, Some(store_date), 400)
                    .await
                    .unwrap();
                assert_eq!(signed_at, clock(store_date));
                assert_eq!(charged().await, (total, total.min(1_000), total));
            }

            // Each link is judged by its own answer, not by the last good one
            assert_internal(link_steps(&db, &blob.id, Some(NOW_SECS + 31), 400).await);
            assert_eq!(charged().await, (1_200, 1_000, 1_200));
            assert_eq!(recipient(&db, BOB).await, 200);
            assert_no_fleet_counter(&db, DAY).await;
        })
        .await;
    }
}
