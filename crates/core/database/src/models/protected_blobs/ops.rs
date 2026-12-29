use std::collections::{BTreeMap, BTreeSet};

use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::{
    Channel, ChannelEntitlement, Message, PoolKey, ProtectedBlobDeletedReason, ProtectedBlobState,
    ProtectedChannelBlob, ProtectedChannelStorage, ServerLegalHold,
};

// Crate-visible so a send or a message delete can run the claim and the
// release inside its own transaction / under its own locks (B3)
#[cfg(feature = "mongodb")]
pub(crate) mod mongodb;
pub(crate) mod reference;

/// How many times a recount tries its version compare-and-set before it
/// gives up until the next tick
pub(super) const RECOUNT_ATTEMPTS: u32 = 3;

/// What a recount did to a channel's counters
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedRecount {
    /// They were right, or there was nothing to count and no document
    Unchanged,
    /// They were wrong, or missing, and are written from the rows
    Healed,
    /// Every attempt lost its compare-and-set: nothing was written
    GaveUp,
}

/// The most rows one Mongo transaction of a bulk mark moves
#[cfg(feature = "mongodb")]
pub(super) const MARK_PAGE: u32 = 500;

// A page of zero rows would never be short, so the bulk mark would not end
#[cfg(feature = "mongodb")]
const _: () = assert!(MARK_PAGE > 0);

/// `MARK_PAGE`, or what a test set (`tests::with_mark_page`)
#[cfg(feature = "mongodb")]
pub(super) fn mark_page() -> u32 {
    #[cfg(test)]
    if let Some(page) = super::tests::mark_page_override() {
        return page;
    }
    MARK_PAGE
}

/// Protected-channel files (S3 plan 2.2, 2.5).
///
/// Every method that writes a blob row and the storage counters does so in
/// ONE Mongo transaction, or in the Reference driver while holding
/// `protected_channel_blobs` then `protected_channel_storage`. Every
/// reserve and release bumps the storage `version`, so a recount that read
/// an older version never overwrites it.
///
/// The two bulk marks (`mark_protected_blobs_deleted_for_*`) are that per
/// page: on Mongo they move at most `MARK_PAGE` rows per transaction, so a
/// channel with any number of files can be marked. An error part way leaves
/// the earlier pages done, and calling again moves the rest.
///
/// A bulk mark moves a stored row whatever its other fields hold. On Mongo
/// a row whose channel or size cannot be read is marked like the others and
/// releases nothing: the counters keep its bytes until the next recount.
///
/// A file of a Protected server counts in the server's one pool, never in
/// its channel's (`PoolKey`, from the row's own `pool`): every method that
/// moves bytes picks the counter from the row. The methods whose name says
/// `pool` read or write the limits of either kind; for a channel's pool they
/// answer as the method of that channel does. A release of a server's file
/// never makes the server's storage document, so one that comes after the
/// server is gone leaves nothing behind.
///
/// Rows with `held` set (legal hold, S9) are never moved, swept or listed
/// for the reconciler.
///
/// The listings never return more than `limit` rows, and none for a
/// `limit` of zero or less. Timestamps compare at the precision they are
/// stored with (whole milliseconds, `timestamp_millis`) in both drivers, so
/// a cursor taken from a listed row means the same place in both.
///
/// A stored row that cannot be decoded is logged by its id and left as it
/// is; a listing reads past it and it takes no place in the page. So a page
/// shorter than `limit` is the end of the listing, and the last row of a
/// page is always a cursor further on.
#[async_trait]
pub trait AbstractProtectedChannelBlobs: Sync + Send {
    /// Reserve quota for `blob` and insert it as `Reserved`, atomically.
    /// `allowance` is the per-slot allowance (`per_slot x slot_cap`); the
    /// full allowance is `allowance + extra_bytes`, with `extra_bytes` read
    /// from the storage document in the same transaction, and the
    /// uploader's share is `max_share = full allowance x max_share_pct /
    /// 100` (rounded down).
    ///
    /// First the channel: `used + reserved + size <= full allowance`, or
    /// `ProtectedStorageFull { used: used + reserved, allowance: full
    /// allowance }`. Then the share: the uploader's live bytes (`Reserved |
    /// Uploaded | Attached`) plus `size` `<= max_share`, or
    /// `ProtectedStorageShareFull { used: uploader's live bytes, max_share }`.
    /// When both are broken the channel refusal wins. An addition that
    /// overflows refuses the same way. Then `reserved += size, version +=
    /// 1`. Nothing is written on a refusal.
    ///
    /// A negative `used` or `reserved` is corruption: both are recounted
    /// from the channel's live rows inside the same transaction (or lock),
    /// the decision uses the recounted values, and an accepted reservation
    /// writes them back.
    ///
    /// A file with `pool: Server` counts against its server instead: the
    /// storage document, the uploader's live bytes and the share are the
    /// server's. There a `ProtectedStorageFull` carries the uploader's own
    /// live bytes and share, never the totals: those tell of channels the
    /// uploader may not see. Its counters are taken from the rows when there
    /// is no storage document yet, or a negative one, and rows without a
    /// `pool` are given one: on Mongo in pages of `MARK_PAGE` rows before
    /// that transaction when there are more, which stay done when the
    /// reservation is then refused.
    ///
    /// A row that is not a fresh reservation (state, message, held,
    /// non-positive size, empty `server_id`, a path other than
    /// `object_path(channel_id, id)`) or a `max_share_pct` outside
    /// `1..=100` is `InvalidOperation`.
    async fn insert_protected_blob_reserved(
        &self,
        blob: &ProtectedChannelBlob,
        allowance: i64,
        max_share_pct: u8,
    ) -> Result<()>;

    /// `Reserved -> Uploaded`; the storage counters move the bytes from
    /// `reserved` to `used`. Already `Uploaded` is a no-op; any other state
    /// or an unknown id is `NotFound`.
    async fn mark_protected_blob_uploaded(&self, id: &str) -> Result<()>;

    /// The blob `id` of `channel_id`; `NotFound` for an unknown id or a row
    /// of another channel
    async fn fetch_protected_blob(&self, channel_id: &str, id: &str)
        -> Result<ProtectedChannelBlob>;

    /// Attach every blob in `ids` to `message_id`, all or nothing: each must
    /// be `Uploaded`, unattached, in `channel_id` and uploaded by this user
    /// AND device. Any miss (or a repeated id) is `ProtectedBlobInvalid` and
    /// nothing changes. An empty list is a no-op.
    async fn claim_protected_blobs(
        &self,
        channel_id: &str,
        uploader_user_id: &str,
        uploader_device_id: &str,
        message_id: &str,
        ids: &[String],
    ) -> Result<()>;

    /// Mark the live, unheld blobs of every message in `message_ids`
    /// `Deleted { reason }` and release their bytes. Returns how many rows
    /// this call moved. Idempotent; an unknown id matches nothing, and an
    /// empty list is `Ok(0)` without a database call.
    async fn mark_protected_blobs_deleted_for_messages(
        &self,
        message_ids: &[String],
        reason: ProtectedBlobDeletedReason,
    ) -> Result<u64>;

    /// Mark the live, unheld blobs of `channel_id` `Deleted { reason }` and
    /// release their bytes. Returns how many rows this call moved.
    /// Idempotent. A blob reserved while this runs may be missed.
    async fn mark_protected_blobs_deleted_for_channel(
        &self,
        channel_id: &str,
        reason: ProtectedBlobDeletedReason,
    ) -> Result<u64>;

    /// Move ONE unheld `Reserved | Uploaded` blob to `Deleted { reason }`
    /// and release its bytes (`reserved` or `used`, `version += 1`). For a
    /// failed upload (`Aborted`) and the reconciler's orphan arm (`Orphan`).
    /// Already `Deleted` is a no-op `Ok`; an `Attached` or `held` row is
    /// `ProtectedBlobInvalid` and nothing changes (a claim that landed first
    /// wins); an unknown id is `NotFound`.
    async fn mark_protected_blob_deleted(
        &self,
        id: &str,
        reason: ProtectedBlobDeletedReason,
    ) -> Result<()>;

    /// Up to `limit` unheld `Deleted` rows in `(updated_at, _id)` order,
    /// oldest first, strictly after `after`: the `(updated_at, id)` of the
    /// last row of the previous page, or `None` to start.
    ///
    /// The cursor is there because a listed row may stay (its server is
    /// under a legal hold, or its object cannot be deleted): without it such
    /// rows would fill every page and the rows behind them would never be
    /// swept. The id breaks ties, so the many rows of one bulk mark (one
    /// `updated_at`) are neither skipped nor listed twice where a page ends
    /// between them. The row the cursor came from may be gone. A `Deleted`
    /// row never changes again, so a walk lists each row at most once. Rows
    /// deleted while it runs lengthen it, so the caller bounds how many pages
    /// one tick reads; one that lands behind the cursor (a slow commit, a
    /// late clock) waits for the next walk.
    async fn fetch_protected_blobs_to_sweep(
        &self,
        after: Option<(Timestamp, String)>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>>;

    /// Delete the row `id` once its object is gone. Only an unheld
    /// `Deleted` row is removed; anything else (or nothing) is a no-op.
    async fn delete_protected_blob_row(&self, id: &str) -> Result<()>;

    /// Up to `limit` unheld `Reserved | Uploaded` rows last changed before
    /// `older_than`, in `(updated_at, _id)` order, oldest first, strictly
    /// after `after` (as in `fetch_protected_blobs_to_sweep`).
    ///
    /// The cursor is there because a row whose delete keeps failing stays
    /// stale: without it such rows would fill every page. With one
    /// `older_than` for the whole walk it ends: a row that changes while it
    /// runs gets a newer `updated_at` than the cutoff and leaves the listing.
    ///
    /// A chunked `Reserved` row is never listed, whatever its age: a live
    /// chunked upload runs for days, and only its `reserved_until` says
    /// whether it is idle (`fetch_idle_chunked_reservations`).
    async fn fetch_stale_protected_blobs(
        &self,
        older_than: Timestamp,
        after: Option<(Timestamp, String)>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>>;

    /// One page of unheld `Attached` rows last changed before `older_than`,
    /// by ascending id after `after_id`, for the message anti-join
    async fn fetch_attached_protected_blobs_page(
        &self,
        after_id: Option<String>,
        older_than: Timestamp,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>>;

    /// Recompute `used` / `reserved` of `channel_id` from its live rows and
    /// write them with a compare-and-set on the `version` read first. Tries
    /// `RECOUNT_ATTEMPTS` times, then gives up until the next tick and says
    /// so (`ProtectedRecount::GaveUp`). A change is logged with the old and
    /// the new counters (`PROTECTED_STORAGE_RECOUNT_HEALED`).
    ///
    /// On Mongo a storage document with a counter that is not an integer,
    /// which no typed read decodes, is rewritten here as well: `used` and
    /// `reserved` from the rows, `version` and `extra_bytes` kept where they
    /// are integers, else 1 and 0.
    async fn recount_protected_storage(&self, channel_id: &str) -> Result<ProtectedRecount>;

    /// Up to `limit` ids of the channels that have a storage document,
    /// ascending, strictly after `after_id` (the last id of the previous
    /// page, or `None` to start).
    ///
    /// For the recount arm: the cursor keeps a channel whose recount fails
    /// from pinning the page. A channel that gets its first document behind
    /// the cursor waits for the next walk. A channel with no document is not
    /// listed, whatever rows it has.
    async fn fetch_protected_storage_channels_page(
        &self,
        after_id: Option<String>,
        limit: i64,
    ) -> Result<Vec<String>>;

    /// The storage counters of `channel_id`; a missing document is zeros
    async fn fetch_protected_storage(&self, channel_id: &str) -> Result<ProtectedChannelStorage>;

    /// The owner's list (design 7.7.16): per uploader, the bytes of their
    /// files in sent messages of `channel_id`, as `(user id, bytes)`, largest
    /// first and ties by ascending id, at most `limit` uploaders; and how
    /// much was left out as corrupt.
    ///
    /// Only `Attached` rows count, held ones included: never an upload under
    /// way (`Reserved`, `Uploaded`) and never a `Deleted` row, so the list
    /// shows nothing of a member's unsent uploads or their timing. The share
    /// check of a reservation is not this: it still counts every live row.
    /// Uploaders who lost their seat are listed. Read from the rows, never
    /// from the storage counters.
    ///
    /// Corruption is left out and counted, never served and never an error
    /// (`uploader_list`): each row with a negative size (on Mongo also a
    /// size that is not an integer, or an uploader that is not a string)
    /// counts one, and so does each uploader whose total reaches
    /// `SERVABLE_TOTAL`, who is not listed. A `limit` of zero or less is
    /// `(empty, 0)` without a database call.
    async fn fetch_protected_storage_by_uploader(
        &self,
        channel_id: &str,
        limit: i64,
    ) -> Result<(Vec<(String, i64)>, u64)>;

    /// Count `bytes` served from `channel_id` on UTC `day` (`yyyymmdd`),
    /// atomically and only if the day's total stays `<= budget`: `true`
    /// once added (the day's document is created on first use, with
    /// `expires_at`), `false` over the budget or on overflow, with nothing
    /// changed. Non-positive `bytes` or a `day` that is not a `yyyymmdd`
    /// is `InvalidOperation`.
    async fn add_protected_channel_egress(
        &self,
        channel_id: &str,
        day: i32,
        bytes: i64,
        budget: i64,
        expires_at: Timestamp,
    ) -> Result<bool>;

    /// `add_protected_channel_egress` behind a per-user share: count
    /// `bytes` against `user_id`'s own counter for `channel_id` on `day`
    /// first (a document of its own in the same collection, with the same
    /// `expires_at`), then against the channel's.
    ///
    /// `false` with NOTHING changed when `bytes` alone is over either
    /// budget, or when the user's total would pass `user_budget`: the
    /// channel counter is not touched by a user refusal. `false` as well
    /// when the channel's total would pass `channel_budget`; the two
    /// counters are separate atomic writes, so that refusal leaves the
    /// user's counter charged with the refused bytes (it only ever
    /// over-counts the user, never under-counts, and the day's document
    /// expires with the others). `true` once both are added.
    ///
    /// The same arguments are `InvalidOperation` as for
    /// `add_protected_channel_egress`.
    #[allow(clippy::too_many_arguments)]
    async fn add_protected_channel_egress_for_user(
        &self,
        channel_id: &str,
        user_id: &str,
        day: i32,
        bytes: i64,
        user_budget: i64,
        channel_budget: i64,
        expires_at: Timestamp,
    ) -> Result<bool>;

    /// Whether `add_protected_channel_egress_for_user` with these arguments
    /// would add right now: `bytes` fit under both budgets on top of what
    /// the two counters hold. It reads and writes nothing; a counter that is
    /// not stored yet counts as zero. The answer can be old by the time of
    /// the add, which alone decides.
    ///
    /// The same arguments are `InvalidOperation` as for
    /// `add_protected_channel_egress`.
    async fn protected_channel_egress_fits_for_user(
        &self,
        channel_id: &str,
        user_id: &str,
        day: i32,
        bytes: i64,
        user_budget: i64,
        channel_budget: i64,
    ) -> Result<bool>;

    /// `fetch_protected_blob` for the reconciler's sweep, which destroys an
    /// object on its answer. Like the four reads below it answers as the
    /// plain read of its name does; on Mongo it goes to the primary with
    /// read concern `majority`, whatever the connection string says, so it
    /// is never served by a secondary that lags.
    async fn fetch_protected_blob_majority(
        &self,
        channel_id: &str,
        id: &str,
    ) -> Result<ProtectedChannelBlob>;

    /// `fetch_message` for the reconciler's anti-join
    async fn fetch_message_majority(&self, id: &str) -> Result<Message>;

    /// `fetch_channel` for the reconciler's anti-join
    async fn fetch_channel_majority(&self, id: &str) -> Result<Channel>;

    /// `fetch_channel_entitlement` for the reconciler's anti-join
    async fn fetch_channel_entitlement_majority(
        &self,
        channel_id: &str,
    ) -> Result<Option<ChannelEntitlement>>;

    /// `fetch_server_legal_hold` for the reconciler's sweep
    async fn fetch_server_legal_hold_majority(
        &self,
        server_id: &str,
    ) -> Result<Option<ServerLegalHold>>;

    // -----------------------------------------------------------------------
    // Chunked reservations (Phase 4 slice 2). A chunked row is reserved for
    // its whole declared size at create and lives while `reserved_until` is
    // not past. Times compare at whole milliseconds in both drivers. Every
    // release below is ONE Mongo transaction (or holds the blob, storage and
    // release-counter locks), releases the row's bytes from `reserved`, and
    // charges them to the uploader's daily release counter for `day`
    // (`yyyymmdd`; anything else is `InvalidOperation` before any write).
    // The uploader's own abort is the one release that may be free
    // (`self_abort_chunked_protected_reservation`).
    // -----------------------------------------------------------------------

    /// The compare-and-set a part and a complete run: while the row `id` is
    /// `Reserved`, chunked, unheld and `reserved_until >= now`, set
    /// `reserved_until = until`. `false` when it is not (the idle pass took
    /// it, it was released or uploaded, or it is unknown); nothing changes
    /// then. Exactly one of this and `mark_idle_protected_reservation` wins
    /// a race over one row. `until <= now` (whole milliseconds) is `false`
    /// with nothing read or changed: an extension never shortens a row to
    /// a deadline already past.
    async fn extend_protected_blob_reservation(
        &self,
        id: &str,
        now: Timestamp,
        until: Timestamp,
    ) -> Result<bool>;

    /// The idle pass's compare-and-set: while the row `id` is `Reserved`,
    /// chunked, unheld and `reserved_until < now`, mark it `Deleted {
    /// Orphan }`, release its bytes and charge the counter. `false` with
    /// nothing changed otherwise.
    async fn mark_idle_protected_reservation(
        &self,
        id: &str,
        now: Timestamp,
        day: i32,
    ) -> Result<bool>;

    /// Release ONE chunked reservation (the session reaper, the access
    /// pass): a `Reserved`, chunked, unheld row goes to `Deleted { reason
    /// }`, its bytes are released and charged. `false` with nothing changed
    /// for anything else: an unknown id, a row already `Deleted`, one that
    /// is `Uploaded` or `Attached`, a held one, or a one-shot row.
    async fn release_chunked_protected_reservation(
        &self,
        id: &str,
        reason: ProtectedBlobDeletedReason,
        day: i32,
    ) -> Result<bool>;

    /// The uploader's own abort of ONE chunked reservation: a `Reserved`,
    /// chunked, unheld row goes to `Deleted { Aborted }` and its bytes
    /// leave `reserved`, as in `release_chunked_protected_reservation`. The
    /// uploader's counter for `day` gets `self_aborts += 1`, and `bytes +=
    /// size` only when it held `free_aborts` self-aborts or more before
    /// this one (`self_abort_charge`): the first `free_aborts` of a day are
    /// free, and none are with `free_aborts <= 0`. The counter document is
    /// written either way. `false` with nothing changed for anything else,
    /// as for the release above. One Mongo transaction, or the same three
    /// locks, so racing aborts of one uploader count exactly.
    ///
    /// On Mongo a row whose channel, uploader or size cannot be read, or a
    /// counter whose `self_aborts` is not an integer `>= 0`, is
    /// `InternalError` with nothing changed: it is never aborted uncounted.
    async fn self_abort_chunked_protected_reservation(
        &self,
        id: &str,
        day: i32,
        free_aborts: i64,
    ) -> Result<bool>;

    /// The owner's release: every `Reserved`, chunked, unheld row of
    /// `channel_id` goes to `Deleted { Aborted }`, released and charged to
    /// its uploader. Returns how many moved. Paged like the bulk marks (at
    /// most `MARK_PAGE` rows per Mongo transaction); a reservation made
    /// while it runs may be missed.
    async fn release_chunked_protected_reservations_for_channel(
        &self,
        channel_id: &str,
        day: i32,
    ) -> Result<u64>;

    /// Up to `limit` idle chunked reservations: `Reserved`, chunked,
    /// unheld, `reserved_until < now`, in `(reserved_until, _id)` order,
    /// strictly after `after` (the last row of the previous page). Served
    /// on Mongo by the partial `protected_channel_blobs_chunked_reserved_until`
    /// index (the `<= 87` migration block; LATEST_REVISION 88).
    async fn fetch_idle_chunked_reservations(
        &self,
        now: Timestamp,
        after: Option<(Timestamp, String)>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>>;

    /// One page of live chunked reservations (`Reserved`, chunked, unheld)
    /// by ascending id after `after_id`, for the access pass
    async fn fetch_chunked_reservations_page(
        &self,
        after_id: Option<String>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>>;

    /// The bytes `user_id`'s chunked reservations in `channel_id` released
    /// on `day`; none stored is 0
    async fn fetch_protected_upload_released_bytes(
        &self,
        channel_id: &str,
        user_id: &str,
        day: i32,
    ) -> Result<i64>;

    /// How many chunked reservations `user_id` aborted in `channel_id` on
    /// `day`, charged or not; none stored is 0, and so is a counter that
    /// only other releases wrote. On Mongo a stored count that is not an
    /// integer `>= 0` is `InternalError`.
    async fn fetch_protected_upload_self_aborts(
        &self,
        channel_id: &str,
        user_id: &str,
        day: i32,
    ) -> Result<i64>;

    // -----------------------------------------------------------------------
    // The shared limits by pool. For `PoolKey::Channel` each of these is the
    // method it is named after.
    // -----------------------------------------------------------------------

    /// `fetch_protected_storage` of a pool. `id` is the channel's or the
    /// server's
    async fn fetch_protected_pool_storage(&self, pool: &PoolKey)
        -> Result<ProtectedChannelStorage>;

    /// The bytes `user_id` holds in a pool: `Reserved`, `Uploaded` and
    /// `Attached`, the sum the share check of a reservation uses
    async fn fetch_protected_pool_uploader_bytes(
        &self,
        pool: &PoolKey,
        user_id: &str,
    ) -> Result<i64>;

    /// `fetch_protected_storage_by_uploader` over a pool
    async fn fetch_protected_pool_storage_by_uploader(
        &self,
        pool: &PoolKey,
        limit: i64,
    ) -> Result<(Vec<(String, i64)>, u64)>;

    /// `recount_protected_storage` of a pool. For a server it also gives
    /// `pool: Server` to the live rows that have none (a release from before
    /// pools wrote them), in pages first when there are many. Count and
    /// write are one transaction, so it never gives up: it retries, or
    /// answers an error. The storage document of a server
    /// that is gone is deleted (`Healed`). An ordinary server is
    /// `InvalidOperation`.
    async fn recount_protected_pool(&self, pool: &PoolKey) -> Result<ProtectedRecount>;

    /// `add_protected_channel_egress` for a pool
    async fn add_protected_pool_egress(
        &self,
        pool: &PoolKey,
        day: i32,
        bytes: i64,
        budget: i64,
        expires_at: Timestamp,
    ) -> Result<bool>;

    /// `add_protected_channel_egress_for_user` for a pool
    #[allow(clippy::too_many_arguments)]
    async fn add_protected_pool_egress_for_user(
        &self,
        pool: &PoolKey,
        user_id: &str,
        day: i32,
        bytes: i64,
        user_budget: i64,
        pool_budget: i64,
        expires_at: Timestamp,
    ) -> Result<bool>;

    /// `protected_channel_egress_fits_for_user` for a pool
    async fn protected_pool_egress_fits_for_user(
        &self,
        pool: &PoolKey,
        user_id: &str,
        day: i32,
        bytes: i64,
        user_budget: i64,
        pool_budget: i64,
    ) -> Result<bool>;

    /// `release_chunked_protected_reservations_for_channel` for a pool: a
    /// server's covers every channel of it
    async fn release_chunked_protected_reservations_for_pool(
        &self,
        pool: &PoolKey,
        day: i32,
    ) -> Result<u64>;

    /// `fetch_protected_upload_released_bytes` for a pool
    async fn fetch_protected_pool_released_bytes(
        &self,
        pool: &PoolKey,
        user_id: &str,
        day: i32,
    ) -> Result<i64>;

    /// `fetch_protected_upload_self_aborts` for a pool
    async fn fetch_protected_pool_self_aborts(
        &self,
        pool: &PoolKey,
        user_id: &str,
        day: i32,
    ) -> Result<i64>;
}

/// A timestamp at the precision the rows are stored with. Both drivers
/// order and compare on it; the Reference driver keeps the full one.
pub(super) fn timestamp_millis(at: &Timestamp) -> i64 {
    at.duration_since(Timestamp::UNIX_EPOCH)
        .whole_milliseconds() as i64
}

/// Refuse a row that is not a fresh reservation. A chunked row carries
/// `reserved_until` and a one-shot row never does.
pub(super) fn check_reservable(blob: &ProtectedChannelBlob) -> Result<()> {
    if blob.state != ProtectedBlobState::Reserved
        || blob.message_id.is_some()
        || blob.deleted_reason.is_some()
        || blob.held
        || blob.size <= 0
        || blob.server_id.is_empty()
        || blob.path != ProtectedChannelBlob::object_path(&blob.channel_id, &blob.id)
        || blob.chunked != blob.reserved_until.is_some()
    {
        return Err(create_error!(InvalidOperation));
    }
    Ok(())
}

/// Whether `blob` is a live chunked reservation: `Reserved`, chunked and
/// unheld. The only rows the chunked releases and listings touch.
pub(super) fn is_chunked_reservation(blob: &ProtectedChannelBlob) -> bool {
    blob.state == ProtectedBlobState::Reserved && blob.chunked && !blob.held
}

/// Whether a chunked reservation is idle at `now`: `reserved_until < now`.
/// A chunked row without `reserved_until` is neither idle nor extendable.
pub(super) fn is_idle_at(blob: &ProtectedChannelBlob, now: &Timestamp) -> bool {
    is_chunked_reservation(blob)
        && blob
            .reserved_until
            .as_ref()
            .is_some_and(|until| timestamp_millis(until) < timestamp_millis(now))
}

/// Whether a chunked reservation may be extended at `now`:
/// `reserved_until >= now`, the exact complement of `is_idle_at` on a
/// chunked reservation that has one
pub(super) fn is_extendable_at(blob: &ProtectedChannelBlob, now: &Timestamp) -> bool {
    is_chunked_reservation(blob)
        && blob
            .reserved_until
            .as_ref()
            .is_some_and(|until| timestamp_millis(until) >= timestamp_millis(now))
}

/// Whether an extension to `until` moves the deadline past `now` at all
/// (whole milliseconds). One that does not would only shorten a live
/// reservation, so both drivers refuse it with `false` before any read
pub(super) fn extends_past_now(now: &Timestamp, until: &Timestamp) -> bool {
    timestamp_millis(until) > timestamp_millis(now)
}

/// Refuse a release-counter day that is not a `yyyymmdd`, and return when
/// its counter expires: the end of that UTC day plus two days, as for the
/// egress counters
pub(super) fn release_expires_at(day: i32) -> Result<Timestamp> {
    check_egress(day, 1)?;
    let (year, month, day_of_month) = (
        i64::from(day / 10_000),
        i64::from((day / 100) % 100),
        i64::from(day % 100),
    );
    let days = days_from_civil(year, month, day_of_month);
    Timestamp::UNIX_EPOCH
        .checked_add(iso8601_timestamp::Duration::seconds((days + 3) * 86_400))
        .ok_or_else(|| create_error!(InvalidOperation))
}

/// Days since 1970-01-01 of a proleptic Gregorian date (a day of month past
/// the month's end rolls into the next month)
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// What a set of chunked releases charges: bytes per (pool, uploader), the
/// pool as `PoolKey::counter_id`, from rows that each name both; a size `<=
/// 0` charges nothing
pub(super) fn release_charges<'a>(
    rows: impl IntoIterator<Item = (PoolKey, &'a str, i64)>,
) -> BTreeMap<(String, String), i64> {
    let mut charges: BTreeMap<(String, String), i64> = BTreeMap::new();
    for (pool, user_id, size) in rows {
        if size <= 0 {
            continue;
        }
        let entry = charges
            .entry((pool.counter_id(), user_id.to_string()))
            .or_default();
        *entry = entry.saturating_add(size);
    }
    charges
}

/// What a self-abort of a row of `size` adds to the release counter's
/// `bytes`: the size once the counter already held `free_aborts`
/// self-aborts, nothing before that. Both drivers decide here.
pub(super) fn self_abort_charge(aborts_before: i64, free_aborts: i64, size: i64) -> i64 {
    if aborts_before >= free_aborts {
        size.max(0)
    } else {
        0
    }
}

/// Whether the cached counters cannot be true: no release ever takes them
/// below zero, so a negative one was corrupted and must not be trusted
pub(super) fn is_corrupt(storage: &ProtectedChannelStorage) -> bool {
    storage.used < 0 || storage.reserved < 0
}

/// Refuse a share percentage outside `1..=100` (config validates the
/// same range; this keeps the driver from trusting it)
pub(super) fn check_share_pct(max_share_pct: u8) -> Result<()> {
    if !(1..=100).contains(&max_share_pct) {
        return Err(create_error!(InvalidOperation));
    }
    Ok(())
}

/// What a channel's paid slots allow it to store: the `allowance` a
/// reservation is called with. A per-slot size that is not positive, or an
/// overflow, is `InternalError`.
pub fn protected_slot_allowance(per_slot_bytes: i64, slot_cap: u32) -> Result<i64> {
    if per_slot_bytes <= 0 {
        return Err(create_error!(InternalError));
    }

    per_slot_bytes
        .checked_mul(i64::from(slot_cap))
        .ok_or_else(|| create_error!(InternalError))
}

/// The full allowance: the slots' and the document's `extra_bytes`; `None`
/// on overflow
pub(super) fn total_allowance_of(
    slot_allowance: i64,
    storage: &ProtectedChannelStorage,
) -> Option<i64> {
    slot_allowance.checked_add(storage.extra_bytes)
}

/// `max_share_pct` percent of `total_allowance`, rounded down. Computed
/// in i128, where it cannot overflow; with `max_share_pct <= 100` the
/// result never exceeds `total_allowance`, so it fits back in i64.
pub(super) fn max_share_of(total_allowance: i64, max_share_pct: u8) -> i64 {
    let share = i128::from(total_allowance) * i128::from(max_share_pct) / 100;
    i64::try_from(share).unwrap_or(if share < 0 { i64::MIN } else { i64::MAX })
}

/// The largest total per uploader the owner's list serves, exclusive:
/// 2^53, from where a JSON number is no longer an exact integer in the
/// client (its parser refuses the whole list then)
pub(super) const SERVABLE_TOTAL: i64 = 1 << 53;

/// One uploader's `Attached` rows in a channel, as a driver summed them
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct UploaderSum {
    /// `None`: the rows name no user (Mongo: an uploader that is not a
    /// string). All of them are in `skipped`.
    pub(super) user_id: Option<String>,
    /// Bytes of the rows that counted, saturating
    pub(super) total: i64,
    /// Rows that counted
    pub(super) counted: u64,
    /// Rows left out as corrupt
    pub(super) skipped: u64,
}

/// The owner's list from the drivers' sums, in one place so both drivers
/// serve the same: the corrupt rows are counted, an uploader whose total is
/// negative or reaches `SERVABLE_TOTAL` is left out and counted, one with no
/// row that counted is not listed; then largest first, ties by ascending
/// id, cut at `limit`. Returns the list and the count.
pub(super) fn uploader_list(sums: Vec<UploaderSum>, limit: i64) -> (Vec<(String, i64)>, u64) {
    let mut skipped = 0_u64;
    let mut rows = Vec::new();
    for sum in sums {
        skipped = skipped.saturating_add(sum.skipped);
        let Some(user_id) = sum.user_id else {
            continue;
        };
        if sum.counted == 0 {
            continue;
        }
        if (0..SERVABLE_TOTAL).contains(&sum.total) {
            rows.push((user_id, sum.total));
        } else {
            skipped = skipped.saturating_add(1);
        }
    }
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    rows.truncate(usize::try_from(limit).unwrap_or(0));
    (rows, skipped)
}

/// The limits a reservation enforces on a channel
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectedStorageQuota {
    /// The slots' part: the `allowance` a reservation is called with
    pub slot_allowance: i64,
    /// The full allowance; `None` on overflow (every reservation is refused)
    pub total_allowance: Option<i64>,
    /// The most one uploader may hold; `None` without a full allowance
    pub max_share: Option<i64>,
}

/// The limits a reservation on a channel with `storage` would enforce, from
/// the parts it is checked with (`protected_slot_allowance` in the upload
/// route, the rest in `check_quota`). The errors are theirs as well:
/// `protected_slot_allowance`'s first, then `InvalidOperation` for a
/// `max_share_pct` outside `1..=100`.
pub fn protected_storage_quota(
    per_slot_bytes: i64,
    slot_cap: u32,
    storage: &ProtectedChannelStorage,
    max_share_pct: u8,
) -> Result<ProtectedStorageQuota> {
    let slot_allowance = protected_slot_allowance(per_slot_bytes, slot_cap)?;
    check_share_pct(max_share_pct)?;

    let total_allowance = total_allowance_of(slot_allowance, storage);
    Ok(ProtectedStorageQuota {
        slot_allowance,
        total_allowance,
        max_share: total_allowance.map(|total| max_share_of(total, max_share_pct)),
    })
}

/// The allowance and share checks of a reservation, the channel first.
/// `allowance` is the caller's per-slot allowance; the document's
/// `extra_bytes` is added here and the share is taken of that total.
/// Every addition is checked: an overflow refuses, it never saturates
/// into a pass.
pub(super) fn check_quota(
    storage: &ProtectedChannelStorage,
    uploader_live: i64,
    size: i64,
    allowance: i64,
    max_share_pct: u8,
) -> Result<()> {
    let committed = storage.used.checked_add(storage.reserved);
    let total_allowance = match (committed, total_allowance_of(allowance, storage)) {
        (Some(committed), Some(total))
            if committed.checked_add(size).is_some_and(|after| after <= total) =>
        {
            total
        }
        (_, total) => {
            return Err(create_error!(ProtectedStorageFull {
                used: committed.unwrap_or(i64::MAX),
                allowance: total.unwrap_or(i64::MAX)
            }))
        }
    };

    let max_share = max_share_of(total_allowance, max_share_pct);
    if !uploader_live
        .checked_add(size)
        .is_some_and(|after| after <= max_share)
    {
        return Err(create_error!(ProtectedStorageShareFull {
            used: uploader_live,
            max_share
        }));
    }
    Ok(())
}

/// `check_quota` for a file of `pool`. In a server's pool a refusal for the
/// whole pool names only what is the uploader's: their live bytes and their
/// share, as the share refusal does
pub(super) fn check_pool_quota(
    pool: &PoolKey,
    storage: &ProtectedChannelStorage,
    uploader_live: i64,
    size: i64,
    allowance: i64,
    max_share_pct: u8,
) -> Result<()> {
    let checked = check_quota(storage, uploader_live, size, allowance, max_share_pct);
    match (pool, checked) {
        (PoolKey::Server(_), Err(error))
            if matches!(
                error.error_type,
                revolt_result::ErrorType::ProtectedStorageFull { .. }
            ) =>
        {
            Err(create_error!(ProtectedStorageFull {
                used: uploader_live,
                allowance: total_allowance_of(allowance, storage)
                    .map_or(i64::MAX, |total| max_share_of(total, max_share_pct))
            }))
        }
        (_, checked) => checked,
    }
}

/// Refuse an egress add that is not positive bytes on a `yyyymmdd` day
pub(super) fn check_egress(day: i32, bytes: i64) -> Result<()> {
    let (month, day_of_month) = ((day / 100) % 100, day % 100);
    if bytes <= 0
        || !(10_000_000..=99_999_999).contains(&day)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day_of_month)
    {
        return Err(create_error!(InvalidOperation));
    }
    Ok(())
}

/// Whether `bytes` on an empty counter stays within `budget`
pub(super) fn egress_fits(budget: i64, bytes: i64) -> bool {
    budget.checked_sub(bytes).is_some_and(|room| room >= 0)
}

/// Whether `bytes` on a counter that holds `so_far` stays within `budget`
pub(super) fn egress_fits_after(so_far: i64, bytes: i64, budget: i64) -> bool {
    so_far
        .checked_add(bytes)
        .is_some_and(|total| total <= budget)
}

/// The log line of a recount that changed a channel's counters
pub(super) fn log_recount_healed(channel_id: &str, before: Option<(i64, i64)>, after: Release) {
    let before = match before {
        Some((used, reserved)) => format!("used={used} reserved={reserved}"),
        None => "no document".to_string(),
    };
    log::warn!(
        "PROTECTED_STORAGE_RECOUNT_HEALED channel={channel_id} before: {before}; now: used={} \
         reserved={}",
        after.used,
        after.reserved
    );
}

/// Validate a claim's id list: no repeats. Returns the ids as a set.
pub(super) fn claim_ids(ids: &[String]) -> Result<BTreeSet<String>> {
    let set: BTreeSet<String> = ids.iter().cloned().collect();
    if set.len() != ids.len() {
        return Err(create_error!(ProtectedBlobInvalid));
    }
    Ok(set)
}

/// Whether `blob` may be claimed by this user and device for this channel
pub(super) fn is_claimable(
    blob: &ProtectedChannelBlob,
    channel_id: &str,
    uploader_user_id: &str,
    uploader_device_id: &str,
) -> bool {
    blob.state == ProtectedBlobState::Uploaded
        && blob.message_id.is_none()
        && blob.channel_id == channel_id
        && blob.uploader_user_id == uploader_user_id
        && blob.uploader_device_id == uploader_device_id
}

/// What `mark_protected_blob_deleted` does with a row in this state:
/// `Ok(true)` move it, `Ok(false)` nothing to do (already deleted)
pub(super) fn single_delete_verdict(blob: &ProtectedChannelBlob) -> Result<bool> {
    match blob.state {
        ProtectedBlobState::Deleted => Ok(false),
        _ if blob.held => Err(create_error!(ProtectedBlobInvalid)),
        ProtectedBlobState::Reserved | ProtectedBlobState::Uploaded => Ok(true),
        ProtectedBlobState::Attached => Err(create_error!(ProtectedBlobInvalid)),
    }
}

/// Bytes a release takes out of one pool's counters
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Release {
    pub used: i64,
    pub reserved: i64,
}

/// What releasing `rows` (all live; pool, state and size of each) takes out
/// of each pool's counters
pub(super) fn releases<'a>(
    rows: impl IntoIterator<Item = (PoolKey, &'a ProtectedBlobState, i64)>,
) -> BTreeMap<PoolKey, Release> {
    let mut by_pool: BTreeMap<PoolKey, Release> = BTreeMap::new();
    for (pool, state, size) in rows {
        let entry = by_pool.entry(pool).or_default();
        match state {
            ProtectedBlobState::Reserved => entry.reserved = entry.reserved.saturating_add(size),
            ProtectedBlobState::Uploaded | ProtectedBlobState::Attached => {
                entry.used = entry.used.saturating_add(size)
            }
            ProtectedBlobState::Deleted => {}
        }
    }
    by_pool
}

/// The true counters of one channel from its rows
pub(super) fn live_totals<'a>(
    rows: impl IntoIterator<Item = &'a ProtectedChannelBlob>,
) -> Release {
    let mut totals = Release::default();
    for row in rows {
        match row.state {
            ProtectedBlobState::Reserved => totals.reserved = totals.reserved.saturating_add(row.size),
            ProtectedBlobState::Uploaded | ProtectedBlobState::Attached => {
                totals.used = totals.used.saturating_add(row.size)
            }
            ProtectedBlobState::Deleted => {}
        }
    }
    totals
}

/// Test-only pause between a recount's read and its compare-and-set, so a
/// test can land a reservation in that window (`tests::with_recount_hook`)
pub(super) async fn recount_window() {
    #[cfg(test)]
    if let Some(hook) = super::tests::recount_hook() {
        hook().await;
    }
}
