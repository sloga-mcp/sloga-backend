use std::collections::{BTreeMap, BTreeSet};

use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::{
    ProtectedBlobDeletedReason, ProtectedBlobState, ProtectedChannelBlob, ProtectedChannelStorage,
};

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

/// How many times a recount tries its version compare-and-set before it
/// gives up until the next tick
pub(super) const RECOUNT_ATTEMPTS: u32 = 3;

/// Protected-channel files (S3 plan 2.2, 2.5).
///
/// Every method that writes a blob row and the storage counters does so in
/// ONE Mongo transaction, or in the Reference driver while holding
/// `protected_channel_blobs` then `protected_channel_storage`. Every
/// reserve and release bumps the storage `version`, so a recount that read
/// an older version never overwrites it.
///
/// Rows with `held` set (legal hold, S9) are never moved, swept or listed
/// for the reconciler.
#[async_trait]
pub trait AbstractProtectedChannelBlobs: Sync + Send {
    /// Reserve quota for `blob` and insert it as `Reserved`, atomically:
    /// the channel's `used + reserved + size <= allowance` and the
    /// uploader's live bytes (`Reserved | Uploaded | Attached`) plus `size`
    /// `<= max_share`, then `reserved += size, version += 1`. Either refusal
    /// is `ProtectedStorageFull { used: used + reserved, allowance }` and
    /// nothing is written. A row that is not a fresh reservation (state,
    /// message, held, non-positive size, a path other than
    /// `object_path(channel_id, id)`) is `InvalidOperation`.
    async fn insert_protected_blob_reserved(
        &self,
        blob: &ProtectedChannelBlob,
        allowance: i64,
        max_share: i64,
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

    /// Mark the live, unheld blobs of `message_id` `Deleted { reason }` and
    /// release their bytes. Idempotent.
    async fn mark_protected_blobs_deleted_for_message(
        &self,
        message_id: &str,
        reason: ProtectedBlobDeletedReason,
    ) -> Result<()>;

    /// Mark the live, unheld blobs of `channel_id` `Deleted { reason }` and
    /// release their bytes. Idempotent.
    async fn mark_protected_blobs_deleted_for_channel(
        &self,
        channel_id: &str,
        reason: ProtectedBlobDeletedReason,
    ) -> Result<()>;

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

    /// Up to `limit` unheld `Deleted` rows, oldest `updated_at` first
    async fn fetch_protected_blobs_to_sweep(&self, limit: i64)
        -> Result<Vec<ProtectedChannelBlob>>;

    /// Delete the row `id` once its object is gone. Only an unheld
    /// `Deleted` row is removed; anything else (or nothing) is a no-op.
    async fn delete_protected_blob_row(&self, id: &str) -> Result<()>;

    /// Up to `limit` unheld `Reserved | Uploaded` rows last changed before
    /// `older_than`, oldest first
    async fn fetch_stale_protected_blobs(
        &self,
        older_than: Timestamp,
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
    /// `RECOUNT_ATTEMPTS` times, then gives up quietly (`Ok`) until the
    /// next tick.
    async fn recount_protected_storage(&self, channel_id: &str) -> Result<()>;

    /// The storage counters of `channel_id`; a missing document is zeros
    async fn fetch_protected_storage(&self, channel_id: &str) -> Result<ProtectedChannelStorage>;
}

/// Refuse a row that is not a fresh reservation
pub(super) fn check_reservable(blob: &ProtectedChannelBlob) -> Result<()> {
    if blob.state != ProtectedBlobState::Reserved
        || blob.message_id.is_some()
        || blob.deleted_reason.is_some()
        || blob.held
        || blob.size <= 0
        || blob.path != ProtectedChannelBlob::object_path(&blob.channel_id, &blob.id)
    {
        return Err(create_error!(InvalidOperation));
    }
    Ok(())
}

/// The allowance and share checks of a reservation
pub(super) fn check_quota(
    storage: &ProtectedChannelStorage,
    uploader_live: i64,
    size: i64,
    allowance: i64,
    max_share: i64,
) -> Result<()> {
    let committed = storage.used.saturating_add(storage.reserved);
    if committed.saturating_add(size) > allowance || uploader_live.saturating_add(size) > max_share
    {
        return Err(create_error!(ProtectedStorageFull {
            used: committed,
            allowance
        }));
    }
    Ok(())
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

/// Bytes a release takes out of one channel's counters
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Release {
    pub used: i64,
    pub reserved: i64,
}

/// What releasing `rows` (all live) takes out of each channel's counters
pub(super) fn releases<'a>(
    rows: impl IntoIterator<Item = &'a ProtectedChannelBlob>,
) -> BTreeMap<String, Release> {
    let mut by_channel: BTreeMap<String, Release> = BTreeMap::new();
    for row in rows {
        let entry = by_channel.entry(row.channel_id.clone()).or_default();
        match row.state {
            ProtectedBlobState::Reserved => entry.reserved = entry.reserved.saturating_add(row.size),
            ProtectedBlobState::Uploaded | ProtectedBlobState::Attached => {
                entry.used = entry.used.saturating_add(row.size)
            }
            ProtectedBlobState::Deleted => {}
        }
    }
    by_channel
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
