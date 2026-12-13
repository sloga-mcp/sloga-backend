//! Reference driver for protected-channel files. Every write holds
//! `protected_channel_blobs` then `protected_channel_storage` for its whole
//! duration (the lock order in `models/protected_blobs/mod.rs`). The
//! egress counters take `protected_channel_egress` alone. A chunked
//! release also takes `protected_upload_releases`, last.

use std::collections::{HashMap, HashSet};

use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::{
    AbstractChannels, AbstractMessages, AbstractProtectedChannels, AbstractServerLegalHolds,
    Channel, ChannelEntitlement, Message, ProtectedBlobDeletedReason, ProtectedBlobState,
    ProtectedChannelBlob, ProtectedChannelEgress, ProtectedChannelStorage, ProtectedUploadRelease,
    ReferenceDb, ServerLegalHold,
};

use super::{
    check_egress, check_quota, check_reservable, check_share_pct, claim_ids, egress_fits,
    egress_fits_after, extends_past_now, is_chunked_reservation, is_claimable, is_corrupt,
    is_extendable_at, is_idle_at, live_totals, log_recount_healed, recount_window, release_charges,
    release_expires_at, releases, self_abort_charge, single_delete_verdict, timestamp_millis,
    uploader_list, AbstractProtectedChannelBlobs, ProtectedRecount, Release, UploaderSum,
    RECOUNT_ATTEMPTS,
};

/// Release the live chunked reservations matching `select` (on top of
/// `is_chunked_reservation`) to `Deleted { reason }`, release their bytes
/// and charge them to each uploader's counter for `day`. Returns how many
/// moved. The caller holds the blob, storage and release locks.
fn release_chunked_locked(
    blobs: &mut HashMap<String, ProtectedChannelBlob>,
    storage: &mut HashMap<String, ProtectedChannelStorage>,
    counters: &mut HashMap<String, ProtectedUploadRelease>,
    select: impl Fn(&ProtectedChannelBlob) -> bool,
    reason: &ProtectedBlobDeletedReason,
    day: i32,
    expires_at: Timestamp,
) -> u64 {
    let moving: Vec<ProtectedChannelBlob> = blobs
        .values()
        .filter(|blob| is_chunked_reservation(blob) && select(blob))
        .cloned()
        .collect();
    if moving.is_empty() {
        return 0;
    }

    let ids: HashSet<&str> = moving.iter().map(|row| row.id.as_str()).collect();
    let moved = mark_deleted_locked(
        blobs,
        storage,
        |blob| ids.contains(blob.id.as_str()),
        &[ProtectedBlobState::Reserved],
        reason,
    );

    let charges = release_charges(moving.iter().map(|row| {
        (
            row.channel_id.as_str(),
            row.uploader_user_id.as_str(),
            row.size,
        )
    }));
    for ((channel_id, user_id), bytes) in charges {
        let id = ProtectedUploadRelease::key(&channel_id, &user_id, day);
        let counter = counters
            .entry(id.clone())
            .or_insert_with(|| ProtectedUploadRelease {
                id,
                channel_id,
                user_id,
                day,
                bytes: 0,
                self_aborts: 0,
                expires_at,
            });
        counter.bytes = counter.bytes.saturating_add(bytes);
    }
    moved
}

/// Move bytes in a channel's counters and bump its version; a missing
/// document is created (the recount heals whatever the deltas left)
fn adjust_storage(
    storage: &mut HashMap<String, ProtectedChannelStorage>,
    channel_id: &str,
    used: i64,
    reserved: i64,
) {
    let row = storage
        .entry(channel_id.to_string())
        .or_insert_with(|| ProtectedChannelStorage::empty(channel_id));
    row.used = row.used.saturating_add(used);
    row.reserved = row.reserved.saturating_add(reserved);
    row.version += 1;
}

/// Add `bytes` to the locked counter `id` if it then stays `<= budget`;
/// `false` with nothing changed otherwise. The row is created on first use.
fn add_egress_locked(
    egress: &mut HashMap<String, ProtectedChannelEgress>,
    id: String,
    channel_id: &str,
    day: i32,
    bytes: i64,
    budget: i64,
    expires_at: Timestamp,
) -> bool {
    let so_far = egress.get(&id).map_or(0, |row| row.bytes);
    let total = match so_far.checked_add(bytes) {
        Some(total) if total <= budget => total,
        _ => return false,
    };

    egress
        .entry(id.clone())
        .or_insert_with(|| ProtectedChannelEgress {
            id,
            channel_id: channel_id.to_string(),
            day,
            bytes: 0,
            expires_at,
        })
        .bytes = total;
    true
}

/// The claim CAS on locked rows (also the shape a send's `insert_message`
/// needs under its locks): every id is checked before any row changes
pub(crate) fn claim_locked(
    blobs: &mut HashMap<String, ProtectedChannelBlob>,
    channel_id: &str,
    uploader_user_id: &str,
    uploader_device_id: &str,
    message_id: &str,
    ids: &[String],
) -> Result<()> {
    let ids = claim_ids(ids)?;
    for id in &ids {
        match blobs.get(id) {
            Some(blob) if is_claimable(blob, channel_id, uploader_user_id, uploader_device_id) => {}
            _ => return Err(create_error!(ProtectedBlobInvalid)),
        }
    }

    let now = Timestamp::now_utc();
    for id in &ids {
        if let Some(blob) = blobs.get_mut(id) {
            blob.state = ProtectedBlobState::Attached;
            blob.message_id = Some(message_id.to_string());
            blob.updated_at = now;
        }
    }
    Ok(())
}

/// Mark the live, unheld rows matching `select` whose state is in `from`
/// `Deleted { reason }` and release their bytes. Returns how many moved.
/// Crate-visible so a message delete can run it under its own hold of
/// `protected_channel_blobs` then `protected_channel_storage`.
pub(crate) fn mark_deleted_locked(
    blobs: &mut HashMap<String, ProtectedChannelBlob>,
    storage: &mut HashMap<String, ProtectedChannelStorage>,
    select: impl Fn(&ProtectedChannelBlob) -> bool,
    from: &[ProtectedBlobState],
    reason: &ProtectedBlobDeletedReason,
) -> u64 {
    let moving: Vec<ProtectedChannelBlob> = blobs
        .values()
        .filter(|blob| {
            !blob.held && blob.state.is_live() && from.contains(&blob.state) && select(blob)
        })
        .cloned()
        .collect();

    let now = Timestamp::now_utc();
    for row in &moving {
        if let Some(blob) = blobs.get_mut(&row.id) {
            blob.state = ProtectedBlobState::Deleted;
            blob.deleted_reason = Some(reason.clone());
            blob.updated_at = now;
        }
    }
    let released = releases(
        moving
            .iter()
            .map(|row| (row.channel_id.as_str(), &row.state, row.size)),
    );
    for (channel_id, release) in released {
        adjust_storage(
            storage,
            &channel_id,
            release.used.saturating_neg(),
            release.reserved.saturating_neg(),
        );
    }
    moving.len() as u64
}

const LIVE: [ProtectedBlobState; 3] = [
    ProtectedBlobState::Reserved,
    ProtectedBlobState::Uploaded,
    ProtectedBlobState::Attached,
];

/// Whether a listing of rows in `states` may list `blob`
fn is_listable(blob: &ProtectedChannelBlob, states: &[ProtectedBlobState]) -> bool {
    !blob.held && states.contains(&blob.state)
}

/// Whether `blob` last changed before `older_than`
fn is_before(blob: &ProtectedChannelBlob, older_than: &Timestamp) -> bool {
    timestamp_millis(&blob.updated_at) < timestamp_millis(older_than)
}

/// The place of a row in the `(updated_at, _id)` listings
fn update_order(blob: &ProtectedChannelBlob) -> (i64, String) {
    (timestamp_millis(&blob.updated_at), blob.id.clone())
}

/// Whether `blob` comes strictly after the cursor in that order
fn is_after(blob: &ProtectedChannelBlob, after: Option<&(Timestamp, String)>) -> bool {
    after.is_none_or(|(at, id)| update_order(blob) > (timestamp_millis(at), id.clone()))
}

/// Up to `limit` rows matching `select`, sorted by `key`
fn page<K: Ord>(
    blobs: &HashMap<String, ProtectedChannelBlob>,
    select: impl Fn(&ProtectedChannelBlob) -> bool,
    key: impl Fn(&ProtectedChannelBlob) -> K,
    limit: i64,
) -> Vec<ProtectedChannelBlob> {
    if limit <= 0 {
        return Vec::new();
    }
    let mut rows: Vec<ProtectedChannelBlob> =
        blobs.values().filter(|blob| select(blob)).cloned().collect();
    rows.sort_by_key(|blob| key(blob));
    rows.truncate(limit as usize);
    rows
}

#[async_trait]
impl AbstractProtectedChannelBlobs for ReferenceDb {
    async fn insert_protected_blob_reserved(
        &self,
        blob: &ProtectedChannelBlob,
        allowance: i64,
        max_share_pct: u8,
    ) -> Result<()> {
        check_reservable(blob)?;
        check_share_pct(max_share_pct)?;

        let mut blobs = self.protected_channel_blobs.lock().await;
        let mut storage = self.protected_channel_storage.lock().await;
        if blobs.contains_key(&blob.id) {
            return Err(create_error!(InvalidOperation));
        }

        let mut counters = storage
            .get(&blob.channel_id)
            .cloned()
            .unwrap_or_else(|| ProtectedChannelStorage::empty(&blob.channel_id));
        // A negative counter is corrupt: decide on the rows instead
        let healed = is_corrupt(&counters);
        if healed {
            log::warn!(
                "PROTECTED_STORAGE_NEGATIVE_COUNTER channel={} used={} reserved={}",
                blob.channel_id,
                counters.used,
                counters.reserved
            );
            let totals =
                live_totals(blobs.values().filter(|row| row.channel_id == blob.channel_id));
            counters.used = totals.used;
            counters.reserved = totals.reserved;
        }
        let live = blobs
            .values()
            .filter(|row| {
                row.channel_id == blob.channel_id
                    && row.uploader_user_id == blob.uploader_user_id
                    && row.state.is_live()
            })
            .fold(0_i64, |sum, row| sum.saturating_add(row.size));
        check_quota(&counters, live, blob.size, allowance, max_share_pct)?;

        if healed {
            if let Some(row) = storage.get_mut(&blob.channel_id) {
                row.used = counters.used;
                row.reserved = counters.reserved;
            }
        }
        adjust_storage(&mut storage, &blob.channel_id, 0, blob.size);
        blobs.insert(blob.id.clone(), blob.clone());
        Ok(())
    }

    async fn mark_protected_blob_uploaded(&self, id: &str) -> Result<()> {
        let mut blobs = self.protected_channel_blobs.lock().await;
        let mut storage = self.protected_channel_storage.lock().await;
        let blob = blobs.get_mut(id).ok_or_else(|| create_error!(NotFound))?;
        match blob.state {
            ProtectedBlobState::Uploaded => return Ok(()),
            ProtectedBlobState::Reserved => {}
            _ => return Err(create_error!(NotFound)),
        }

        blob.state = ProtectedBlobState::Uploaded;
        blob.updated_at = Timestamp::now_utc();
        let (channel_id, size) = (blob.channel_id.clone(), blob.size);
        adjust_storage(&mut storage, &channel_id, size, size.saturating_neg());
        Ok(())
    }

    async fn fetch_protected_blob(
        &self,
        channel_id: &str,
        id: &str,
    ) -> Result<ProtectedChannelBlob> {
        let blobs = self.protected_channel_blobs.lock().await;
        blobs
            .get(id)
            .filter(|blob| blob.channel_id == channel_id)
            .cloned()
            .ok_or_else(|| create_error!(NotFound))
    }

    async fn claim_protected_blobs(
        &self,
        channel_id: &str,
        uploader_user_id: &str,
        uploader_device_id: &str,
        message_id: &str,
        ids: &[String],
    ) -> Result<()> {
        let mut blobs = self.protected_channel_blobs.lock().await;
        claim_locked(
            &mut blobs,
            channel_id,
            uploader_user_id,
            uploader_device_id,
            message_id,
            ids,
        )
    }

    async fn mark_protected_blobs_deleted_for_messages(
        &self,
        message_ids: &[String],
        reason: ProtectedBlobDeletedReason,
    ) -> Result<u64> {
        if message_ids.is_empty() {
            return Ok(0);
        }

        let message_ids: HashSet<&str> = message_ids.iter().map(String::as_str).collect();
        let mut blobs = self.protected_channel_blobs.lock().await;
        let mut storage = self.protected_channel_storage.lock().await;
        let moved = mark_deleted_locked(
            &mut blobs,
            &mut storage,
            |blob| {
                blob.message_id
                    .as_deref()
                    .is_some_and(|message_id| message_ids.contains(message_id))
            },
            &LIVE,
            &reason,
        );
        Ok(moved)
    }

    async fn mark_protected_blobs_deleted_for_channel(
        &self,
        channel_id: &str,
        reason: ProtectedBlobDeletedReason,
    ) -> Result<u64> {
        let mut blobs = self.protected_channel_blobs.lock().await;
        let mut storage = self.protected_channel_storage.lock().await;
        let moved = mark_deleted_locked(
            &mut blobs,
            &mut storage,
            |blob| blob.channel_id == channel_id,
            &LIVE,
            &reason,
        );
        Ok(moved)
    }

    async fn mark_protected_blob_deleted(
        &self,
        id: &str,
        reason: ProtectedBlobDeletedReason,
    ) -> Result<()> {
        let mut blobs = self.protected_channel_blobs.lock().await;
        let mut storage = self.protected_channel_storage.lock().await;
        let blob = blobs.get(id).ok_or_else(|| create_error!(NotFound))?;
        if !single_delete_verdict(blob)? {
            return Ok(());
        }
        mark_deleted_locked(
            &mut blobs,
            &mut storage,
            |blob| blob.id == id,
            &[ProtectedBlobState::Reserved, ProtectedBlobState::Uploaded],
            &reason,
        );
        Ok(())
    }

    async fn fetch_protected_blobs_to_sweep(
        &self,
        after: Option<(Timestamp, String)>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        let blobs = self.protected_channel_blobs.lock().await;
        Ok(page(
            &blobs,
            |blob| {
                is_listable(blob, &[ProtectedBlobState::Deleted]) && is_after(blob, after.as_ref())
            },
            update_order,
            limit,
        ))
    }

    async fn delete_protected_blob_row(&self, id: &str) -> Result<()> {
        let mut blobs = self.protected_channel_blobs.lock().await;
        if blobs
            .get(id)
            .is_some_and(|blob| blob.state == ProtectedBlobState::Deleted && !blob.held)
        {
            blobs.remove(id);
        }
        Ok(())
    }

    async fn fetch_stale_protected_blobs(
        &self,
        older_than: Timestamp,
        after: Option<(Timestamp, String)>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        let blobs = self.protected_channel_blobs.lock().await;
        Ok(page(
            &blobs,
            |blob| {
                is_listable(
                    blob,
                    &[ProtectedBlobState::Reserved, ProtectedBlobState::Uploaded],
                ) && !(blob.chunked && blob.state == ProtectedBlobState::Reserved)
                    && is_before(blob, &older_than)
                    && is_after(blob, after.as_ref())
            },
            update_order,
            limit,
        ))
    }

    async fn fetch_attached_protected_blobs_page(
        &self,
        after_id: Option<String>,
        older_than: Timestamp,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        let blobs = self.protected_channel_blobs.lock().await;
        Ok(page(
            &blobs,
            |blob| {
                is_listable(blob, &[ProtectedBlobState::Attached])
                    && is_before(blob, &older_than)
                    && after_id.as_ref().is_none_or(|after| blob.id > *after)
            },
            |blob| blob.id.clone(),
            limit,
        ))
    }

    async fn recount_protected_storage(&self, channel_id: &str) -> Result<ProtectedRecount> {
        // Read, then compare-and-set under a second hold of the locks, like
        // the Mongo driver: a reserve that lands in between bumps the
        // version and this attempt is retried
        for _ in 0..RECOUNT_ATTEMPTS {
            let (seen_version, totals) = {
                let blobs = self.protected_channel_blobs.lock().await;
                let storage = self.protected_channel_storage.lock().await;
                (
                    storage.get(channel_id).map(|row| row.version),
                    live_totals(blobs.values().filter(|blob| blob.channel_id == channel_id)),
                )
            };

            recount_window().await;

            let _blobs = self.protected_channel_blobs.lock().await;
            let mut storage = self.protected_channel_storage.lock().await;
            match (storage.get_mut(channel_id), seen_version) {
                (None, None) => {
                    if totals == Release::default() {
                        return Ok(ProtectedRecount::Unchanged);
                    }
                    storage.insert(
                        channel_id.to_string(),
                        ProtectedChannelStorage {
                            used: totals.used,
                            reserved: totals.reserved,
                            version: 1,
                            ..ProtectedChannelStorage::empty(channel_id)
                        },
                    );
                    log_recount_healed(channel_id, None, totals);
                    return Ok(ProtectedRecount::Healed);
                }
                (Some(row), Some(version)) if row.version == version => {
                    if row.used == totals.used && row.reserved == totals.reserved {
                        return Ok(ProtectedRecount::Unchanged);
                    }
                    let before = (row.used, row.reserved);
                    row.used = totals.used;
                    row.reserved = totals.reserved;
                    row.version += 1;
                    log_recount_healed(channel_id, Some(before), totals);
                    return Ok(ProtectedRecount::Healed);
                }
                _ => continue,
            }
        }
        log::warn!("PROTECTED_STORAGE_RECOUNT_GAVE_UP channel={channel_id}");
        Ok(ProtectedRecount::GaveUp)
    }

    async fn fetch_protected_storage_channels_page(
        &self,
        after_id: Option<String>,
        limit: i64,
    ) -> Result<Vec<String>> {
        if limit <= 0 {
            return Ok(Vec::new());
        }
        let storage = self.protected_channel_storage.lock().await;
        let mut ids: Vec<String> = storage
            .keys()
            .filter(|id| after_id.as_ref().is_none_or(|after| *id > after))
            .cloned()
            .collect();
        ids.sort();
        ids.truncate(limit as usize);
        Ok(ids)
    }

    async fn fetch_protected_storage(&self, channel_id: &str) -> Result<ProtectedChannelStorage> {
        let storage = self.protected_channel_storage.lock().await;
        Ok(storage
            .get(channel_id)
            .cloned()
            .unwrap_or_else(|| ProtectedChannelStorage::empty(channel_id)))
    }

    async fn fetch_protected_storage_by_uploader(
        &self,
        channel_id: &str,
        limit: i64,
    ) -> Result<(Vec<(String, i64)>, u64)> {
        if limit <= 0 {
            return Ok((Vec::new(), 0));
        }
        let blobs = self.protected_channel_blobs.lock().await;
        let mut sums: HashMap<&str, UploaderSum> = HashMap::new();
        for blob in blobs.values() {
            let here = blob.channel_id == channel_id;
            let sent = blob.state == ProtectedBlobState::Attached;
            if here && sent {
                let sum = sums
                    .entry(blob.uploader_user_id.as_str())
                    .or_insert_with(|| UploaderSum {
                        user_id: Some(blob.uploader_user_id.clone()),
                        total: 0,
                        counted: 0,
                        skipped: 0,
                    });
                let countable = blob.size >= 0;
                if countable {
                    sum.total = sum.total.saturating_add(blob.size);
                    sum.counted += 1;
                } else {
                    sum.skipped += 1;
                }
            }
        }
        Ok(uploader_list(sums.into_values().collect(), limit))
    }

    async fn add_protected_channel_egress(
        &self,
        channel_id: &str,
        day: i32,
        bytes: i64,
        budget: i64,
        expires_at: Timestamp,
    ) -> Result<bool> {
        check_egress(day, bytes)?;
        let id = ProtectedChannelEgress::key(channel_id, day);
        let mut egress = self.protected_channel_egress.lock().await;
        Ok(add_egress_locked(
            &mut egress,
            id,
            channel_id,
            day,
            bytes,
            budget,
            expires_at,
        ))
    }

    async fn add_protected_channel_egress_for_user(
        &self,
        channel_id: &str,
        user_id: &str,
        day: i32,
        bytes: i64,
        user_budget: i64,
        channel_budget: i64,
        expires_at: Timestamp,
    ) -> Result<bool> {
        check_egress(day, bytes)?;
        // Never fits: refuse before either counter is written
        if !egress_fits(user_budget, bytes) || !egress_fits(channel_budget, bytes) {
            return Ok(false);
        }

        // Both counters under the one lock, the user's first. A channel
        // refusal keeps the user's charge, as the Mongo driver does.
        let mut egress = self.protected_channel_egress.lock().await;
        let charged = add_egress_locked(
            &mut egress,
            ProtectedChannelEgress::user_key(channel_id, user_id, day),
            channel_id,
            day,
            bytes,
            user_budget,
            expires_at,
        );
        if !charged {
            return Ok(false);
        }
        Ok(add_egress_locked(
            &mut egress,
            ProtectedChannelEgress::key(channel_id, day),
            channel_id,
            day,
            bytes,
            channel_budget,
            expires_at,
        ))
    }

    async fn protected_channel_egress_fits_for_user(
        &self,
        channel_id: &str,
        user_id: &str,
        day: i32,
        bytes: i64,
        user_budget: i64,
        channel_budget: i64,
    ) -> Result<bool> {
        check_egress(day, bytes)?;
        if !egress_fits(user_budget, bytes) || !egress_fits(channel_budget, bytes) {
            return Ok(false);
        }

        let egress = self.protected_channel_egress.lock().await;
        let held = |id: String| egress.get(&id).map_or(0, |row| row.bytes);
        let user = held(ProtectedChannelEgress::user_key(channel_id, user_id, day));
        let channel = held(ProtectedChannelEgress::key(channel_id, day));
        Ok(egress_fits_after(user, bytes, user_budget)
            && egress_fits_after(channel, bytes, channel_budget))
    }

    // One process and one copy of every map: the plain reads are what the
    // Mongo driver pins to the primary

    async fn fetch_protected_blob_majority(
        &self,
        channel_id: &str,
        id: &str,
    ) -> Result<ProtectedChannelBlob> {
        self.fetch_protected_blob(channel_id, id).await
    }

    async fn fetch_message_majority(&self, id: &str) -> Result<Message> {
        self.fetch_message(id).await
    }

    async fn fetch_channel_majority(&self, id: &str) -> Result<Channel> {
        self.fetch_channel(id).await
    }

    async fn fetch_channel_entitlement_majority(
        &self,
        channel_id: &str,
    ) -> Result<Option<ChannelEntitlement>> {
        self.fetch_channel_entitlement(channel_id).await
    }

    async fn fetch_server_legal_hold_majority(
        &self,
        server_id: &str,
    ) -> Result<Option<ServerLegalHold>> {
        self.fetch_server_legal_hold(server_id).await
    }

    async fn extend_protected_blob_reservation(
        &self,
        id: &str,
        now: Timestamp,
        until: Timestamp,
    ) -> Result<bool> {
        if !extends_past_now(&now, &until) {
            return Ok(false);
        }
        // Every chunked release holds this lock for its whole run, so the
        // check and the write cannot straddle one
        let mut blobs = self.protected_channel_blobs.lock().await;
        match blobs.get_mut(id) {
            Some(blob) if is_extendable_at(blob, &now) => {
                blob.reserved_until = Some(until);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn mark_idle_protected_reservation(
        &self,
        id: &str,
        now: Timestamp,
        day: i32,
    ) -> Result<bool> {
        let expires_at = release_expires_at(day)?;
        let mut blobs = self.protected_channel_blobs.lock().await;
        let mut storage = self.protected_channel_storage.lock().await;
        let mut counters = self.protected_upload_releases.lock().await;
        let moved = release_chunked_locked(
            &mut blobs,
            &mut storage,
            &mut counters,
            |blob| blob.id == id && is_idle_at(blob, &now),
            &ProtectedBlobDeletedReason::Orphan,
            day,
            expires_at,
        );
        Ok(moved == 1)
    }

    async fn release_chunked_protected_reservation(
        &self,
        id: &str,
        reason: ProtectedBlobDeletedReason,
        day: i32,
    ) -> Result<bool> {
        let expires_at = release_expires_at(day)?;
        let mut blobs = self.protected_channel_blobs.lock().await;
        let mut storage = self.protected_channel_storage.lock().await;
        let mut counters = self.protected_upload_releases.lock().await;
        let moved = release_chunked_locked(
            &mut blobs,
            &mut storage,
            &mut counters,
            |blob| blob.id == id,
            &reason,
            day,
            expires_at,
        );
        Ok(moved == 1)
    }

    async fn self_abort_chunked_protected_reservation(
        &self,
        id: &str,
        day: i32,
        free_aborts: i64,
    ) -> Result<bool> {
        let expires_at = release_expires_at(day)?;
        let mut blobs = self.protected_channel_blobs.lock().await;
        let mut storage = self.protected_channel_storage.lock().await;
        let mut counters = self.protected_upload_releases.lock().await;
        let row = match blobs.get(id) {
            Some(blob) if is_chunked_reservation(blob) => blob.clone(),
            _ => return Ok(false),
        };
        mark_deleted_locked(
            &mut blobs,
            &mut storage,
            |blob| blob.id == id,
            &[ProtectedBlobState::Reserved],
            &ProtectedBlobDeletedReason::Aborted,
        );

        let key = ProtectedUploadRelease::key(&row.channel_id, &row.uploader_user_id, day);
        let counter = counters
            .entry(key.clone())
            .or_insert_with(|| ProtectedUploadRelease {
                id: key,
                channel_id: row.channel_id.clone(),
                user_id: row.uploader_user_id.clone(),
                day,
                bytes: 0,
                self_aborts: 0,
                expires_at,
            });
        // Charged on the count before this abort
        let charge = self_abort_charge(counter.self_aborts, free_aborts, row.size);
        counter.bytes = counter.bytes.saturating_add(charge);
        counter.self_aborts = counter.self_aborts.saturating_add(1);
        Ok(true)
    }

    async fn release_chunked_protected_reservations_for_channel(
        &self,
        channel_id: &str,
        day: i32,
    ) -> Result<u64> {
        let expires_at = release_expires_at(day)?;
        let mut blobs = self.protected_channel_blobs.lock().await;
        let mut storage = self.protected_channel_storage.lock().await;
        let mut counters = self.protected_upload_releases.lock().await;
        Ok(release_chunked_locked(
            &mut blobs,
            &mut storage,
            &mut counters,
            |blob| blob.channel_id == channel_id,
            &ProtectedBlobDeletedReason::Aborted,
            day,
            expires_at,
        ))
    }

    async fn fetch_idle_chunked_reservations(
        &self,
        now: Timestamp,
        after: Option<(Timestamp, String)>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        // The order and the cursor at stored precision, as on Mongo
        let order = |blob: &ProtectedChannelBlob| {
            (
                blob.reserved_until.as_ref().map_or(0, timestamp_millis),
                blob.id.clone(),
            )
        };
        let after = after.map(|(at, id)| (timestamp_millis(&at), id));
        let blobs = self.protected_channel_blobs.lock().await;
        Ok(page(
            &blobs,
            |blob| {
                is_idle_at(blob, &now) && after.as_ref().is_none_or(|after| order(blob) > *after)
            },
            order,
            limit,
        ))
    }

    async fn fetch_chunked_reservations_page(
        &self,
        after_id: Option<String>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        let blobs = self.protected_channel_blobs.lock().await;
        Ok(page(
            &blobs,
            |blob| {
                is_chunked_reservation(blob)
                    && after_id.as_ref().is_none_or(|after| blob.id > *after)
            },
            |blob| blob.id.clone(),
            limit,
        ))
    }

    async fn fetch_protected_upload_released_bytes(
        &self,
        channel_id: &str,
        user_id: &str,
        day: i32,
    ) -> Result<i64> {
        release_expires_at(day)?;
        let counters = self.protected_upload_releases.lock().await;
        Ok(counters
            .get(&ProtectedUploadRelease::key(channel_id, user_id, day))
            .map_or(0, |counter| counter.bytes))
    }

    async fn fetch_protected_upload_self_aborts(
        &self,
        channel_id: &str,
        user_id: &str,
        day: i32,
    ) -> Result<i64> {
        release_expires_at(day)?;
        let counters = self.protected_upload_releases.lock().await;
        Ok(counters
            .get(&ProtectedUploadRelease::key(channel_id, user_id, day))
            .map_or(0, |counter| counter.self_aborts))
    }
}
