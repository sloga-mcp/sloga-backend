use std::collections::HashSet;

use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::{
    E2EEBackup, E2EEBlob, E2EEEnvelope, E2EEIdentity, E2EEMailbox, E2EEOneTimeKey,
    E2EERemovedDevice, E2eeDayCounter, E2eeDayScope, E2eeServedCharge,
};

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

/// Refuse a counter day that is not a `yyyymmdd`, and return when its
/// counter expires: the end of that UTC day plus two days
fn day_counter_expires_at(day: i32) -> Result<Timestamp> {
    let (year, month, day_of_month) = (
        i64::from(day / 10_000),
        i64::from((day / 100) % 100),
        i64::from(day % 100),
    );
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day_of_month)
    {
        return Err(create_error!(InvalidOperation));
    }

    // Days since 1970-01-01 of a proleptic Gregorian date
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let era = shifted_year.div_euclid(400);
    let year_of_era = shifted_year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day_of_month - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;

    Timestamp::UNIX_EPOCH
        .checked_add(iso8601_timestamp::Duration::seconds((days + 3) * 86_400))
        .ok_or_else(|| create_error!(InvalidOperation))
}

/// The id of a day counter. The fleet and direct counters have no user and
/// every other scope names one; anything else is refused.
fn day_counter_id(scope: &E2eeDayScope, user_id: Option<&str>, day: i32) -> Result<String> {
    match (scope, user_id) {
        (E2eeDayScope::Fleet, None) => {}
        (E2eeDayScope::Direct, None) => {}
        (E2eeDayScope::Fleet, Some(_)) | (_, None) => return Err(create_error!(InvalidOperation)),
        (E2eeDayScope::Direct, Some(_)) => return Err(create_error!(InvalidOperation)),
        (_, Some(user_id)) if user_id.is_empty() => return Err(create_error!(InvalidOperation)),
        _ => {}
    }

    Ok(E2eeDayCounter::key(scope, user_id, day))
}

/// The id of the counter a day alert is claimed on. Only the fleet and
/// direct counters carry alerts; any other scope, and a day that is not a
/// `yyyymmdd`, is refused.
fn day_alert_counter_id(scope: &E2eeDayScope, day: i32) -> Result<String> {
    match scope {
        E2eeDayScope::Fleet | E2eeDayScope::Direct => {}
        E2eeDayScope::Sender | E2eeDayScope::Recipient | E2eeDayScope::SelfAbort => {
            return Err(create_error!(InvalidOperation))
        }
    }
    day_counter_expires_at(day)?;

    Ok(E2eeDayCounter::key(scope, None, day))
}

/// A stored counter that cannot be trusted. Logged with its scope and day;
/// the id embeds a user id, so it stays in this log line and is never sent
/// to error reporting.
fn malformed_day_counter(scope: &E2eeDayScope, day: i32, id: &str) -> revolt_result::Error {
    error!("E2EE_COUNTER_MALFORMED scope={scope:?} day={day} id={id}");
    create_error!(InternalError)
}

#[async_trait]
pub trait AbstractE2EE: Sync + Send {
    /// Fetch a device identity
    async fn fetch_e2ee_identity(&self, user_id: &str, device_id: &str) -> Result<E2EEIdentity>;

    /// Fetch all device identities for a user
    async fn fetch_e2ee_identities(&self, user_id: &str) -> Result<Vec<E2EEIdentity>>;

    /// The ids of a user's devices, and the row ids
    /// (`{user_id}:{device_id}`) of those that are stored but can't be
    /// decoded, which `fetch_e2ee_identities` may leave out. One read.
    async fn fetch_e2ee_devices_told_apart(
        &self,
        user_id: &str,
    ) -> Result<(HashSet<String>, Vec<String>)>;

    /// The subset of `user_ids` that has at least one device identity.
    /// One query; an empty slice gives an empty set.
    async fn fetch_e2ee_user_ids_with_identity(
        &self,
        user_ids: &[String],
    ) -> Result<HashSet<String>>;

    /// Insert a new device identity
    ///
    /// Must fail with a database error if a row for (user_id, device_id)
    /// already exists — uniqueness is index-enforced, not code-path-enforced.
    async fn insert_e2ee_identity(&self, identity: &E2EEIdentity) -> Result<()>;

    /// Replace an existing device identity (key replenishment / fallback
    /// rotation). Callers must enforce identity-key immutability first.
    async fn replace_e2ee_identity(&self, identity: &E2EEIdentity) -> Result<()>;

    /// Update session bookkeeping after a proven device claim
    async fn update_e2ee_identity_session(
        &self,
        user_id: &str,
        device_id: &str,
        session_id: &str,
        at: iso8601_timestamp::Timestamp,
    ) -> Result<()>;

    /// Set a device's `last_session_id` to `""` in ONE filtered update that
    /// matches only while the row is bound to `session_id` (multi-device
    /// D5). Returns whether a row matched; never touches `last_seen_at`,
    /// never deletes, never clobbers a different binding.
    async fn unbind_e2ee_identity_session_if(
        &self,
        user_id: &str,
        device_id: &str,
        session_id: &str,
    ) -> Result<bool>;

    /// Delete a device: identity, one-time keys and queued envelopes.
    /// Idempotent; returns whether the identity existed.
    async fn delete_e2ee_device(&self, user_id: &str, device_id: &str) -> Result<bool>;

    /// Delete all devices for a user (account deletion cascade).
    /// Returns the ids of the devices that were removed.
    async fn delete_all_e2ee_devices(&self, user_id: &str) -> Result<Vec<String>>;

    /// Insert (or overwrite by id) a batch of one-time keys
    async fn insert_e2ee_one_time_keys(&self, keys: &[E2EEOneTimeKey]) -> Result<()>;

    /// Delete ALL stored one-time keys for a device (restore's
    /// replace-and-republish, design §5/§6.3). Idempotent; returns how many
    /// were removed. Scoped strictly to (user_id, device_id) — never touches
    /// another device's or user's keys.
    async fn delete_e2ee_one_time_keys(&self, user_id: &str, device_id: &str) -> Result<usize>;

    /// Count remaining one-time keys for a device
    async fn count_e2ee_one_time_keys(&self, user_id: &str, device_id: &str) -> Result<u64>;

    /// Count how many of the given key ids are already stored for a device.
    /// Inserts upsert by id, so cap accounting must not double-count a
    /// replenish that reuses key ids.
    async fn count_e2ee_one_time_keys_among(
        &self,
        user_id: &str,
        device_id: &str,
        key_ids: &[String],
    ) -> Result<u64>;

    /// Atomically consume one one-time key for a device; None at exhaustion
    /// (callers then serve the fallback key — "no bundle" is never the
    /// answer for a registered device)
    async fn consume_e2ee_one_time_key(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<Option<E2EEOneTimeKey>>;

    /// Queue envelopes for delivery
    async fn insert_e2ee_envelopes(&self, envelopes: &[E2EEEnvelope]) -> Result<()>;

    /// Count queued envelopes for a device, both mailboxes together. A limit
    /// uses [`Self::count_e2ee_envelopes_in`]
    async fn count_e2ee_envelopes(&self, recipient_user_id: &str, recipient_device_id: &str)
        -> Result<u64>;

    /// Sum the ENCODED ciphertext bytes queued for a device (the per-device
    /// queue BYTE budget — media-E2EE plan §2.2.4: welcome-sized envelopes
    /// must not multiply the abuse ceiling the depth cap was sized for), both
    /// mailboxes together. A limit uses [`Self::sum_e2ee_envelope_bytes_in`]
    async fn sum_e2ee_envelope_bytes(
        &self,
        recipient_user_id: &str,
        recipient_device_id: &str,
    ) -> Result<u64>;

    /// Count the envelopes queued for a device in one mailbox (the depth
    /// limit of that mailbox)
    async fn count_e2ee_envelopes_in(
        &self,
        recipient_user_id: &str,
        recipient_device_id: &str,
        mailbox: E2EEMailbox,
    ) -> Result<u64>;

    /// Sum the encoded ciphertext bytes queued for a device in one mailbox
    /// (the byte limit of that mailbox)
    async fn sum_e2ee_envelope_bytes_in(
        &self,
        recipient_user_id: &str,
        recipient_device_id: &str,
        mailbox: E2EEMailbox,
    ) -> Result<u64>;

    /// Fetch queued envelopes for a device, ordered by id ascending
    async fn fetch_e2ee_envelopes(
        &self,
        recipient_user_id: &str,
        recipient_device_id: &str,
        limit: i64,
    ) -> Result<Vec<E2EEEnvelope>>;

    /// Acknowledge (delete) a delivered envelope. Scoped to the recipient:
    /// deletes only if (recipient_user_id, recipient_device_id) match.
    /// Idempotent; returns whether an envelope was deleted.
    async fn delete_e2ee_envelope(
        &self,
        id: &str,
        recipient_user_id: &str,
        recipient_device_id: &str,
    ) -> Result<bool>;

    /// TTL sweep: delete envelopes with id (ULID) older than the threshold
    async fn delete_e2ee_envelopes_before(&self, threshold_id: &str) -> Result<usize>;

    /// Insert an encrypted attachment blob record
    async fn insert_e2ee_blob(&self, blob: &E2EEBlob) -> Result<()>;

    /// Fetch a blob record
    async fn fetch_e2ee_blob(&self, id: &str) -> Result<E2EEBlob>;

    /// Atomically mark a blob fetched by one recipient device and return
    /// the updated record. NotFound when the blob does not exist or the
    /// (user, device) pair is not a declared recipient.
    async fn mark_e2ee_blob_fetched(
        &self,
        id: &str,
        user_id: &str,
        device_id: &str,
    ) -> Result<E2EEBlob>;

    /// Delete a blob record. Idempotent; returns whether it existed.
    /// (Callers delete the S3 object — the record carries bucket/path/iv.)
    async fn delete_e2ee_blob(&self, id: &str) -> Result<bool>;

    /// TTL sweep candidates: blobs with id (ULID) older than the threshold,
    /// ciphertext size strictly greater than `min_size` bytes and, when
    /// `max_size` is given, at most that. Chunked blobs are left out unless
    /// `include_chunked`. Ordered by id. Returns the records so the caller
    /// can delete the S3 objects too.
    async fn fetch_expired_e2ee_blobs(
        &self,
        threshold_id: &str,
        min_size: i64,
        max_size: Option<i64>,
        include_chunked: bool,
    ) -> Result<Vec<E2EEBlob>>;

    /// Chunked blobs whose `expires_at` is before `now`, ordered by
    /// (`expires_at`, id), at most `limit` (none for a limit below 1). A
    /// chunked blob without an `expires_at` is never listed.
    async fn fetch_expired_chunked_e2ee_blobs(
        &self,
        now: Timestamp,
        limit: i64,
    ) -> Result<Vec<E2EEBlob>>;

    /// Sum of `size` over the chunked blobs `uploader_user_id` uploaded
    /// whose id is not in `exclude_ids`. A chunked row exists until every
    /// recipient device has acked it, so every row counts.
    async fn sum_unacked_chunked_e2ee_blob_bytes(
        &self,
        uploader_user_id: &str,
        exclude_ids: &[String],
    ) -> Result<i64>;

    /// Charge `bytes` of a chunked blob to one recipient device, in one
    /// atomic update: the device must be listed, must not have released the
    /// blob (`fetched`), and its `served` must stay at or below `cap`.
    /// `Charged` carries the total before the add. `OverCap` and
    /// `NotRecipient` (an unknown blob included) change nothing.
    /// `bytes <= 0` is InvalidOperation; a stored `served` that is not a
    /// non-negative integer is InternalError.
    async fn charge_e2ee_blob_served(
        &self,
        id: &str,
        user_id: &str,
        device_id: &str,
        bytes: i64,
        cap: i64,
    ) -> Result<E2eeServedCharge>;

    /// Add `bytes` to a day counter and return the new total. With a
    /// `budget`, the add happens only if the total then stays at or below
    /// it; otherwise nothing changes and None is returned. Atomic on the
    /// one counter. `Fleet` and `Direct` take no user, every other scope
    /// takes one; `day` is a `yyyymmdd` from `release_day`. A negative
    /// `bytes` is InvalidOperation; a malformed stored counter is an error.
    async fn add_e2ee_day_bytes(
        &self,
        scope: E2eeDayScope,
        user_id: Option<&str>,
        day: i32,
        bytes: i64,
        budget: Option<i64>,
    ) -> Result<Option<i64>>;

    /// The bytes a day counter holds; one that is not stored holds none.
    /// A stored counter whose `bytes` is missing, not an integer or
    /// negative is logged (`E2EE_COUNTER_MALFORMED`) and is InternalError,
    /// never read as 0.
    async fn fetch_e2ee_day_bytes(
        &self,
        scope: E2eeDayScope,
        user_id: Option<&str>,
        day: i32,
    ) -> Result<i64>;

    /// Claim one of the day's two fleet alerts (`full`: the cap mark, else
    /// the half mark): set its flag iff the fleet counter of `day` holds at
    /// least `threshold` bytes and the flag is unset. True for exactly one
    /// caller per day per mark; false when there is no counter yet.
    async fn claim_e2ee_fleet_alert(&self, day: i32, full: bool, threshold: i64) -> Result<bool>;

    /// Claim one of the day's two alerts of the `Fleet` or `Direct` counter
    /// (`full`: the full mark, else the half mark): set its flag iff that
    /// counter of `day` holds at least `threshold` bytes and the flag is
    /// unset. True for exactly one caller per day per mark; false when
    /// there is no counter yet. The two scopes never share a counter or a
    /// flag; with `Fleet` this is `claim_e2ee_fleet_alert`. Any other scope
    /// is InvalidOperation.
    async fn claim_e2ee_day_alert(
        &self,
        scope: E2eeDayScope,
        day: i32,
        full: bool,
        threshold: i64,
    ) -> Result<bool>;

    /// Count one self-abort of `user_id` on `day`, and charge its `bytes`
    /// to the user's `SelfAbort` counter iff `free` or more were counted
    /// before it. Returns whether the bytes were charged. The count is
    /// atomic, so racing aborts get distinct positions.
    async fn charge_e2ee_self_abort(
        &self,
        user_id: &str,
        day: i32,
        bytes: i64,
        free: i64,
    ) -> Result<bool>;

    /// Fetch one device's key-backup blob, if present (design §5).
    async fn fetch_e2ee_backup(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<Option<E2EEBackup>>;

    /// Fetch ALL of a user's key-backup blobs, one per device (the restore
    /// path — the caller tries the entered recovery code against each).
    async fn fetch_e2ee_backups(&self, user_id: &str) -> Result<Vec<E2EEBackup>>;

    /// Insert or replace a device's key-backup blob (upsert by composite id).
    /// Generation monotonicity is enforced by the caller BEFORE this call
    /// (design §5); this is a plain last-writer-wins upsert.
    async fn upsert_e2ee_backup(&self, backup: &E2EEBackup) -> Result<()>;

    /// Delete a device's key-backup blob. Idempotent; returns whether it
    /// existed. Only ever reached from the MFA-gated DELETE route or the
    /// account-deletion cascade — NOT from device revocation (design §5).
    async fn delete_e2ee_backup(&self, user_id: &str, device_id: &str) -> Result<bool>;

    /// Delete ALL of a user's key-backup blobs (account-deletion cascade).
    async fn delete_all_e2ee_backups(&self, user_id: &str) -> Result<usize>;

    /// Record a removal tombstone (multi-device D8). Idempotent: an existing
    /// tombstone for (user_id, device_id) is kept as it is, `removed_at`
    /// included.
    async fn upsert_e2ee_removed_device(&self, removed: &E2EERemovedDevice) -> Result<()>;

    /// Whether (user_id, device_id) carries a removal tombstone
    async fn is_e2ee_device_removed(&self, user_id: &str, device_id: &str) -> Result<bool>;

    /// Delete ALL of a user's removal tombstones (account-deletion
    /// cascade). Returns how many were removed.
    async fn delete_all_e2ee_removed_devices(&self, user_id: &str) -> Result<usize>;
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::super::tests::make_device;

    #[tokio::test]
    async fn user_ids_with_identity_returns_only_listed_users_with_a_device() {
        database_test!(|db| async move {
            let (with_one, with_two, without, unlisted) =
                ("user_one", "user_two", "user_none", "user_unlisted");

            db.insert_e2ee_identity(&make_device(with_one).identity)
                .await
                .unwrap();
            // Two devices still give one entry
            db.insert_e2ee_identity(&make_device(with_two).identity)
                .await
                .unwrap();
            db.insert_e2ee_identity(&make_device(with_two).identity)
                .await
                .unwrap();
            // Has a device but is not asked about
            db.insert_e2ee_identity(&make_device(unlisted).identity)
                .await
                .unwrap();

            let asked = vec![
                with_one.to_string(),
                with_two.to_string(),
                without.to_string(),
            ];
            let found = db.fetch_e2ee_user_ids_with_identity(&asked).await.unwrap();
            assert_eq!(
                found,
                HashSet::from([with_one.to_string(), with_two.to_string()])
            );

            // Nobody asked about has a device
            let found = db
                .fetch_e2ee_user_ids_with_identity(&[without.to_string()])
                .await
                .unwrap();
            assert!(found.is_empty());

            // An empty slice is an empty set, not everyone
            let found = db.fetch_e2ee_user_ids_with_identity(&[]).await.unwrap();
            assert!(found.is_empty());

            // A removed device no longer counts
            let device = make_device(without);
            db.insert_e2ee_identity(&device.identity).await.unwrap();
            let found = db.fetch_e2ee_user_ids_with_identity(&asked).await.unwrap();
            assert_eq!(found.len(), 3);
            db.delete_e2ee_device(without, &device.identity.device_id)
                .await
                .unwrap();
            let found = db.fetch_e2ee_user_ids_with_identity(&asked).await.unwrap();
            assert_eq!(
                found,
                HashSet::from([with_one.to_string(), with_two.to_string()])
            );
        });
    }
}
