use std::collections::HashSet;

use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use super::{day_alert_counter_id, day_counter_expires_at, day_counter_id, malformed_day_counter};
use crate::{
    AbstractE2EE, E2EEBackup, E2EEBlob, E2EEEnvelope, E2EEIdentity, E2EEMailbox, E2EEOneTimeKey,
    E2EERemovedDevice, E2eeDayCounter, E2eeDayScope, E2eeServedCharge, ReferenceDb,
};

#[async_trait]
impl AbstractE2EE for ReferenceDb {
    async fn fetch_e2ee_identity(&self, user_id: &str, device_id: &str) -> Result<E2EEIdentity> {
        let identities = self.e2ee_identities.lock().await;
        identities
            .get(&E2EEIdentity::composite_id(user_id, device_id))
            .cloned()
            .ok_or_else(|| create_error!(NotFound))
    }

    async fn fetch_e2ee_identities(&self, user_id: &str) -> Result<Vec<E2EEIdentity>> {
        let identities = self.e2ee_identities.lock().await;
        let mut result: Vec<E2EEIdentity> = identities
            .values()
            .filter(|identity| identity.user_id == user_id)
            .cloned()
            .collect();
        result.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        Ok(result)
    }

    async fn fetch_e2ee_devices_told_apart(
        &self,
        user_id: &str,
    ) -> Result<(HashSet<String>, Vec<String>)> {
        let identities = self.fetch_e2ee_identities(user_id).await?;
        let device_ids = identities.into_iter().map(|identity| identity.device_id);
        Ok((device_ids.collect(), Vec::new()))
    }

    async fn fetch_e2ee_user_ids_with_identity(
        &self,
        user_ids: &[String],
    ) -> Result<HashSet<String>> {
        let identities = self.e2ee_identities.lock().await;
        Ok(identities
            .values()
            .filter(|identity| user_ids.contains(&identity.user_id))
            .map(|identity| identity.user_id.clone())
            .collect())
    }

    async fn insert_e2ee_identity(&self, identity: &E2EEIdentity) -> Result<()> {
        let mut identities = self.e2ee_identities.lock().await;
        if identities.contains_key(&identity.id) {
            return Err(create_error!(InvalidOperation));
        }

        identities.insert(identity.id.clone(), identity.clone());
        Ok(())
    }

    async fn replace_e2ee_identity(&self, identity: &E2EEIdentity) -> Result<()> {
        let mut identities = self.e2ee_identities.lock().await;
        if !identities.contains_key(&identity.id) {
            return Err(create_error!(NotFound));
        }

        identities.insert(identity.id.clone(), identity.clone());
        Ok(())
    }

    async fn update_e2ee_identity_session(
        &self,
        user_id: &str,
        device_id: &str,
        session_id: &str,
        at: Timestamp,
    ) -> Result<()> {
        let mut identities = self.e2ee_identities.lock().await;
        let identity = identities
            .get_mut(&E2EEIdentity::composite_id(user_id, device_id))
            .ok_or_else(|| create_error!(NotFound))?;

        identity.last_session_id = session_id.to_string();
        identity.last_seen_at = at;
        Ok(())
    }

    async fn unbind_e2ee_identity_session_if(
        &self,
        user_id: &str,
        device_id: &str,
        session_id: &str,
    ) -> Result<bool> {
        // Check-and-set under the mutex, matching Mongo's filtered update
        let mut identities = self.e2ee_identities.lock().await;
        match identities.get_mut(&E2EEIdentity::composite_id(user_id, device_id)) {
            Some(identity) if identity.last_session_id == session_id => {
                identity.last_session_id = String::new();
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn delete_e2ee_device(&self, user_id: &str, device_id: &str) -> Result<bool> {
        let existed = {
            let mut identities = self.e2ee_identities.lock().await;
            identities
                .remove(&E2EEIdentity::composite_id(user_id, device_id))
                .is_some()
        };

        {
            let mut keys = self.e2ee_one_time_keys.lock().await;
            keys.retain(|_, key| !(key.user_id == user_id && key.device_id == device_id));
        }

        {
            let mut queue = self.e2ee_queue.lock().await;
            queue.retain(|_, envelope| {
                !(envelope.recipient_user_id == user_id
                    && envelope.recipient_device_id == device_id)
            });
        }

        Ok(existed)
    }

    async fn delete_all_e2ee_devices(&self, user_id: &str) -> Result<Vec<String>> {
        let device_ids: Vec<String> = {
            let identities = self.e2ee_identities.lock().await;
            identities
                .values()
                .filter(|identity| identity.user_id == user_id)
                .map(|identity| identity.device_id.clone())
                .collect()
        };

        for device_id in &device_ids {
            self.delete_e2ee_device(user_id, device_id).await?;
        }

        Ok(device_ids)
    }

    async fn insert_e2ee_one_time_keys(&self, new_keys: &[E2EEOneTimeKey]) -> Result<()> {
        let mut keys = self.e2ee_one_time_keys.lock().await;
        for key in new_keys {
            keys.insert(key.id.clone(), key.clone());
        }
        Ok(())
    }

    async fn delete_e2ee_one_time_keys(&self, user_id: &str, device_id: &str) -> Result<usize> {
        let mut keys = self.e2ee_one_time_keys.lock().await;
        let before = keys.len();
        keys.retain(|_, key| !(key.user_id == user_id && key.device_id == device_id));
        Ok(before - keys.len())
    }

    async fn count_e2ee_one_time_keys(&self, user_id: &str, device_id: &str) -> Result<u64> {
        let keys = self.e2ee_one_time_keys.lock().await;
        Ok(keys
            .values()
            .filter(|key| key.user_id == user_id && key.device_id == device_id)
            .count() as u64)
    }

    async fn count_e2ee_one_time_keys_among(
        &self,
        user_id: &str,
        device_id: &str,
        key_ids: &[String],
    ) -> Result<u64> {
        let keys = self.e2ee_one_time_keys.lock().await;
        Ok(key_ids
            .iter()
            .filter(|key_id| {
                keys.contains_key(&E2EEOneTimeKey::composite_id(user_id, device_id, key_id))
            })
            .count() as u64)
    }

    async fn consume_e2ee_one_time_key(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<Option<E2EEOneTimeKey>> {
        // The mutex makes take-and-remove atomic, matching Mongo's
        // find_one_and_delete
        let mut keys = self.e2ee_one_time_keys.lock().await;
        let id = keys
            .values()
            .filter(|key| key.user_id == user_id && key.device_id == device_id)
            .map(|key| key.id.clone())
            .min();

        Ok(id.and_then(|id| keys.remove(&id)))
    }

    async fn insert_e2ee_envelopes(&self, envelopes: &[E2EEEnvelope]) -> Result<()> {
        let mut queue = self.e2ee_queue.lock().await;
        for envelope in envelopes {
            queue.insert(envelope.id.clone(), envelope.clone());
        }
        Ok(())
    }

    async fn count_e2ee_envelopes(
        &self,
        recipient_user_id: &str,
        recipient_device_id: &str,
    ) -> Result<u64> {
        let queue = self.e2ee_queue.lock().await;
        Ok(queue
            .values()
            .filter(|envelope| {
                envelope.recipient_user_id == recipient_user_id
                    && envelope.recipient_device_id == recipient_device_id
            })
            .count() as u64)
    }

    async fn sum_e2ee_envelope_bytes(
        &self,
        recipient_user_id: &str,
        recipient_device_id: &str,
    ) -> Result<u64> {
        let queue = self.e2ee_queue.lock().await;
        Ok(queue
            .values()
            .filter(|envelope| {
                envelope.recipient_user_id == recipient_user_id
                    && envelope.recipient_device_id == recipient_device_id
            })
            .map(|envelope| envelope.ciphertext.len() as u64)
            .sum())
    }

    async fn count_e2ee_envelopes_in(
        &self,
        recipient_user_id: &str,
        recipient_device_id: &str,
        mailbox: E2EEMailbox,
    ) -> Result<u64> {
        let queue = self.e2ee_queue.lock().await;
        Ok(queue
            .values()
            .filter(|envelope| {
                envelope.recipient_user_id == recipient_user_id
                    && envelope.recipient_device_id == recipient_device_id
                    && envelope.mailbox() == mailbox
            })
            .count() as u64)
    }

    async fn sum_e2ee_envelope_bytes_in(
        &self,
        recipient_user_id: &str,
        recipient_device_id: &str,
        mailbox: E2EEMailbox,
    ) -> Result<u64> {
        let queue = self.e2ee_queue.lock().await;
        Ok(queue
            .values()
            .filter(|envelope| {
                envelope.recipient_user_id == recipient_user_id
                    && envelope.recipient_device_id == recipient_device_id
                    && envelope.mailbox() == mailbox
            })
            .map(|envelope| envelope.ciphertext.len() as u64)
            .sum())
    }

    async fn fetch_e2ee_envelopes(
        &self,
        recipient_user_id: &str,
        recipient_device_id: &str,
        limit: i64,
    ) -> Result<Vec<E2EEEnvelope>> {
        let queue = self.e2ee_queue.lock().await;
        let mut envelopes: Vec<E2EEEnvelope> = queue
            .values()
            .filter(|envelope| {
                envelope.recipient_user_id == recipient_user_id
                    && envelope.recipient_device_id == recipient_device_id
            })
            .cloned()
            .collect();

        envelopes.sort_by(|a, b| a.id.cmp(&b.id));
        envelopes.truncate(limit.max(0) as usize);
        Ok(envelopes)
    }

    async fn delete_e2ee_envelope(
        &self,
        id: &str,
        recipient_user_id: &str,
        recipient_device_id: &str,
    ) -> Result<bool> {
        let mut queue = self.e2ee_queue.lock().await;
        match queue.get(id) {
            Some(envelope)
                if envelope.recipient_user_id == recipient_user_id
                    && envelope.recipient_device_id == recipient_device_id =>
            {
                queue.remove(id);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn delete_e2ee_envelopes_before(&self, threshold_id: &str) -> Result<usize> {
        let mut queue = self.e2ee_queue.lock().await;
        let before = queue.len();
        queue.retain(|id, _| id.as_str() >= threshold_id);
        Ok(before - queue.len())
    }

    async fn insert_e2ee_blob(&self, blob: &E2EEBlob) -> Result<()> {
        let mut blobs = self.e2ee_blobs.lock().await;
        if blobs.contains_key(&blob.id) {
            return Err(create_error!(InvalidOperation));
        }

        blobs.insert(blob.id.clone(), blob.clone());
        Ok(())
    }

    async fn fetch_e2ee_blob(&self, id: &str) -> Result<E2EEBlob> {
        let blobs = self.e2ee_blobs.lock().await;
        blobs
            .get(id)
            .cloned()
            .ok_or_else(|| create_error!(NotFound))
    }

    async fn mark_e2ee_blob_fetched(
        &self,
        id: &str,
        user_id: &str,
        device_id: &str,
    ) -> Result<E2EEBlob> {
        // The mutex makes check-and-set atomic, matching Mongo's
        // find_one_and_update with an array filter
        let mut blobs = self.e2ee_blobs.lock().await;
        let blob = blobs.get_mut(id).ok_or_else(|| create_error!(NotFound))?;

        let recipient = blob
            .recipients
            .iter_mut()
            .find(|recipient| recipient.user_id == user_id && recipient.device_id == device_id)
            .ok_or_else(|| create_error!(NotFound))?;

        recipient.fetched = true;
        Ok(blob.clone())
    }

    async fn delete_e2ee_blob(&self, id: &str) -> Result<bool> {
        let mut blobs = self.e2ee_blobs.lock().await;
        Ok(blobs.remove(id).is_some())
    }

    async fn fetch_expired_e2ee_blobs(
        &self,
        threshold_id: &str,
        min_size: i64,
        max_size: Option<i64>,
        include_chunked: bool,
    ) -> Result<Vec<E2EEBlob>> {
        let blobs = self.e2ee_blobs.lock().await;
        let mut expired: Vec<E2EEBlob> = blobs
            .values()
            .filter(|blob| {
                blob.id.as_str() < threshold_id
                    && blob.size > min_size
                    && max_size.is_none_or(|max_size| blob.size <= max_size)
                    && (include_chunked || !blob.chunked)
            })
            .cloned()
            .collect();
        expired.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(expired)
    }

    async fn fetch_expired_chunked_e2ee_blobs(
        &self,
        now: Timestamp,
        limit: i64,
    ) -> Result<Vec<E2EEBlob>> {
        if limit < 1 {
            return Ok(Vec::new());
        }

        let blobs = self.e2ee_blobs.lock().await;
        let mut expired: Vec<E2EEBlob> = blobs
            .values()
            .filter(|blob| blob.chunked && blob.expires_at.is_some_and(|at| at < now))
            .cloned()
            .collect();
        expired.sort_by(|a, b| (a.expires_at, &a.id).cmp(&(b.expires_at, &b.id)));
        expired.truncate(limit as usize);
        Ok(expired)
    }

    async fn sum_unacked_chunked_e2ee_blob_bytes(
        &self,
        uploader_user_id: &str,
        exclude_ids: &[String],
    ) -> Result<i64> {
        let blobs = self.e2ee_blobs.lock().await;
        let total = blobs
            .values()
            .filter(|blob| {
                blob.chunked
                    && blob.uploader_user_id == uploader_user_id
                    && !exclude_ids.contains(&blob.id)
            })
            .fold(0_i64, |total, blob| total.saturating_add(blob.size));
        if total < 0 {
            return Err(create_error!(InternalError));
        }
        Ok(total)
    }

    async fn charge_e2ee_blob_served(
        &self,
        id: &str,
        user_id: &str,
        device_id: &str,
        bytes: i64,
        cap: i64,
    ) -> Result<E2eeServedCharge> {
        if bytes <= 0 {
            return Err(create_error!(InvalidOperation));
        }

        // The mutex makes check-and-add atomic, matching Mongo's one
        // `$elemMatch` update
        let mut blobs = self.e2ee_blobs.lock().await;
        let Some(blob) = blobs.get_mut(id) else {
            return Ok(E2eeServedCharge::NotRecipient);
        };
        // A device that released the blob is no recipient here
        let Some(recipient) = blob
            .recipients
            .iter_mut()
            .filter(|recipient| !recipient.fetched)
            .find(|recipient| recipient.user_id == user_id && recipient.device_id == device_id)
        else {
            return Ok(E2eeServedCharge::NotRecipient);
        };

        if recipient.served < 0 {
            return Err(create_error!(InternalError));
        }
        let served_before = recipient.served;
        match served_before.checked_add(bytes) {
            Some(served) if served <= cap => {
                recipient.served = served;
                Ok(E2eeServedCharge::Charged { served_before })
            }
            _ => Ok(E2eeServedCharge::OverCap),
        }
    }

    async fn add_e2ee_day_bytes(
        &self,
        scope: E2eeDayScope,
        user_id: Option<&str>,
        day: i32,
        bytes: i64,
        budget: Option<i64>,
    ) -> Result<Option<i64>> {
        let id = day_counter_id(&scope, user_id, day)?;
        if bytes < 0 {
            return Err(create_error!(InvalidOperation));
        }
        let expires_at = day_counter_expires_at(day)?;

        // The mutex makes check-and-add atomic, matching Mongo's
        // conditional upsert
        let mut counters = self.e2ee_day_counters.lock().await;
        let held = match counters.get(&id) {
            Some(counter) if counter.bytes < 0 => {
                return Err(malformed_day_counter(&scope, day, &id))
            }
            Some(counter) => counter.bytes,
            None => 0,
        };
        let total = match (held.checked_add(bytes), budget) {
            (Some(total), None) => total,
            (Some(total), Some(budget)) if total <= budget => total,
            (_, Some(_)) => return Ok(None),
            (None, None) => return Err(create_error!(InternalError)),
        };

        counters
            .entry(id.clone())
            .or_insert_with(|| E2eeDayCounter {
                id,
                scope,
                user_id: user_id.map(str::to_string),
                day,
                bytes: 0,
                count: 0,
                half_alerted: false,
                full_alerted: false,
                expires_at,
            })
            .bytes = total;
        Ok(Some(total))
    }

    async fn fetch_e2ee_day_bytes(
        &self,
        scope: E2eeDayScope,
        user_id: Option<&str>,
        day: i32,
    ) -> Result<i64> {
        let id = day_counter_id(&scope, user_id, day)?;
        day_counter_expires_at(day)?;

        let counters = self.e2ee_day_counters.lock().await;
        match counters.get(&id) {
            None => Ok(0),
            Some(counter) if counter.bytes < 0 => Err(malformed_day_counter(&scope, day, &id)),
            Some(counter) => Ok(counter.bytes),
        }
    }

    async fn claim_e2ee_fleet_alert(&self, day: i32, full: bool, threshold: i64) -> Result<bool> {
        self.claim_e2ee_day_alert(E2eeDayScope::Fleet, day, full, threshold).await
    }

    async fn claim_e2ee_day_alert(
        &self,
        scope: E2eeDayScope,
        day: i32,
        full: bool,
        threshold: i64,
    ) -> Result<bool> {
        let id = day_alert_counter_id(&scope, day)?;

        // Check-and-set under the mutex, matching Mongo's filtered update
        let mut counters = self.e2ee_day_counters.lock().await;
        let Some(counter) = counters.get_mut(&id) else {
            return Ok(false);
        };
        let bytes = counter.bytes;
        let flag = if full {
            &mut counter.full_alerted
        } else {
            &mut counter.half_alerted
        };
        if *flag || bytes < threshold {
            return Ok(false);
        }

        *flag = true;
        Ok(true)
    }

    async fn charge_e2ee_self_abort(
        &self,
        user_id: &str,
        day: i32,
        bytes: i64,
        free: i64,
    ) -> Result<bool> {
        let scope = E2eeDayScope::SelfAbort;
        let id = day_counter_id(&scope, Some(user_id), day)?;
        if bytes < 0 {
            return Err(create_error!(InvalidOperation));
        }
        let expires_at = day_counter_expires_at(day)?;

        let mut counters = self.e2ee_day_counters.lock().await;
        let counter = counters
            .entry(id.clone())
            .or_insert_with(|| E2eeDayCounter {
                id: id.clone(),
                scope,
                user_id: Some(user_id.to_string()),
                day,
                bytes: 0,
                count: 0,
                half_alerted: false,
                full_alerted: false,
                expires_at,
            });
        if counter.count < 0 {
            return Err(malformed_day_counter(&scope, day, &id));
        }

        let count_before = counter.count;
        counter.count = count_before.saturating_add(1);
        if count_before < free {
            return Ok(false);
        }

        counter.bytes = counter.bytes.saturating_add(bytes);
        Ok(true)
    }

    async fn fetch_e2ee_backup(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<Option<E2EEBackup>> {
        let backups = self.e2ee_backups.lock().await;
        Ok(backups
            .get(&E2EEBackup::composite_id(user_id, device_id))
            .cloned())
    }

    async fn fetch_e2ee_backups(&self, user_id: &str) -> Result<Vec<E2EEBackup>> {
        let backups = self.e2ee_backups.lock().await;
        let mut result: Vec<E2EEBackup> = backups
            .values()
            .filter(|backup| backup.user_id == user_id)
            .cloned()
            .collect();
        result.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        Ok(result)
    }

    async fn upsert_e2ee_backup(&self, backup: &E2EEBackup) -> Result<()> {
        let mut backups = self.e2ee_backups.lock().await;
        backups.insert(backup.id.clone(), backup.clone());
        Ok(())
    }

    async fn delete_e2ee_backup(&self, user_id: &str, device_id: &str) -> Result<bool> {
        let mut backups = self.e2ee_backups.lock().await;
        Ok(backups
            .remove(&E2EEBackup::composite_id(user_id, device_id))
            .is_some())
    }

    async fn delete_all_e2ee_backups(&self, user_id: &str) -> Result<usize> {
        let mut backups = self.e2ee_backups.lock().await;
        let before = backups.len();
        backups.retain(|_, backup| backup.user_id != user_id);
        Ok(before - backups.len())
    }

    async fn upsert_e2ee_removed_device(&self, removed: &E2EERemovedDevice) -> Result<()> {
        let mut tombstones = self.e2ee_removed_devices.lock().await;
        tombstones
            .entry(removed.id.clone())
            .or_insert_with(|| removed.clone());
        Ok(())
    }

    async fn is_e2ee_device_removed(&self, user_id: &str, device_id: &str) -> Result<bool> {
        let tombstones = self.e2ee_removed_devices.lock().await;
        Ok(tombstones.contains_key(&E2EERemovedDevice::composite_id(user_id, device_id)))
    }

    async fn delete_all_e2ee_removed_devices(&self, user_id: &str) -> Result<usize> {
        let mut tombstones = self.e2ee_removed_devices.lock().await;
        let before = tombstones.len();
        tombstones.retain(|_, tombstone| tombstone.user_id != user_id);
        Ok(before - tombstones.len())
    }
}
