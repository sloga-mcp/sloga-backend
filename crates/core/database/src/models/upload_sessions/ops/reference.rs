use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::ReferenceDb;
use crate::{
    UploadPartIntent, UploadPartRecord, UploadSession, UploadSessionKind, UploadSessionState,
    UPLOAD_PART_INTENT_CAP,
};

use super::AbstractUploadSessions;

/// No intent on the part, or one that declared exactly these hashes
fn intent_absent_or_same(row: &UploadSession, part_key: &str, md5: &str, sha256: &str) -> bool {
    match row.intents.get(part_key) {
        None => true,
        Some(intent) => intent.md5 == md5 && intent.sha256 == sha256,
    }
}

#[async_trait]
impl AbstractUploadSessions for ReferenceDb {
    async fn insert_upload_session(&self, session: &UploadSession) -> Result<()> {
        let mut rows = self.upload_sessions.lock().await;
        rows.insert(session.id.to_string(), session.clone());
        Ok(())
    }

    async fn fetch_upload_session(&self, id: &str) -> Result<UploadSession> {
        let rows = self.upload_sessions.lock().await;
        rows.get(id).cloned().ok_or_else(|| create_error!(NotFound))
    }

    async fn fetch_upload_session_by_path(&self, path: &str) -> Result<Option<UploadSession>> {
        let rows = self.upload_sessions.lock().await;
        Ok(rows.values().find(|row| row.path == path).cloned())
    }

    async fn count_active_upload_sessions_for_user(&self, uploader_id: &str) -> Result<u64> {
        let rows = self.upload_sessions.lock().await;
        Ok(rows
            .values()
            .filter(|row| row.uploader_id == uploader_id && row.is_active())
            .count() as u64)
    }

    /// The whole check-then-claim runs while the map mutex is held — this
    /// driver's equivalent of Mongo's single-document find_one_and_update.
    async fn try_claim_upload_part(
        &self,
        id: &str,
        part_key: &str,
        claimed_at: Timestamp,
        stale_cutoff: Timestamp,
        hashes: Option<(&str, &str)>,
    ) -> Result<Option<UploadSession>> {
        let mut rows = self.upload_sessions.lock().await;
        let Some(row) = rows.get_mut(id) else {
            return Ok(None);
        };
        if !matches!(row.state, UploadSessionState::Pending) {
            return Ok(None);
        }
        if let Some(existing) = row.in_flight.get(part_key) {
            if *existing >= stale_cutoff {
                return Ok(None);
            }
        }
        // Raw kinds: a recorded part or an intent with other hashes refuses
        // the claim
        if let Some((md5, sha256)) = hashes {
            let recorded = row.parts.contains_key(part_key);
            let other_hashes = !intent_absent_or_same(row, part_key, md5, sha256);
            if recorded || other_hashes {
                return Ok(None);
            }
        }
        row.in_flight.insert(part_key.to_string(), claimed_at);
        Ok(Some(row.clone()))
    }

    /// Every check and the write run while the map mutex is held, as the
    /// claim does.
    async fn write_upload_part_intent(
        &self,
        id: &str,
        part_number: i32,
        md5: &str,
        sha256: &str,
        now: Timestamp,
        claim_cutoff: Timestamp,
    ) -> Result<Option<UploadSession>> {
        let mut rows = self.upload_sessions.lock().await;
        let Some(row) = rows.get_mut(id) else {
            return Ok(None);
        };
        // A plaintext session never takes an intent
        let plaintext_intent = matches!(row.kind, UploadSessionKind::Attachment);
        if plaintext_intent {
            return Ok(None);
        }
        let part_key = UploadSession::part_key(part_number);
        if !matches!(row.state, UploadSessionState::Pending) || row.parts.contains_key(&part_key) {
            return Ok(None);
        }
        let claim_live = match row.in_flight.get(&part_key) {
            Some(claimed_at) => *claimed_at >= claim_cutoff,
            None => false,
        };
        let other_hashes = !intent_absent_or_same(row, &part_key, md5, sha256);
        let open = row.intents.contains_key(&part_key);
        let at_cap = !open && row.intents.len() >= UPLOAD_PART_INTENT_CAP;
        if claim_live || other_hashes || at_cap {
            return Ok(None);
        }
        // The first issue time is kept ($min on Mongo)
        let issued_at = match row.intents.get(&part_key) {
            Some(held) if held.issued_at < now => held.issued_at,
            _ => now,
        };
        row.intents.insert(
            part_key,
            UploadPartIntent {
                md5: md5.to_string(),
                sha256: sha256.to_string(),
                issued_at,
            },
        );
        Ok(Some(row.clone()))
    }

    async fn commit_upload_part(
        &self,
        id: &str,
        part_number: i32,
        md5: &str,
        sha256: &str,
        record: &UploadPartRecord,
    ) -> Result<bool> {
        let mut rows = self.upload_sessions.lock().await;
        let Some(row) = rows.get_mut(id) else {
            return Ok(false);
        };
        if !matches!(row.state, UploadSessionState::Pending) {
            return Ok(false);
        }
        // A plaintext session never takes a commit record
        let plaintext_commit = matches!(row.kind, UploadSessionKind::Attachment);
        if plaintext_commit {
            return Ok(false);
        }
        let part_key = UploadSession::part_key(part_number);
        let already_recorded = row.parts.contains_key(&part_key);
        let declared = match row.intents.get(&part_key) {
            Some(intent) => intent.md5 == md5 && intent.sha256 == sha256,
            None => false,
        };
        if already_recorded || !declared {
            return Ok(false);
        }
        row.intents.remove(&part_key);
        row.in_flight.remove(&part_key);
        row.parts.insert(part_key, record.clone());
        Ok(true)
    }

    async fn record_upload_part(
        &self,
        id: &str,
        part_key: &str,
        record: &UploadPartRecord,
        head_b64: Option<&str>,
        hashes: Option<(&str, &str)>,
    ) -> Result<bool> {
        let mut rows = self.upload_sessions.lock().await;
        match rows.get_mut(id) {
            Some(row) if matches!(row.state, UploadSessionState::Pending) => {
                // Raw kinds: never over a recorded part or an intent with
                // other hashes, and the part's intent goes with the record
                if let Some((body_md5, body_sha256)) = hashes {
                    let recorded = row.parts.contains_key(part_key);
                    let other_hashes =
                        !intent_absent_or_same(row, part_key, body_md5, body_sha256);
                    if recorded || other_hashes {
                        return Ok(false);
                    }
                    row.intents.remove(part_key);
                }
                row.parts.insert(part_key.to_string(), record.clone());
                row.in_flight.remove(part_key);
                if let Some(head) = head_b64 {
                    row.head_b64 = head.to_string();
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn release_upload_part_claim(&self, id: &str, part_key: &str) -> Result<()> {
        let mut rows = self.upload_sessions.lock().await;
        if let Some(row) = rows.get_mut(id) {
            row.in_flight.remove(part_key);
        }
        Ok(())
    }

    async fn begin_upload_session_complete(
        &self,
        id: &str,
        composite_hash: &str,
    ) -> Result<Option<UploadSession>> {
        let mut rows = self.upload_sessions.lock().await;
        match rows.get_mut(id) {
            Some(row)
                if matches!(row.state, UploadSessionState::Pending)
                    && row.in_flight.is_empty() =>
            {
                row.state = UploadSessionState::Completing;
                row.composite_hash = Some(composite_hash.to_string());
                Ok(Some(row.clone()))
            }
            _ => Ok(None),
        }
    }

    async fn revert_upload_session_to_pending(&self, id: &str) -> Result<bool> {
        let mut rows = self.upload_sessions.lock().await;
        match rows.get_mut(id) {
            Some(row) if matches!(row.state, UploadSessionState::Completing) => {
                row.state = UploadSessionState::Pending;
                row.composite_hash = None;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn set_upload_session_completed(&self, id: &str, file_id: &str) -> Result<()> {
        let mut rows = self.upload_sessions.lock().await;
        if let Some(row) = rows.get_mut(id) {
            row.state = UploadSessionState::Completed;
            row.file_id = Some(file_id.to_string());
        }
        Ok(())
    }

    async fn set_upload_session_aborted(&self, id: &str) -> Result<bool> {
        let mut rows = self.upload_sessions.lock().await;
        match rows.get_mut(id) {
            Some(row) if matches!(row.state, UploadSessionState::Pending) => {
                row.state = UploadSessionState::Aborted;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn fetch_expired_upload_sessions(&self, before: Timestamp) -> Result<Vec<UploadSession>> {
        let rows = self.upload_sessions.lock().await;
        Ok(rows
            .values()
            .filter(|row| row.expires_at < before)
            .cloned()
            .collect())
    }

    async fn fetch_open_e2ee_session_sizes_for_user(
        &self,
        uploader_id: &str,
    ) -> Result<Vec<(String, i64)>> {
        let rows = self.upload_sessions.lock().await;
        let mut sizes: Vec<(String, i64)> = rows
            .values()
            .filter(|row| {
                row.uploader_id == uploader_id
                    && matches!(row.kind, UploadSessionKind::E2ee { .. })
                    && row.is_active()
            })
            .map(|row| (row.id.clone(), row.total_size))
            .collect();
        sizes.sort();
        Ok(sizes)
    }

    async fn fetch_reapable_upload_sessions(&self, now: Timestamp) -> Result<Vec<UploadSession>> {
        let rows = self.upload_sessions.lock().await;
        Ok(rows
            .values()
            .filter(|row| {
                let protected = matches!(row.kind, UploadSessionKind::ProtectedChannel { .. });
                row.expires_at < now || (protected && row.is_active())
            })
            .cloned()
            .collect())
    }

    async fn delete_upload_session(&self, id: &str) -> Result<()> {
        let mut rows = self.upload_sessions.lock().await;
        rows.remove(id);
        Ok(())
    }
}
