use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::{MessageExpiry, MessageExpiryState, ReferenceDb};

use super::AbstractMessageExpiries;

/// Each fn takes the `message_expiries` lock alone and never holds it
/// together with another, so every check-and-set here is atomic.
#[async_trait]
impl AbstractMessageExpiries for ReferenceDb {
    /// A second row for one message is refused
    async fn insert_message_expiry(&self, expiry: &MessageExpiry) -> Result<()> {
        let mut rows = self.message_expiries.lock().await;
        if rows.contains_key(&expiry.id) {
            return Err(create_database_error!("insert", "message_expiries"));
        }

        rows.insert(expiry.id.clone(), expiry.clone());
        Ok(())
    }

    async fn fetch_message_expiry(&self, id: &str) -> Result<MessageExpiry> {
        self.message_expiries
            .lock()
            .await
            .get(id)
            .cloned()
            .ok_or_else(|| create_error!(NotFound))
    }

    /// Selected and claimed under the one lock. A stale `Releasing` row
    /// gets the new fence but stays `Releasing`.
    async fn claim_due_message_expiries(
        &self,
        now: Timestamp,
        limit: usize,
    ) -> Result<Vec<MessageExpiry>> {
        let mut rows = self.message_expiries.lock().await;

        let mut due: Vec<(Timestamp, String)> = rows
            .values()
            .filter(|row| row.is_claimable(now))
            .map(|row| (row.expires_at, row.id.clone()))
            .collect();
        due.sort();
        due.truncate(limit);

        let stamp = MessageExpiry::claim_stamp(now);
        let mut claimed = Vec::with_capacity(due.len());
        for (_, id) in due {
            if let Some(row) = rows.get_mut(&id) {
                row.state = row.claimed_state();
                row.claimed_at = Some(stamp);
                claimed.push(row.clone());
            }
        }

        Ok(claimed)
    }

    async fn confirm_message_expiry_claim(&self, id: &str, claimed_at: Timestamp) -> Result<bool> {
        Ok(self
            .message_expiries
            .lock()
            .await
            .get(id)
            .is_some_and(|row| row.is_claimed_at(claimed_at)))
    }

    /// Checked and moved to `Releasing` under the one lock
    async fn begin_file_release(&self, id: &str, claimed_at: Timestamp) -> Result<bool> {
        let mut rows = self.message_expiries.lock().await;
        match rows.get_mut(id) {
            Some(row)
                if row.state == MessageExpiryState::Claimed
                    && row.claimed_at == Some(claimed_at)
                    && !row.keep_files =>
            {
                row.state = MessageExpiryState::Releasing;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Checked and removed under the one lock
    async fn finish_message_expiry(&self, id: &str, claimed_at: Timestamp) -> Result<bool> {
        let mut rows = self.message_expiries.lock().await;
        if rows.get(id).is_some_and(|row| row.is_claimed_at(claimed_at)) {
            rows.remove(id);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// No row is not an error
    async fn delete_message_expiry(&self, id: &str) -> Result<()> {
        self.message_expiries.lock().await.remove(id);
        Ok(())
    }

    /// A `Releasing` row is left alone: its files are already going
    async fn hold_message_expiry(&self, id: &str) -> Result<bool> {
        let mut rows = self.message_expiries.lock().await;
        match rows.get_mut(id) {
            Some(row) if !row.keep_files && row.state != MessageExpiryState::Releasing => {
                row.keep_files = true;
                row.state = MessageExpiryState::Pending;
                row.claimed_at = None;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}
