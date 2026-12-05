use std::collections::hash_map::Entry;

use revolt_result::Result;

use crate::{E2EEDmMark, ReferenceDb};

use super::AbstractE2EEDmMarks;

/// Each fn takes the `e2ee_dm_marks` lock alone and never holds it together
/// with another.
#[async_trait]
impl AbstractE2EEDmMarks for ReferenceDb {
    async fn fetch_e2ee_dm_mark(&self, channel_id: &str) -> Result<Option<E2EEDmMark>> {
        let marks = self.e2ee_dm_marks.lock().await;
        Ok(marks.get(channel_id).cloned())
    }

    /// Checked and written under the lock; an existing mark is left alone
    async fn set_e2ee_dm_mark(&self, mark: &E2EEDmMark) -> Result<bool> {
        let mut marks = self.e2ee_dm_marks.lock().await;
        match marks.entry(mark.id.clone()) {
            Entry::Vacant(entry) => {
                entry.insert(mark.clone());
                Ok(true)
            }
            Entry::Occupied(_) => Ok(false),
        }
    }

    async fn clear_e2ee_dm_mark(&self, channel_id: &str) -> Result<bool> {
        let mut marks = self.e2ee_dm_marks.lock().await;
        Ok(marks.remove(channel_id).is_some())
    }

    async fn fetch_e2ee_dm_marks_for_user(&self, user_id: &str) -> Result<Vec<String>> {
        let marks = self.e2ee_dm_marks.lock().await;
        let mut channel_ids: Vec<String> = marks
            .values()
            .filter(|mark| mark.recipients.iter().any(|id| id == user_id))
            .map(|mark| mark.id.clone())
            .collect();
        channel_ids.sort_unstable();
        Ok(channel_ids)
    }

    async fn delete_e2ee_dm_marks_for_user(&self, user_id: &str) -> Result<usize> {
        let mut marks = self.e2ee_dm_marks.lock().await;
        let before = marks.len();
        marks.retain(|_, mark| !mark.recipients.iter().any(|id| id == user_id));
        Ok(before - marks.len())
    }
}
