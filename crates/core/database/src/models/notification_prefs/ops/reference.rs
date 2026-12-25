use revolt_result::Result;

use crate::{NotificationPrefs, ReferenceDb};

use super::AbstractNotificationPrefs;

/// Each fn takes the `notification_prefs` lock alone and never holds it
/// together with another.
#[async_trait]
impl AbstractNotificationPrefs for ReferenceDb {
    async fn set_notification_prefs(&self, prefs: &NotificationPrefs) -> Result<()> {
        let mut rows = self.notification_prefs.lock().await;
        rows.insert(prefs.id.clone(), prefs.clone());
        Ok(())
    }

    async fn delete_notification_prefs(&self, user_id: &str) -> Result<()> {
        let mut rows = self.notification_prefs.lock().await;
        rows.remove(user_id);
        Ok(())
    }

    async fn fetch_notification_prefs(
        &self,
        user_ids: &[String],
    ) -> Result<Vec<NotificationPrefs>> {
        let rows = self.notification_prefs.lock().await;
        Ok(user_ids
            .iter()
            .filter_map(|id| rows.get(id).cloned())
            .collect())
    }

    async fn fetch_notify_all_candidates(
        &self,
        server_id: Option<&str>,
        channel_ids: &[String],
    ) -> Result<Vec<NotificationPrefs>> {
        let rows = self.notification_prefs.lock().await;
        Ok(rows
            .values()
            .filter(|prefs| {
                server_id
                    .is_some_and(|server_id| prefs.all_servers.iter().any(|id| id == server_id))
                    || prefs.all_channels.iter().any(|id| channel_ids.contains(id))
            })
            .cloned()
            .collect())
    }
}
