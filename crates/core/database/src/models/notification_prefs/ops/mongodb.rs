use bson::Document;
use futures::StreamExt;
use mongodb::options::ReplaceOptions;
use revolt_result::Result;

use crate::{MongoDb, NotificationPrefs};

use super::AbstractNotificationPrefs;

/// Created with its `all_servers` and `all_channels` indexes by init.rs and
/// the notification-prefs migration block; keyed by `_id` (the user id)
static COL: &str = "notification_prefs";

#[async_trait]
impl AbstractNotificationPrefs for MongoDb {
    async fn set_notification_prefs(&self, prefs: &NotificationPrefs) -> Result<()> {
        self.col::<NotificationPrefs>(COL)
            .replace_one(doc! { "_id": &prefs.id }, prefs)
            .with_options(ReplaceOptions::builder().upsert(true).build())
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("replace_one", COL))
    }

    async fn delete_notification_prefs(&self, user_id: &str) -> Result<()> {
        self.col::<Document>(COL)
            .delete_one(doc! { "_id": user_id })
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("delete_one", COL))
    }

    async fn fetch_notification_prefs(
        &self,
        user_ids: &[String],
    ) -> Result<Vec<NotificationPrefs>> {
        if user_ids.is_empty() {
            return Ok(vec![]);
        }

        collect(
            self.col::<NotificationPrefs>(COL)
                .find(doc! { "_id": { "$in": user_ids } })
                .await
                .map_err(|_| create_database_error!("find", COL))?,
        )
        .await
    }

    /// Served by the two multikey indexes (one `$or` branch each)
    async fn fetch_notify_all_candidates(
        &self,
        server_id: Option<&str>,
        channel_ids: &[String],
    ) -> Result<Vec<NotificationPrefs>> {
        let mut branches = vec![doc! { "all_channels": { "$in": channel_ids } }];
        if let Some(server_id) = server_id {
            branches.push(doc! { "all_servers": server_id });
        }

        collect(
            self.col::<NotificationPrefs>(COL)
                .find(doc! { "$or": branches })
                .await
                .map_err(|_| create_database_error!("find", COL))?,
        )
        .await
    }
}

/// Drain a cursor. A row that cannot be read is reported and skipped, so one
/// bad row never costs every other user their push
async fn collect(mut cursor: mongodb::Cursor<NotificationPrefs>) -> Result<Vec<NotificationPrefs>> {
    let mut rows = vec![];
    while let Some(row) = cursor.next().await {
        match row {
            Ok(row) => rows.push(row),
            Err(error) => {
                revolt_config::capture_message(
                    &format!("Skipped an unreadable notification_prefs row: {error}"),
                    revolt_config::Level::Warning,
                );
            }
        }
    }
    Ok(rows)
}
