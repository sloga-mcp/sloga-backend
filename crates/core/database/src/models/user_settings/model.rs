use std::collections::HashMap;

use crate::{events::client::EventV1, Database, NotificationPrefs};

use revolt_result::Result;

pub type UserSettings = HashMap<String, (i64, String)>;

/// The settings key the client stores its notification preferences under
pub const NOTIFICATIONS_SETTINGS_KEY: &str = "notifications";

#[async_trait]
pub trait UserSettingsImpl {
    async fn set(self, db: &Database, user: &str) -> Result<()>;
}

#[async_trait]
impl UserSettingsImpl for UserSettings {
    async fn set(self, db: &Database, user: &str) -> Result<()> {
        db.set_user_settings(user, &self).await?;

        if let Some((_, raw)) = self.get(NOTIFICATIONS_SETTINGS_KEY) {
            sync_notification_prefs(db, user, raw).await;
        }

        EventV1::UserSettingsUpdate {
            id: user.to_string(),
            update: self,
        }
        .private(user.to_string())
        .await;

        Ok(())
    }
}

/// Rebuild the push copy of the user's notification setting from the value
/// just stored. A value that holds only defaults (or is not a JSON object,
/// which the client also reads as defaults) removes the copy. Best-effort:
/// the setting itself is already stored, so a failure here is reported and
/// never fails the request; the next write of the setting repairs it.
pub async fn sync_notification_prefs(db: &Database, user: &str, raw: &str) {
    let now = chrono::Utc::now().timestamp_millis();
    let result = match NotificationPrefs::from_settings_json(user, raw, now)
        .filter(|prefs| !prefs.is_default())
    {
        Some(prefs) => db.set_notification_prefs(&prefs).await,
        None => db.delete_notification_prefs(user).await,
    };

    if let Err(error) = result {
        revolt_config::capture_error(&error);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "01SETTINGSNOTIFYUSER000000";
    const SERVER: &str = "01SETTINGSNOTIFYSERVER0000";

    fn settings(key: &str, value: &str) -> UserSettings {
        let mut settings = UserSettings::new();
        settings.insert(key.to_string(), (1, value.to_string()));
        settings
    }

    /// Storing the notifications key writes the push copy; storing it back
    /// to defaults (or junk) removes it; storing other keys leaves it alone.
    #[tokio::test]
    async fn storing_notifications_keeps_the_push_copy_in_step() {
        database_test!(|db| async move {
            settings(
                NOTIFICATIONS_SETTINGS_KEY,
                &format!(r#"{{"server":{{"{SERVER}":"all"}}}}"#),
            )
            .set(&db, USER)
            .await
            .expect("set");
            let rows = db
                .fetch_notify_all_candidates(Some(SERVER), &[])
                .await
                .expect("candidates");
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].id, USER);

            settings("theme", "{}").set(&db, USER).await.expect("set");
            assert_eq!(
                db.fetch_notification_prefs(&[USER.to_string()])
                    .await
                    .expect("fetch")
                    .len(),
                1,
                "another key leaves the copy alone"
            );

            settings(NOTIFICATIONS_SETTINGS_KEY, "{}")
                .set(&db, USER)
                .await
                .expect("set");
            assert!(db
                .fetch_notification_prefs(&[USER.to_string()])
                .await
                .expect("fetch")
                .is_empty());

            settings(
                NOTIFICATIONS_SETTINGS_KEY,
                &format!(r#"{{"server":{{"{SERVER}":"all"}}}}"#),
            )
            .set(&db, USER)
            .await
            .expect("set");
            settings(NOTIFICATIONS_SETTINGS_KEY, "garbage")
                .set(&db, USER)
                .await
                .expect("set");
            assert!(db
                .fetch_notify_all_candidates(Some(SERVER), &[])
                .await
                .expect("candidates")
                .is_empty());
        });
    }
}
