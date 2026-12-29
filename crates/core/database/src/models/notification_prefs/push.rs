use std::collections::HashMap;

use revolt_models::v0::Channel;

use crate::{Database, NotificationPrefs, PushScope};

/// The users whose notification setting lets an @everyone or role mention in
/// `channel` through: not muted there and not at "none". A user with no
/// stored setting is let through (the default is "mention"), and so is
/// everyone when the settings cannot be read, which is the behaviour without
/// `features.push_follows_notify_settings`. Used by pushd's mass-mention
/// fan-out.
pub async fn mass_mention_push_allowed(
    db: &Database,
    channel: &Channel,
    users: &[String],
    now_ms: i64,
) -> Vec<String> {
    let Some(scope) = PushScope::from_channel(channel) else {
        return users.to_vec();
    };

    let prefs: HashMap<String, NotificationPrefs> = match db.fetch_notification_prefs(users).await {
        Ok(rows) => rows.into_iter().map(|row| (row.id.clone(), row)).collect(),
        Err(error) => {
            revolt_config::capture_error(&error);
            return users.to_vec();
        }
    };

    users
        .iter()
        .filter(|user| {
            prefs
                .get(*user)
                .is_none_or(|prefs| prefs.allows_mass_mention_push(&scope, now_ms))
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use revolt_models::v0::Channel;

    use super::mass_mention_push_allowed;
    use crate::NotificationPrefs;

    const NOW: i64 = 1_766_000_000_000;
    const SERVER: &str = "01MASSMENTIONSERVER0000000";
    const CHANNEL: &str = "01MASSMENTIONCHANNEL000000";

    fn channel() -> Channel {
        crate::Channel::TextChannel {
            id: CHANNEL.to_string(),
            server: SERVER.to_string(),
            name: "general".to_string(),
            description: None,
            icon: None,
            last_message_id: None,
            default_permissions: None,
            role_permissions: Default::default(),
            nsfw: false,
            spoiler: false,
            voice: None,
            slowmode: None,
            announcement: None,
            protected: false,
            protected_history: None,
            no_text: false,
        }
        .into()
    }

    /// Muted (server or channel) and "none" users get no @everyone or role
    /// push; "mention", "all", an expired mute and no setting at all do
    #[tokio::test]
    async fn mute_and_none_drop_a_mass_mention() {
        database_test!(|db| async move {
            let users: Vec<String> = [
                "U-SERVER-MUTED",
                "U-CHANNEL-MUTED",
                "U-NONE",
                "U-MENTION",
                "U-ALL",
                "U-MUTE-ENDED",
                "U-UNSET",
            ]
            .iter()
            .map(|id| format!("{id}-{}", ulid::Ulid::new()))
            .collect();

            let settings = [
                format!(r#"{{"server_mutes":{{"{SERVER}":{{}}}}}}"#),
                format!(r#"{{"channel_mutes":{{"{CHANNEL}":{{}}}}}}"#),
                format!(r#"{{"server":{{"{SERVER}":"none"}}}}"#),
                format!(r#"{{"server":{{"{SERVER}":"mention"}}}}"#),
                format!(r#"{{"channel":{{"{CHANNEL}":"all"}}}}"#),
                format!(
                    r#"{{"server_mutes":{{"{SERVER}":{{"until":{}}}}}}}"#,
                    NOW + 1
                ),
            ];
            for (user, raw) in users.iter().zip(&settings) {
                let prefs = NotificationPrefs::from_settings_json(user, raw, NOW).expect("prefs");
                db.set_notification_prefs(&prefs).await.expect("set prefs");
            }

            // The mute stored above ended just after it was read
            let allowed = mass_mention_push_allowed(&db, &channel(), &users, NOW + 10).await;
            assert_eq!(allowed, users[3..].to_vec());
        });
    }
}
