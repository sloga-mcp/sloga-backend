use revolt_result::Result;

use crate::NotificationPrefs;

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

/// The server-side copy of each user's synced notification setting, one row
/// per user (see [`NotificationPrefs`]). No event is sent for any of these
/// writes.
#[async_trait]
pub trait AbstractNotificationPrefs: Sync + Send {
    /// Store the user's copy, replacing any earlier one
    async fn set_notification_prefs(&self, prefs: &NotificationPrefs) -> Result<()>;

    /// Delete the user's copy; deleting a missing copy is not an error
    async fn delete_notification_prefs(&self, user_id: &str) -> Result<()>;

    /// The copies of these users; a user without one is left out
    async fn fetch_notification_prefs(&self, user_ids: &[String])
        -> Result<Vec<NotificationPrefs>>;

    /// Every copy that sets "all" on the server (when one is given) or on
    /// one of the channels. A candidate list only: the caller still works
    /// out the level in force (a channel override can lower a server's
    /// "all"), mutes, membership and permission. A row that cannot be read
    /// is reported and left out rather than failing the call
    async fn fetch_notify_all_candidates(
        &self,
        server_id: Option<&str>,
        channel_ids: &[String],
    ) -> Result<Vec<NotificationPrefs>>;
}

#[cfg(test)]
mod tests {
    use crate::{NotificationPrefs, NotifyLevel, PushScope, PushScopeKind};

    const NOW: i64 = 1_766_000_000_000;
    const U1: &str = "01NOTIFYUSER10000000000000";
    const U2: &str = "01NOTIFYUSER20000000000000";
    const U3: &str = "01NOTIFYUSER30000000000000";
    const S1: &str = "01NOTIFYSERVER100000000000";
    const S2: &str = "01NOTIFYSERVER200000000000";
    const C1: &str = "01NOTIFYCHANNEL10000000000";
    const C2: &str = "01NOTIFYCHANNEL20000000000";
    const T1: &str = "01NOTIFYTHREAD100000000000";
    const DM: &str = "01NOTIFYDM0000000000000000";

    fn prefs(user: &str, json: &str) -> NotificationPrefs {
        NotificationPrefs::from_settings_json(user, json, NOW).expect("a JSON object")
    }

    fn channel(id: &str, server: &str) -> PushScope {
        PushScope {
            kind: PushScopeKind::ServerChannel,
            channel: id.to_string(),
            parent: None,
            server: Some(server.to_string()),
        }
    }

    fn thread(id: &str, parent: &str, server: &str) -> PushScope {
        PushScope {
            kind: PushScopeKind::Thread,
            channel: id.to_string(),
            parent: Some(parent.to_string()),
            server: Some(server.to_string()),
        }
    }

    fn dm(id: &str) -> PushScope {
        PushScope {
            kind: PushScopeKind::Private,
            channel: id.to_string(),
            parent: None,
            server: None,
        }
    }

    #[test]
    fn parses_the_client_shape_and_indexes_the_all_ids() {
        let parsed = prefs(
            U1,
            &format!(
                r#"{{"server":{{"{S1}":"all","{S2}":"none"}},"channel":{{"{C1}":"mention","{C2}":"all"}},"server_mutes":{{}},"channel_mutes":{{}}}}"#
            ),
        );

        assert_eq!(parsed.id, U1);
        assert_eq!(parsed.all_servers, vec![S1.to_string()]);
        assert_eq!(parsed.all_channels, vec![C2.to_string()]);
        assert_eq!(parsed.server.get(S2), Some(&NotifyLevel::None));
        assert_eq!(parsed.channel.get(C1), Some(&NotifyLevel::Mention));
        assert!(!parsed.is_default());
    }

    #[test]
    fn unknown_levels_and_junk_are_dropped_and_non_objects_are_defaults() {
        let parsed = prefs(
            U1,
            &format!(r#"{{"server":{{"{S1}":"loud","{S2}":7}},"channel":"nope","extra":1}}"#),
        );
        assert!(parsed.is_default());
        assert!(parsed.all_servers.is_empty());

        assert!(NotificationPrefs::from_settings_json(U1, "not json", NOW).is_none());
        assert!(NotificationPrefs::from_settings_json(U1, "[1,2]", NOW).is_none());
        assert!(NotificationPrefs::from_settings_json(U1, "\"all\"", NOW).is_none());
    }

    #[test]
    fn legacy_muted_levels_become_mutes_without_an_end() {
        let parsed = prefs(
            U1,
            &format!(r#"{{"server":{{"{S1}":"muted"}},"channel":{{"{C1}":"muted"}}}}"#),
        );
        assert!(parsed.server.is_empty());
        assert!(parsed.channel.is_empty());
        assert_eq!(parsed.server_mutes.get(S1), Some(&None));
        assert_eq!(parsed.channel_mutes.get(C1), Some(&None));
        assert!(parsed.is_muted(&channel(C2, S1), NOW + 10_000_000));
        assert!(parsed.is_muted(&channel(C1, S2), NOW));
    }

    #[test]
    fn mutes_follow_the_client_until_rules() {
        let parsed = prefs(
            U1,
            &format!(
                r#"{{"server_mutes":{{"{S1}":{{}},"{S2}":{{"until":{}}}}},"channel_mutes":{{"{C1}":{{"until":{}}},"{C2}":{{"until":null}},"{T1}":true}}}}"#,
                NOW + 60_000,
                NOW - 1,
            ),
        );

        // No end
        assert_eq!(parsed.server_mutes.get(S1), Some(&None));
        // In the future: kept, then runs out
        assert_eq!(parsed.server_mutes.get(S2), Some(&Some(NOW + 60_000)));
        assert!(parsed.is_muted(&channel(C2, S2), NOW));
        assert!(!parsed.is_muted(&channel(C2, S2), NOW + 60_000));
        // Already over and `until: null` are dropped as the client does; a
        // truthy non-object has no `until`, so the client keeps it as a mute
        // without an end
        assert!(!parsed.channel_mutes.contains_key(C1));
        assert!(!parsed.channel_mutes.contains_key(C2));
        assert_eq!(parsed.channel_mutes.get(T1), Some(&None));
    }

    #[test]
    fn falsy_mutes_and_keys_that_are_not_ids_are_dropped() {
        let parsed = prefs(
            U1,
            &format!(
                r#"{{"server":{{"$where":"all","a.b":"all","{S1}":"all"}},"server_mutes":{{"{S2}":false,"{C1}":0,"{C2}":"","{T1}":null,"short":{{}}}},"channel_mutes":{{"{C1}":"yes","{C2}":[]}}}}"#
            ),
        );
        assert_eq!(parsed.all_servers, vec![S1.to_string()]);
        assert_eq!(parsed.server.len(), 1);
        assert!(parsed.server_mutes.is_empty());
        assert_eq!(parsed.channel_mutes.get(C1), Some(&None));
        assert_eq!(parsed.channel_mutes.get(C2), Some(&None));
    }

    #[test]
    fn a_map_keeps_at_most_two_thousand_entries() {
        let entries: Vec<String> = (0..2_500)
            .map(|n| format!(r#""01NOTIFYMANY{n:014}":"all""#))
            .collect();
        let parsed = prefs(U1, &format!(r#"{{"channel":{{{}}}}}"#, entries.join(",")));
        assert_eq!(parsed.channel.len(), 2_000);
        assert_eq!(parsed.all_channels.len(), 2_000);
    }

    #[test]
    fn level_inheritance_matches_compute_for_channel() {
        let empty = prefs(U1, "{}");
        assert_eq!(empty.level(&channel(C1, S1)), NotifyLevel::Mention);
        assert_eq!(empty.level(&thread(T1, C1, S1)), NotifyLevel::Mention);
        assert_eq!(empty.level(&dm(DM)), NotifyLevel::All);

        let server_all = prefs(U1, &format!(r#"{{"server":{{"{S1}":"all"}}}}"#));
        assert_eq!(server_all.level(&channel(C1, S1)), NotifyLevel::All);
        assert_eq!(server_all.level(&thread(T1, C1, S1)), NotifyLevel::All);
        assert_eq!(server_all.level(&channel(C1, S2)), NotifyLevel::Mention);

        // A channel override beats the server; a thread inherits its parent
        let lowered = prefs(
            U1,
            &format!(r#"{{"server":{{"{S1}":"all"}},"channel":{{"{C1}":"mention"}}}}"#),
        );
        assert_eq!(lowered.level(&channel(C1, S1)), NotifyLevel::Mention);
        assert_eq!(lowered.level(&channel(C2, S1)), NotifyLevel::All);
        assert_eq!(
            lowered.level_with_source(&thread(T1, C1, S1)),
            (NotifyLevel::Mention, false)
        );

        // The thread's own entry beats everything
        let own = prefs(
            U1,
            &format!(r#"{{"server":{{"{S1}":"none"}},"channel":{{"{C1}":"none","{T1}":"all"}}}}"#),
        );
        assert_eq!(
            own.level_with_source(&thread(T1, C1, S1)),
            (NotifyLevel::All, true)
        );

        // A DM can be lowered
        let quiet_dm = prefs(U1, &format!(r#"{{"channel":{{"{DM}":"mention"}}}}"#));
        assert_eq!(quiet_dm.level(&dm(DM)), NotifyLevel::Mention);
    }

    #[test]
    fn a_thread_is_muted_by_its_parent_and_its_server() {
        let parent = prefs(U1, &format!(r#"{{"channel_mutes":{{"{C1}":{{}}}}}}"#));
        assert!(parent.is_muted(&thread(T1, C1, S1), NOW));
        assert!(parent.is_muted(&channel(C1, S1), NOW));
        assert!(!parent.is_muted(&channel(C2, S1), NOW));

        let server = prefs(U1, &format!(r#"{{"server_mutes":{{"{S1}":{{}}}}}}"#));
        assert!(server.is_muted(&thread(T1, C1, S1), NOW));
        assert!(!server.is_muted(&dm(DM), NOW));
    }

    #[tokio::test]
    async fn set_fetch_candidates_and_delete() {
        database_test!(|db| async move {
            let u1 = prefs(U1, &format!(r#"{{"server":{{"{S1}":"all"}}}}"#));
            let u2 = prefs(U2, &format!(r#"{{"channel":{{"{C1}":"all"}}}}"#));
            let u3 = prefs(U3, &format!(r#"{{"server":{{"{S1}":"mention"}}}}"#));
            for row in [&u1, &u2, &u3] {
                db.set_notification_prefs(row).await.expect("set");
            }

            let ids = |mut rows: Vec<NotificationPrefs>| {
                let mut ids: Vec<String> = rows.drain(..).map(|row| row.id).collect();
                ids.sort();
                ids
            };

            assert_eq!(
                ids(db
                    .fetch_notify_all_candidates(Some(S1), &[C1.to_string()])
                    .await
                    .expect("candidates")),
                vec![U1.to_string(), U2.to_string()]
            );
            assert_eq!(
                ids(db
                    .fetch_notify_all_candidates(Some(S2), &[C2.to_string(), C1.to_string()])
                    .await
                    .expect("candidates")),
                vec![U2.to_string()]
            );
            assert!(db
                .fetch_notify_all_candidates(Some(S2), &[C2.to_string()])
                .await
                .expect("candidates")
                .is_empty());

            // A replace drops the old "all"
            let u1_off = prefs(U1, &format!(r#"{{"server":{{"{S1}":"mention"}}}}"#));
            db.set_notification_prefs(&u1_off).await.expect("replace");
            assert_eq!(
                ids(db
                    .fetch_notify_all_candidates(Some(S1), &[])
                    .await
                    .expect("candidates")),
                Vec::<String>::new()
            );

            let fetched = db
                .fetch_notification_prefs(&[U1.to_string(), U3.to_string(), "missing".to_string()])
                .await
                .expect("fetch");
            assert_eq!(ids(fetched.clone()), vec![U1.to_string(), U3.to_string()]);
            assert!(fetched.contains(&u1_off));
            assert!(fetched.contains(&u3));
            assert!(db
                .fetch_notification_prefs(&[])
                .await
                .expect("empty")
                .is_empty());

            // Without a server only the channel branch matches
            assert_eq!(
                ids(db
                    .fetch_notify_all_candidates(None, &[C1.to_string()])
                    .await
                    .expect("candidates")),
                vec![U2.to_string()]
            );

            db.delete_notification_prefs(U2).await.expect("delete");
            db.delete_notification_prefs(U2)
                .await
                .expect("delete again");
            assert!(db
                .fetch_notify_all_candidates(Some(S2), &[C1.to_string()])
                .await
                .expect("candidates")
                .is_empty());
        });
    }
}
