use crate::{Channel, FieldsChannel, PartialChannel, revolt_result::Result, util::ChunkedDatabaseGenerator, VoiceExpectation};
use iso8601_timestamp::Timestamp;
use revolt_permissions::OverrideField;

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

#[async_trait]
pub trait AbstractChannels: Sync + Send {
    /// Insert a new channel in the database
    async fn insert_channel(&self, channel: &Channel) -> Result<()>;

    /// Fetch a channel from the database
    async fn fetch_channel(&self, channel_id: &str) -> Result<Channel>;

    /// Fetch all channels from the database
    async fn fetch_channels<'a>(&self, ids: &'a [String]) -> Result<Vec<Channel>>;

    /// Fetch all threads hanging off a given parent channel
    async fn fetch_threads_by_parent(&self, parent_id: &str) -> Result<Vec<Channel>>;

    /// Fetch the ids of every thread (incl. forum posts, archived and locked ones) whose parent is in `parent_ids`
    async fn fetch_thread_ids_by_parents(&self, parent_ids: &[String]) -> Result<Vec<String>>;

    /// Fetch every non-archived thread that can auto-archive; excludes threads set to never auto-archive (`auto_archive_minutes == 0`) (used by the auto-archive daemon)
    async fn fetch_active_threads(&self) -> Result<Vec<Channel>>;

    /// Fetch all direct messages for a user
    async fn find_direct_messages(&self, user_id: &str) -> Result<Vec<Channel>>;

    /// Fetch every DirectMessage channel whose `_id >= cutoff_id` (used by the daily anti-spam
    /// scan). DM channel ids are ULIDs, so this is a range scan on the primary key; Groups and
    /// Saved Messages are excluded.
    async fn fetch_direct_messages_created_since(&self, cutoff_id: &str) -> Result<Vec<Channel>>;

    // Fetch all group dms for a user
    async fn find_group_message_channels(&self, user_id: &str) -> Result<ChunkedDatabaseGenerator<Channel>>;

    // Fetch saved messages channel
    async fn find_saved_messages_channel(&self, user_id: &str) -> Result<Channel>;

    // Fetch direct message channel (DM or Saved Messages)
    async fn find_direct_message_channel(&self, user_a: &str, user_b: &str) -> Result<Channel>;

    /// Insert a user to a group
    async fn add_user_to_group(&self, channel_id: &str, user_id: &str) -> Result<()>;

    /// Insert channel role permissions
    async fn set_channel_role_permission(
        &self,
        channel_id: &str,
        role_id: &str,
        permissions: OverrideField,
    ) -> Result<()>;

    // Update channel
    async fn update_channel(
        &self,
        id: &str,
        channel_id: &PartialChannel,
        remove: Vec<FieldsChannel>,
    ) -> Result<()>;

    /// `update_channel` in one atomic step that also returns the channel as
    /// stored immediately before the write. With
    /// [`VoiceExpectation::Stored`] it writes only while the channel's
    /// STORED `voice` is still the expected settings
    /// ([`crate::stored_voice_matches`]: user limit, switch, call encryption
    /// mode, guest setting; `None` = no voice settings).
    ///
    /// For an edit that writes `voice` whole from a copy it read earlier: a
    /// concurrent edit in between would otherwise be overwritten, its mode
    /// included. Stored `voice` differs: 400 `FailedValidation`
    /// ([`crate::VOICE_SETTINGS_CHANGED`]), nothing written. The protected
    /// rule of `update_channel` applies too (`ChannelProtected`); a missing
    /// channel is `NotFound`.
    async fn update_channel_if_voice(
        &self,
        id: &str,
        channel: &PartialChannel,
        remove: Vec<FieldsChannel>,
        expected: VoiceExpectation<'_>,
    ) -> Result<Channel>;

    /// Set `last_message_id` to `message_id` only if the stored id is missing or strictly older
    /// (ULIDs sort by time as plain strings). When `reopen_dm` is set, the same write also sets
    /// `active: true`. Returns whether this call advanced the pointer; `Ok(false)` when the stored
    /// id is equal or newer, the channel is Saved Messages, or the channel does not exist.
    /// `reopen_dm` is only meaningful for DirectMessage; callers pass it only for DMs.
    async fn set_last_message_id_if_newer(
        &self,
        channel_id: &str,
        message_id: &str,
        reopen_dm: bool,
    ) -> Result<bool>;

    // Remove a user from a group
    async fn remove_user_from_group(&self, channel_id: &str, user_id: &str) -> Result<()>;

    // Remove a user from all specified groups
    async fn remove_user_from_groups(&self, channel_ids: Vec<String>, user_id: &str) -> Result<()>;

    // Delete a channel
    async fn delete_channel(&self, channel_id: &Channel) -> Result<()>;

    /// Hold a thread's parent while it is not protected (decision 13 (W2)).
    /// `create_thread` calls it right after inserting the thread row. Mongo
    /// writes the parent (`$inc` of `txn_serial`, filtered on `protected`
    /// not being true), so a protect whose transaction read "no threads"
    /// before the insert write-conflicts and re-reads; Reference checks the
    /// flag under the `channels` lock, which protect holds throughout. A
    /// protected parent is `ChannelProtected`, a missing one `NotFound`.
    async fn hold_thread_parent_unprotected(&self, parent_id: &str) -> Result<()>;

    /// Ids of the channels whose `protected_history.wipe` is `Requested`
    /// (the `history_wipes` job, design 7.5 "S4"), ascending, strictly after
    /// `after`, at most `limit` (none when `limit <= 0`). Ids only; a row
    /// that cannot be read fails the page closed.
    async fn fetch_channel_ids_with_requested_wipe(
        &self,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<String>>;

    /// Move a text channel's wipe to `Done { at, count }`, only while the
    /// stored state is `requested`; returns whether this call wrote. A
    /// missing channel, or a wipe that is `none` or already `done`, is
    /// `Ok(false)` and nothing changes (design 2.1 "S4": the state only
    /// moves forward).
    async fn complete_history_wipe(
        &self,
        channel_id: &str,
        at: Timestamp,
        count: u64,
    ) -> Result<bool>;

    /// After a history wipe, set a text channel's `last_message_id` to
    /// `newest_remaining` (unset on `None`), only while the stored id is
    /// absent or at or below `boundary` (ULIDs compare as strings). A send
    /// above the boundary therefore wins and is never moved back. Returns
    /// whether the guard held; `Ok(false)` for a missing channel or one that
    /// is not a text channel.
    async fn reset_last_message_id_after_wipe(
        &self,
        channel_id: &str,
        boundary: &str,
        newest_remaining: Option<String>,
    ) -> Result<bool>;
}

#[cfg(test)]
mod tests {
    use crate::{Channel, PartialChannel};
    use ulid::Ulid;

    /// A ULID string whose timestamp part is `t`, so ids built from a larger `t` sort later.
    fn id(t: u64) -> String {
        Ulid::from_parts(t, 0).to_string()
    }

    /// Ids of three messages sent in order, checked to sort in that order.
    fn ordered_ids() -> (String, String, String) {
        let (id1, id2, id3) = (id(1_000), id(2_000), id(3_000));
        assert!(
            id1 < id2 && id2 < id3,
            "ULIDs must sort by time as plain strings"
        );
        assert!([&id1, &id2, &id3].iter().all(|id| id.len() == 26));
        (id1, id2, id3)
    }

    fn group_last_message_id(channel: Channel) -> Option<String> {
        match channel {
            Channel::Group {
                last_message_id, ..
            } => last_message_id,
            other => panic!("expected a Group channel, got {other:?}"),
        }
    }

    fn dm_state(channel: Channel) -> (bool, Option<String>) {
        match channel {
            Channel::DirectMessage {
                active,
                last_message_id,
                ..
            } => (active, last_message_id),
            other => panic!("expected a DirectMessage channel, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn last_message_id_only_moves_forward() {
        database_test!(|db| async move {
            let (id1, id2, id3) = ordered_ids();
            let group_id = "01LMIDGROUP".to_string();

            db.insert_channel(&Channel::Group {
                id: group_id.clone(),
                name: "test".to_string(),
                owner: "01LMIDOWNER".to_string(),
                description: None,
                recipients: vec!["01LMIDOWNER".to_string()],
                icon: None,
                last_message_id: None,
                permissions: None,
                nsfw: false,
                spoiler: false,
                voice: None,
                e2ee_only: false,
            })
            .await
            .unwrap();

            // The first id is written into a channel that has none yet.
            assert!(db
                .set_last_message_id_if_newer(&group_id, &id2, false)
                .await
                .unwrap());
            let stored = group_last_message_id(db.fetch_channel(&group_id).await.unwrap());
            assert_eq!(stored.as_deref(), Some(id2.as_str()));

            // An older id loses and leaves the stored id alone.
            assert!(!db
                .set_last_message_id_if_newer(&group_id, &id1, false)
                .await
                .unwrap());
            let stored = group_last_message_id(db.fetch_channel(&group_id).await.unwrap());
            assert_eq!(stored.as_deref(), Some(id2.as_str()));

            // The same id again does not count as an advance.
            assert!(!db
                .set_last_message_id_if_newer(&group_id, &id2, false)
                .await
                .unwrap());

            // A newer id wins.
            assert!(db
                .set_last_message_id_if_newer(&group_id, &id3, false)
                .await
                .unwrap());
            let stored = group_last_message_id(db.fetch_channel(&group_id).await.unwrap());
            assert_eq!(stored.as_deref(), Some(id3.as_str()));
        });
    }

    #[tokio::test]
    async fn last_message_id_dm_reopen_only_when_newer() {
        database_test!(|db| async move {
            let (id1, id2, id3) = ordered_ids();
            let dm_id = "01LMIDDM".to_string();

            db.insert_channel(&Channel::DirectMessage {
                id: dm_id.clone(),
                active: false,
                recipients: vec!["01LMIDUSERA".to_string(), "01LMIDUSERB".to_string()],
                last_message_id: None,
            })
            .await
            .unwrap();

            // A winning id reopens the DM in the same write.
            assert!(db
                .set_last_message_id_if_newer(&dm_id, &id2, true)
                .await
                .unwrap());
            let (active, stored) = dm_state(db.fetch_channel(&dm_id).await.unwrap());
            assert!(active, "a winning id must reopen the DM");
            assert_eq!(stored.as_deref(), Some(id2.as_str()));

            // The user closes the DM.
            db.update_channel(
                &dm_id,
                &PartialChannel {
                    active: Some(false),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .unwrap();

            // A stale id arriving after the close must not reopen it.
            assert!(!db
                .set_last_message_id_if_newer(&dm_id, &id1, true)
                .await
                .unwrap());
            let (active, stored) = dm_state(db.fetch_channel(&dm_id).await.unwrap());
            assert!(!active, "a losing id must not reopen a closed DM");
            assert_eq!(stored.as_deref(), Some(id2.as_str()));

            // A newer message reopens it.
            assert!(db
                .set_last_message_id_if_newer(&dm_id, &id3, true)
                .await
                .unwrap());
            let (active, stored) = dm_state(db.fetch_channel(&dm_id).await.unwrap());
            assert!(active, "a newer id must reopen the DM");
            assert_eq!(stored.as_deref(), Some(id3.as_str()));
        });
    }

    #[tokio::test]
    async fn last_message_id_skips_missing_and_saved_messages() {
        database_test!(|db| async move {
            let (id1, _, _) = ordered_ids();

            // The `Ok(false)` returns below are the real assertions. Fetching the channel
            // back could not show a stray `last_message_id` key written into a Mongo
            // document, because serde ignores unknown keys when it reads the channel.
            assert!(!db
                .set_last_message_id_if_newer("does-not-exist", &id1, false)
                .await
                .expect("a missing channel is Ok(false), not an error"));

            let saved_id = "01LMIDSAVED".to_string();
            db.insert_channel(&Channel::SavedMessages {
                id: saved_id.clone(),
                user: "01LMIDUSERA".to_string(),
            })
            .await
            .unwrap();

            assert!(!db
                .set_last_message_id_if_newer(&saved_id, &id1, false)
                .await
                .expect("Saved Messages is Ok(false), not an error"));
        });
    }

    fn tidbp_text_channel(id: &str) -> Channel {
        Channel::TextChannel {
            id: id.to_string(),
            server: "01TIDBPSERVER".to_string(),
            name: "text".to_string(),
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
        }
    }

    fn tidbp_thread(id: &str, parent: &str, archived: bool, locked: bool) -> Channel {
        Channel::Thread {
            id: id.to_string(),
            server: "01TIDBPSERVER".to_string(),
            parent_channel: parent.to_string(),
            name: "thread".to_string(),
            creator: "01TIDBPCREATOR".to_string(),
            origin_message_id: None,
            last_message_id: None,
            archived,
            archived_timestamp: None,
            auto_archive_minutes: Channel::default_auto_archive_minutes(),
            locked,
            applied_tags: vec![],
        }
    }

    #[tokio::test]
    async fn thread_ids_by_parents_includes_archived_locked_and_forum_posts() {
        database_test!(|db| async move {
            let (p1, p2, p3) = ("01TIDBPPARENT1", "01TIDBPPARENT2", "01TIDBPPARENT3");
            let (t1, t2, t3, t4) = (
                "01TIDBPTHREAD1",
                "01TIDBPTHREAD2",
                "01TIDBPTHREAD3",
                "01TIDBPTHREAD4",
            );

            db.insert_channel(&tidbp_text_channel(p1)).await.unwrap();
            db.insert_channel(&Channel::Forum {
                id: p2.to_string(),
                server: "01TIDBPSERVER".to_string(),
                name: "forum".to_string(),
                description: None,
                icon: None,
                last_message_id: None,
                default_permissions: None,
                role_permissions: Default::default(),
                nsfw: false,
                spoiler: false,
                tags: vec![],
                require_tag: false,
                default_sort: Default::default(),
                force_sort: false,
                default_layout: Default::default(),
                default_auto_archive_minutes: Channel::default_forum_auto_archive_minutes(),
            })
            .await
            .unwrap();
            db.insert_channel(&tidbp_text_channel(p3)).await.unwrap();

            db.insert_channel(&tidbp_thread(t1, p1, false, false))
                .await
                .unwrap();
            db.insert_channel(&tidbp_thread(t2, p1, true, true))
                .await
                .unwrap();
            db.insert_channel(&tidbp_thread(t3, p2, false, false))
                .await
                .unwrap();
            db.insert_channel(&tidbp_thread(t4, p3, false, false))
                .await
                .unwrap();

            // A dangling parent id must neither error nor match anything.
            let mut got = db
                .fetch_thread_ids_by_parents(&[
                    p1.to_string(),
                    p2.to_string(),
                    "01TIDBPDANGLINGPARENT".to_string(),
                ])
                .await
                .expect("thread id lookup must succeed");
            got.sort();
            assert_eq!(
                got,
                vec![t1.to_string(), t2.to_string(), t3.to_string()],
                "expected every thread under P1 and P2, archived/locked and forum posts included, and nothing under P3"
            );

            assert!(
                db.fetch_thread_ids_by_parents(&[])
                    .await
                    .expect("an empty parent list is Ok, not an error")
                    .is_empty(),
                "an empty parent list must return no ids"
            );
        });
    }

    #[tokio::test]
    async fn direct_messages_created_since_only_returns_newer_dms() {
        database_test!(|db| async move {
            let old_ms = 1_600_000_000_000;
            let cutoff_ms = 1_700_000_000_000;
            let new_ms = 1_750_000_000_000;
            let cutoff = Ulid::from_parts(cutoff_ms, 0).to_string();
            let old_dm = Ulid::from_parts(old_ms, 1).to_string();
            let new_dm = Ulid::from_parts(new_ms, 1).to_string();
            let group = Ulid::from_parts(new_ms, 2).to_string();
            let saved = Ulid::from_parts(new_ms, 3).to_string();
            assert!(old_dm < cutoff && cutoff < new_dm);

            for dm_id in [&old_dm, &new_dm, &cutoff] {
                db.insert_channel(&Channel::DirectMessage {
                    id: dm_id.clone(),
                    active: true,
                    recipients: vec!["01DMCSUSERA".to_string(), "01DMCSUSERB".to_string()],
                    last_message_id: None,
                })
                .await
                .unwrap();
            }

            db.insert_channel(&Channel::Group {
                id: group.clone(),
                name: "group".to_string(),
                owner: "01DMCSUSERA".to_string(),
                description: None,
                recipients: vec!["01DMCSUSERA".to_string(), "01DMCSUSERB".to_string()],
                icon: None,
                last_message_id: None,
                permissions: None,
                nsfw: false,
                spoiler: false,
                voice: None,
                e2ee_only: false,
            })
            .await
            .unwrap();

            db.insert_channel(&Channel::SavedMessages {
                id: saved.clone(),
                user: "01DMCSUSERA".to_string(),
            })
            .await
            .unwrap();

            let mut got: Vec<String> = db
                .fetch_direct_messages_created_since(&cutoff)
                .await
                .expect("the DM scan must succeed")
                .iter()
                .map(|channel| channel.id().to_string())
                .collect();
            got.sort();

            // The cutoff is inclusive; the older DM, the Group and Saved Messages are left out.
            assert_eq!(
                got,
                vec![cutoff.clone(), new_dm.clone()],
                "expected only the DMs at or after the cutoff"
            );
        });
    }

    /// Mongo's `txn_serial` of a channel document (`None`: never written);
    /// always `None` under REFERENCE, which has no such counter
    async fn channel_txn_serial(db: &crate::Database, channel_id: &str) -> Option<i64> {
        match db {
            crate::Database::Reference(_) => None,
            #[cfg(feature = "mongodb")]
            crate::Database::MongoDb(mongo) => mongo
                .col::<bson::Document>("channels")
                .find_one(doc! { "_id": channel_id })
                .await
                .unwrap()
                .expect("channel document")
                .get_i64("txn_serial")
                .ok(),
        }
    }

    /// Decision 13 (W2): an unprotected parent is held (Mongo writes its
    /// `txn_serial`), a protected one is refused with `ChannelProtected` and
    /// left unwritten, a missing one is `NotFound`.
    ///
    /// Controls: the `"protected": { "$ne": true }` filter dropped
    /// (MongoDB), the `is_protected()` arm dropped (Reference).
    #[tokio::test]
    async fn thread_parent_hold_refuses_a_protected_parent() {
        database_test!(|db| async move {
            use revolt_result::ErrorType;

            let (open, protected) = ("01HOLDOPENPARENT", "01HOLDPROTECTEDPARENT");
            db.insert_channel(&tidbp_text_channel(open)).await.unwrap();
            let mut stored = tidbp_text_channel(protected);
            if let Channel::TextChannel {
                protected: flag, ..
            } = &mut stored
            {
                *flag = true;
            }
            db.insert_channel(&stored).await.unwrap();

            let mongo = !matches!(db, crate::Database::Reference(_));
            let serial = |n: i64| mongo.then_some(n);

            assert_eq!(channel_txn_serial(&db, open).await, None);
            db.hold_thread_parent_unprotected(open)
                .await
                .expect("an unprotected parent is held");
            assert_eq!(channel_txn_serial(&db, open).await, serial(1));
            db.hold_thread_parent_unprotected(open)
                .await
                .expect("and held again");
            assert_eq!(channel_txn_serial(&db, open).await, serial(2));
            assert!(!db.fetch_channel(open).await.unwrap().is_protected());

            let result = db.hold_thread_parent_unprotected(protected).await;
            assert!(
                matches!(
                    &result,
                    Err(error) if matches!(error.error_type, ErrorType::ChannelProtected)
                ),
                "a protected parent: {result:?}"
            );
            assert_eq!(
                channel_txn_serial(&db, protected).await,
                None,
                "a refused hold writes nothing"
            );
            assert!(db.fetch_channel(protected).await.unwrap().is_protected());

            let result = db
                .hold_thread_parent_unprotected("01HOLDMISSINGPARENT")
                .await;
            assert!(
                matches!(
                    &result,
                    Err(error) if matches!(error.error_type, ErrorType::NotFound)
                ),
                "a missing parent: {result:?}"
            );
        });
    }

    /// Whole milliseconds: Mongo stores a `Timestamp` in milliseconds
    fn wipe_at(ms: i64) -> iso8601_timestamp::Timestamp {
        iso8601_timestamp::Timestamp::UNIX_EPOCH
            .checked_add(iso8601_timestamp::Duration::milliseconds(ms))
            .expect("timestamp")
    }

    fn requested() -> crate::HistoryWipe {
        crate::HistoryWipe::Requested {
            at: wipe_at(1_790_812_800_000),
            by: "01WIPEOWNER".to_string(),
        }
    }

    /// The boundary every wipe channel below carries
    fn boundary() -> String {
        id(5_000)
    }

    /// A protected text channel with `last_message_id`, carrying
    /// `protected_history` with `wipe` when it is `Some`
    fn wipe_channel(
        channel_id: &str,
        last: Option<&str>,
        wipe: Option<crate::HistoryWipe>,
    ) -> Channel {
        let mut channel = tidbp_text_channel(channel_id);
        if let Channel::TextChannel {
            last_message_id,
            protected,
            protected_history,
            ..
        } = &mut channel
        {
            *last_message_id = last.map(str::to_string);
            *protected = true;
            *protected_history = wipe.map(|wipe| {
                Box::new(crate::ProtectedHistory {
                    boundary: boundary(),
                    wipe,
                })
            });
        }
        channel
    }

    /// Whether the stored `protected_history.wipe.at` is a BSON Int64
    /// (MongoDB); always `None` under REFERENCE, which stores the typed value
    async fn stored_wipe_at_is_int64(db: &crate::Database, channel_id: &str) -> Option<bool> {
        match db {
            crate::Database::Reference(_) => None,
            #[cfg(feature = "mongodb")]
            crate::Database::MongoDb(mongo) => {
                let row = mongo
                    .col::<bson::Document>("channels")
                    .find_one(doc! { "_id": channel_id })
                    .await
                    .unwrap()
                    .expect("channel document");
                let at = row
                    .get_document("protected_history")
                    .and_then(|history| history.get_document("wipe"))
                    .expect("a stored wipe")
                    .get("at")
                    .expect("a stored wipe.at");
                Some(matches!(at, bson::Bson::Int64(_)))
            }
        }
    }

    /// The `history_wipes` job's page: only channels whose wipe is
    /// `requested`, ascending, strictly after `after`, at most `limit`.
    ///
    /// Control: the `requested` filter dropped (each driver).
    #[tokio::test]
    async fn requested_wipes_are_paged_in_id_order() {
        database_test!(|db| async move {
            use crate::HistoryWipe;

            let ids: Vec<String> = (1..=6).map(|n| id(10_000 + n)).collect();
            let done = HistoryWipe::Done {
                at: wipe_at(1_790_900_000_000),
                count: 4,
            };
            // Interleaved in id order, so a page that ignored the state
            // would differ; inserted newest first
            let rows = [
                (0, Some(requested())),
                (1, Some(HistoryWipe::None)),
                (2, Some(requested())),
                (3, Some(done)),
                (4, None),
                (5, Some(requested())),
            ];
            for (n, wipe) in rows.into_iter().rev() {
                db.insert_channel(&wipe_channel(&ids[n], None, wipe))
                    .await
                    .unwrap();
            }
            let page = |after: Option<usize>, limit: i64| {
                let db = db.clone();
                let after = after.map(|n| ids[n].clone());
                async move {
                    db.fetch_channel_ids_with_requested_wipe(after.as_deref(), limit)
                        .await
                        .expect("the page must succeed")
                }
            };
            let want = |ns: &[usize]| ns.iter().map(|n| ids[*n].clone()).collect::<Vec<_>>();

            assert_eq!(page(None, 10).await, want(&[0, 2, 5]));
            assert_eq!(page(None, 2).await, want(&[0, 2]));
            assert_eq!(page(Some(2), 2).await, want(&[5]));
            assert_eq!(page(Some(5), 2).await, want(&[]));
            // After an id that is not itself requested
            assert_eq!(page(Some(1), 1).await, want(&[2]));
            assert_eq!(page(None, 0).await, want(&[]));
        });
    }

    /// `complete_history_wipe` writes `Done { at, count }` once, only over a
    /// stored `requested`: a second call, and a call on a channel whose wipe
    /// is `none` or `done`, one with no `protected_history` or a missing
    /// channel, is `false` and changes nothing. The row decodes as the typed
    /// `Channel`; on MongoDB `at` stays Int64 unix ms, the encoding of the
    /// `Requested` write it replaces.
    ///
    /// Control: the `requested` filter dropped (each driver).
    #[tokio::test]
    async fn a_requested_wipe_completes_once() {
        database_test!(|db| async move {
            use crate::HistoryWipe;

            let mongo = !matches!(db, crate::Database::Reference(_));
            let channel = id(20_001);
            db.insert_channel(&wipe_channel(&channel, None, Some(requested())))
                .await
                .unwrap();
            assert_eq!(
                stored_wipe_at_is_int64(&db, &channel).await,
                mongo.then_some(true),
                "the Requested row stores Int64 unix ms"
            );

            let at = wipe_at(1_790_900_000_000);
            assert!(db
                .complete_history_wipe(&channel, at, 42)
                .await
                .expect("complete"));
            let done = wipe_channel(&channel, None, Some(HistoryWipe::Done { at, count: 42 }));
            assert_eq!(db.fetch_channel(&channel).await.unwrap(), done);
            assert_eq!(
                stored_wipe_at_is_int64(&db, &channel).await,
                mongo.then_some(true),
                "Done stores `at` as the Requested write does"
            );

            // Once only
            assert!(!db
                .complete_history_wipe(&channel, wipe_at(1_790_999_000_000), 99)
                .await
                .expect("complete again"));
            assert_eq!(db.fetch_channel(&channel).await.unwrap(), done);

            // Never over another state
            let others = [
                (2, Some(HistoryWipe::None)),
                (
                    3,
                    Some(HistoryWipe::Done {
                        at: wipe_at(1_790_000_000_000),
                        count: 7,
                    }),
                ),
                (4, None),
            ];
            for (n, wipe) in others {
                let other = id(20_000 + n);
                let row = wipe_channel(&other, None, wipe);
                db.insert_channel(&row).await.unwrap();
                assert!(
                    !db.complete_history_wipe(&other, at, 1)
                        .await
                        .expect("complete other"),
                    "{row:?}"
                );
                assert_eq!(db.fetch_channel(&other).await.unwrap(), row);
            }
            assert!(!db
                .complete_history_wipe("01MISSINGWIPECHANNEL", at, 1)
                .await
                .expect("a missing channel is Ok(false)"));
        });
    }

    /// `reset_last_message_id_after_wipe` resets the pointer while the stored
    /// id is absent or at or below the boundary (to the newest remaining
    /// row, or none), and refuses once a send above the boundary has moved
    /// it there.
    ///
    /// Control: the `<= boundary` guard dropped (each driver).
    #[tokio::test]
    async fn last_message_id_resets_only_at_or_below_the_boundary() {
        database_test!(|db| async move {
            let b = boundary();
            let (older, below) = (id(1_000), id(4_000));
            let above = id(9_000);
            let last = |db: crate::Database, channel: String| async move {
                match db.fetch_channel(&channel).await.unwrap() {
                    Channel::TextChannel {
                        last_message_id, ..
                    } => last_message_id,
                    other => panic!("{other:?}"),
                }
            };

            // Below B: reset to the newest remaining row
            let a = id(30_001);
            db.insert_channel(&wipe_channel(&a, Some(&below), Some(requested())))
                .await
                .unwrap();
            assert!(db
                .reset_last_message_id_after_wipe(&a, &b, Some(older.clone()))
                .await
                .unwrap());
            assert_eq!(last(db.clone(), a.clone()).await, Some(older.clone()));

            // At B, with no row left: unset
            let c = id(30_002);
            db.insert_channel(&wipe_channel(&c, Some(&b), Some(requested())))
                .await
                .unwrap();
            assert!(db
                .reset_last_message_id_after_wipe(&c, &b, None)
                .await
                .unwrap());
            assert_eq!(last(db.clone(), c.clone()).await, None);

            // Absent: set
            let d = id(30_003);
            db.insert_channel(&wipe_channel(&d, None, Some(requested())))
                .await
                .unwrap();
            assert!(db
                .reset_last_message_id_after_wipe(&d, &b, Some(older.clone()))
                .await
                .unwrap());
            assert_eq!(last(db.clone(), d.clone()).await, Some(older.clone()));

            // Above B: a send won; never moved back
            let e = id(30_004);
            db.insert_channel(&wipe_channel(&e, Some(&above), Some(requested())))
                .await
                .unwrap();
            for newest in [Some(older.clone()), None] {
                assert!(!db
                    .reset_last_message_id_after_wipe(&e, &b, newest)
                    .await
                    .unwrap());
                assert_eq!(last(db.clone(), e.clone()).await, Some(above.clone()));
            }

            assert!(!db
                .reset_last_message_id_after_wipe("01MISSINGWIPECHANNEL", &b, None)
                .await
                .expect("a missing channel is Ok(false)"));
        });
    }
}
