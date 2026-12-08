use revolt_result::Result;

use crate::ChannelUnread;

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

/// The pointers `advance_dm_status` writes: delivered is lifted to at least
/// opened, and `None` stays `None`. Shared by both drivers so they agree.
pub(crate) fn dm_status_targets<'a>(
    delivered: Option<&'a str>,
    opened: Option<&'a str>,
) -> (Option<&'a str>, Option<&'a str>) {
    let delivered = match (delivered, opened) {
        (Some(delivered), Some(opened)) => Some(delivered.max(opened)),
        (delivered, opened) => delivered.or(opened),
    };
    (delivered, opened)
}

/// Channel unread storage.
///
/// The write methods (`acknowledge_message`, `acknowledge_channels`,
/// `advance_dm_status`, `add_mention_to_unread` and
/// `add_mention_to_many_unreads`) leave no row
/// for a channel that does not exist and still return `Ok`
/// (`acknowledge_message` returns `Ok(None)`), so a write racing a channel
/// delete cannot resurrect an unread for it.
#[async_trait]
pub trait AbstractChannelUnreads: Sync + Send {
    /// Acknowledge a message, and returns updated channel unread.
    ///
    /// Returns `Ok(None)` if the channel does not exist.
    async fn acknowledge_message(
        &self,
        channel_id: &str,
        user_id: &str,
        message_id: &str,
    ) -> Result<Option<ChannelUnread>>;

    /// Acknowledge many channels.
    ///
    /// WARNING: on MongoDB this DELETES each row and inserts a fresh one
    /// holding only `last_id`, so it wipes the row's mentions AND its message
    /// status pointers (`delivered_to`, `opened_to`). Never call it for a 1:1
    /// direct message; use `acknowledge_message` there, which keeps them.
    async fn acknowledge_channels(&self, user_id: &str, channel_ids: &[String]) -> Result<()>;

    /// Move a user's message status pointers in a 1:1 direct message forward.
    ///
    /// Each pointer becomes the greater of its stored value and the one
    /// given (ULIDs, compared as strings); a pointer never moves back.
    /// `delivered_to` is lifted to at least `opened_to` (a message opened
    /// was also delivered). `None` leaves that pointer alone. The row is
    /// created if missing, and every other field of an existing row
    /// (`last_id`, `mentions`) is left untouched.
    ///
    /// The caller validates the ids (shape, and not past the channel's
    /// newest message) and decides whether pointers may be written at all.
    ///
    /// Returns the row after the write, or `Ok(None)` if the channel does
    /// not exist (then no row is left behind, as for the other writes).
    async fn advance_dm_status(
        &self,
        channel_id: &str,
        user_id: &str,
        delivered: Option<&str>,
        opened: Option<&str>,
    ) -> Result<Option<ChannelUnread>>;

    /// Add a mention.
    async fn add_mention_to_unread<'a>(
        &self,
        channel_id: &str,
        user_id: &str,
        message_ids: &[String],
    ) -> Result<()>;

    /// Add a mention.
    async fn add_mention_to_many_unreads<'a>(
        &self,
        channel_id: &str,
        user_ids: &[String],
        message_ids: &[String],
    ) -> Result<()>;

    /// Fetch all unreads with mentions for a user.
    async fn fetch_unread_mentions(&self, user_id: &str) -> Result<Vec<ChannelUnread>>;

    /// Fetch all channel unreads for a user.
    async fn fetch_unreads(&self, user_id: &str) -> Result<Vec<ChannelUnread>>;

    /// Fetch unread for a specific user in a channel.
    async fn fetch_unread(&self, user_id: &str, channel_id: &str) -> Result<Option<ChannelUnread>>;

    /// Remove `message_ids` from the mentions of every unread row of one
    /// channel (the `history_wipes` job, design 7.5 "S4"). Other channels'
    /// rows and other ids are left alone; a row whose mentions empty keeps
    /// an empty list, as the MongoDB `$pull` of `acknowledge_message` does.
    async fn remove_mentions_of_messages(
        &self,
        channel_id: &str,
        message_ids: &[String],
    ) -> Result<()>;

    /// Remove every unread row of one user, in every channel (a guest that
    /// is being removed). Other users' rows are left alone, and a user with
    /// no rows is `Ok`.
    async fn delete_unreads_for_user(&self, user_id: &str) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use crate::Channel;

    // A thread, because the MongoDB `delete_channel` looks up the server of a
    // text channel (or forum) and these tests have no server.
    fn thread(id: &str) -> Channel {
        Channel::Thread {
            id: id.to_string(),
            server: new_id(),
            parent_channel: new_id(),
            name: "thread".to_string(),
            creator: new_id(),
            origin_message_id: None,
            last_message_id: None,
            archived: false,
            archived_timestamp: None,
            auto_archive_minutes: 0,
            locked: false,
            applied_tags: vec![],
        }
    }

    fn new_id() -> String {
        ulid::Ulid::new().to_string()
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn mention_after_channel_delete_leaves_no_unread() {
        database_test!(|db| async move {
            let id = new_id();
            let user = new_id();
            let channel = thread(&id);
            db.insert_channel(&channel).await.unwrap();
            db.delete_channel(&channel).await.unwrap();

            db.add_mention_to_unread(&id, &user, &[new_id()])
                .await
                .unwrap();

            assert!(db.fetch_unread(&user, &id).await.unwrap().is_none());
            assert!(db.fetch_unread_mentions(&user).await.unwrap().is_empty());
        });
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn many_mentions_after_channel_delete_leave_no_unread() {
        database_test!(|db| async move {
            let id = new_id();
            let user = new_id();
            let channel = thread(&id);
            db.insert_channel(&channel).await.unwrap();
            db.delete_channel(&channel).await.unwrap();

            // One user only: a multi-user `$in` upsert is a separate quirk.
            db.add_mention_to_many_unreads(&id, std::slice::from_ref(&user), &[new_id()])
                .await
                .unwrap();

            assert!(db.fetch_unread(&user, &id).await.unwrap().is_none());
            assert!(db.fetch_unread_mentions(&user).await.unwrap().is_empty());
        });
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn ack_after_channel_delete_leaves_no_unread() {
        database_test!(|db| async move {
            let id = new_id();
            let user = new_id();
            let channel = thread(&id);
            db.insert_channel(&channel).await.unwrap();
            db.delete_channel(&channel).await.unwrap();

            let unread = db.acknowledge_message(&id, &user, &new_id()).await.unwrap();

            assert!(unread.is_none());
            assert!(db.fetch_unread(&user, &id).await.unwrap().is_none());
        });
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn ack_channels_after_channel_delete_leaves_no_unread() {
        database_test!(|db| async move {
            let live = new_id();
            let deleted = new_id();
            let user = new_id();
            db.insert_channel(&thread(&live)).await.unwrap();
            let deleted_channel = thread(&deleted);
            db.insert_channel(&deleted_channel).await.unwrap();
            db.delete_channel(&deleted_channel).await.unwrap();

            db.acknowledge_channels(&user, &[live.clone(), deleted.clone()])
                .await
                .unwrap();

            assert!(db.fetch_unread(&user, &live).await.unwrap().is_some());
            assert!(db.fetch_unread(&user, &deleted).await.unwrap().is_none());
        });
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn first_mention_creates_unread_for_live_channel() {
        database_test!(|db| async move {
            let id = new_id();
            let user = new_id();
            let message = new_id();
            db.insert_channel(&thread(&id)).await.unwrap();

            // A single call: the reference driver replaces mentions while the
            // MongoDB driver appends, so a second call would diverge.
            db.add_mention_to_unread(&id, &user, std::slice::from_ref(&message))
                .await
                .unwrap();

            let unread = db.fetch_unread(&user, &id).await.unwrap();
            assert_eq!(unread.and_then(|u| u.mentions), Some(vec![message]));
        });
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn delete_channel_purges_existing_unreads() {
        database_test!(|db| async move {
            let id = new_id();
            let user = new_id();
            let channel = thread(&id);
            db.insert_channel(&channel).await.unwrap();

            db.add_mention_to_unread(&id, &user, &[new_id()])
                .await
                .unwrap();
            assert!(db.fetch_unread(&user, &id).await.unwrap().is_some());
            db.delete_channel(&channel).await.unwrap();

            assert!(db.fetch_unread(&user, &id).await.unwrap().is_none());
        });
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn ack_creates_unread_for_live_channel() {
        database_test!(|db| async move {
            let id = new_id();
            let user = new_id();
            let message = new_id();
            db.insert_channel(&thread(&id)).await.unwrap();

            let unread = db.acknowledge_message(&id, &user, &message).await.unwrap();
            assert_eq!(unread.and_then(|u| u.last_id), Some(message.clone()));

            let stored = db.fetch_unread(&user, &id).await.unwrap();
            assert_eq!(stored.and_then(|u| u.last_id), Some(message));
        });
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn many_mentions_create_unread_for_live_channel() {
        database_test!(|db| async move {
            let id = new_id();
            let user = new_id();
            let message = new_id();
            db.insert_channel(&thread(&id)).await.unwrap();

            // A single call: the reference driver replaces mentions while the
            // MongoDB driver appends, so a second call would diverge.
            db.add_mention_to_many_unreads(
                &id,
                std::slice::from_ref(&user),
                std::slice::from_ref(&message),
            )
            .await
            .unwrap();

            let unread = db.fetch_unread(&user, &id).await.unwrap();
            assert_eq!(unread.and_then(|u| u.mentions), Some(vec![message]));
        });
    }

    /// Three message ids in increasing order (fixed, so the order does not
    /// depend on two `Ulid::new()` calls landing in different milliseconds)
    const M1: &str = "01JAAAAAAAAAAAAAAAAAAAAAA1";
    const M2: &str = "01JAAAAAAAAAAAAAAAAAAAAAA2";
    const M3: &str = "01JAAAAAAAAAAAAAAAAAAAAAA3";

    fn pointers(unread: Option<crate::ChannelUnread>) -> (Option<String>, Option<String>) {
        unread
            .map(|u| (u.delivered_to, u.opened_to))
            .unwrap_or_default()
    }

    fn some(id: &str) -> Option<String> {
        Some(id.to_string())
    }

    /// Message status pointers only move forward, and opening a message
    /// lifts delivered to it.
    ///
    /// Controls: `$max` swapped for `$set` (Mongo) / the `new > stored`
    /// guard dropped (Reference); the delivered lift dropped.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn dm_status_pointers_only_move_forward() {
        database_test!(|db| async move {
            let id = new_id();
            let user = new_id();
            db.insert_channel(&thread(&id)).await.unwrap();

            let row = db.advance_dm_status(&id, &user, None, Some(M2)).await;
            assert_eq!(pointers(row.unwrap()), (some(M2), some(M2)), "opened lifts delivered");

            // An older open (mark unread acks an older id) moves nothing back
            let row = db.advance_dm_status(&id, &user, None, Some(M1)).await;
            assert_eq!(pointers(row.unwrap()), (some(M2), some(M2)));

            let row = db.advance_dm_status(&id, &user, Some(M3), None).await;
            assert_eq!(pointers(row.unwrap()), (some(M3), some(M2)));

            let row = db.advance_dm_status(&id, &user, Some(M1), Some(M1)).await;
            assert_eq!(pointers(row.unwrap()), (some(M3), some(M2)));

            let stored = db.fetch_unread(&user, &id).await.unwrap();
            assert_eq!(pointers(stored), (some(M3), some(M2)));
        });
    }

    /// Two status writes racing for a row that does not exist yet (a
    /// delivered report and an opened ack arriving together) both succeed and
    /// both land: the loser of the insert is retried, not failed with a
    /// duplicate key. Many fresh rows at once, two writers each, so the race
    /// is actually run.
    ///
    /// Control (MongoDB): no retry of the duplicate key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::disallowed_methods)]
    async fn dm_status_racing_first_writes_both_land() {
        database_test!(|db| async move {
            let user = new_id();
            let channels: Vec<String> = (0..64).map(|_| new_id()).collect();
            for id in &channels {
                db.insert_channel(&thread(id)).await.unwrap();
            }

            let mut writers = Vec::new();
            for id in &channels {
                for (delivered, opened) in [(Some(M1), None), (None, Some(M2))] {
                    let (db, id, user) = (db.clone(), id.clone(), user.clone());
                    writers.push(tokio::spawn(async move {
                        db.advance_dm_status(&id, &user, delivered, opened).await
                    }));
                }
            }
            for writer in writers {
                assert!(writer.await.unwrap().is_ok(), "a racing write failed");
            }

            let rows = rows_by_channel(&db, &user).await;
            assert_eq!(rows.len(), channels.len());
            for id in &channels {
                assert_eq!(rows[id].len(), 1, "twin rows for {id}: {:?}", rows[id]);
                let stored = db.fetch_unread(&user, id).await.unwrap();
                assert_eq!(pointers(stored), (some(M2), some(M2)), "{id}");
            }
        });
    }

    /// A user's rows, grouped by channel. `fetch_unread` returns one row and
    /// would hide a twin (a second row for the same channel and user);
    /// `fetch_unreads` returns them all, as the client gets them.
    async fn rows_by_channel(
        db: &crate::Database,
        user: &str,
    ) -> std::collections::HashMap<String, Vec<crate::ChannelUnread>> {
        let mut rows = std::collections::HashMap::<String, Vec<crate::ChannelUnread>>::new();
        for row in db.fetch_unreads(user).await.unwrap() {
            rows.entry(row.id.channel.clone()).or_default().push(row);
        }
        rows
    }

    /// Rounds of fresh channels for the race tests below, so the race is
    /// actually run many times
    const RACE_ROUNDS: usize = 4;
    const RACE_CHANNELS: usize = 64;

    /// The first status writes and the first ack of a fresh DM, racing (a
    /// delivered report arriving with the ack of the first open): every
    /// write lands on ONE row per (channel, user), so `last_id` and the
    /// status pointers are on the same row. A twin holding only the
    /// pointers would make the DM read as unread on every reload (the client
    /// keeps the last row per channel).
    ///
    /// Control (MongoDB): d6d6c6f5, where `acknowledge_message` upserts on
    /// the dotted `_id` paths.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::disallowed_methods)]
    async fn dm_status_racing_an_ack_lands_on_one_row() {
        database_test!(|db| async move {
            for _ in 0..RACE_ROUNDS {
                let user = new_id();
                let channels: Vec<String> = (0..RACE_CHANNELS).map(|_| new_id()).collect();
                for id in &channels {
                    db.insert_channel(&thread(id)).await.unwrap();
                }

                let mut writers = Vec::new();
                for id in &channels {
                    for writer in 0..3 {
                        let (db, id, user) = (db.clone(), id.clone(), user.clone());
                        writers.push(tokio::spawn(async move {
                            match writer {
                                0 => db.acknowledge_message(&id, &user, M3).await.map(|_| ()),
                                1 => db
                                    .advance_dm_status(&id, &user, Some(M1), None)
                                    .await
                                    .map(|_| ()),
                                _ => db
                                    .advance_dm_status(&id, &user, None, Some(M2))
                                    .await
                                    .map(|_| ()),
                            }
                        }));
                    }
                }
                for writer in writers {
                    writer.await.unwrap().expect("a racing write failed");
                }

                let rows = rows_by_channel(&db, &user).await;
                assert_eq!(rows.len(), channels.len());
                for id in &channels {
                    let rows = &rows[id];
                    assert_eq!(rows.len(), 1, "twin rows for {id}: {rows:?}");
                    assert_eq!(rows[0].last_id, some(M3), "{id}");
                    assert_eq!(pointers(Some(rows[0].clone())), (some(M2), some(M2)), "{id}");
                }
            }
        });
    }

    /// Every writer that can create a row, racing on fresh channels: two
    /// acks, both mention pushes and a status write. They all land on one
    /// row per (channel, user).
    ///
    /// Mentions are not compared: the drivers differ there (the reference
    /// ack clears them, and its push replaces where MongoDB appends).
    ///
    /// Control (MongoDB): d6d6c6f5, where the ack and both mention writes
    /// upsert on the dotted `_id` paths.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::disallowed_methods)]
    async fn racing_first_writes_of_every_writer_land_on_one_row() {
        database_test!(|db| async move {
            for _ in 0..RACE_ROUNDS {
                let user = new_id();
                let channels: Vec<String> = (0..RACE_CHANNELS).map(|_| new_id()).collect();
                for id in &channels {
                    db.insert_channel(&thread(id)).await.unwrap();
                }

                let mut writers = Vec::new();
                for id in &channels {
                    for writer in 0..5 {
                        let (db, id, user) = (db.clone(), id.clone(), user.clone());
                        writers.push(tokio::spawn(async move {
                            match writer {
                                0 | 1 => db.acknowledge_message(&id, &user, M3).await.map(|_| ()),
                                2 => db.add_mention_to_unread(&id, &user, &[new_id()]).await,
                                3 => {
                                    db.add_mention_to_many_unreads(
                                        &id,
                                        std::slice::from_ref(&user),
                                        &[new_id()],
                                    )
                                    .await
                                }
                                _ => db
                                    .advance_dm_status(&id, &user, Some(M1), Some(M2))
                                    .await
                                    .map(|_| ()),
                            }
                        }));
                    }
                }
                for writer in writers {
                    writer.await.unwrap().expect("a racing write failed");
                }

                let rows = rows_by_channel(&db, &user).await;
                assert_eq!(rows.len(), channels.len());
                for id in &channels {
                    let rows = &rows[id];
                    assert_eq!(rows.len(), 1, "twin rows for {id}: {rows:?}");
                    assert_eq!(rows[0].last_id, some(M3), "{id}");
                    assert_eq!(pointers(Some(rows[0].clone())), (some(M2), some(M2)), "{id}");
                }
            }
        });
    }

    /// Marking channels read (delete, then insert) racing itself, acks and
    /// mention pushes on fresh channels: every write succeeds and lands on
    /// one row per channel, which ends acknowledged. A row another writer
    /// creates between the delete and the insert is acknowledged in place,
    /// not twinned and not a failed insert.
    ///
    /// Control (MongoDB): d6d6c6f5, whose ordered insert fails the whole
    /// call on such a row.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::disallowed_methods)]
    async fn acknowledging_channels_racing_other_writers_lands_on_one_row() {
        database_test!(|db| async move {
            for _ in 0..RACE_ROUNDS {
                let user = new_id();
                let channels: Vec<String> = (0..RACE_CHANNELS).map(|_| new_id()).collect();
                for id in &channels {
                    db.insert_channel(&thread(id)).await.unwrap();
                }

                let mut writers = Vec::new();
                for _ in 0..2 {
                    let (db, channels, user) = (db.clone(), channels.clone(), user.clone());
                    writers.push(tokio::spawn(async move {
                        db.acknowledge_channels(&user, &channels).await
                    }));
                }
                for id in &channels {
                    for writer in 0..2 {
                        let (db, id, user) = (db.clone(), id.clone(), user.clone());
                        writers.push(tokio::spawn(async move {
                            match writer {
                                0 => db.acknowledge_message(&id, &user, M3).await.map(|_| ()),
                                _ => db.add_mention_to_unread(&id, &user, &[new_id()]).await,
                            }
                        }));
                    }
                }
                for writer in writers {
                    writer.await.unwrap().expect("a racing write failed");
                }

                let rows = rows_by_channel(&db, &user).await;
                assert_eq!(rows.len(), channels.len());
                for id in &channels {
                    let rows = &rows[id];
                    assert_eq!(rows.len(), 1, "twin rows for {id}: {rows:?}");
                    assert!(rows[0].last_id.is_some(), "{id}: {rows:?}");
                }
            }
        });
    }

    /// A mention for many users reaches each of them once: a user with a
    /// row, users without one, and a user listed twice.
    ///
    /// Control (MongoDB): d6d6c6f5, whose one `$in` upsert creates no row
    /// for anyone once one user has a row.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn many_mentions_reach_users_with_and_without_a_row() {
        database_test!(|db| async move {
            let id = new_id();
            let (alice, bob, carol) = (new_id(), new_id(), new_id());
            let mention = new_id();
            db.insert_channel(&thread(&id)).await.unwrap();
            db.acknowledge_message(&id, &alice, M1).await.unwrap();

            db.add_mention_to_many_unreads(
                &id,
                &[alice.clone(), bob.clone(), carol.clone(), bob.clone()],
                std::slice::from_ref(&mention),
            )
            .await
            .unwrap();

            for user in [&alice, &bob, &carol] {
                let rows = rows_by_channel(&db, user).await;
                let rows = &rows[&id];
                assert_eq!(rows.len(), 1, "{rows:?}");
                assert_eq!(rows[0].mentions, Some(vec![mention.clone()]), "{user}");
            }
            let alice_row = db.fetch_unread(&alice, &id).await.unwrap();
            assert_eq!(alice_row.and_then(|row| row.last_id), some(M1));
        });
    }

    /// Every writer that creates a row builds its `_id` as `{channel,
    /// user}`, in that order, and creates exactly one row per user. That is
    /// what makes two racing creates collide on the `_id` index instead of
    /// both inserting. MongoDB only (the reference driver keys a map by the
    /// struct); passes trivially on REFERENCE.
    ///
    /// Control (MongoDB): d6d6c6f5, where the dotted upserts pick the order.
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn every_writer_creates_its_row_id_in_one_field_order() {
        database_test!(|db| async move {
            use futures::TryStreamExt;

            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };
            let id = new_id();
            db.insert_channel(&thread(&id)).await.unwrap();
            let users: Vec<String> = (0..7).map(|_| new_id()).collect();

            db.acknowledge_message(&id, &users[0], M1).await.unwrap();
            db.add_mention_to_unread(&id, &users[1], &[new_id()])
                .await
                .unwrap();
            db.add_mention_to_many_unreads(&id, std::slice::from_ref(&users[2]), &[new_id()])
                .await
                .unwrap();
            db.add_mention_to_many_unreads(&id, &users[3..5], &[new_id()])
                .await
                .unwrap();
            db.advance_dm_status(&id, &users[5], Some(M1), None)
                .await
                .unwrap();
            db.acknowledge_channels(&users[6], std::slice::from_ref(&id))
                .await
                .unwrap();
            // No users: no row at all
            db.add_mention_to_many_unreads(&id, &[], &[new_id()])
                .await
                .unwrap();

            let rows: Vec<bson::Document> = mongo
                .col::<bson::Document>("channel_unreads")
                .find(bson::doc! { "_id.channel": &id })
                .await
                .unwrap()
                .try_collect()
                .await
                .unwrap();
            assert_eq!(rows.len(), users.len(), "{rows:#?}");
            for row in &rows {
                let keys: Vec<&str> = row
                    .get_document("_id")
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect();
                assert_eq!(keys, ["channel", "user"], "{row:?}");
            }
        });
    }

    /// The ack upsert, a mention push and a later ack with an older id
    /// (mark unread) all leave the status pointers in place.
    ///
    /// Control: `acknowledge_message` replacing the whole row.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn dm_status_pointers_survive_an_ack_upsert() {
        database_test!(|db| async move {
            let id = new_id();
            let user = new_id();
            db.insert_channel(&thread(&id)).await.unwrap();

            db.advance_dm_status(&id, &user, Some(M3), Some(M2))
                .await
                .unwrap();

            let acked = db.acknowledge_message(&id, &user, M3).await.unwrap();
            assert_eq!(acked.as_ref().and_then(|u| u.last_id.clone()), some(M3));
            assert_eq!(pointers(acked), (some(M3), some(M2)));

            db.add_mention_to_many_unreads(&id, std::slice::from_ref(&user), &[new_id()])
                .await
                .unwrap();
            let unread = db.acknowledge_message(&id, &user, M1).await.unwrap();
            assert_eq!(unread.as_ref().and_then(|u| u.last_id.clone()), some(M1));
            assert_eq!(pointers(unread), (some(M3), some(M2)));

            let stored = db.fetch_unread(&user, &id).await.unwrap();
            assert_eq!(pointers(stored), (some(M3), some(M2)));
        });
    }

    /// The status write keeps `last_id` and the mentions of an existing row
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn dm_status_write_keeps_the_rest_of_the_row() {
        database_test!(|db| async move {
            let id = new_id();
            let user = new_id();
            let mention = new_id();
            db.insert_channel(&thread(&id)).await.unwrap();
            db.acknowledge_message(&id, &user, M1).await.unwrap();
            // A single call: the drivers diverge on a second one
            db.add_mention_to_unread(&id, &user, std::slice::from_ref(&mention))
                .await
                .unwrap();

            let row = db
                .advance_dm_status(&id, &user, Some(M2), None)
                .await
                .unwrap()
                .expect("the row");
            assert_eq!(row.last_id, some(M1));
            assert_eq!(row.mentions, Some(vec![mention]));
            assert_eq!((row.delivered_to, row.opened_to), (some(M2), None));
        });
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn dm_status_after_channel_delete_leaves_no_unread() {
        database_test!(|db| async move {
            let id = new_id();
            let user = new_id();
            let channel = thread(&id);
            db.insert_channel(&channel).await.unwrap();
            db.delete_channel(&channel).await.unwrap();

            let row = db.advance_dm_status(&id, &user, Some(M1), Some(M1)).await;

            assert!(row.unwrap().is_none());
            assert!(db.fetch_unread(&user, &id).await.unwrap().is_none());
        });
    }

    /// No pointer given: nothing is written and no row is created
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn dm_status_with_no_pointer_creates_no_row() {
        database_test!(|db| async move {
            let id = new_id();
            let user = new_id();
            db.insert_channel(&thread(&id)).await.unwrap();

            let row = db.advance_dm_status(&id, &user, None, None).await;

            assert!(row.unwrap().is_none());
            assert!(db.fetch_unread(&user, &id).await.unwrap().is_none());
        });
    }

    #[test]
    fn dm_status_targets_lift_delivered_to_opened() {
        use super::dm_status_targets;
        assert_eq!(dm_status_targets(None, None), (None, None));
        assert_eq!(dm_status_targets(Some(M1), None), (Some(M1), None));
        assert_eq!(dm_status_targets(None, Some(M2)), (Some(M2), Some(M2)));
        assert_eq!(dm_status_targets(Some(M3), Some(M2)), (Some(M3), Some(M2)));
        assert_eq!(dm_status_targets(Some(M1), Some(M2)), (Some(M2), Some(M2)));
    }

    /// The wipe job's mention clearing pulls only the named ids, and only
    /// from the rows of the named channel: another channel's row naming the
    /// same id keeps it, and the row's other mentions stay.
    ///
    /// Control: the channel filter dropped (each driver).
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn removing_mentions_touches_only_the_named_ids_in_that_channel() {
        database_test!(|db| async move {
            let (wiped, other) = (new_id(), new_id());
            let (alice, bob) = (new_id(), new_id());
            let (gone, kept, also_gone) = (new_id(), new_id(), new_id());
            db.insert_channel(&thread(&wiped)).await.unwrap();
            db.insert_channel(&thread(&other)).await.unwrap();

            // One call per row: the drivers differ on a second call
            db.add_mention_to_unread(&wiped, &alice, &[gone.clone(), kept.clone()])
                .await
                .unwrap();
            db.add_mention_to_unread(&wiped, &bob, &[also_gone.clone()])
                .await
                .unwrap();
            db.add_mention_to_unread(&other, &alice, &[gone.clone(), also_gone.clone()])
                .await
                .unwrap();

            db.remove_mentions_of_messages(&wiped, &[gone.clone(), also_gone.clone()])
                .await
                .expect("remove");

            let mentions = |user: String, channel: String| {
                let db = db.clone();
                async move {
                    db.fetch_unread(&user, &channel)
                        .await
                        .unwrap()
                        .expect("the row stays")
                        .mentions
                        .unwrap_or_default()
                }
            };
            assert_eq!(mentions(alice.clone(), wiped.clone()).await, vec![kept]);
            assert!(mentions(bob.clone(), wiped.clone()).await.is_empty());
            assert_eq!(
                mentions(alice.clone(), other.clone()).await,
                vec![gone, also_gone],
                "another channel's row keeps its mentions"
            );

            // No ids: nothing to do
            db.remove_mentions_of_messages(&other, &[])
                .await
                .expect("remove nothing");
        });
    }

    /// Fails if: removing a user's unread rows leaves one behind (a row an
    /// ack made, or one a mention made), or removes another user's row in
    /// the same channels.
    ///
    /// Control: the user filter dropped (each driver).
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn deleting_a_users_unreads_removes_only_that_users_rows() {
        database_test!(|db| async move {
            let (first, second) = (new_id(), new_id());
            let (guest, other) = (new_id(), new_id());
            db.insert_channel(&thread(&first)).await.unwrap();
            db.insert_channel(&thread(&second)).await.unwrap();

            for user in [&guest, &other] {
                db.acknowledge_message(&first, user, &new_id())
                    .await
                    .unwrap();
                db.add_mention_to_unread(&second, user, &[new_id()])
                    .await
                    .unwrap();
                assert_eq!(
                    db.fetch_unreads(user).await.unwrap().len(),
                    2,
                    "the control: both rows are stored"
                );
            }

            db.delete_unreads_for_user(&guest).await.expect("delete");

            assert!(db.fetch_unreads(&guest).await.unwrap().is_empty());
            assert!(db.fetch_unread(&guest, &first).await.unwrap().is_none());
            assert!(db.fetch_unread(&guest, &second).await.unwrap().is_none());
            assert_eq!(
                db.fetch_unreads(&other).await.unwrap().len(),
                2,
                "another user's rows stay"
            );

            // Again, and for a user that never had a row: nothing to do
            db.delete_unreads_for_user(&guest).await.expect("again");
            db.delete_unreads_for_user(&new_id()).await.expect("no rows");
            assert_eq!(db.fetch_unreads(&other).await.unwrap().len(), 2);
        });
    }
}
