use super::AbstractChannels;
use crate::{AbstractServers, Channel, FieldsChannel, IntoDocumentPath, MongoDb, PartialChannel, util::ChunkedDatabaseGenerator, VoiceE2eeMode, VoiceExpectation, VoiceInformation, VOICE_SETTINGS_CHANGED};
use bson::{Bson, Document};
use futures::{StreamExt, TryStreamExt};
use iso8601_timestamp::Timestamp;
use mongodb::options::{ReadConcern, ReturnDocument};
use revolt_permissions::OverrideField;
use revolt_result::{ErrorType, Result};

static COL: &str = "channels";
static COL_SERVERS: &str = "servers";

#[async_trait]
impl AbstractChannels for MongoDb {
    /// Insert a new channel in the database
    async fn insert_channel(&self, channel: &Channel) -> Result<()> {
        // A server's kind never changes, so nothing can come between this
        // read and the insert.
        if let Some(server_id) = channel.server() {
            if self.server_is_protected(server_id).await? && !channel.fits_protected_server() {
                return Err(create_error!(InvalidOperation));
            }
            // Only a Protected server has these, and its row comes first
            if channel.refuse_no_text().is_err() && !self.server_is_stored(server_id).await? {
                return Err(create_error!(NotFound));
            }
        }

        query!(self, insert_one, COL, &channel).map(|_| ())
    }

    /// Fetch a channel from the database
    async fn fetch_channel(&self, channel_id: &str) -> Result<Channel> {
        query!(self, find_one_by_id, COL, channel_id)?.ok_or_else(|| create_error!(NotFound))
    }

    /// Fetch all channels from the database
    async fn fetch_channels<'a>(&self, ids: &'a [String]) -> Result<Vec<Channel>> {
        Ok(self
            .col::<Channel>(COL)
            .find(doc! {
                "_id": {
                    "$in": ids
                }
            })
            .await
            .map_err(|_| create_database_error!("fetch", "channels"))?
            .filter_map(|s| async {
                if cfg!(debug_assertions) {
                    Some(s.unwrap())
                } else {
                    s.ok()
                }
            })
            .collect()
            .await)
    }

    /// Fetch all threads hanging off a given parent channel
    async fn fetch_threads_by_parent(&self, parent_id: &str) -> Result<Vec<Channel>> {
        query!(
            self,
            find,
            COL,
            doc! {
                "channel_type": "Thread",
                "parent_channel": parent_id
            }
        )
    }

    /// Fetch the ids of every thread (incl. forum posts, archived and locked ones) whose parent is in `parent_ids`
    async fn fetch_thread_ids_by_parents(&self, parent_ids: &[String]) -> Result<Vec<String>> {
        if parent_ids.is_empty() {
            return Ok(vec![]);
        }

        #[derive(serde::Deserialize)]
        struct ThreadId {
            #[serde(rename = "_id")]
            id: String,
        }

        // A cursor or decode error fails the whole lookup: callers purge by these
        // ids, and a silently short list would leave a partial purge reported as done.
        Ok(self
            .col::<ThreadId>(COL)
            .find(doc! {
                "channel_type": "Thread",
                "parent_channel": { "$in": parent_ids }
            })
            .projection(doc! { "_id": 1_i32 })
            .await
            .map_err(|_| create_database_error!("find", "channels"))?
            .try_collect::<Vec<ThreadId>>()
            .await
            .map_err(|_| create_database_error!("find", "channels"))?
            .into_iter()
            .map(|thread| thread.id)
            .collect())
    }

    /// Fetch every non-archived thread (used by the auto-archive daemon)
    async fn fetch_active_threads(&self) -> Result<Vec<Channel>> {
        query!(
            self,
            find,
            COL,
            doc! {
                "channel_type": "Thread",
                "archived": { "$ne": true },
                // Skip "Never" threads; legacy docs lacking the field still match (default 1440)
                "auto_archive_minutes": { "$ne": Channel::AUTO_ARCHIVE_NEVER as i64 }
            }
        )
    }

    /// Fetch all direct messages for a user
    async fn find_direct_messages(&self, user_id: &str) -> Result<Vec<Channel>> {
        query!(
            self,
            find,
            COL,
            doc! {
                "$or": [
                    {
                        "$or": [
                            {
                                "channel_type": "DirectMessage"
                            },
                            {
                                "channel_type": "Group"
                            }
                        ],
                        "recipients": user_id
                    },
                    {
                        "channel_type": "SavedMessages",
                        "user": user_id
                    }
                ]
            }
        )
    }

    /// Fetch every DirectMessage channel created since the cutoff; see the trait.
    async fn fetch_direct_messages_created_since(&self, cutoff_id: &str) -> Result<Vec<Channel>> {
        query!(
            self,
            find,
            COL,
            doc! {
                "_id": { "$gte": cutoff_id },
                "channel_type": "DirectMessage"
            }
        )
    }

    // Fetch all group dms for a user
    async fn find_group_message_channels(&self, user_id: &str) -> Result<ChunkedDatabaseGenerator<Channel>> {
        let mut session = self
            .start_session()
            .await
            .map_err(|_| create_database_error!("start_session", COL))?;

        session
            .start_transaction()
            .read_concern(ReadConcern::snapshot())
            .await
            .map_err(|_| create_database_error!("start_transaction", COL))?;

        let cursor = self.col(COL)
            .find(doc! {
                "channel_type": "Group",
                "recipients": user_id
            })
            .session(&mut session)
            .batch_size(100)
            .await
            .map_err(|_| create_database_error!("find", COL))?;

        Ok(ChunkedDatabaseGenerator::new_mongo(session, cursor))
    }

    // Fetch saved messages channel
    async fn find_saved_messages_channel(&self, user_id: &str) -> Result<Channel> {
        query!(
            self,
            find_one,
            COL,
            doc! {
                "channel_type": "SavedMessages",
                "user": user_id
            }
        )?
        .ok_or_else(|| create_error!(InternalError))
    }

    // Fetch direct message channel (DM or Saved Messages)
    async fn find_direct_message_channel(&self, user_a: &str, user_b: &str) -> Result<Channel> {
        let doc = match (user_a, user_b) {
            self_user if self_user.0 == self_user.1 => {
                doc! {
                    "channel_type": "SavedMessages",
                    "user": self_user.0
                }
            }
            users => {
                doc! {
                    "channel_type": "DirectMessage",
                    "recipients": {
                        "$all": [ users.0, users.1 ]
                    }
                }
            }
        };
        query!(self, find_one, COL, doc)?.ok_or_else(|| create_error!(NotFound))
    }

    /// Insert a user to a group
    async fn add_user_to_group(&self, channel: &str, user: &str) -> Result<()> {
        self.col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": channel
                },
                doc! {
                    "$push": {
                        "recipients": user
                    }
                },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_one", "channel"))
    }

    /// Insert channel role permissions
    async fn set_channel_role_permission(
        &self,
        channel: &str,
        role: &str,
        permissions: OverrideField,
    ) -> Result<()> {
        self.col::<Document>(COL)
            .update_one(
                doc! { "_id": channel },
                doc! {
                "$set": {
                    "role_permissions.".to_owned() + role: permissions
                }
                },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_one", "channel"))
    }

    // Update channel
    async fn update_channel(
        &self,
        id: &str,
        channel: &PartialChannel,
        remove: Vec<FieldsChannel>,
    ) -> Result<()> {
        // A partial adding voice or the announcement flag is refused on a
        // protected channel. `Channel::update` checked the caller's copy,
        // which can be stale across a concurrent protect, so the write itself
        // is conditional on the STORED flag (design 7.4). The same goes for
        // what a voice channel without a text chat never takes.
        let refused_on_protected = channel.sets_field_refused_on_protected();
        let refused_on_no_text = channel.refused_on_no_text(&remove);
        if refused_on_protected || refused_on_no_text {
            let mut filter = doc! { "_id": id };
            if refused_on_protected {
                filter.insert("protected", doc! { "$ne": true });
            }
            if refused_on_no_text {
                filter.insert("no_text", doc! { "$ne": true });
            }

            let matched: Result<u64> = query!(
                self,
                update_one,
                COL,
                filter,
                channel,
                remove.iter().map(|x| x as &dyn IntoDocumentPath).collect(),
                None
            )
            .map(|result| result.matched_count);

            if matched? != 0 {
                return Ok(());
            }

            // Nothing matched: the channel is protected, has no text chat,
            // or does not exist. Read it back to tell them apart, as the
            // Reference driver does under its lock.
            return match self.fetch_channel(id).await {
                Ok(stored) if refused_on_protected && stored.is_protected() => {
                    Err(create_error!(ChannelProtected))
                }
                Ok(stored) if refused_on_no_text && stored.is_no_text() => {
                    Err(create_error!(InvalidOperation))
                }
                // Present and neither cannot happen: protect is one-way,
                // `no_text` never changes and ids are never reused. Nothing
                // was written, so fail closed.
                Ok(_) => Err(create_database_error!("update_one", "channel")),
                // NotFound for a missing channel; any other error as is.
                Err(error) => Err(error),
            };
        }

        query!(
            self,
            update_one_by_id,
            COL,
            id,
            channel,
            remove.iter().map(|x| x as &dyn IntoDocumentPath).collect(),
            None
        )
        .map(|_| ())
    }

    /// One `find_one_and_update` whose filter also matches the stored
    /// `voice` against an expected one ([`stored_voice_filter`]), so the
    /// check and the write are one atomic step; the document it returns is
    /// the one stored before the write. The update is the one
    /// `update_channel` builds (`$set` the partial, `$unset` the removed
    /// paths), and its protected and `no_text` conditions are kept.
    ///
    /// Only an empty answer means nothing was written. A failed call may
    /// have been applied before it failed, so it is a database error (500),
    /// never `VOICE_SETTINGS_CHANGED`.
    async fn update_channel_if_voice(
        &self,
        id: &str,
        channel: &PartialChannel,
        remove: Vec<FieldsChannel>,
        expected: VoiceExpectation<'_>,
    ) -> Result<Channel> {
        let refused_on_protected = channel.sets_field_refused_on_protected();
        let refused_on_no_text = channel.refused_on_no_text(&remove);

        let mut filter = doc! { "_id": id };
        if let VoiceExpectation::Stored(expected) = expected {
            for (key, value) in stored_voice_filter(expected) {
                filter.insert(key, value);
            }
        }
        if refused_on_protected {
            filter.insert("protected", doc! { "$ne": true });
        }
        if refused_on_no_text {
            filter.insert("no_text", doc! { "$ne": true });
        }

        let mut unset = Document::new();
        for field in &remove {
            if let Some(path) = field.as_path() {
                unset.insert(path, 1_i32);
            }
        }
        let set = bson::to_document(channel)
            .map_err(|_| create_database_error!("to_document", COL))?;

        let before = self
            .col::<Channel>(COL)
            .find_one_and_update(filter, doc! { "$set": set, "$unset": unset })
            .return_document(ReturnDocument::Before)
            .await
            .map_err(|error| {
                revolt_config::capture_internal_error!(error);
                create_database_error!("find_one_and_update", COL)
            })?;

        if let Some(before) = before {
            return Ok(before);
        }

        // Nothing matched and nothing was written. Read the channel back to
        // tell a missing (NotFound) or protected channel, or one without a
        // text chat, from voice settings that changed since the caller read
        // them.
        let stored = self.fetch_channel(id).await?;
        if refused_on_protected && stored.is_protected() {
            return Err(create_error!(ChannelProtected));
        }
        if refused_on_no_text && stored.is_no_text() {
            return Err(create_error!(InvalidOperation));
        }

        Err(create_error!(FailedValidation {
            error: VOICE_SETTINGS_CHANGED.to_string()
        }))
    }

    /// Set last_message_id only if newer; see the trait for semantics.
    async fn set_last_message_id_if_newer(
        &self,
        channel_id: &str,
        message_id: &str,
        reopen_dm: bool,
    ) -> Result<bool> {
        let mut set = doc! { "last_message_id": message_id };
        if reopen_dm {
            set.insert("active", true);
        }

        self.col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": channel_id,
                    "channel_type": { "$ne": "SavedMessages" },
                    // `$not/$gte` matches a missing field, null, or a strictly
                    // older id; a bare `$lt` would never set the first pointer.
                    "last_message_id": { "$not": { "$gte": message_id } }
                },
                doc! { "$set": set },
            )
            .await
            .map(|result| result.modified_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    // Remove a user from a group
    async fn remove_user_from_group(&self, channel: &str, user: &str) -> Result<()> {
        self.col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": channel
                },
                doc! {
                    "$pull": {
                        "recipients": user
                    }
                },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_one", "channels"))
    }

    // Remove a user from all specified groups
    async fn remove_user_from_groups(&self, channel_ids: Vec<String>, user_id: &str) -> Result<()> {
        self.col::<Document>(COL)
            .update_many(
                doc! {
                    "_id": { "$in": channel_ids },
                },
                doc! {
                    "$pull": {
                        "recipients": user_id
                    }
                },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_many", COL))
    }

    // Delete a channel
    async fn delete_channel(&self, channel: &Channel) -> Result<()> {
        let id = channel.id().to_string();
        let server_id = match channel {
            Channel::TextChannel { server, .. } | Channel::Forum { server, .. } => Some(server),
            _ => None,
        };

        // Delete invites and unreads.
        self.delete_associated_channel_objects(Bson::String(id.to_string()))
            .await?;

        // Delete messages.
        self.delete_bulk_messages(doc! {
            "channel": &id
        })
        .await?;

        // Remove from server object. A server that is gone has no list.
        let server = match server_id {
            Some(server) => match self.fetch_server(server).await {
                Ok(server) => Some(server),
                Err(error) if matches!(error.error_type, ErrorType::NotFound) => None,
                Err(error) => return Err(error),
            },
            None => None,
        };
        if let Some(server) = server {
            let mut update = doc! {
                "$pull": {
                    "channels": &id
                }
            };

            if let Some(sys) = &server.system_messages {
                let mut unset = doc! {};

                if let Some(cid) = &sys.user_joined {
                    if &id == cid {
                        unset.insert("system_messages.user_joined", 1_i32);
                    }
                }

                if let Some(cid) = &sys.user_left {
                    if &id == cid {
                        unset.insert("system_messages.user_left", 1_i32);
                    }
                }

                if let Some(cid) = &sys.user_kicked {
                    if &id == cid {
                        unset.insert("system_messages.user_kicked", 1_i32);
                    }
                }

                if let Some(cid) = &sys.user_banned {
                    if &id == cid {
                        unset.insert("system_messages.user_banned", 1_i32);
                    }
                }

                if !unset.is_empty() {
                    update.insert("$unset", unset);
                }
            }

            self.col::<Document>("servers")
                .update_one(
                    doc! {
                        "_id": server.id
                    },
                    update,
                )
                .await
                .map_err(|_| create_database_error!("update_one", "servers"))?;
        }

        // Delete associated attachments
        self.delete_many_attachments(doc! {
            "used_for.id": &id
        })
        .await?;

        // Delete the channel itself
        query!(self, delete_one_by_id, COL, channel.id())?;

        // Purge unreads a second time, now that the channel is gone.
        // A writer that raced the first purge checks the channel still
        // exists after its write: if it saw the channel, its row was
        // written before this purge and is removed here; if it did not,
        // the writer removes its own row.
        //
        // The channel is already deleted and the caller publishes
        // ChannelDelete next, so a failure here is logged, not returned.
        if let Err(err) = self
            .col::<Document>("channel_unreads")
            .delete_many(doc! {
                "_id.channel": &id
            })
            .await
            .map_err(|_| create_database_error!("delete_many", "channel_unreads"))
        {
            error!("Failed to purge unreads for deleted channel {id}: {err:?}");
            revolt_config::capture_error(&err);
        }

        Ok(())
    }

    /// A real write to the parent (`$inc` of `txn_serial`), filtered on not
    /// protected. A protect transaction that read "no threads" before the
    /// thread was inserted and has not yet written the flag write-conflicts
    /// on its flag write and retries, then reads the thread; one that has
    /// written the flag makes this write wait for its commit and then match
    /// nothing.
    async fn hold_thread_parent_unprotected(&self, parent_id: &str) -> Result<()> {
        let matched = self
            .col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": parent_id,
                    "protected": { "$ne": true }
                },
                doc! { "$inc": { "txn_serial": 1_i64 } },
            )
            .await
            .map(|result| result.matched_count)
            .map_err(|_| create_database_error!("update_one", COL))?;

        if matched != 0 {
            return Ok(());
        }

        // Nothing matched: the parent is protected, or it does not exist.
        // Read it back to tell the two apart, as `update_channel` does.
        match self.fetch_channel(parent_id).await {
            Ok(stored) if stored.is_protected() => Err(create_error!(ChannelProtected)),
            // Present and unprotected cannot happen while protect is one-way.
            // Nothing was held, so fail closed.
            Ok(_) => Err(create_database_error!("update_one", COL)),
            // NotFound for a missing parent; any other error as is.
            Err(error) => Err(error),
        }
    }

    /// Fetch the ids of channels with a requested wipe; see the trait.
    /// No index: the `history_wipes` job pages through these rarely.
    async fn fetch_channel_ids_with_requested_wipe(
        &self,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<String>> {
        if limit <= 0 {
            return Ok(vec![]);
        }
        let mut filter = doc! { "protected_history.wipe.state": "requested" };
        if let Some(after) = after {
            filter.insert("_id", doc! { "$gt": after });
        }
        let rows: Vec<Document> = self
            .col::<Document>(COL)
            .find(filter)
            .sort(doc! { "_id": 1_i32 })
            .limit(limit)
            .projection(doc! { "_id": 1_i32 })
            .await
            .map_err(|_| create_database_error!("find", COL))?
            .try_collect()
            .await
            .map_err(|_| create_database_error!("find", COL))?;

        // A row whose `_id` is not a string fails the page closed: the job
        // must never skip a channel silently
        rows.iter()
            .map(|row| {
                row.get_str("_id")
                    .map(str::to_string)
                    .map_err(|_| create_database_error!("find", COL))
            })
            .collect()
    }

    /// A field-level write filtered on the stored `requested` state. `at` is
    /// Int64 unix milliseconds, the encoding of the wipe route's `Requested`
    /// write and of every typed write of a `Timestamp`.
    async fn complete_history_wipe(
        &self,
        channel_id: &str,
        at: Timestamp,
        count: u64,
    ) -> Result<bool> {
        let count = i64::try_from(count).map_err(|_| create_error!(InternalError))?;
        let at = at
            .duration_since(Timestamp::UNIX_EPOCH)
            .whole_milliseconds() as i64;
        self.col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": channel_id,
                    "channel_type": "TextChannel",
                    "protected_history.wipe.state": "requested"
                },
                doc! {
                    "$set": {
                        "protected_history.wipe": {
                            "state": "done",
                            "at": Bson::Int64(at),
                            "count": count
                        }
                    }
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Filtered on the stored id; see the trait.
    async fn reset_last_message_id_after_wipe(
        &self,
        channel_id: &str,
        boundary: &str,
        newest_remaining: Option<String>,
    ) -> Result<bool> {
        let update = match newest_remaining {
            Some(message_id) => doc! { "$set": { "last_message_id": message_id } },
            None => doc! { "$unset": { "last_message_id": 1_i32 } },
        };
        self.col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": channel_id,
                    "channel_type": "TextChannel",
                    // `$not/$gt` matches a missing field, null, or an id at
                    // or below the boundary
                    "last_message_id": { "$not": { "$gt": boundary } }
                },
                update,
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }
}

impl MongoDb {
    /// Whether the stored server is a Protected one.
    ///
    /// A server that is not stored is not: an ordinary server's first channel
    /// is inserted before its row. Any other failed read is an error, and so
    /// is a stored value that is not a boolean. Only the one field is read,
    /// so nothing else in the row can stop a channel from being created.
    async fn server_is_protected(&self, server_id: &str) -> Result<bool> {
        let server = self
            .col::<Document>(COL_SERVERS)
            .find_one(doc! { "_id": server_id })
            .projection(doc! { "protected_mode": 1_i32 })
            .await
            .map_err(|error| {
                revolt_config::capture_internal_error!(error);
                create_database_error!("find_one", COL_SERVERS)
            })?;

        match server
            .as_ref()
            .and_then(|server| server.get("protected_mode"))
        {
            None => Ok(false),
            Some(Bson::Boolean(protected)) => Ok(*protected),
            Some(_) => Err(create_database_error!("find_one", COL_SERVERS)),
        }
    }

    /// Whether the server has a row, whatever is in it
    async fn server_is_stored(&self, server_id: &str) -> Result<bool> {
        let server = self
            .col::<Document>(COL_SERVERS)
            .find_one(doc! { "_id": server_id })
            .projection(doc! { "_id": 1_i32 })
            .await
            .map_err(|error| {
                revolt_config::capture_internal_error!(error);
                create_database_error!("find_one", COL_SERVERS)
            })?;
        Ok(server.is_some())
    }

    pub async fn delete_associated_channel_objects(&self, id: Bson) -> Result<()> {
        // Delete all invites to these channels.
        self.col::<Document>("channel_invites")
            .delete_many(doc! {
                "channel": &id
            })
            .await
            .map_err(|_| create_database_error!("delete_many", "channel_invites"))?;

        // Delete unread message objects on channels.
        self.col::<Document>("channel_unreads")
            .delete_many(doc! {
                "_id.channel": &id
            })
            .await
            .map_err(|_| create_database_error!("delete_many", "channel_unreads"))
            .map(|_| ())?;

        // Delete thread membership rows on channels.
        // (covers both deleting a thread itself and bulk channel deletion)
        self.col::<Document>("thread_members")
            .delete_many(doc! {
                "_id.thread": &id
            })
            .await
            .map_err(|_| create_database_error!("delete_many", "thread_members"))?;

        // update many attachments with parent id

        // Delete all webhooks on this channel.
        self.col::<Document>("webhooks")
            .delete_many(doc! {
                "channel": &id
            })
            .await
            .map_err(|_| create_database_error!("delete_many", "webhooks"))
            .map(|_| ())
    }
}

/// The filter that matches a channel document whose stored `voice` is
/// `expected`, as `update_channel_if_voice` compares it: the user limit,
/// the switch, the call encryption mode and the guest setting, each as it is
/// stored (absent keys, `disabled: false` and `allow_guests: false` are
/// stored as absent). `None` matches a channel with no voice settings.
///
/// - The mode: Automatic is stored as absent (a literal `"Automatic"` reads
///   as Automatic too, so it matches as well); a mode this build does not
///   know (`Unknown`) matches any other string, never one of the known ones.
/// - `voice.<key>: null` matches the key absent as well as null.
///
/// Pure.
fn stored_voice_filter(expected: Option<&VoiceInformation>) -> Document {
    let Some(voice) = expected else {
        return doc! { "voice": Bson::Null };
    };

    let mut filter = doc! { "voice": { "$type": "object" } };
    filter.insert(
        "voice.max_users",
        match voice.max_users.map(i64::try_from) {
            Some(Ok(max_users)) => Bson::Int64(max_users),
            // No stored number is that large: match nothing, so the write
            // is refused rather than compared with a wrapped value.
            Some(Err(_)) => Bson::Document(doc! { "$in": [] }),
            None => Bson::Null,
        },
    );
    filter.insert(
        "voice.disabled",
        if voice.disabled {
            Bson::Boolean(true)
        } else {
            Bson::Document(doc! { "$ne": true })
        },
    );
    filter.insert(
        "voice.e2ee_mode",
        match voice.e2ee_mode {
            None | Some(VoiceE2eeMode::Automatic) => {
                Bson::Document(doc! { "$in": [Bson::Null, "Automatic"] })
            }
            Some(VoiceE2eeMode::Open) => Bson::String("Open".to_string()),
            Some(VoiceE2eeMode::EncryptedOnly) => Bson::String("EncryptedOnly".to_string()),
            Some(VoiceE2eeMode::Unknown) => Bson::Document(
                doc! { "$nin": [Bson::Null, "Automatic", "Open", "EncryptedOnly"] },
            ),
        },
    );
    filter.insert(
        "voice.allow_guests",
        if voice.allow_guests == Some(true) {
            Bson::Boolean(true)
        } else {
            Bson::Document(doc! { "$ne": true })
        },
    );
    filter
}

/// `update_channel_if_voice`: the voice settings filter, by value. The
/// strings must be what the mode serializes to.
#[cfg(test)]
mod stored_voice_filter_tests {
    use super::stored_voice_filter;
    use crate::{VoiceE2eeMode, VoiceInformation};
    use bson::{doc, Bson};

    #[test]
    fn the_filter_names_every_stored_voice_key() {
        assert_eq!(stored_voice_filter(None), doc! { "voice": Bson::Null });

        let filter = stored_voice_filter(Some(&VoiceInformation {
            max_users: Some(5),
            disabled: true,
            e2ee_mode: Some(VoiceE2eeMode::EncryptedOnly),
            allow_guests: None,
        }));
        assert_eq!(
            filter,
            doc! {
                "voice": { "$type": "object" },
                "voice.max_users": 5_i64,
                "voice.disabled": true,
                "voice.e2ee_mode": "EncryptedOnly",
                "voice.allow_guests": { "$ne": true },
            }
        );

        let filter = stored_voice_filter(Some(&VoiceInformation {
            max_users: None,
            disabled: false,
            e2ee_mode: Some(VoiceE2eeMode::Open),
            allow_guests: Some(true),
        }));
        assert_eq!(
            filter,
            doc! {
                "voice": { "$type": "object" },
                "voice.max_users": Bson::Null,
                "voice.disabled": { "$ne": true },
                "voice.e2ee_mode": "Open",
                "voice.allow_guests": true,
            }
        );

        for automatic in [None, Some(VoiceE2eeMode::Automatic)] {
            let filter = stored_voice_filter(Some(&VoiceInformation {
                e2ee_mode: automatic,
                ..Default::default()
            }));
            assert_eq!(
                filter.get("voice.e2ee_mode"),
                Some(&Bson::Document(doc! { "$in": [Bson::Null, "Automatic"] }))
            );
        }

        let filter = stored_voice_filter(Some(&VoiceInformation {
            e2ee_mode: Some(VoiceE2eeMode::Unknown),
            ..Default::default()
        }));
        assert_eq!(
            filter.get("voice.e2ee_mode"),
            Some(&Bson::Document(
                doc! { "$nin": [Bson::Null, "Automatic", "Open", "EncryptedOnly"] }
            ))
        );
    }

    /// The literals above are what the stored mode serializes to.
    #[test]
    fn the_mode_literals_are_the_serialized_modes() {
        for (mode, literal) in [
            (VoiceE2eeMode::Automatic, "Automatic"),
            (VoiceE2eeMode::Open, "Open"),
            (VoiceE2eeMode::EncryptedOnly, "EncryptedOnly"),
        ] {
            assert_eq!(
                bson::to_bson(&mode).expect("serialize"),
                Bson::String(literal.to_string())
            );
        }
    }
}

/// `update_channel` with a partial a protected channel refuses (design 7.4).
/// The conditional write above is Mongo's, but the outcomes must match the
/// Reference driver, so these run on whichever driver `TEST_DB` names.
#[cfg(test)]
mod tests {
    use crate::{Channel, PartialChannel, VoiceExpectation, VoiceInformation};
    use revolt_result::ErrorType;

    fn text_channel(id: &str, protected: bool) -> Channel {
        Channel::TextChannel {
            id: id.to_string(),
            server: "S".to_string(),
            name: "text".to_string(),
            description: None,
            icon: None,
            last_message_id: None,
            default_permissions: None,
            role_permissions: std::collections::HashMap::new(),
            nsfw: false,
            spoiler: false,
            voice: None,
            slowmode: None,
            announcement: None,
            protected,
            protected_history: None,
            no_text: false,
        }
    }

    fn refused_partials() -> [PartialChannel; 2] {
        [
            PartialChannel {
                voice: Some(VoiceInformation::default()),
                ..Default::default()
            },
            PartialChannel {
                announcement: Some(true),
                ..Default::default()
            },
        ]
    }

    /// A missing channel is `NotFound`, not `ChannelProtected`: the
    /// conditional write matches nothing for a deleted channel too.
    ///
    /// Control: the W1 `matched? == 0 => ChannelProtected` mapping
    /// (MongoDB).
    #[tokio::test]
    async fn refused_field_on_a_missing_channel_is_not_found() {
        database_test!(|db| async move {
            for partial in refused_partials() {
                assert!(partial.sets_field_refused_on_protected());
                let result = db.update_channel("missing", &partial, vec![]).await;
                assert!(
                    matches!(
                        &result,
                        Err(error) if matches!(error.error_type, ErrorType::NotFound)
                    ),
                    "{partial:?} on a missing channel: {result:?}"
                );
            }
        });
    }

    /// A stored-protected channel refuses both fields, and nothing is
    /// written.
    #[tokio::test]
    async fn refused_field_on_a_protected_channel_is_refused() {
        database_test!(|db| async move {
            db.insert_channel(&text_channel("P", true))
                .await
                .expect("insert");

            for partial in refused_partials() {
                let result = db.update_channel("P", &partial, vec![]).await;
                assert!(
                    matches!(
                        &result,
                        Err(error) if matches!(error.error_type, ErrorType::ChannelProtected)
                    ),
                    "{partial:?} on a protected channel: {result:?}"
                );
            }

            let stored = db.fetch_channel("P").await.expect("fetch");
            assert!(stored.is_protected(), "{stored:?}");
            let Channel::TextChannel {
                voice,
                announcement,
                ..
            } = &stored
            else {
                panic!("{stored:?}");
            };
            assert_eq!(voice, &None, "voice was written");
            assert_ne!(announcement, &Some(true), "announcement was written");
        });
    }

    /// An unprotected channel takes both fields.
    #[tokio::test]
    async fn refused_field_on_an_open_channel_is_applied() {
        database_test!(|db| async move {
            db.insert_channel(&text_channel("T", false))
                .await
                .expect("insert");

            for partial in refused_partials() {
                db.update_channel("T", &partial, vec![])
                    .await
                    .unwrap_or_else(|error| panic!("{partial:?}: {error:?}"));
            }

            let stored = db.fetch_channel("T").await.expect("fetch");
            assert!(!stored.is_protected(), "{stored:?}");
            let Channel::TextChannel {
                voice,
                announcement,
                ..
            } = &stored
            else {
                panic!("{stored:?}");
            };
            assert!(voice.is_some(), "voice was not written: {stored:?}");
            assert_eq!(announcement, &Some(true), "announcement was not written");
        });
    }

    // ---- update_channel_if_voice (F3: voice is written only over the voice
    // settings the edit read) ------------------------------------------------

    fn voice_of(channel: &Channel) -> Option<VoiceInformation> {
        match channel {
            Channel::TextChannel { voice, .. } => voice.clone(),
            other => panic!("not a text channel: {other:?}"),
        }
    }

    fn voice_channel(id: &str, voice: Option<VoiceInformation>) -> Channel {
        let mut channel = text_channel(id, false);
        if let Channel::TextChannel { voice: stored, .. } = &mut channel {
            *stored = voice;
        }
        channel
    }

    fn stored_settings() -> VoiceInformation {
        VoiceInformation {
            max_users: Some(5),
            disabled: false,
            e2ee_mode: Some(crate::VoiceE2eeMode::EncryptedOnly),
            allow_guests: None,
        }
    }

    fn is_settings_changed(result: &revolt_result::Result<Channel>) -> bool {
        matches!(
            result,
            Err(error) if matches!(
                &error.error_type,
                ErrorType::FailedValidation { error } if error == crate::VOICE_SETTINGS_CHANGED
            )
        )
    }

    /// Over the voice settings it read, the write applies and the channel as
    /// it was stored before the write comes back; a removed `voice` too.
    #[tokio::test]
    async fn voice_write_over_the_settings_read_applies() {
        database_test!(|db| async move {
            db.insert_channel(&voice_channel("V", Some(stored_settings())))
                .await
                .expect("insert");

            let written = VoiceInformation {
                max_users: Some(7),
                ..stored_settings()
            };
            let before = db
                .update_channel_if_voice(
                    "V",
                    &PartialChannel {
                        voice: Some(written.clone()),
                        name: Some("renamed".to_string()),
                        ..Default::default()
                    },
                    vec![],
                    VoiceExpectation::Stored(Some(&stored_settings())),
                )
                .await
                .expect("the write");
            assert_eq!(voice_of(&before), Some(stored_settings()), "pre-image");
            let Channel::TextChannel { name, .. } = &before else {
                unreachable!()
            };
            assert_eq!(name, "text", "pre-image name");

            let stored = db.fetch_channel("V").await.expect("fetch");
            assert_eq!(voice_of(&stored), Some(written.clone()));

            let before = db
                .update_channel_if_voice(
                    "V",
                    &PartialChannel::default(),
                    vec![crate::FieldsChannel::Voice],
                    VoiceExpectation::Stored(Some(&written)),
                )
                .await
                .expect("the removal");
            assert_eq!(voice_of(&before), Some(written));
            assert_eq!(voice_of(&db.fetch_channel("V").await.expect("fetch")), None);

            // No voice settings read, none stored: a legacy body making a
            // text channel a voice channel.
            let before = db
                .update_channel_if_voice(
                    "V",
                    &PartialChannel {
                        voice: Some(VoiceInformation::default()),
                        ..Default::default()
                    },
                    vec![],
                    VoiceExpectation::Stored(None),
                )
                .await
                .expect("the first voice settings");
            assert_eq!(voice_of(&before), None);
            assert_eq!(
                voice_of(&db.fetch_channel("V").await.expect("fetch")),
                Some(VoiceInformation::default())
            );
        });
    }

    /// The race F3 closes: voice settings read before a concurrent edit
    /// changed any one of their keys (or added or removed them) write
    /// nothing, and the edit is refused with `VOICE_SETTINGS_CHANGED`. The
    /// first row is the downgrade: a legacy write carrying the mode it read
    /// (Automatic) over an Encrypted-only channel.
    ///
    /// Control: the voice filter dropped from the MongoDB write, or the
    /// comparison dropped from the Reference one, turns every row red.
    #[tokio::test]
    async fn voice_write_over_stale_settings_writes_nothing() {
        database_test!(|db| async move {
            let stored = stored_settings();
            let stale_reads: Vec<(&str, Option<VoiceInformation>)> = vec![
                (
                    "mode read as Automatic",
                    Some(VoiceInformation {
                        e2ee_mode: None,
                        ..stored.clone()
                    }),
                ),
                (
                    "mode read as Open",
                    Some(VoiceInformation {
                        e2ee_mode: Some(crate::VoiceE2eeMode::Open),
                        ..stored.clone()
                    }),
                ),
                (
                    "guests read as on",
                    Some(VoiceInformation {
                        allow_guests: Some(true),
                        ..stored.clone()
                    }),
                ),
                (
                    "limit read as none",
                    Some(VoiceInformation {
                        max_users: None,
                        ..stored.clone()
                    }),
                ),
                (
                    "limit read as another",
                    Some(VoiceInformation {
                        max_users: Some(6),
                        ..stored.clone()
                    }),
                ),
                (
                    "switch read as off",
                    Some(VoiceInformation {
                        disabled: true,
                        ..stored.clone()
                    }),
                ),
                ("no voice read", None),
            ];

            db.insert_channel(&voice_channel("V", Some(stored.clone())))
                .await
                .expect("insert");

            for (row, read) in stale_reads {
                for (partial, remove) in [
                    (
                        PartialChannel {
                            voice: Some(VoiceInformation {
                                disabled: false,
                                max_users: None,
                                ..read.clone().unwrap_or_default()
                            }),
                            ..Default::default()
                        },
                        vec![],
                    ),
                    (PartialChannel::default(), vec![crate::FieldsChannel::Voice]),
                ] {
                    let result = db
                        .update_channel_if_voice("V", &partial, remove.clone(), VoiceExpectation::Stored(read.as_ref()))
                        .await;
                    assert!(
                        is_settings_changed(&result),
                        "{row} ({remove:?}): {result:?}"
                    );
                    assert_eq!(
                        voice_of(&db.fetch_channel("V").await.expect("fetch")),
                        Some(stored.clone()),
                        "{row} ({remove:?}) wrote"
                    );
                }
            }

            // Voice settings that appeared since a read that found none.
            db.insert_channel(&voice_channel("N", None))
                .await
                .expect("insert");
            db.update_channel(
                "N",
                &PartialChannel {
                    voice: Some(stored.clone()),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the concurrent edit");
            let result = db
                .update_channel_if_voice(
                    "N",
                    &PartialChannel {
                        voice: Some(VoiceInformation::default()),
                        ..Default::default()
                    },
                    vec![],
                    VoiceExpectation::Stored(None),
                )
                .await;
            assert!(is_settings_changed(&result), "{result:?}");
            assert_eq!(
                voice_of(&db.fetch_channel("N").await.expect("fetch")),
                Some(stored)
            );
        });
    }

    /// A stored mode this build does not know matches only a read of it.
    #[tokio::test]
    async fn voice_write_over_an_unknown_mode_matches_only_unknown() {
        database_test!(|db| async move {
            let unknown = VoiceInformation {
                e2ee_mode: Some(crate::VoiceE2eeMode::Unknown),
                ..Default::default()
            };
            db.insert_channel(&voice_channel("U", Some(unknown.clone())))
                .await
                .expect("insert");

            for mode in [
                None,
                Some(crate::VoiceE2eeMode::Open),
                Some(crate::VoiceE2eeMode::EncryptedOnly),
            ] {
                let read = VoiceInformation {
                    e2ee_mode: mode,
                    ..Default::default()
                };
                let result = db
                    .update_channel_if_voice(
                        "U",
                        &PartialChannel {
                            voice: Some(VoiceInformation::default()),
                            ..Default::default()
                        },
                        vec![],
                        VoiceExpectation::Stored(Some(&read)),
                    )
                    .await;
                assert!(is_settings_changed(&result), "{mode:?}: {result:?}");
            }

            db.update_channel_if_voice(
                "U",
                &PartialChannel {
                    voice: Some(VoiceInformation::default()),
                    ..Default::default()
                },
                vec![],
                VoiceExpectation::Stored(Some(&unknown)),
            )
            .await
            .expect("clearing the unknown mode it read");
            assert_eq!(
                voice_of(&db.fetch_channel("U").await.expect("fetch")),
                Some(VoiceInformation::default())
            );
        });
    }

    /// The other answers: a missing channel is `NotFound`; a protected
    /// channel still refuses a `voice` partial (`ChannelProtected`), even
    /// over the settings it read, and nothing is written.
    #[tokio::test]
    async fn voice_write_keeps_the_missing_and_protected_answers() {
        database_test!(|db| async move {
            let partial = PartialChannel {
                voice: Some(VoiceInformation::default()),
                ..Default::default()
            };
            let result = db
                .update_channel_if_voice("missing", &partial, vec![], VoiceExpectation::Stored(None))
                .await;
            assert!(
                matches!(&result, Err(error) if matches!(error.error_type, ErrorType::NotFound)),
                "{result:?}"
            );

            db.insert_channel(&text_channel("P", true))
                .await
                .expect("insert");
            let result = db
                .update_channel_if_voice("P", &partial, vec![], VoiceExpectation::Stored(None))
                .await;
            assert!(
                matches!(
                    &result,
                    Err(error) if matches!(error.error_type, ErrorType::ChannelProtected)
                ),
                "{result:?}"
            );
            assert_eq!(voice_of(&db.fetch_channel("P").await.expect("fetch")), None);
        });
    }

    /// An edit that writes no voice settings (`VoiceExpectation::Any`)
    /// writes over whatever is stored and returns the channel as it was
    /// stored, so the route takes its "before" from that, never from a stale
    /// read. Control: `Any` treated as `Stored(None)` refuses the write.
    #[tokio::test]
    async fn any_voice_writes_over_what_is_stored_and_returns_it() {
        database_test!(|db| async move {
            db.insert_channel(&voice_channel("A", Some(stored_settings())))
                .await
                .expect("insert");

            let before = db
                .update_channel_if_voice(
                    "A",
                    &PartialChannel {
                        name: Some("renamed".to_string()),
                        ..Default::default()
                    },
                    vec![],
                    VoiceExpectation::Any,
                )
                .await
                .expect("the write");
            assert_eq!(voice_of(&before), Some(stored_settings()), "pre-image");

            let stored = db.fetch_channel("A").await.expect("fetch");
            let Channel::TextChannel { name, .. } = &stored else {
                unreachable!()
            };
            assert_eq!(name, "renamed");
            assert_eq!(voice_of(&stored), Some(stored_settings()), "voice kept");
        });
    }

    /// MongoDB only (a no-op under REFERENCE): voice settings as older
    /// builds and hand edits may have stored them. Each matches a read of
    /// itself (the edit applies) and refuses a stale one. Controls: a strict
    /// `voice.e2ee_mode: null` (the literal "Automatic" row is refused
    /// forever); `voice.disabled: false` instead of `$ne: true` (the absent
    /// row is refused); an Int32/Int64 mismatch would fail the Int32 row.
    #[tokio::test]
    async fn stored_voice_shapes_match_a_read_of_themselves() {
        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };
            use bson::{doc, Bson, Document};

            let shapes: Vec<(&str, Bson)> = vec![
                ("empty object", Bson::Document(doc! {})),
                ("null", Bson::Null),
                ("Int32 limit", Bson::Document(doc! { "max_users": 5_i32 })),
                (
                    "explicit false flags",
                    Bson::Document(doc! { "disabled": false, "allow_guests": false }),
                ),
                (
                    "written-out Automatic",
                    Bson::Document(doc! { "e2ee_mode": "Automatic" }),
                ),
                (
                    "unknown mode",
                    Bson::Document(doc! { "e2ee_mode": "SomethingNew" }),
                ),
            ];
            let stale = VoiceInformation {
                e2ee_mode: Some(crate::VoiceE2eeMode::EncryptedOnly),
                ..Default::default()
            };

            db.insert_channel(&voice_channel("R", None))
                .await
                .expect("insert");
            let raw = mongo.col::<Document>("channels");
            for (row, shape) in shapes {
                raw.update_one(doc! { "_id": "R" }, doc! { "$set": { "voice": shape.clone() } })
                    .await
                    .expect("raw write");
                let read = voice_of(&db.fetch_channel("R").await.expect("fetch"));

                let result = db
                    .update_channel_if_voice(
                        "R",
                        &PartialChannel {
                            name: Some(format!("stale {row}")),
                            ..Default::default()
                        },
                        vec![],
                        VoiceExpectation::Stored(Some(&stale)),
                    )
                    .await;
                assert!(is_settings_changed(&result), "{row} stale: {result:?}");

                db.update_channel_if_voice(
                    "R",
                    &PartialChannel {
                        name: Some(row.to_string()),
                        ..Default::default()
                    },
                    vec![],
                    VoiceExpectation::Stored(read.as_ref()),
                )
                .await
                .unwrap_or_else(|error| panic!("{row} over a read of itself: {error:?}"));
                let Channel::TextChannel { name, .. } =
                    db.fetch_channel("R").await.expect("fetch")
                else {
                    unreachable!()
                };
                assert_eq!(name, row);
            }
        });
    }
}
