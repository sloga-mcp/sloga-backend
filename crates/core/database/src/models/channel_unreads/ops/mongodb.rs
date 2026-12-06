use std::collections::{BTreeSet, HashSet};

use bson::Document;
use futures::TryStreamExt;
use mongodb::options::FindOneAndUpdateOptions;
use mongodb::options::ReadPreference;
use mongodb::options::ReturnDocument;
use mongodb::options::SelectionCriteria;
use mongodb::options::UpdateOptions;
use revolt_result::Result;
use ulid::Ulid;

use crate::ChannelUnread;
use crate::MongoDb;

use super::AbstractChannelUnreads;

static COL: &str = "channel_unreads";
static CHANNELS: &str = "channels";

/// 11000, as a write error or a command error
fn is_duplicate_key(error: &mongodb::error::Error) -> bool {
    match &*error.kind {
        mongodb::error::ErrorKind::Write(mongodb::error::WriteFailure::WriteError(write_error)) => {
            write_error.code == 11000
        }
        mongodb::error::ErrorKind::Command(command_error) => command_error.code == 11000,
        _ => false,
    }
}

impl MongoDb {
    /// Delete every unread row for a channel if the channel no longer exists.
    /// Returns true if the channel is gone.
    ///
    /// This runs after the unread write, not before. `delete_channel` purges
    /// unreads, removes the channel doc, then purges again. If this check sees
    /// the channel, our acknowledged write came before the channel doc was
    /// removed, so the second purge removes the row. If it does not, the purge
    /// here removes it. A check before the write could pass and then have the
    /// write land after both purges.
    ///
    /// The read is pinned to the primary because the argument needs the
    /// primary's view of both our write and the channel delete.
    async fn discard_unreads_if_channel_gone(&self, channel_id: &str) -> Result<bool> {
        let exists = self
            .col::<Document>(CHANNELS)
            .find_one(doc! { "_id": channel_id })
            .projection(doc! { "_id": 1_i32 })
            .selection_criteria(SelectionCriteria::ReadPreference(ReadPreference::Primary))
            .await
            .map_err(|_| create_database_error!("find_one", CHANNELS))?
            .is_some();

        if exists {
            return Ok(false);
        }

        self.col::<Document>(COL)
            .delete_many(doc! { "_id.channel": channel_id })
            .await
            .map_err(|_| create_database_error!("delete_many", COL))?;

        warn!("Channel {channel_id} is gone; discarded its unread rows");
        Ok(true)
    }
}

#[async_trait]
impl AbstractChannelUnreads for MongoDb {
    /// Acknowledge a message, and returns updated channel unread.
    async fn acknowledge_message(
        &self,
        channel_id: &str,
        user_id: &str,
        message_id: &str,
    ) -> Result<Option<ChannelUnread>> {
        let unread = self
            .col::<ChannelUnread>(COL)
            .find_one_and_update(
                doc! {
                    "_id.channel": channel_id,
                    "_id.user": user_id,
                },
                doc! {
                    "$pull": {
                        "mentions": {
                            "$lte": message_id
                        }
                    },
                    "$set": {
                        "last_id": message_id
                    }
                },
            )
            .with_options(
                FindOneAndUpdateOptions::builder()
                    .upsert(true)
                    .return_document(ReturnDocument::After)
                    .build(),
            )
            .await
            .map_err(|_| create_database_error!("update_one", COL))?;

        if self.discard_unreads_if_channel_gone(channel_id).await? {
            return Ok(None);
        }

        Ok(unread)
    }

    /// Acknowledge many channels.
    async fn acknowledge_channels(&self, user_id: &str, channel_ids: &[String]) -> Result<()> {
        // Nothing to acknowledge; `insert_many` rejects an empty list.
        if channel_ids.is_empty() {
            return Ok(());
        }

        let current_time = Ulid::new().to_string();

        self.col::<Document>(COL)
            .delete_many(doc! {
                "_id.channel": {
                    "$in": channel_ids
                },
                "_id.user": user_id
            })
            .await
            .map_err(|_| create_database_error!("delete_many", COL))?;

        self.col::<Document>(COL)
            .insert_many(
                channel_ids
                    .iter()
                    .map(|channel_id| {
                        doc! {
                            "_id": {
                                "channel": channel_id,
                                "user": user_id
                            },
                            "last_id": &current_time
                        }
                    })
                    .collect::<Vec<Document>>(),
            )
            .await
            .map_err(|_| create_database_error!("update_many", COL))?;

        // Same post-write check as `discard_unreads_if_channel_gone`, batched
        // into one lookup and one purge.
        let present: HashSet<String> = self
            .col::<Document>(CHANNELS)
            .find(doc! { "_id": { "$in": channel_ids } })
            .projection(doc! { "_id": 1_i32 })
            .selection_criteria(SelectionCriteria::ReadPreference(ReadPreference::Primary))
            .await
            .map_err(|_| create_database_error!("find", CHANNELS))?
            .try_collect::<Vec<Document>>()
            .await
            .map_err(|_| create_database_error!("find", CHANNELS))?
            .into_iter()
            .filter_map(|channel| channel.get_str("_id").ok().map(str::to_owned))
            .collect();

        let missing: BTreeSet<&str> = channel_ids
            .iter()
            .map(String::as_str)
            .filter(|id| !present.contains(*id))
            .collect();

        if missing.is_empty() {
            return Ok(());
        }

        self.col::<Document>(COL)
            .delete_many(doc! {
                "_id.channel": {
                    "$in": missing.iter().copied().collect::<Vec<&str>>()
                }
            })
            .await
            .map_err(|_| create_database_error!("delete_many", COL))?;

        for id in missing {
            warn!("Channel {id} is gone; discarded its unread rows");
        }

        Ok(())
    }

    /// Move the message status pointers forward; see the trait.
    ///
    /// `$max` writes only (an update of the existing row, else a create), so
    /// two writers racing each other can only ever leave the greater value,
    /// and the other fields of the row are never touched. The gone-channel check runs after the write, as for the
    /// other writes (see `discard_unreads_if_channel_gone`).
    async fn advance_dm_status(
        &self,
        channel_id: &str,
        user_id: &str,
        delivered: Option<&str>,
        opened: Option<&str>,
    ) -> Result<Option<ChannelUnread>> {
        let (delivered, opened) = super::dm_status_targets(delivered, opened);

        let mut max = Document::new();
        if let Some(delivered) = delivered {
            max.insert("delivered_to", delivered);
        }
        if let Some(opened) = opened {
            max.insert("opened_to", opened);
        }

        let unread = if max.is_empty() {
            self.fetch_unread(user_id, channel_id).await?
        } else {
            // Not one upsert on the dotted paths. A row an upsert creates from
            // `_id.channel` / `_id.user` gets its `_id` fields in no fixed
            // order (observed on 8.2: both `{channel, user}` and
            // `{user, channel}`), and whole-document equality is
            // order-sensitive, so two such upserts racing for a missing row
            // can insert TWO rows for one (channel, user) instead of failing
            // with a duplicate key, and a later read sees either one.
            //
            // So: update an existing row, whatever its field order, by the
            // dotted paths without upserting; only if there is none, create
            // it by equality on the whole `_id` in the struct's order. Two
            // creates racing then collide on that one `_id`; the server
            // retries the loser as an update, and should it not, the loser
            // is retried here as the plain update. (`acknowledge_message` and
            // the mention upserts still upsert on the dotted paths and can
            // create such a twin row, pre-existing and left as is.)
            let collection = self.col::<ChannelUnread>(COL);
            let update_existing = || {
                collection
                    .find_one_and_update(
                        doc! {
                            "_id.channel": channel_id,
                            "_id.user": user_id,
                        },
                        doc! { "$max": max.clone() },
                    )
                    .with_options(
                        FindOneAndUpdateOptions::builder()
                            .return_document(ReturnDocument::After)
                            .build(),
                    )
            };

            match update_existing()
                .await
                .map_err(|_| create_database_error!("find_one_and_update", COL))?
            {
                Some(row) => Some(row),
                None => {
                    let created = collection
                        .find_one_and_update(
                            doc! {
                                "_id": {
                                    "channel": channel_id,
                                    "user": user_id,
                                },
                            },
                            doc! { "$max": max.clone() },
                        )
                        .with_options(
                            FindOneAndUpdateOptions::builder()
                                .upsert(true)
                                .return_document(ReturnDocument::After)
                                .build(),
                        )
                        .await;
                    match created {
                        Ok(row) => row,
                        Err(error) if is_duplicate_key(&error) => update_existing()
                            .await
                            .map_err(|_| create_database_error!("find_one_and_update", COL))?,
                        Err(_) => return Err(create_database_error!("find_one_and_update", COL)),
                    }
                }
            }
        };

        if self.discard_unreads_if_channel_gone(channel_id).await? {
            return Ok(None);
        }

        Ok(unread)
    }

    /// Add a mention.
    async fn add_mention_to_unread<'a>(
        &self,
        channel_id: &str,
        user_id: &str,
        message_ids: &[String],
    ) -> Result<()> {
        self.col::<Document>(COL)
            .update_one(
                doc! {
                    "_id.channel": channel_id,
                    "_id.user": user_id,
                },
                doc! {
                    "$push": {
                        "mentions": {
                            "$each": message_ids
                        }
                    }
                },
            )
            .with_options(UpdateOptions::builder().upsert(true).build())
            .await
            .map_err(|_| create_database_error!("update_one", COL))?;

        self.discard_unreads_if_channel_gone(channel_id).await?;
        Ok(())
    }

    /// Add a mention to multiple users.
    async fn add_mention_to_many_unreads<'a>(
        &self,
        channel_id: &str,
        user_ids: &[String],
        message_ids: &[String],
    ) -> Result<()> {
        self.col::<Document>(COL)
            .update_many(
                doc! {
                    "_id.channel": channel_id,
                    "_id.user": {
                        "$in": user_ids
                    },
                },
                doc! {
                    "$push": {
                        "mentions": {
                            "$each": message_ids
                        }
                    }
                },
            )
            .with_options(UpdateOptions::builder().upsert(true).build())
            .await
            .map_err(|_| create_database_error!("update_many", COL))?;

        self.discard_unreads_if_channel_gone(channel_id).await?;
        Ok(())
    }

    /// Fetch all channel unreads for a user.
    async fn fetch_unreads(&self, user_id: &str) -> Result<Vec<ChannelUnread>> {
        query!(
            self,
            find,
            COL,
            doc! {
                "_id.user": user_id
            }
        )
    }

    async fn fetch_unread_mentions(&self, user_id: &str) -> Result<Vec<ChannelUnread>> {
        query! {
            self,
            find,
            COL,
            doc! {
                "_id.user": user_id,
                "mentions": {"$ne": null}
            }
        }
    }

    /// Fetch unread for a specific user in a channel.
    async fn fetch_unread(&self, user_id: &str, channel_id: &str) -> Result<Option<ChannelUnread>> {
        query!(
            self,
            find_one,
            COL,
            doc! {
                "_id.user": user_id,
                "_id.channel": channel_id
            }
        )
    }

    /// Pull the ids from the mentions of the channel's unread rows; see the
    /// trait.
    async fn remove_mentions_of_messages(
        &self,
        channel_id: &str,
        message_ids: &[String],
    ) -> Result<()> {
        if message_ids.is_empty() {
            return Ok(());
        }
        self.col::<Document>(COL)
            .update_many(
                doc! {
                    "_id.channel": channel_id,
                    "mentions": { "$in": message_ids }
                },
                doc! { "$pull": { "mentions": { "$in": message_ids } } },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_many", COL))
    }
}
