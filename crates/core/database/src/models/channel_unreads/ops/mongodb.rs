use std::collections::{BTreeSet, HashSet};

use bson::Document;
use futures::TryStreamExt;
use mongodb::options::FindOneAndUpdateOptions;
use mongodb::options::ReadPreference;
use mongodb::options::ReturnDocument;
use mongodb::options::SelectionCriteria;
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

/// The positions of the documents an unordered `insert_many` failed to
/// insert, if every failure was a duplicate key
fn duplicate_key_indexes(error: &mongodb::error::Error) -> Option<Vec<usize>> {
    match &*error.kind {
        mongodb::error::ErrorKind::InsertMany(failure) if failure.write_concern_error.is_none() => {
            let errors = failure.write_errors.as_ref()?;
            errors
                .iter()
                .all(|error| error.code == 11000)
                .then(|| errors.iter().map(|error| error.index).collect())
        }
        _ => None,
    }
}

/// The update `acknowledge_message` applies
fn acknowledge_update(message_id: &str) -> Document {
    doc! {
        "$pull": {
            "mentions": {
                "$lte": message_id
            }
        },
        "$set": {
            "last_id": message_id
        }
    }
}

impl MongoDb {
    /// Apply `update` to the user's row for the channel, creating the row if
    /// there is none, and return the row after the write.
    ///
    /// Not one upsert on the dotted paths `_id.channel` / `_id.user`. A row
    /// such an upsert creates gets its `_id` fields in no fixed order (both
    /// `{channel, user}` and `{user, channel}` observed on 8.2), whole-`_id`
    /// equality is order-sensitive and the `compound_id` index on the dotted
    /// paths is not unique, so two such upserts racing for a missing row
    /// can insert TWO rows for one (channel, user), with no error. Readers
    /// then see both (the client keeps the last row per channel).
    ///
    /// So every write that may create a row goes through here (and
    /// `add_mention_to_many_unreads` does the same per user, batched):
    /// 1. update an existing row, whatever its field order, by the dotted
    ///    paths, without upserting;
    /// 2. only if there is none, create it by equality on the whole `_id`,
    ///    always built `{channel, user}`;
    /// 3. a create that loses a race hits the unique `_id` index (every
    ///    create builds the same `_id`); the server retries it as an update,
    ///    and should it not, it is retried here as the plain update.
    ///
    /// Step 2 cannot twin a row: step 1 found none in either order, and no
    /// writer creates the other order (`acknowledge_channels` inserts
    /// `{channel, user}` too).
    async fn update_or_create_unread(
        &self,
        channel_id: &str,
        user_id: &str,
        update: Document,
    ) -> Result<Option<ChannelUnread>> {
        let collection = self.col::<ChannelUnread>(COL);
        let update_existing = || {
            collection
                .find_one_and_update(
                    doc! {
                        "_id.channel": channel_id,
                        "_id.user": user_id,
                    },
                    update.clone(),
                )
                .with_options(
                    FindOneAndUpdateOptions::builder()
                        .return_document(ReturnDocument::After)
                        .build(),
                )
        };

        if let Some(row) = update_existing()
            .await
            .map_err(|_| create_database_error!("find_one_and_update", COL))?
        {
            return Ok(Some(row));
        }

        let created = collection
            .find_one_and_update(
                doc! {
                    "_id": {
                        "channel": channel_id,
                        "user": user_id,
                    },
                },
                update.clone(),
            )
            .with_options(
                FindOneAndUpdateOptions::builder()
                    .upsert(true)
                    .return_document(ReturnDocument::After)
                    .build(),
            )
            .await;
        match created {
            Ok(row) => Ok(row),
            Err(error) if is_duplicate_key(&error) => update_existing()
                .await
                .map_err(|_| create_database_error!("find_one_and_update", COL)),
            Err(_) => Err(create_database_error!("find_one_and_update", COL)),
        }
    }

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
            .update_or_create_unread(channel_id, user_id, acknowledge_update(message_id))
            .await?;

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

        let inserted = self
            .col::<Document>(COL)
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
            .ordered(false)
            .await;

        // A row another writer created since the delete has the same `_id`
        // (see `update_or_create_unread`), so it fails here instead of
        // standing beside ours; acknowledge it in place. Unordered, so one
        // such row does not cost the rest of the channels theirs.
        if let Err(error) = inserted {
            let indexes = duplicate_key_indexes(&error)
                .ok_or_else(|| create_database_error!("insert_many", COL))?;
            for index in indexes {
                self.update_or_create_unread(
                    &channel_ids[index],
                    user_id,
                    acknowledge_update(&current_time),
                )
                .await?;
            }
        }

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
    /// `$max` writes only (an update of the existing row, else a create; see
    /// `update_or_create_unread`), so two writers racing each other can only
    /// ever leave the greater value, and the other fields of the row are
    /// never touched. The gone-channel check runs after the write, as for
    /// the other writes (see `discard_unreads_if_channel_gone`).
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
            self.update_or_create_unread(channel_id, user_id, doc! { "$max": max })
                .await?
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
        self.update_or_create_unread(
            channel_id,
            user_id,
            doc! {
                "$push": {
                    "mentions": {
                        "$each": message_ids
                    }
                }
            },
        )
        .await?;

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
        // The steps of `update_or_create_unread`, batched: one round trip
        // each for every user rather than three per user. (Not one `$in`
        // upsert: that creates the dotted rows of no fixed order, and once
        // any user has a row it creates none for the others.)
        //
        // Each user once, or a user listed twice gets the ids twice.
        let mut seen = HashSet::new();
        let user_ids: Vec<&str> = user_ids
            .iter()
            .map(String::as_str)
            .filter(|user_id| seen.insert(*user_id))
            .collect();
        if user_ids.is_empty() {
            return Ok(());
        }

        let push = doc! {
            "$push": {
                "mentions": {
                    "$each": message_ids
                }
            }
        };

        // 1. Who has a row, in either field order, and update those
        let existing: HashSet<String> = self
            .col::<Document>(COL)
            .find(doc! {
                "_id.channel": channel_id,
                "_id.user": { "$in": user_ids.as_slice() },
            })
            .projection(doc! { "_id": 1_i32 })
            .await
            .map_err(|_| create_database_error!("find", COL))?
            .try_collect::<Vec<Document>>()
            .await
            .map_err(|_| create_database_error!("find", COL))?
            .into_iter()
            .filter_map(|row| {
                row.get_document("_id")
                    .ok()?
                    .get_str("user")
                    .ok()
                    .map(str::to_owned)
            })
            .collect();

        if !existing.is_empty() {
            self.col::<Document>(COL)
                .update_many(
                    doc! {
                        "_id.channel": channel_id,
                        "_id.user": {
                            "$in": existing.iter().map(String::as_str).collect::<Vec<&str>>()
                        },
                    },
                    push.clone(),
                )
                .await
                .map_err(|_| create_database_error!("update_many", COL))?;
        }

        // 2. Create the others' rows, `_id` always `{channel, user}`
        let missing: Vec<&str> = user_ids
            .into_iter()
            .filter(|user_id| !existing.contains(*user_id))
            .collect();
        if !missing.is_empty() {
            let inserted = self
                .col::<Document>(COL)
                .insert_many(
                    missing
                        .iter()
                        .map(|user_id| {
                            doc! {
                                "_id": {
                                    "channel": channel_id,
                                    "user": *user_id,
                                },
                                "mentions": message_ids,
                            }
                        })
                        .collect::<Vec<Document>>(),
                )
                .ordered(false)
                .await;

            // 3. A row created since step 1 fails on the `_id` index; push
            // onto it instead
            if let Err(error) = inserted {
                let indexes = duplicate_key_indexes(&error)
                    .ok_or_else(|| create_database_error!("insert_many", COL))?;
                for index in indexes {
                    self.update_or_create_unread(channel_id, missing[index], push.clone())
                        .await?;
                }
            }
        }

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

    /// Remove every unread row of one user; see the trait.
    async fn delete_unreads_for_user(&self, user_id: &str) -> Result<()> {
        self.col::<Document>(COL)
            .delete_many(doc! {
                "_id.user": user_id
            })
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("delete_many", COL))
    }
}
