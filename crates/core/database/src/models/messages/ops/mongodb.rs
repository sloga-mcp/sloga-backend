use bson::{to_bson, Document};
use futures::try_join;
use futures::StreamExt;
use mongodb::error::{ErrorKind, WriteFailure};
use mongodb::options::{FindOptions, Hint};
use revolt_models::v0::{MessageSort, UNREAD_COUNT_CAP};
use revolt_result::Result;
use std::collections::{HashMap, HashSet};
use std::time::SystemTime;
use ulid::Ulid;

use crate::models::admin_migrations::PROTECTED_NONCE_INDEX_NAME;
use crate::models::protected_blobs::ops::mongodb::insert_message_claiming;
use crate::{
    AbstractChannels, AppendMessage, Channel, DocumentId, FieldsMessage, IntoDocumentPath, Message,
    MessageQuery, MessageTimePeriod, MongoDb, PartialMessage, ProtectedReadView,
};

use super::{
    blob_claim_device, first_id_at, AbstractMessages, ThreadStats, UnreadSummary,
    UNREAD_SCAN_WINDOW,
};

static COL: &str = "messages";
static COL_CHANNELS: &str = "channels";

/// The most message ids one blob mark of a bulk delete names
const BLOB_MARK_BATCH: usize = 1_000;

/// Whether `error` is a duplicate key on the protected replay index
/// (`PROTECTED_NONCE_INDEX_NAME`, W2 Decision 15) and on nothing else
///
/// Matched on the index name the server puts in its E11000 message
/// (`... collection: <ns> index: <name> dup key: { ... }`), read at the first
/// ` index: ` so a key value can never supply the name. A duplicate `_id`,
/// or a duplicate on any other index, is not a replay and stays a
/// `DatabaseError`.
fn is_protected_nonce_duplicate(error: &mongodb::error::Error) -> bool {
    let ErrorKind::Write(WriteFailure::WriteError(write)) = error.kind.as_ref() else {
        return false;
    };

    write.code == 11000
        && write
            .message
            .split_once(" index: ")
            .and_then(|(_, rest)| rest.strip_prefix(PROTECTED_NONCE_INDEX_NAME))
            .is_some_and(|rest| rest.starts_with(" dup key"))
}

impl MongoDb {
    /// The post-insert half of `insert_message`'s protect race guard: a
    /// field-level `$inc` of the channel's `txn_serial` (the serialization
    /// counter `protected_channels/ops/mongodb.rs` uses; never read, no
    /// other field touched), filtered on `protected != true`. If it matches
    /// nothing, or its outcome is unknown, the message is deleted again and
    /// the insert refused (fails closed).
    async fn hold_channel_unprotected(&self, message: &Message) -> Result<()> {
        let held = self
            .col::<Document>(COL_CHANNELS)
            .update_one(
                doc! { "_id": &message.channel, "protected": { "$ne": true } },
                doc! { "$inc": { "txn_serial": 1_i64 } },
            )
            .await;

        if matches!(&held, Ok(result) if result.matched_count == 1) {
            return Ok(());
        }

        if let Err(error) = self
            .col::<Document>(COL)
            .delete_one(doc! { "_id": &message.id })
            .await
        {
            revolt_config::capture_error(&error);
        }

        // Report the protected refusal when that is what happened. Only a
        // TextChannel is held, so there is no thread parent to read.
        if held.is_ok() {
            message.validate_protected_insert(self.fetch_channel(&message.channel).await, None)?;
        }

        Err(create_database_error!("update_one", COL_CHANNELS))
    }
}

/// Name of the `{author: 1}` index on `messages`. MUST match the copies in
/// `init.rs` and `scripts.rs`.
const AUTHOR_INDEX: &str = "author";

/// The `count_author_messages_since` filter.
fn author_messages_since_filter(
    author: &str,
    cutoff_id: &str,
    exclude_channels: &[String],
) -> Document {
    doc! {
        "author": author,
        "_id": { "$gte": cutoff_id },
        "channel": { "$nin": exclude_channels },
    }
}

/// Run the author count with an optional index hint, handing back the
/// driver's own error so a missing index can be told apart from any other
/// failure.
async fn count_author_messages(
    col: &mongodb::Collection<Document>,
    filter: Document,
    hint: Option<Hint>,
) -> mongodb::error::Result<u64> {
    let count = col.count_documents(filter);
    match hint {
        Some(hint) => count.hint(hint).await,
        None => count.await,
    }
}

/// Open the `fetch_message_ids_by_author_since` read with an optional index
/// hint, handing back the driver's own error for the same reason
/// `count_author_messages` does. Oldest first; only `_id` and `channel`
/// come back.
async fn find_author_message_ids(
    col: &mongodb::Collection<Document>,
    filter: Document,
    limit: i64,
    hint: Option<Hint>,
) -> mongodb::error::Result<mongodb::Cursor<Document>> {
    let find = col
        .find(filter)
        .projection(doc! { "_id": 1_i32, "channel": 1_i32 })
        .sort(doc! { "_id": 1_i32 })
        .limit(limit);
    match hint {
        Some(hint) => find.hint(hint).await,
        None => find.await,
    }
}

/// Whether the server refused a hint because the named index does not exist
/// (code 2, BadValue). That is a database that never ran the migrations:
/// every `database_test!` run, for one.
fn is_missing_hint_index(err: &mongodb::error::Error) -> bool {
    matches!(
        err.kind.as_ref(),
        mongodb::error::ErrorKind::Command(command)
            if command.code == 2 && command.message.contains("hint")
    )
}

/// The `fetch_thread_stats` aggregation, kept apart so a test can `explain()`
/// exactly what runs.
///
/// Only `channel` and `_id` survive the match, so the `channel_id_compound`
/// `{channel: 1, _id: 1}` index covers the whole pipeline: an IXSCAN with no
/// FETCH, however long the threads are. Reading any other field (`system`
/// included) would fetch every message of every thread on the page.
fn thread_stats_pipeline(channel_ids: &[String]) -> Vec<Document> {
    vec![
        doc! { "$match": { "channel": { "$in": channel_ids } } },
        doc! { "$project": { "channel": 1_i32, "_id": 1_i32 } },
        doc! { "$group": {
            "_id": "$channel",
            // The starter's id equals the thread id; every other message is a reply.
            "replies": { "$sum": { "$cond": [ { "$ne": [ "$_id", "$channel" ] }, 1_i32, 0_i32 ] } },
            // ULIDs sort by creation time, so the greatest id is the newest message.
            "last": { "$max": "$_id" },
        } },
    ]
}

/// The `$or` arms of the servable predicate of `view` (design 7.5 "S4"),
/// None when `view` serves every row
///
/// `encrypted: { $ne: null }` matches only a present, non-null field: the
/// rows that decode to `encrypted: Some(_)`, the exact complement of the wipe
/// job's `encrypted: null`. The `_id <= B` arm exists only while the channel
/// has a boundary and is not wiped.
fn servable_arms(view: &ProtectedReadView) -> Option<Vec<Document>> {
    if !view.protected {
        return None;
    }

    let mut arms = vec![doc! { "encrypted": { "$ne": null } }];
    if let (Some(boundary), false) = (&view.boundary, view.wiped) {
        arms.push(doc! { "_id": { "$lte": boundary } });
    }
    Some(arms)
}

#[async_trait]
impl AbstractMessages for MongoDb {
    /// Insert a new message into the database
    ///
    /// Refuses a message that breaks the protected-channel stored shape
    /// (design 2.6), judged on a channel read made here, just before the write.
    ///
    /// The read alone is check-then-act against `protect_channel` (which
    /// reads "no messages" and writes the channel). So after inserting into
    /// an unprotected text channel, this writes the channel document too,
    /// filtered on `protected != true`:
    /// - this write first: protect's transaction later writes the same
    ///   document, write-conflicts, retries, and its new snapshot sees the
    ///   message (inserted before this write), so protect refuses;
    /// - protect's write first (committed, or uncommitted, in which case
    ///   this write waits for it): the filter matches nothing, the message
    ///   is deleted again and the insert is refused.
    ///
    /// Not one transaction: every send into a busy channel would write the
    /// same channel document transactionally and conflict with every other
    /// send. A plain write just serializes behind them.
    ///
    /// A second message carrying `encrypted` under a `(channel, nonce)`
    /// already stored hits the partial unique index
    /// `PROTECTED_NONCE_INDEX_NAME` and is refused with `DuplicateNonce`, the
    /// answer the in-memory nonce cache gives (W2 Decision 15). Any other
    /// insert error, a duplicate `_id` included, is a `DatabaseError`.
    ///
    /// The same channel read refuses a row that is not a system message in a
    /// group marked encrypted-only (`Message::validate_e2ee_only_insert`).
    /// Before that, it refuses every row, system messages and ciphertext
    /// included, in a voice channel without a text chat
    /// (`Channel::refuse_no_text`) and in a thread under one. That setting
    /// never changes, so it needs no check after the insert.
    ///
    /// A message with `blob_ids` (S3) is the one case that IS a transaction:
    /// the insert and the claim of its blobs commit together or not at all
    /// (`insert_message_claiming`). Only a protected channel takes
    /// `blob_ids`, and a protected channel has no hold to write, so those
    /// sends share no document with each other. A claim miss is
    /// `ProtectedBlobInvalid` and stores nothing; a replayed nonce is
    /// `DuplicateNonce` as below and claims nothing.
    async fn insert_message(&self, message: &Message) -> Result<()> {
        let channel = self.fetch_channel(&message.channel).await;
        if let Ok(channel) = &channel {
            channel.refuse_no_text()?;
        }
        message.validate_e2ee_only_insert(&channel).await?;
        // Only an unprotected server text channel can become protected (2.1)
        let guard = matches!(
            &channel,
            Ok(Channel::TextChannel {
                protected: false,
                ..
            })
        );
        // A thread is judged by its parent (W2 audit B1)
        let parent = match &channel {
            Ok(Channel::Thread { parent_channel, .. }) => {
                Some(self.fetch_channel(parent_channel).await)
            }
            _ => None,
        };
        if let Some(Ok(parent)) = &parent {
            parent.refuse_no_text()?;
        }
        message.validate_protected_insert(channel, parent)?;

        // With files: insert and claim in one transaction. The shape check
        // above passed `blob_ids` only for a protected channel, so `guard`
        // is false and no step below is skipped.
        if let Some(blob_ids) = &message.blob_ids {
            let device_id = blob_claim_device(message)?;
            return insert_message_claiming(
                self,
                COL,
                message,
                device_id,
                blob_ids,
                is_protected_nonce_duplicate,
            )
            .await;
        }

        self.insert_one(COL, &message).await.map_err(|error| {
            if is_protected_nonce_duplicate(&error) {
                create_error!(DuplicateNonce)
            } else {
                revolt_config::capture_internal_error!(error);
                create_database_error!("insert_one", COL)
            }
        })?;

        if guard {
            self.hold_channel_unprotected(message).await?;
        }

        Ok(())
    }

    /// Fetch a message by its id
    async fn fetch_message(&self, id: &str) -> Result<Message> {
        query!(self, find_one_by_id, COL, id)?.ok_or_else(|| create_error!(NotFound))
    }

    /// Fetch multiple messages by given query
    async fn fetch_messages(&self, query: MessageQuery) -> Result<Vec<Message>> {
        self.fetch_servable_messages(query, &ProtectedReadView::unprotected())
            .await
    }

    /// Fetch the messages of `query` that `view` serves: `servable_arms`
    /// joins the filter as a top-level `$or`, so both directions of a
    /// `nearby` read and the limit see only servable rows
    async fn fetch_servable_messages(
        &self,
        query: MessageQuery,
        view: &ProtectedReadView,
    ) -> Result<Vec<Message>> {
        // A protected channel holds no text the server may search (O-12)
        if view.protected && query.filter.query.is_some() {
            return Ok(vec![]);
        }

        let mut filter = doc! {};

        // 1. Apply message filters
        if let Some(channel) = query.filter.channel {
            filter.insert("channel", channel);
        }

        if let Some(author) = query.filter.author {
            filter.insert("author", author);
        }

        let is_search_query = if let Some(query) = query.filter.query {
            filter.insert(
                "$text",
                doc! {
                    "$search": query
                },
            );

            true
        } else {
            false
        };

        if let Some(pinned) = query.filter.pinned {
            filter.insert("pinned", pinned);
        };

        // 1.1. Keep only the rows `view` serves (design 7.5 "S4")
        if let Some(arms) = servable_arms(view) {
            filter.insert("$or", arms);
        }

        // 2. Find query limit
        let limit = query.limit.unwrap_or(50);

        // 3. Apply message time period
        match query.time_period {
            MessageTimePeriod::Relative { nearby } => {
                // 3.1. Prepare filters
                let mut older_message_filter = filter.clone();
                let mut newer_message_filter = filter;

                older_message_filter.insert(
                    "_id",
                    doc! {
                        "$lt": &nearby
                    },
                );

                newer_message_filter.insert(
                    "_id",
                    doc! {
                        "$gte": &nearby
                    },
                );

                // 3.2. Execute in both directions
                let (a, b) = try_join!(
                    self.find_with_options::<_, Message>(
                        COL,
                        newer_message_filter,
                        FindOptions::builder()
                            .limit(limit / 2 + 1)
                            .sort(doc! {
                                "_id": 1_i32
                            })
                            .build(),
                    ),
                    self.find_with_options::<_, Message>(
                        COL,
                        older_message_filter,
                        FindOptions::builder()
                            .limit(limit / 2 + 1)
                            .sort(doc! {
                                "_id": -1_i32
                            })
                            .build(),
                    )
                )
                .map_err(|_| create_database_error!("find", COL))?;

                Ok([a, b].concat())
            }
            MessageTimePeriod::Absolute {
                before,
                after,
                sort,
            } => {
                // 3.1. Apply message ID filter
                if let Some(doc) = match (before, after) {
                    (Some(before), Some(after)) => Some(doc! {
                        "$lt": before,
                        "$gt": after
                    }),
                    (Some(before), _) => Some(doc! {
                        "$lt": before
                    }),
                    (_, Some(after)) => Some(doc! {
                        "$gt": after
                    }),
                    _ => None,
                } {
                    filter.insert("_id", doc);
                }

                // 3.2. Execute with given message sort
                self.find_with_options(
                    COL,
                    filter,
                    FindOptions::builder()
                        .limit(limit)
                        .sort(match sort.unwrap_or(MessageSort::Latest) {
                            // Sort by relevance, fallback to latest
                            MessageSort::Relevance => {
                                if is_search_query {
                                    doc! {
                                        "score": {
                                            "$meta": "textScore"
                                        }
                                    }
                                } else {
                                    doc! {
                                        "_id": -1_i32
                                    }
                                }
                            }
                            // Sort by latest first
                            MessageSort::Latest => doc! {
                                "_id": -1_i32
                            },
                            // Sort by oldest first
                            MessageSort::Oldest => doc! {
                                "_id": 1_i32
                            },
                        })
                        .build(),
                )
                .await
                .map_err(|_| create_database_error!("find", COL))
            }
        }
    }

    /// Fetch multiple messages by given IDs
    async fn fetch_messages_by_id(&self, ids: &[String]) -> Result<Vec<Message>> {
        self.find_with_options(
            COL,
            doc! {
                "_id": {
                    "$in": ids
                }
            },
            None,
        )
        .await
        .map_err(|_| create_database_error!("find", COL))
    }

    /// Update a given message with new information
    async fn update_message(
        &self,
        id: &str,
        message: &PartialMessage,
        remove: Vec<FieldsMessage>,
    ) -> Result<()> {
        query!(
            self,
            update_one_by_id,
            COL,
            id,
            message,
            remove.iter().map(|x| x as &dyn IntoDocumentPath).collect(),
            None
        )
        .map(|_| ())
    }

    /// Append information to a given message
    async fn append_message(&self, id: &str, append: &AppendMessage) -> Result<()> {
        let mut query = doc! {};

        if let Some(embeds) = &append.embeds {
            if !embeds.is_empty() {
                query.insert(
                    "$push",
                    doc! {
                        "embeds": {
                            "$each": to_bson(embeds)
                                .map_err(|_| create_database_error!("to_bson", "embeds"))?
                        }
                    },
                );
            }
        }

        if query.is_empty() {
            return Ok(());
        }

        self.col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": id
                },
                query,
            )
            .await
            .map_err(|_| create_database_error!("update_one", COL))
            // The message may have been deleted while its embeds were being fetched.
            .and_then(|result| {
                if result.matched_count == 0 {
                    Err(create_error!(NotFound))
                } else {
                    Ok(())
                }
            })
    }

    /// Count published (Crossposted-flagged) messages in a channel at/after
    /// `min_id`. `channel` + `_id` lead so only one hour of one channel is
    /// scanned before the bit filter applies.
    async fn count_crossposts_since(&self, channel: &str, min_id: &str) -> Result<usize> {
        let mask = 1_i64 << (revolt_models::v0::MessageFlags::Crossposted as i64);
        query!(
            self,
            count_documents,
            COL,
            doc! {
                "channel": channel,
                "_id": { "$gte": min_id },
                "flags": { "$bitsAllSet": mask }
            }
        )
        .map(|count| count as usize)
    }

    /// Count an author's messages since a cutoff, outside some channels.
    ///
    /// Hinted onto the `author` index: left to itself the planner may take
    /// the `_id` range instead, which walks every message anyone sent since
    /// the cutoff. A database without that index refuses the hint, and only
    /// that refusal falls back to an unhinted count. The answer is the same,
    /// just slower; any other error fails the call.
    async fn count_author_messages_since(
        &self,
        author: &str,
        cutoff_id: &str,
        exclude_channels: &[String],
    ) -> Result<u64> {
        let col = self.col::<Document>(COL);
        let filter = author_messages_since_filter(author, cutoff_id, exclude_channels);
        let hint = Some(Hint::Name(AUTHOR_INDEX.to_string()));
        let counted = match count_author_messages(&col, filter.clone(), hint).await {
            Err(err) if is_missing_hint_index(&err) => {
                warn!("messages index `{AUTHOR_INDEX}` is missing; counting without the hint");
                count_author_messages(&col, filter, None).await
            }
            other => other,
        };
        counted.map_err(|err| {
            revolt_config::capture_internal_error!(err);
            create_database_error!("count_documents", COL)
        })
    }

    /// Summarise the unread tail of a channel.
    ///
    /// One aggregation, bounded twice: `channel` + `_id` lead the match so the
    /// sort is served straight off the index, the scan stops after
    /// `UNREAD_SCAN_WINDOW` messages, and the group only ever sees a cap's
    /// worth of the rest — a channel with 50k unread messages costs the same
    /// as one with a thousand.
    async fn summarise_unread(
        &self,
        channel: &str,
        after_id: Option<&str>,
        user: &str,
    ) -> Result<UnreadSummary> {
        let mut filter = doc! { "channel": channel };
        if let Some(after_id) = after_id {
            filter.insert("_id", doc! { "$gt": after_id });
        }

        let mut cursor = self
            .col::<Document>(COL)
            .aggregate(vec![
                doc! { "$match": filter },
                doc! { "$sort": { "_id": 1 } },
                doc! { "$limit": UNREAD_SCAN_WINDOW as i64 },
                // The reader's own messages are never unread to them.
                doc! { "$match": { "author": { "$ne": user } } },
                doc! { "$limit": UNREAD_COUNT_CAP as i64 },
                doc! { "$group": {
                    "_id": null,
                    "count": { "$sum": 1 },
                    "attachments": { "$max": {
                        "$cond": [
                            { "$gt": [ { "$size": { "$ifNull": [ "$attachments", [] ] } }, 0 ] },
                            1,
                            0
                        ]
                    } }
                } },
            ])
            .await
            .map_err(|_| create_database_error!("aggregate", COL))?;

        // Empty tail — the group stage emits nothing at all.
        let Some(doc) = cursor.next().await else {
            return Ok(UnreadSummary::default());
        };

        let doc = doc.map_err(|_| create_database_error!("aggregate", COL))?;

        // `$sum`/`$max` are Int32 at this scale, but read either width rather
        // than silently reporting zero if the server ever widens them.
        let int = |key: &str| {
            doc.get_i32(key)
                .map(i64::from)
                .or_else(|_| doc.get_i64(key))
                .unwrap_or_default()
        };

        Ok(UnreadSummary {
            count: int("count").clamp(0, UNREAD_COUNT_CAP as i64) as u32,
            attachments: int("attachments") > 0,
        })
    }

    /// Reply counts and newest message ids for the given threads
    ///
    /// One index-covered aggregation (see `thread_stats_pipeline`). System
    /// messages are deliberately NOT filtered out: telling them apart means
    /// reading `system`, which forces a document fetch and turns every forum
    /// page load into a scan of whole threads. They are rare in threads and
    /// count as activity (see [`ThreadStats`]).
    ///
    /// Returns one entry per distinct requested id, in first-seen order, like
    /// the reference driver; an id with no messages reports `0` / `None`.
    async fn fetch_thread_stats(&self, channel_ids: &[String]) -> Result<Vec<ThreadStats>> {
        let mut stats: Vec<ThreadStats> = Vec::with_capacity(channel_ids.len());
        let mut slots: HashMap<&str, usize> = HashMap::with_capacity(channel_ids.len());
        for id in channel_ids {
            if !slots.contains_key(id.as_str()) {
                slots.insert(id.as_str(), stats.len());
                stats.push(ThreadStats {
                    channel: id.clone(),
                    ..Default::default()
                });
            }
        }

        if stats.is_empty() {
            return Ok(stats);
        }

        let mut cursor = self
            .col::<Document>(COL)
            .aggregate(thread_stats_pipeline(channel_ids))
            .await
            .map_err(|_| create_database_error!("aggregate", COL))?;

        // A thread with no messages emits no group at all; its entry keeps
        // the defaults. Anything malformed fails the call rather than
        // reporting a plausible-looking zero.
        while let Some(doc) = cursor.next().await {
            let doc = doc.map_err(|_| create_database_error!("aggregate", COL))?;

            let channel = doc
                .get_str("_id")
                .map_err(|_| create_database_error!("aggregate", COL))?;
            let Some(&slot) = slots.get(channel) else {
                continue;
            };

            // `$sum` is Int32 at any realistic size and widens to Int64 past
            // it; read either, then saturate into the u32.
            let replies = doc
                .get_i32("replies")
                .map(i64::from)
                .or_else(|_| doc.get_i64("replies"))
                .map_err(|_| create_database_error!("aggregate", COL))?;
            let last = doc
                .get_str("last")
                .map_err(|_| create_database_error!("aggregate", COL))?;

            stats[slot].replies = u32::try_from(replies.max(0)).unwrap_or(u32::MAX);
            stats[slot].last_message_id = Some(last.to_owned());
        }

        Ok(stats)
    }

    /// Add a new reaction to a message
    async fn add_reaction(&self, id: &str, emoji: &str, user: &str) -> Result<()> {
        self.col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": id
                },
                doc! {
                    "$addToSet": {
                        format!("reactions.{emoji}"): user
                    }
                },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Remove a reaction from a message
    async fn remove_reaction(&self, id: &str, emoji: &str, user: &str) -> Result<()> {
        self.col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": id
                },
                doc! {
                    "$pull": {
                        format!("reactions.{emoji}"): user
                    }
                },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Remove reaction from a message
    async fn clear_reaction(&self, id: &str, emoji: &str) -> Result<()> {
        self.col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": id
                },
                doc! {
                    "$unset": {
                        format!("reactions.{emoji}"): 1
                    }
                },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// Delete a message from the database by its id
    async fn delete_message(&self, id: &str) -> Result<()> {
        query!(self, delete_one_by_id, COL, id).map(|_| ())
    }

    /// Delete messages from a channel by their ids and corresponding channel id
    async fn delete_messages(&self, channel: &str, ids: &[String]) -> Result<()> {
        self.col::<Document>(COL)
            .delete_many(doc! {
                "channel": channel,
                "_id": {
                    "$in": ids
                }
            })
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("delete_many", COL))
    }

    /// Delete all messages from a specific author in a server from a certain ULID onwards
    async fn delete_messages_by_author_since(
        &self,
        channels: &[String],
        author: &str,
        since: SystemTime,
    ) -> Result<HashMap<String, Vec<String>>> {
        let threshold_ulid = Ulid::from_datetime(since).to_string();

        let filter = doc! {
            "author": author,
            "channel": { "$in": channels },
            "_id": { "$gte": &threshold_ulid }
        };

        let pipeline = vec![
            doc! { "$match": filter.clone() },
            doc! {
                "$project": {
                    "channel": 1_i32,
                    "message_id": "$_id",
                    "attachment_ids": {
                        "$map": {
                            "input": { "$ifNull": ["$attachments", Vec::<bson::Bson>::new()] },
                            "as": "a",
                            "in": "$$a._id"
                        }
                    }
                }
            },
            doc! {
                "$group": {
                    "_id": "$channel",
                    "message_ids": { "$push": "$message_id" },
                    "attachment_ids_nested": { "$push": "$attachment_ids" }
                }
            },
            doc! {
                "$project": {
                    "message_ids": 1_i32,
                    "attachment_ids": {
                        "$reduce": {
                            "input": "$attachment_ids_nested",
                            "initialValue": Vec::<bson::Bson>::new(),
                            "in": { "$setUnion": ["$$value", "$$this"] }
                        }
                    }
                }
            },
        ];

        #[derive(serde::Deserialize)]
        struct AggregatedChannel {
            #[serde(rename = "_id")]
            channel: String,
            message_ids: Vec<String>,
            #[serde(default)]
            attachment_ids: Vec<String>,
        }

        let mut cursor = self
            .col::<Document>(COL)
            .aggregate(pipeline)
            .await
            .map_err(|_| create_database_error!("aggregate", COL))?
            .with_type::<AggregatedChannel>();

        let mut deleted_messages: HashMap<String, Vec<String>> = HashMap::new();
        let mut attachment_ids: HashSet<String> = HashSet::new();

        // Drain the whole cursor before any write. A skipped row would still be deleted by
        // the `delete_many` below, with its attachments never marked and no event sent.
        while let Some(result) = cursor.next().await {
            let item = result.map_err(|_| create_database_error!("aggregate", COL))?;
            attachment_ids.extend(item.attachment_ids);
            deleted_messages.insert(item.channel, item.message_ids);
        }

        // The messages that carry protected files, read before they go
        let with_blobs = self.messages_with_blobs(filter.clone()).await?;

        // Mark attachments as deleted before deleting messages
        if !attachment_ids.is_empty() {
            self.col::<Document>("attachments")
                .update_many(
                    doc! {
                        "_id": {
                            "$in": attachment_ids.into_iter().collect::<Vec<String>>()
                        }
                    },
                    doc! {
                        "$set": {
                            "deleted": true
                        }
                    },
                )
                .await
                .map_err(|_| create_database_error!("update_many", "attachments"))?;
        }

        self.col::<Document>(COL)
            .delete_many(filter)
            .await
            .map_err(|_| create_database_error!("delete_many", COL))?;

        self.mark_blobs_of_deleted(&with_blobs).await;

        Ok(deleted_messages)
    }

    /// Ids of an author's messages in some channels, oldest first
    ///
    /// Hinted onto the `author` index, as `count_author_messages_since` is:
    /// the read then walks the author's own messages and nothing else. A
    /// database without that index refuses the hint, and only that refusal
    /// falls back to an unhinted read; any other error fails the call. The
    /// cursor is read by hand, so a row that does not read back fails the
    /// call instead of being skipped.
    async fn fetch_message_ids_by_author_since(
        &self,
        channels: &[String],
        author: &str,
        since: SystemTime,
        limit: usize,
    ) -> Result<Vec<(String, String)>> {
        let col = self.col::<Document>(COL);
        let first_id = first_id_at(since);
        let filter = doc! {
            "author": author,
            "channel": { "$in": channels },
            "_id": { "$gte": &first_id }
        };
        let limit = i64::try_from(limit.max(1)).unwrap_or(i64::MAX);

        let hint = Some(Hint::Name(AUTHOR_INDEX.to_string()));
        let found = match find_author_message_ids(&col, filter.clone(), limit, hint).await {
            Err(err) if is_missing_hint_index(&err) => {
                warn!("messages index `{AUTHOR_INDEX}` is missing; reading without the hint");
                find_author_message_ids(&col, filter, limit, None).await
            }
            other => other,
        };
        let mut cursor = found.map_err(|err| {
            revolt_config::capture_internal_error!(err);
            create_database_error!("find", COL)
        })?;

        let mut rows = Vec::new();
        while let Some(row) = cursor.next().await {
            let row = row.map_err(|_| create_database_error!("find", COL))?;
            let (Ok(id), Ok(channel)) = (row.get_str("_id"), row.get_str("channel")) else {
                return Err(create_database_error!("find", COL));
            };
            rows.push((channel.to_string(), id.to_string()));
        }

        Ok(rows)
    }

    async fn delete_messages_by_user(&self, user_id: &str) -> Result<()> {
        // The messages that carry protected files, read before they go
        let with_blobs = self
            .messages_with_blobs(doc! { "author": user_id })
            .await?;

        self.delete_bulk_messages(doc! {
            "author": user_id,
        })
        .await?;

        self.mark_blobs_of_deleted(&with_blobs).await;
        Ok(())
    }

    async fn remove_message_attachment(&self, message_id: &str, file_id: &str) -> Result<()> {
        self.col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": message_id
                },
                doc! {
                    // A large-attachment prune must strip the file from
                    // wherever it lives on the message: the ordinary
                    // `attachments` array OR a forwarded snapshot's own
                    // `forwarded.attachments` copies — otherwise the
                    // snapshot renders a 404 for a blob that's been
                    // S3-collected.
                    "$pull": {
                        "attachments": {
                            "_id": file_id
                        },
                        "forwarded.attachments": {
                            "_id": file_id
                        }
                    }
                },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// One batch of the `history_wipes` job, oldest first
    ///
    /// `channel` + `_id` lead, so the range is served off the `{channel, _id}`
    /// index; `encrypted: null` then needs the document, which the caller
    /// wants anyway (attachments). The cursor is read by hand rather than
    /// through `find_with_options`: a release build there drops a row that
    /// does not decode, and a batch that loses rows can come back empty while
    /// plaintext is left, which would let the job mark the wipe done.
    ///
    /// A row that does not decode fails the call with a plain `DatabaseError`.
    /// The decode error is dropped, neither reported nor logged: its text can
    /// quote the stored plaintext, and the job already logs the failed channel
    /// every tick and sends it to Sentry once, with a fixed message.
    async fn fetch_history_wipe_batch(
        &self,
        channel: &str,
        boundary: &str,
        limit: i64,
    ) -> Result<Vec<Message>> {
        let mut cursor = self
            .col::<Message>(COL)
            .find(doc! {
                "channel": channel,
                "_id": { "$lte": boundary },
                // Missing or null: the rows that decode to `encrypted: None`
                "encrypted": null,
            })
            .sort(doc! { "_id": 1_i32 })
            .limit(limit.max(1))
            .await
            .map_err(|_| create_database_error!("find", COL))?;

        let mut batch = Vec::new();
        while let Some(message) = cursor.next().await {
            let message = message.map_err(|_| create_database_error!("find", COL))?;
            batch.push(message);
        }

        Ok(batch)
    }

    /// Delete the listed plaintext rows of a channel at or below the boundary;
    /// returns how many went
    ///
    /// Still served by `{channel, _id}`: the `$in` and the `$lte` both bound
    /// `_id`.
    async fn delete_messages_by_ids(
        &self,
        channel: &str,
        boundary: &str,
        ids: &[String],
    ) -> Result<u64> {
        if ids.is_empty() {
            return Ok(0);
        }

        self.col::<Document>(COL)
            .delete_many(doc! {
                "channel": channel,
                // Never a row above B, whatever the list says
                "_id": { "$in": ids, "$lte": boundary },
                // Never a row carrying `encrypted`, whatever the list says
                "encrypted": null,
            })
            .await
            .map(|result| result.deleted_count)
            .map_err(|_| create_database_error!("delete_many", COL))
    }

    /// Id of the newest row of a channel, off the `{channel, _id}` index
    async fn fetch_newest_message_id(&self, channel: &str) -> Result<Option<String>> {
        self.col::<DocumentId>(COL)
            .find_one(doc! { "channel": channel })
            .sort(doc! { "_id": -1_i32 })
            .projection(doc! { "_id": 1_i32 })
            .await
            .map(|row| row.map(|row| row.id))
            .map_err(|_| create_database_error!("find_one", COL))
    }

    async fn remove_forwarded_attachment(&self, file_id: &str) -> Result<Vec<(String, String)>> {
        // `forwarded.attachments._id` has no index: this is a collection
        // scan, run only on a staff removal
        let mut cursor = self
            .col::<Document>(COL)
            .find(doc! {
                "forwarded.attachments._id": file_id
            })
            .projection(doc! { "_id": 1_i32, "channel": 1_i32 })
            .await
            .map_err(|_| create_database_error!("find", COL))?;

        // A row that does not read back fails the call, so the caller never
        // acts on fewer messages than carry the file
        let mut touched = Vec::new();
        while let Some(row) = cursor.next().await {
            let row = row.map_err(|_| create_database_error!("find", COL))?;
            let (Ok(id), Ok(channel)) = (row.get_str("_id"), row.get_str("channel")) else {
                return Err(create_database_error!("find", COL));
            };
            touched.push((channel.to_string(), id.to_string()));
        }

        if touched.is_empty() {
            return Ok(touched);
        }

        let ids: Vec<String> = touched.iter().map(|(_, id)| id.clone()).collect();
        self.col::<Document>(COL)
            .update_many(
                doc! {
                    "_id": {
                        "$in": ids
                    },
                    "forwarded.attachments._id": file_id
                },
                doc! {
                    "$pull": {
                        "forwarded.attachments": {
                            "_id": file_id
                        }
                    }
                },
            )
            .await
            .map_err(|_| create_database_error!("update_many", COL))?;

        touched.sort();
        Ok(touched)
    }
}

impl IntoDocumentPath for FieldsMessage {
    fn as_path(&self) -> Option<&'static str> {
        Some(match self {
            FieldsMessage::Pinned => "pinned",
            FieldsMessage::Components => "components",
        })
    }
}

impl MongoDb {
    /// The ids of the messages matching `filter` that carry `blob_ids`,
    /// read ahead of a delete of those messages. A failed read fails the
    /// call, so the caller deletes nothing.
    async fn messages_with_blobs(&self, mut filter: Document) -> Result<Vec<String>> {
        filter.insert("blob_ids", doc! { "$type": "array" });
        let mut cursor = self
            .col::<Document>(COL)
            .find(filter)
            .projection(doc! { "_id": 1_i32 })
            .await
            .map_err(|_| create_database_error!("find", COL))?;

        let mut ids: Vec<String> = Vec::new();
        while let Some(row) = cursor.next().await {
            let row = row.map_err(|_| create_database_error!("find", COL))?;
            if let Ok(id) = row.get_str("_id") {
                ids.push(id.to_string());
            }
        }
        Ok(ids)
    }

    /// Mark the protected blobs of messages that were just deleted
    /// `Deleted { MessageGone }`, `BLOB_MARK_BATCH` message ids at a time.
    ///
    /// This runs after the delete, never before it: a mark is final, so one
    /// made ahead of a delete that then failed would destroy the files of
    /// messages that are still there. A mark that fails here is reported and
    /// passed over. Its rows stay attached to a message that no longer
    /// exists, which the reconciler finds and removes.
    async fn mark_blobs_of_deleted(&self, message_ids: &[String]) {
        use crate::{AbstractProtectedChannelBlobs, ProtectedBlobDeletedReason};

        for batch in message_ids.chunks(BLOB_MARK_BATCH) {
            if let Err(error) = self
                .mark_protected_blobs_deleted_for_messages(
                    batch,
                    ProtectedBlobDeletedReason::MessageGone,
                )
                .await
            {
                revolt_config::capture_internal_error!(error);
            }
        }
    }

    pub async fn delete_bulk_messages(&self, projection: Document) -> Result<()> {
        let mut for_attachments = projection.clone();
        for_attachments.insert(
            "attachments",
            doc! {
                "$exists": 1_i32
            },
        );

        // Check if there are any attachments we need to delete.
        let message_ids_with_attachments = self
            .find_with_options::<_, DocumentId>(
                COL,
                for_attachments,
                FindOptions::builder()
                    .projection(doc! { "_id": 1_i32 })
                    .build(),
            )
            .await
            .map_err(|_| create_database_error!("find_many", "attachments"))?
            .into_iter()
            .map(|x| x.id)
            .collect::<Vec<String>>();

        // If we found any, mark them as deleted.
        if !message_ids_with_attachments.is_empty() {
            self.col::<Document>("attachments")
                .update_many(
                    doc! {
                        "message_id": {
                            "$in": message_ids_with_attachments
                        }
                    },
                    doc! {
                        "$set": {
                            "deleted": true
                        }
                    },
                )
                .await
                .map_err(|_| create_database_error!("update_many", "attachments"))?;
        }

        // And then delete said messages.
        self.col::<Document>(COL)
            .delete_many(projection)
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("delete_many", COL))
    }
}

#[cfg(test)]
mod tests {
    use bson::{doc, Bson};

    use crate::models::admin_migrations::protected_nonce_index;
    use crate::{Message, SystemMessage, ThreadStats};

    use super::thread_stats_pipeline;

    const AUTHOR: &str = "01AUTHOR0000000000000000000";

    /// `rand` keeps ids unique when two messages share a millisecond.
    fn ulid(ms: u64, rand: u128) -> String {
        ulid::Ulid::from_parts(ms, rand).to_string()
    }

    fn message(id: &str, channel: &str) -> Message {
        Message {
            id: id.to_string(),
            channel: channel.to_string(),
            author: AUTHOR.to_string(),
            content: Some("hello".to_string()),
            ..Default::default()
        }
    }

    /// Exactly one entry per requested thread, wherever it sits in the result.
    fn entry<'a>(stats: &'a [ThreadStats], channel: &str) -> &'a ThreadStats {
        let found: Vec<&ThreadStats> = stats.iter().filter(|s| s.channel == channel).collect();
        assert_eq!(found.len(), 1, "one entry for {channel} in {stats:?}");
        found[0]
    }

    #[tokio::test]
    async fn thread_stats_count_replies_and_track_the_newest_message() {
        database_test!(|db| async move {
            // A post's starter shares the post's id.
            let starter_only = ulid(1_000, 1);
            db.insert_message(&message(&starter_only, &starter_only))
                .await
                .unwrap();

            let busy = ulid(1_000, 2);
            db.insert_message(&message(&busy, &busy)).await.unwrap();
            let replies = [ulid(2_000, 1), ulid(3_000, 1), ulid(4_000, 1)];
            for reply in &replies {
                db.insert_message(&message(reply, &busy)).await.unwrap();
            }

            // Newer than everything above, but in a channel nobody asked about.
            db.insert_message(&message(&ulid(9_000, 1), &ulid(1_000, 9)))
                .await
                .unwrap();

            let unknown = ulid(1_000, 3);

            assert!(db.fetch_thread_stats(&[]).await.unwrap().is_empty());

            // Two threads in one call, plus an id with no messages and a repeat.
            let stats = db
                .fetch_thread_stats(&[
                    starter_only.clone(),
                    busy.clone(),
                    unknown.clone(),
                    busy.clone(),
                ])
                .await
                .unwrap();
            assert_eq!(stats.len(), 3, "one entry per distinct id: {stats:?}");

            let only = entry(&stats, &starter_only);
            assert_eq!(only.replies, 0, "the starter is not a reply");
            assert_eq!(only.last_message_id.as_deref(), Some(starter_only.as_str()));

            let busy_stats = entry(&stats, &busy);
            assert_eq!(busy_stats.replies, 3);
            assert_eq!(
                busy_stats.last_message_id.as_deref(),
                Some(replies[2].as_str())
            );

            let missing = entry(&stats, &unknown);
            assert_eq!(missing.replies, 0);
            assert_eq!(missing.last_message_id, None);
        });
    }

    #[tokio::test]
    async fn thread_stats_follow_deletes_and_count_system_messages() {
        database_test!(|db| async move {
            let thread = ulid(1_000, 1);
            db.insert_message(&message(&thread, &thread)).await.unwrap();
            let replies = [ulid(2_000, 1), ulid(3_000, 1), ulid(4_000, 1)];
            for reply in &replies {
                db.insert_message(&message(reply, &thread)).await.unwrap();
            }

            let ids = [thread.clone()];
            let stats = db.fetch_thread_stats(&ids).await.unwrap();
            assert_eq!(stats[0].replies, 3);
            assert_eq!(
                stats[0].last_message_id.as_deref(),
                Some(replies[2].as_str())
            );

            // Deleting the newest reply falls back to the one before it.
            db.delete_message(&replies[2]).await.unwrap();
            let stats = db.fetch_thread_stats(&ids).await.unwrap();
            assert_eq!(stats[0].replies, 2);
            assert_eq!(
                stats[0].last_message_id.as_deref(),
                Some(replies[1].as_str())
            );

            // System messages count as activity, by design: filtering them
            // out would cost the index-covered query.
            let system = ulid(5_000, 1);
            db.insert_message(&Message {
                content: None,
                system: Some(SystemMessage::Text {
                    content: "pinned a message".to_string(),
                }),
                ..message(&system, &thread)
            })
            .await
            .unwrap();
            let stats = db.fetch_thread_stats(&ids).await.unwrap();
            assert_eq!(stats[0].replies, 3);
            assert_eq!(stats[0].last_message_id.as_deref(), Some(system.as_str()));

            // The starter was never counted, so losing it leaves the count alone.
            db.delete_message(&thread).await.unwrap();
            let stats = db.fetch_thread_stats(&ids).await.unwrap();
            assert_eq!(stats[0].replies, 3);
            assert_eq!(stats[0].last_message_id.as_deref(), Some(system.as_str()));
        });
    }

    /// The fallback in `count_author_messages_since` would hide a hint that
    /// names no real index, so this pins the hint's name against the index
    /// the migrations create, and pins the fallback's error match against what
    /// the server actually says. Mongo-only; a no-op under REFERENCE.
    #[tokio::test]
    async fn author_count_hint_names_the_migrated_author_index() {
        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };
            use super::{
                author_messages_since_filter, count_author_messages, is_missing_hint_index,
                AUTHOR_INDEX,
            };
            use mongodb::options::Hint;

            let other = "01OTHERAUTHOR0000000000000";
            let (c1, c2) = (ulid(1, 1), ulid(1, 2));
            db.insert_message(&message(&ulid(2_000, 1), &c1))
                .await
                .unwrap();
            db.insert_message(&message(&ulid(3_000, 1), &c1))
                .await
                .unwrap();
            db.insert_message(&message(&ulid(2_000, 2), &c2))
                .await
                .unwrap();
            db.insert_message(&message(&ulid(500, 1), &c1))
                .await
                .unwrap();
            db.insert_message(&Message {
                author: other.to_string(),
                ..message(&ulid(2_000, 3), &c1)
            })
            .await
            .unwrap();

            let col = mongo.col::<bson::Document>("messages");
            let cutoff = ulid(1_000, 0);
            let excluded = vec![c2.clone()];
            let filter = || author_messages_since_filter(AUTHOR, &cutoff, &excluded);
            let hint = || Some(Hint::Name(AUTHOR_INDEX.to_string()));

            // `database_test!` hands over an un-migrated database: the server
            // refuses the hint, and the classifier recognizes the refusal...
            let err = count_author_messages(&col, filter(), hint())
                .await
                .expect_err("a hint naming a missing index must fail");
            assert!(is_missing_hint_index(&err), "{err:?}");
            // ...which the op falls back from.
            assert_eq!(
                db.count_author_messages_since(AUTHOR, &cutoff, &excluded)
                    .await
                    .unwrap(),
                2
            );

            // Exactly the index `init.rs` creates, name spelled out so a
            // renamed constant fails here. The strict hint now resolves.
            mongo
                .db()
                .run_command(doc! {
                    "createIndexes": "messages",
                    "indexes": [ { "key": { "author": 1_i32 }, "name": "author" } ]
                })
                .await
                .expect("failed to create the messages author index");
            assert_eq!(
                count_author_messages(&col, filter(), hint()).await.unwrap(),
                2
            );
            assert_eq!(
                db.count_author_messages_since(AUTHOR, &cutoff, &excluded)
                    .await
                    .unwrap(),
                2
            );

            // Another BadValue is not mistaken for a missing index.
            let err = count_author_messages(&col, doc! { "$bogus": 1_i32 }, None)
                .await
                .expect_err("an unknown top-level operator must fail");
            assert!(!is_missing_hint_index(&err), "{err:?}");
        });
    }

    /// The same pin for `fetch_message_ids_by_author_since`: on an
    /// un-migrated database its hint is refused and the op falls back; with
    /// the migrated index in place the hinted read opens and the op answers
    /// the same. Mongo-only; a no-op under REFERENCE.
    #[tokio::test]
    async fn author_id_read_hint_names_the_migrated_author_index() {
        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };
            use super::{find_author_message_ids, is_missing_hint_index, AUTHOR_INDEX};
            use mongodb::options::Hint;
            use std::time::{Duration, SystemTime};

            let (c1, c2) = (ulid(1, 1), ulid(1, 2));
            let (first, second) = (ulid(2_000, 1), ulid(3_000, 1));
            db.insert_message(&message(&second, &c1)).await.unwrap();
            db.insert_message(&message(&first, &c2)).await.unwrap();
            db.insert_message(&message(&ulid(500, 1), &c1))
                .await
                .unwrap();

            let since = SystemTime::UNIX_EPOCH + Duration::from_millis(1_000);
            let channels = vec![c1.clone(), c2.clone()];
            let expected = vec![(c2.clone(), first.clone()), (c1.clone(), second.clone())];

            let col = mongo.col::<bson::Document>("messages");
            let filter = || {
                doc! {
                    "author": AUTHOR,
                    "channel": { "$in": channels.as_slice() },
                    "_id": { "$gte": ulid(1_000, 0) },
                }
            };
            let hint = || Some(Hint::Name(AUTHOR_INDEX.to_string()));

            // `database_test!` hands over an un-migrated database: the server
            // refuses the hint, and the classifier recognizes the refusal...
            let err = match find_author_message_ids(&col, filter(), 10, hint()).await {
                Err(err) => err,
                Ok(_) => panic!("a hint naming a missing index must fail"),
            };
            assert!(is_missing_hint_index(&err), "{err:?}");
            // ...which the op falls back from.
            assert_eq!(
                db.fetch_message_ids_by_author_since(&channels, AUTHOR, since, 10)
                    .await
                    .unwrap(),
                expected
            );

            // Exactly the index `init.rs` creates. The strict hint now resolves.
            mongo
                .db()
                .run_command(doc! {
                    "createIndexes": "messages",
                    "indexes": [ { "key": { "author": 1_i32 }, "name": "author" } ]
                })
                .await
                .expect("failed to create the messages author index");
            assert!(
                find_author_message_ids(&col, filter(), 10, hint())
                    .await
                    .is_ok(),
                "the hint must resolve once the index exists"
            );
            assert_eq!(
                db.fetch_message_ids_by_author_since(&channels, AUTHOR, since, 10)
                    .await
                    .unwrap(),
                expected
            );
        });
    }

    /// Every `stage` (with its `indexName`) inside any `winningPlan`.
    fn winning_stages(value: &Bson, in_winner: bool, out: &mut Vec<(String, Option<String>)>) {
        match value {
            Bson::Document(doc) => {
                if in_winner {
                    if let Ok(stage) = doc.get_str("stage") {
                        let index = doc.get_str("indexName").ok().map(str::to_owned);
                        out.push((stage.to_owned(), index));
                    }
                }
                for (key, child) in doc {
                    winning_stages(child, in_winner || key == "winningPlan", out);
                }
            }
            Bson::Array(items) => {
                for item in items {
                    winning_stages(item, in_winner, out);
                }
            }
            _ => {}
        }
    }

    /// The stats query must stay covered by `channel_id_compound`: an index
    /// scan that never fetches a document. Mongo-only; a no-op under REFERENCE.
    #[tokio::test]
    async fn thread_stats_pipeline_is_covered_by_the_channel_id_index() {
        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };

            // `database_test!` hands over an un-migrated database. These
            // MUST match the `messages` indexes in `init.rs`; the pinned one
            // and the protected nonce one also lead with `channel`, so the
            // planner has a real choice. The nonce index is partial on
            // `encrypted: {$exists: true}`, which the stats match does not
            // imply, so it must never be the one chosen.
            mongo
                .db()
                .run_command(doc! {
                    "createIndexes": "messages",
                    "indexes": [
                        { "key": { "channel": 1_i32, "_id": 1_i32 }, "name": "channel_id_compound" },
                        { "key": { "channel": 1_i32, "pinned": 1_i32 }, "name": "channel_pinned_compound" },
                        protected_nonce_index(),
                    ]
                })
                .await
                .expect("failed to create messages indexes");

            let threads = [ulid(1_000, 1), ulid(1_000, 2)];
            for (n, thread) in threads.iter().enumerate() {
                db.insert_message(&message(thread, thread)).await.unwrap();
                for ms in 0..10_u64 {
                    db.insert_message(&message(&ulid(2_000 + ms, n as u128), thread))
                        .await
                        .unwrap();
                }
            }

            let explain = mongo
                .db()
                .run_command(doc! {
                    "explain": {
                        "aggregate": "messages",
                        "pipeline": thread_stats_pipeline(&threads),
                        "cursor": {},
                    },
                    "verbosity": "queryPlanner",
                })
                .await
                .expect("explain failed");

            let mut stages = Vec::new();
            winning_stages(&Bson::Document(explain.clone()), false, &mut stages);

            assert!(
                stages.iter().any(|(stage, index)| stage == "IXSCAN"
                    && index.as_deref() == Some("channel_id_compound")),
                "expected an IXSCAN on channel_id_compound: {stages:?}\n{explain:?}"
            );
            assert!(
                !stages
                    .iter()
                    .any(|(stage, _)| stage == "FETCH" || stage == "COLLSCAN"),
                "the stats query must not touch documents: {stages:?}\n{explain:?}"
            );
        });
    }
}

/// `hold_channel_unprotected` driven directly, so each branch runs on every
/// run (the insert-vs-protect race test in `messages/model.rs` only reaches
/// the protect-first branch when its timing lands there). Mongo only: under
/// `TEST_DB=REFERENCE` these return early; Reference closes the race by
/// holding `channels` instead.
#[cfg(test)]
mod protect_hold_tests {
    use bson::Document;
    use revolt_result::ErrorType;

    use crate::{AbstractChannels, AbstractMessages, Channel, Database, Message, MongoDb};

    use super::{COL, COL_CHANNELS};

    const CHANNEL: &str = "01J9Z3K4M5N6P7Q8R9S0T1V2W3";
    const MESSAGE: &str = "01JA0000000000000000000H01";

    /// Seeded on the channel so "not incremented" is read off a stored
    /// value, not off an absent field
    const SERIAL: i64 = 5;

    /// An unprotected server text channel, inserted through the driver;
    /// then `protected` (if `protect`) and `txn_serial` written raw, as a
    /// protect committing after `insert_message`'s channel read would; then
    /// a plaintext row inserted raw, as `insert_message`'s insert step does.
    /// Returns that message.
    async fn setup(mongo: &MongoDb, protect: bool) -> Message {
        let channel: Channel = serde_json::from_value(serde_json::json!({
            "channel_type": "TextChannel",
            "_id": CHANNEL,
            "server": "01J9Z3K4M5N6P7Q8R9S0T1V2W6",
            "name": "general",
        }))
        .expect("text channel");
        assert!(!channel.is_protected());
        mongo.insert_channel(&channel).await.expect("channel");

        let set = if protect {
            doc! { "protected": true, "txn_serial": SERIAL }
        } else {
            doc! { "txn_serial": SERIAL }
        };
        let written = mongo
            .col::<Document>(COL_CHANNELS)
            .update_one(doc! { "_id": CHANNEL }, doc! { "$set": set })
            .await
            .expect("raw channel write");
        assert_eq!(written.matched_count, 1);
        assert_eq!(
            mongo
                .fetch_channel(CHANNEL)
                .await
                .expect("channel")
                .is_protected(),
            protect
        );

        let message = Message {
            id: MESSAGE.to_string(),
            channel: CHANNEL.to_string(),
            author: "01HZXBBBBBBBBBBBBBBBBBBBBB".to_string(),
            content: Some("hi".to_string()),
            ..Default::default()
        };
        mongo
            .col::<Message>(COL)
            .insert_one(&message)
            .await
            .expect("raw message row");
        assert!(row_exists(mongo).await);

        message
    }

    async fn channel_doc(mongo: &MongoDb) -> Document {
        mongo
            .col::<Document>(COL_CHANNELS)
            .find_one(doc! { "_id": CHANNEL })
            .await
            .expect("channel read")
            .expect("channel")
    }

    async fn row_exists(mongo: &MongoDb) -> bool {
        mongo
            .col::<Document>(COL)
            .find_one(doc! { "_id": MESSAGE })
            .await
            .expect("message read")
            .is_some()
    }

    /// Protect committed first: the guard write matches nothing, the row is
    /// deleted again, the plaintext refusal is reported, and the channel
    /// document is left exactly as protect wrote it
    #[tokio::test]
    async fn hold_channel_unprotected_deletes_the_row_once_protect_committed() {
        database_test!(|db| async move {
            let Database::MongoDb(mongo) = &db else {
                eprintln!(
                    "NOTE: hold_channel_unprotected_deletes_the_row_once_protect_committed runs on MONGODB only; skipped on REFERENCE"
                );
                return;
            };
            let message = setup(mongo, true).await;

            let error = mongo
                .hold_channel_unprotected(&message)
                .await
                .expect_err("a protected channel refuses the insert");
            match error.error_type {
                ErrorType::ProtectedFieldRefused { ref field } => assert_eq!(field, "content"),
                other => panic!("expected ProtectedFieldRefused {{ content }}, got {other:?}"),
            }

            assert!(!row_exists(mongo).await, "plaintext row left behind");
            let fetched = mongo.fetch_message(MESSAGE).await.map(|_| ());
            assert!(
                matches!(
                    fetched.as_ref().map_err(|e| &e.error_type),
                    Err(ErrorType::NotFound)
                ),
                "expected NotFound, got {fetched:?}"
            );

            let channel = channel_doc(mongo).await;
            assert_eq!(channel.get_bool("protected").ok(), Some(true));
            assert_eq!(channel.get_i64("txn_serial").ok(), Some(SERIAL));
        });
    }

    /// Still unprotected: the guard write holds the channel (`txn_serial` up
    /// by exactly one) and the row stays
    #[tokio::test]
    async fn hold_channel_unprotected_keeps_the_row_in_an_unprotected_channel() {
        database_test!(|db| async move {
            let Database::MongoDb(mongo) = &db else {
                eprintln!(
                    "NOTE: hold_channel_unprotected_keeps_the_row_in_an_unprotected_channel runs on MONGODB only; skipped on REFERENCE"
                );
                return;
            };
            let message = setup(mongo, false).await;

            mongo
                .hold_channel_unprotected(&message)
                .await
                .expect("an unprotected channel holds");

            assert!(row_exists(mongo).await, "row deleted from an open channel");
            assert_eq!(
                mongo.fetch_message(MESSAGE).await.expect("stored").content,
                message.content
            );

            let channel = channel_doc(mongo).await;
            assert!(!channel.contains_key("protected"));
            assert_eq!(channel.get_i64("txn_serial").ok(), Some(SERIAL + 1));
        });
    }
}

/// The durable `cid` replay guard (W2 Decision 15), driven straight through
/// `insert_message` so the in-memory nonce cache is not in the path. The
/// test database is un-migrated, so each test builds the index from the one
/// spec `init.rs` and revision 75 use. Mongo only: under `TEST_DB=REFERENCE`
/// these return early; the Reference emulation has its own tests in
/// `reference.rs`.
#[cfg(test)]
mod nonce_index_tests {
    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
    use revolt_result::{ErrorType, Result};

    use crate::models::admin_migrations::protected_nonce_index;
    use crate::{
        AbstractChannels, AbstractMessages, Channel, Database, EncryptedPayload, Message, MongoDb,
    };

    const PROTECTED: &str = "01J9Z3K4M5N6P7Q8R9S0T1V2W3";
    const PROTECTED_OTHER: &str = "01J9Z3K4M5N6P7Q8R9S0T1V2W4";
    const PLAINTEXT: &str = "01J9Z3K4M5N6P7Q8R9S0T1V2W5";
    const SERVER: &str = "01J9Z3K4M5N6P7Q8R9S0T1V2W6";
    const AUTHOR: &str = "01HZXBBBBBBBBBBBBBBBBBBBBB";

    /// Client message ids (`Message.nonce`), ULIDs as a protected send needs
    const CID: &str = "01JA0000000000000000000C01";
    const CID_OTHER: &str = "01JA0000000000000000000C02";

    async fn create_nonce_index(mongo: &MongoDb) {
        mongo
            .db()
            .run_command(doc! {
                "createIndexes": "messages",
                "indexes": [protected_nonce_index()]
            })
            .await
            .expect("create the replay index");
    }

    async fn text_channel(mongo: &MongoDb, id: &str, protected: bool) {
        let channel: Channel = serde_json::from_value(serde_json::json!({
            "channel_type": "TextChannel",
            "_id": id,
            "server": SERVER,
            "name": "general",
            "protected": protected,
        }))
        .expect("text channel");
        assert_eq!(channel.is_protected(), protected);
        mongo.insert_channel(&channel).await.expect("channel");
    }

    /// A structurally valid payload (design 2.6); `seed` varies the AEAD
    /// nonce, so a replay is never caught on `encrypted.nonce` by accident
    fn payload(seed: u8) -> EncryptedPayload {
        EncryptedPayload {
            v: EncryptedPayload::VERSION,
            group_id: "ab".repeat(32),
            epoch: 0,
            sender_device_id: "cd".repeat(16),
            nonce: STANDARD_NO_PAD.encode([seed; EncryptedPayload::NONCE_BYTES]),
            ciphertext: STANDARD_NO_PAD.encode([seed; EncryptedPayload::CIPHERTEXT_MIN_BYTES]),
            sig: STANDARD_NO_PAD.encode([seed; EncryptedPayload::SIG_BYTES]),
            franking: None,
        }
    }

    fn encrypted(id: &str, channel: &str, cid: &str, seed: u8) -> Message {
        Message {
            id: id.to_string(),
            channel: channel.to_string(),
            author: AUTHOR.to_string(),
            nonce: Some(cid.to_string()),
            encrypted: Some(payload(seed)),
            ..Default::default()
        }
    }

    fn plaintext(id: &str, cid: &str) -> Message {
        Message {
            id: id.to_string(),
            channel: PLAINTEXT.to_string(),
            author: AUTHOR.to_string(),
            nonce: Some(cid.to_string()),
            content: Some("hi".to_string()),
            ..Default::default()
        }
    }

    fn assert_duplicate_nonce(result: Result<()>) {
        let error = result.expect_err("a replayed (channel, nonce) must be refused");
        assert!(
            matches!(error.error_type, ErrorType::DuplicateNonce),
            "expected DuplicateNonce, got {:?}",
            error.error_type
        );
    }

    fn assert_insert_database_error(result: Result<()>) {
        let error = result.expect_err("a duplicate _id must be refused");
        match error.error_type {
            ErrorType::DatabaseError {
                ref operation,
                ref collection,
            } => {
                assert_eq!(operation, "insert_one");
                assert_eq!(collection, "messages");
            }
            other => panic!("expected DatabaseError, got {other:?}"),
        }
    }

    async fn assert_not_stored(mongo: &MongoDb, id: &str) {
        let fetched = mongo.fetch_message(id).await.map(|_| ());
        assert!(
            matches!(
                fetched.as_ref().map_err(|e| &e.error_type),
                Err(ErrorType::NotFound)
            ),
            "expected NotFound for {id}, got {fetched:?}"
        );
    }

    /// A second protected message under a stored `(channel, nonce)` is
    /// `DuplicateNonce` and leaves no row; a new nonce, or the same nonce in
    /// another channel, is not a replay
    #[tokio::test]
    async fn insert_message_refuses_a_replayed_protected_nonce() {
        database_test!(|db| async move {
            let Database::MongoDb(mongo) = &db else {
                eprintln!(
                    "NOTE: insert_message_refuses_a_replayed_protected_nonce runs on MONGODB only; skipped on REFERENCE"
                );
                return;
            };
            create_nonce_index(mongo).await;
            text_channel(mongo, PROTECTED, true).await;
            text_channel(mongo, PROTECTED_OTHER, true).await;

            let first = encrypted("01JA0000000000000000000M01", PROTECTED, CID, 1);
            mongo
                .insert_message(&first)
                .await
                .expect("the first protected message");

            // A fresh id and a fresh AEAD nonce: the message nonce alone is the key
            let replay = encrypted("01JA0000000000000000000M02", PROTECTED, CID, 2);
            assert_duplicate_nonce(mongo.insert_message(&replay).await);
            assert_not_stored(mongo, &replay.id).await;
            assert_eq!(
                mongo.fetch_message(&first.id).await.expect("kept"),
                first,
                "the first message must be untouched"
            );

            mongo
                .insert_message(&encrypted(
                    "01JA0000000000000000000M03",
                    PROTECTED,
                    CID_OTHER,
                    3,
                ))
                .await
                .expect("a new nonce in the same channel");
            mongo
                .insert_message(&encrypted(
                    "01JA0000000000000000000M04",
                    PROTECTED_OTHER,
                    CID,
                    4,
                ))
                .await
                .expect("the same nonce in another channel");
        });
    }

    /// The index is partial on `encrypted`: plaintext messages sharing a
    /// `(channel, nonce)` are both stored
    #[tokio::test]
    async fn insert_message_lets_plaintext_messages_share_a_nonce() {
        database_test!(|db| async move {
            let Database::MongoDb(mongo) = &db else {
                eprintln!(
                    "NOTE: insert_message_lets_plaintext_messages_share_a_nonce runs on MONGODB only; skipped on REFERENCE"
                );
                return;
            };
            create_nonce_index(mongo).await;
            text_channel(mongo, PLAINTEXT, false).await;

            let first = plaintext("01JA0000000000000000000P01", CID);
            let second = plaintext("01JA0000000000000000000P02", CID);
            mongo
                .insert_message(&first)
                .await
                .expect("the first plaintext message");
            mongo
                .insert_message(&second)
                .await
                .expect("a plaintext message reusing the nonce");

            for message in [&first, &second] {
                assert_eq!(
                    mongo.fetch_message(&message.id).await.expect("stored"),
                    *message
                );
            }
        });
    }

    /// A duplicate `_id` is also an 11000, but on `_id_`: it stays a
    /// `DatabaseError`, never `DuplicateNonce`
    #[tokio::test]
    async fn insert_message_keeps_a_duplicate_id_a_database_error() {
        database_test!(|db| async move {
            let Database::MongoDb(mongo) = &db else {
                eprintln!(
                    "NOTE: insert_message_keeps_a_duplicate_id_a_database_error runs on MONGODB only; skipped on REFERENCE"
                );
                return;
            };
            create_nonce_index(mongo).await;
            text_channel(mongo, PROTECTED, true).await;
            text_channel(mongo, PLAINTEXT, false).await;

            let first = encrypted("01JA0000000000000000000M01", PROTECTED, CID, 1);
            mongo
                .insert_message(&first)
                .await
                .expect("the first protected message");
            // Only `_id` collides: the nonce is new
            assert_insert_database_error(
                mongo
                    .insert_message(&encrypted(
                        "01JA0000000000000000000M01",
                        PROTECTED,
                        CID_OTHER,
                        2,
                    ))
                    .await,
            );
            assert_eq!(mongo.fetch_message(&first.id).await.expect("kept"), first);

            let stored = plaintext("01JA0000000000000000000P01", CID);
            mongo
                .insert_message(&stored)
                .await
                .expect("the first plaintext message");
            assert_insert_database_error(
                mongo
                    .insert_message(&plaintext("01JA0000000000000000000P01", CID_OTHER))
                    .await,
            );
            assert_eq!(mongo.fetch_message(&stored.id).await.expect("kept"), stored);
        });
    }
}

/// `fetch_history_wipe_batch` over a row that does not decode. Mongo only:
/// under `TEST_DB=REFERENCE` this returns early; the Reference driver stores
/// typed rows.
#[cfg(test)]
mod history_wipe_batch_tests {
    use bson::{doc, Document};
    use revolt_result::ErrorType;

    use crate::{AbstractMessages, Database, Message};

    use super::COL;

    /// The batch fails closed with a plain `DatabaseError` that never carries
    /// the decode error, whose text quotes the stored row: the job logs this
    /// error every tick
    ///
    /// Control: put the decode error into the returned error.
    #[tokio::test]
    async fn wipe_batch_error_never_quotes_the_row() {
        database_test!(|db| async move {
            let Database::MongoDb(mongo) = &db else {
                eprintln!(
                    "NOTE: wipe_batch_error_never_quotes_the_row runs on MONGODB only; skipped on REFERENCE"
                );
                return;
            };
            let channel = "01CHANWIPE0000000000000F01";
            let id = ulid::Ulid::from_parts(1_000, 1).to_string();
            let secret = "SECRET-WIPE-TEXT the crab recipe";
            // A string where `attachments` holds a list
            mongo
                .col::<Document>(COL)
                .insert_one(doc! {
                    "_id": id.as_str(),
                    "channel": channel,
                    "author": "01AUTHOR0000000000000000000",
                    "attachments": secret,
                })
                .await
                .expect("insert the poisoned row");
            // Proof of the fixture: the decode error quotes the row
            let decode = mongo
                .col::<Message>(COL)
                .find_one(doc! { "_id": id.as_str() })
                .await
                .unwrap_err();
            assert!(format!("{decode:?}").contains(secret), "{decode:?}");

            let error = db
                .fetch_history_wipe_batch(channel, &id, 10)
                .await
                .expect_err("an undecodable row must fail the batch");
            assert!(
                matches!(
                    &error.error_type,
                    ErrorType::DatabaseError { operation, collection }
                        if operation == "find" && collection == COL
                ),
                "{error:?}"
            );
            assert!(!format!("{error:?}").contains("SECRET"), "{error:?}");
            assert!(!format!("{error}").contains("SECRET"), "{error}");
        });
    }
}

/// The encrypted-only half of `insert_message` on this driver, the same
/// cases as the Reference tests in `messages/ops/reference.rs`. Mongo only:
/// under `TEST_DB=REFERENCE` this returns early.
#[cfg(test)]
mod e2ee_only_insert_tests {
    use revolt_result::ErrorType;

    use crate::{AbstractChannels, AbstractMessages, Channel, Database, Message, SystemMessage};

    const MARKED: &str = "01JB0000000000000000000G01";
    const UNMARKED: &str = "01JB0000000000000000000G02";
    const AUTHOR: &str = "01HZXBBBBBBBBBBBBBBBBBBBBB";

    fn group(id: &str, marked: bool) -> Channel {
        Channel::Group {
            id: id.to_string(),
            name: "group".to_string(),
            owner: AUTHOR.to_string(),
            description: None,
            recipients: vec![AUTHOR.to_string()],
            icon: None,
            last_message_id: None,
            permissions: None,
            nsfw: false,
            spoiler: false,
            voice: None,
            e2ee_only: marked,
        }
    }

    fn plaintext(id: &str, channel: &str) -> Message {
        Message {
            id: id.to_string(),
            channel: channel.to_string(),
            author: AUTHOR.to_string(),
            content: Some("hi".to_string()),
            ..Default::default()
        }
    }

    /// A plain row in a marked group is refused and not stored; a system row
    /// there, and a plain row in an unmarked group, are stored
    #[tokio::test]
    async fn insert_message_refuses_plain_rows_in_a_marked_group() {
        database_test!(|db| async move {
            let Database::MongoDb(mongo) = &db else {
                eprintln!(
                    "NOTE: insert_message_refuses_plain_rows_in_a_marked_group runs on MONGODB only; skipped on REFERENCE"
                );
                return;
            };
            mongo
                .insert_channel(&group(MARKED, true))
                .await
                .expect("marked");
            mongo
                .insert_channel(&group(UNMARKED, false))
                .await
                .expect("unmarked");

            let refused = plaintext("01JB0000000000000000000M01", MARKED);
            let error = mongo
                .insert_message(&refused)
                .await
                .expect_err("a plain row in a marked group");
            match error.error_type {
                ErrorType::EncryptionRequired { side } => assert_eq!(side, "group"),
                other => panic!("expected EncryptionRequired, got {other:?}"),
            }
            assert!(
                matches!(
                    mongo
                        .fetch_message(&refused.id)
                        .await
                        .map_err(|e| e.error_type),
                    Err(ErrorType::NotFound)
                ),
                "the refused row must not be stored"
            );

            let system = SystemMessage::ChannelRenamed {
                name: "renamed".to_string(),
                by: AUTHOR.to_string(),
            }
            .into_message(MARKED.to_string());
            mongo.insert_message(&system).await.expect("a system row");
            assert_eq!(
                mongo.fetch_message(&system.id).await.expect("stored"),
                system
            );

            let open = plaintext("01JB0000000000000000000M02", UNMARKED);
            mongo
                .insert_message(&open)
                .await
                .expect("an unmarked group");
            assert_eq!(mongo.fetch_message(&open.id).await.expect("stored"), open);
        });
    }
}
