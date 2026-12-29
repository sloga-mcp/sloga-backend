use std::collections::HashSet;

use bson::{to_document, Bson, Document};
use iso8601_timestamp::Timestamp;
use mongodb::options::{FindOneAndUpdateOptions, FindOptions, ReturnDocument};
use revolt_result::Result;

use futures::StreamExt;

use super::{day_alert_counter_id, day_counter_expires_at, day_counter_id, malformed_day_counter};
use crate::{
    AbstractE2EE, E2EEBackup, E2EEBlob, E2EEEnvelope, E2EEIdentity, E2EEMailbox, E2EEOneTimeKey,
    E2EERemovedDevice, E2eeDayScope, E2eeServedCharge, MongoDb,
};

const COL_IDENTITY: &str = "e2ee_identity";
const COL_PREKEYS: &str = "e2ee_prekeys";
const COL_QUEUE: &str = "e2ee_queue";
const COL_BLOBS: &str = "e2ee_blobs";
const COL_BACKUPS: &str = "e2ee_backups";
const COL_REMOVED: &str = "e2ee_removed_devices";
const COL_DAY_COUNTERS: &str = "e2ee_day_counters";

/// Typed writes serialize `Timestamp` as Int64 unix milliseconds; a
/// hand-built `$lt` must use the same encoding
fn timestamp_millis(at: &Timestamp) -> i64 {
    at.duration_since(Timestamp::UNIX_EPOCH)
        .whole_milliseconds() as i64
}

/// An update reports a duplicate key as a write error, findAndModify as a
/// command error
fn is_duplicate_key(error: &mongodb::error::Error) -> bool {
    match *error.kind {
        mongodb::error::ErrorKind::Write(mongodb::error::WriteFailure::WriteError(
            ref write_error,
        )) => write_error.code == 11000,
        mongodb::error::ErrorKind::Command(ref command) => command.code == 11000,
        _ => false,
    }
}

/// A stored counter value: an integer that is not negative. Anything else
/// (a string, a double, a negative number, no value) is not a count.
fn counter_value(value: Option<&Bson>) -> Option<i64> {
    match value {
        Some(Bson::Int64(n)) if *n >= 0 => Some(*n),
        Some(Bson::Int32(n)) if *n >= 0 => Some(i64::from(*n)),
        _ => None,
    }
}

/// The `bytes` of a stored day counter document, never read as 0 when it
/// is missing or malformed
fn stored_day_bytes(row: &Document, scope: &E2eeDayScope, day: i32, id: &str) -> Result<i64> {
    match counter_value(row.get("bytes")) {
        Some(bytes) => Ok(bytes),
        None => Err(malformed_day_counter(scope, day, id)),
    }
}

/// What a day counter document gets besides its `_id` and counts when an
/// add creates it. `expires_at` is a BSON date: the TTL index ignores
/// anything else.
fn day_counter_on_insert(
    scope: &E2eeDayScope,
    user_id: Option<&str>,
    day: i32,
) -> Result<Document> {
    let expires_at = day_counter_expires_at(day)?;
    let mut on_insert = doc! {
        "scope": bson::to_bson(scope).map_err(|_| create_error!(InternalError))?,
        "day": day,
        "expires_at": Bson::DateTime(bson::DateTime::from_millis(timestamp_millis(&expires_at)))
    };
    if let Some(user_id) = user_id {
        on_insert.insert("user_id", user_id);
    }
    Ok(on_insert)
}

/// The entries of (user, device) in a blob document's `recipients` that
/// have not released the blob
fn unreleased_entries<'a>(
    row: &'a Document,
    user_id: &'a str,
    device_id: &'a str,
) -> impl Iterator<Item = &'a Document> {
    row.get_array("recipients")
        .map(|recipients| recipients.as_slice())
        .unwrap_or_default()
        .iter()
        .filter_map(Bson::as_document)
        .filter(move |entry| {
            matches!(entry.get_str("user_id"), Ok(value) if value == user_id)
                && matches!(entry.get_str("device_id"), Ok(value) if value == device_id)
                && matches!(entry.get_bool("fetched"), Ok(false))
        })
}

/// The `served` of a recipient entry: none stored is 0, and one that is
/// not a non-negative integer is an error
fn entry_served(entry: &Document, blob_id: &str) -> Result<i64> {
    match entry.get("served") {
        None => Ok(0),
        value => counter_value(value).ok_or_else(|| {
            error!("E2EE_SERVED_MALFORMED blob={blob_id}");
            create_error!(InternalError)
        }),
    }
}

/// The rows of one mailbox of a device. Ordinary is "not text", so rows
/// without a `scope` and rows with an unknown one are in it, as in
/// `E2EEEnvelope::mailbox`
fn mailbox_filter(
    recipient_user_id: &str,
    recipient_device_id: &str,
    mailbox: E2EEMailbox,
) -> Document {
    let scope = match mailbox {
        E2EEMailbox::Ordinary => doc! { "$ne": "text" },
        E2EEMailbox::Text => doc! { "$eq": "text" },
    };
    doc! {
        "recipient_user_id": recipient_user_id,
        "recipient_device_id": recipient_device_id,
        "scope": scope
    }
}

impl MongoDb {
    /// Count the queued envelopes `filter` matches
    async fn count_e2ee_queue(&self, filter: Document) -> Result<u64> {
        self.col::<E2EEEnvelope>(COL_QUEUE)
            .count_documents(filter)
            .await
            .map_err(|_| create_database_error!("count_documents", COL_QUEUE))
    }

    /// Sum the encoded ciphertext bytes of the queued envelopes `filter`
    /// matches
    async fn sum_e2ee_queue_bytes(&self, filter: Document) -> Result<u64> {
        // $strLenBytes on the stored base64 text: the budget is accounted in
        // ENCODED bytes (documented at the enforcement site)
        let mut cursor = self
            .col::<Document>(COL_QUEUE)
            .aggregate(vec![
                doc! { "$match": filter },
                doc! {
                    "$group": {
                        "_id": null,
                        "total": { "$sum": { "$strLenBytes": "$ciphertext" } }
                    }
                },
            ])
            .await
            .map_err(|_| create_database_error!("aggregate", COL_QUEUE))?;

        let total = match cursor.next().await {
            Some(Ok(document)) => document
                .get_i64("total")
                .or_else(|_| document.get_i32("total").map(i64::from))
                .unwrap_or(0),
            _ => 0,
        };

        Ok(total.max(0) as u64)
    }
}

#[async_trait]
impl AbstractE2EE for MongoDb {
    async fn fetch_e2ee_identity(&self, user_id: &str, device_id: &str) -> Result<E2EEIdentity> {
        query!(
            self,
            find_one,
            COL_IDENTITY,
            doc! {
                "user_id": user_id,
                "device_id": device_id
            }
        )?
        .ok_or_else(|| create_error!(NotFound))
    }

    async fn fetch_e2ee_identities(&self, user_id: &str) -> Result<Vec<E2EEIdentity>> {
        query!(
            self,
            find,
            COL_IDENTITY,
            doc! {
                "user_id": user_id
            }
        )
    }

    async fn fetch_e2ee_devices_told_apart(
        &self,
        user_id: &str,
    ) -> Result<(HashSet<String>, Vec<String>)> {
        let mut device_ids = HashSet::new();
        let mut unreadable = Vec::new();
        let filter = doc! { "user_id": user_id };
        for (_, id, row) in self
            .find_told_apart::<E2EEIdentity>(COL_IDENTITY, "user_id", filter)
            .await?
        {
            match row {
                Ok(identity) => {
                    device_ids.insert(identity.device_id);
                }
                Err(_) => unreadable.push(id),
            }
        }
        Ok((device_ids, unreadable))
    }

    async fn fetch_e2ee_user_ids_with_identity(
        &self,
        user_ids: &[String],
    ) -> Result<HashSet<String>> {
        if user_ids.is_empty() {
            return Ok(HashSet::new());
        }

        self.col::<Document>(COL_IDENTITY)
            .distinct(
                "user_id",
                doc! {
                    "user_id": { "$in": user_ids }
                },
            )
            .await
            .map(|values| {
                values
                    .into_iter()
                    .filter_map(|value| value.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .map_err(|_| create_database_error!("distinct", COL_IDENTITY))
    }

    async fn insert_e2ee_identity(&self, identity: &E2EEIdentity) -> Result<()> {
        // Plain insert: the unique index on (user_id, device_id) and the
        // composite _id both reject a concurrent duplicate publish. Duplicates
        // are an expected race, surfaced as InvalidOperation rather than a
        // database error.
        self.col::<E2EEIdentity>(COL_IDENTITY)
            .insert_one(identity)
            .await
            .map_err(|error| match *error.kind {
                mongodb::error::ErrorKind::Write(mongodb::error::WriteFailure::WriteError(
                    ref write_error,
                )) if write_error.code == 11000 => create_error!(InvalidOperation),
                _ => create_database_error!("insert_one", COL_IDENTITY),
            })
            .map(|_| ())
    }

    async fn replace_e2ee_identity(&self, identity: &E2EEIdentity) -> Result<()> {
        self.col::<E2EEIdentity>(COL_IDENTITY)
            .replace_one(doc! { "_id": &identity.id }, identity)
            .await
            .map_err(|_| create_database_error!("replace_one", COL_IDENTITY))
            .and_then(|result| {
                if result.matched_count == 0 {
                    Err(create_error!(NotFound))
                } else {
                    Ok(())
                }
            })
    }

    async fn update_e2ee_identity_session(
        &self,
        user_id: &str,
        device_id: &str,
        session_id: &str,
        at: Timestamp,
    ) -> Result<()> {
        self.col::<E2EEIdentity>(COL_IDENTITY)
            .update_one(
                doc! {
                    "_id": E2EEIdentity::composite_id(user_id, device_id)
                },
                doc! {
                    "$set": {
                        "last_session_id": session_id,
                        "last_seen_at": bson::to_bson(&at)
                            .map_err(|_| create_database_error!("to_bson", COL_IDENTITY))?
                    }
                },
            )
            .await
            .map_err(|_| create_database_error!("update_one", COL_IDENTITY))
            .and_then(|result| {
                if result.matched_count == 0 {
                    Err(create_error!(NotFound))
                } else {
                    Ok(())
                }
            })
    }

    async fn unbind_e2ee_identity_session_if(
        &self,
        user_id: &str,
        device_id: &str,
        session_id: &str,
    ) -> Result<bool> {
        // The binding is part of the filter, so a twin that re-bound the
        // device between the caller's read and this write is never undone
        self.col::<E2EEIdentity>(COL_IDENTITY)
            .update_one(
                doc! {
                    "user_id": user_id,
                    "device_id": device_id,
                    "last_session_id": session_id
                },
                doc! {
                    "$set": {
                        "last_session_id": ""
                    }
                },
            )
            .await
            .map_err(|_| create_database_error!("update_one", COL_IDENTITY))
            .map(|result| result.matched_count > 0)
    }

    async fn delete_e2ee_device(&self, user_id: &str, device_id: &str) -> Result<bool> {
        let existed = self
            .col::<E2EEIdentity>(COL_IDENTITY)
            .delete_one(doc! {
                "user_id": user_id,
                "device_id": device_id
            })
            .await
            .map_err(|_| create_database_error!("delete_one", COL_IDENTITY))?
            .deleted_count
            > 0;

        self.col::<Document>(COL_PREKEYS)
            .delete_many(doc! {
                "user_id": user_id,
                "device_id": device_id
            })
            .await
            .map_err(|_| create_database_error!("delete_many", COL_PREKEYS))?;

        self.col::<Document>(COL_QUEUE)
            .delete_many(doc! {
                "recipient_user_id": user_id,
                "recipient_device_id": device_id
            })
            .await
            .map_err(|_| create_database_error!("delete_many", COL_QUEUE))?;

        Ok(existed)
    }

    async fn delete_all_e2ee_devices(&self, user_id: &str) -> Result<Vec<String>> {
        let device_ids: Vec<String> = self
            .fetch_e2ee_identities(user_id)
            .await?
            .into_iter()
            .map(|identity| identity.device_id)
            .collect();

        for device_id in &device_ids {
            self.delete_e2ee_device(user_id, device_id).await?;
        }

        Ok(device_ids)
    }

    async fn insert_e2ee_one_time_keys(&self, keys: &[E2EEOneTimeKey]) -> Result<()> {
        for key in keys {
            let document = to_document(key)
                .map_err(|_| create_database_error!("to_document", COL_PREKEYS))?;

            self.col::<E2EEOneTimeKey>(COL_PREKEYS)
                .update_one(
                    doc! { "_id": &key.id },
                    doc! { "$set": document },
                )
                .with_options(
                    mongodb::options::UpdateOptions::builder()
                        .upsert(true)
                        .build(),
                )
                .await
                .map_err(|_| create_database_error!("upsert_one", COL_PREKEYS))?;
        }

        Ok(())
    }

    async fn delete_e2ee_one_time_keys(&self, user_id: &str, device_id: &str) -> Result<usize> {
        self.col::<Document>(COL_PREKEYS)
            .delete_many(doc! {
                "user_id": user_id,
                "device_id": device_id
            })
            .await
            .map_err(|_| create_database_error!("delete_many", COL_PREKEYS))
            .map(|result| result.deleted_count as usize)
    }

    async fn count_e2ee_one_time_keys(&self, user_id: &str, device_id: &str) -> Result<u64> {
        self.col::<E2EEOneTimeKey>(COL_PREKEYS)
            .count_documents(doc! {
                "user_id": user_id,
                "device_id": device_id
            })
            .await
            .map_err(|_| create_database_error!("count_documents", COL_PREKEYS))
    }

    async fn count_e2ee_one_time_keys_among(
        &self,
        user_id: &str,
        device_id: &str,
        key_ids: &[String],
    ) -> Result<u64> {
        let ids: Vec<String> = key_ids
            .iter()
            .map(|key_id| E2EEOneTimeKey::composite_id(user_id, device_id, key_id))
            .collect();

        self.col::<E2EEOneTimeKey>(COL_PREKEYS)
            .count_documents(doc! {
                "_id": { "$in": ids }
            })
            .await
            .map_err(|_| create_database_error!("count_documents", COL_PREKEYS))
    }

    async fn consume_e2ee_one_time_key(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<Option<E2EEOneTimeKey>> {
        // Atomic take: two concurrent fetchers can never receive the same key
        self.col::<E2EEOneTimeKey>(COL_PREKEYS)
            .find_one_and_delete(doc! {
                "user_id": user_id,
                "device_id": device_id
            })
            .await
            .map_err(|_| create_database_error!("find_one_and_delete", COL_PREKEYS))
    }

    async fn insert_e2ee_envelopes(&self, envelopes: &[E2EEEnvelope]) -> Result<()> {
        if envelopes.is_empty() {
            return Ok(());
        }

        self.col::<E2EEEnvelope>(COL_QUEUE)
            .insert_many(envelopes)
            .await
            .map_err(|_| create_database_error!("insert_many", COL_QUEUE))
            .map(|_| ())
    }

    async fn count_e2ee_envelopes(
        &self,
        recipient_user_id: &str,
        recipient_device_id: &str,
    ) -> Result<u64> {
        self.count_e2ee_queue(doc! {
            "recipient_user_id": recipient_user_id,
            "recipient_device_id": recipient_device_id
        })
        .await
    }

    async fn sum_e2ee_envelope_bytes(
        &self,
        recipient_user_id: &str,
        recipient_device_id: &str,
    ) -> Result<u64> {
        self.sum_e2ee_queue_bytes(doc! {
            "recipient_user_id": recipient_user_id,
            "recipient_device_id": recipient_device_id
        })
        .await
    }

    async fn count_e2ee_envelopes_in(
        &self,
        recipient_user_id: &str,
        recipient_device_id: &str,
        mailbox: E2EEMailbox,
    ) -> Result<u64> {
        self.count_e2ee_queue(mailbox_filter(
            recipient_user_id,
            recipient_device_id,
            mailbox,
        ))
        .await
    }

    async fn sum_e2ee_envelope_bytes_in(
        &self,
        recipient_user_id: &str,
        recipient_device_id: &str,
        mailbox: E2EEMailbox,
    ) -> Result<u64> {
        self.sum_e2ee_queue_bytes(mailbox_filter(
            recipient_user_id,
            recipient_device_id,
            mailbox,
        ))
        .await
    }

    async fn fetch_e2ee_envelopes(
        &self,
        recipient_user_id: &str,
        recipient_device_id: &str,
        limit: i64,
    ) -> Result<Vec<E2EEEnvelope>> {
        Ok(self
            .col::<E2EEEnvelope>(COL_QUEUE)
            .find(doc! {
                "recipient_user_id": recipient_user_id,
                "recipient_device_id": recipient_device_id
            })
            .with_options(
                FindOptions::builder()
                    .sort(doc! { "_id": 1 })
                    .limit(limit)
                    .build(),
            )
            .await
            .map_err(|_| create_database_error!("find", COL_QUEUE))?
            .filter_map(|s| async { s.ok() })
            .collect::<Vec<E2EEEnvelope>>()
            .await)
    }

    async fn delete_e2ee_envelope(
        &self,
        id: &str,
        recipient_user_id: &str,
        recipient_device_id: &str,
    ) -> Result<bool> {
        self.col::<E2EEEnvelope>(COL_QUEUE)
            .delete_one(doc! {
                "_id": id,
                "recipient_user_id": recipient_user_id,
                "recipient_device_id": recipient_device_id
            })
            .await
            .map_err(|_| create_database_error!("delete_one", COL_QUEUE))
            .map(|result| result.deleted_count > 0)
    }

    async fn delete_e2ee_envelopes_before(&self, threshold_id: &str) -> Result<usize> {
        self.col::<Document>(COL_QUEUE)
            .delete_many(doc! {
                "_id": { "$lt": threshold_id }
            })
            .await
            .map_err(|_| create_database_error!("delete_many", COL_QUEUE))
            .map(|result| result.deleted_count as usize)
    }

    async fn insert_e2ee_blob(&self, blob: &E2EEBlob) -> Result<()> {
        self.col::<E2EEBlob>(COL_BLOBS)
            .insert_one(blob)
            .await
            .map_err(|_| create_database_error!("insert_one", COL_BLOBS))
            .map(|_| ())
    }

    async fn fetch_e2ee_blob(&self, id: &str) -> Result<E2EEBlob> {
        query!(
            self,
            find_one,
            COL_BLOBS,
            doc! {
                "_id": id
            }
        )?
        .ok_or_else(|| create_error!(NotFound))
    }

    async fn mark_e2ee_blob_fetched(
        &self,
        id: &str,
        user_id: &str,
        device_id: &str,
    ) -> Result<E2EEBlob> {
        // Atomic array update: the filter requires a matching recipient
        // entry, so a non-recipient can never flip anything, and the
        // returned (post-update) document decides deletion exactly once
        // per fully-fetched state transition observed by a caller
        self.col::<E2EEBlob>(COL_BLOBS)
            .find_one_and_update(
                doc! {
                    "_id": id,
                    "recipients": {
                        "$elemMatch": {
                            "user_id": user_id,
                            "device_id": device_id
                        }
                    }
                },
                doc! {
                    "$set": { "recipients.$[entry].fetched": true }
                },
            )
            .with_options(
                mongodb::options::FindOneAndUpdateOptions::builder()
                    .array_filters(vec![doc! {
                        "entry.user_id": user_id,
                        "entry.device_id": device_id
                    }])
                    .return_document(mongodb::options::ReturnDocument::After)
                    .build(),
            )
            .await
            .map_err(|_| create_database_error!("find_one_and_update", COL_BLOBS))?
            .ok_or_else(|| create_error!(NotFound))
    }

    async fn delete_e2ee_blob(&self, id: &str) -> Result<bool> {
        self.col::<E2EEBlob>(COL_BLOBS)
            .delete_one(doc! { "_id": id })
            .await
            .map_err(|_| create_database_error!("delete_one", COL_BLOBS))
            .map(|result| result.deleted_count > 0)
    }

    async fn fetch_expired_e2ee_blobs(
        &self,
        threshold_id: &str,
        min_size: i64,
        max_size: Option<i64>,
        include_chunked: bool,
    ) -> Result<Vec<E2EEBlob>> {
        let mut size = doc! { "$gt": min_size };
        if let Some(max_size) = max_size {
            size.insert("$lte", max_size);
        }

        let mut filter = doc! {
            "_id": { "$lt": threshold_id },
            "size": size
        };
        if !include_chunked {
            // `$ne` also keeps a row written before the field existed
            filter.insert("chunked", doc! { "$ne": true });
        }

        Ok(self
            .col::<E2EEBlob>(COL_BLOBS)
            .find(filter)
            .with_options(FindOptions::builder().sort(doc! { "_id": 1 }).build())
            .await
            .map_err(|_| create_database_error!("find", COL_BLOBS))?
            .filter_map(|s| async { s.ok() })
            .collect::<Vec<E2EEBlob>>()
            .await)
    }

    async fn fetch_expired_chunked_e2ee_blobs(
        &self,
        now: Timestamp,
        limit: i64,
    ) -> Result<Vec<E2EEBlob>> {
        if limit < 1 {
            return Ok(Vec::new());
        }

        // A typed insert stored `expires_at` as Int64 milliseconds
        Ok(self
            .col::<E2EEBlob>(COL_BLOBS)
            .find(doc! {
                "chunked": true,
                "expires_at": { "$lt": timestamp_millis(&now) }
            })
            .with_options(
                FindOptions::builder()
                    .sort(doc! { "expires_at": 1, "_id": 1 })
                    .limit(limit)
                    .build(),
            )
            .await
            .map_err(|_| create_database_error!("find", COL_BLOBS))?
            .filter_map(|s| async { s.ok() })
            .collect::<Vec<E2EEBlob>>()
            .await)
    }

    async fn sum_unacked_chunked_e2ee_blob_bytes(
        &self,
        uploader_user_id: &str,
        exclude_ids: &[String],
    ) -> Result<i64> {
        let mut cursor = self
            .col::<Document>(COL_BLOBS)
            .aggregate(vec![
                doc! {
                    "$match": {
                        "chunked": true,
                        "uploader_user_id": uploader_user_id,
                        "_id": { "$nin": exclude_ids }
                    }
                },
                doc! {
                    "$group": {
                        "_id": null,
                        "total": { "$sum": "$size" }
                    }
                },
            ])
            .await
            .map_err(|_| create_database_error!("aggregate", COL_BLOBS))?;

        // No group at all means no row. `$sum` answers Int32, Int64 or,
        // past Int64, Double; a total that is not a count is never read as 0.
        match cursor.next().await {
            None => Ok(0),
            Some(Ok(document)) => match document.get("total") {
                Some(Bson::Double(total)) if *total >= 0.0 => Ok(*total as i64),
                value => counter_value(value).ok_or_else(|| create_error!(InternalError)),
            },
            Some(Err(_)) => Err(create_database_error!("aggregate", COL_BLOBS)),
        }
    }

    async fn charge_e2ee_blob_served(
        &self,
        id: &str,
        user_id: &str,
        device_id: &str,
        bytes: i64,
        cap: i64,
    ) -> Result<E2eeServedCharge> {
        if bytes <= 0 {
            return Err(create_error!(InvalidOperation));
        }

        // The most the device may hold before this add; none when the add
        // could not fit an unserved device either
        if let Some(room) = cap.checked_sub(bytes).filter(|room| *room >= 0) {
            // One `$elemMatch`: the same array entry must carry the user,
            // the device, the unreleased flag and the room, so neither a
            // released device nor another entry's counter can satisfy it.
            // The update returns the document as it was before the add.
            let before = self
                .col::<Document>(COL_BLOBS)
                .find_one_and_update(
                    doc! {
                        "_id": id,
                        "recipients": {
                            "$elemMatch": {
                                "user_id": user_id,
                                "device_id": device_id,
                                "fetched": false,
                                "$or": [
                                    { "served": { "$exists": false } },
                                    {
                                        "served": {
                                            "$type": ["int", "long"],
                                            "$gte": 0_i64,
                                            "$lte": room
                                        }
                                    }
                                ]
                            }
                        }
                    },
                    doc! {
                        "$inc": { "recipients.$.served": bytes }
                    },
                )
                .with_options(
                    FindOneAndUpdateOptions::builder()
                        .return_document(ReturnDocument::Before)
                        .build(),
                )
                .await
                .map_err(|_| create_database_error!("find_one_and_update", COL_BLOBS))?;

            if let Some(before) = before {
                // The entry the filter matched: the first that fits
                for entry in unreleased_entries(&before, user_id, device_id) {
                    let served_before = entry_served(entry, id)?;
                    if served_before <= room {
                        return Ok(E2eeServedCharge::Charged { served_before });
                    }
                }
                return Err(create_error!(InternalError));
            }
        }

        // Nothing was charged: say why
        let row = self
            .col::<Document>(COL_BLOBS)
            .find_one(doc! { "_id": id })
            .await
            .map_err(|_| create_database_error!("find_one", COL_BLOBS))?;
        let Some(row) = row else {
            return Ok(E2eeServedCharge::NotRecipient);
        };

        let mut listed = false;
        for entry in unreleased_entries(&row, user_id, device_id) {
            entry_served(entry, id)?;
            listed = true;
        }
        Ok(if listed {
            E2eeServedCharge::OverCap
        } else {
            E2eeServedCharge::NotRecipient
        })
    }

    async fn add_e2ee_day_bytes(
        &self,
        scope: E2eeDayScope,
        user_id: Option<&str>,
        day: i32,
        bytes: i64,
        budget: Option<i64>,
    ) -> Result<Option<i64>> {
        let id = day_counter_id(&scope, user_id, day)?;
        if bytes < 0 {
            return Err(create_error!(InvalidOperation));
        }
        let on_insert = day_counter_on_insert(&scope, user_id, day)?;

        let mut filter = doc! { "_id": &id };
        if let Some(budget) = budget {
            // The most the counter may hold before this add
            match budget.checked_sub(bytes) {
                Some(room) if room >= 0 => {
                    // Only a well-formed counter can match; a malformed
                    // one falls through to the read below and fails there
                    filter.insert(
                        "bytes",
                        doc! { "$type": ["int", "long"], "$gte": 0_i64, "$lte": room },
                    );
                }
                _ => {
                    // Fits no counter; a malformed one is still an error
                    self.fetch_e2ee_day_bytes(scope, user_id, day).await?;
                    return Ok(None);
                }
            }
        }

        // One upsert, atomic on the one document. When a conditional filter
        // misses an existing counter, the upsert tries to insert its id and
        // fails on the duplicate key: over the budget. A duplicate on the
        // first attempt can also be a lost race to create the document, so
        // it is tried once more; the document exists by then.
        for _ in 0..2 {
            let outcome = self
                .col::<Document>(COL_DAY_COUNTERS)
                .find_one_and_update(
                    filter.clone(),
                    doc! {
                        "$inc": { "bytes": bytes },
                        "$setOnInsert": on_insert.clone()
                    },
                )
                .with_options(
                    FindOneAndUpdateOptions::builder()
                        .upsert(true)
                        .return_document(ReturnDocument::After)
                        .build(),
                )
                .await;
            match outcome {
                Ok(Some(row)) => return stored_day_bytes(&row, &scope, day, &id).map(Some),
                Err(error) if is_duplicate_key(&error) => continue,
                _ => {
                    return Err(create_database_error!(
                        "find_one_and_update",
                        COL_DAY_COUNTERS
                    ))
                }
            }
        }

        // The counter exists and the add did not happen. A malformed
        // counter is an error; otherwise a budget refused it.
        self.fetch_e2ee_day_bytes(scope, user_id, day).await?;
        if budget.is_some() {
            Ok(None)
        } else {
            Err(create_database_error!(
                "find_one_and_update",
                COL_DAY_COUNTERS
            ))
        }
    }

    async fn fetch_e2ee_day_bytes(
        &self,
        scope: E2eeDayScope,
        user_id: Option<&str>,
        day: i32,
    ) -> Result<i64> {
        let id = day_counter_id(&scope, user_id, day)?;
        day_counter_expires_at(day)?;

        // A plain document: the stored `expires_at` is a BSON date, which
        // the typed struct does not decode
        let row = self
            .col::<Document>(COL_DAY_COUNTERS)
            .find_one(doc! { "_id": &id })
            .await
            .map_err(|_| create_database_error!("find_one", COL_DAY_COUNTERS))?;
        match row {
            None => Ok(0),
            Some(row) => stored_day_bytes(&row, &scope, day, &id),
        }
    }

    async fn claim_e2ee_fleet_alert(&self, day: i32, full: bool, threshold: i64) -> Result<bool> {
        self.claim_e2ee_day_alert(E2eeDayScope::Fleet, day, full, threshold).await
    }

    async fn claim_e2ee_day_alert(
        &self,
        scope: E2eeDayScope,
        day: i32,
        full: bool,
        threshold: i64,
    ) -> Result<bool> {
        let id = day_alert_counter_id(&scope, day)?;
        let flag = if full { "full_alerted" } else { "half_alerted" };

        // Compare-and-set on the one document: of any number of callers,
        // one finds the flag unset
        let mut filter = doc! {
            "_id": id,
            "bytes": { "$gte": threshold }
        };
        filter.insert(flag, doc! { "$ne": true });
        let mut set = Document::new();
        set.insert(flag, true);

        self.col::<Document>(COL_DAY_COUNTERS)
            .update_one(filter, doc! { "$set": set })
            .await
            .map_err(|_| create_database_error!("update_one", COL_DAY_COUNTERS))
            .map(|result| result.modified_count == 1)
    }

    async fn charge_e2ee_self_abort(
        &self,
        user_id: &str,
        day: i32,
        bytes: i64,
        free: i64,
    ) -> Result<bool> {
        let scope = E2eeDayScope::SelfAbort;
        let id = day_counter_id(&scope, Some(user_id), day)?;
        if bytes < 0 {
            return Err(create_error!(InvalidOperation));
        }
        let on_insert = day_counter_on_insert(&scope, Some(user_id), day)?;

        // Step one, atomic: count this abort and read the count before it.
        // `bytes` is added as 0 so that a counter always carries the field.
        // A duplicate key is a lost race to create the document.
        let mut counted = None;
        for _ in 0..2 {
            let outcome = self
                .col::<Document>(COL_DAY_COUNTERS)
                .find_one_and_update(
                    doc! { "_id": &id },
                    doc! {
                        "$inc": { "count": 1_i64, "bytes": 0_i64 },
                        "$setOnInsert": on_insert.clone()
                    },
                )
                .with_options(
                    FindOneAndUpdateOptions::builder()
                        .upsert(true)
                        .return_document(ReturnDocument::Before)
                        .build(),
                )
                .await;
            match outcome {
                Ok(before) => {
                    counted = Some(before);
                    break;
                }
                Err(error) if is_duplicate_key(&error) => continue,
                Err(_) => {
                    return Err(create_database_error!(
                        "find_one_and_update",
                        COL_DAY_COUNTERS
                    ))
                }
            }
        }
        let Some(before) = counted else {
            return Err(create_database_error!(
                "find_one_and_update",
                COL_DAY_COUNTERS
            ));
        };

        let count_before = match before.as_ref().map(|row| row.get("count")) {
            None | Some(None) => 0,
            Some(value) => {
                counter_value(value).ok_or_else(|| malformed_day_counter(&scope, day, &id))?
            }
        };
        if count_before < free {
            return Ok(false);
        }

        // Step two: this abort is past the free ones, so its bytes count
        self.col::<Document>(COL_DAY_COUNTERS)
            .update_one(doc! { "_id": &id }, doc! { "$inc": { "bytes": bytes } })
            .await
            .map_err(|_| create_database_error!("update_one", COL_DAY_COUNTERS))?;
        Ok(true)
    }

    async fn fetch_e2ee_backup(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<Option<E2EEBackup>> {
        query!(
            self,
            find_one,
            COL_BACKUPS,
            doc! {
                "user_id": user_id,
                "device_id": device_id
            }
        )
    }

    async fn fetch_e2ee_backups(&self, user_id: &str) -> Result<Vec<E2EEBackup>> {
        query!(
            self,
            find,
            COL_BACKUPS,
            doc! {
                "user_id": user_id
            }
        )
    }

    async fn upsert_e2ee_backup(&self, backup: &E2EEBackup) -> Result<()> {
        let document =
            to_document(backup).map_err(|_| create_database_error!("to_document", COL_BACKUPS))?;

        self.col::<E2EEBackup>(COL_BACKUPS)
            .update_one(
                doc! { "_id": &backup.id },
                doc! { "$set": document },
            )
            .with_options(
                mongodb::options::UpdateOptions::builder()
                    .upsert(true)
                    .build(),
            )
            .await
            .map_err(|_| create_database_error!("upsert_one", COL_BACKUPS))
            .map(|_| ())
    }

    async fn delete_e2ee_backup(&self, user_id: &str, device_id: &str) -> Result<bool> {
        self.col::<Document>(COL_BACKUPS)
            .delete_one(doc! {
                "user_id": user_id,
                "device_id": device_id
            })
            .await
            .map_err(|_| create_database_error!("delete_one", COL_BACKUPS))
            .map(|result| result.deleted_count > 0)
    }

    async fn delete_all_e2ee_backups(&self, user_id: &str) -> Result<usize> {
        self.col::<Document>(COL_BACKUPS)
            .delete_many(doc! {
                "user_id": user_id
            })
            .await
            .map_err(|_| create_database_error!("delete_many", COL_BACKUPS))
            .map(|result| result.deleted_count as usize)
    }

    async fn upsert_e2ee_removed_device(&self, removed: &E2EERemovedDevice) -> Result<()> {
        let mut document =
            to_document(removed).map_err(|_| create_database_error!("to_document", COL_REMOVED))?;
        // The upsert takes `_id` from the filter
        document.remove("_id");

        // $setOnInsert: an existing tombstone is left exactly as it is
        self.col::<E2EERemovedDevice>(COL_REMOVED)
            .update_one(
                doc! { "_id": &removed.id },
                doc! { "$setOnInsert": document },
            )
            .with_options(
                mongodb::options::UpdateOptions::builder()
                    .upsert(true)
                    .build(),
            )
            .await
            .map(|_| ())
            .or_else(|error| match *error.kind {
                // Two concurrent upserts of one tombstone: the loser's
                // insert hits the unique key, and the tombstone exists
                mongodb::error::ErrorKind::Write(mongodb::error::WriteFailure::WriteError(
                    ref write_error,
                )) if write_error.code == 11000 => Ok(()),
                _ => Err(create_database_error!("upsert_one", COL_REMOVED)),
            })
    }

    async fn is_e2ee_device_removed(&self, user_id: &str, device_id: &str) -> Result<bool> {
        self.col::<Document>(COL_REMOVED)
            .count_documents(doc! {
                "user_id": user_id,
                "device_id": device_id
            })
            .await
            .map_err(|_| create_database_error!("count_documents", COL_REMOVED))
            .map(|count| count > 0)
    }

    async fn delete_all_e2ee_removed_devices(&self, user_id: &str) -> Result<usize> {
        self.col::<Document>(COL_REMOVED)
            .delete_many(doc! {
                "user_id": user_id
            })
            .await
            .map_err(|_| create_database_error!("delete_many", COL_REMOVED))
            .map(|result| result.deleted_count as usize)
    }
}
