use bson::{Bson, Document};
use futures::StreamExt;
use iso8601_timestamp::Timestamp;
use mongodb::options::{FindOneAndUpdateOptions, ReturnDocument};
use revolt_result::Result;

use crate::{MessageExpiry, MessageExpiryState, MongoDb};

use super::AbstractMessageExpiries;

/// Created by init.rs and the message_expiries migration block, with its
/// `(state, expires_at)` index
static COL: &str = "message_expiries";

/// Typed collection writes serialize `Timestamp` through bson's
/// NON-human-readable serde path: Int64 unix milliseconds. Every hand-built
/// filter and `$set` here MUST use the same encoding; `bson::to_bson` would
/// emit an ISO string, and a `$lte` across BSON types silently matches
/// nothing (the upload_sessions trap).
fn timestamp_bson(at: &Timestamp) -> Bson {
    Bson::Int64(
        at.duration_since(Timestamp::UNIX_EPOCH)
            .whole_milliseconds() as i64,
    )
}

/// The states a claim fences: `Claimed`, and `Releasing` once the task has
/// begun releasing the files
fn fenced_states() -> Document {
    doc! {
        "$in": [
            MessageExpiryState::Claimed.as_str(),
            MessageExpiryState::Releasing.as_str()
        ]
    }
}

/// `MessageExpiry::is_claimable` as a filter: a pending row at or past its
/// deadline, or a claimed or releasing row whose claim is stale (or
/// missing)
fn claimable_filter(now: &Timestamp) -> Document {
    let cutoff = timestamp_bson(&MessageExpiry::reclaim_cutoff(*now));
    doc! {
        "$or": [
            {
                "state": MessageExpiryState::Pending.as_str(),
                "expires_at": { "$lte": timestamp_bson(now) }
            },
            {
                "state": fenced_states(),
                "$or": [
                    { "claimed_at": { "$lte": cutoff } },
                    { "claimed_at": null }
                ]
            }
        ]
    }
}

/// `MessageExpiry::is_claimed_at` as a filter: the row is still under the
/// claim fenced by `claimed_at`, in `Claimed` or `Releasing`
fn fenced_filter(id: &str, claimed_at: &Timestamp) -> Document {
    doc! {
        "_id": id,
        "state": fenced_states(),
        "claimed_at": timestamp_bson(claimed_at)
    }
}

#[async_trait]
impl AbstractMessageExpiries for MongoDb {
    /// A second row for one message hits the `_id` and is refused. Mapped
    /// here rather than through `query!`, which unwraps in debug builds: a
    /// duplicate is an expected answer, the same error on both drivers.
    async fn insert_message_expiry(&self, expiry: &MessageExpiry) -> Result<()> {
        self.col::<MessageExpiry>(COL)
            .insert_one(expiry)
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("insert_one", COL))
    }

    async fn fetch_message_expiry(&self, id: &str) -> Result<MessageExpiry> {
        query!(self, find_one_by_id, COL, id)?.ok_or_else(|| create_error!(NotFound))
    }

    /// Read up to `limit` candidates, then claim each with one filtered
    /// `findOneAndUpdate` that repeats the claimable predicate. Only the call
    /// whose update matched gets the row back, so two concurrent claimers
    /// never both return it; a loser simply returns fewer rows.
    ///
    /// The update also pins the state the candidate was read in and sets
    /// `MessageExpiry::claimed_state` of it, so a stale `Releasing` row stays
    /// `Releasing`. A row whose state moved since the read (a stale claim
    /// that began its file release meanwhile) is skipped this run rather
    /// than set back to `Claimed`.
    async fn claim_due_message_expiries(
        &self,
        now: Timestamp,
        limit: usize,
    ) -> Result<Vec<MessageExpiry>> {
        if limit == 0 {
            return Ok(vec![]);
        }

        let candidates: Vec<MessageExpiry> = self
            .col::<MessageExpiry>(COL)
            .find(claimable_filter(&now))
            // Ties broken by id, as the Reference driver orders them
            .sort(doc! { "expires_at": 1_i32, "_id": 1_i32 })
            .limit(i64::try_from(limit).unwrap_or(i64::MAX))
            .await
            .map_err(|_| create_database_error!("find", COL))?
            .filter_map(|row| async { row.ok() })
            .collect()
            .await;

        let stamp = timestamp_bson(&MessageExpiry::claim_stamp(now));
        let mut claimed = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            let mut filter = claimable_filter(&now);
            filter.insert("_id", &candidate.id);
            filter.insert("state", candidate.state.as_str());

            let won = self
                .col::<MessageExpiry>(COL)
                .find_one_and_update(
                    filter,
                    doc! {
                        "$set": {
                            "state": candidate.claimed_state().as_str(),
                            "claimed_at": stamp.clone()
                        }
                    },
                )
                .with_options(
                    FindOneAndUpdateOptions::builder()
                        .return_document(ReturnDocument::After)
                        .build(),
                )
                .await
                .map_err(|_| create_database_error!("find_one_and_update", COL))?;

            if let Some(row) = won {
                claimed.push(row);
            }
        }

        Ok(claimed)
    }

    async fn confirm_message_expiry_claim(&self, id: &str, claimed_at: Timestamp) -> Result<bool> {
        self.col::<Document>(COL)
            .count_documents(fenced_filter(id, &claimed_at))
            .await
            .map(|count| count == 1)
            .map_err(|_| create_database_error!("count_documents", COL))
    }

    /// One filtered update: only a `Claimed` row under this exact fence and
    /// without `keep_files` moves to `Releasing`, keeping its fence
    async fn begin_file_release(&self, id: &str, claimed_at: Timestamp) -> Result<bool> {
        self.col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": id,
                    "state": MessageExpiryState::Claimed.as_str(),
                    "claimed_at": timestamp_bson(&claimed_at),
                    "keep_files": { "$ne": true }
                },
                doc! {
                    "$set": { "state": MessageExpiryState::Releasing.as_str() }
                },
            )
            .await
            .map(|result| result.modified_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// One filtered delete: only the claim it names can remove the row
    async fn finish_message_expiry(&self, id: &str, claimed_at: Timestamp) -> Result<bool> {
        self.col::<Document>(COL)
            .delete_one(fenced_filter(id, &claimed_at))
            .await
            .map(|result| result.deleted_count == 1)
            .map_err(|_| create_database_error!("delete_one", COL))
    }

    /// No row is not an error
    async fn delete_message_expiry(&self, id: &str) -> Result<()> {
        query!(self, delete_one_by_id, COL, id).map(|_| ())
    }

    /// One filtered update: sets `keep_files`, and returns a claimed row to
    /// `Pending` without its fence, which voids a claim in progress. A
    /// `Releasing` row does not match: its files are already going.
    async fn hold_message_expiry(&self, id: &str) -> Result<bool> {
        self.col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": id,
                    "keep_files": { "$ne": true },
                    "state": { "$ne": MessageExpiryState::Releasing.as_str() }
                },
                doc! {
                    "$set": {
                        "keep_files": true,
                        "state": MessageExpiryState::Pending.as_str()
                    },
                    "$unset": { "claimed_at": "" }
                },
            )
            .await
            .map(|result| result.modified_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }
}
