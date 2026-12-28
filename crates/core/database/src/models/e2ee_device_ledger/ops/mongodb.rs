use bson::{to_bson, Bson, Document};
use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::{E2EEDeviceLedger, E2EEDeviceLedgerStatement, MongoDb};

use super::AbstractE2EEDeviceLedgers;

/// One document per user, keyed by `_id` (the user id). The collection has
/// no index besides `_id` and is created by its first insert.
static COL: &str = "e2ee_device_ledgers";

/// Whether a Mongo error is a duplicate key violation
fn is_duplicate_key(error: &mongodb::error::Error) -> bool {
    matches!(
        *error.kind,
        mongodb::error::ErrorKind::Write(mongodb::error::WriteFailure::WriteError(
            ref write_error,
        )) if write_error.code == 11000
    )
}

/// Typed writes store `Timestamp` as Int64 unix milliseconds; a hand-built
/// `$set` must use the same encoding (`bson::to_bson` would give a string)
fn timestamp_ms(at: &Timestamp) -> Bson {
    Bson::Int64(
        at.duration_since(Timestamp::UNIX_EPOCH)
            .whole_milliseconds() as i64,
    )
}

/// Typed writes store a `u32` as Int64; a hand-built filter or `$set` uses
/// the same type
fn seq_bson(seq: u32) -> Bson {
    Bson::Int64(i64::from(seq))
}

/// A `$slice` argument as Int32. A value that does not fit becomes the
/// largest Int32, which is more than any stored list holds.
fn slice_number(value: u32) -> i32 {
    match i32::try_from(value) {
        Ok(number) => number,
        Err(_) => i32::MAX,
    }
}

#[async_trait]
impl AbstractE2EEDeviceLedgers for MongoDb {
    /// One insert. `_id` is the only unique key of the collection, so a
    /// duplicate key means the user already has a ledger, which is left as
    /// it is.
    async fn insert_e2ee_device_ledger(&self, ledger: &E2EEDeviceLedger) -> Result<bool> {
        match self.col::<E2EEDeviceLedger>(COL).insert_one(ledger).await {
            Ok(_) => Ok(true),
            Err(error) if is_duplicate_key(&error) => Ok(false),
            Err(_) => Err(create_database_error!("insert_one", COL)),
        }
    }

    /// One update. The expected root, sequence number and newest hash are
    /// part of the filter, so a ledger that moved on after the caller read
    /// it is not matched and nothing is written.
    async fn append_e2ee_device_ledger(
        &self,
        user_id: &str,
        root: &str,
        prev_hash: &str,
        statement: &E2EEDeviceLedgerStatement,
    ) -> Result<bool> {
        // A first statement is inserted, never appended
        if statement.seq < 2 {
            return Ok(false);
        }
        let Some(stored_seq) = statement.seq.checked_sub(1) else {
            return Ok(false);
        };

        // The statement holds integers and strings only, which serialize
        // here exactly as they do inside a typed insert of the ledger
        let pushed = to_bson(statement).map_err(|_| create_database_error!("to_bson", COL))?;

        self.col::<Document>(COL)
            .update_one(
                doc! {
                    "_id": user_id,
                    "root": root,
                    "seq": seq_bson(stored_seq),
                    "head_hash": prev_hash
                },
                doc! {
                    "$push": {
                        "statements": pushed
                    },
                    "$set": {
                        "seq": seq_bson(statement.seq),
                        "head_hash": &statement.hash,
                        "updated_at": timestamp_ms(&Timestamp::now_utc())
                    }
                },
            )
            .await
            .map(|result| result.matched_count > 0)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// The ledger with only its newest statement. The projection names no
    /// other field, so every other field comes back as stored.
    async fn fetch_e2ee_device_ledger_head(
        &self,
        user_id: &str,
    ) -> Result<Option<E2EEDeviceLedger>> {
        self.col::<E2EEDeviceLedger>(COL)
            .find_one(doc! { "_id": user_id })
            .projection(doc! { "statements": { "$slice": -1_i32 } })
            .await
            .map_err(|_| create_database_error!("find_one", COL))
    }

    /// The ledger with at most `limit` statements, the first of them the one
    /// with sequence number `from_seq`. A `from_seq` of 0 means 1 and a
    /// `limit` of 0 means 1. A `from_seq` above the stored sequence number
    /// gives an empty list.
    async fn fetch_e2ee_device_ledger_range(
        &self,
        user_id: &str,
        from_seq: u32,
        limit: u32,
    ) -> Result<Option<E2EEDeviceLedger>> {
        // Statement `k` sits at index `k - 1`. The number to skip is never
        // negative and the number to return is never below 1.
        let skip = slice_number(from_seq.max(1).saturating_sub(1));
        let limit = slice_number(limit.max(1));

        self.col::<E2EEDeviceLedger>(COL)
            .find_one(doc! { "_id": user_id })
            .projection(doc! { "statements": { "$slice": [skip, limit] } })
            .await
            .map_err(|_| create_database_error!("find_one", COL))
    }

    /// One conditional delete: a document that is past its first statement,
    /// or started with another one, does not match the filter
    async fn delete_first_e2ee_device_ledger(&self, user_id: &str, root: &str) -> Result<bool> {
        let first = doc! {
            "_id": user_id,
            "root": root,
            "seq": seq_bson(1)
        };

        self.col::<Document>(COL)
            .delete_one(first)
            .await
            .map(|result| result.deleted_count > 0)
            .map_err(|_| create_database_error!("delete_one", COL))
    }

    /// Deleting a ledger that is not stored, or from a collection that does
    /// not exist yet, deletes nothing and is not an error
    async fn delete_e2ee_device_ledger(&self, user_id: &str) -> Result<()> {
        self.col::<Document>(COL)
            .delete_one(doc! { "_id": user_id })
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("delete_one", COL))
    }
}
