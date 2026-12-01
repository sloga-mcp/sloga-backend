//! MongoDB driver for protected-channel files.
//!
//! Every write that moves a blob row and the storage counters is ONE
//! multi-document transaction (snapshot reads, majority writes; the
//! deployment runs the `rs0` replica set), retried as a whole on
//! `TransientTransactionError` or a compare-and-set miss while
//! `TRANSACTION_RETRY_BUDGET` allows, the commit retried on
//! `UnknownTransactionCommitResult` at most `MAX_COMMIT_ATTEMPTS` times. The
//! retry rules are those of `protected_channels/ops/mongodb.rs`.
//!
//! Every such transaction writes the channel's storage document, so two
//! writers on one channel always write a common document and one of them
//! is retried and then reads the other's result: racing reservations
//! cannot both pass the allowance or the share check.

use bson::{Bson, Document};
use futures::TryStreamExt;
use iso8601_timestamp::Timestamp;
use mongodb::error::{TRANSIENT_TRANSACTION_ERROR, UNKNOWN_TRANSACTION_COMMIT_RESULT};
use mongodb::options::{ReadConcern, WriteConcern};
use mongodb::ClientSession;
use revolt_result::Result;
use serde::Serialize;

use crate::{
    Message, MongoDb, ProtectedBlobDeletedReason, ProtectedBlobState, ProtectedChannelBlob,
    ProtectedChannelEgress, ProtectedChannelStorage,
};

use super::{
    check_egress, check_quota, check_reservable, check_share_pct, claim_ids, egress_fits,
    is_corrupt, recount_window, releases, single_delete_verdict, AbstractProtectedChannelBlobs,
    Release, RECOUNT_ATTEMPTS,
};

static BLOBS: &str = "protected_channel_blobs";
static STORAGE: &str = "protected_channel_storage";
static EGRESS: &str = "protected_channel_egress";

/// How long one call keeps retrying its transaction
const TRANSACTION_RETRY_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

/// Backstop on whole-transaction attempts inside the budget
const MAX_TRANSACTION_ATTEMPTS: u32 = 100;

/// Commit retries on `UnknownTransactionCommitResult` within one attempt
const MAX_COMMIT_ATTEMPTS: u32 = 5;

/// Backoff before the second attempt; doubled per attempt up to the cap
const RETRY_BACKOFF_BASE_MS: u64 = 20;
const RETRY_BACKOFF_CAP_MS: u64 = 320;

/// Why one transaction attempt stopped
pub(crate) enum TxnFail {
    /// A driver error. Retried when it carries `TransientTransactionError`.
    Mongo {
        error: mongodb::error::Error,
        operation: &'static str,
        collection: &'static str,
    },
    /// A conflict detected here (a compare-and-set matched nothing, a
    /// duplicate key): retry the whole transaction
    Retry {
        operation: &'static str,
        collection: &'static str,
    },
    /// A refusal: abort and return it as-is
    Refuse(revolt_result::Error),
}

impl From<revolt_result::Error> for TxnFail {
    fn from(error: revolt_result::Error) -> Self {
        TxnFail::Refuse(error)
    }
}

impl TxnFail {
    /// The error a caller returns once it stops retrying this attempt (a
    /// refusal as-is, anything else a database error). Crate-visible for a
    /// transaction in another model that runs `mark_deleted_in_session`.
    pub(crate) fn into_error(self) -> revolt_result::Error {
        match self {
            TxnFail::Refuse(error) => error,
            TxnFail::Retry {
                operation,
                collection,
            }
            | TxnFail::Mongo {
                operation,
                collection,
                ..
            } => create_database_error!(operation, collection),
        }
    }
}

pub(crate) type Attempt<T> = std::result::Result<T, TxnFail>;

fn db_err(
    operation: &'static str,
    collection: &'static str,
) -> impl FnOnce(mongodb::error::Error) -> TxnFail {
    move |error| TxnFail::Mongo {
        error,
        operation,
        collection,
    }
}

/// A duplicate key inside a transaction is a lost race: retried
fn dup_or_db_err(
    operation: &'static str,
    collection: &'static str,
) -> impl FnOnce(mongodb::error::Error) -> TxnFail {
    move |error| {
        if is_duplicate_key(&error) {
            TxnFail::Retry {
                operation,
                collection,
            }
        } else {
            TxnFail::Mongo {
                error,
                operation,
                collection,
            }
        }
    }
}

fn is_duplicate_key(error: &mongodb::error::Error) -> bool {
    matches!(
        *error.kind,
        mongodb::error::ErrorKind::Write(mongodb::error::WriteFailure::WriteError(
            ref write_error,
        )) if write_error.code == 11000
    )
}

fn is_transient(error: &mongodb::error::Error) -> bool {
    error.contains_label(TRANSIENT_TRANSACTION_ERROR)
}

/// Typed writes serialize `Timestamp` as Int64 unix milliseconds; a
/// hand-built `$set` or `$lt` must use the same encoding (`bson::to_bson`
/// would emit a string, and a `$lt` across BSON types matches nothing)
fn timestamp_bson(at: &Timestamp) -> Bson {
    Bson::Int64(timestamp_millis(at))
}

fn timestamp_millis(at: &Timestamp) -> i64 {
    at.duration_since(Timestamp::UNIX_EPOCH)
        .whole_milliseconds() as i64
}

/// A BSON date, for a field a TTL index reads (a TTL index ignores Int64)
fn date_bson(at: &Timestamp) -> Bson {
    Bson::DateTime(bson::DateTime::from_millis(timestamp_millis(at)))
}

/// Add `bytes` to the egress counter document `id` if it then stays
/// `<= budget`; `false` with nothing changed otherwise. `on_insert` is
/// what the document gets besides `bytes` when this add creates it.
async fn add_egress(
    db: &MongoDb,
    id: Bson,
    on_insert: Document,
    bytes: i64,
    budget: i64,
) -> Result<bool> {
    // The most the counter may hold before this add
    let room = match budget.checked_sub(bytes) {
        Some(room) if room >= 0 => room,
        _ => return Ok(false),
    };

    // One conditional upsert, atomic on the one document. When the
    // filter misses, the upsert tries to insert the existing id and
    // fails on the duplicate key: over the budget. A duplicate on the
    // first attempt can also be a lost race to create the counter's
    // document, so it is tried once more; the document exists by then.
    for _ in 0..2 {
        let outcome = db
            .col::<Document>(EGRESS)
            .update_one(
                doc! { "_id": &id, "bytes": { "$lte": room } },
                doc! {
                    "$inc": { "bytes": bytes },
                    "$setOnInsert": on_insert.clone()
                },
            )
            .upsert(true)
            .await;
        match outcome {
            Ok(result) => return Ok(result.matched_count == 1 || result.upserted_id.is_some()),
            Err(error) if is_duplicate_key(&error) => continue,
            Err(_) => return Err(create_database_error!("update_one", EGRESS)),
        }
    }
    Ok(false)
}

/// The `_id` of `user_id`'s egress counter in `channel_id` on `day`: an
/// embedded document. A channel's counter has a string `_id`, and no
/// string equals a document, so the two kinds never meet whatever the
/// ids contain; the fields keep different users, channels and days apart.
fn user_egress_id(channel_id: &str, user_id: &str, day: i32) -> Bson {
    Bson::Document(doc! {
        "channel_id": channel_id,
        "user_id": user_id,
        "day": day
    })
}

/// A unit enum as its stored string
fn enum_bson<T: Serialize>(value: &T) -> Result<Bson> {
    bson::to_bson(value).map_err(|_| create_error!(InternalError))
}

fn states_bson(states: &[ProtectedBlobState]) -> Result<Bson> {
    Ok(Bson::Array(
        states.iter().map(enum_bson).collect::<Result<Vec<_>>>()?,
    ))
}

/// The live states as a `$in` list (also for callers of
/// `mark_deleted_in_session` in other models)
pub(crate) fn live_states() -> Result<Bson> {
    states_bson(&[
        ProtectedBlobState::Reserved,
        ProtectedBlobState::Uploaded,
        ProtectedBlobState::Attached,
    ])
}

/// `$sum` answers Int32, Int64 or Double depending on its inputs
fn bson_i64(value: Option<&Bson>) -> i64 {
    match value {
        Some(Bson::Int64(n)) => *n,
        Some(Bson::Int32(n)) => *n as i64,
        Some(Bson::Double(n)) => *n as i64,
        _ => 0,
    }
}

/// Back off before retrying a whole transaction, so the winner of a write
/// conflict commits first. Exponential with the upper half jittered.
async fn retry_backoff(attempt_no: u32) {
    let ceiling =
        (RETRY_BACKOFF_BASE_MS << attempt_no.saturating_sub(1).min(4)).min(RETRY_BACKOFF_CAP_MS);
    let wait = {
        use rand::Rng;
        rand::thread_rng().gen_range(ceiling / 2..=ceiling)
    };
    tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
}

/// The first attempt always gets one retry; later ones only inside the
/// budget and the attempt backstop
fn may_retry(attempt_no: u32, started: std::time::Instant) -> bool {
    attempt_no == 1
        || (attempt_no < MAX_TRANSACTION_ATTEMPTS && started.elapsed() < TRANSACTION_RETRY_BUDGET)
}

async fn commit_with_retry(session: &mut ClientSession) -> mongodb::error::Result<()> {
    let mut tries = 0;
    loop {
        tries += 1;
        match session.commit_transaction().await {
            Ok(()) => return Ok(()),
            Err(error)
                if error.contains_label(UNKNOWN_TRANSACTION_COMMIT_RESULT)
                    && tries < MAX_COMMIT_ATTEMPTS =>
            {
                continue
            }
            Err(error) => return Err(error),
        }
    }
}

async fn start_transaction(db: &MongoDb) -> Result<ClientSession> {
    let mut session = db
        .start_session()
        .await
        .map_err(|_| create_database_error!("start_session", BLOBS))?;
    session
        .start_transaction()
        .read_concern(ReadConcern::snapshot())
        .write_concern(WriteConcern::majority())
        .await
        .map_err(|_| create_database_error!("start_transaction", BLOBS))?;
    Ok(session)
}

/// Run `$attempt` (an expression using the session ident) as one
/// transaction, with the retry rules in the module docs
macro_rules! run_transaction {
    ($self:ident, |$session:ident| $attempt:expr) => {{
        let started = std::time::Instant::now();
        let mut attempt_no: u32 = 0;
        loop {
            attempt_no += 1;

            let mut $session = match start_transaction($self).await {
                Ok(session) => session,
                Err(error) => break Err(error),
            };

            let outcome: Attempt<_> = $attempt.await;
            match outcome {
                Ok(value) => match commit_with_retry(&mut $session).await {
                    Ok(()) => break Ok(value),
                    Err(error) if is_transient(&error) && may_retry(attempt_no, started) => {
                        retry_backoff(attempt_no).await;
                        continue;
                    }
                    Err(_) => break Err(create_database_error!("commit_transaction", BLOBS)),
                },
                Err(fail) => {
                    // The server may already have aborted it
                    let _ = $session.abort_transaction().await;
                    let retry = match &fail {
                        TxnFail::Refuse(_) => false,
                        TxnFail::Retry { .. } => true,
                        TxnFail::Mongo { error, .. } => is_transient(error),
                    };
                    if retry && may_retry(attempt_no, started) {
                        retry_backoff(attempt_no).await;
                        continue;
                    }
                    break Err(fail.into_error());
                }
            }
        }
    }};
}

async fn find_blobs(
    db: &MongoDb,
    session: &mut ClientSession,
    filter: Document,
) -> Attempt<Vec<ProtectedChannelBlob>> {
    let mut cursor = db
        .col::<ProtectedChannelBlob>(BLOBS)
        .find(filter)
        .session(&mut *session)
        .await
        .map_err(db_err("find", BLOBS))?;

    let mut rows = Vec::new();
    while let Some(row) = cursor.next(&mut *session).await {
        rows.push(row.map_err(db_err("find", BLOBS))?);
    }
    Ok(rows)
}

async fn read_storage(
    db: &MongoDb,
    session: &mut ClientSession,
    channel_id: &str,
) -> Attempt<Option<ProtectedChannelStorage>> {
    db.col::<ProtectedChannelStorage>(STORAGE)
        .find_one(doc! { "_id": channel_id })
        .session(&mut *session)
        .await
        .map_err(db_err("find_one", STORAGE))
}

/// Bytes of the uploader's live blobs in the channel
async fn uploader_live_bytes(
    db: &MongoDb,
    session: &mut ClientSession,
    channel_id: &str,
    uploader_user_id: &str,
) -> Attempt<i64> {
    let mut cursor = db
        .col::<Document>(BLOBS)
        .aggregate(vec![
            doc! { "$match": {
                "channel_id": channel_id,
                "uploader_user_id": uploader_user_id,
                "state": { "$in": live_states()? }
            } },
            doc! { "$group": { "_id": Bson::Null, "total": { "$sum": "$size" } } },
        ])
        .session(&mut *session)
        .await
        .map_err(db_err("aggregate", BLOBS))?;

    match cursor.next(&mut *session).await {
        Some(row) => Ok(bson_i64(row.map_err(db_err("aggregate", BLOBS))?.get("total"))),
        None => Ok(0),
    }
}

/// The true counters of a channel from its live rows
async fn channel_live_totals(
    db: &MongoDb,
    session: &mut ClientSession,
    channel_id: &str,
) -> Attempt<Release> {
    let reserved = enum_bson(&ProtectedBlobState::Reserved)?;
    let mut cursor = db
        .col::<Document>(BLOBS)
        .aggregate(vec![
            doc! { "$match": {
                "channel_id": channel_id,
                "state": { "$in": live_states()? }
            } },
            doc! { "$group": { "_id": "$state", "total": { "$sum": "$size" } } },
        ])
        .session(&mut *session)
        .await
        .map_err(db_err("aggregate", BLOBS))?;

    let mut totals = Release::default();
    while let Some(row) = cursor.next(&mut *session).await {
        let row = row.map_err(db_err("aggregate", BLOBS))?;
        let total = bson_i64(row.get("total"));
        if row.get("_id") == Some(&reserved) {
            totals.reserved = totals.reserved.saturating_add(total);
        } else {
            totals.used = totals.used.saturating_add(total);
        }
    }
    Ok(totals)
}

/// Move bytes in a channel's counters and bump its version. Upserts, so
/// every row move writes the storage document (a missing one is created
/// with whatever the deltas say; the recount heals it).
async fn adjust_storage(
    db: &MongoDb,
    session: &mut ClientSession,
    channel_id: &str,
    used: i64,
    reserved: i64,
) -> Attempt<()> {
    db.col::<Document>(STORAGE)
        .update_one(
            doc! { "_id": channel_id },
            doc! {
                "$inc": { "used": used, "reserved": reserved, "version": 1_i64 },
                "$setOnInsert": { "extra_bytes": 0_i64 }
            },
        )
        .upsert(true)
        .session(&mut *session)
        .await
        .map_err(dup_or_db_err("update_one", STORAGE))?;
    Ok(())
}

/// Mark the unheld rows matching `filter` whose state is in `from` (a
/// `$in` list of live states, e.g. `live_states()`) `Deleted { reason }`
/// and release their bytes, inside `session`. Returns how many moved.
/// Crate-visible so a message delete can run it inside its own transaction;
/// that caller aborts on any error and maps the final one with
/// `TxnFail::into_error`.
pub(crate) async fn mark_deleted_in_session(
    db: &MongoDb,
    session: &mut ClientSession,
    mut filter: Document,
    from: Bson,
    reason: &ProtectedBlobDeletedReason,
) -> Attempt<u64> {
    filter.insert("state", doc! { "$in": from.clone() });
    filter.insert("held", doc! { "$ne": true });
    let rows = find_blobs(db, session, filter).await?;
    if rows.is_empty() {
        return Ok(0);
    }

    let ids: Vec<&str> = rows.iter().map(|row| row.id.as_str()).collect();
    let result = db
        .col::<Document>(BLOBS)
        .update_many(
            doc! {
                "_id": { "$in": ids },
                "state": { "$in": from },
                "held": { "$ne": true }
            },
            doc! {
                "$set": {
                    "state": enum_bson(&ProtectedBlobState::Deleted)?,
                    "deleted_reason": enum_bson(reason)?,
                    "updated_at": timestamp_bson(&Timestamp::now_utc())
                }
            },
        )
        .session(&mut *session)
        .await
        .map_err(db_err("update_many", BLOBS))?;
    if result.modified_count != rows.len() as u64 {
        return Err(TxnFail::Retry {
            operation: "update_many",
            collection: BLOBS,
        });
    }

    for (channel_id, release) in releases(&rows) {
        adjust_storage(
            db,
            session,
            &channel_id,
            release.used.saturating_neg(),
            release.reserved.saturating_neg(),
        )
        .await?;
    }
    Ok(rows.len() as u64)
}

/// The claim CAS inside `session` (also the shape a send's `insert_message`
/// transaction needs): every id `Uploaded`, unattached, in the channel and
/// the caller's (user and device), or `ProtectedBlobInvalid`. The caller
/// aborts the transaction on any error, which undoes a partial match.
async fn claim_in_session(
    db: &MongoDb,
    session: &mut ClientSession,
    channel_id: &str,
    uploader_user_id: &str,
    uploader_device_id: &str,
    message_id: &str,
    ids: &[String],
) -> Attempt<()> {
    let ids = claim_ids(ids)?;
    if ids.is_empty() {
        return Ok(());
    }

    let expected = ids.len() as u64;
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let result = db
        .col::<Document>(BLOBS)
        .update_many(
            doc! {
                "_id": { "$in": ids },
                "channel_id": channel_id,
                "uploader_user_id": uploader_user_id,
                "uploader_device_id": uploader_device_id,
                "state": enum_bson(&ProtectedBlobState::Uploaded)?,
                "message_id": Bson::Null
            },
            doc! {
                "$set": {
                    "state": enum_bson(&ProtectedBlobState::Attached)?,
                    "message_id": message_id,
                    "updated_at": timestamp_bson(&Timestamp::now_utc())
                }
            },
        )
        .session(&mut *session)
        .await
        .map_err(db_err("update_many", BLOBS))?;

    if result.modified_count != expected {
        return Err(TxnFail::Refuse(create_error!(ProtectedBlobInvalid)));
    }
    Ok(())
}

/// A send's insert and its blob claim as ONE transaction (B3), for
/// `insert_message` in `messages/ops/mongodb.rs`: both commit or neither.
/// Lives here because `run_transaction!` resolves its helpers in this module.
///
/// The message row is written first, so a replayed nonce answers
/// `DuplicateNonce` (told by `is_nonce_duplicate`) before the claim is
/// tried, and the stored message keeps its blobs. A claim miss is
/// `ProtectedBlobInvalid`; the abort takes the message row back with it.
/// The claim binds the blobs to `message.channel`, `message.author` and
/// `uploader_device_id`.
pub(crate) async fn insert_message_claiming(
    db: &MongoDb,
    collection: &'static str,
    message: &Message,
    uploader_device_id: &str,
    ids: &[String],
    is_nonce_duplicate: fn(&mongodb::error::Error) -> bool,
) -> Result<()> {
    run_transaction!(db, |session| async {
        db.col::<Message>(collection)
            .insert_one(message)
            .session(&mut session)
            .await
            .map_err(|error| {
                if is_nonce_duplicate(&error) {
                    TxnFail::Refuse(create_error!(DuplicateNonce))
                } else {
                    db_err("insert_one", collection)(error)
                }
            })?;

        let claim = claim_in_session(
            db,
            &mut session,
            &message.channel,
            &message.author,
            uploader_device_id,
            &message.id,
            ids,
        )
        .await;
        claim?;
        Ok(())
    })
}

/// One recount attempt: `Ok(true)` once written (or nothing to write),
/// `Ok(false)` when it lost the compare-and-set
async fn recount_once(db: &MongoDb, channel_id: &str) -> Result<bool> {
    let mut session = start_transaction(db).await?;
    let outcome: Attempt<()> = async {
        let storage = read_storage(db, &mut session, channel_id).await?;
        let totals = channel_live_totals(db, &mut session, channel_id).await?;

        recount_window().await;

        match storage {
            None if totals == Release::default() => {}
            None => {
                let fresh = ProtectedChannelStorage {
                    used: totals.used,
                    reserved: totals.reserved,
                    version: 1,
                    ..ProtectedChannelStorage::empty(channel_id)
                };
                db.col::<ProtectedChannelStorage>(STORAGE)
                    .insert_one(&fresh)
                    .session(&mut session)
                    .await
                    .map_err(dup_or_db_err("insert_one", STORAGE))?;
            }
            Some(storage) if storage.used == totals.used && storage.reserved == totals.reserved => {
            }
            Some(storage) => {
                let result = db
                    .col::<Document>(STORAGE)
                    .update_one(
                        doc! { "_id": channel_id, "version": storage.version },
                        doc! {
                            "$set": { "used": totals.used, "reserved": totals.reserved },
                            "$inc": { "version": 1_i64 }
                        },
                    )
                    .session(&mut session)
                    .await
                    .map_err(db_err("update_one", STORAGE))?;
                if result.matched_count == 0 {
                    return Err(TxnFail::Retry {
                        operation: "update_one",
                        collection: STORAGE,
                    });
                }
            }
        }
        Ok(())
    }
    .await;

    match outcome {
        Ok(()) => match commit_with_retry(&mut session).await {
            Ok(()) => Ok(true),
            Err(error) if is_transient(&error) => Ok(false),
            Err(_) => Err(create_database_error!("commit_transaction", STORAGE)),
        },
        Err(fail) => {
            let _ = session.abort_transaction().await;
            match fail {
                TxnFail::Retry { .. } => Ok(false),
                TxnFail::Mongo { ref error, .. } if is_transient(error) => Ok(false),
                fail => Err(fail.into_error()),
            }
        }
    }
}

/// `find` outside a transaction, sorted and limited
async fn find_page(
    db: &MongoDb,
    filter: Document,
    sort: Document,
    limit: i64,
) -> Result<Vec<ProtectedChannelBlob>> {
    if limit <= 0 {
        return Ok(Vec::new());
    }
    db.col::<ProtectedChannelBlob>(BLOBS)
        .find(filter)
        .sort(sort)
        .limit(limit)
        .await
        .map_err(|_| create_database_error!("find", BLOBS))?
        .try_collect()
        .await
        .map_err(|_| create_database_error!("find", BLOBS))
}

#[async_trait]
impl AbstractProtectedChannelBlobs for MongoDb {
    async fn insert_protected_blob_reserved(
        &self,
        blob: &ProtectedChannelBlob,
        allowance: i64,
        max_share_pct: u8,
    ) -> Result<()> {
        check_reservable(blob)?;
        check_share_pct(max_share_pct)?;

        run_transaction!(self, |session| async {
            let storage = read_storage(self, &mut session, &blob.channel_id).await?;
            let mut counters = storage
                .clone()
                .unwrap_or_else(|| ProtectedChannelStorage::empty(&blob.channel_id));
            // A negative counter is corrupt: decide on the rows instead
            let healed = is_corrupt(&counters);
            if healed {
                log::warn!(
                    "PROTECTED_STORAGE_NEGATIVE_COUNTER channel={} used={} reserved={}",
                    blob.channel_id,
                    counters.used,
                    counters.reserved
                );
                let totals = channel_live_totals(self, &mut session, &blob.channel_id).await?;
                counters.used = totals.used;
                counters.reserved = totals.reserved;
            }
            let live =
                uploader_live_bytes(self, &mut session, &blob.channel_id, &blob.uploader_user_id)
                    .await?;
            check_quota(&counters, live, blob.size, allowance, max_share_pct)?;

            match storage {
                Some(storage) => {
                    let update = if healed {
                        doc! {
                            "$set": {
                                "used": counters.used,
                                "reserved": counters.reserved.saturating_add(blob.size)
                            },
                            "$inc": { "version": 1_i64 }
                        }
                    } else {
                        doc! { "$inc": { "reserved": blob.size, "version": 1_i64 } }
                    };
                    let result = self
                        .col::<Document>(STORAGE)
                        .update_one(
                            doc! { "_id": &blob.channel_id, "version": storage.version },
                            update,
                        )
                        .session(&mut session)
                        .await
                        .map_err(db_err("update_one", STORAGE))?;
                    if result.matched_count == 0 {
                        return Err(TxnFail::Retry {
                            operation: "update_one",
                            collection: STORAGE,
                        });
                    }
                }
                None => {
                    let fresh = ProtectedChannelStorage {
                        reserved: blob.size,
                        version: 1,
                        ..ProtectedChannelStorage::empty(&blob.channel_id)
                    };
                    self.col::<ProtectedChannelStorage>(STORAGE)
                        .insert_one(&fresh)
                        .session(&mut session)
                        .await
                        .map_err(dup_or_db_err("insert_one", STORAGE))?;
                }
            }

            // A taken id is refused, as in the Reference driver
            self.col::<ProtectedChannelBlob>(BLOBS)
                .insert_one(blob)
                .session(&mut session)
                .await
                .map_err(|error| {
                    if is_duplicate_key(&error) {
                        TxnFail::Refuse(create_error!(InvalidOperation))
                    } else {
                        db_err("insert_one", BLOBS)(error)
                    }
                })?;
            Ok(())
        })
    }

    async fn mark_protected_blob_uploaded(&self, id: &str) -> Result<()> {
        let reserved = enum_bson(&ProtectedBlobState::Reserved)?;
        let uploaded = enum_bson(&ProtectedBlobState::Uploaded)?;

        run_transaction!(self, |session| async {
            let rows = find_blobs(self, &mut session, doc! { "_id": id }).await?;
            let Some(row) = rows.into_iter().next() else {
                return Err(TxnFail::Refuse(create_error!(NotFound)));
            };
            match row.state {
                ProtectedBlobState::Uploaded => return Ok(()),
                ProtectedBlobState::Reserved => {}
                _ => return Err(TxnFail::Refuse(create_error!(NotFound))),
            }

            let result = self
                .col::<Document>(BLOBS)
                .update_one(
                    doc! { "_id": id, "state": reserved.clone() },
                    doc! { "$set": {
                        "state": uploaded.clone(),
                        "updated_at": timestamp_bson(&Timestamp::now_utc())
                    } },
                )
                .session(&mut session)
                .await
                .map_err(db_err("update_one", BLOBS))?;
            if result.modified_count != 1 {
                return Err(TxnFail::Retry {
                    operation: "update_one",
                    collection: BLOBS,
                });
            }

            adjust_storage(
                self,
                &mut session,
                &row.channel_id,
                row.size,
                row.size.saturating_neg(),
            )
            .await
        })
    }

    async fn fetch_protected_blob(
        &self,
        channel_id: &str,
        id: &str,
    ) -> Result<ProtectedChannelBlob> {
        self.col::<ProtectedChannelBlob>(BLOBS)
            .find_one(doc! { "_id": id, "channel_id": channel_id })
            .await
            .map_err(|_| create_database_error!("find_one", BLOBS))?
            .ok_or_else(|| create_error!(NotFound))
    }

    async fn claim_protected_blobs(
        &self,
        channel_id: &str,
        uploader_user_id: &str,
        uploader_device_id: &str,
        message_id: &str,
        ids: &[String],
    ) -> Result<()> {
        if claim_ids(ids)?.is_empty() {
            return Ok(());
        }

        run_transaction!(self, |session| async {
            claim_in_session(
                self,
                &mut session,
                channel_id,
                uploader_user_id,
                uploader_device_id,
                message_id,
                ids,
            )
            .await
        })
    }

    async fn mark_protected_blobs_deleted_for_message(
        &self,
        message_id: &str,
        reason: ProtectedBlobDeletedReason,
    ) -> Result<()> {
        let from = live_states()?;
        run_transaction!(self, |session| async {
            mark_deleted_in_session(
                self,
                &mut session,
                doc! { "message_id": message_id },
                from.clone(),
                &reason,
            )
            .await
        })
        .map(|_| ())
    }

    async fn mark_protected_blobs_deleted_for_channel(
        &self,
        channel_id: &str,
        reason: ProtectedBlobDeletedReason,
    ) -> Result<()> {
        let from = live_states()?;
        run_transaction!(self, |session| async {
            mark_deleted_in_session(
                self,
                &mut session,
                doc! { "channel_id": channel_id },
                from.clone(),
                &reason,
            )
            .await
        })
        .map(|_| ())
    }

    async fn mark_protected_blob_deleted(
        &self,
        id: &str,
        reason: ProtectedBlobDeletedReason,
    ) -> Result<()> {
        let from = states_bson(&[ProtectedBlobState::Reserved, ProtectedBlobState::Uploaded])?;

        run_transaction!(self, |session| async {
            let rows = find_blobs(self, &mut session, doc! { "_id": id }).await?;
            let Some(row) = rows.first() else {
                return Err(TxnFail::Refuse(create_error!(NotFound)));
            };
            if !single_delete_verdict(row)? {
                return Ok(());
            }
            let moved = mark_deleted_in_session(
                self,
                &mut session,
                doc! { "_id": id },
                from.clone(),
                &reason,
            )
            .await?;
            if moved != 1 {
                return Err(TxnFail::Retry {
                    operation: "update_many",
                    collection: BLOBS,
                });
            }
            Ok(())
        })
    }

    async fn fetch_protected_blobs_to_sweep(
        &self,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        find_page(
            self,
            doc! {
                "state": enum_bson(&ProtectedBlobState::Deleted)?,
                "held": { "$ne": true }
            },
            doc! { "updated_at": 1_i32, "_id": 1_i32 },
            limit,
        )
        .await
    }

    async fn delete_protected_blob_row(&self, id: &str) -> Result<()> {
        self.col::<Document>(BLOBS)
            .delete_one(doc! {
                "_id": id,
                "state": enum_bson(&ProtectedBlobState::Deleted)?,
                "held": { "$ne": true }
            })
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("delete_one", BLOBS))
    }

    async fn fetch_stale_protected_blobs(
        &self,
        older_than: Timestamp,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        find_page(
            self,
            doc! {
                "state": { "$in": states_bson(&[
                    ProtectedBlobState::Reserved,
                    ProtectedBlobState::Uploaded,
                ])? },
                "updated_at": { "$lt": timestamp_bson(&older_than) },
                "held": { "$ne": true }
            },
            doc! { "updated_at": 1_i32, "_id": 1_i32 },
            limit,
        )
        .await
    }

    async fn fetch_attached_protected_blobs_page(
        &self,
        after_id: Option<String>,
        older_than: Timestamp,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        let mut filter = doc! {
            "state": enum_bson(&ProtectedBlobState::Attached)?,
            "updated_at": { "$lt": timestamp_bson(&older_than) },
            "held": { "$ne": true }
        };
        if let Some(after_id) = after_id {
            filter.insert("_id", doc! { "$gt": after_id });
        }
        find_page(self, filter, doc! { "_id": 1_i32 }, limit).await
    }

    async fn recount_protected_storage(&self, channel_id: &str) -> Result<()> {
        for attempt_no in 1..=RECOUNT_ATTEMPTS {
            if recount_once(self, channel_id).await? {
                return Ok(());
            }
            if attempt_no < RECOUNT_ATTEMPTS {
                retry_backoff(attempt_no).await;
            }
        }
        log::warn!("PROTECTED_STORAGE_RECOUNT_GAVE_UP channel={channel_id}");
        Ok(())
    }

    async fn fetch_protected_storage(&self, channel_id: &str) -> Result<ProtectedChannelStorage> {
        Ok(self
            .col::<ProtectedChannelStorage>(STORAGE)
            .find_one(doc! { "_id": channel_id })
            .await
            .map_err(|_| create_database_error!("find_one", STORAGE))?
            .unwrap_or_else(|| ProtectedChannelStorage::empty(channel_id)))
    }

    async fn add_protected_channel_egress(
        &self,
        channel_id: &str,
        day: i32,
        bytes: i64,
        budget: i64,
        expires_at: Timestamp,
    ) -> Result<bool> {
        check_egress(day, bytes)?;
        add_egress(
            self,
            Bson::String(ProtectedChannelEgress::key(channel_id, day)),
            doc! {
                "channel_id": channel_id,
                "day": day,
                "expires_at": date_bson(&expires_at)
            },
            bytes,
            budget,
        )
        .await
    }

    async fn add_protected_channel_egress_for_user(
        &self,
        channel_id: &str,
        user_id: &str,
        day: i32,
        bytes: i64,
        user_budget: i64,
        channel_budget: i64,
        expires_at: Timestamp,
    ) -> Result<bool> {
        check_egress(day, bytes)?;
        // Never fits: refuse before either counter is written
        if !egress_fits(user_budget, bytes) || !egress_fits(channel_budget, bytes) {
            return Ok(false);
        }

        // The user's counter first; a refusal there never reaches the
        // channel's. The two are separate atomic writes: a channel refusal
        // keeps the user's charge.
        let charged = add_egress(
            self,
            user_egress_id(channel_id, user_id, day),
            doc! {
                "channel_id": channel_id,
                "user_id": user_id,
                "day": day,
                "expires_at": date_bson(&expires_at)
            },
            bytes,
            user_budget,
        )
        .await?;
        if !charged {
            return Ok(false);
        }
        self.add_protected_channel_egress(channel_id, day, bytes, channel_budget, expires_at)
            .await
    }
}
