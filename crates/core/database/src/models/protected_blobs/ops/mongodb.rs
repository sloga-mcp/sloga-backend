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
//! Every transaction that moves bytes (reserve, upload, release) writes the
//! channel's storage document, so two of them on one channel always write a
//! common document and one is retried and then reads the other's result:
//! racing reservations cannot both pass the allowance or the share check.
//! For a file in a Protected server's pool that document is the server's,
//! so the same holds across all of its channels.
//!
//! A claim moves no bytes and does not write it: the blob rows are what a
//! claim shares with a rival claim or delete of the same blob, and the
//! loser of that conflict is retried and refused.
//!
//! The bulk marks run one such transaction per page (`mark_deleted_paged`).
//! They read a row's fields leniently (`live_row`), so a row that does not
//! decode is marked too.
//!
//! The reads the reconciler destroys on (`*_majority`) go to the primary
//! with read concern `majority` (`find_one_majority`).

use std::collections::BTreeMap;

use bson::{Bson, Document};
use iso8601_timestamp::Timestamp;
use mongodb::error::{TRANSIENT_TRANSACTION_ERROR, UNKNOWN_TRANSACTION_COMMIT_RESULT};
use mongodb::options::{
    FindOptions, Hint, ReadConcern, ReadPreference, SelectionCriteria, WriteConcern,
};
use mongodb::{ClientSession, Cursor};
use revolt_result::Result;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{
    BlobPool, Channel, ChannelEntitlement, Message, MongoDb, PoolKey, ProtectedBlobDeletedReason,
    ProtectedBlobState, ProtectedChannelBlob, ProtectedChannelEgress, ProtectedChannelStorage,
    ProtectedUploadRelease, ServerLegalHold,
};

use super::{
    check_egress, check_pool_quota, check_quota, check_reservable, check_share_pct, claim_ids,
    egress_fits, egress_fits_after, extends_past_now, is_corrupt, log_recount_healed, mark_page,
    recount_window, release_charges, release_expires_at, releases, self_abort_charge,
    single_delete_verdict, timestamp_millis, uploader_list, AbstractProtectedChannelBlobs,
    ProtectedRecount, Release, UploaderSum, RECOUNT_ATTEMPTS,
};

static BLOBS: &str = "protected_channel_blobs";
static STORAGE: &str = "protected_channel_storage";
static EGRESS: &str = "protected_channel_egress";
static RELEASES: &str = "protected_upload_releases";
static SERVER_STORAGE: &str = "protected_server_storage";
static SERVER_EGRESS: &str = "protected_server_egress";
static SERVERS: &str = "servers";

// The collections the reconciler's reads name; each is its model's own
static MESSAGES: &str = "messages";
static CHANNELS: &str = "channels";
static ENTITLEMENTS: &str = "channel_entitlements";
static LEGAL_HOLDS: &str = "server_legal_holds";

/// How long one call keeps retrying its transaction
const TRANSACTION_RETRY_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

/// How long the owner's list may run on the server (`maxTimeMS`). It reads
/// one channel's `Attached` rows through a channel index and groups them, so
/// a healthy database answers in milliseconds even for a channel with
/// 100,000 files; past this something is wrong (an index missing, a server
/// in trouble), and the route answers `InternalError` (the client shows no
/// list, only its failed state) rather than keep a server thread busy.
/// Crate-visible for the test that reads it back from the profiler.
pub(crate) const BY_UPLOADER_MAX_TIME: std::time::Duration = std::time::Duration::from_secs(2);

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
    /// The error a caller returns once it stops retrying this attempt: a
    /// refusal as-is and unreported, anything else a database error, which
    /// is reported here. A conflict that a retry resolves never gets here.
    /// Crate-visible for a transaction in another model that runs
    /// `mark_deleted_in_session`.
    pub(crate) fn into_error(self) -> revolt_result::Error {
        match self {
            TxnFail::Refuse(error) => error,
            TxnFail::Retry {
                operation,
                collection,
            } => {
                revolt_config::capture_internal_error!(format!(
                    "{operation} on {collection}: conflict not resolved by retries"
                ));
                create_database_error!(operation, collection)
            }
            TxnFail::Mongo {
                error,
                operation,
                collection,
            } => {
                capture_driver_error(operation, collection, &error);
                create_database_error!(operation, collection)
            }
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

/// The server's message without the key values of a duplicate key error
/// (`... index: <name> dup key: { ... }`)
fn without_key_values(message: &str) -> &str {
    message
        .split_once(" dup key")
        .map_or(message, |(before, _)| before)
}

/// What to report of a driver error: its kind, code, message and labels. Not
/// its `Debug` form, which carries the server's whole response document.
pub(crate) fn error_summary(error: &mongodb::error::Error) -> String {
    use mongodb::error::{ErrorKind, WriteFailure};

    let summary = match error.kind.as_ref() {
        ErrorKind::Write(WriteFailure::WriteError(write)) => format!(
            "write error {}: {}",
            write.code,
            without_key_values(&write.message)
        ),
        ErrorKind::Write(WriteFailure::WriteConcernError(concern)) => format!(
            "write concern error {} ({}): {}",
            concern.code, concern.code_name, concern.message
        ),
        ErrorKind::Command(command) => format!(
            "command error {} ({}): {}",
            command.code,
            command.code_name,
            without_key_values(&command.message)
        ),
        kind => kind.to_string(),
    };
    format!("{summary}, labels {:?}", error.labels())
}

/// Report a driver error that its caller answers with a bare database error
fn capture_driver_error(
    operation: &'static str,
    collection: &'static str,
    error: &mongodb::error::Error,
) {
    let summary = error_summary(error);
    revolt_config::capture_internal_error!(format!("{operation} on {collection}: {summary}"));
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

/// A BSON date, for a field a TTL index reads (a TTL index ignores Int64)
fn date_bson(at: &Timestamp) -> Bson {
    Bson::DateTime(bson::DateTime::from_millis(timestamp_millis(at)))
}

/// Add `bytes` to the counter document `id` of the egress collection
/// `collection` if it then stays `<= budget`; `false` with nothing changed
/// otherwise. `on_insert` is what the document gets besides `bytes` when
/// this add creates it.
async fn add_egress(
    db: &MongoDb,
    collection: &'static str,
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
            .col::<Document>(collection)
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
            Err(_) => return Err(create_database_error!("update_one", collection)),
        }
    }
    Ok(false)
}

/// The bytes the egress counter `id` holds; one that is not stored holds
/// none. Read as a plain document, never through the typed struct, whose
/// `expires_at` does not decode the stored BSON date.
async fn egress_bytes(db: &MongoDb, collection: &'static str, id: Bson) -> Result<i64> {
    let row = db
        .col::<Document>(collection)
        .find_one(doc! { "_id": id })
        .projection(doc! { "bytes": 1_i32 })
        .await
        .map_err(|_| create_database_error!("find_one", collection))?;
    Ok(row.map_or(0, |row| bson_i64(row.get("bytes"))))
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

/// `user_egress_id` for a server's counters
fn user_server_egress_id(server_id: &str, user_id: &str, day: i32) -> Bson {
    Bson::Document(doc! {
        "server_id": server_id,
        "user_id": user_id,
        "day": day
    })
}

/// The rows a pool's sums are taken of. In a server every row counts, also
/// one without a `pool`
fn pool_rows(pool: &PoolKey) -> Document {
    match pool {
        PoolKey::Channel(channel_id) => doc! { "channel_id": channel_id },
        PoolKey::Server(server_id) => doc! { "server_id": server_id },
    }
}

/// The rows a channel's own counters count: its rows without a `pool`. Any
/// other row counts in its server's
fn own_rows(channel_id: &str) -> Document {
    // Matches a missing field too
    doc! { "channel_id": channel_id, "pool": Bson::Null }
}

/// The pool a stored row counts in, read field by field as
/// `PoolKey::of_blob` reads a typed one; `None` when the row does not name
/// its channel, or its server where that is what counts
fn stored_pool(row: &Document) -> Option<PoolKey> {
    let field = |name: &str| row.get_str(name).ok().map(str::to_string);
    match row.get("pool") {
        None | Some(Bson::Null) => field("channel_id").map(PoolKey::Channel),
        Some(_) => field("server_id").map(PoolKey::Server),
    }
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
        .map_err(|error| db_err("start_session", BLOBS)(error).into_error())?;
    session
        .start_transaction()
        .read_concern(ReadConcern::snapshot())
        .write_concern(WriteConcern::majority())
        .await
        .map_err(|error| db_err("start_transaction", BLOBS)(error).into_error())?;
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
                    Err(error) => {
                        break Err(db_err("commit_transaction", BLOBS)(error).into_error())
                    }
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

/// The storage document `id` of `collection`: a server's has the shape of a
/// channel's
async fn read_storage(
    db: &MongoDb,
    session: &mut ClientSession,
    collection: &'static str,
    id: &str,
) -> Attempt<Option<ProtectedChannelStorage>> {
    db.col::<ProtectedChannelStorage>(collection)
        .find_one(doc! { "_id": id })
        .session(&mut *session)
        .await
        .map_err(db_err("find_one", collection))
}

/// The bytes of one uploader's live rows in the pool. Crate-visible for the
/// explain test
pub(crate) fn uploader_live_pipeline(
    pool: &PoolKey,
    uploader_user_id: &str,
) -> Result<Vec<Document>> {
    let mut rows = pool_rows(pool);
    rows.insert("uploader_user_id", uploader_user_id);
    rows.insert("state", doc! { "$in": live_states()? });
    Ok(vec![
        doc! { "$match": rows },
        doc! { "$group": { "_id": Bson::Null, "total": { "$sum": "$size" } } },
    ])
}

/// Bytes of the uploader's live blobs in the pool
async fn uploader_live_bytes(
    db: &MongoDb,
    session: &mut ClientSession,
    pool: &PoolKey,
    uploader_user_id: &str,
) -> Attempt<i64> {
    let mut cursor = db
        .col::<Document>(BLOBS)
        .aggregate(uploader_live_pipeline(pool, uploader_user_id)?)
        .session(&mut *session)
        .await
        .map_err(db_err("aggregate", BLOBS))?;

    match cursor.next(&mut *session).await {
        Some(row) => Ok(bson_i64(row.map_err(db_err("aggregate", BLOBS))?.get("total"))),
        None => Ok(0),
    }
}

/// The owner's list (design 7.7.16): the channel's `Attached` rows only,
/// summed per uploader by the server. A row is countable when its uploader
/// is a string and its size an integer `>= 0`; the others are counted apart
/// (`skipped`) and add nothing. Leaving out, order and cut are
/// `uploader_list`'s, as in the Reference driver. Crate-visible for the
/// explain test.
pub(crate) fn uploader_bytes_pipeline(channel_id: &str) -> Result<Vec<Document>> {
    pool_bytes_pipeline(doc! { "channel_id": channel_id })
}

/// `uploader_bytes_pipeline` over `rows`
fn pool_bytes_pipeline(mut rows: Document) -> Result<Vec<Document>> {
    rows.insert("state", enum_bson(&ProtectedBlobState::Attached)?);
    let countable = doc! { "$and": [
        { "$eq": [{ "$type": "$uploader_user_id" }, "string"] },
        { "$in": [{ "$type": "$size" }, ["int", "long"]] },
        { "$gte": ["$size", 0_i32] },
    ] };
    Ok(vec![
        doc! { "$match": rows },
        doc! { "$group": {
            "_id": "$uploader_user_id",
            "total": { "$sum": { "$cond": [countable.clone(), "$size", 0_i32] } },
            "counted": { "$sum": { "$cond": [countable.clone(), 1_i32, 0_i32] } },
            "skipped": { "$sum": { "$cond": [countable, 0_i32, 1_i32] } },
        } },
    ])
}

/// A count read back from a `$sum`; anything else is none
fn bson_count(value: Option<&Bson>) -> u64 {
    u64::try_from(bson_i64(value)).unwrap_or(0)
}

/// The owner's list's answer to a failed read: past `BY_UPLOADER_MAX_TIME`
/// (`MaxTimeMSExpired`, code 50) `InternalError`, anything else the usual
/// database error
fn by_uploader_error(pool: &PoolKey, error: mongodb::error::Error) -> revolt_result::Error {
    let timed_out = matches!(
        error.kind.as_ref(),
        mongodb::error::ErrorKind::Command(command) if command.code == 50
    );
    if timed_out {
        log::warn!(
            "PROTECTED_STORAGE_MEMBERS_TIMEOUT channel={}",
            pool.counter_id()
        );
        return create_error!(InternalError);
    }
    create_database_error!("aggregate", BLOBS)
}

/// The owner's list of a pool's sent files
async fn storage_by_uploader(
    db: &MongoDb,
    pool: &PoolKey,
    limit: i64,
) -> Result<(Vec<(String, i64)>, u64)> {
    if limit <= 0 {
        return Ok((Vec::new(), 0));
    }
    let fail = |error: mongodb::error::Error| by_uploader_error(pool, error);
    let pipeline = match pool {
        PoolKey::Channel(channel_id) => uploader_bytes_pipeline(channel_id)?,
        PoolKey::Server(_) => pool_bytes_pipeline(pool_rows(pool))?,
    };
    let mut cursor = db
        .col::<Document>(BLOBS)
        .aggregate(pipeline)
        .max_time(BY_UPLOADER_MAX_TIME)
        .await
        .map_err(fail)?;

    let mut sums = Vec::new();
    while cursor.advance().await.map_err(fail)? {
        let row = cursor.deserialize_current().map_err(fail)?;
        let user_id = match row.get("_id") {
            Some(Bson::String(user_id)) => Some(user_id.clone()),
            _ => None,
        };
        sums.push(UploaderSum {
            user_id,
            total: bson_i64(row.get("total")),
            counted: bson_count(row.get("counted")),
            skipped: bson_count(row.get("skipped")),
        });
    }
    Ok(uploader_list(sums, limit))
}

/// The true counters of `rows` from the live ones among them
async fn live_totals(
    db: &MongoDb,
    session: &mut ClientSession,
    mut rows: Document,
) -> Attempt<Release> {
    let reserved = enum_bson(&ProtectedBlobState::Reserved)?;
    rows.insert("state", doc! { "$in": live_states()? });
    let mut cursor = db
        .col::<Document>(BLOBS)
        .aggregate(vec![
            doc! { "$match": rows },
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

/// Move bytes in a pool's counters and bump its version. For a channel it
/// upserts, so every row move writes the storage document (a missing one is
/// created with whatever the deltas say; the recount heals it). A server's
/// missing document stays missing: a release may come after the server is
/// gone, and the next reservation counts the rows. The server itself is
/// written then, for a count that runs at the same time (`touch_server`).
async fn adjust_storage(
    db: &MongoDb,
    session: &mut ClientSession,
    pool: &PoolKey,
    used: i64,
    reserved: i64,
) -> Attempt<()> {
    let (collection, upsert) = match pool {
        PoolKey::Channel(_) => (STORAGE, true),
        PoolKey::Server(_) => (SERVER_STORAGE, false),
    };
    let result = db
        .col::<Document>(collection)
        .update_one(
            doc! { "_id": pool.id() },
            doc! {
                "$inc": { "used": used, "reserved": reserved, "version": 1_i64 },
                "$setOnInsert": { "extra_bytes": 0_i64 }
            },
        )
        .upsert(upsert)
        .session(&mut *session)
        .await
        .map_err(dup_or_db_err("update_one", collection))?;
    if let (PoolKey::Server(server_id), 0) = (pool, result.matched_count) {
        touch_server(db, session, server_id).await?;
    }
    Ok(())
}

/// Write the server's own row, if it is still there. What a release and a
/// transaction that makes the storage document from the rows meet on while
/// there is no document: without it neither would see the other, and the new
/// document would count a file that is gone
async fn touch_server(db: &MongoDb, session: &mut ClientSession, server_id: &str) -> Attempt<()> {
    db.col::<Document>(SERVERS)
        .update_one(
            doc! { "_id": server_id },
            doc! { "$inc": { "txn_serial": 1_i64 } },
        )
        .session(&mut *session)
        .await
        .map_err(db_err("update_one", SERVERS))?;
    Ok(())
}

/// Up to `limit` of the server's live rows without a pool, which a release
/// from before pools wrote
async fn find_unstamped(
    db: &MongoDb,
    session: &mut ClientSession,
    server_id: &str,
    limit: u32,
) -> Attempt<Vec<LiveRow>> {
    let filter = doc! {
        "server_id": server_id,
        "state": { "$in": live_states()? },
        "pool": Bson::Null
    };
    find_live_rows(db, session, filter, limit).await
}

/// Give `rows` (`find_unstamped`) their server's pool
async fn stamp_rows(db: &MongoDb, session: &mut ClientSession, rows: &[LiveRow]) -> Attempt<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let ids: Vec<Bson> = rows.iter().map(|row| row.id.clone()).collect();
    let result = db
        .col::<Document>(BLOBS)
        .update_many(
            doc! { "_id": { "$in": ids }, "pool": Bson::Null },
            doc! { "$set": { "pool": enum_bson(&BlobPool::Server)? } },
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
    Ok(())
}

/// Stamp one page of a server's rows and add their bytes to its counters, as
/// one transaction, so that a release right after it takes out what was put
/// in. Without a document there is nothing to add to, and one that is
/// negative or does not read is left as it is: either way the counters are
/// taken from the rows next. How many were stamped
async fn stamp_page(
    db: &MongoDb,
    session: &mut ClientSession,
    server_id: &str,
    page: u32,
) -> Attempt<u64> {
    let rows = find_unstamped(db, session, server_id, page).await?;
    if rows.is_empty() {
        return Ok(0);
    }
    stamp_rows(db, session, &rows).await?;

    let stored = db
        .col::<Document>(SERVER_STORAGE)
        .find_one(doc! { "_id": server_id })
        .session(&mut *session)
        .await
        .map_err(db_err("find_one", SERVER_STORAGE))?;
    let trusted = stored.is_some_and(|stored| {
        ["used", "reserved"]
            .iter()
            .all(|field| stored_counter(&stored, field).is_some_and(|bytes| bytes >= 0))
            && stored_counter(&stored, "version").is_some()
    });
    if trusted {
        let mut added = Release::default();
        for (state, size) in rows.iter().filter_map(|row| row.held_bytes.as_ref()) {
            if *state == ProtectedBlobState::Reserved {
                added.reserved = added.reserved.saturating_add(*size);
            } else {
                added.used = added.used.saturating_add(*size);
            }
        }
        let pool = PoolKey::Server(server_id.to_string());
        adjust_storage(db, session, &pool, added.used, added.reserved).await?;
    }
    Ok(rows.len() as u64)
}

/// Stamp every row of a server that has no pool, at most `mark_page()` in a
/// transaction, so that however many there are none runs into the time limit
/// of one. It ends as `mark_deleted_paged` does: no page selects a stamped
/// row
async fn stamp_server_rows_paged(db: &MongoDb, server_id: &str) -> Result<()> {
    let page = mark_page();
    loop {
        let stamped: u64 = run_transaction!(db, |session| async {
            stamp_page(db, &mut session, server_id, page).await
        })?;
        if stamped < u64::from(page) {
            return Ok(());
        }
    }
}

/// Insert a reservation's row. A taken id is refused, as in the Reference
/// driver
async fn insert_reserved(
    db: &MongoDb,
    session: &mut ClientSession,
    blob: &ProtectedChannelBlob,
) -> Attempt<()> {
    db.col::<ProtectedChannelBlob>(BLOBS)
        .insert_one(blob)
        .session(&mut *session)
        .await
        .map_err(|error| {
            if is_duplicate_key(&error) {
                TxnFail::Refuse(create_error!(InvalidOperation))
            } else {
                db_err("insert_one", BLOBS)(error)
            }
        })?;
    Ok(())
}

/// Reserve `blob` in its server's pool. Every reservation in the server
/// writes the one storage document (or makes it, which only one can), so of
/// two that race for the last bytes one is retried and reads the other's.
/// The counters are taken from the rows when there is no document or a
/// negative one, and the rows without a pool are given theirs then. `false`,
/// with nothing written, when those are more than a page: the caller stamps
/// them first (`stamp_server_rows_paged`) and tries again
async fn reserve_in_server(
    db: &MongoDb,
    session: &mut ClientSession,
    blob: &ProtectedChannelBlob,
    allowance: i64,
    max_share_pct: u8,
) -> Attempt<bool> {
    let pool = PoolKey::Server(blob.server_id.clone());
    let stored = read_storage(db, session, SERVER_STORAGE, pool.id()).await?;
    let mut counters = stored
        .clone()
        .unwrap_or_else(|| ProtectedChannelStorage::empty(pool.id()));
    if is_corrupt(&counters) {
        log::warn!(
            "PROTECTED_STORAGE_NEGATIVE_COUNTER channel={} used={} reserved={}",
            pool.counter_id(),
            counters.used,
            counters.reserved
        );
    }
    let mut unstamped = Vec::new();
    if stored.is_none() || is_corrupt(&counters) {
        let page = mark_page();
        unstamped = find_unstamped(db, session, pool.id(), page.saturating_add(1)).await?;
        if unstamped.len() > page as usize {
            return Ok(false);
        }
        let totals = live_totals(db, session, pool_rows(&pool)).await?;
        counters.used = totals.used;
        counters.reserved = totals.reserved;
    }
    let live = uploader_live_bytes(db, session, &pool, &blob.uploader_user_id).await?;
    check_pool_quota(&pool, &counters, live, blob.size, allowance, max_share_pct)?;

    counters.reserved = counters.reserved.saturating_add(blob.size);
    match &stored {
        Some(stored) => {
            let result = db
                .col::<Document>(SERVER_STORAGE)
                .update_one(
                    doc! { "_id": pool.id(), "version": stored.version },
                    doc! {
                        "$set": { "used": counters.used, "reserved": counters.reserved },
                        "$inc": { "version": 1_i64 }
                    },
                )
                .session(&mut *session)
                .await
                .map_err(db_err("update_one", SERVER_STORAGE))?;
            if result.matched_count == 0 {
                return Err(TxnFail::Retry {
                    operation: "update_one",
                    collection: SERVER_STORAGE,
                });
            }
        }
        None => {
            counters.version = 1;
            db.col::<ProtectedChannelStorage>(SERVER_STORAGE)
                .insert_one(&counters)
                .session(&mut *session)
                .await
                .map_err(dup_or_db_err("insert_one", SERVER_STORAGE))?;
            touch_server(db, session, pool.id()).await?;
        }
    }
    stamp_rows(db, session, &unstamped).await?;
    insert_reserved(db, session, blob).await?;
    Ok(true)
}

/// `recount_once` for a server's pool: the rows are counted and the document
/// written in one transaction, with the last rows without a pool given
/// theirs. The document is read as stored, so one that does not decode is
/// repaired. `None`, with nothing written, when more than a page of rows has
/// no pool: the caller stamps them first
async fn recount_server(
    db: &MongoDb,
    session: &mut ClientSession,
    server_id: &str,
) -> Attempt<Option<(Recounted, Release)>> {
    let server: Option<Document> = db
        .col::<Document>(SERVERS)
        .find_one(doc! { "_id": server_id })
        .projection(doc! { "protected_mode": 1_i32 })
        .session(&mut *session)
        .await
        .map_err(db_err("find_one", SERVERS))?;
    let Some(server) = server else {
        let deleted = db
            .col::<Document>(SERVER_STORAGE)
            .delete_one(doc! { "_id": server_id })
            .session(&mut *session)
            .await
            .map_err(db_err("delete_one", SERVER_STORAGE))?;
        let recounted = if deleted.deleted_count > 0 {
            Recounted::Tidied
        } else {
            Recounted::Right
        };
        return Ok(Some((recounted, Release::default())));
    };
    if !server.get_bool("protected_mode").unwrap_or(false) {
        return Err(TxnFail::Refuse(create_error!(InvalidOperation)));
    }

    let stored = db
        .col::<Document>(SERVER_STORAGE)
        .find_one(doc! { "_id": server_id })
        .session(&mut *session)
        .await
        .map_err(db_err("find_one", SERVER_STORAGE))?;
    let page = mark_page();
    let unstamped = find_unstamped(db, session, server_id, page.saturating_add(1)).await?;
    if unstamped.len() > page as usize {
        return Ok(None);
    }
    let totals = live_totals(db, session, doc! { "server_id": server_id }).await?;

    recount_window().await;

    stamp_rows(db, session, &unstamped).await?;

    let counter = |field: &str| match &stored {
        Some(stored) => stored_counter(stored, field),
        None => Some(0),
    };
    let (used, reserved, version, extra_bytes) = (
        counter("used"),
        counter("reserved"),
        counter("version"),
        counter("extra_bytes"),
    );
    if (used, reserved) == (Some(totals.used), Some(totals.reserved))
        && version.is_some()
        && extra_bytes.is_some()
    {
        let recounted = if unstamped.is_empty() {
            Recounted::Right
        } else {
            Recounted::Tidied
        };
        return Ok(Some((recounted, totals)));
    }
    // A reservation or a release that wrote the document since the snapshot
    // is a write conflict here, and this is retried. Without a document they
    // write the server
    db.col::<Document>(SERVER_STORAGE)
        .update_one(
            doc! { "_id": server_id },
            doc! { "$set": {
                "used": totals.used,
                "reserved": totals.reserved,
                "version": version.unwrap_or(0).saturating_add(1),
                "extra_bytes": extra_bytes.unwrap_or(0)
            } },
        )
        .upsert(true)
        .session(&mut *session)
        .await
        .map_err(dup_or_db_err("update_one", SERVER_STORAGE))?;
    let recounted = match (&stored, used, reserved, version, extra_bytes) {
        (None, ..) => {
            touch_server(db, session, server_id).await?;
            Recounted::Written(None)
        }
        (Some(_), Some(used), Some(reserved), Some(_), Some(_)) => {
            Recounted::Written(Some((used, reserved)))
        }
        _ => Recounted::Repaired,
    };
    Ok(Some((recounted, totals)))
}

/// What a bulk mark needs of a row
struct LiveRow {
    /// As stored, whatever its type: the mark selects the row by it
    id: Bson,
    /// The pool the row counts in, where it names one
    pool: Option<PoolKey>,
    /// The bytes the row holds in that pool's counters; `None` when its
    /// pool, state or size does not say
    held_bytes: Option<(ProtectedBlobState, i64)>,
}

/// A stored integer
fn bson_integer(value: Option<&Bson>) -> Option<i64> {
    match value {
        Some(Bson::Int64(n)) => Some(*n),
        Some(Bson::Int32(n)) => Some(i64::from(*n)),
        _ => None,
    }
}

/// Read what a bulk mark needs of a stored row, field by field. No row is
/// refused: one whose channel, state or size cannot be read is moved like
/// the others and releases nothing, so a bad row never fails the delete that
/// selects it. A size below zero is no size.
fn live_row(row: &Document) -> LiveRow {
    let pool = stored_pool(row);
    let state = row
        .get("state")
        .and_then(|state| bson::from_bson::<ProtectedBlobState>(state.clone()).ok());
    let size = bson_integer(row.get("size")).filter(|size| *size >= 0);
    LiveRow {
        id: row.get("_id").cloned().unwrap_or(Bson::Null),
        held_bytes: pool.as_ref().and(state).zip(size),
        pool,
    }
}

/// Up to `limit` rows matching `filter`, in no particular order, projected
/// to what a bulk mark needs
async fn find_live_rows(
    db: &MongoDb,
    session: &mut ClientSession,
    filter: Document,
    limit: u32,
) -> Attempt<Vec<LiveRow>> {
    // To Mongo a limit of 0 is no limit
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut cursor = db
        .col::<Document>(BLOBS)
        .find(filter)
        .projection(doc! {
            "channel_id": 1_i32,
            "server_id": 1_i32,
            "pool": 1_i32,
            "state": 1_i32,
            "size": 1_i32
        })
        .limit(i64::from(limit))
        .session(&mut *session)
        .await
        .map_err(db_err("find", BLOBS))?;

    let mut rows = Vec::new();
    while let Some(row) = cursor.next(&mut *session).await {
        rows.push(live_row(&row.map_err(db_err("find", BLOBS))?));
    }
    Ok(rows)
}

/// A row's pool in the log
fn pool_name(pool: Option<&PoolKey>) -> String {
    pool.map_or_else(|| "(not a string)".to_string(), PoolKey::counter_id)
}

/// Mark at most `limit` of the unheld rows matching `filter` whose state is
/// in `from` (a `$in` list of live states, e.g. `live_states()`)
/// `Deleted { reason }` and release their bytes, inside `session`. Returns
/// how many moved: every row it selected, or the attempt is retried.
///
/// A row that does not say what it holds (`live_row`) is moved and logged
/// (`PROTECTED_BLOB_MARKED_UNREAD`), and releases nothing: the counters keep
/// its bytes until the next recount, which no longer counts the row. Its
/// channel's storage document is written all the same, where the row names
/// one, like for every other row.
///
/// Crate-visible so another model can run it inside its own transaction;
/// that caller aborts on any error and maps the final one with
/// `TxnFail::into_error`.
pub(crate) async fn mark_deleted_in_session(
    db: &MongoDb,
    session: &mut ClientSession,
    mut filter: Document,
    from: Bson,
    reason: &ProtectedBlobDeletedReason,
    limit: u32,
) -> Attempt<u64> {
    filter.insert("state", doc! { "$in": from.clone() });
    filter.insert("held", doc! { "$ne": true });
    let rows = find_live_rows(db, session, filter, limit).await?;
    if rows.is_empty() {
        return Ok(0);
    }

    let ids: Vec<Bson> = rows.iter().map(|row| row.id.clone()).collect();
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

    let mut released = releases(rows.iter().filter_map(|row| {
        let (state, size) = row.held_bytes.as_ref()?;
        Some((row.pool.clone()?, state, *size))
    }));
    for row in rows.iter().filter(|row| row.held_bytes.is_none()) {
        log::error!(
            "PROTECTED_BLOB_MARKED_UNREAD id={} channel={}: marked without a release, the \
             recount corrects the counters",
            row.id,
            pool_name(row.pool.as_ref())
        );
        if let Some(pool) = &row.pool {
            released.entry(pool.clone()).or_default();
        }
    }
    for (pool, release) in released {
        adjust_storage(
            db,
            session,
            &pool,
            release.used.saturating_neg(),
            release.reserved.saturating_neg(),
        )
        .await?;
    }
    Ok(rows.len() as u64)
}

/// Mark every live, unheld row matching `filter` `Deleted { reason }`, at
/// most `mark_page()` rows per transaction. Returns how many moved. A
/// conflict retries its own page only; an error leaves the earlier pages
/// committed and the rest for the next call.
///
/// It ends: a committed page moved every row it selected to `Deleted`, which
/// nothing leaves and no page selects, and a page that cannot move its rows
/// is an error once its retries are spent. A short page selected all there
/// was in its snapshot (an empty one included), so it is the last; going on
/// takes a full page of rows reserved while the last one ran. Nothing is
/// skipped: each page selects from the start, with no sort and no resume
/// key. Held rows are read past again by every page and never selected.
async fn mark_deleted_paged(
    db: &MongoDb,
    filter: Document,
    reason: &ProtectedBlobDeletedReason,
) -> Result<u64> {
    let from = live_states()?;
    let page = mark_page();
    let mut total: u64 = 0;
    loop {
        let moved: u64 = run_transaction!(db, |session| async {
            mark_deleted_in_session(
                db,
                &mut session,
                filter.clone(),
                from.clone(),
                reason,
                page,
            )
            .await
        })?;
        total += moved;
        if moved < u64::from(page) {
            return Ok(total);
        }
    }
}

/// What a chunked release needs of a row, read field by field as
/// `live_row` does
struct ChunkedRow {
    /// As stored, whatever its type: the release selects the row by it
    id: Bson,
    pool: Option<PoolKey>,
    uploader_user_id: Option<String>,
    /// `None` when the size is not an integer `>= 0`
    size: Option<i64>,
}

/// Move at most `limit` of the live chunked reservations (`Reserved`,
/// `chunked: true`, unheld) matching `filter` to `Deleted { reason }`
/// inside `session`. Their bytes leave `reserved`, and each uploader's
/// release counter for `day` is charged their sizes (created with
/// `expires_at` as a BSON date). Returns how many moved: every row it
/// selected, or the attempt is retried.
///
/// The final update repeats the whole filter, so the conditions of the
/// compare-and-set (state, `reserved_until`, held) are those the write
/// sees. A row whose channel or size cannot be read moves and releases
/// nothing (`PROTECTED_BLOB_MARKED_UNREAD`, the recount corrects the
/// counters), like `mark_deleted_in_session`; one whose uploader cannot be
/// read is not charged.
async fn release_chunked_in_session(
    db: &MongoDb,
    session: &mut ClientSession,
    mut filter: Document,
    reason: &ProtectedBlobDeletedReason,
    day: i32,
    expires_at: &Timestamp,
    limit: u32,
) -> Attempt<u64> {
    // To Mongo a limit of 0 is no limit
    if limit == 0 {
        return Ok(0);
    }
    filter.insert("state", enum_bson(&ProtectedBlobState::Reserved)?);
    filter.insert("chunked", true);
    filter.insert("held", doc! { "$ne": true });

    let mut cursor = db
        .col::<Document>(BLOBS)
        .find(filter.clone())
        .projection(doc! {
            "channel_id": 1_i32,
            "server_id": 1_i32,
            "pool": 1_i32,
            "uploader_user_id": 1_i32,
            "size": 1_i32
        })
        .limit(i64::from(limit))
        .session(&mut *session)
        .await
        .map_err(db_err("find", BLOBS))?;
    let mut rows = Vec::new();
    while let Some(row) = cursor.next(&mut *session).await {
        let row = row.map_err(db_err("find", BLOBS))?;
        rows.push(ChunkedRow {
            id: row.get("_id").cloned().unwrap_or(Bson::Null),
            pool: stored_pool(&row),
            uploader_user_id: row.get_str("uploader_user_id").ok().map(str::to_string),
            size: bson_integer(row.get("size")).filter(|size| *size >= 0),
        });
    }
    if rows.is_empty() {
        return Ok(0);
    }

    let ids: Vec<Bson> = rows.iter().map(|row| row.id.clone()).collect();
    filter.insert("_id", doc! { "$in": ids });
    let result = db
        .col::<Document>(BLOBS)
        .update_many(
            filter,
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

    let mut released: BTreeMap<PoolKey, i64> = BTreeMap::new();
    for row in &rows {
        match (&row.pool, row.size) {
            (Some(pool), Some(size)) => {
                let entry = released.entry(pool.clone()).or_default();
                *entry = entry.saturating_add(size);
            }
            (pool, _) => {
                log::error!(
                    "PROTECTED_BLOB_MARKED_UNREAD id={} channel={}: marked without a release, \
                     the recount corrects the counters",
                    row.id,
                    pool_name(pool.as_ref())
                );
                if let Some(pool) = pool {
                    released.entry(pool.clone()).or_default();
                }
            }
        }
    }
    for (pool, bytes) in released {
        adjust_storage(db, session, &pool, 0, bytes.saturating_neg()).await?;
    }

    let charges = release_charges(rows.iter().filter_map(|row| {
        Some((
            row.pool.clone()?,
            row.uploader_user_id.as_deref()?,
            row.size?,
        ))
    }));
    for ((channel_id, user_id), bytes) in charges {
        db.col::<Document>(RELEASES)
            .update_one(
                doc! { "_id": ProtectedUploadRelease::key(&channel_id, &user_id, day) },
                doc! {
                    "$inc": { "bytes": bytes },
                    "$setOnInsert": {
                        "channel_id": &channel_id,
                        "user_id": &user_id,
                        "day": day,
                        "expires_at": date_bson(expires_at)
                    }
                },
            )
            .upsert(true)
            .session(&mut *session)
            .await
            .map_err(dup_or_db_err("update_one", RELEASES))?;
    }
    Ok(rows.len() as u64)
}

/// `release_chunked_in_session` over every match of `filter`, at most
/// `mark_page()` rows per transaction, as `mark_deleted_paged` does (and it
/// ends for the same reason: a moved row is `Deleted`, which no page
/// selects). Returns how many moved.
async fn release_chunked_paged(
    db: &MongoDb,
    filter: Document,
    reason: &ProtectedBlobDeletedReason,
    day: i32,
    expires_at: &Timestamp,
) -> Result<u64> {
    let page = mark_page();
    let mut total: u64 = 0;
    loop {
        let moved: u64 = run_transaction!(db, |session| async {
            release_chunked_in_session(
                db,
                &mut session,
                filter.clone(),
                reason,
                day,
                expires_at,
                page,
            )
            .await
        })?;
        total += moved;
        if moved < u64::from(page) {
            return Ok(total);
        }
    }
}

/// The self-aborts a release counter document holds. No document, or one
/// without the field (written by the other releases), holds none. `None`
/// for a stored value that is not an integer `>= 0`: never read as zero,
/// which would make every abort free.
fn stored_self_aborts(counter: Option<&Document>) -> Option<i64> {
    match counter.and_then(|counter| counter.get("self_aborts")) {
        None => Some(0),
        value => bson_integer(value).filter(|count| *count >= 0),
    }
}

/// The uploader's own abort of the chunked reservation `id` inside
/// `session`: the row goes to `Deleted { Aborted }` under the same
/// compare-and-set as `release_chunked_in_session` (`Reserved`, `chunked:
/// true`, unheld), its bytes leave `reserved`, and the uploader's release
/// counter for `day` gets `self_aborts + 1` and what `self_abort_charge`
/// says for the count it read. `false` with nothing written when no such
/// row is there.
///
/// The count is read and written in the one snapshot transaction, and a
/// rival that writes the same counter document (or creates it) makes this
/// attempt fail on a write conflict or a duplicate key and run again, so
/// two aborts never charge on the same count.
///
/// Unlike the other releases it refuses a row or a counter it cannot read
/// (`InternalError`, nothing changed): the idle pass still takes that row.
async fn self_abort_in_session(
    db: &MongoDb,
    session: &mut ClientSession,
    id: &str,
    day: i32,
    expires_at: &Timestamp,
    free_aborts: i64,
) -> Attempt<bool> {
    let filter = doc! {
        "_id": id,
        "state": enum_bson(&ProtectedBlobState::Reserved)?,
        "chunked": true,
        "held": { "$ne": true }
    };
    let row = db
        .col::<Document>(BLOBS)
        .find_one(filter.clone())
        .projection(doc! {
            "channel_id": 1_i32,
            "server_id": 1_i32,
            "pool": 1_i32,
            "uploader_user_id": 1_i32,
            "size": 1_i32
        })
        .session(&mut *session)
        .await
        .map_err(db_err("find_one", BLOBS))?;
    let Some(row) = row else {
        return Ok(false);
    };
    let (Some(pool), Some(user_id), Some(size)) = (
        stored_pool(&row),
        row.get_str("uploader_user_id").ok(),
        bson_integer(row.get("size")).filter(|size| *size >= 0),
    ) else {
        log::error!("PROTECTED_SELF_ABORT_UNREAD id={id}: channel, uploader or size not readable");
        return Err(TxnFail::Refuse(create_error!(InternalError)));
    };

    let result = db
        .col::<Document>(BLOBS)
        .update_one(
            filter,
            doc! {
                "$set": {
                    "state": enum_bson(&ProtectedBlobState::Deleted)?,
                    "deleted_reason": enum_bson(&ProtectedBlobDeletedReason::Aborted)?,
                    "updated_at": timestamp_bson(&Timestamp::now_utc())
                }
            },
        )
        .session(&mut *session)
        .await
        .map_err(db_err("update_one", BLOBS))?;
    if result.modified_count != 1 {
        return Err(TxnFail::Retry {
            operation: "update_one",
            collection: BLOBS,
        });
    }
    adjust_storage(db, session, &pool, 0, size.saturating_neg()).await?;

    let counter_id = pool.counter_id();
    let key = ProtectedUploadRelease::key(&counter_id, user_id, day);
    let counter = db
        .col::<Document>(RELEASES)
        .find_one(doc! { "_id": &key })
        .projection(doc! { "self_aborts": 1_i32 })
        .session(&mut *session)
        .await
        .map_err(db_err("find_one", RELEASES))?;
    let Some(aborts_before) = stored_self_aborts(counter.as_ref()) else {
        log::error!("PROTECTED_SELF_ABORTS_MALFORMED id={key}");
        return Err(TxnFail::Refuse(create_error!(InternalError)));
    };
    let charge = self_abort_charge(aborts_before, free_aborts, size);
    // `bytes` is written even when nothing is charged, so the document
    // always has it
    db.col::<Document>(RELEASES)
        .update_one(
            doc! { "_id": &key },
            doc! {
                "$inc": { "self_aborts": 1_i64, "bytes": charge },
                "$setOnInsert": {
                    "channel_id": counter_id,
                    "user_id": user_id,
                    "day": day,
                    "expires_at": date_bson(expires_at)
                }
            },
        )
        .upsert(true)
        .session(&mut *session)
        .await
        .map_err(dup_or_db_err("update_one", RELEASES))?;
    Ok(true)
}

/// The idle chunked reservations at `now` (`Reserved`, `chunked: true`,
/// unheld, `reserved_until < now`), strictly after `after` in
/// `idle_sort` order. `chunked: true` makes the partial
/// `protected_channel_blobs_chunked_reserved_until` index eligible, and with
/// `state` an equality it gives the sort. Crate-visible for the explain
/// check in the tests (`idle_listing_is_served_by_the_chunked_index`).
pub(crate) fn idle_filter(
    now: &Timestamp,
    after: Option<&(Timestamp, String)>,
) -> Result<Document> {
    let mut filter = doc! {
        "state": enum_bson(&ProtectedBlobState::Reserved)?,
        "chunked": true,
        "held": { "$ne": true }
    };
    let mut until = doc! { "$lt": timestamp_bson(now) };
    if let Some((at, id)) = after {
        let at = timestamp_bson(at);
        // The `$or` already says it; this bounds the index scan
        until.insert("$gte", at.clone());
        filter.insert(
            "$or",
            vec![
                doc! { "reserved_until": { "$gt": at.clone() } },
                doc! { "reserved_until": at, "_id": { "$gt": id } },
            ],
        );
    }
    filter.insert("reserved_until", until);
    Ok(filter)
}

/// The order of the idle listing; `_id` breaks ties
pub(crate) fn idle_sort() -> Document {
    doc! { "reserved_until": 1_i32, "_id": 1_i32 }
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

/// A counter of a stored storage document as the typed read takes it: an
/// integer, or zero where the field is missing. `None` for anything else,
/// which fails every typed read of the document.
fn stored_counter(storage: &Document, field: &str) -> Option<i64> {
    match storage.get(field) {
        None => Some(0),
        value => bson_integer(value),
    }
}

/// What one recount attempt did
enum Recounted {
    /// The counters were right
    Right,
    /// Written from the rows; the counters before, where there was a document
    Written(Option<(i64, i64)>),
    /// The document had a counter that is not an integer and is rewritten
    Repaired,
    /// A server's pool only: the counters were right but rows were given
    /// their pool, or the document of a server that is gone was deleted
    Tidied,
}

/// Report a recount once it is committed. `name` is the channel's id, or
/// `PoolKey::counter_id` of a server
fn report_recount(name: &str, recounted: Recounted, totals: Release) -> ProtectedRecount {
    match recounted {
        Recounted::Right => return ProtectedRecount::Unchanged,
        Recounted::Tidied => {}
        Recounted::Written(before) => log_recount_healed(name, before, totals),
        Recounted::Repaired => log::error!(
            "PROTECTED_STORAGE_DOCUMENT_REPAIRED channel={name}: a counter was not an \
             integer; now: used={} reserved={}",
            totals.used,
            totals.reserved
        ),
    }
    ProtectedRecount::Healed
}

/// One recount attempt: what it did once that is committed, `Ok(None)` when
/// it lost the compare-and-set.
///
/// The document is read as stored, not through the typed struct, so one that
/// does not decode is repaired here instead of failing every recount.
async fn recount_once(db: &MongoDb, channel_id: &str) -> Result<Option<ProtectedRecount>> {
    let mut session = start_transaction(db).await?;
    let outcome: Attempt<(Recounted, Release)> = async {
        let stored = db
            .col::<Document>(STORAGE)
            .find_one(doc! { "_id": channel_id })
            .session(&mut session)
            .await
            .map_err(db_err("find_one", STORAGE))?;
        let totals = live_totals(db, &mut session, own_rows(channel_id)).await?;

        recount_window().await;

        let Some(stored) = stored else {
            if totals == Release::default() {
                return Ok((Recounted::Right, totals));
            }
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
            return Ok((Recounted::Written(None), totals));
        };

        let counters = (
            stored_counter(&stored, "used"),
            stored_counter(&stored, "reserved"),
            stored_counter(&stored, "version"),
            stored_counter(&stored, "extra_bytes"),
        );
        let (filter, update, recounted) = match counters {
            (Some(used), Some(reserved), Some(_), Some(_))
                if used == totals.used && reserved == totals.reserved =>
            {
                return Ok((Recounted::Right, totals));
            }
            (Some(used), Some(reserved), Some(_), Some(_)) => {
                // The version as stored; a missing one matches `null`
                let version = stored.get("version").cloned().unwrap_or(Bson::Null);
                (
                    doc! { "_id": channel_id, "version": version },
                    doc! {
                        "$set": { "used": totals.used, "reserved": totals.reserved },
                        "$inc": { "version": 1_i64 }
                    },
                    Recounted::Written(Some((used, reserved))),
                )
            }
            // No reservation passes a document its typed read refuses, and a
            // mark that wrote it since the snapshot is a write conflict here,
            // so this one write needs no version to compare
            (_, _, version, extra_bytes) => {
                let version: i64 = version.map_or(1, |version| version.saturating_add(1));
                let extra_bytes: i64 = extra_bytes.unwrap_or(0);
                (
                    doc! { "_id": channel_id },
                    doc! { "$set": {
                        "used": totals.used,
                        "reserved": totals.reserved,
                        "version": version,
                        "extra_bytes": extra_bytes
                    } },
                    Recounted::Repaired,
                )
            }
        };
        let result = db
            .col::<Document>(STORAGE)
            .update_one(filter, update)
            .session(&mut session)
            .await
            .map_err(db_err("update_one", STORAGE))?;
        if result.matched_count == 0 {
            return Err(TxnFail::Retry {
                operation: "update_one",
                collection: STORAGE,
            });
        }
        Ok((recounted, totals))
    }
    .await;

    let (recounted, totals) = match outcome {
        Ok(done) => match commit_with_retry(&mut session).await {
            Ok(()) => done,
            Err(error) if is_transient(&error) => return Ok(None),
            Err(error) => {
                return Err(db_err("commit_transaction", STORAGE)(error).into_error())
            }
        },
        Err(fail) => {
            let _ = session.abort_transaction().await;
            return match fail {
                TxnFail::Retry { .. } => Ok(None),
                TxnFail::Mongo { ref error, .. } if is_transient(error) => Ok(None),
                fail => Err(fail.into_error()),
            };
        }
    };

    Ok(Some(report_recount(channel_id, recounted, totals)))
}

/// `find_one` for the reconciler: on the primary and with read concern
/// `majority`, both named here so that neither is left to the connection
/// string. The reconciler destroys files on these answers; a secondary that
/// lags would hide a message that exists, or a legal hold.
async fn find_one_majority<T>(
    db: &MongoDb,
    collection: &'static str,
    filter: Document,
) -> Result<Option<T>>
where
    T: DeserializeOwned + Unpin + Send + Sync,
{
    db.col::<T>(collection)
        .find_one(filter)
        .selection_criteria(SelectionCriteria::ReadPreference(ReadPreference::Primary))
        .read_concern(ReadConcern::majority())
        .await
        .map_err(|_| create_database_error!("find_one", collection))
}

/// The order of the sweep and stale listings. `_id` breaks ties, so it is
/// total and a cursor names one place in it. Crate-visible for the explain
/// test, like `listing_filter`.
pub(crate) fn update_sort() -> Document {
    doc! { "updated_at": 1_i32, "_id": 1_i32 }
}

/// The unheld rows in `state` (one state, or a `$in` of several) last
/// changed before `older_than`, strictly after `after` in `update_sort`
/// order. Served by `{ state, updated_at, _id }`, which also gives the sort.
pub(crate) fn listing_filter(
    state: Bson,
    older_than: Option<&Timestamp>,
    after: Option<&(Timestamp, String)>,
) -> Document {
    let mut filter = doc! { "state": state, "held": { "$ne": true } };
    let mut updated_at = Document::new();
    if let Some(older_than) = older_than {
        updated_at.insert("$lt", timestamp_bson(older_than));
    }
    if let Some((at, id)) = after {
        let at = timestamp_bson(at);
        // The `$or` already says it; this bounds the index scan
        updated_at.insert("$gte", at.clone());
        filter.insert(
            "$or",
            vec![
                doc! { "updated_at": { "$gt": at.clone() } },
                doc! { "updated_at": at, "_id": { "$gt": id } },
            ],
        );
    }
    if !updated_at.is_empty() {
        filter.insert("updated_at", updated_at);
    }
    filter
}

/// The id of a document
#[derive(Deserialize)]
struct IdRow {
    #[serde(rename = "_id")]
    id: String,
}

/// `find` outside a transaction, with the sort in `options`: the first
/// `limit` rows `decode` accepts.
///
/// One server cursor without a limit, read `limit` rows at a time, until
/// the page is full or the cursor ends. A row `decode` refuses is logged by
/// its id, left as it is and read past. How many is not capped: a capped
/// page could end short, or hold no row to go on from, in front of rows that
/// are never reached then. Memory stays at one batch and one page, and each
/// refused row is read once per walk (the next page starts after a good
/// row, so behind the refused ones before it). A driver error fails the call.
async fn find_listing<T>(
    db: &MongoDb,
    collection: &'static str,
    filter: Document,
    mut options: FindOptions,
    limit: i64,
    decode: fn(&Cursor<T>) -> Option<T>,
) -> Result<Vec<T>>
where
    T: DeserializeOwned + Send + Sync,
{
    if limit <= 0 {
        return Ok(Vec::new());
    }
    // The driver refuses a batch size over an i32
    options.batch_size = u32::try_from(limit.min(i64::from(i32::MAX))).ok();
    let mut cursor = db
        .col::<T>(collection)
        .find(filter)
        .with_options(options)
        .await
        .map_err(|_| create_database_error!("find", collection))?;

    let mut rows = Vec::new();
    let mut undecodable: u64 = 0;
    let outcome = loop {
        if rows.len() as i64 >= limit {
            break Ok(());
        }
        match cursor.advance().await {
            Ok(true) => {}
            Ok(false) => break Ok(()),
            Err(_) => break Err(create_database_error!("find", collection)),
        }
        match decode(&cursor) {
            Some(row) => rows.push(row),
            None => {
                undecodable += 1;
                // The id and nothing else of the document
                let id = cursor.current().get_str("_id").unwrap_or("(not a string)");
                log::error!("PROTECTED_ROW_UNDECODABLE collection={collection} id={id}");
            }
        }
    };
    if undecodable > 0 {
        revolt_config::capture_internal_error!(format!(
            "find on {collection}: {undecodable} undecodable rows skipped"
        ));
    }
    outcome.map(|()| rows)
}

/// A listed blob row. `updated_at` must be stored as the Int64 every write
/// stores: a string or a date that decodes sorts elsewhere than its value
/// says, and the cursor taken from it would go back.
fn decode_blob(cursor: &Cursor<ProtectedChannelBlob>) -> Option<ProtectedChannelBlob> {
    cursor.current().get_i64("updated_at").ok()?;
    cursor.deserialize_current().ok()
}

/// A listed idle row: `reserved_until` must be the stored Int64 as well,
/// for the same reason as `updated_at` in `decode_blob`
fn decode_idle(cursor: &Cursor<ProtectedChannelBlob>) -> Option<ProtectedChannelBlob> {
    cursor.current().get_i64("reserved_until").ok()?;
    decode_blob(cursor)
}

/// `find_listing` of blob rows
async fn find_page(
    db: &MongoDb,
    filter: Document,
    options: FindOptions,
    limit: i64,
) -> Result<Vec<ProtectedChannelBlob>> {
    find_listing(db, BLOBS, filter, options, limit, decode_blob).await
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

        let pool = PoolKey::of_blob(blob);
        if let PoolKey::Server(server_id) = &pool {
            loop {
                let reserved: bool = run_transaction!(self, |session| async {
                    reserve_in_server(self, &mut session, blob, allowance, max_share_pct).await
                })?;
                if reserved {
                    return Ok(());
                }
                stamp_server_rows_paged(self, server_id).await?;
            }
        }

        run_transaction!(self, |session| async {
            let storage = read_storage(self, &mut session, STORAGE, &blob.channel_id).await?;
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
                let totals = live_totals(self, &mut session, own_rows(&blob.channel_id)).await?;
                counters.used = totals.used;
                counters.reserved = totals.reserved;
            }
            let live =
                uploader_live_bytes(self, &mut session, &pool, &blob.uploader_user_id).await?;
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

            insert_reserved(self, &mut session, blob).await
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
                &PoolKey::of_blob(&row),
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

    async fn mark_protected_blobs_deleted_for_messages(
        &self,
        message_ids: &[String],
        reason: ProtectedBlobDeletedReason,
    ) -> Result<u64> {
        if message_ids.is_empty() {
            return Ok(0);
        }
        mark_deleted_paged(
            self,
            doc! { "message_id": { "$in": message_ids } },
            &reason,
        )
        .await
    }

    async fn mark_protected_blobs_deleted_for_channel(
        &self,
        channel_id: &str,
        reason: ProtectedBlobDeletedReason,
    ) -> Result<u64> {
        mark_deleted_paged(self, doc! { "channel_id": channel_id }, &reason).await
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
                1,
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
        after: Option<(Timestamp, String)>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        let state = enum_bson(&ProtectedBlobState::Deleted)?;
        let filter = listing_filter(state, None, after.as_ref());
        let options = FindOptions::builder().sort(update_sort()).build();
        find_page(self, filter, options, limit).await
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
        after: Option<(Timestamp, String)>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        let states = states_bson(&[ProtectedBlobState::Reserved, ProtectedBlobState::Uploaded])?;
        let mut filter = listing_filter(
            Bson::Document(doc! { "$in": states }),
            Some(&older_than),
            after.as_ref(),
        );
        // A live chunked upload is never stale by age: only its
        // `reserved_until` says it is idle (the idle listing)
        filter.insert(
            "$nor",
            vec![doc! {
                "state": enum_bson(&ProtectedBlobState::Reserved)?,
                "chunked": true
            }],
        );
        let options = FindOptions::builder().sort(update_sort()).build();
        find_page(self, filter, options, limit).await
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
        // The index is named because the find has no limit: another plan
        // would sort every attached row for each page
        let options = FindOptions::builder()
            .sort(doc! { "_id": 1_i32 })
            .hint(Hint::Keys(doc! { "_id": 1_i32 }))
            .build();
        find_page(self, filter, options, limit).await
    }

    async fn recount_protected_storage(&self, channel_id: &str) -> Result<ProtectedRecount> {
        for attempt_no in 1..=RECOUNT_ATTEMPTS {
            if let Some(recounted) = recount_once(self, channel_id).await? {
                return Ok(recounted);
            }
            if attempt_no < RECOUNT_ATTEMPTS {
                retry_backoff(attempt_no).await;
            }
        }
        log::warn!("PROTECTED_STORAGE_RECOUNT_GAVE_UP channel={channel_id}");
        Ok(ProtectedRecount::GaveUp)
    }

    async fn fetch_protected_storage_channels_page(
        &self,
        after_id: Option<String>,
        limit: i64,
    ) -> Result<Vec<String>> {
        let filter = match after_id {
            Some(after_id) => doc! { "_id": { "$gt": after_id } },
            None => doc! {},
        };
        let options = FindOptions::builder()
            .sort(doc! { "_id": 1_i32 })
            .projection(doc! { "_id": 1_i32 })
            .build();
        let rows = find_listing::<IdRow>(self, STORAGE, filter, options, limit, |cursor| {
            cursor.deserialize_current().ok()
        })
        .await?;
        Ok(rows.into_iter().map(|row| row.id).collect())
    }

    async fn fetch_protected_storage(&self, channel_id: &str) -> Result<ProtectedChannelStorage> {
        Ok(self
            .col::<ProtectedChannelStorage>(STORAGE)
            .find_one(doc! { "_id": channel_id })
            .await
            .map_err(|_| create_database_error!("find_one", STORAGE))?
            .unwrap_or_else(|| ProtectedChannelStorage::empty(channel_id)))
    }

    async fn fetch_protected_storage_by_uploader(
        &self,
        channel_id: &str,
        limit: i64,
    ) -> Result<(Vec<(String, i64)>, u64)> {
        storage_by_uploader(self, &PoolKey::Channel(channel_id.to_string()), limit).await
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
            EGRESS,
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
            EGRESS,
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

    async fn protected_channel_egress_fits_for_user(
        &self,
        channel_id: &str,
        user_id: &str,
        day: i32,
        bytes: i64,
        user_budget: i64,
        channel_budget: i64,
    ) -> Result<bool> {
        check_egress(day, bytes)?;
        if !egress_fits(user_budget, bytes) || !egress_fits(channel_budget, bytes) {
            return Ok(false);
        }

        // The user's counter first, as the add does
        let user = egress_bytes(self, EGRESS, user_egress_id(channel_id, user_id, day)).await?;
        if !egress_fits_after(user, bytes, user_budget) {
            return Ok(false);
        }
        let channel = egress_bytes(
            self,
            EGRESS,
            Bson::String(ProtectedChannelEgress::key(channel_id, day)),
        )
        .await?;
        Ok(egress_fits_after(channel, bytes, channel_budget))
    }

    async fn fetch_protected_blob_majority(
        &self,
        channel_id: &str,
        id: &str,
    ) -> Result<ProtectedChannelBlob> {
        find_one_majority(self, BLOBS, doc! { "_id": id, "channel_id": channel_id })
            .await?
            .ok_or_else(|| create_error!(NotFound))
    }

    async fn fetch_message_majority(&self, id: &str) -> Result<Message> {
        find_one_majority(self, MESSAGES, doc! { "_id": id })
            .await?
            .ok_or_else(|| create_error!(NotFound))
    }

    async fn fetch_channel_majority(&self, id: &str) -> Result<Channel> {
        find_one_majority(self, CHANNELS, doc! { "_id": id })
            .await?
            .ok_or_else(|| create_error!(NotFound))
    }

    async fn fetch_channel_entitlement_majority(
        &self,
        channel_id: &str,
    ) -> Result<Option<ChannelEntitlement>> {
        find_one_majority(self, ENTITLEMENTS, doc! { "channel_id": channel_id }).await
    }

    async fn fetch_server_legal_hold_majority(
        &self,
        server_id: &str,
    ) -> Result<Option<ServerLegalHold>> {
        find_one_majority(self, LEGAL_HOLDS, doc! { "_id": server_id }).await
    }

    /// One filtered update, atomic on the one document. It moves no bytes,
    /// so it needs no transaction: an idle mark that read the row first
    /// fails its write with a write conflict and is retried (then refused by
    /// the new `reserved_until`), and one that wrote first makes this
    /// filter miss.
    async fn extend_protected_blob_reservation(
        &self,
        id: &str,
        now: Timestamp,
        until: Timestamp,
    ) -> Result<bool> {
        if !extends_past_now(&now, &until) {
            return Ok(false);
        }
        let result = self
            .col::<Document>(BLOBS)
            .update_one(
                doc! {
                    "_id": id,
                    "state": enum_bson(&ProtectedBlobState::Reserved)?,
                    "chunked": true,
                    "held": { "$ne": true },
                    "reserved_until": { "$gte": timestamp_bson(&now) }
                },
                doc! { "$set": { "reserved_until": timestamp_bson(&until) } },
            )
            .await
            .map_err(|_| create_database_error!("update_one", BLOBS))?;
        Ok(result.matched_count == 1)
    }

    async fn mark_idle_protected_reservation(
        &self,
        id: &str,
        now: Timestamp,
        day: i32,
    ) -> Result<bool> {
        let expires_at = release_expires_at(day)?;
        let reason = ProtectedBlobDeletedReason::Orphan;
        let filter = doc! {
            "_id": id,
            "reserved_until": { "$lt": timestamp_bson(&now) }
        };

        let moved: u64 = run_transaction!(self, |session| async {
            release_chunked_in_session(
                self,
                &mut session,
                filter.clone(),
                &reason,
                day,
                &expires_at,
                1,
            )
            .await
        })?;
        Ok(moved == 1)
    }

    async fn release_chunked_protected_reservation(
        &self,
        id: &str,
        reason: ProtectedBlobDeletedReason,
        day: i32,
    ) -> Result<bool> {
        let expires_at = release_expires_at(day)?;
        let moved: u64 = run_transaction!(self, |session| async {
            release_chunked_in_session(
                self,
                &mut session,
                doc! { "_id": id },
                &reason,
                day,
                &expires_at,
                1,
            )
            .await
        })?;
        Ok(moved == 1)
    }

    async fn self_abort_chunked_protected_reservation(
        &self,
        id: &str,
        day: i32,
        free_aborts: i64,
    ) -> Result<bool> {
        let expires_at = release_expires_at(day)?;
        let aborted: bool = run_transaction!(self, |session| async {
            self_abort_in_session(self, &mut session, id, day, &expires_at, free_aborts).await
        })?;
        Ok(aborted)
    }

    async fn release_chunked_protected_reservations_for_channel(
        &self,
        channel_id: &str,
        day: i32,
    ) -> Result<u64> {
        let pool = PoolKey::Channel(channel_id.to_string());
        self.release_chunked_protected_reservations_for_pool(&pool, day)
            .await
    }

    async fn fetch_idle_chunked_reservations(
        &self,
        now: Timestamp,
        after: Option<(Timestamp, String)>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        let filter = idle_filter(&now, after.as_ref())?;
        let options = FindOptions::builder().sort(idle_sort()).build();
        find_listing(self, BLOBS, filter, options, limit, decode_idle).await
    }

    async fn fetch_chunked_reservations_page(
        &self,
        after_id: Option<String>,
        limit: i64,
    ) -> Result<Vec<ProtectedChannelBlob>> {
        let mut filter = doc! {
            "state": enum_bson(&ProtectedBlobState::Reserved)?,
            "chunked": true,
            "held": { "$ne": true }
        };
        if let Some(after_id) = after_id {
            filter.insert("_id", doc! { "$gt": after_id });
        }
        let options = FindOptions::builder().sort(doc! { "_id": 1_i32 }).build();
        find_page(self, filter, options, limit).await
    }

    async fn fetch_protected_upload_released_bytes(
        &self,
        channel_id: &str,
        user_id: &str,
        day: i32,
    ) -> Result<i64> {
        release_expires_at(day)?;
        // A plain document: the stored `expires_at` is a BSON date, which
        // the typed struct does not decode
        let row = self
            .col::<Document>(RELEASES)
            .find_one(doc! { "_id": ProtectedUploadRelease::key(channel_id, user_id, day) })
            .projection(doc! { "bytes": 1_i32 })
            .await
            .map_err(|_| create_database_error!("find_one", RELEASES))?;
        Ok(row.map_or(0, |row| bson_i64(row.get("bytes"))))
    }

    async fn fetch_protected_upload_self_aborts(
        &self,
        channel_id: &str,
        user_id: &str,
        day: i32,
    ) -> Result<i64> {
        release_expires_at(day)?;
        let key = ProtectedUploadRelease::key(channel_id, user_id, day);
        let row = self
            .col::<Document>(RELEASES)
            .find_one(doc! { "_id": &key })
            .projection(doc! { "self_aborts": 1_i32 })
            .await
            .map_err(|_| create_database_error!("find_one", RELEASES))?;
        stored_self_aborts(row.as_ref()).ok_or_else(|| {
            log::error!("PROTECTED_SELF_ABORTS_MALFORMED id={key}");
            create_error!(InternalError)
        })
    }

    async fn fetch_protected_pool_storage(
        &self,
        pool: &PoolKey,
    ) -> Result<ProtectedChannelStorage> {
        match pool {
            PoolKey::Channel(channel_id) => self.fetch_protected_storage(channel_id).await,
            PoolKey::Server(server_id) => Ok(self
                .col::<ProtectedChannelStorage>(SERVER_STORAGE)
                .find_one(doc! { "_id": server_id })
                .await
                .map_err(|_| create_database_error!("find_one", SERVER_STORAGE))?
                .unwrap_or_else(|| ProtectedChannelStorage::empty(server_id))),
        }
    }

    async fn fetch_protected_pool_uploader_bytes(
        &self,
        pool: &PoolKey,
        user_id: &str,
    ) -> Result<i64> {
        let mut cursor = self
            .col::<Document>(BLOBS)
            .aggregate(uploader_live_pipeline(pool, user_id)?)
            .await
            .map_err(|_| create_database_error!("aggregate", BLOBS))?;
        if !cursor
            .advance()
            .await
            .map_err(|_| create_database_error!("aggregate", BLOBS))?
        {
            return Ok(0);
        }
        let row = cursor
            .deserialize_current()
            .map_err(|_| create_database_error!("aggregate", BLOBS))?;
        Ok(bson_i64(row.get("total")))
    }

    async fn fetch_protected_pool_storage_by_uploader(
        &self,
        pool: &PoolKey,
        limit: i64,
    ) -> Result<(Vec<(String, i64)>, u64)> {
        storage_by_uploader(self, pool, limit).await
    }

    async fn recount_protected_pool(&self, pool: &PoolKey) -> Result<ProtectedRecount> {
        let server_id = match pool {
            PoolKey::Channel(channel_id) => {
                return self.recount_protected_storage(channel_id).await
            }
            PoolKey::Server(server_id) => server_id,
        };
        loop {
            let done: Option<(Recounted, Release)> = run_transaction!(self, |session| async {
                recount_server(self, &mut session, server_id).await
            })?;
            if let Some((recounted, totals)) = done {
                return Ok(report_recount(&pool.counter_id(), recounted, totals));
            }
            stamp_server_rows_paged(self, server_id).await?;
        }
    }

    async fn add_protected_pool_egress(
        &self,
        pool: &PoolKey,
        day: i32,
        bytes: i64,
        budget: i64,
        expires_at: Timestamp,
    ) -> Result<bool> {
        let server_id = match pool {
            PoolKey::Channel(channel_id) => {
                return self
                    .add_protected_channel_egress(channel_id, day, bytes, budget, expires_at)
                    .await
            }
            PoolKey::Server(server_id) => server_id,
        };
        check_egress(day, bytes)?;
        add_egress(
            self,
            SERVER_EGRESS,
            Bson::String(ProtectedChannelEgress::key(server_id, day)),
            doc! {
                "server_id": server_id,
                "day": day,
                "expires_at": date_bson(&expires_at)
            },
            bytes,
            budget,
        )
        .await
    }

    async fn add_protected_pool_egress_for_user(
        &self,
        pool: &PoolKey,
        user_id: &str,
        day: i32,
        bytes: i64,
        user_budget: i64,
        pool_budget: i64,
        expires_at: Timestamp,
    ) -> Result<bool> {
        let server_id = match pool {
            PoolKey::Channel(channel_id) => {
                return self
                    .add_protected_channel_egress_for_user(
                        channel_id,
                        user_id,
                        day,
                        bytes,
                        user_budget,
                        pool_budget,
                        expires_at,
                    )
                    .await
            }
            PoolKey::Server(server_id) => server_id,
        };
        check_egress(day, bytes)?;
        if !egress_fits(user_budget, bytes) || !egress_fits(pool_budget, bytes) {
            return Ok(false);
        }

        // As for a channel: the user's counter first, and a refusal for the
        // pool keeps the user's charge
        let charged = add_egress(
            self,
            SERVER_EGRESS,
            user_server_egress_id(server_id, user_id, day),
            doc! {
                "server_id": server_id,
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
        self.add_protected_pool_egress(pool, day, bytes, pool_budget, expires_at)
            .await
    }

    async fn protected_pool_egress_fits_for_user(
        &self,
        pool: &PoolKey,
        user_id: &str,
        day: i32,
        bytes: i64,
        user_budget: i64,
        pool_budget: i64,
    ) -> Result<bool> {
        let server_id = match pool {
            PoolKey::Channel(channel_id) => {
                return self
                    .protected_channel_egress_fits_for_user(
                        channel_id,
                        user_id,
                        day,
                        bytes,
                        user_budget,
                        pool_budget,
                    )
                    .await
            }
            PoolKey::Server(server_id) => server_id,
        };
        check_egress(day, bytes)?;
        if !egress_fits(user_budget, bytes) || !egress_fits(pool_budget, bytes) {
            return Ok(false);
        }

        let id = user_server_egress_id(server_id, user_id, day);
        let user = egress_bytes(self, SERVER_EGRESS, id).await?;
        if !egress_fits_after(user, bytes, user_budget) {
            return Ok(false);
        }
        let id = Bson::String(ProtectedChannelEgress::key(server_id, day));
        let total = egress_bytes(self, SERVER_EGRESS, id).await?;
        Ok(egress_fits_after(total, bytes, pool_budget))
    }

    async fn release_chunked_protected_reservations_for_pool(
        &self,
        pool: &PoolKey,
        day: i32,
    ) -> Result<u64> {
        let expires_at = release_expires_at(day)?;
        release_chunked_paged(
            self,
            pool_rows(pool),
            &ProtectedBlobDeletedReason::Aborted,
            day,
            &expires_at,
        )
        .await
    }

    async fn fetch_protected_pool_released_bytes(
        &self,
        pool: &PoolKey,
        user_id: &str,
        day: i32,
    ) -> Result<i64> {
        self.fetch_protected_upload_released_bytes(&pool.counter_id(), user_id, day)
            .await
    }

    async fn fetch_protected_pool_self_aborts(
        &self,
        pool: &PoolKey,
        user_id: &str,
        day: i32,
    ) -> Result<i64> {
        self.fetch_protected_upload_self_aborts(&pool.counter_id(), user_id, day)
            .await
    }
}
