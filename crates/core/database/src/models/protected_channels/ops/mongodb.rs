//! MongoDB driver for protected-channel data.
//!
//! Every multi-document write is ONE multi-document transaction (design
//! 2.5 (c)): read concern `snapshot`, write concern `majority`, retried as a
//! whole on `TransientTransactionError` (which covers write conflicts with a
//! concurrent seat PUT or Text commit on the same group document) for as
//! long as `TRANSACTION_RETRY_BUDGET` allows (the first attempt always gets
//! one retry, however long it took), the commit step retried on
//! `UnknownTransactionCommitResult` at most `MAX_COMMIT_ATTEMPTS` times;
//! after that the existing database error is returned. The deployment runs
//! a replica set (`rs0`), which transactions require.
//!
//! Why a time budget and not a fixed attempt count (R#17, W2): a writer
//! that loses a conflict can only see the winner's result once the winner
//! COMMITS, and under load a winning transaction was measured taking 0.3 to
//! 2.3 s from its first write to its commit. Five attempts (about 0.3 s of
//! backoff) ran out while the winner was still open, so a race that had a
//! definite answer (`InvalidOperation`, a lost version) surfaced as a
//! `DatabaseError` instead.
//!
//! Seat claims are never check-then-act across transactions: the cap count
//! and the claims happen in one transaction that also writes the channel's
//! `channel_seat_lists` document (version compare-and-set), so two racing
//! claims always write a common document and one of them is retried, and
//! then sees the other's result.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::result::Result as StdResult;
use std::time::{Duration, SystemTime};

use bson::{Bson, Document, RawDocumentBuf};
use futures::TryStreamExt;
use iso8601_timestamp::Timestamp;
use mongodb::error::{TRANSIENT_TRANSACTION_ERROR, UNKNOWN_TRANSACTION_COMMIT_RESULT};
use mongodb::options::{ReadConcern, WriteConcern};
use mongodb::ClientSession;
use revolt_result::Result;
use serde::de::DeserializeOwned;
use ulid::Ulid;

use crate::{
    channel_seats_used, check_channel_protectable, check_channel_wipeable,
    check_protect_genesis_history, check_text_first_generation, check_text_successor,
    is_genesis_reprotect, mirrored_entitlement, plan_new_protected_channel, plan_seat_list_write,
    prepare_text_group, report_signer_lost, seat_list_channel_server, seat_release_terms,
    slot_releases, submitted_history_boundary, Channel, ChannelEntitlement, ChannelSeat,
    E2EEIdentity, HistoryWipe, MlsGroup, MlsGroupCreateOutcome, MlsJoinIntent,
    MlsPendingDeviceRemoval, MlsSignerLost, MlsSignerLostCause, MongoDb, NewProtectedChannel,
    ProtServerLaunch, ProtectedChannelRows, ProtectedHistory, RatelimitEvent, RatelimitEventType,
    SeatList, SeatListBody, SeatListCaller, SeatListSnapshot, SeatListSubmission,
    SeatListWriteDecision, SeatListWriteInput, SeatListWriteKind, SeatListWriteOutcome,
    SeatListWritePlan, SeatReleaseCause, ServerChannelLimits, ServerProtection, SlotRelease,
    TextGroupCreator, UnreadableRow, MAX_CHANNEL_SLOT_CAP,
};

use super::reference::{
    is_derived_text_group_id, limited_at, log_call_squat_evicted, returned_signer_clears,
};
use super::{AbstractProtectedChannels, SeatListFlags};

pub(in crate::models) const COL_CHANNELS: &str = "channels";
pub(in crate::models) const COL_SERVERS: &str = "servers";
pub(in crate::models) const COL_PROTECTIONS: &str = "server_protections";
pub(in crate::models) const COL_SERVER_MEMBERS: &str = "server_members";
pub(in crate::models) const COL_ENTITLEMENTS: &str = "channel_entitlements";
pub(in crate::models) const COL_SEATS: &str = "channel_seats";
pub(in crate::models) const COL_SEAT_LISTS: &str = "channel_seat_lists";
pub(in crate::models) const COL_GROUPS: &str = "mls_groups";
pub(in crate::models) const COL_COMMITS: &str = "mls_commits";
pub(in crate::models) const COL_HISTORY_LINKS: &str = "mls_history_links";
pub(in crate::models) const COL_JOIN_INTENTS: &str = "mls_join_intents";
const COL_HISTORY_WIPE_LEASES: &str = "history_wipe_leases";
pub(in crate::models) const COL_MESSAGES: &str = "messages";
const COL_E2EE_QUEUE: &str = "e2ee_queue";
/// Owned by the E2EE models (`e2ee/ops/mongodb.rs`); the collection name is
/// SINGULAR. Read here (a recovery create's registered devices); the
/// sign-in clear also bumps `txn_serial` on the returning device's row, and
/// changes no identity field.
const COL_E2EE_IDENTITY: &str = "e2ee_identity";
/// Owned by the stored limits (`ratelimit_events/ops/mongodb.rs`); only read
/// here
const COL_RATELIMIT_EVENTS: &str = "ratelimit_events";

// `txn_serial` is a serialization counter written by `MongoDb::touch`. It
// exists only so a transaction that merely READS a document can still write
// it: two Mongo transactions conflict only when both write a common document,
// so a read-only dependency would allow write skew. Never read; typed
// replacements of the row drop it, which is harmless.

/// Serialized `MlsGroupKind::Text` (design 2.5)
pub(in crate::models) const KIND_TEXT: &str = "Text";

/// Serialized `MlsGroupKind::Call` (design 2.5)
const KIND_CALL: &str = "Call";

/// The row at `group_id` a Text create may evict (M9): a Call group,
/// `kind: "Call"` or no `kind` at all (written before the field existed).
/// Any other row there (a Text group, an unknown kind) is never matched.
fn call_squat_filter(group_id: &str) -> Document {
    doc! {
        "_id": group_id,
        "$or": [{ "kind": KIND_CALL }, { "kind": { "$exists": false } }]
    }
}

/// `call_squat_filter` on a row already read
fn is_call_row(row: &Document) -> bool {
    match row.get("kind") {
        None => true,
        Some(Bson::String(kind)) => kind == KIND_CALL,
        Some(_) => false,
    }
}

/// How long one call keeps retrying its transaction on transient errors
/// (see the module docs). Any retry after the first starts only while this
/// has not run out.
const TRANSACTION_RETRY_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

/// Backstop on whole-transaction attempts inside the budget, so a stalled
/// clock can never loop forever (the budget is the bound that applies)
const MAX_TRANSACTION_ATTEMPTS: u32 = 100;

/// Commit retries on `UnknownTransactionCommitResult` within one attempt
const MAX_COMMIT_ATTEMPTS: u32 = 5;

/// Backoff before the second attempt; doubled per attempt up to the cap
const RETRY_BACKOFF_BASE_MS: u64 = 20;

/// Longest single backoff, so a loser polls for the winner's commit at
/// least this often
const RETRY_BACKOFF_CAP_MS: u64 = 320;

/// Why one transaction attempt stopped
pub(in crate::models) enum TxnFail {
    /// A driver error. Retried when it carries `TransientTransactionError`.
    Mongo {
        error: mongodb::error::Error,
        operation: &'static str,
        collection: &'static str,
    },
    /// A conflict this code detected itself (a compare-and-set matched
    /// nothing, a duplicate key): retry the whole transaction, which then
    /// reads the winner's result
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

pub(in crate::models) type Attempt<T> = std::result::Result<T, TxnFail>;

pub(in crate::models) fn db_err(
    operation: &'static str,
    collection: &'static str,
) -> impl FnOnce(mongodb::error::Error) -> TxnFail {
    move |error| TxnFail::Mongo {
        error,
        operation,
        collection,
    }
}

/// A duplicate-key write error (code 11000) is a lost race on a unique
/// index; inside a transaction it is retried as a conflict
pub(in crate::models) fn dup_or_db_err(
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

pub(in crate::models) fn is_transient(error: &mongodb::error::Error) -> bool {
    error.contains_label(TRANSIENT_TRANSACTION_ERROR)
}

/// Typed writes serialize `Timestamp` as Int64 unix milliseconds; every
/// hand-built document must use the same encoding (see `mls/ops/mongodb.rs`)
pub(in crate::models) fn timestamp_bson(at: &Timestamp) -> Bson {
    Bson::Int64(
        at.duration_since(Timestamp::UNIX_EPOCH)
            .whole_milliseconds() as i64,
    )
}

/// The timestamp a projected field holds, `None` when it is not one
fn timestamp_of(value: &Bson) -> Option<Timestamp> {
    let millis = value.as_i64()?;
    Timestamp::UNIX_EPOCH.checked_add(iso8601_timestamp::Duration::milliseconds(millis))
}

/// A hand-built `pending_device_removals` entry
fn pending_device_bson(pending: &MlsPendingDeviceRemoval) -> Document {
    doc! {
        "user_id": &pending.user_id,
        "device_id": &pending.device_id,
        "created_at": timestamp_bson(&pending.created_at)
    }
}

/// A serde enum (`SeatReleaseCause`, `MlsSignerLostCause`) as its stored
/// snake_case string
pub(in crate::models) fn enum_bson<T: serde::Serialize>(value: &T) -> Attempt<Bson> {
    bson::to_bson(value).map_err(|_| TxnFail::Refuse(create_error!(InternalError)))
}

/// A hand-built `signer_lost`
fn signer_lost_bson(lost: &MlsSignerLost) -> Attempt<Document> {
    Ok(doc! {
        "user_id": &lost.user_id,
        "device_id": &lost.device_id,
        "cause": enum_bson(&lost.cause)?,
        "at": timestamp_bson(&lost.at)
    })
}

/// A hand-built `HistoryWipe` (2.1 "S4": internally tagged by `state`)
fn history_wipe_bson(wipe: &HistoryWipe) -> Attempt<Document> {
    Ok(match wipe {
        HistoryWipe::None => doc! { "state": "none" },
        HistoryWipe::Requested { at, by } => doc! {
            "state": "requested",
            "at": timestamp_bson(at),
            "by": by
        },
        HistoryWipe::Done { at, count } => doc! {
            "state": "done",
            "at": timestamp_bson(at),
            "count": i64::try_from(*count)
                .map_err(|_| TxnFail::Refuse(create_error!(InternalError)))?
        },
    })
}

/// A hand-built `protected_history` (2.1 "S4")
fn protected_history_bson(history: &ProtectedHistory) -> Attempt<Document> {
    Ok(doc! {
        "boundary": &history.boundary,
        "wipe": history_wipe_bson(&history.wipe)?
    })
}

/// Whether a projected row carries a non-null `field`
fn has_value(row: &Document, field: &str) -> bool {
    !matches!(row.get(field), None | Some(Bson::Null))
}

/// The `signer_lost` values a transaction set, reported once it commits
type LostSigners = Vec<(String, MlsSignerLost)>;

/// Back off before retrying a whole transaction. A write conflict fails
/// fast while the winning transaction is still open, so an immediate retry
/// would re-read the same snapshot and conflict again; spacing the attempts
/// out lets the winner commit first. Exponential (20, 40, 80, 160, then
/// 320 ms every time) with the upper half jittered, so a herd of losers
/// does not retry in lockstep.
pub(in crate::models) async fn retry_backoff(attempt_no: u32) {
    let ceiling =
        (RETRY_BACKOFF_BASE_MS << attempt_no.saturating_sub(1).min(4)).min(RETRY_BACKOFF_CAP_MS);
    let wait = {
        use rand::Rng;
        rand::thread_rng().gen_range(ceiling / 2..=ceiling)
    };
    tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
}

/// Whether a failed attempt may be retried. The first attempt always gets
/// one retry, however long it took: a lost race is answered by re-reading
/// once. Later retries only inside the time budget and the attempt backstop.
pub(in crate::models) fn may_retry(attempt_no: u32, started: std::time::Instant) -> bool {
    attempt_no == 1
        || (attempt_no < MAX_TRANSACTION_ATTEMPTS && started.elapsed() < TRANSACTION_RETRY_BUDGET)
}

pub(in crate::models) async fn commit_with_retry(
    session: &mut ClientSession,
) -> mongodb::error::Result<()> {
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

pub(in crate::models) async fn find_all<T>(
    collection: &mongodb::Collection<T>,
    filter: Document,
    session: &mut ClientSession,
    name: &'static str,
) -> Attempt<Vec<T>>
where
    T: DeserializeOwned + Send + Sync + Unpin,
{
    let mut cursor = collection
        .find(filter)
        .session(&mut *session)
        .await
        .map_err(db_err("find", name))?;

    let mut rows = Vec::new();
    while let Some(row) = cursor.next(&mut *session).await {
        rows.push(row.map_err(db_err("find", name))?);
    }
    Ok(rows)
}

/// Run `$attempt` (an expression using the session ident) as one
/// transaction, with the retry rules in the module docs
macro_rules! run_transaction {
    ($self:ident, |$session:ident| $attempt:expr) => {{
        let started = std::time::Instant::now();
        let mut attempt_no: u32 = 0;
        loop {
            attempt_no += 1;

            let mut $session = match $self.start_session().await {
                Ok(session) => session,
                Err(_) => break Err(create_database_error!("start_session", COL_SEAT_LISTS)),
            };
            if $session
                .start_transaction()
                .read_concern(ReadConcern::snapshot())
                .write_concern(WriteConcern::majority())
                .await
                .is_err()
            {
                break Err(create_database_error!("start_transaction", COL_SEAT_LISTS));
            }

            let outcome: Attempt<_> = $attempt.await;
            match outcome {
                Ok(value) => match commit_with_retry(&mut $session).await {
                    Ok(()) => break Ok(value),
                    Err(error) if is_transient(&error) && may_retry(attempt_no, started) => {
                        retry_backoff(attempt_no).await;
                        continue;
                    }
                    Err(_) => {
                        break Err(create_database_error!("commit_transaction", COL_SEAT_LISTS))
                    }
                },
                Err(fail) => {
                    // The server may already have aborted it; nothing to do
                    // if this fails too
                    let _ = $session.abort_transaction().await;
                    match fail {
                        TxnFail::Refuse(error) => break Err(error),
                        TxnFail::Retry {
                            operation,
                            collection,
                        } => {
                            if may_retry(attempt_no, started) {
                                retry_backoff(attempt_no).await;
                                continue;
                            }
                            break Err(create_database_error!(operation, collection));
                        }
                        TxnFail::Mongo {
                            error,
                            operation,
                            collection,
                        } => {
                            if is_transient(&error) && may_retry(attempt_no, started) {
                                retry_backoff(attempt_no).await;
                                continue;
                            }
                            break Err(create_database_error!(operation, collection));
                        }
                    }
                }
            }
        }
    }};
}

pub(in crate::models) use run_transaction;

impl MongoDb {
    /// A real write (`$inc` of `txn_serial`) to a document this
    /// transaction read, filtered on the values it read. Any concurrent
    /// transaction that writes the same document then write-conflicts with
    /// this one, and `matched_count == 0` (the document moved on) retries.
    async fn touch(
        &self,
        session: &mut ClientSession,
        collection: &'static str,
        filter: Document,
    ) -> Attempt<()> {
        let result = self
            .col::<Document>(collection)
            .update_one(filter, doc! { "$inc": { "txn_serial": 1_i64 } })
            .session(&mut *session)
            .await
            .map_err(db_err("update_one", collection))?;
        if result.matched_count == 0 {
            return Err(TxnFail::Retry {
                operation: "update_one",
                collection,
            });
        }
        Ok(())
    }

    /// Liveness: write the `mls_groups` documents this transaction will
    /// update as its FIRST operation (`$inc` of `txn_serial`). The first
    /// operation also fixes the transaction's snapshot, so from then on this
    /// transaction holds the documents' write intent and a racing Text commit
    /// takes the write conflict and retries. Written LAST instead, every
    /// commit that lands in between conflicts THIS transaction, and a busy
    /// channel starves it. Matching nothing is fine (no such group).
    async fn claim_groups_first(
        &self,
        session: &mut ClientSession,
        filter: Document,
    ) -> Attempt<()> {
        self.col::<Document>(COL_GROUPS)
            .update_many(filter, doc! { "$inc": { "txn_serial": 1_i64 } })
            .session(&mut *session)
            .await
            .map_err(db_err("update_many", COL_GROUPS))?;
        Ok(())
    }

    /// Decision 13 (W2): protect claims the server document, filtered on
    /// the list's signer being its owner. Matching nothing refuses
    /// (`NotOwner`: the server is gone or the owner changed). A transfer
    /// that commits after this transaction's snapshot write-conflicts it
    /// (the retry then matches nothing); one that arrives after the claim
    /// waits for this commit.
    async fn claim_server_owner(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        owner_id: &str,
    ) -> Attempt<()> {
        let result = self
            .col::<Document>(COL_SERVERS)
            .update_one(
                doc! { "_id": server_id, "owner": owner_id },
                doc! { "$inc": { "txn_serial": 1_i64 } },
            )
            .session(&mut *session)
            .await
            .map_err(db_err("update_one", COL_SERVERS))?;
        if result.matched_count == 0 {
            return Err(TxnFail::Refuse(create_error!(NotOwner)));
        }
        Ok(())
    }

    /// Decision 13 (W2): claim the membership of every user this write
    /// newly seats (sorted by user id; `claimed` is sorted), filtered like
    /// `fetch_member` (not pending deletion). Matching nothing refuses that
    /// user (`FailedValidation`): a kick that committed first removed it.
    async fn claim_members(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        users: &[String],
    ) -> Attempt<()> {
        for user_id in users {
            let result = self
                .col::<Document>(COL_SERVER_MEMBERS)
                .update_one(
                    doc! {
                        "_id.server": server_id,
                        "_id.user": user_id,
                        "pending_deletion_at": { "$exists": false }
                    },
                    doc! { "$inc": { "txn_serial": 1_i64 } },
                )
                .session(&mut *session)
                .await
                .map_err(db_err("update_one", COL_SERVER_MEMBERS))?;
            if result.matched_count == 0 {
                return Err(TxnFail::Refuse(create_error!(FailedValidation {
                    error: "seated user is not a member of the server".to_string()
                })));
            }
        }
        Ok(())
    }

    async fn find_channel(
        &self,
        session: &mut ClientSession,
        channel_id: &str,
    ) -> Attempt<Option<Channel>> {
        self.col::<Channel>(COL_CHANNELS)
            .find_one(doc! { "_id": channel_id })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_CHANNELS))
    }

    /// N3 (#128, decision 4 (W2)): the stored success of a byte-identical
    /// protect retry, or `None` to run the protect. Reads only, so the retry
    /// writes nothing (no claim, not even a `txn_serial`). The owner is
    /// re-read so a retry is never answered once the signer no longer owns
    /// the server; that request then falls through and is refused.
    async fn genesis_reprotect_attempt(
        &self,
        session: &mut ClientSession,
        channel_id: &str,
        submission: &SeatListSubmission,
    ) -> Attempt<Option<SeatListWriteOutcome>> {
        let Some(stored) = self.find_stored_seat_list(session, channel_id).await? else {
            return Ok(None);
        };
        if !is_genesis_reprotect(submission, &stored) {
            return Ok(None);
        }

        let channel = self.find_channel(session, channel_id).await?;
        let Some(server_id) = channel.as_ref().and_then(seat_list_channel_server) else {
            return Ok(None);
        };
        let owned: Option<Document> = self
            .col::<Document>(COL_SERVERS)
            .find_one(doc! { "_id": server_id, "owner": &stored.signer_user_id })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_SERVERS))?;
        if owned.is_none() {
            return Ok(None);
        }

        Ok(Some(SeatListWriteDecision::Unchanged(stored).outcome()))
    }

    async fn find_open_text_group(
        &self,
        session: &mut ClientSession,
        channel_id: &str,
    ) -> Attempt<Option<MlsGroup>> {
        self.col::<MlsGroup>(COL_GROUPS)
            .find_one(doc! {
                "channel_id": channel_id,
                "open": true,
                "kind": KIND_TEXT
            })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_GROUPS))
    }

    async fn find_entitlement(
        &self,
        session: &mut ClientSession,
        channel_id: &str,
    ) -> Attempt<Option<ChannelEntitlement>> {
        self.col::<ChannelEntitlement>(COL_ENTITLEMENTS)
            .find_one(doc! { "channel_id": channel_id })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_ENTITLEMENTS))
    }

    async fn find_stored_seat_list(
        &self,
        session: &mut ClientSession,
        channel_id: &str,
    ) -> Attempt<Option<SeatList>> {
        self.col::<SeatList>(COL_SEAT_LISTS)
            .find_one(doc! { "_id": channel_id })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_SEAT_LISTS))
    }

    /// Write a planned seat-list change: the list row (insert at genesis,
    /// version compare-and-set otherwise), the changed seat rows, and the
    /// open Text group's AD hash and new pending removals (field-level, never
    /// a `replace_one` of the group)
    async fn apply_decision(
        &self,
        session: &mut ClientSession,
        decision: &SeatListWriteDecision,
        stored_version: Option<i64>,
        text_group: Option<&MlsGroup>,
    ) -> Attempt<()> {
        let SeatListWriteDecision::Apply(plan) = decision else {
            return Ok(());
        };

        match stored_version {
            None => {
                self.col::<SeatList>(COL_SEAT_LISTS)
                    .insert_one(&plan.row)
                    .session(&mut *session)
                    .await
                    .map_err(dup_or_db_err("insert_one", COL_SEAT_LISTS))?;
            }
            Some(version) => {
                let result = self
                    .col::<SeatList>(COL_SEAT_LISTS)
                    .replace_one(doc! { "_id": &plan.row.id, "version": version }, &plan.row)
                    .session(&mut *session)
                    .await
                    .map_err(db_err("replace_one", COL_SEAT_LISTS))?;
                if result.matched_count == 0 {
                    return Err(TxnFail::Retry {
                        operation: "replace_one",
                        collection: COL_SEAT_LISTS,
                    });
                }
            }
        }

        for seat in &plan.seat_rows {
            self.col::<ChannelSeat>(COL_SEATS)
                .replace_one(doc! { "_id": &seat.id }, seat)
                .upsert(true)
                .session(&mut *session)
                .await
                .map_err(dup_or_db_err("replace_one", COL_SEATS))?;
        }

        if let Some(group) = text_group {
            let mut update = doc! {
                "$set": { "seat_list_ad_sha256": &plan.seat_list_ad_sha256 }
            };
            if !plan.pending_added.is_empty() {
                let entries: Vec<Document> = plan
                    .pending_added
                    .iter()
                    .map(|pending| {
                        doc! {
                            "user_id": &pending.user_id,
                            "created_at": timestamp_bson(&pending.created_at)
                        }
                    })
                    .collect();
                update.insert("$push", doc! { "pending_removals": { "$each": entries } });
            }
            // 2.5 "Clearing" and the step-7 resolution: the claimed group's
            // whole new list (an empty list is unset, as typed writes omit
            // it) and `signer_lost`
            let mut unset = Document::new();
            match &plan.pending_device_removals {
                Some(pending) if pending.is_empty() => {
                    unset.insert("pending_device_removals", "");
                }
                Some(pending) => {
                    let entries: Vec<Document> = pending.iter().map(pending_device_bson).collect();
                    update
                        .get_document_mut("$set")
                        .map_err(|_| TxnFail::Refuse(create_error!(InternalError)))?
                        .insert("pending_device_removals", entries);
                }
                None => {}
            }
            if plan.clear_signer_lost {
                unset.insert("signer_lost", "");
            }
            if !unset.is_empty() {
                update.insert("$unset", unset);
            }

            let result = self
                .col::<Document>(COL_GROUPS)
                .update_one(
                    doc! { "_id": &group.id, "open": true, "kind": KIND_TEXT },
                    update,
                )
                .session(&mut *session)
                .await
                .map_err(db_err("update_one", COL_GROUPS))?;
            if result.matched_count == 0 {
                return Err(TxnFail::Retry {
                    operation: "update_one",
                    collection: COL_GROUPS,
                });
            }
        }

        Ok(())
    }

    /// Whether the server exists and is a Protected server. A stored
    /// `protected_mode` that is not a boolean counts as one.
    async fn is_protected_server(
        &self,
        session: &mut ClientSession,
        server_id: &str,
    ) -> Attempt<bool> {
        let server: Option<Document> = self
            .col::<Document>(COL_SERVERS)
            .find_one(doc! { "_id": server_id })
            .projection(doc! { "protected_mode": 1 })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_SERVERS))?;
        Ok(server.is_some_and(|server| {
            !matches!(
                server.get("protected_mode"),
                None | Some(Bson::Null) | Some(Bson::Boolean(false))
            )
        }))
    }

    async fn upsert_entitlement_attempt(
        &self,
        session: &mut ClientSession,
        entitlement: &ChannelEntitlement,
        now: Timestamp,
    ) -> Attempt<ChannelEntitlement> {
        let existing = self
            .find_entitlement(session, &entitlement.channel_id)
            .await?;

        // Nothing is granted to, or changed in, one channel of a Protected
        // server
        let mut server_ids = BTreeSet::from([entitlement.server_id.as_str()]);
        let mut refused = entitlement.server_scope;
        if let Some(existing) = &existing {
            server_ids.insert(existing.server_id.as_str());
            refused |= existing.server_scope;
        }
        for server_id in server_ids {
            refused |= self.is_protected_server(session, server_id).await?;
        }
        if refused {
            return Err(TxnFail::Refuse(create_error!(InvalidOperation)));
        }

        let seats: Vec<ChannelSeat> = find_all(
            &self.col(COL_SEATS),
            doc! { "channel_id": &entitlement.channel_id },
            session,
            COL_SEATS,
        )
        .await?;

        if channel_seats_used(&seats, now) > entitlement.slot_cap as usize {
            return Err(TxnFail::Refuse(create_error!(SeatCapReached {
                max: entitlement.slot_cap as usize
            })));
        }

        match existing {
            Some(existing) => {
                if existing.source != crate::ChannelEntitlementSource::AdminGrant {
                    return Err(TxnFail::Refuse(create_error!(InvalidOperation)));
                }
                let stored = ChannelEntitlement {
                    slot_cap: entitlement.slot_cap,
                    device_cap: entitlement.device_cap,
                    granted_by: entitlement.granted_by.clone(),
                    ..existing
                };
                self.col::<ChannelEntitlement>(COL_ENTITLEMENTS)
                    .replace_one(doc! { "_id": &stored.id }, &stored)
                    .session(&mut *session)
                    .await
                    .map_err(db_err("replace_one", COL_ENTITLEMENTS))?;
                Ok(stored)
            }
            None => {
                self.col::<ChannelEntitlement>(COL_ENTITLEMENTS)
                    .insert_one(entitlement)
                    .session(&mut *session)
                    .await
                    .map_err(dup_or_db_err("insert_one", COL_ENTITLEMENTS))?;
                Ok(entitlement.clone())
            }
        }
    }

    /// `delete_unused_admin_grants`: the granter's `AdminGrant` rows of the
    /// server, each deleted unless its channel is protected. An unprotected
    /// channel is written (`touch`) before its row goes, so a protect that
    /// commits after this transaction's snapshot write-conflicts it and the
    /// retry sees the channel protected. The delete is filtered on the
    /// granter and the source too, so a grant rewritten in between (another
    /// account's upsert also write-conflicts here) is not deleted.
    async fn delete_unused_admin_grants_attempt(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        granted_by: &str,
    ) -> Attempt<Vec<String>> {
        let rows: Vec<ChannelEntitlement> = find_all(
            &self.col(COL_ENTITLEMENTS),
            doc! {
                "server_id": server_id,
                "granted_by": granted_by,
                "source": "AdminGrant",
                "server_scope": { "$ne": true }
            },
            session,
            COL_ENTITLEMENTS,
        )
        .await?;

        let mut channel_ids = BTreeSet::new();
        for row in rows {
            match self.find_channel(session, &row.channel_id).await? {
                Some(channel) if channel.is_protected() => continue,
                Some(_) => {
                    self.touch(session, COL_CHANNELS, doc! { "_id": &row.channel_id })
                        .await?
                }
                None => {}
            }
            let deleted = self
                .col::<Document>(COL_ENTITLEMENTS)
                .delete_one(doc! {
                    "_id": &row.id,
                    "granted_by": granted_by,
                    "source": "AdminGrant",
                    "server_scope": { "$ne": true }
                })
                .session(&mut *session)
                .await
                .map_err(db_err("delete_one", COL_ENTITLEMENTS))?;
            if deleted.deleted_count == 1 {
                channel_ids.insert(row.channel_id);
            }
        }
        Ok(channel_ids.into_iter().collect())
    }

    /// Every row of `collection` that `filter` finds, each with its string
    /// `key` and its id (empty if that is no string). A row that can't be
    /// decoded is `Err` and logged by its key; a failed read, and a row
    /// without that key, fail it all.
    pub(in crate::models) async fn find_told_apart<T: DeserializeOwned>(
        &self,
        collection: &'static str,
        key: &str,
        filter: Document,
    ) -> Result<Vec<(String, String, StdResult<T, UnreadableRow>)>> {
        let failed = |error: mongodb::error::Error| {
            revolt_config::capture_internal_error!(error);
            create_database_error!("find", collection)
        };
        let mut cursor = self
            .col::<RawDocumentBuf>(collection)
            .find(filter)
            .await
            .map_err(failed)?;

        let mut rows = Vec::new();
        while let Some(row) = cursor.try_next().await.map_err(failed)? {
            let found = row
                .get_str(key)
                .map_err(|_| create_database_error!("decode", collection))?
                .to_string();
            let id = row.get_str("_id").unwrap_or_default().to_string();
            // As the driver decodes a typed row
            let row = bson::from_slice::<T>(row.as_bytes()).map_err(|_| {
                log::error!("a row can't be decoded: collection={collection} {key}={found}");
                UnreadableRow
            });
            rows.push((found, id, row));
        }
        Ok(rows)
    }

    async fn snapshot_attempt(
        &self,
        session: &mut ClientSession,
        channel_id: &str,
    ) -> Attempt<SeatListSnapshot> {
        let list = self.find_stored_seat_list(session, channel_id).await?;
        let text_group = self.find_open_text_group(session, channel_id).await?;
        Ok(SeatListSnapshot { list, text_group })
    }

    async fn seat_list_write_attempt(
        &self,
        session: &mut ClientSession,
        kind: SeatListWriteKind,
        channel_id: &str,
        submission: &SeatListSubmission,
        allow_claims: bool,
        flags: SeatListFlags,
        wipe_history: Option<bool>,
        now: Timestamp,
        removal_reason: Option<&str>,
        caller: Option<&SeatListCaller>,
    ) -> Attempt<SeatListWriteOutcome> {
        // N3 is decided before anything is written (claim order below)
        if kind == SeatListWriteKind::Protect {
            if let Some(outcome) = self
                .genesis_reprotect_attempt(session, channel_id, submission)
                .await?
            {
                return Ok(outcome);
            }
        }

        // FIRST write: the open Text group whose hash and pending removals
        // this write updates (see `claim_groups_first`). Claim order
        // (decision 13 (W2)): groups -> servers -> server_members -> seats.
        // In a Protected server: groups -> servers -> server_protections ->
        // channel_entitlements -> server_members -> seats -> server_slots.
        self.claim_groups_first(
            session,
            doc! { "channel_id": channel_id, "open": true, "kind": KIND_TEXT },
        )
        .await?;

        // The server whose members are claimed: the channel's on protect
        // (where the entitlement must agree), the entitlement's on a PUT
        let mut protect_server: Option<String> = None;
        if kind == SeatListWriteKind::Protect {
            let channel = self.find_channel(session, channel_id).await?;
            check_channel_protectable(
                channel.as_ref(),
                submitted_history_boundary(submission).as_deref(),
            )?;
            let server_id = channel
                .as_ref()
                .and_then(seat_list_channel_server)
                .ok_or_else(|| TxnFail::Refuse(create_error!(InvalidOperation)))?
                .to_string();

            // Decision 13 (W2): the list's signer owns the server, held to
            // this transaction's commit
            let body = SeatListBody::parse(&submission.body)?;
            self.claim_server_owner(session, &server_id, &body.signer_user_id)
                .await?;

            // S4 (4.3 "S4"): the genesis's history rules, before the message
            // probe, so a refused genesis never answers `ProtectHistoryMoved`
            check_protect_genesis_history(&body, flags.history_setting, wipe_history, now)?;

            // Decision 13 (W2): a channel with threads is refused. A thread
            // created after this read holds its parent (`txn_serial`,
            // filtered on not protected), which write-conflicts the flag
            // write below, so the retry reads the thread.
            let thread: Option<Document> = self
                .col::<Document>(COL_CHANNELS)
                .find_one(doc! { "channel_type": "Thread", "parent_channel": channel_id })
                .session(&mut *session)
                .await
                .map_err(db_err("find_one", COL_CHANNELS))?;
            if thread.is_some() {
                return Err(TxnFail::Refuse(create_error!(InvalidOperation)));
            }

            // The message probe (7.2 "S4"). With an empty boundary no
            // message at all (S1; `last_message_id` is written
            // asynchronously, so it can lag a stored message: ask the
            // messages collection itself). With a boundary B no message
            // newer than B, else `ProtectHistoryMoved`; the transaction
            // aborts, so nothing is written. A plaintext send racing this
            // transaction holds the channel document
            // (`hold_channel_unprotected`, after its insert), which
            // write-conflicts the flag write below, so the retry reads its
            // row; a send whose hold comes after this commit deletes itself
            // (R15 "S4").
            let boundary = body
                .v2
                .as_ref()
                .and_then(|lines| lines.history_boundary.as_deref());
            let mut probe = doc! { "channel": channel_id };
            if let Some(boundary) = boundary {
                probe.insert("_id", doc! { "$gt": boundary });
            }
            let message: Option<Document> = self
                .col::<Document>(COL_MESSAGES)
                .find_one(probe)
                .session(&mut *session)
                .await
                .map_err(db_err("find_one", COL_MESSAGES))?;
            if message.is_some() {
                return Err(TxnFail::Refuse(match boundary {
                    None => create_error!(InvalidOperation),
                    Some(_) => create_error!(ProtectHistoryMoved),
                }));
            }

            // Test-only (compiled out of every build but `cargo test`): the
            // send-race test's sender writes here, after the probe read
            #[cfg(test)]
            super::super::tests::run_protect_probe_hook(channel_id).await;

            protect_server = Some(server_id);
        }

        let entitlement = self.find_entitlement(session, channel_id).await?;

        // The slots of the channel's server, while it takes new people. The
        // read is a projection and a server without a readable grant takes
        // none, so a list that only removes people lands whatever it holds
        let slot_cap = match &entitlement {
            Some(entitlement) if entitlement.server_scope && kind == SeatListWriteKind::Put => {
                self.active_slot_cap(session, &entitlement.server_id)
                    .await?
            }
            _ => None,
        };
        if let Some(server_id) = &protect_server {
            if !entitlement.as_ref().is_some_and(|entitlement| {
                entitlement.is_active() && entitlement.server_id == *server_id
            }) {
                return Err(TxnFail::Refuse(create_error!(InvalidOperation)));
            }
        }

        let stored = self.find_stored_seat_list(session, channel_id).await?;
        let seats: Vec<ChannelSeat> = find_all(
            &self.col(COL_SEATS),
            doc! { "channel_id": channel_id },
            session,
            COL_SEATS,
        )
        .await?;
        let text_group = self.find_open_text_group(session, channel_id).await?;
        let text_group_users = self.text_group_user_ids(session, channel_id).await?;

        // Test-only (compiled out of every build but `cargo test`): the
        // stored-row race test changes the list row here, once this attempt
        // has read it and before the attempt decides and writes
        #[cfg(test)]
        super::super::tests::run_seat_list_read_hook(channel_id).await;

        let decision = plan_seat_list_write(&SeatListWriteInput {
            kind,
            channel_id,
            submission,
            stored: stored.as_ref(),
            entitlement: entitlement.as_ref(),
            seats: &seats,
            text_group: text_group.as_ref(),
            allow_claims,
            server_slots: slot_cap.is_some(),
            formats_v2: flags.formats_v2,
            history_setting: flags.history_setting,
            wipe_history,
            text_group_users: &text_group_users,
            removal_reason,
            recovery_signer_rule: flags.recovery_signer_rule,
            // Decided on `stored` and `text_group`, both read inside this
            // transaction; the directory facts are the route's
            caller,
            now,
        })?;

        // S4 (4.3 "S4"): the wipe write reads its channel in this
        // transaction before any write, and requests the wipe only over
        // `HistoryWipe::None`
        let mut request_wipe = false;
        if let (SeatListWriteKind::Wipe, SeatListWriteDecision::Apply(plan)) = (kind, &decision) {
            let history = plan
                .protected_history
                .as_ref()
                .ok_or_else(|| TxnFail::Refuse(create_error!(InternalError)))?;
            let channel = self.find_channel(session, channel_id).await?;
            request_wipe = check_channel_wipeable(channel.as_ref(), &history.boundary)?;
        }

        // Decision 13 (W2): every newly claimed or reactivated user is a
        // member of the server at commit. Claims need an active
        // entitlement (the planner refused otherwise), whose server it is.
        if let SeatListWriteDecision::Apply(plan) = &decision {
            if !plan.claimed.is_empty() {
                let server_id = protect_server
                    .as_deref()
                    .or(entitlement
                        .as_ref()
                        .map(|entitlement| entitlement.server_id.as_str()))
                    .ok_or_else(|| TxnFail::Refuse(create_error!(InvalidOperation)))?;
                // In a Protected server its grant and the channel's row
                // come before the members. The write of the grant is what
                // two claims for the last slot meet on
                if let Some(entitlement) = entitlement.as_ref().filter(|row| row.server_scope) {
                    if slot_cap.is_some() {
                        self.claim_active_grant(session, server_id).await?;
                    }
                    self.touch(
                        session,
                        COL_ENTITLEMENTS,
                        doc! { "_id": &entitlement.id, "slot_cap": entitlement.slot_cap as i64 },
                    )
                    .await?;
                }
                self.claim_members(session, server_id, &plan.claimed)
                    .await?;
            }
        }

        // The cap check above read the entitlement; claiming seats writes
        // it too, so an admin grant that lowers `slot_cap` (which reads the
        // seats and writes the entitlement) conflicts instead of skewing
        if let (SeatListWriteDecision::Apply(plan), Some(entitlement)) = (&decision, &entitlement) {
            if !plan.claimed.is_empty() && !entitlement.server_scope {
                self.touch(
                    session,
                    COL_ENTITLEMENTS,
                    doc! { "_id": &entitlement.id, "slot_cap": entitlement.slot_cap as i64 },
                )
                .await?;
            }
        }

        self.apply_decision(
            session,
            &decision,
            stored.as_ref().map(|stored| stored.version),
            text_group.as_ref(),
        )
        .await?;

        if let (SeatListWriteDecision::Apply(plan), Some(entitlement)) = (&decision, &entitlement) {
            if entitlement.server_scope {
                self.write_slots(session, &entitlement.server_id, plan, slot_cap, now)
                    .await?;
            }
        }

        if kind == SeatListWriteKind::Protect {
            // No `last_message_id` filter (7.2 "S4"): the in-transaction
            // probe above is the authority; with the filter a busy channel's
            // protect would retry until the budget ran out
            let mut set = doc! { "protected": true };
            if let SeatListWriteDecision::Apply(plan) = &decision {
                if let Some(history) = &plan.protected_history {
                    set.insert("protected_history", protected_history_bson(history)?);
                }
            }
            let result = self
                .col::<Document>(COL_CHANNELS)
                .update_one(
                    doc! {
                        "_id": channel_id,
                        "channel_type": "TextChannel",
                        "protected": { "$ne": true }
                    },
                    doc! { "$set": set },
                )
                .session(&mut *session)
                .await
                .map_err(db_err("update_one", COL_CHANNELS))?;
            if result.matched_count == 0 {
                return Err(TxnFail::Retry {
                    operation: "update_one",
                    collection: COL_CHANNELS,
                });
            }
        }

        // S4: the wipe request, field-level, filtered on what was read
        if let (true, SeatListWriteDecision::Apply(plan)) = (request_wipe, &decision) {
            let history = plan
                .protected_history
                .as_ref()
                .ok_or_else(|| TxnFail::Refuse(create_error!(InternalError)))?;
            let result = self
                .col::<Document>(COL_CHANNELS)
                .update_one(
                    doc! {
                        "_id": channel_id,
                        "channel_type": "TextChannel",
                        "protected": true,
                        "protected_history.boundary": &history.boundary,
                        "protected_history.wipe.state": "none"
                    },
                    doc! { "$set": { "protected_history.wipe": history_wipe_bson(&history.wipe)? } },
                )
                .session(&mut *session)
                .await
                .map_err(db_err("update_one", COL_CHANNELS))?;
            if result.matched_count == 0 {
                return Err(TxnFail::Retry {
                    operation: "update_one",
                    collection: COL_CHANNELS,
                });
            }
        }

        Ok(decision.outcome())
    }

    /// `create_protected_channel`: the server, its grant, the reservation,
    /// the channel's rows, the channel itself (already protected) and its
    /// first list with every seat and slot, in one transaction
    async fn create_protected_channel_attempt(
        &self,
        session: &mut ClientSession,
        new: &NewProtectedChannel,
        submission: &SeatListSubmission,
        flags: SeatListFlags,
        limits: ServerChannelLimits,
        now: Timestamp,
    ) -> Attempt<SeatListWriteOutcome> {
        let channel_id = new.channel.id();

        // The byte-identical retry of a create that landed, before anything
        // that create made false (the reservation, the channel limit)
        if let Some(stored) = self.find_channel(session, channel_id).await? {
            if seat_list_channel_server(&stored) == Some(new.server_id.as_str()) {
                if let Some(outcome) = self
                    .genesis_reprotect_attempt(session, channel_id, submission)
                    .await?
                {
                    return Ok(outcome);
                }
            }
            return Err(TxnFail::Refuse(create_error!(InvalidOperation)));
        }

        // Every create in a server writes its row, so the counts below are
        // exact at commit
        let before = self
            .col::<Document>(COL_SERVERS)
            .find_one_and_update(
                doc! { "_id": &new.server_id, "owner": &new.owner_id, "protected_mode": true },
                doc! { "$push": { "channels": channel_id }, "$inc": { "txn_serial": 1_i64 } },
            )
            .projection(doc! { "channels": 1 })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one_and_update", COL_SERVERS))?;
        let Some(before) = before else {
            return Err(self
                .refuse_server(session, &new.server_id, &new.owner_id)
                .await?);
        };
        let total = before.get_array("channels").map_or(0, Vec::len);
        let text = self
            .col::<Document>(COL_CHANNELS)
            .count_documents(doc! {
                "server": &new.server_id,
                "channel_type": "TextChannel",
                "no_text": { "$ne": true }
            })
            .session(&mut *session)
            .await
            .map_err(db_err("count_documents", COL_CHANNELS))?;
        limits.check(text as usize, total)?;

        self.claim_active_grant(session, &new.server_id).await?;
        let protection: ServerProtection = self
            .col::<ServerProtection>(COL_PROTECTIONS)
            .find_one(doc! { "_id": &new.server_id })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_PROTECTIONS))?
            .ok_or_else(|| TxnFail::Refuse(create_error!(InvalidOperation)))?;

        self.take_reservation(session, channel_id, &new.server_id, &new.owner_id, now)
            .await?;

        let entitlement = mirrored_entitlement(&protection, channel_id, now)?;
        self.col::<ChannelEntitlement>(COL_ENTITLEMENTS)
            .insert_one(&entitlement)
            .session(&mut *session)
            .await
            .map_err(dup_or_db_err("insert_one", COL_ENTITLEMENTS))?;
        self.col::<Channel>(COL_CHANNELS)
            .insert_one(&new.channel)
            .session(&mut *session)
            .await
            .map_err(dup_or_db_err("insert_one", COL_CHANNELS))?;

        let decision = plan_seat_list_write(&SeatListWriteInput {
            kind: SeatListWriteKind::Protect,
            channel_id,
            submission,
            stored: None,
            entitlement: Some(&entitlement),
            seats: &[],
            text_group: None,
            allow_claims: true,
            server_slots: true,
            formats_v2: flags.formats_v2,
            history_setting: flags.history_setting,
            wipe_history: None,
            text_group_users: &BTreeSet::new(),
            removal_reason: None,
            recovery_signer_rule: flags.recovery_signer_rule,
            // A genesis has no stored list to follow from
            caller: None,
            now,
        })?;
        let SeatListWriteDecision::Apply(plan) = &decision else {
            return Err(TxnFail::Refuse(create_error!(InternalError)));
        };
        self.claim_members(session, &new.server_id, &plan.claimed)
            .await?;
        self.apply_decision(session, &decision, None, None).await?;
        self.write_slots(
            session,
            &new.server_id,
            plan,
            Some(entitlement.slot_cap),
            now,
        )
        .await?;

        Ok(decision.outcome())
    }

    /// What a list write does to its server's slots: the seats it claims,
    /// then the ones it releases
    async fn write_slots(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        plan: &SeatListWritePlan,
        slot_cap: Option<u32>,
        now: Timestamp,
    ) -> Attempt<()> {
        if !plan.claimed.is_empty() {
            self.claim_slots(
                session,
                server_id,
                &plan.row.id,
                &plan.claimed,
                slot_cap.filter(|_| !plan.signer_returns),
                now,
            )
            .await?;
        }
        let releases = slot_releases(plan.seat_rows.iter().filter(|seat| !seat.is_active()));
        self.release_slots(session, server_id, &releases).await
    }

    /// M9: delete the Call squat at a Text create's id with its Call-plane
    /// dependents keyed by that id (the `sweep_mls_groups` cascade: commits,
    /// join intents, the group), inside the create's transaction, and the
    /// E2EE envelopes queued for that id (A6, W2 audit): left queued, they
    /// would reach the Text group's members as that group's commits and
    /// Welcomes. KeyPackages are keyed by device, never by group, so none
    /// go.
    async fn evict_call_squat(&self, session: &mut ClientSession, group_id: &str) -> Attempt<()> {
        let result = self
            .col::<Document>(COL_GROUPS)
            .delete_one(call_squat_filter(group_id))
            .session(&mut *session)
            .await
            .map_err(db_err("delete_one", COL_GROUPS))?;
        if result.deleted_count == 0 {
            return Err(TxnFail::Retry {
                operation: "delete_one",
                collection: COL_GROUPS,
            });
        }
        self.col::<Document>(COL_COMMITS)
            .delete_many(doc! { "group_id": group_id })
            .session(&mut *session)
            .await
            .map_err(db_err("delete_many", COL_COMMITS))?;
        self.col::<Document>(COL_JOIN_INTENTS)
            .delete_many(doc! { "group_id": group_id })
            .session(&mut *session)
            .await
            .map_err(db_err("delete_many", COL_JOIN_INTENTS))?;
        self.col::<Document>(COL_E2EE_QUEUE)
            .delete_many(doc! { "group_id": group_id })
            .session(&mut *session)
            .await
            .map_err(db_err("delete_many", COL_E2EE_QUEUE))?;
        Ok(())
    }

    /// The create's outcome, and the channel and creator of the Call squat
    /// it evicted (M9), logged once the transaction commits
    async fn create_text_group_attempt(
        &self,
        session: &mut ClientSession,
        group: &MlsGroup,
        supersedes: Option<&str>,
        creator: &TextGroupCreator,
    ) -> Attempt<(MlsGroupCreateOutcome, Option<(String, String)>)> {
        // FIRST operation: the superseded group this create closes, and a
        // Call squat at this create's id that it would evict (M9), so a
        // squatter's Call commits wait for this transaction instead of
        // write-conflicting it on every attempt. A first create with no
        // squat writes no existing group: its insert and the seat-list touch
        // below cannot collide with a Text commit.
        let evictable = is_derived_text_group_id(group);
        let mut claims = Vec::new();
        if let Some(superseded_id) = supersedes {
            claims.push(doc! { "_id": superseded_id, "open": true, "kind": KIND_TEXT });
        }
        if evictable {
            claims.push(call_squat_filter(&group.id));
        }
        if !claims.is_empty() {
            self.claim_groups_first(session, doc! { "$or": claims })
                .await?;
        }

        let list = self
            .find_stored_seat_list(session, &group.channel_id)
            .await?
            .ok_or_else(|| {
                TxnFail::Refuse(create_error!(FailedValidation {
                    error: "channel has no seat list".to_string()
                }))
            })?;
        let open = self
            .find_open_text_group(session, &group.channel_id)
            .await?;

        // The superseded group as this transaction reads it: a recovery
        // create is decided on its mark, and a successor carries that mark
        // over (#213)
        let mut superseded_group = None;
        match supersedes {
            Some(superseded_id) => {
                let superseded: MlsGroup = self
                    .col::<MlsGroup>(COL_GROUPS)
                    .find_one(doc! { "_id": superseded_id })
                    .session(&mut *session)
                    .await
                    .map_err(db_err("find_one", COL_GROUPS))?
                    .ok_or_else(|| TxnFail::Refuse(create_error!(NotFound)))?;
                check_text_successor(&superseded, group)?;
                superseded_group = Some(superseded);
                if let Some(open) = open.filter(|open| open.id != superseded_id) {
                    return Ok((
                        MlsGroupCreateOutcome::Conflict {
                            open_group_id: open.id,
                            channel_id: open.channel_id,
                        },
                        None,
                    ));
                }
            }
            None => {
                check_text_first_generation(group)?;
                if let Some(open) = open {
                    return Ok((
                        MlsGroupCreateOutcome::Conflict {
                            open_group_id: open.id,
                            channel_id: open.channel_id,
                        },
                        None,
                    ));
                }
            }
        }

        // The route's device list is older than this transaction: a signer
        // that registered again since is no longer lost. A plain read is
        // enough here: a device that registers after this snapshot is
        // treated as one that registers right after the create.
        let creator = if creator.reads_registered_devices() {
            let identities: Vec<E2EEIdentity> = find_all(
                &self.col(COL_E2EE_IDENTITY),
                doc! { "user_id": &group.created_by.user_id },
                session,
                COL_E2EE_IDENTITY,
            )
            .await?;
            creator.with_registered_devices(
                identities
                    .into_iter()
                    .map(|identity| (identity.device_id, identity.ed25519_key))
                    .collect(),
            )
        } else {
            creator.clone()
        };
        let mut prepared = prepare_text_group(group, &list, &creator, superseded_group.as_ref())?;
        prepared.signer_lost = superseded_group.and_then(|superseded| superseded.signer_lost);

        // The group binds this list's AD hash, so the create must serialize
        // with every seat-list write (2.5 (c)): write the list row, filtered
        // on the version read. A racing PUT then conflicts with this
        // transaction and one side retries against the other's result.
        self.touch(
            session,
            COL_SEAT_LISTS,
            doc! { "_id": &list.id, "version": list.version },
        )
        .await?;

        // Test-only (compiled out of every build but `cargo test`): the M9
        // claim test's squatter writes its Call row here, once this
        // attempt's snapshot is fixed and before the eviction deletes it
        #[cfg(test)]
        super::super::tests::run_text_create_hook(&group.id).await;

        let taken: Option<Document> = self
            .col::<Document>(COL_GROUPS)
            .find_one(doc! { "_id": &prepared.id })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_GROUPS))?;
        // A row already at the id: a Call squat at a derived id is evicted
        // (M9, see `is_derived_text_group_id`); any other row is refused as
        // before
        let evicted = match taken {
            None => None,
            Some(row) if evictable && is_call_row(&row) => {
                let call_channel_id = row.get_str("channel_id").unwrap_or("?").to_string();
                let call_creator = row
                    .get_document("created_by")
                    .ok()
                    .and_then(|creator| creator.get_str("user_id").ok())
                    .unwrap_or("?")
                    .to_string();
                self.evict_call_squat(session, &prepared.id).await?;
                Some((call_channel_id, call_creator))
            }
            Some(_) => return Err(TxnFail::Refuse(create_error!(InvalidOperation))),
        };

        if let Some(superseded_id) = supersedes {
            // Matches nothing when a racing successor already closed it;
            // the insert below then conflicts on the open-group index
            self.col::<Document>(COL_GROUPS)
                .update_one(
                    doc! { "_id": superseded_id, "open": true, "kind": KIND_TEXT },
                    doc! {
                        "$set": {
                            "open": false,
                            "closed_at": timestamp_bson(&group.created_at),
                            "superseded_by": &group.id
                        }
                    },
                )
                .session(&mut *session)
                .await
                .map_err(db_err("update_one", COL_GROUPS))?;
        }

        // The (channel_id, kind) partial unique index on open groups (rev
        // 73) arbitrates racing creators; a duplicate retries and the retry
        // reads the winner as `Conflict`
        self.col::<MlsGroup>(COL_GROUPS)
            .insert_one(&prepared)
            .session(&mut *session)
            .await
            .map_err(dup_or_db_err("insert_one", COL_GROUPS))?;

        Ok((MlsGroupCreateOutcome::Created, evicted))
    }

    /// The channel id of every entitlement `filter` matches, and the server
    /// whose slots its seats count in (`None` for a channel granted on its
    /// own), read through a projection. A scoped release runs on every join,
    /// kick, leave and ban in the server, so decoding whole entitlement rows
    /// here would let one undecodable row of an unrelated channel fail all of
    /// them (W2a audit WA#6). A row whose `channel_id` itself is not a
    /// string still fails the release: the scope cannot leave out a channel
    /// the user may hold a seat in.
    async fn entitled_channels(
        &self,
        session: &mut ClientSession,
        filter: Document,
    ) -> Attempt<BTreeMap<String, Option<String>>> {
        let mut cursor = self
            .col::<Document>(COL_ENTITLEMENTS)
            .find(filter)
            .projection(doc! { "channel_id": 1, "server_id": 1, "server_scope": 1 })
            .session(&mut *session)
            .await
            .map_err(db_err("find", COL_ENTITLEMENTS))?;

        let mut channels = BTreeMap::new();
        while let Some(row) = cursor.next(&mut *session).await {
            let row = row.map_err(db_err("find", COL_ENTITLEMENTS))?;
            let field = |name: &str| {
                row.get_str(name)
                    .map(str::to_string)
                    .map_err(|_| create_database_error!("find", COL_ENTITLEMENTS))
            };
            let slots_of = match row.get_bool("server_scope") {
                Ok(true) => Some(field("server_id")?),
                _ => None,
            };
            channels.insert(field("channel_id")?, slots_of);
        }
        Ok(channels)
    }

    /// What deleting `channel_id` does to its server's slots: every active
    /// seat is released on the normal terms, and a released one still holds
    /// its cooldown. Seats are read through a projection, and one that does
    /// not say whose it is is left out: deleting must go on
    async fn deleted_seat_releases(
        &self,
        session: &mut ClientSession,
        channel_id: &str,
        now: Timestamp,
    ) -> Attempt<Vec<SlotRelease>> {
        let in_group = self.text_group_user_ids(session, channel_id).await?;
        let mut cursor = self
            .col::<Document>(COL_SEATS)
            .find(doc! { "channel_id": channel_id })
            .projection(doc! {
                "user_id": 1,
                "released_at": 1,
                "cooldown_until": 1,
                "keys_received_at": 1
            })
            .session(&mut *session)
            .await
            .map_err(db_err("find", COL_SEATS))?;

        let mut releases = Vec::new();
        while let Some(row) = cursor.next(&mut *session).await {
            let row = row.map_err(db_err("find", COL_SEATS))?;
            let Ok(user_id) = row.get_str("user_id") else {
                continue;
            };
            let cooldown_until = if has_value(&row, "released_at") {
                row.get("cooldown_until").and_then(timestamp_of)
            } else {
                let keys_received =
                    has_value(&row, "keys_received_at") || in_group.contains(user_id);
                seat_release_terms(keys_received, SeatReleaseCause::ServerRemoval, now)?.1
            };
            releases.push(SlotRelease {
                user_id: user_id.to_string(),
                channel_ids: vec![channel_id.to_string()],
                cooldown_until,
            });
        }
        Ok(releases)
    }

    /// The `channel_id` of every `collection` row matching `filter`, read
    /// through a projection so no other field is ever decoded (WA#6, C9). A
    /// row whose `channel_id` is not a string fails the read
    /// (`DatabaseError`): a caller can never act on fewer rows than match.
    async fn projected_channel_ids(
        &self,
        session: &mut ClientSession,
        collection: &'static str,
        filter: Document,
    ) -> Attempt<Vec<String>> {
        let mut cursor = self
            .col::<Document>(collection)
            .find(filter)
            .projection(doc! { "channel_id": 1 })
            .session(&mut *session)
            .await
            .map_err(db_err("find", collection))?;

        let mut channel_ids = Vec::new();
        while let Some(row) = cursor.next(&mut *session).await {
            let row = row.map_err(db_err("find", collection))?;
            let channel_id = row
                .get_str("channel_id")
                .map_err(|_| create_database_error!("find", collection))?;
            channel_ids.push(channel_id.to_string());
        }
        Ok(channel_ids)
    }

    /// `text_group_user_ids` of `channel_id` (the 2.3 no-cooldown
    /// fallback), read through `distinct` so no group is decoded
    async fn text_group_user_ids(
        &self,
        session: &mut ClientSession,
        channel_id: &str,
    ) -> Attempt<BTreeSet<String>> {
        let mut users = BTreeSet::new();
        for field in ["members.user_id", "member_added.user_id"] {
            let values = self
                .col::<Document>(COL_GROUPS)
                .distinct(field, doc! { "channel_id": channel_id, "kind": KIND_TEXT })
                .session(&mut *session)
                .await
                .map_err(db_err("distinct", COL_GROUPS))?;
            users.extend(
                values
                    .into_iter()
                    .filter_map(|value| value.as_str().map(str::to_string)),
            );
        }
        Ok(users)
    }

    /// Of `channel_ids`, those where `user_id` holds or per `member_added`
    /// ever held a device in a Text group (the same fallback, per channel)
    async fn channels_with_text_group_user(
        &self,
        session: &mut ClientSession,
        channel_ids: &[String],
        user_id: &str,
    ) -> Attempt<BTreeSet<String>> {
        if channel_ids.is_empty() {
            return Ok(BTreeSet::new());
        }
        Ok(self
            .projected_channel_ids(
                session,
                COL_GROUPS,
                doc! {
                    "channel_id": { "$in": channel_ids },
                    "kind": KIND_TEXT,
                    "$or": [{ "members.user_id": user_id }, { "member_added.user_id": user_id }]
                },
            )
            .await?
            .into_iter()
            .collect())
    }

    /// The stored lists matching `filter` as `(channel_id, signer_user_id,
    /// signer_device_id)`, read through a projection (no list is decoded).
    /// A row missing either signer field fails the read closed.
    async fn stored_signers(
        &self,
        session: &mut ClientSession,
        filter: Document,
    ) -> Attempt<Vec<(String, String, String)>> {
        let mut cursor = self
            .col::<Document>(COL_SEAT_LISTS)
            .find(filter)
            .projection(doc! { "signer_user_id": 1, "signer_device_id": 1 })
            .session(&mut *session)
            .await
            .map_err(db_err("find", COL_SEAT_LISTS))?;

        let mut signers = Vec::new();
        while let Some(row) = cursor.next(&mut *session).await {
            let row = row.map_err(db_err("find", COL_SEAT_LISTS))?;
            let field = |name: &str| {
                row.get_str(name)
                    .map(str::to_string)
                    .map_err(|_| create_database_error!("find", COL_SEAT_LISTS))
            };
            signers.push((
                field("_id")?,
                field("signer_user_id")?,
                field("signer_device_id")?,
            ));
        }
        Ok(signers)
    }

    /// Release the seats matching `filter` (each must be active) on the
    /// 2.3 terms; returns the matched count
    async fn release_seats_matching(
        &self,
        session: &mut ClientSession,
        filter: Document,
        keys_received: bool,
        cause: SeatReleaseCause,
        now: Timestamp,
    ) -> Attempt<u64> {
        let (cause, cooldown_until) = seat_release_terms(keys_received, cause, now)?;
        let mut set = doc! {
            "released_at": timestamp_bson(&now),
            "release_cause": enum_bson(&cause)?
        };
        let mut update = Document::new();
        match cooldown_until {
            Some(until) => {
                set.insert("cooldown_until", timestamp_bson(&until));
            }
            None => {
                update.insert("$unset", doc! { "cooldown_until": "" });
            }
        }
        update.insert("$set", set);
        let result = self
            .col::<Document>(COL_SEATS)
            .update_many(filter, update)
            .session(&mut *session)
            .await
            .map_err(db_err("update_many", COL_SEATS))?;
        Ok(result.matched_count)
    }

    /// Set `signer_lost` on the open Text group matching `filter` (which
    /// must require `signer_lost: null`); whether it matched
    async fn set_signer_lost(
        &self,
        session: &mut ClientSession,
        filter: Document,
        lost: &MlsSignerLost,
    ) -> Attempt<bool> {
        let result = self
            .col::<Document>(COL_GROUPS)
            .update_one(
                filter,
                doc! { "$set": { "signer_lost": signer_lost_bson(lost)? } },
            )
            .session(&mut *session)
            .await
            .map_err(db_err("update_one", COL_GROUPS))?;
        Ok(result.matched_count > 0)
    }

    async fn release_attempt(
        &self,
        session: &mut ClientSession,
        user_id: &str,
        server_id: Option<&str>,
        now: Timestamp,
    ) -> Attempt<(Vec<String>, LostSigners)> {
        // Groups this release may append a pending removal to, written
        // first (see `claim_groups_first`). Unscoped, this is the very
        // first operation; scoped, it follows the one entitlement read.
        let mut claim = doc! { "open": true, "kind": KIND_TEXT, "members.user_id": user_id };

        let entitled = match server_id {
            Some(server_id) => Some(
                self.entitled_channels(session, doc! { "server_id": server_id })
                    .await?,
            ),
            None => None,
        };
        let scope: Option<Vec<String>> = entitled
            .as_ref()
            .map(|entitled| entitled.keys().cloned().collect());
        if let Some(scope) = &scope {
            claim.insert("channel_id", doc! { "$in": scope });
        }
        self.claim_groups_first(session, claim).await?;

        let mut affected = BTreeSet::new();

        // C9 (W2 audit): neither the seats nor the groups are decoded. Each
        // filter is read once for the affected channel ids (a projection)
        // and written once with `update_many`; both run in this snapshot,
        // so they match the same rows.
        let mut seat_filter = doc! { "user_id": user_id, "released_at": null };
        if let Some(scope) = &scope {
            seat_filter.insert("channel_id", doc! { "$in": scope });
        }
        let seat_channels = self
            .projected_channel_ids(session, COL_SEATS, seat_filter.clone())
            .await?;
        if !seat_channels.is_empty() {
            // 2.3: the stamped seats cool, and so do the others whose user
            // is or was in one of the channel's Text groups; the rest free
            // at once. Two filtered writes, still decoding nothing.
            let mut stamped_filter = seat_filter.clone();
            stamped_filter.insert("keys_received_at", doc! { "$ne": null });
            let stamped = self
                .projected_channel_ids(session, COL_SEATS, stamped_filter)
                .await?;
            let unstamped: Vec<String> = seat_channels
                .iter()
                .filter(|channel_id| !stamped.contains(channel_id))
                .cloned()
                .collect();
            let in_group = self
                .channels_with_text_group_user(session, &unstamped, user_id)
                .await?;
            let (cool, free): (Vec<String>, Vec<String>) =
                seat_channels.iter().cloned().partition(|channel_id| {
                    stamped.contains(channel_id) || in_group.contains(channel_id)
                });

            // The servers whose slots these seats count in. An unscoped
            // release (an account being deleted) has read no entitlement yet
            let entitled = match entitled {
                Some(entitled) => entitled,
                None => {
                    self.entitled_channels(
                        session,
                        doc! { "channel_id": { "$in": &seat_channels }, "server_scope": true },
                    )
                    .await?
                }
            };
            let mut slot_releases = BTreeMap::<String, SlotRelease>::new();

            for (channels, keys_received) in [(cool, true), (free, false)] {
                if channels.is_empty() {
                    continue;
                }
                let (_, cooldown_until) =
                    seat_release_terms(keys_received, SeatReleaseCause::ServerRemoval, now)?;
                for channel_id in &channels {
                    if let Some(Some(server_id)) = entitled.get(channel_id) {
                        let release =
                            slot_releases
                                .entry(server_id.clone())
                                .or_insert_with(|| SlotRelease {
                                    user_id: user_id.to_string(),
                                    channel_ids: Vec::new(),
                                    cooldown_until: None,
                                });
                        release.channel_ids.push(channel_id.clone());
                        release.cooldown_until = release.cooldown_until.max(cooldown_until);
                    }
                }
                self.release_seats_matching(
                    session,
                    doc! {
                        "user_id": user_id,
                        "released_at": null,
                        "channel_id": { "$in": channels }
                    },
                    keys_received,
                    SeatReleaseCause::ServerRemoval,
                    now,
                )
                .await?;
            }
            for (server_id, release) in slot_releases {
                self.release_slots(session, &server_id, &[release]).await?;
            }
        }
        affected.extend(seat_channels);

        // S2-D15: a channel whose stored list this user signed gets
        // `signer_lost` (read in this snapshot), never an entry
        let mut list_filter = doc! { "signer_user_id": user_id };
        if let Some(scope) = &scope {
            list_filter.insert("_id", doc! { "$in": scope });
        }
        let signed = self.stored_signers(session, list_filter).await?;
        let signed_channels: Vec<&str> = signed
            .iter()
            .map(|(channel_id, _, _)| channel_id.as_str())
            .collect();

        // One pending removal per group: a group already holding one for
        // this user is not matched
        let mut group_filter = doc! {
            "open": true,
            "kind": KIND_TEXT,
            "members.user_id": user_id,
            "pending_removals.user_id": { "$ne": user_id }
        };
        let mut channel_filter = Document::new();
        if let Some(scope) = &scope {
            channel_filter.insert("$in", scope);
        }
        if !signed_channels.is_empty() {
            channel_filter.insert("$nin", &signed_channels);
        }
        if !channel_filter.is_empty() {
            group_filter.insert("channel_id", channel_filter);
        }
        let group_channels = self
            .projected_channel_ids(session, COL_GROUPS, group_filter.clone())
            .await?;
        if !group_channels.is_empty() {
            self.col::<Document>(COL_GROUPS)
                .update_many(
                    group_filter,
                    doc! {
                        "$push": {
                            "pending_removals": {
                                "user_id": user_id,
                                "created_at": timestamp_bson(&now)
                            }
                        }
                    },
                )
                .session(&mut *session)
                .await
                .map_err(db_err("update_many", COL_GROUPS))?;
        }
        affected.extend(group_channels);

        let mut lost_signers = Vec::new();
        for (channel_id, signer_user, signer_device) in signed {
            let lost = MlsSignerLost {
                user_id: signer_user,
                device_id: signer_device,
                cause: MlsSignerLostCause::DeviceRevoked,
                at: now,
            };
            let filter = doc! {
                "channel_id": &channel_id,
                "open": true,
                "kind": KIND_TEXT,
                "members.user_id": user_id,
                "signer_lost": null
            };
            if self.set_signer_lost(session, filter, &lost).await? {
                affected.insert(channel_id.clone());
                lost_signers.push((channel_id, lost));
            }
        }

        Ok((affected.into_iter().collect(), lost_signers))
    }

    async fn release_seat_attempt(
        &self,
        session: &mut ClientSession,
        channel_id: &str,
        user_id: &str,
        expected_seated_at: Timestamp,
        cause: SeatReleaseCause,
        now: Timestamp,
    ) -> Attempt<(bool, LostSigners)> {
        // FIRST write: the open Text group this release may append to
        self.claim_groups_first(
            session,
            doc! { "channel_id": channel_id, "open": true, "kind": KIND_TEXT },
        )
        .await?;

        // The compare-and-set: active, and seated when the caller read it.
        // Projected, so a seat carrying a field no typed read decodes still
        // releases (C9).
        let cas = doc! {
            "_id": ChannelSeat::composite_id(channel_id, user_id),
            "released_at": null,
            "seated_at": timestamp_bson(&expected_seated_at)
        };
        let Some(seat) = self
            .col::<Document>(COL_SEATS)
            .find_one(cas.clone())
            .projection(doc! { "keys_received_at": 1 })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_SEATS))?
        else {
            return Ok((false, vec![]));
        };
        let keys_received = has_value(&seat, "keys_received_at")
            || !self
                .channels_with_text_group_user(session, &[channel_id.to_string()], user_id)
                .await?
                .is_empty();
        if self
            .release_seats_matching(session, cas, keys_received, cause, now)
            .await?
            == 0
        {
            return Err(TxnFail::Retry {
                operation: "update_many",
                collection: COL_SEATS,
            });
        }

        // The seat's slot, when the channel follows its server
        let entitled = self
            .entitled_channels(session, doc! { "channel_id": channel_id })
            .await?;
        if let Some(Some(server_id)) = entitled.get(channel_id) {
            let release = SlotRelease {
                user_id: user_id.to_string(),
                channel_ids: vec![channel_id.to_string()],
                cooldown_until: seat_release_terms(keys_received, cause, now)?.1,
            };
            self.release_slots(session, server_id, &[release]).await?;
        }

        let open_member = doc! {
            "channel_id": channel_id,
            "open": true,
            "kind": KIND_TEXT,
            "members.user_id": user_id
        };
        let signer = self
            .stored_signers(session, doc! { "_id": channel_id })
            .await?
            .pop();
        match signer {
            Some((_, signer_user, signer_device)) if signer_user == user_id => {
                // S2-D15: never an entry for the list signer
                let lost = MlsSignerLost {
                    user_id: signer_user,
                    device_id: signer_device,
                    cause: MlsSignerLostCause::DeviceRevoked,
                    at: now,
                };
                let mut filter = open_member;
                filter.insert("signer_lost", Bson::Null);
                if self.set_signer_lost(session, filter, &lost).await? {
                    return Ok((true, vec![(channel_id.to_string(), lost)]));
                }
            }
            _ => {
                let mut filter = open_member;
                filter.insert("pending_removals.user_id", doc! { "$ne": user_id });
                self.col::<Document>(COL_GROUPS)
                    .update_one(
                        filter,
                        doc! {
                            "$push": {
                                "pending_removals": {
                                    "user_id": user_id,
                                    "created_at": timestamp_bson(&now)
                                }
                            }
                        },
                    )
                    .session(&mut *session)
                    .await
                    .map_err(db_err("update_one", COL_GROUPS))?;
            }
        }
        Ok((true, vec![]))
    }

    async fn device_removal_attempt(
        &self,
        session: &mut ClientSession,
        user_id: &str,
        device_id: &str,
        now: Timestamp,
    ) -> Attempt<(Vec<String>, LostSigners)> {
        // FIRST write: the open Text groups holding the device (#222: the
        // signer read below is then inside this claimed snapshot)
        let holds = doc! { "$elemMatch": { "user_id": user_id, "device_id": device_id } };
        self.claim_groups_first(
            session,
            doc! { "open": true, "kind": KIND_TEXT, "members": holds.clone() },
        )
        .await?;

        let mut touched = BTreeSet::new();
        let mut lost_signers = Vec::new();

        // S2-D15: the channels whose stored list this device signed get
        // `signer_lost`, whether or not it still holds a leaf, never an
        // entry. A PUT moving the signer writes the group too, so it
        // conflicts with this transaction.
        let signed: Vec<String> = self
            .stored_signers(
                session,
                doc! { "signer_user_id": user_id, "signer_device_id": device_id },
            )
            .await?
            .into_iter()
            .map(|(channel_id, _, _)| channel_id)
            .collect();
        if !signed.is_empty() {
            let filter = doc! {
                "channel_id": { "$in": &signed },
                "open": true,
                "kind": KIND_TEXT,
                "signer_lost": null
            };
            let channels = self
                .projected_channel_ids(session, COL_GROUPS, filter.clone())
                .await?;
            if !channels.is_empty() {
                let lost = MlsSignerLost {
                    user_id: user_id.to_string(),
                    device_id: device_id.to_string(),
                    cause: MlsSignerLostCause::DeviceRevoked,
                    at: now,
                };
                self.col::<Document>(COL_GROUPS)
                    .update_many(
                        filter,
                        doc! { "$set": { "signer_lost": signer_lost_bson(&lost)? } },
                    )
                    .session(&mut *session)
                    .await
                    .map_err(db_err("update_many", COL_GROUPS))?;
                for channel_id in channels {
                    touched.insert(channel_id.clone());
                    lost_signers.push((channel_id, lost.clone()));
                }
            }
        }

        // Every other open group holding the device: one entry, idempotent
        let mut filter = doc! {
            "open": true,
            "kind": KIND_TEXT,
            "members": holds,
            "pending_device_removals": {
                "$not": { "$elemMatch": { "user_id": user_id, "device_id": device_id } }
            }
        };
        if !signed.is_empty() {
            filter.insert("channel_id", doc! { "$nin": &signed });
        }
        let channels = self
            .projected_channel_ids(session, COL_GROUPS, filter.clone())
            .await?;
        if !channels.is_empty() {
            let entry = pending_device_bson(&MlsPendingDeviceRemoval {
                user_id: user_id.to_string(),
                device_id: device_id.to_string(),
                created_at: now,
            });
            self.col::<Document>(COL_GROUPS)
                .update_many(
                    filter,
                    doc! { "$push": { "pending_device_removals": entry } },
                )
                .session(&mut *session)
                .await
                .map_err(db_err("update_many", COL_GROUPS))?;
            touched.extend(channels);
        }

        Ok((touched.into_iter().collect(), lost_signers))
    }

    /// `clear_returned_signer_lost`, decided again in full on rows read in
    /// this transaction: of `channel_ids` (the caller's unclaimed reads),
    /// the channels whose open Text group lost its mark
    async fn returned_signer_attempt(
        &self,
        session: &mut ClientSession,
        channel_ids: &[String],
        user_id: &str,
        device_id: &str,
        identity_key: &str,
    ) -> Attempt<Vec<String>> {
        // FIRST write: the marked groups, as the revocation step claims the
        // groups it writes. Every write that could change what is decided
        // below writes the channel's open Text group too (the seat-list
        // write and the Text create claim it, a release marks it), so it
        // conflicts with this transaction and one side retries against the
        // other's result.
        let marked = doc! {
            "channel_id": { "$in": channel_ids },
            "open": true,
            "kind": KIND_TEXT,
            "signer_lost.user_id": user_id,
            "signer_lost.device_id": device_id
        };
        self.claim_groups_first(session, marked.clone()).await?;

        #[cfg(test)]
        super::super::tests::run_returned_signer_hook(channel_ids).await;

        // The device is still registered under the published key, and this
        // transaction WRITES its identity row to say so (a `txn_serial`
        // bump; no identity field changes). Removing a device deletes that
        // row and marks the signer lost again only in a step that starts
        // after the delete. A read alone would not hold: an attempt whose
        // snapshot is older than the delete still sees the row, while the
        // removal's marking step sees the old mark still in place and
        // writes nothing, and this clear would then take that mark away.
        // With the write, the delete and this transaction are ordered on
        // the row:
        //  - the delete landed first: the row is gone and nothing is
        //    cleared (an attempt that started before the delete cannot
        //    write the row it saw, is retried and then finds it gone);
        //  - this write came first: the delete waits until this
        //    transaction has ended, so the removal's marking step starts
        //    after the clear is committed, finds no mark and sets one.
        // Either way a removed device never ends with its mark cleared.
        // (That marking step runs while `formats_v2` is on. With it off a
        // removal marks nothing, whether or not a clear ran.)
        let registered = self
            .col::<Document>(COL_E2EE_IDENTITY)
            .update_one(
                doc! {
                    "_id": E2EEIdentity::composite_id(user_id, device_id),
                    "ed25519_key": identity_key
                },
                doc! { "$inc": { "txn_serial": 1_i64 } },
            )
            .session(&mut *session)
            .await
            .map_err(db_err("update_one", COL_E2EE_IDENTITY))?
            .matched_count;
        if registered == 0 {
            return Ok(vec![]);
        }

        let groups: Vec<MlsGroup> =
            find_all(&self.col(COL_GROUPS), marked, session, COL_GROUPS).await?;

        let mut cleared = BTreeSet::new();
        for group in groups {
            // The signer user still holds an active seat: a mark set by
            // releasing the signer's own seat is not undone here
            let seat: Option<Document> = self
                .col::<Document>(COL_SEATS)
                .find_one(doc! {
                    "_id": ChannelSeat::composite_id(&group.channel_id, user_id),
                    "released_at": null
                })
                .projection(doc! { "_id": 1 })
                .session(&mut *session)
                .await
                .map_err(db_err("find_one", COL_SEATS))?;
            if seat.is_none() {
                continue;
            }
            let Some(list) = self
                .find_stored_seat_list(session, &group.channel_id)
                .await?
            else {
                continue;
            };
            if !returned_signer_clears(&group, &list, user_id, device_id, identity_key) {
                continue;
            }

            let result = self
                .col::<Document>(COL_GROUPS)
                .update_one(
                    doc! {
                        "_id": &group.id,
                        "open": true,
                        "kind": KIND_TEXT,
                        "signer_lost.user_id": user_id,
                        "signer_lost.device_id": device_id
                    },
                    doc! { "$unset": { "signer_lost": "" } },
                )
                .session(&mut *session)
                .await
                .map_err(db_err("update_one", COL_GROUPS))?;
            if result.matched_count == 0 {
                return Err(TxnFail::Retry {
                    operation: "update_one",
                    collection: COL_GROUPS,
                });
            }
            cleared.insert(group.channel_id);
        }
        Ok(cleared.into_iter().collect())
    }

    async fn delete_attempt(
        &self,
        session: &mut ClientSession,
        channel_id: &str,
        now: Timestamp,
    ) -> Attempt<()> {
        // FIRST operation: the Text groups this cascade deletes
        self.claim_groups_first(
            session,
            doc! { "channel_id": channel_id, "kind": KIND_TEXT },
        )
        .await?;

        // The seats go, but not the cooldowns they would have left on their
        // server's slots: read before anything is deleted, and written last
        let entitled = self
            .entitled_channels(session, doc! { "channel_id": channel_id })
            .await?;
        let slot_server = entitled.get(channel_id).cloned().flatten();
        let mut slot_releases = Vec::new();
        if let Some(server_id) = &slot_server {
            slot_releases = self.deleted_seat_releases(session, channel_id, now).await?;
            // If the server is ending, this can't be undone any more
            self.mark_ending_final(session, server_id).await?;
        }

        self.col::<Document>(COL_ENTITLEMENTS)
            .delete_many(doc! { "channel_id": channel_id })
            .session(&mut *session)
            .await
            .map_err(db_err("delete_many", COL_ENTITLEMENTS))?;
        self.col::<Document>(COL_SEATS)
            .delete_many(doc! { "channel_id": channel_id })
            .session(&mut *session)
            .await
            .map_err(db_err("delete_many", COL_SEATS))?;
        self.col::<Document>(COL_SEAT_LISTS)
            .delete_one(doc! { "_id": channel_id })
            .session(&mut *session)
            .await
            .map_err(db_err("delete_one", COL_SEAT_LISTS))?;

        let groups: Vec<MlsGroup> = find_all(
            &self.col(COL_GROUPS),
            doc! { "channel_id": channel_id, "kind": KIND_TEXT },
            session,
            COL_GROUPS,
        )
        .await?;
        let group_ids: Vec<String> = groups.into_iter().map(|group| group.id).collect();

        // C7 (W2 audit): the Text group rows go too, open or closed. The
        // typed read above is kept on purpose: a Text group that does not
        // decode still fails the cascade (and with it the delete) closed.
        self.col::<Document>(COL_GROUPS)
            .delete_many(doc! { "channel_id": channel_id, "kind": KIND_TEXT })
            .session(&mut *session)
            .await
            .map_err(db_err("delete_many", COL_GROUPS))?;

        if !group_ids.is_empty() {
            self.col::<Document>(COL_COMMITS)
                .delete_many(doc! { "group_id": { "$in": &group_ids } })
                .session(&mut *session)
                .await
                .map_err(db_err("delete_many", COL_COMMITS))?;
            // S4 (2.8): the history links these groups hold go with them
            self.col::<Document>(COL_HISTORY_LINKS)
                .delete_many(doc! { "group_id": { "$in": &group_ids } })
                .session(&mut *session)
                .await
                .map_err(db_err("delete_many", COL_HISTORY_LINKS))?;
            self.col::<Document>(COL_JOIN_INTENTS)
                .delete_many(doc! { "group_id": { "$in": &group_ids } })
                .session(&mut *session)
                .await
                .map_err(db_err("delete_many", COL_JOIN_INTENTS))?;
        }

        // S4 (7.5): the `history_wipes` job's lease row; none is fine
        self.col::<Document>(COL_HISTORY_WIPE_LEASES)
            .delete_one(doc! { "_id": channel_id })
            .session(&mut *session)
            .await
            .map_err(db_err("delete_one", COL_HISTORY_WIPE_LEASES))?;

        if let Some(server_id) = &slot_server {
            self.release_slots(session, server_id, &slot_releases)
                .await?;
        }
        Ok(())
    }
}

#[async_trait]
impl AbstractProtectedChannels for MongoDb {
    async fn upsert_channel_entitlement(
        &self,
        entitlement: &ChannelEntitlement,
        now: Timestamp,
    ) -> Result<ChannelEntitlement> {
        if !(1..=MAX_CHANNEL_SLOT_CAP).contains(&entitlement.slot_cap) {
            return Err(create_error!(FailedValidation {
                error: "slot_cap must be 1..=100".to_string()
            }));
        }
        run_transaction!(self, |session| self.upsert_entitlement_attempt(
            &mut session,
            entitlement,
            now
        ))
    }

    async fn fetch_channel_entitlement(
        &self,
        channel_id: &str,
    ) -> Result<Option<ChannelEntitlement>> {
        query!(
            self,
            find_one,
            COL_ENTITLEMENTS,
            doc! { "channel_id": channel_id }
        )
    }

    async fn fetch_entitled_channel_ids(&self, server_id: &str) -> Result<Vec<String>> {
        use futures::StreamExt;

        let mut cursor = self
            .col::<Document>(COL_ENTITLEMENTS)
            .find(doc! { "server_id": server_id })
            .projection(doc! { "channel_id": 1 })
            .await
            .map_err(|_| create_database_error!("find", COL_ENTITLEMENTS))?;

        let mut channel_ids = BTreeSet::new();
        while let Some(row) = cursor.next().await {
            let row = row.map_err(|_| create_database_error!("find", COL_ENTITLEMENTS))?;
            let channel_id = row
                .get_str("channel_id")
                .map_err(|_| create_database_error!("find", COL_ENTITLEMENTS))?;
            channel_ids.insert(channel_id.to_string());
        }
        Ok(channel_ids.into_iter().collect())
    }

    async fn delete_unused_admin_grants(
        &self,
        server_id: &str,
        granted_by: &str,
    ) -> Result<Vec<String>> {
        run_transaction!(self, |session| self.delete_unused_admin_grants_attempt(
            &mut session,
            server_id,
            granted_by
        ))
    }

    async fn fetch_channel_seats(&self, channel_id: &str) -> Result<Vec<ChannelSeat>> {
        let mut rows: Vec<ChannelSeat> =
            query!(self, find, COL_SEATS, doc! { "channel_id": channel_id })?;
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(rows)
    }

    async fn fetch_channel_seats_for_user(&self, user_id: &str) -> Result<Vec<ChannelSeat>> {
        let mut rows: Vec<ChannelSeat> =
            query!(self, find, COL_SEATS, doc! { "user_id": user_id })?;
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(rows)
    }

    async fn fetch_seat_list(&self, channel_id: &str) -> Result<Option<SeatList>> {
        query!(self, find_one, COL_SEAT_LISTS, doc! { "_id": channel_id })
    }

    async fn fetch_seat_list_snapshot(&self, channel_id: &str) -> Result<SeatListSnapshot> {
        run_transaction!(self, |session| self
            .snapshot_attempt(&mut session, channel_id))
    }

    async fn fetch_readable_channels(&self, ids: &[String]) -> Result<(Vec<Channel>, Vec<String>)> {
        let mut channels = Vec::new();
        let mut unreadable = Vec::new();
        let filter = doc! { "_id": { "$in": ids } };
        for (id, _, row) in self
            .find_told_apart::<Channel>(COL_CHANNELS, "_id", filter)
            .await?
        {
            match row {
                Ok(channel) => channels.push(channel),
                Err(UnreadableRow) => unreadable.push(id),
            }
        }
        Ok((channels, unreadable))
    }

    async fn fetch_protected_channel_rows(
        &self,
        channel_ids: &[String],
    ) -> Result<HashMap<String, ProtectedChannelRows>> {
        let mut rows: HashMap<String, ProtectedChannelRows> = channel_ids
            .iter()
            .map(|id| (id.clone(), ProtectedChannelRows::none()))
            .collect();
        if rows.is_empty() {
            return Ok(rows);
        }

        let filter = doc! { "_id": { "$in": channel_ids } };
        for (channel_id, _, list) in self
            .find_told_apart::<SeatList>(COL_SEAT_LISTS, "_id", filter)
            .await?
        {
            if let Some(rows) = rows.get_mut(&channel_id) {
                rows.list = list.map(Some);
            }
        }

        let filter = doc! {
            "channel_id": { "$in": channel_ids },
            "open": true,
            "kind": KIND_TEXT
        };
        for (channel_id, _, group) in self
            .find_told_apart::<MlsGroup>(COL_GROUPS, "channel_id", filter)
            .await?
        {
            let Some(rows) = rows.get_mut(&channel_id) else {
                continue;
            };
            // A channel has one open group. The read may still meet it and
            // its successor while one takes the other's place.
            let is_older = matches!(
                (&group, &rows.text_group),
                (Ok(group), Ok(Some(met))) if group.generation < met.generation
            );
            if !is_older && rows.text_group.is_ok() {
                rows.text_group = group.map(Some);
            }
        }

        let channel_of: HashMap<String, String> = rows
            .iter()
            .filter_map(|(channel_id, rows)| match &rows.text_group {
                Ok(Some(group)) => Some((group.id.clone(), channel_id.clone())),
                _ => None,
            })
            .collect();
        if !channel_of.is_empty() {
            let group_ids: Vec<String> = channel_of.keys().cloned().collect();
            let filter = doc! { "group_id": { "$in": group_ids } };
            for (group_id, _, intent) in self
                .find_told_apart::<MlsJoinIntent>(COL_JOIN_INTENTS, "group_id", filter)
                .await?
            {
                let Some(channel_id) = channel_of.get(&group_id) else {
                    continue;
                };
                if let Some(rows) = rows.get_mut(channel_id) {
                    match (&mut rows.join_intents, intent) {
                        (Ok(intents), Ok(intent)) => intents.push(intent),
                        (intents, Err(unreadable)) => *intents = Err(unreadable),
                        (Err(_), Ok(_)) => {}
                    }
                }
            }
        }

        let filter = doc! { "channel_id": { "$in": channel_ids } };
        for (channel_id, id, seat) in self
            .find_told_apart::<ChannelSeat>(COL_SEATS, "channel_id", filter)
            .await?
        {
            if let Some(rows) = rows.get_mut(&channel_id) {
                match seat {
                    Ok(seat) => rows.seats.push(seat),
                    Err(UnreadableRow) => rows.unreadable_seats.push(id),
                }
            }
        }
        Ok(rows)
    }

    async fn fetch_last_limited_at(
        &self,
        target_id: &str,
        kind: RatelimitEventType,
        within: Duration,
    ) -> Result<Option<SystemTime>> {
        self.col::<RatelimitEvent>(COL_RATELIMIT_EVENTS)
            .find_one(doc! {
                "_id": { "$gte": Ulid::from_datetime(SystemTime::now() - within).to_string() },
                "target_id": target_id,
                "event_type": kind.to_string()
            })
            .sort(doc! { "_id": -1 })
            .await
            .map_err(|_| create_database_error!("find_one", COL_RATELIMIT_EVENTS))?
            .map(|event| limited_at(&event.id))
            .transpose()
    }

    async fn protect_channel_with_wipe(
        &self,
        channel_id: &str,
        submission: &SeatListSubmission,
        wipe_history: Option<bool>,
        now: Timestamp,
    ) -> Result<SeatListWriteOutcome> {
        let flags = SeatListFlags::read().await;
        run_transaction!(self, |session| self.seat_list_write_attempt(
            &mut session,
            SeatListWriteKind::Protect,
            channel_id,
            submission,
            true,
            flags,
            wipe_history,
            now,
            None,
            // A genesis has no stored list to follow from
            None
        ))
    }

    async fn create_protected_channel(
        &self,
        channel: &Channel,
        submission: &SeatListSubmission,
        launch: Option<&ProtServerLaunch>,
        now: Timestamp,
    ) -> Result<SeatListWriteOutcome> {
        let new = plan_new_protected_channel(channel, submission, launch)?;
        let flags = SeatListFlags::read().await;
        let limits = ServerChannelLimits::read().await;
        run_transaction!(self, |session| self.create_protected_channel_attempt(
            &mut session,
            &new,
            submission,
            flags,
            limits,
            now
        ))
    }

    async fn request_history_wipe_as(
        &self,
        channel_id: &str,
        submission: &SeatListSubmission,
        now: Timestamp,
        caller: Option<&SeatListCaller>,
    ) -> Result<SeatListWriteOutcome> {
        let flags = SeatListFlags::read().await;
        run_transaction!(self, |session| self.seat_list_write_attempt(
            &mut session,
            SeatListWriteKind::Wipe,
            channel_id,
            submission,
            false,
            flags,
            None,
            now,
            None,
            caller
        ))
    }

    async fn put_seat_list_as(
        &self,
        channel_id: &str,
        submission: &SeatListSubmission,
        allow_claims: bool,
        now: Timestamp,
        removal_reason: Option<&str>,
        caller: Option<&SeatListCaller>,
    ) -> Result<SeatListWriteOutcome> {
        let flags = SeatListFlags::read().await;
        run_transaction!(self, |session| self.seat_list_write_attempt(
            &mut session,
            SeatListWriteKind::Put,
            channel_id,
            submission,
            allow_claims,
            flags,
            None,
            now,
            removal_reason,
            caller
        ))
    }

    async fn clear_returned_signer_lost(
        &self,
        user_id: &str,
        device_id: &str,
        identity_key: &str,
    ) -> Result<Vec<String>> {
        use futures::StreamExt;

        // Key publication is a hot path and `mls_groups` has no index on
        // the mark, so both reads below start from the user's seats
        // (indexed by user) and run outside any transaction: nothing is
        // decided on them, they only find the groups worth claiming.
        //
        // Read 1: the channels the user holds an ACTIVE seat in. A user with
        // none stops here.
        let mut cursor = self
            .col::<Document>(COL_SEATS)
            .find(doc! { "user_id": user_id, "released_at": null })
            .projection(doc! { "channel_id": 1 })
            .await
            .map_err(|_| create_database_error!("find", COL_SEATS))?;
        let mut seated = BTreeSet::new();
        while let Some(row) = cursor.next().await {
            let row = row.map_err(|_| create_database_error!("find", COL_SEATS))?;
            let channel_id = row
                .get_str("channel_id")
                .map_err(|_| create_database_error!("find", COL_SEATS))?;
            seated.insert(channel_id.to_string());
        }
        if seated.is_empty() {
            return Ok(vec![]);
        }
        let seated: Vec<String> = seated.into_iter().collect();

        // Read 2: of those channels, the ones whose open Text group carries
        // a mark naming this device. With none, nothing is written.
        let marked = doc! {
            "channel_id": { "$in": &seated },
            "open": true,
            "kind": KIND_TEXT,
            "signer_lost.user_id": user_id,
            "signer_lost.device_id": device_id
        };
        let mut cursor = self
            .col::<Document>(COL_GROUPS)
            .find(marked)
            .projection(doc! { "channel_id": 1 })
            .await
            .map_err(|_| create_database_error!("find", COL_GROUPS))?;
        let mut candidates = BTreeSet::new();
        while let Some(row) = cursor.next().await {
            let row = row.map_err(|_| create_database_error!("find", COL_GROUPS))?;
            let channel_id = row
                .get_str("channel_id")
                .map_err(|_| create_database_error!("find", COL_GROUPS))?;
            candidates.insert(channel_id.to_string());
        }
        if candidates.is_empty() {
            return Ok(vec![]);
        }
        let candidates: Vec<String> = candidates.into_iter().collect();

        run_transaction!(self, |session| self.returned_signer_attempt(
            &mut session,
            &candidates,
            user_id,
            device_id,
            identity_key
        ))
    }

    async fn create_text_mls_group_as(
        &self,
        group: &MlsGroup,
        supersedes: Option<&str>,
        creator: &TextGroupCreator,
    ) -> Result<MlsGroupCreateOutcome> {
        let (outcome, evicted) = run_transaction!(self, |session| self.create_text_group_attempt(
            &mut session,
            group,
            supersedes,
            creator
        ))?;
        if let Some((call_channel_id, call_creator)) = evicted {
            log_call_squat_evicted(group, &call_channel_id, &call_creator);
        }
        Ok(outcome)
    }

    async fn release_channel_seats_for_user(
        &self,
        user_id: &str,
        server_id: Option<&str>,
        now: Timestamp,
    ) -> Result<Vec<String>> {
        let (affected, lost_signers) = run_transaction!(self, |session| self.release_attempt(
            &mut session,
            user_id,
            server_id,
            now
        ))?;
        for (channel_id, lost) in &lost_signers {
            report_signer_lost("server_removal", channel_id, lost);
        }
        Ok(affected)
    }

    async fn release_channel_seat(
        &self,
        channel_id: &str,
        user_id: &str,
        expected_seated_at: Timestamp,
        cause: SeatReleaseCause,
        now: Timestamp,
    ) -> Result<bool> {
        let (released, lost_signers) = run_transaction!(self, |session| self
            .release_seat_attempt(
                &mut session,
                channel_id,
                user_id,
                expected_seated_at,
                cause,
                now
            ))?;
        for (channel_id, lost) in &lost_signers {
            report_signer_lost("release_channel_seat", channel_id, lost);
        }
        Ok(released)
    }

    async fn add_pending_device_removal(
        &self,
        user_id: &str,
        device_id: &str,
        now: Timestamp,
    ) -> Result<Vec<String>> {
        let (touched, lost_signers) = run_transaction!(self, |session| self
            .device_removal_attempt(&mut session, user_id, device_id, now))?;
        for (channel_id, lost) in &lost_signers {
            report_signer_lost("device_revoked", channel_id, lost);
        }
        Ok(touched)
    }

    async fn fetch_channels_with_active_seats(
        &self,
        after: Option<String>,
        limit: i64,
    ) -> Result<Vec<String>> {
        use futures::StreamExt;

        if limit <= 0 {
            return Ok(vec![]);
        }
        let mut filter = doc! { "released_at": null };
        if let Some(after) = &after {
            filter.insert("channel_id", doc! { "$gt": after });
        }
        let mut cursor = self
            .col::<Document>(COL_SEATS)
            .aggregate(vec![
                doc! { "$match": filter },
                doc! { "$group": { "_id": "$channel_id" } },
                doc! { "$sort": { "_id": 1 } },
                doc! { "$limit": limit },
            ])
            .await
            .map_err(|_| create_database_error!("aggregate", COL_SEATS))?;

        // A seat whose `channel_id` is not a string fails the page closed:
        // the sweep must never skip a channel silently
        let mut channel_ids = Vec::new();
        while let Some(row) = cursor.next().await {
            let row = row.map_err(|_| create_database_error!("aggregate", COL_SEATS))?;
            let channel_id = row
                .get_str("_id")
                .map_err(|_| create_database_error!("aggregate", COL_SEATS))?;
            channel_ids.push(channel_id.to_string());
        }
        Ok(channel_ids)
    }

    async fn delete_protected_channel_data(&self, channel_id: &str) -> Result<()> {
        use crate::{AbstractProtectedChannelBlobs, ProtectedBlobDeletedReason};

        run_transaction!(self, |session| self.delete_attempt(
            &mut session,
            channel_id,
            Timestamp::now_utc()
        ))?;

        // S3: only once the cascade is committed. A cascade that fails (a
        // Text group that does not decode, a spent retry budget) leaves the
        // channel in place, and the sweep would destroy the files of a
        // channel that lives on. Its own paged transactions: a channel can
        // hold more blobs than one transaction should.
        let reason = ProtectedBlobDeletedReason::ChannelDeleted;
        self.mark_protected_blobs_deleted_for_channel(channel_id, reason)
            .await?;
        Ok(())
    }
}
