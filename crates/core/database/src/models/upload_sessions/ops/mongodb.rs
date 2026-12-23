use bson::{Bson, Document};
use futures::StreamExt;
use iso8601_timestamp::Timestamp;
use mongodb::options::{FindOneAndUpdateOptions, ReturnDocument};
use revolt_result::Result;

use crate::MongoDb;
use crate::{
    UploadPartRecord, UploadSession, UploadSessionKind, UploadSessionState,
    UPLOAD_PART_INTENT_CAP,
};

use super::AbstractUploadSessions;

static COL: &str = "upload_sessions";

/// Typed collection writes serialize `Timestamp` through bson's
/// NON-human-readable serde path: Int64 unix-milliseconds. Every hand-built
/// document ($set claims, $lt cutoffs) MUST use the same encoding —
/// `bson::to_bson` would emit an ISO STRING and a `$lt` across BSON types
/// silently matches nothing. Same helper (and trap) as the import-job ops.
fn timestamp_bson(at: &Timestamp) -> Bson {
    Bson::Int64(
        at.duration_since(Timestamp::UNIX_EPOCH)
            .whole_milliseconds() as i64,
    )
}

fn active_states() -> Bson {
    Bson::Array(vec![
        Bson::String(UploadSessionState::Pending.as_variant_str().to_string()),
        Bson::String(UploadSessionState::Completing.as_variant_str().to_string()),
    ])
}

fn part_record_document(record: &UploadPartRecord) -> Document {
    doc! {
        "size": record.size,
        "etag": &record.etag,
        "sha256": &record.sha256,
    }
}

/// What `kind` holds on a raw (E2EE) session: present and not the plaintext
/// kind. A plaintext row stores the string `"Attachment"`, or has no `kind`
/// if it was written before the field existed.
fn raw_kind_only() -> Document {
    doc! { "$exists": true, "$ne": UploadSessionKind::Attachment.as_variant_str() }
}

/// No claim on the part, or one older than `stale_cutoff`
fn part_unclaimed_or_stale(part_key: &str, stale_cutoff: &Timestamp) -> Document {
    let claim_field = format!("in_flight.{part_key}");
    doc! {
        "$or": [
            { &claim_field: { "$exists": false } },
            { &claim_field: { "$lt": timestamp_bson(stale_cutoff) } },
        ]
    }
}

/// No intent on the part, or one that declared exactly these hashes
fn intent_absent_or_same(part_key: &str, md5: &str, sha256: &str) -> Document {
    let intent_field = format!("intents.{part_key}");
    doc! {
        "$or": [
            { &intent_field: { "$exists": false } },
            {
                format!("{intent_field}.md5"): md5,
                format!("{intent_field}.sha256"): sha256,
            },
        ]
    }
}

#[async_trait]
impl AbstractUploadSessions for MongoDb {
    async fn insert_upload_session(&self, session: &UploadSession) -> Result<()> {
        query!(self, insert_one, COL, &session).map(|_| ())
    }

    async fn fetch_upload_session(&self, id: &str) -> Result<UploadSession> {
        query!(self, find_one_by_id, COL, id)?.ok_or_else(|| create_error!(NotFound))
    }

    async fn fetch_upload_session_by_path(&self, path: &str) -> Result<Option<UploadSession>> {
        // An equality match on a string: no prefix or pattern semantics
        self.col::<UploadSession>(COL)
            .find_one(doc! { "path": path })
            .await
            .map_err(|_| create_database_error!("find_one", COL))
    }

    async fn count_active_upload_sessions_for_user(&self, uploader_id: &str) -> Result<u64> {
        self.col::<UploadSession>(COL)
            .count_documents(doc! {
                "uploader_id": uploader_id,
                "state": { "$in": active_states() }
            })
            .await
            .map_err(|_| create_database_error!("count_documents", COL))
    }

    /// The match on state + claim freshness (for a raw kind also the part's
    /// record and intent) and the claim write happen under one document
    /// lock — two PUTs racing the same index get one winner.
    async fn try_claim_upload_part(
        &self,
        id: &str,
        part_key: &str,
        claimed_at: Timestamp,
        stale_cutoff: Timestamp,
        hashes: Option<(&str, &str)>,
    ) -> Result<Option<UploadSession>> {
        let claim_field = format!("in_flight.{part_key}");
        let unclaimed = part_unclaimed_or_stale(part_key, &stale_cutoff);
        let mut filter = doc! {
            "_id": id,
            "state": UploadSessionState::Pending.as_variant_str(),
        };
        match hashes {
            // The plaintext path: `{ _id, state, $or }`, as it has always been
            None => filter.extend(unclaimed),
            // Raw kinds: a document holds one `$or` key, so both sit in `$and`
            Some((md5, sha256)) => {
                let claim_intent = intent_absent_or_same(part_key, md5, sha256);
                filter.insert("$and", vec![unclaimed, claim_intent]);
                // The caller's snapshot may predate the record
                filter.insert(format!("parts.{part_key}"), doc! { "$exists": false });
            }
        }
        self.col::<UploadSession>(COL)
            .find_one_and_update(
                filter,
                doc! {
                    "$set": { &claim_field: timestamp_bson(&claimed_at) }
                },
            )
            .with_options(
                FindOneAndUpdateOptions::builder()
                    .return_document(ReturnDocument::After)
                    .build(),
            )
            .await
            .map_err(|_| create_database_error!("find_one_and_update", COL))
    }

    /// One document write: the part is unrecorded, has no live claim and no
    /// intent with other hashes, and the session holds fewer than the cap
    /// (or this part already has its intent). `$min` keeps the first issue
    /// time when the same hashes are declared again.
    async fn write_upload_part_intent(
        &self,
        id: &str,
        part_number: i32,
        md5: &str,
        sha256: &str,
        now: Timestamp,
        claim_cutoff: Timestamp,
    ) -> Result<Option<UploadSession>> {
        let part_key = UploadSession::part_key(part_number);
        let part_field = format!("parts.{part_key}");
        let intent_field = format!("intents.{part_key}");
        let cap = UPLOAD_PART_INTENT_CAP as i32;
        let intent_kind = raw_kind_only();

        let unclaimed = part_unclaimed_or_stale(&part_key, &claim_cutoff);
        let same_intent = intent_absent_or_same(&part_key, md5, sha256);
        // `intents` is absent on a row from before the field existed
        let under_cap = doc! {
            "$or": [
                { &intent_field: { "$exists": true } },
                { "$expr": { "$lt": [
                    { "$size": { "$objectToArray": { "$ifNull": ["$intents", Document::new()] } } },
                    cap,
                ] } },
            ]
        };

        self.col::<UploadSession>(COL)
            .find_one_and_update(
                doc! {
                    "_id": id,
                    "state": UploadSessionState::Pending.as_variant_str(),
                    // A plaintext session never takes an intent
                    "kind": intent_kind,
                    &part_field: { "$exists": false },
                    "$and": [unclaimed, same_intent, under_cap],
                },
                doc! {
                    "$set": {
                        format!("{intent_field}.md5"): md5,
                        format!("{intent_field}.sha256"): sha256,
                    },
                    "$min": { format!("{intent_field}.issued_at"): timestamp_bson(&now) },
                },
            )
            .with_options(
                FindOneAndUpdateOptions::builder()
                    .return_document(ReturnDocument::After)
                    .build(),
            )
            .await
            .map_err(|_| create_database_error!("find_one_and_update", COL))
    }

    async fn commit_upload_part(
        &self,
        id: &str,
        part_number: i32,
        md5: &str,
        sha256: &str,
        record: &UploadPartRecord,
    ) -> Result<bool> {
        let part_key = UploadSession::part_key(part_number);
        let intent_field = format!("intents.{part_key}");
        let commit_kind = raw_kind_only();

        self.col::<UploadSession>(COL)
            .update_one(
                doc! {
                    "_id": id,
                    "state": UploadSessionState::Pending.as_variant_str(),
                    // A plaintext session never takes a commit record
                    "kind": commit_kind,
                    format!("parts.{part_key}"): { "$exists": false },
                    format!("{intent_field}.md5"): md5,
                    format!("{intent_field}.sha256"): sha256,
                },
                doc! {
                    "$set": { format!("parts.{part_key}"): part_record_document(record) },
                    // A stale proxied claim would block the complete compare-and-set
                    "$unset": { &intent_field: "", format!("in_flight.{part_key}"): "" },
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    async fn record_upload_part(
        &self,
        id: &str,
        part_key: &str,
        record: &UploadPartRecord,
        head_b64: Option<&str>,
        hashes: Option<(&str, &str)>,
    ) -> Result<bool> {
        let mut set = doc! {
            format!("parts.{part_key}"): part_record_document(record),
        };
        if let Some(head) = head_b64 {
            set.insert("head_b64", head);
        }

        // `state: Pending` in the filter is what stops a PUT that
        // raced past a complete/abort from recording anything
        let mut filter = doc! {
            "_id": id,
            "state": UploadSessionState::Pending.as_variant_str(),
        };
        let mut unset = doc! { format!("in_flight.{part_key}"): "" };
        // Raw kinds: never over a recorded part or an intent with other
        // hashes, and the part's intent goes with the record
        if let Some((md5, sha256)) = hashes {
            filter.insert(format!("parts.{part_key}"), doc! { "$exists": false });
            filter.extend(intent_absent_or_same(part_key, md5, sha256));
            unset.insert(format!("intents.{part_key}"), "");
        }

        self.col::<UploadSession>(COL)
            .update_one(
                filter,
                doc! {
                    "$set": set,
                    "$unset": unset,
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    async fn release_upload_part_claim(&self, id: &str, part_key: &str) -> Result<()> {
        self.col::<UploadSession>(COL)
            .update_one(
                doc! { "_id": id },
                doc! { "$unset": { format!("in_flight.{part_key}"): "" } },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_one", COL))
    }

    /// CAS `Pending -> Completing`: state check, quiescence check
    /// (`in_flight` empty) and the flip happen under one document lock.
    async fn begin_upload_session_complete(
        &self,
        id: &str,
        composite_hash: &str,
    ) -> Result<Option<UploadSession>> {
        self.col::<UploadSession>(COL)
            .find_one_and_update(
                doc! {
                    "_id": id,
                    "state": UploadSessionState::Pending.as_variant_str(),
                    // Equality match on the empty document: no straddling PUT
                    "in_flight": Document::new(),
                },
                doc! {
                    "$set": {
                        "state": UploadSessionState::Completing.as_variant_str(),
                        "composite_hash": composite_hash,
                    }
                },
            )
            .with_options(
                FindOneAndUpdateOptions::builder()
                    .return_document(ReturnDocument::After)
                    .build(),
            )
            .await
            .map_err(|_| create_database_error!("find_one_and_update", COL))
    }

    async fn revert_upload_session_to_pending(&self, id: &str) -> Result<bool> {
        self.col::<UploadSession>(COL)
            .update_one(
                doc! {
                    "_id": id,
                    "state": UploadSessionState::Completing.as_variant_str(),
                },
                doc! {
                    "$set": { "state": UploadSessionState::Pending.as_variant_str() },
                    "$unset": { "composite_hash": "" },
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    async fn set_upload_session_completed(&self, id: &str, file_id: &str) -> Result<()> {
        self.col::<UploadSession>(COL)
            .update_one(
                doc! { "_id": id },
                doc! {
                    "$set": {
                        "state": UploadSessionState::Completed.as_variant_str(),
                        "file_id": file_id,
                    }
                },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_one", COL))
    }

    async fn set_upload_session_aborted(&self, id: &str) -> Result<bool> {
        self.col::<UploadSession>(COL)
            .update_one(
                doc! {
                    "_id": id,
                    "state": UploadSessionState::Pending.as_variant_str(),
                },
                doc! {
                    "$set": { "state": UploadSessionState::Aborted.as_variant_str() }
                },
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("update_one", COL))
    }

    async fn fetch_expired_upload_sessions(&self, before: Timestamp) -> Result<Vec<UploadSession>> {
        Ok(self
            .col::<UploadSession>(COL)
            .find(doc! {
                "expires_at": { "$lt": timestamp_bson(&before) }
            })
            .await
            .map_err(|_| create_database_error!("find", COL))?
            .filter_map(|s| async { s.ok() })
            .collect()
            .await)
    }

    async fn fetch_open_e2ee_session_sizes_for_user(
        &self,
        uploader_id: &str,
    ) -> Result<Vec<(String, i64)>> {
        let mut cursor = self
            .col::<UploadSession>(COL)
            .find(doc! {
                "uploader_id": uploader_id,
                "kind.E2ee": { "$exists": true },
                "state": { "$in": active_states() }
            })
            .await
            .map_err(|_| create_database_error!("find", COL))?;

        // A budget input: a row that does not decode fails the read
        let mut sizes = Vec::new();
        while let Some(row) = cursor.next().await {
            let row = row.map_err(|_| create_database_error!("find", COL))?;
            sizes.push((row.id, row.total_size));
        }
        sizes.sort();
        Ok(sizes)
    }

    async fn fetch_reapable_upload_sessions(&self, now: Timestamp) -> Result<Vec<UploadSession>> {
        Ok(self
            .col::<UploadSession>(COL)
            .find(doc! {
                "$or": [
                    { "expires_at": { "$lt": timestamp_bson(&now) } },
                    {
                        "kind.ProtectedChannel": { "$exists": true },
                        "state": { "$in": active_states() }
                    },
                ]
            })
            .await
            .map_err(|_| create_database_error!("find", COL))?
            .filter_map(|s| async { s.ok() })
            .collect()
            .await)
    }

    async fn delete_upload_session(&self, id: &str) -> Result<()> {
        self.col::<UploadSession>(COL)
            .delete_one(doc! { "_id": id })
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("delete_one", COL))
    }
}
