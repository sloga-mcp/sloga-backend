use bson::{to_bson, to_document, Bson, Document};
use futures::TryStreamExt;
use mongodb::options::{ReturnDocument, UpdateModifications};
use revolt_result::Result;
use serde::{de::DeserializeOwned, Serialize};

use crate::{
    now_ms, MongoDb, TvCertificate, TvCheckInRecord, TvDevice, TvNotice, TvPairing, TvPairingKind,
    TvPairingState, TvProbe, TvRequest, TvRequestOutcome, TvServer, TvServerState, TvSessionInfo,
    TvShare, TvShareState,
};

use super::AbstractTv;

static SERVERS: &str = "tv_servers";
static SHARES: &str = "tv_shares";
static REQUESTS: &str = "tv_requests";
static PAIRINGS: &str = "tv_pairings";
static DEVICES: &str = "tv_devices";
static CERTIFICATES: &str = "tv_certificates";

/// How often an operation that needs two statements starts over when the row
/// changed between them
const ATTEMPTS: usize = 8;

/// 11000, as a write error or a command error (`findAndModify` reports a
/// duplicate key as a command error)
fn is_duplicate_key(error: &mongodb::error::Error) -> bool {
    match &*error.kind {
        mongodb::error::ErrorKind::Write(mongodb::error::WriteFailure::WriteError(write_error)) => {
            write_error.code == 11000
        }
        mongodb::error::ErrorKind::Command(command_error) => command_error.code == 11000,
        _ => false,
    }
}

/// The value serde stores for `value`, for a filter or a hand-built update
fn stored<T: Serialize>(value: &T) -> Result<Bson> {
    to_bson(value).map_err(|_| create_error!(InternalError))
}

fn document<T: Serialize>(row: &T) -> Result<Document> {
    to_document(row).map_err(|_| create_error!(InternalError))
}

/// A row with an expiry, plus the date the TTL index deletes it by. Reads
/// ignore that field and compare `expires_at` themselves.
fn expiring<T: Serialize>(row: &T, expires_at: i64) -> Result<Document> {
    let mut row = document(row)?;
    row.insert("ttl_at", bson::DateTime::from_millis(expires_at));
    Ok(row)
}

/// Keep text out of the expression language of a pipeline update
fn literal(value: impl Into<Bson>) -> Document {
    doc! { "$literal": value.into() }
}

fn share_id(server_id: &str, user_id: &str) -> Document {
    doc! { "server": server_id, "user": user_id }
}

/// Nobody holds the claim in `field`, or it is stale
fn claimable(field: &str, stale_before: i64) -> Vec<Document> {
    vec![
        doc! { field: Bson::Null },
        doc! { field: { "$lt": stale_before } },
    ]
}

async fn find_row<T: DeserializeOwned + Send + Sync>(
    db: &MongoDb,
    col: &'static str,
    filter: Document,
) -> Result<Option<T>> {
    db.col::<T>(col)
        .find_one(filter)
        .await
        .map_err(|_| create_database_error!("find_one", col))
}

/// A row that does not decode fails the whole read, so that nobody is left
/// out of a list unnoticed
async fn find_rows<T: DeserializeOwned + Unpin + Send + Sync>(
    db: &MongoDb,
    col: &'static str,
    filter: Document,
) -> Result<Vec<T>> {
    db.col::<T>(col)
        .find(filter)
        .sort(doc! { "created_at": 1_i32, "_id": 1_i32 })
        .await
        .map_err(|_| create_database_error!("find", col))?
        .try_collect()
        .await
        .map_err(|_| create_database_error!("find", col))
}

/// Insert, or false when a unique value is taken
async fn insert_row(db: &MongoDb, col: &'static str, row: Document) -> Result<bool> {
    match db.col::<Document>(col).insert_one(row).await {
        Ok(_) => Ok(true),
        Err(error) if is_duplicate_key(&error) => Ok(false),
        Err(_) => Err(create_database_error!("insert_one", col)),
    }
}

/// Whether a row matched
async fn update_row(
    db: &MongoDb,
    col: &'static str,
    filter: Document,
    update: impl Into<UpdateModifications>,
) -> Result<bool> {
    db.col::<Document>(col)
        .update_one(filter, update)
        .await
        .map(|result| result.matched_count == 1)
        .map_err(|_| create_database_error!("update_one", col))
}

/// The row after the update, if one matched
async fn change_row<T: DeserializeOwned + Send + Sync>(
    db: &MongoDb,
    col: &'static str,
    filter: Document,
    update: impl Into<UpdateModifications>,
) -> Result<Option<T>> {
    db.col::<T>(col)
        .find_one_and_update(filter, update)
        .return_document(ReturnDocument::After)
        .await
        .map_err(|_| create_database_error!("find_one_and_update", col))
}

async fn count_rows(db: &MongoDb, col: &'static str, filter: Document) -> Result<u64> {
    db.col::<Document>(col)
        .count_documents(filter)
        .await
        .map_err(|_| create_database_error!("count_documents", col))
}

async fn delete_rows(db: &MongoDb, col: &'static str, filter: Document) -> Result<u64> {
    db.col::<Document>(col)
        .delete_many(filter)
        .await
        .map(|result| result.deleted_count)
        .map_err(|_| create_database_error!("delete_many", col))
}

#[async_trait]
impl AbstractTv for MongoDb {
    async fn insert_tv_server(&self, server: &TvServer) -> Result<bool> {
        insert_row(self, SERVERS, document(server)?).await
    }

    async fn fetch_tv_server(&self, id: &str) -> Result<TvServer> {
        find_row(self, SERVERS, doc! { "_id": id })
            .await?
            .ok_or_else(|| create_error!(NotFound))
    }

    async fn fetch_tv_server_by_credential(
        &self,
        credential_hash: &str,
    ) -> Result<Option<TvServer>> {
        find_row(self, SERVERS, doc! { "credential_hash": credential_hash }).await
    }

    async fn fetch_tv_servers_by_owner(&self, user_id: &str) -> Result<Vec<TvServer>> {
        find_rows(self, SERVERS, doc! { "owner_id": user_id }).await
    }

    async fn fetch_tv_servers(&self, ids: &[String]) -> Result<Vec<TvServer>> {
        find_rows(self, SERVERS, doc! { "_id": { "$in": ids } }).await
    }

    async fn fetch_all_tv_servers(&self) -> Result<Vec<TvServer>> {
        find_rows(self, SERVERS, doc! {}).await
    }

    async fn count_tv_servers(&self) -> Result<u64> {
        count_rows(self, SERVERS, doc! {}).await
    }

    async fn set_tv_server_name(&self, id: &str, name: &str) -> Result<()> {
        update_row(
            self,
            SERVERS,
            doc! { "_id": id },
            doc! { "$set": { "name": name } },
        )
        .await
        .map(|_| ())
    }

    async fn set_tv_server_state(
        &self,
        id: &str,
        from: &[TvServerState],
        to: TvServerState,
    ) -> Result<Option<TvServer>> {
        change_row(
            self,
            SERVERS,
            doc! { "_id": id, "state": { "$in": stored(&from)? } },
            doc! { "$set": { "state": stored(&to)? } },
        )
        .await
    }

    /// A pipeline update, so that `acked_version` is worked out from the row
    /// as it is at the moment of the write
    async fn record_tv_checkin(
        &self,
        id: &str,
        record: &TvCheckInRecord,
    ) -> Result<Option<TvServer>> {
        let mut set = doc! {
            "last_seen": record.now,
            "version": literal(&record.version),
            "acked_version": { "$max": [
                "$acked_version",
                { "$min": [record.applied_version, "$desired_version"] },
            ] },
        };
        if let Some(ip) = &record.observed_ip {
            set.insert("desired_ip", literal(ip));
        }
        // A pipeline removes the field that is set to `$$REMOVE`
        set.insert(
            "port",
            record
                .port
                .map_or(Bson::String("$$REMOVE".to_string()), Bson::Int32),
        );
        change_row(
            self,
            SERVERS,
            doc! { "_id": id },
            vec![doc! { "$set": set }],
        )
        .await
    }

    async fn advance_tv_desired(
        &self,
        id: &str,
        expected_version: i64,
        digest: &str,
    ) -> Result<Option<TvServer>> {
        change_row(
            self,
            SERVERS,
            doc! { "_id": id, "desired_version": expected_version },
            doc! {
                "$inc": { "desired_version": 1_i64 },
                "$set": { "desired_digest": digest },
            },
        )
        .await
    }

    async fn claim_tv_dns(&self, id: &str, now: i64, stale_before: i64) -> Result<bool> {
        update_row(
            self,
            SERVERS,
            doc! { "_id": id, "$or": claimable("dns_claimed_at", stale_before) },
            doc! { "$set": { "dns_claimed_at": now } },
        )
        .await
    }

    async fn release_tv_dns(&self, id: &str, claimed_at: i64) -> Result<()> {
        update_row(
            self,
            SERVERS,
            doc! { "_id": id, "dns_claimed_at": claimed_at },
            doc! { "$unset": { "dns_claimed_at": "" } },
        )
        .await
        .map(|_| ())
    }

    async fn set_tv_probe(&self, id: &str, claimed_at: i64, probe: &TvProbe) -> Result<bool> {
        update_row(
            self,
            SERVERS,
            doc! { "_id": id, "dns_claimed_at": claimed_at },
            doc! { "$set": { "probe": stored(probe)? } },
        )
        .await
    }

    async fn set_tv_applied_ip(&self, id: &str, claimed_at: i64, ip: Option<&str>) -> Result<bool> {
        let update = match ip {
            Some(ip) => doc! { "$set": { "applied_ip": ip } },
            None => doc! { "$unset": { "applied_ip": "" } },
        };
        update_row(
            self,
            SERVERS,
            doc! { "_id": id, "dns_claimed_at": claimed_at },
            update,
        )
        .await
    }

    /// A pipeline update: the old notice of this kind goes and the new one
    /// comes in one write, so two at once cannot leave two of a kind
    async fn put_tv_notice(&self, id: &str, notice: &TvNotice) -> Result<()> {
        let kind = stored(&notice.kind)?;
        let same_kind = doc! { "$eq": ["$$row.kind", literal(kind.clone())] };
        let newer = doc! { "$filter": {
            "input": "$notices",
            "as": "row",
            "cond": { "$and": [same_kind, { "$gt": ["$$row.at", notice.at] }] },
        } };
        let others = doc! { "$filter": {
            "input": "$notices",
            "as": "row",
            "cond": { "$ne": ["$$row.kind", literal(kind)] },
        } };
        update_row(
            self,
            SERVERS,
            doc! { "_id": id },
            vec![doc! { "$set": { "notices": { "$cond": [
                { "$gt": [{ "$size": newer }, 0_i32] },
                "$notices",
                { "$concatArrays": [others, [literal(stored(notice)?)]] },
            ] } } }],
        )
        .await
        .map(|_| ())
    }

    async fn clear_tv_notices(&self, id: &str) -> Result<()> {
        update_row(
            self,
            SERVERS,
            doc! { "_id": id },
            doc! { "$set": { "notices": [] } },
        )
        .await
        .map(|_| ())
    }

    async fn set_tv_server_key(&self, id: &str, spki: &str, fingerprint: &str) -> Result<bool> {
        update_row(
            self,
            SERVERS,
            doc! { "_id": id },
            doc! { "$set": { "public_key": spki, "key_fingerprint": fingerprint } },
        )
        .await
    }

    /// The server row goes last: if this stops halfway the row is still there
    /// to delete it by
    async fn delete_tv_server(&self, id: &str) -> Result<()> {
        delete_rows(self, SHARES, doc! { "_id.server": id }).await?;
        delete_rows(self, REQUESTS, doc! { "server_id": id }).await?;
        delete_rows(self, SERVERS, doc! { "_id": id }).await?;
        Ok(())
    }

    async fn fetch_tv_share(&self, server_id: &str, user_id: &str) -> Result<Option<TvShare>> {
        find_row(self, SHARES, doc! { "_id": share_id(server_id, user_id) }).await
    }

    async fn fetch_tv_shares_by_server(&self, server_id: &str) -> Result<Vec<TvShare>> {
        find_rows(self, SHARES, doc! { "_id.server": server_id }).await
    }

    async fn fetch_tv_shares_by_user(&self, user_id: &str) -> Result<Vec<TvShare>> {
        find_rows(self, SHARES, doc! { "_id.user": user_id }).await
    }

    /// One filtered upsert: it replaces a removed row or inserts. While a
    /// pending or accepted row exists the filter misses and the insert hits
    /// the stored `_id`; that duplicate key is the refusal.
    async fn invite_tv_share(&self, share: &TvShare) -> Result<bool> {
        let row = document(share)?;
        // Only a stored row has a grant id at this point
        let owes_removal = doc! { "$cond": [
            { "$eq": [{ "$type": "$grant_id" }, "missing"] },
            share.owes_removal,
            true,
        ] };
        let result = self
            .col::<Document>(SHARES)
            .update_one(
                doc! {
                    "_id": share_id(&share.id.server, &share.id.user),
                    "state": stored(&TvShareState::Removed)?,
                },
                vec![doc! { "$replaceWith": { "$mergeObjects": [
                    literal(row),
                    { "owes_removal": owes_removal },
                ] } }],
            )
            .upsert(true)
            .await;
        match result {
            Ok(_) => Ok(true),
            Err(error) if is_duplicate_key(&error) => Ok(false),
            Err(_) => Err(create_database_error!("update_one", SHARES)),
        }
    }

    async fn accept_tv_share(&self, server_id: &str, user_id: &str) -> Result<Option<TvShare>> {
        change_row(
            self,
            SHARES,
            doc! {
                "_id": share_id(server_id, user_id),
                "state": stored(&TvShareState::Pending)?,
            },
            doc! { "$set": { "state": stored(&TvShareState::Accepted)? } },
        )
        .await
    }

    async fn set_tv_share_libraries(
        &self,
        server_id: &str,
        user_id: &str,
        libraries: &[String],
    ) -> Result<bool> {
        update_row(
            self,
            SHARES,
            doc! {
                "_id": share_id(server_id, user_id),
                "state": { "$in": stored(&[TvShareState::Pending, TvShareState::Accepted])? },
            },
            doc! { "$set": { "libraries": libraries } },
        )
        .await
    }

    /// Removing and deleting are two statements. Each one names the state it
    /// is for, so a share accepted between them is never deleted: neither
    /// matches it, and the next round marks it removed.
    async fn end_tv_share(&self, server_id: &str, user_id: &str) -> Result<bool> {
        let id = share_id(server_id, user_id);
        let pending = stored(&TvShareState::Pending)?;
        let accepted = stored(&TvShareState::Accepted)?;
        let removed = stored(&TvShareState::Removed)?;

        for _ in 0..ATTEMPTS {
            if update_row(
                self,
                SHARES,
                doc! {
                    "_id": id.clone(),
                    "$or": [
                        { "state": accepted.clone() },
                        { "state": pending.clone(), "owes_removal": true },
                    ],
                },
                doc! {
                    "$set": { "state": removed.clone(), "owes_removal": true },
                    "$unset": { "removed_in": "" },
                },
            )
            .await?
            {
                return Ok(true);
            }

            let deleted = delete_rows(
                self,
                SHARES,
                doc! {
                    "_id": id.clone(),
                    "state": pending.clone(),
                    "owes_removal": { "$ne": true },
                },
            )
            .await?;
            if deleted == 1 {
                return Ok(true);
            }

            // Nothing matched: there is nothing to end, or the share changed
            // between the two statements
            match self.fetch_tv_share(server_id, user_id).await? {
                Some(share) if share.state != TvShareState::Removed => continue,
                _ => return Ok(false),
            }
        }
        Err(create_database_error!("update_one", SHARES))
    }

    async fn stamp_tv_removed(
        &self,
        server_id: &str,
        removed: &[(String, String)],
        version: i64,
    ) -> Result<()> {
        // An empty `$or` is an error
        if removed.is_empty() {
            return Ok(());
        }
        let grants: Vec<Document> = removed
            .iter()
            .map(|(user_id, grant_id)| {
                doc! { "_id": share_id(server_id, user_id), "grant_id": grant_id }
            })
            .collect();
        self.col::<Document>(SHARES)
            .update_many(
                doc! {
                    "$or": grants,
                    "state": stored(&TvShareState::Removed)?,
                    "removed_in": Bson::Null,
                },
                doc! { "$set": { "removed_in": version } },
            )
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("update_many", SHARES))
    }

    async fn confirm_tv_removed(&self, server_id: &str, acked_version: i64) -> Result<u64> {
        delete_rows(
            self,
            SHARES,
            doc! {
                "_id.server": server_id,
                "state": stored(&TvShareState::Removed)?,
                // Never matches a row without the field
                "removed_in": { "$lte": acked_version },
            },
        )
        .await
    }

    /// One filtered upsert, as in `invite_tv_share`: a duplicate key means a
    /// live row with this id
    async fn insert_tv_request(&self, request: &TvRequest) -> Result<TvRequest> {
        let row = expiring(request, request.expires_at)?;
        for _ in 0..ATTEMPTS {
            let result = self
                .col::<Document>(REQUESTS)
                .replace_one(
                    doc! { "_id": &request.id, "expires_at": { "$lte": request.created_at } },
                    row.clone(),
                )
                .upsert(true)
                .await;
            match result {
                Ok(_) => return Ok(request.clone()),
                Err(error) if is_duplicate_key(&error) => {
                    // `None` when it was deleted since: insert again
                    if let Some(stored) =
                        find_row(self, REQUESTS, doc! { "_id": &request.id }).await?
                    {
                        return Ok(stored);
                    }
                }
                Err(_) => return Err(create_database_error!("replace_one", REQUESTS)),
            }
        }
        Err(create_database_error!("replace_one", REQUESTS))
    }

    async fn fetch_tv_request(&self, id: &str) -> Result<Option<TvRequest>> {
        find_row(
            self,
            REQUESTS,
            doc! { "_id": id, "expires_at": { "$gt": now_ms() } },
        )
        .await
    }

    async fn fetch_open_tv_requests(&self, server_id: &str, now: i64) -> Result<Vec<TvRequest>> {
        find_rows(
            self,
            REQUESTS,
            doc! {
                "server_id": server_id,
                "outcome": Bson::Null,
                "expires_at": { "$gt": now },
            },
        )
        .await
    }

    async fn finish_tv_request(
        &self,
        server_id: &str,
        id: &str,
        outcome: TvRequestOutcome,
        sessions: Option<Vec<TvSessionInfo>>,
    ) -> Result<bool> {
        let mut update = doc! {};
        let mut set = doc! { "outcome": stored(&outcome)? };
        match &sessions {
            Some(sessions) => {
                set.insert("sessions", stored(sessions)?);
            }
            None => {
                update.insert("$unset", doc! { "sessions": "" });
            }
        }
        update.insert("$set", set);
        update_row(
            self,
            REQUESTS,
            doc! {
                "_id": id,
                "server_id": server_id,
                "outcome": Bson::Null,
                "expires_at": { "$gt": now_ms() },
            },
            update,
        )
        .await
    }

    async fn delete_tv_requests_for_device(&self, device_id: &str) -> Result<()> {
        delete_rows(self, REQUESTS, doc! { "device_id": device_id })
            .await
            .map(|_| ())
    }

    async fn delete_tv_requests_for_user(&self, user_id: &str) -> Result<()> {
        delete_rows(self, REQUESTS, doc! { "user_id": user_id })
            .await
            .map(|_| ())
    }

    async fn insert_tv_pairing(&self, pairing: &TvPairing) -> Result<bool> {
        // An expired row holds on to its code until the TTL index gets to it
        delete_rows(
            self,
            PAIRINGS,
            doc! {
                "$or": [{ "_id": &pairing.id }, { "code_hash": &pairing.code_hash }],
                "expires_at": { "$lte": pairing.created_at },
            },
        )
        .await?;
        insert_row(self, PAIRINGS, expiring(pairing, pairing.expires_at)?).await
    }

    async fn count_live_tv_pairings(&self, kind: TvPairingKind, now: i64) -> Result<u64> {
        count_rows(
            self,
            PAIRINGS,
            doc! { "kind": stored(&kind)?, "expires_at": { "$gt": now } },
        )
        .await
    }

    async fn fetch_tv_pairing_by_code(
        &self,
        code_hash: &str,
        now: i64,
    ) -> Result<Option<TvPairing>> {
        find_row(
            self,
            PAIRINGS,
            doc! {
                "code_hash": code_hash,
                "state": stored(&TvPairingState::Waiting)?,
                "expires_at": { "$gt": now },
            },
        )
        .await
    }

    async fn fetch_tv_pairing(&self, id: &str, now: i64) -> Result<Option<TvPairing>> {
        find_row(
            self,
            PAIRINGS,
            doc! { "_id": id, "expires_at": { "$gt": now } },
        )
        .await
    }

    async fn decide_tv_pairing(
        &self,
        code_hash: &str,
        now: i64,
        approved_by: Option<&str>,
        name: Option<&str>,
    ) -> Result<Option<TvPairing>> {
        let state = if approved_by.is_some() {
            TvPairingState::Approved
        } else {
            TvPairingState::Denied
        };
        let text = |value: Option<&str>| match value {
            Some(value) => Bson::Document(literal(value)),
            None => Bson::String("$$REMOVE".to_string()),
        };
        change_row(
            self,
            PAIRINGS,
            doc! {
                "code_hash": code_hash,
                "state": stored(&TvPairingState::Waiting)?,
                "expires_at": { "$gt": now },
            },
            vec![doc! { "$set": {
                "state": literal(stored(&state)?),
                "approved_by": text(approved_by),
                "name": text(name),
                "code_hash": { "$concat": ["used:", "$_id"] },
            } }],
        )
        .await
    }

    async fn claim_tv_pairing(
        &self,
        id: &str,
        poll_secret_hash: &str,
        now: i64,
    ) -> Result<Option<TvPairing>> {
        self.col::<TvPairing>(PAIRINGS)
            .find_one_and_delete(doc! {
                "_id": id,
                "poll_secret_hash": poll_secret_hash,
                "state": stored(&TvPairingState::Approved)?,
                "expires_at": { "$gt": now },
            })
            .await
            .map_err(|_| create_database_error!("find_one_and_delete", PAIRINGS))
    }

    async fn delete_tv_pairings_for_user(&self, user_id: &str) -> Result<()> {
        delete_rows(self, PAIRINGS, doc! { "approved_by": user_id })
            .await
            .map(|_| ())
    }

    async fn insert_tv_device(&self, device: &TvDevice) -> Result<bool> {
        insert_row(self, DEVICES, document(device)?).await
    }

    async fn fetch_tv_device(&self, id: &str) -> Result<Option<TvDevice>> {
        find_row(self, DEVICES, doc! { "_id": id }).await
    }

    async fn fetch_tv_devices(&self, ids: &[String]) -> Result<Vec<TvDevice>> {
        find_rows(self, DEVICES, doc! { "_id": { "$in": ids } }).await
    }

    async fn fetch_tv_device_by_credential(
        &self,
        credential_hash: &str,
    ) -> Result<Option<TvDevice>> {
        find_row(self, DEVICES, doc! { "credential_hash": credential_hash }).await
    }

    async fn fetch_tv_device_by_session(&self, session_id: &str) -> Result<Option<TvDevice>> {
        find_row(self, DEVICES, doc! { "session_id": session_id }).await
    }

    async fn fetch_tv_devices_by_user(&self, user_id: &str) -> Result<Vec<TvDevice>> {
        find_rows(self, DEVICES, doc! { "user_id": user_id }).await
    }

    async fn touch_tv_device(&self, id: &str, now: i64) -> Result<()> {
        update_row(
            self,
            DEVICES,
            doc! { "_id": id },
            doc! { "$set": { "last_seen": now } },
        )
        .await
        .map(|_| ())
    }

    async fn delete_tv_device(&self, id: &str, user_id: &str) -> Result<bool> {
        delete_rows(self, DEVICES, doc! { "_id": id, "user_id": user_id })
            .await
            .map(|deleted| deleted == 1)
    }

    async fn delete_tv_devices_by_user(&self, user_id: &str) -> Result<u64> {
        delete_rows(self, DEVICES, doc! { "user_id": user_id }).await
    }

    async fn fetch_tv_certificate(&self, server_id: &str) -> Result<Option<TvCertificate>> {
        find_row(self, CERTIFICATES, doc! { "_id": server_id }).await
    }

    async fn save_tv_certificate(&self, certificate: &TvCertificate) -> Result<()> {
        for _ in 0..ATTEMPTS {
            let result = self
                .col::<TvCertificate>(CERTIFICATES)
                .replace_one(doc! { "_id": &certificate.id }, certificate)
                .upsert(true)
                .await;
            match result {
                Ok(_) => return Ok(()),
                // Another first save got in between; replace it
                Err(error) if is_duplicate_key(&error) => continue,
                Err(_) => break,
            }
        }
        Err(create_database_error!("replace_one", CERTIFICATES))
    }

    async fn fetch_all_tv_certificates(&self) -> Result<Vec<TvCertificate>> {
        find_rows(self, CERTIFICATES, doc! {}).await
    }

    async fn claim_tv_certificate(
        &self,
        server_id: &str,
        now: i64,
        stale_before: i64,
    ) -> Result<bool> {
        update_row(
            self,
            CERTIFICATES,
            doc! { "_id": server_id, "$or": claimable("claimed_at", stale_before) },
            doc! { "$set": { "claimed_at": now } },
        )
        .await
    }

    async fn finish_tv_certificate(
        &self,
        claimed_at: i64,
        certificate: &TvCertificate,
    ) -> Result<bool> {
        let row = TvCertificate {
            claimed_at: None,
            ..certificate.clone()
        };
        self.col::<TvCertificate>(CERTIFICATES)
            .replace_one(
                doc! { "_id": &certificate.id, "claimed_at": claimed_at },
                &row,
            )
            .await
            .map(|result| result.matched_count == 1)
            .map_err(|_| create_database_error!("replace_one", CERTIFICATES))
    }

    async fn count_tv_certificates_since(&self, since: i64) -> Result<u64> {
        count_rows(self, CERTIFICATES, doc! { "counted_at": { "$gte": since } }).await
    }

    async fn delete_tv_certificate(&self, server_id: &str) -> Result<()> {
        delete_rows(self, CERTIFICATES, doc! { "_id": server_id })
            .await
            .map(|_| ())
    }
}
