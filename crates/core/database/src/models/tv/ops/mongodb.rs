use bson::{to_bson, to_document, Bson, Document};
use futures::TryStreamExt;
use mongodb::options::{ReturnDocument, UpdateModifications};
use revolt_result::Result;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::{
    now_ms, MongoDb, TvCertState, TvCertificate, TvCertificateRequest, TvCheckInRecord,
    TvComputerChange, TvDevice, TvLibrary, TvNotice, TvNoticeKind, TvPairing, TvPairingKind,
    TvPairingState, TvProbe, TvReplaces, TvRequest, TvRequestOutcome, TvServer, TvServerState,
    TvSessionInfo, TvShare, TvShareKey, TvShareState, TV_ORDER_SPACING_MS, TV_REPLACED_KEPT,
};

use super::{AbstractTv, CHECK_SPACING_MS};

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

/// A field of a pipeline update: the value, or no field for `None`
fn optional<T: Serialize>(value: &Option<T>) -> Result<Bson> {
    Ok(match value {
        Some(value) => Bson::Document(literal(stored(value)?)),
        None => Bson::String("$$REMOVE".to_string()),
    })
}

/// The notices of a server with this one in place of the one of its kind,
/// unless that one is newer
fn with_notice(notice: &TvNotice) -> Result<Document> {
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
    Ok(doc! { "$cond": [
        { "$gt": [{ "$size": newer }, 0_i32] },
        "$notices",
        { "$concatArrays": [others, [literal(stored(notice)?)]] },
    ] })
}

fn share_id(server_id: &str, user_id: &str) -> Document {
    doc! { "server": server_id, "user": user_id }
}

/// Unlink the server that matches, if it is not unlinked yet
async fn unlink_row(db: &MongoDb, mut filter: Document) -> Result<bool> {
    let deleting = stored(&TvServerState::Deleting)?;
    filter.insert("state", doc! { "$ne": deleting.clone() });
    update_row(
        db,
        SERVERS,
        filter,
        doc! {
            "$set": { "state": deleting, "desired_digest": "" },
            "$inc": { "desired_version": 1_i64 },
            "$unset": { "desired_ip": "", "probe": "" },
        },
    )
    .await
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

/// Every row of a collection that decodes. Of the others only the id is
/// logged, so that one bad row does not stop the work on all the rest.
async fn find_readable<T: DeserializeOwned>(db: &MongoDb, col: &'static str) -> Result<Vec<T>> {
    let rows: Vec<Document> = find_rows(db, col, doc! {}).await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let id = row.get_str("_id").unwrap_or("without an id").to_string();
            let row = bson::from_document(row).ok();
            if row.is_none() {
                log::error!("Could not read a row of {col}: {id}");
            }
            row
        })
        .collect())
}

/// The `_id` of every row that matches, whether or not the rest decodes
async fn find_ids<T: DeserializeOwned + Unpin + Send + Sync>(
    db: &MongoDb,
    col: &'static str,
    filter: Document,
) -> Result<Vec<T>> {
    #[derive(Deserialize)]
    struct Id<T> {
        #[serde(rename = "_id")]
        id: T,
    }

    let rows: Vec<Id<T>> = db
        .col::<Id<T>>(col)
        .find(filter)
        .projection(doc! { "_id": 1_i32 })
        .sort(doc! { "created_at": 1_i32, "_id": 1_i32 })
        .await
        .map_err(|_| create_database_error!("find", col))?
        .try_collect()
        .await
        .map_err(|_| create_database_error!("find", col))?;
    Ok(rows.into_iter().map(|row| row.id).collect())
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
        // The index only knows the credentials in use
        if self.is_tv_credential_taken(&server.credential_hash).await? {
            return Ok(false);
        }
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

    /// One read: a credential moves from one field to the other in one write,
    /// so this finds it in either
    async fn is_tv_credential_taken(&self, credential_hash: &str) -> Result<bool> {
        let known = doc! { "$or": [
            { "credential_hash": credential_hash },
            { "replaced_credentials": credential_hash },
        ] };
        count_rows(self, SERVERS, known).await.map(|rows| rows > 0)
    }

    async fn is_tv_credential_replaced(&self, credential_hash: &str) -> Result<bool> {
        let replaced = doc! {
            "replaced_credentials": credential_hash,
            "state": { "$ne": stored(&TvServerState::Deleting)? },
        };
        count_rows(self, SERVERS, replaced)
            .await
            .map(|rows| rows > 0)
    }

    async fn fetch_tv_servers_by_owner(&self, user_id: &str) -> Result<Vec<TvServer>> {
        find_rows(self, SERVERS, doc! { "owner_id": user_id }).await
    }

    async fn fetch_tv_server_ids_by_owner(&self, user_id: &str) -> Result<Vec<String>> {
        find_ids(self, SERVERS, doc! { "owner_id": user_id }).await
    }

    async fn fetch_tv_servers(&self, ids: &[String]) -> Result<Vec<TvServer>> {
        find_rows(self, SERVERS, doc! { "_id": { "$in": ids } }).await
    }

    async fn fetch_all_tv_servers(&self) -> Result<Vec<TvServer>> {
        find_readable(self, SERVERS).await
    }

    async fn count_tv_servers(&self) -> Result<u64> {
        let withdrawn = doc! {
            "state": stored(&TvServerState::Deleting)?,
            "applied_ip": Bson::Null,
        };
        count_rows(self, SERVERS, doc! { "$nor": [withdrawn] }).await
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
        if to == TvServerState::Deleting {
            return Err(create_error!(InvalidOperation));
        }
        change_row(
            self,
            SERVERS,
            doc! { "_id": id, "state": { "$in": stored(&from)? } },
            doc! { "$set": { "state": stored(&to)? } },
        )
        .await
    }

    async fn unlink_tv_server(&self, id: &str) -> Result<bool> {
        unlink_row(self, doc! { "_id": id }).await
    }

    async fn unlink_tv_server_by_credential(
        &self,
        id: &str,
        credential_hash: &str,
    ) -> Result<bool> {
        unlink_row(self, doc! { "_id": id, "credential_hash": credential_hash }).await
    }

    /// The write alone decides about this server. Whether the new credential
    /// is taken is read before it, and the unique index refuses one that a
    /// server has in use.
    async fn replace_tv_computer(
        &self,
        id: &str,
        owner_id: &str,
        approved_hash: &str,
        change: &TvComputerChange,
    ) -> Result<bool> {
        if self.is_tv_credential_taken(&change.credential_hash).await? {
            return Ok(false);
        }
        let result = self
            .col::<Document>(SERVERS)
            .update_one(
                doc! {
                    "_id": id,
                    "owner_id": owner_id,
                    "state": { "$in": stored(&[TvServerState::Pending, TvServerState::Active])? },
                    "credential_hash": approved_hash,
                },
                doc! {
                    "$set": {
                        "credential_hash": &change.credential_hash,
                        "public_key": &change.public_key,
                        "key_fingerprint": &change.key_fingerprint,
                        "state": stored(&TvServerState::Pending)?,
                        "desired_digest": "",
                        "acked_version": 0_i64,
                        "version": "",
                        "replaced_at": change.now,
                    },
                    "$inc": { "desired_version": 1_i64 },
                    "$unset": {
                        "port": "",
                        "desired_ip": "",
                        "probe": "",
                        "last_seen": "",
                        "problem": "",
                        "high_port_changed_at": "",
                    },
                    "$pull": { "notices": { "kind": stored(&TvNoticeKind::NewKeyWaiting)? } },
                    "$push": { "replaced_credentials": {
                        "$each": [approved_hash],
                        "$slice": -(TV_REPLACED_KEPT as i64),
                    } },
                },
            )
            .await;
        match result {
            Ok(result) => Ok(result.matched_count == 1),
            Err(error) if is_duplicate_key(&error) => Ok(false),
            Err(_) => Err(create_database_error!("update_one", SERVERS)),
        }
    }

    /// A pipeline update, so that the versions are worked out from the row as
    /// it is at the moment of the write. They stay in one `$set`: every
    /// expression in it reads the row as it was before any of them.
    async fn record_tv_checkin(
        &self,
        id: &str,
        credential_hash: &str,
        record: &TvCheckInRecord,
    ) -> Result<Option<TvServer>> {
        let ahead = doc! { "$gt": [record.applied_version, "$desired_version"] };
        let mut set = doc! {
            "last_seen": record.now,
            "version": literal(&record.version),
            "acked_version": { "$cond": [
                ahead.clone(),
                "$acked_version",
                { "$max": ["$acked_version", record.applied_version] },
            ] },
            "desired_version": { "$cond": [
                ahead,
                record.applied_version.saturating_add(1),
                "$desired_version",
            ] },
        };
        if let Some(ip) = &record.observed_ip {
            let linked = doc! { "$ne": ["$state", stored(&TvServerState::Deleting)?] };
            let changed = doc! { "$and": [
                linked.clone(),
                { "$eq": [{ "$type": "$desired_ip" }, "string"] },
                { "$ne": ["$desired_ip", literal(ip)] },
            ] };
            let notice = TvNotice {
                kind: TvNoticeKind::NetworkChanged,
                at: record.now,
            };
            set.insert(
                "desired_ip",
                doc! { "$cond": [linked, literal(ip), "$desired_ip"] },
            );
            set.insert(
                "notices",
                doc! { "$cond": [changed, with_notice(&notice)?, "$notices"] },
            );
        }
        set.insert("port", optional(&record.port)?);
        set.insert("problem", optional(&record.problem)?);
        if record.check_now {
            let soonest = doc! { "$add": ["$probe.checked_at", CHECK_SPACING_MS] };
            set.insert(
                "probe",
                doc! { "$cond": [
                    { "$eq": [{ "$type": "$probe" }, "object"] },
                    { "$mergeObjects": [
                        "$probe",
                        { "next_at": { "$min": ["$probe.next_at", soonest] } },
                    ] },
                    "$$REMOVE",
                ] },
            );
        }
        change_row(
            self,
            SERVERS,
            doc! { "_id": id, "credential_hash": credential_hash },
            vec![doc! { "$set": set }],
        )
        .await
    }

    async fn change_tv_high_port(
        &self,
        id: &str,
        from: i32,
        to: i32,
        now: i64,
        changed_before: i64,
    ) -> Result<bool> {
        update_row(
            self,
            SERVERS,
            doc! {
                "_id": id,
                "high_port": from,
                "$or": [
                    { "high_port_changed_at": Bson::Null },
                    { "high_port_changed_at": { "$lt": changed_before } },
                ],
            },
            doc! { "$set": { "high_port": to, "high_port_changed_at": now } },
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

    async fn set_tv_probe(
        &self,
        checked: &TvServer,
        claimed_at: i64,
        probe: &TvProbe,
    ) -> Result<bool> {
        update_row(
            self,
            SERVERS,
            doc! {
                "_id": &checked.id,
                "credential_hash": &checked.credential_hash,
                "key_fingerprint": &checked.key_fingerprint,
                "dns_claimed_at": claimed_at,
                "state": { "$ne": stored(&TvServerState::Deleting)? },
            },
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
        update_row(
            self,
            SERVERS,
            doc! { "_id": id },
            vec![doc! { "$set": { "notices": with_notice(notice)? } }],
        )
        .await
        .map(|_| ())
    }

    async fn clear_tv_notices(&self, id: &str) -> Result<()> {
        update_row(
            self,
            SERVERS,
            doc! { "_id": id },
            doc! { "$set": { "notices": [] }, "$unset": { "replaced_at": "" } },
        )
        .await
        .map(|_| ())
    }

    async fn set_tv_server_key(
        &self,
        id: &str,
        expected_fingerprint: &str,
        spki: &str,
        fingerprint: &str,
    ) -> Result<bool> {
        update_row(
            self,
            SERVERS,
            doc! { "_id": id, "key_fingerprint": expected_fingerprint },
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

    async fn fetch_tv_share_keys_by_user(&self, user_id: &str) -> Result<Vec<TvShareKey>> {
        find_ids(self, SHARES, doc! { "_id.user": user_id }).await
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
        let removed = stored(&TvShareState::Removed)?;

        for _ in 0..ATTEMPTS {
            // A state this version does not know is ended like an accepted one
            if update_row(
                self,
                SHARES,
                doc! {
                    "_id": id.clone(),
                    "$or": [
                        { "state": { "$nin": [pending.clone(), removed.clone()] } },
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
            // between the two statements. Counted, so that a row that cannot
            // be read does not get in the way.
            let live = doc! { "_id": id.clone(), "state": { "$ne": removed.clone() } };
            if count_rows(self, SHARES, live).await? == 0 {
                return Ok(false);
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
        libraries: Option<Vec<TvLibrary>>,
    ) -> Result<bool> {
        let mut set = doc! { "outcome": stored(&outcome)? };
        let mut unset = doc! {};
        match &sessions {
            Some(sessions) => set.insert("sessions", stored(sessions)?),
            None => unset.insert("sessions", ""),
        };
        match &libraries {
            Some(libraries) => set.insert("libraries", stored(libraries)?),
            None => unset.insert("libraries", ""),
        };
        let mut update = doc! { "$set": set };
        // An empty `$unset` is an error on older servers
        if !unset.is_empty() {
            update.insert("$unset", unset);
        }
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

    async fn delete_tv_requests_for_server(&self, server_id: &str) -> Result<()> {
        delete_rows(self, REQUESTS, doc! { "server_id": server_id })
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
        approved_by: Option<(&str, &str)>,
        name: Option<&str>,
        replaces: Option<&TvReplaces>,
    ) -> Result<Option<TvPairing>> {
        let state = if approved_by.is_some() {
            TvPairingState::Approved
        } else {
            TvPairingState::Denied
        };
        let replaces = replaces.filter(|_| approved_by.is_some());
        let (approved_by, approved_session) = approved_by.unzip();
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
                "approved_by": optional(&approved_by)?,
                "approved_session": optional(&approved_session)?,
                "name": optional(&name)?,
                "replaces": optional(&replaces)?,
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

    async fn insert_tv_certificate(&self, certificate: &TvCertificate) -> Result<bool> {
        insert_row(self, CERTIFICATES, document(certificate)?).await
    }

    async fn request_tv_certificate(
        &self,
        server_id: &str,
        expected_fingerprint: &str,
        request: &TvCertificateRequest,
    ) -> Result<bool> {
        let same_key = request.key_fingerprint == expected_fingerprint;
        let current: Bson = if same_key {
            "$next_attempt_at".into()
        } else {
            let latest = request.next_attempt_at.saturating_add(TV_ORDER_SPACING_MS);
            doc! { "$min": ["$next_attempt_at", latest] }.into()
        };
        let mut set = doc! {
            "state": literal(stored(&request.state)?),
            "csr": literal(&request.csr),
            "key_fingerprint": literal(&request.key_fingerprint),
            "pending_csr": optional(&request.pending_csr)?,
            "pending_key": optional(&request.pending_key)?,
            "pending_fingerprint": optional(&request.pending_fingerprint)?,
            "attempts": request.attempts,
            "next_attempt_at": { "$max": [request.next_attempt_at, current] },
        };
        if !same_key {
            for field in ["chain_pem", "serial", "not_after", "renew_at", "issued_at"] {
                set.insert(field, "$$REMOVE");
            }
        }
        update_row(
            self,
            CERTIFICATES,
            doc! { "_id": server_id, "key_fingerprint": expected_fingerprint },
            vec![doc! { "$set": set }],
        )
        .await
    }

    async fn clear_tv_waiting_key(&self, server_id: &str) -> Result<()> {
        let waiting = literal(stored(&TvCertState::WaitingOwner)?);
        let before = doc! { "$cond": [
            { "$eq": [{ "$type": "$chain_pem" }, "string"] },
            literal(stored(&TvCertState::Issued)?),
            literal(stored(&TvCertState::Queued)?),
        ] };
        update_row(
            self,
            CERTIFICATES,
            doc! { "_id": server_id },
            vec![doc! { "$set": {
                "state": { "$cond": [{ "$eq": ["$state", waiting] }, before, "$state"] },
                "pending_csr": "$$REMOVE",
                "pending_key": "$$REMOVE",
                "pending_fingerprint": "$$REMOVE",
            } }],
        )
        .await
        .map(|_| ())
    }

    async fn fetch_all_tv_certificates(&self) -> Result<Vec<TvCertificate>> {
        find_readable(self, CERTIFICATES).await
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

    /// One pipeline update for every case: whether the claim is still held and
    /// the key still fits is decided from the row as it is at the moment of the
    /// write
    async fn finish_tv_certificate(
        &self,
        claimed_at: i64,
        key_fingerprint: &str,
        certificate: &TvCertificate,
    ) -> Result<bool> {
        let held = doc! { "$eq": ["$claimed_at", claimed_at] };
        let fits = doc! { "$and": [
            held.clone(),
            { "$eq": ["$key_fingerprint", literal(key_fingerprint)] },
        ] };
        let mut set = doc! {
            "claimed_at": { "$cond": [held, "$$REMOVE", "$claimed_at"] },
        };
        for (field, value) in [
            ("chain_pem", optional(&certificate.chain_pem)?),
            ("serial", optional(&certificate.serial)?),
            ("not_after", optional(&certificate.not_after)?),
            ("renew_at", optional(&certificate.renew_at)?),
            ("issued_at", optional(&certificate.issued_at)?),
            ("attempts", certificate.attempts.into()),
            ("next_attempt_at", certificate.next_attempt_at.into()),
        ] {
            let current = format!("${field}");
            set.insert(field, doc! { "$cond": [fits.clone(), value, current] });
        }
        let waiting = literal(stored(&TvCertState::WaitingOwner)?);
        set.insert(
            "state",
            doc! { "$cond": [
                { "$and": [fits, { "$ne": ["$state", waiting] }] },
                literal(stored(&certificate.state)?),
                "$state",
            ] },
        );
        if let Some(counted_at) = certificate.counted_at {
            set.insert("counted_at", doc! { "$max": ["$counted_at", counted_at] });
        }
        // The row as it was before, which is what the update compared
        let row = self
            .col::<Document>(CERTIFICATES)
            .find_one_and_update(doc! { "_id": &certificate.id }, vec![doc! { "$set": set }])
            .return_document(ReturnDocument::Before)
            .await
            .map_err(|_| create_database_error!("find_one_and_update", CERTIFICATES))?;
        Ok(row.is_some_and(|row| {
            row.get_i64("claimed_at").is_ok_and(|at| at == claimed_at)
                && row
                    .get_str("key_fingerprint")
                    .is_ok_and(|key| key == key_fingerprint)
        }))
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
