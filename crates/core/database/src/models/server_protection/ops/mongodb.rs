//! MongoDB driver for the rows of a Protected server.
//!
//! Every write of more than one document is one transaction, with the
//! helpers and retry rules of `protected_channels/ops/mongodb.rs`. Claim
//! order: `mls_groups -> servers -> server_protections ->
//! channel_entitlements -> server_members -> channel_seats -> server_slots`.
//!
//! Rows are written field by field, never whole, and nothing that only takes
//! rights away decodes a whole row first: ending, terminating and releasing
//! work on a row that no longer reads.

use std::collections::BTreeSet;

use bson::{Bson, Document};
use iso8601_timestamp::{Duration, Timestamp};
use mongodb::options::{ReadConcern, WriteConcern};
use mongodb::ClientSession;
use revolt_result::Result;

use crate::models::protected_channels::ops::mongodb::{
    commit_with_retry, db_err, dup_or_db_err, enum_bson, find_all, is_transient, may_retry,
    retry_backoff, run_transaction, timestamp_bson, Attempt, TxnFail, COL_CHANNELS, COL_COMMITS,
    COL_ENTITLEMENTS, COL_GROUPS, COL_HISTORY_LINKS, COL_JOIN_INTENTS, COL_MESSAGES,
    COL_PROTECTIONS, COL_SEATS, COL_SEAT_LISTS, COL_SERVERS, COL_SERVER_MEMBERS, KIND_TEXT,
};
use crate::{
    check_grant_size, check_slot_claims, check_state_change, ending_is_stale, plan_ending_undo,
    plan_server_grant, plan_slot_repair, reservation_expiry, ungranted_protection, ChannelFanOut,
    ChannelReservation, ChannelSeat, EndedServer, EndedServerPiece, EndingUndo, MongoDb,
    ServerProtection, ServerProtectionState, ServerSeatRequest, ServerSlot, ServerSlotRepair,
    ServerTermination, SlotRelease, MAX_CHANNEL_RESERVATIONS,
};

use super::AbstractServerProtection;

const COL_SLOTS: &str = "server_slots";
const COL_RESERVATIONS: &str = "channel_reservations";
const COL_SEAT_REQUESTS: &str = "server_seat_requests";
const COL_STORAGE: &str = "protected_server_storage";
const COL_EGRESS: &str = "protected_server_egress";
const COL_LEGAL_HOLDS: &str = "server_legal_holds";
const COL_FILES: &str = "attachments";
const COL_POLLS: &str = "polls";
const COL_POLL_VOTES: &str = "poll_votes";
const COL_SHEETS: &str = "softres_sheets";
const COL_SHEET_RESERVES: &str = "softres_reserves";

/// `state` of a stored row that is active
const ACTIVE: &str = "active";

/// `at` as a BSON date, the type of the fields a TTL index reads
fn date_bson(at: &Timestamp) -> Bson {
    Bson::DateTime(bson::DateTime::from_millis(
        at.duration_since(Timestamp::UNIX_EPOCH)
            .whole_milliseconds() as i64,
    ))
}

/// A stored BSON date; `None` for anything else
fn date_of(value: Option<&Bson>) -> Option<Timestamp> {
    let millis = value?.as_datetime()?.timestamp_millis();
    Timestamp::UNIX_EPOCH.checked_add(Duration::milliseconds(millis))
}

/// A whole number, however wide it is stored
fn integer_of(value: Option<&Bson>) -> Option<i64> {
    match value {
        Some(Bson::Int32(number)) => Some(i64::from(*number)),
        Some(Bson::Int64(number)) => Some(*number),
        _ => None,
    }
}

/// A stored state, read as a typed row reads it: one this build does not
/// know is `Frozen`. `None` when the field is missing or not a string
fn state_of(value: Option<&Bson>) -> Option<ServerProtectionState> {
    let value = value?.as_str()?;
    bson::from_bson(Bson::String(value.to_string())).ok()
}

/// Protection rows for which `ServerProtection::is_over` says yes and whose
/// messages are not known to be gone. A state this build does not know is
/// not among them
fn over_filter() -> Attempt<Document> {
    let over = vec![
        enum_bson(&ServerProtectionState::Expired)?,
        enum_bson(&ServerProtectionState::Terminated)?,
    ];
    Ok(doc! {
        "messages_deleted_at": null,
        "$or": [
            { "state": { "$in": over.clone() } },
            {
                "state": enum_bson(&ServerProtectionState::Ending)?,
                "ending_is_final": true,
                "ending_from": { "$in": over }
            }
        ]
    })
}

/// The `_id` of each row
fn row_ids(rows: &[Document]) -> Vec<Bson> {
    rows.iter()
        .filter_map(|row| row.get("_id").cloned())
        .collect()
}

/// The ids of the files a stored message holds, its own and those of a
/// message it forwards
fn file_ids(message: &Document) -> Vec<Bson> {
    [Some(message), message.get_document("forwarded").ok()]
        .into_iter()
        .flatten()
        .filter_map(|holder| holder.get_array("attachments").ok())
        .flatten()
        .filter_map(|file| file.as_document()?.get("_id").cloned())
        .collect()
}

/// What the methods that end or undo read of a protection row
struct StoredState {
    state: Option<ServerProtectionState>,
    ending_from: Option<ServerProtectionState>,
    ending_is_final: bool,
    ending_since: Option<Timestamp>,
    slot_cap: Option<i64>,
}

impl MongoDb {
    /// The state fields of a protection row, read through a projection.
    /// `None` = the server has no row
    async fn stored_state(
        &self,
        session: &mut ClientSession,
        server_id: &str,
    ) -> Attempt<Option<StoredState>> {
        let row: Option<Document> = self
            .col::<Document>(COL_PROTECTIONS)
            .find_one(doc! { "_id": server_id })
            .projection(doc! {
                "state": 1,
                "ending_from": 1,
                "ending_is_final": 1,
                "ending_since": 1,
                "slot_cap": 1
            })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_PROTECTIONS))?;
        Ok(row.map(|row| StoredState {
            state: state_of(row.get("state")),
            ending_from: state_of(row.get("ending_from")),
            // Anything stored there but `false` counts
            ending_is_final: !matches!(
                row.get("ending_is_final"),
                None | Some(Bson::Null | Bson::Boolean(false))
            ),
            ending_since: date_of(row.get("ending_since")),
            slot_cap: integer_of(row.get("slot_cap")),
        }))
    }

    /// The seats a server has while it takes new people; `None` when it does
    /// not, or when its row does not say
    pub(in crate::models) async fn active_slot_cap(
        &self,
        session: &mut ClientSession,
        server_id: &str,
    ) -> Attempt<Option<u32>> {
        Ok(self
            .stored_state(session, server_id)
            .await?
            .and_then(|row| {
                (row.state == Some(ServerProtectionState::Active))
                    .then_some(row.slot_cap)
                    .flatten()
                    .and_then(|cap| u32::try_from(cap).ok())
            }))
    }

    /// Hold an active grant to this transaction's commit. Matching nothing
    /// refuses at once. Two claims, or a claim and a change of the grant,
    /// both write this row, so one of them is retried and then reads what
    /// the other did
    pub(in crate::models) async fn claim_active_grant(
        &self,
        session: &mut ClientSession,
        server_id: &str,
    ) -> Attempt<()> {
        let result = self
            .col::<Document>(COL_PROTECTIONS)
            .update_one(
                doc! { "_id": server_id, "state": ACTIVE },
                doc! { "$inc": { "txn_serial": 1_i64 } },
            )
            .session(&mut *session)
            .await
            .map_err(db_err("update_one", COL_PROTECTIONS))?;
        if result.matched_count == 0 {
            return Err(TxnFail::Refuse(create_error!(InvalidOperation)));
        }
        Ok(())
    }

    /// Note on the grant of an ending server, in the transaction that
    /// deletes one of its channels, that the ending can't be undone any
    /// more. Nothing is written for a server in any other state
    pub(in crate::models) async fn mark_ending_final(
        &self,
        session: &mut ClientSession,
        server_id: &str,
    ) -> Attempt<()> {
        self.mark_final_attempt(session, server_id).await?;
        Ok(())
    }

    /// Set the point of no return of an ending server. Whether it is ending
    async fn mark_final_attempt(
        &self,
        session: &mut ClientSession,
        server_id: &str,
    ) -> Attempt<bool> {
        let result = self
            .col::<Document>(COL_PROTECTIONS)
            .update_one(
                doc! {
                    "_id": server_id,
                    "state": enum_bson(&ServerProtectionState::Ending)?
                },
                doc! {
                    "$set": { "ending_is_final": true },
                    "$inc": { "txn_serial": 1_i64 }
                },
            )
            .session(&mut *session)
            .await
            .map_err(db_err("update_one", COL_PROTECTIONS))?;
        Ok(result.matched_count > 0)
    }

    /// Hold a Protected server's row. Whether there is one
    async fn claim_protected_server(
        &self,
        session: &mut ClientSession,
        server_id: &str,
    ) -> Attempt<bool> {
        let result = self
            .col::<Document>(COL_SERVERS)
            .update_one(
                doc! { "_id": server_id, "protected_mode": true },
                doc! { "$inc": { "txn_serial": 1_i64 } },
            )
            .session(&mut *session)
            .await
            .map_err(db_err("update_one", COL_SERVERS))?;
        Ok(result.matched_count > 0)
    }

    /// Why a write that needs `owner_id` to own the Protected server
    /// `server_id` matched nothing
    pub(in crate::models) async fn refuse_server(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        owner_id: &str,
    ) -> Attempt<TxnFail> {
        let owned: Option<Document> = self
            .col::<Document>(COL_SERVERS)
            .find_one(doc! { "_id": server_id, "owner": owner_id })
            .projection(doc! { "_id": 1 })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_SERVERS))?;
        Ok(TxnFail::Refuse(match owned {
            Some(_) => create_error!(InvalidOperation),
            None => create_error!(NotOwner),
        }))
    }

    /// Use up the reservation of `channel_id`: the owner's own, for this
    /// server, and not lapsed
    pub(in crate::models) async fn take_reservation(
        &self,
        session: &mut ClientSession,
        channel_id: &str,
        server_id: &str,
        owner_id: &str,
        now: Timestamp,
    ) -> Attempt<()> {
        let result = self
            .col::<Document>(COL_RESERVATIONS)
            .delete_one(doc! {
                "_id": channel_id,
                "server_id": server_id,
                "owner_id": owner_id,
                "expires_at": { "$gt": date_bson(&now) }
            })
            .session(&mut *session)
            .await
            .map_err(db_err("delete_one", COL_RESERVATIONS))?;
        if result.deleted_count == 0 {
            return Err(TxnFail::Refuse(create_error!(InvalidOperation)));
        }
        Ok(())
    }

    /// Record a seat in `channel_id` on the slot of each of `users`, after
    /// checking that each has a slot or can take one. The caller holds the
    /// grant (`claim_active_grant`), whose `slot_cap` this is. `None` is a
    /// claim that adds no one to the server and is not counted: no other
    /// slot is read. Their requests are settled.
    ///
    /// The slot's `txn_serial` (read by nothing) is raised every time: a
    /// slot that names the channel already would not change otherwise, and
    /// MongoDB lets a write that changes nothing pass a repair running at
    /// the same time
    pub(in crate::models) async fn claim_slots(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        channel_id: &str,
        users: &[String],
        slot_cap: Option<u32>,
        now: Timestamp,
    ) -> Attempt<()> {
        if let Some(slot_cap) = slot_cap {
            let slots: Vec<ServerSlot> = find_all(
                &self.col(COL_SLOTS),
                doc! { "server_id": server_id },
                session,
                COL_SLOTS,
            )
            .await?;
            check_slot_claims(&slots, slot_cap, users, now)?;
        }

        let mut ids = Vec::with_capacity(users.len());
        for user_id in users {
            let id = ServerSlot::composite_id(server_id, user_id);
            self.col::<Document>(COL_SLOTS)
                .update_one(
                    doc! { "_id": &id },
                    doc! {
                        "$addToSet": { "channels": channel_id },
                        "$inc": { "txn_serial": 1_i64 },
                        "$setOnInsert": { "server_id": server_id, "user_id": user_id }
                    },
                )
                .upsert(true)
                .session(&mut *session)
                .await
                .map_err(dup_or_db_err("update_one", COL_SLOTS))?;
            ids.push(id);
        }

        self.col::<Document>(COL_SEAT_REQUESTS)
            .delete_many(doc! { "_id": { "$in": ids } })
            .session(&mut *session)
            .await
            .map_err(db_err("delete_many", COL_SEAT_REQUESTS))?;
        Ok(())
    }

    /// Take released seats out of their server's slots, as
    /// `ServerSlot::release`: the cooldown only ever gets later. A slot that
    /// is not there is made only to hold a cooldown. No slot is read, so
    /// none can stop a release. As for a claim, a slot that is there always
    /// changes
    pub(in crate::models) async fn release_slots(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        releases: &[SlotRelease],
    ) -> Attempt<()> {
        for release in releases {
            let mut set = doc! {
                "server_id": { "$literal": server_id },
                "user_id": { "$literal": &release.user_id },
                "txn_serial": { "$add": [serial(), 1_i64] },
                "channels": {
                    "$cond": [
                        { "$isArray": "$channels" },
                        {
                            "$filter": {
                                "input": "$channels",
                                "as": "channel",
                                "cond": {
                                    "$not": [{
                                        "$in": [
                                            "$$channel",
                                            { "$literal": &release.channel_ids }
                                        ]
                                    }]
                                }
                            }
                        },
                        []
                    ]
                }
            };
            if let Some(until) = &release.cooldown_until {
                set.insert(
                    "cooldown_until",
                    doc! { "$max": ["$cooldown_until", timestamp_bson(until)] },
                );
            }
            self.col::<Document>(COL_SLOTS)
                .update_one(
                    doc! { "_id": ServerSlot::composite_id(server_id, &release.user_id) },
                    vec![doc! { "$set": set }],
                )
                .upsert(release.cooldown_until.is_some())
                .session(&mut *session)
                .await
                .map_err(dup_or_db_err("update_one", COL_SLOTS))?;
        }
        Ok(())
    }

    /// Write `set` to every channel row that follows the server, and count
    /// them against the protected channels it has
    async fn fan_out(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        set: Document,
    ) -> Attempt<ChannelFanOut> {
        let result = self
            .col::<Document>(COL_ENTITLEMENTS)
            .update_many(
                doc! { "server_id": server_id, "server_scope": true },
                doc! { "$set": set, "$inc": { "txn_serial": 1_i64 } },
            )
            .session(&mut *session)
            .await
            .map_err(db_err("update_many", COL_ENTITLEMENTS))?;
        let channels = self
            .col::<Document>(COL_CHANNELS)
            .count_documents(doc! { "server": server_id, "protected": true })
            .session(&mut *session)
            .await
            .map_err(db_err("count_documents", COL_CHANNELS))?;
        Ok(ChannelFanOut {
            rows: result.matched_count,
            channels,
        })
    }

    async fn reserve_channel_attempt(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        owner_id: &str,
        now: Timestamp,
    ) -> Attempt<ChannelReservation> {
        // Two reservations both write the server, so the count is exact
        let result = self
            .col::<Document>(COL_SERVERS)
            .update_one(
                doc! { "_id": server_id, "owner": owner_id, "protected_mode": true },
                doc! { "$inc": { "txn_serial": 1_i64 } },
            )
            .session(&mut *session)
            .await
            .map_err(db_err("update_one", COL_SERVERS))?;
        if result.matched_count == 0 {
            return Err(self.refuse_server(session, server_id, owner_id).await?);
        }
        self.claim_active_grant(session, server_id).await?;

        let held = self
            .col::<Document>(COL_RESERVATIONS)
            .count_documents(doc! {
                "server_id": server_id,
                "expires_at": { "$gt": date_bson(&now) }
            })
            .session(&mut *session)
            .await
            .map_err(db_err("count_documents", COL_RESERVATIONS))?;
        if held as usize >= MAX_CHANNEL_RESERVATIONS {
            return Err(TxnFail::Refuse(create_error!(InvalidOperation)));
        }

        let reservation = ChannelReservation {
            id: ulid::Ulid::new().to_string(),
            server_id: server_id.to_string(),
            owner_id: owner_id.to_string(),
            expires_at: reservation_expiry(now)?,
        };
        // A typed write: `expires_at` is stored as a date by its own serde
        self.col::<ChannelReservation>(COL_RESERVATIONS)
            .insert_one(&reservation)
            .session(&mut *session)
            .await
            .map_err(dup_or_db_err("insert_one", COL_RESERVATIONS))?;
        Ok(reservation)
    }

    async fn upsert_grant_attempt(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        slot_cap: u32,
        device_cap: u32,
        granted_by: &str,
        now: Timestamp,
    ) -> Attempt<(ServerProtection, ChannelFanOut)> {
        // The server's own row is written, so a grant and its deletion meet
        // on it and nothing is granted to a server that is gone
        if !self.claim_protected_server(session, server_id).await? {
            return Err(TxnFail::Refuse(create_error!(InvalidOperation)));
        }

        let stored: Option<ServerProtection> = self
            .col::<ServerProtection>(COL_PROTECTIONS)
            .find_one(doc! { "_id": server_id })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_PROTECTIONS))?;
        let slots: Vec<ServerSlot> = find_all(
            &self.col(COL_SLOTS),
            doc! { "server_id": server_id },
            session,
            COL_SLOTS,
        )
        .await?;
        let mut row = plan_server_grant(
            stored.as_ref(),
            server_id,
            slot_cap,
            device_cap,
            granted_by,
            &slots,
            now,
        )?;

        if stored.is_none() {
            self.col::<ServerProtection>(COL_PROTECTIONS)
                .insert_one(&row)
                .session(&mut *session)
                .await
                .map_err(dup_or_db_err("insert_one", COL_PROTECTIONS))?;
        } else {
            // A claim that commits after the slots were read above writes
            // this row too, so one of the two is retried
            let result = self
                .col::<Document>(COL_PROTECTIONS)
                .update_one(
                    doc! { "_id": server_id, "state": enum_bson(&row.state)? },
                    doc! {
                        "$set": {
                            "slot_cap": i64::from(row.slot_cap),
                            "granted_by": &row.granted_by
                        },
                        "$inc": { "txn_serial": 1_i64 }
                    },
                )
                .session(&mut *session)
                .await
                .map_err(db_err("update_one", COL_PROTECTIONS))?;
            // A state this build does not know was read as `Frozen`
            if result.matched_count == 0 {
                return Err(TxnFail::Refuse(create_error!(InvalidOperation)));
            }
            row.txn_serial += 1;
        }

        let fan_out = self
            .fan_out(
                session,
                server_id,
                doc! { "slot_cap": i64::from(row.slot_cap) },
            )
            .await?;
        Ok((row, fan_out))
    }

    async fn set_state_attempt(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        from: ServerProtectionState,
        to: ServerProtectionState,
    ) -> Attempt<Option<ChannelFanOut>> {
        let result = self
            .col::<Document>(COL_PROTECTIONS)
            .update_one(
                doc! { "_id": server_id, "state": enum_bson(&from)? },
                doc! {
                    "$set": { "state": enum_bson(&to)? },
                    "$inc": { "txn_serial": 1_i64 }
                },
            )
            .session(&mut *session)
            .await
            .map_err(db_err("update_one", COL_PROTECTIONS))?;
        if result.matched_count == 0 {
            return Ok(None);
        }
        let channel_state = to
            .channel_state()
            .ok_or_else(|| TxnFail::Refuse(create_error!(InternalError)))?;
        let set = doc! { "state": enum_bson(&channel_state)? };
        Ok(Some(self.fan_out(session, server_id, set).await?))
    }

    async fn begin_ending_attempt(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        now: Timestamp,
    ) -> Attempt<()> {
        let protected = self.claim_protected_server(session, server_id).await?;
        let Some(stored) = self.stored_state(session, server_id).await? else {
            if !protected {
                return Err(TxnFail::Refuse(create_error!(InvalidOperation)));
            }
            let server: Option<Document> = self
                .col::<Document>(COL_SERVERS)
                .find_one(doc! { "_id": server_id })
                .projection(doc! { "owner": 1 })
                .session(&mut *session)
                .await
                .map_err(db_err("find_one", COL_SERVERS))?;
            let owner = server
                .as_ref()
                .and_then(|server| server.get_str("owner").ok())
                .unwrap_or_default();
            // A grant racing this inserts the same row: one of them is
            // retried and then finds it
            let row = ServerProtection {
                ending_since: Some(now),
                ..ungranted_protection(server_id, ServerProtectionState::Ending, owner, now)
            };
            self.col::<ServerProtection>(COL_PROTECTIONS)
                .insert_one(&row)
                .session(&mut *session)
                .await
                .map_err(dup_or_db_err("insert_one", COL_PROTECTIONS))?;
            return Ok(());
        };

        // Already ending: the state it was in before is the one to go back
        // to, not this one
        let update = if stored.state == Some(ServerProtectionState::Ending) {
            vec![doc! {
                "$set": {
                    "ending_since": date_bson(&now),
                    "txn_serial": { "$add": [serial(), 1_i64] }
                }
            }]
        } else {
            vec![doc! {
                "$set": {
                    // As stored, also when this build does not know it
                    "ending_from": "$state",
                    "state": enum_bson(&ServerProtectionState::Ending)?,
                    "ending_since": date_bson(&now),
                    "txn_serial": { "$add": [serial(), 1_i64] }
                }
            }]
        };
        self.col::<Document>(COL_PROTECTIONS)
            .update_one(doc! { "_id": server_id }, update)
            .session(&mut *session)
            .await
            .map_err(db_err("update_one", COL_PROTECTIONS))?;
        Ok(())
    }

    /// Given `began_before`, only an ending that began earlier is undone
    async fn cancel_ending_attempt(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        began_before: Option<Timestamp>,
    ) -> Attempt<bool> {
        let Some(stored) = self.stored_state(session, server_id).await? else {
            return Ok(false);
        };
        if began_before.is_some_and(|before| !ending_is_stale(stored.ending_since, before)) {
            return Ok(false);
        }
        let Some(state) = stored.state else {
            return Ok(false);
        };
        let slot_cap = stored
            .slot_cap
            .and_then(|cap| u32::try_from(cap).ok())
            .unwrap_or(u32::MAX);
        let ending = doc! {
            "_id": server_id,
            "state": enum_bson(&ServerProtectionState::Ending)?
        };
        let undo = plan_ending_undo(state, stored.ending_from, stored.ending_is_final, slot_cap);
        let done = match undo {
            EndingUndo::Keep => return Ok(false),
            EndingUndo::PutBack(_) => {
                self.col::<Document>(COL_PROTECTIONS)
                    .update_one(
                        ending,
                        vec![
                            // As stored, also when this build does not know it
                            doc! {
                                "$set": {
                                    "state": "$ending_from",
                                    "txn_serial": { "$add": [serial(), 1_i64] }
                                }
                            },
                            doc! { "$unset": ["ending_from", "ending_since"] },
                        ],
                    )
                    .session(&mut *session)
                    .await
                    .map_err(db_err("update_one", COL_PROTECTIONS))?
                    .matched_count
            }
            EndingUndo::Remove => {
                self.col::<Document>(COL_PROTECTIONS)
                    .delete_one(ending)
                    .session(&mut *session)
                    .await
                    .map_err(db_err("delete_one", COL_PROTECTIONS))?
                    .deleted_count
            }
        };
        Ok(done > 0)
    }

    async fn terminate_attempt(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        by: &str,
        reason: &str,
        now: Timestamp,
    ) -> Attempt<ChannelFanOut> {
        let termination = ServerTermination {
            by: by.to_string(),
            at: now,
            reason: reason.to_string(),
        };
        let protected = self.claim_protected_server(session, server_id).await?;
        let result = self
            .col::<Document>(COL_PROTECTIONS)
            .update_one(
                doc! { "_id": server_id },
                vec![
                    doc! {
                        "$set": {
                            "state": enum_bson(&ServerProtectionState::Terminated)?,
                            // The first one stays. A literal: the reason is
                            // free text, and may start with a `$`
                            "termination": { "$ifNull": [
                                "$termination",
                                { "$literal": enum_bson(&termination)? }
                            ] },
                            "txn_serial": { "$add": [serial(), 1_i64] }
                        }
                    },
                    doc! { "$unset": ["ending_from", "ending_since"] },
                ],
            )
            .session(&mut *session)
            .await
            .map_err(db_err("update_one", COL_PROTECTIONS))?;
        if result.matched_count == 0 {
            if !protected {
                return Err(TxnFail::Refuse(create_error!(InvalidOperation)));
            }
            let row = ServerProtection {
                termination: Some(termination),
                ..ungranted_protection(server_id, ServerProtectionState::Terminated, by, now)
            };
            self.col::<ServerProtection>(COL_PROTECTIONS)
                .insert_one(&row)
                .session(&mut *session)
                .await
                .map_err(dup_or_db_err("insert_one", COL_PROTECTIONS))?;
        }
        let set = doc! { "state": enum_bson(&crate::ChannelEntitlementState::Deleted)? };
        self.fan_out(session, server_id, set).await
    }

    /// Whether the server's row is stored
    async fn server_exists(&self, session: &mut ClientSession, server_id: &str) -> Attempt<bool> {
        let server: Option<Document> = self
            .col::<Document>(COL_SERVERS)
            .find_one(doc! { "_id": server_id })
            .projection(doc! { "_id": 1 })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_SERVERS))?;
        Ok(server.is_some())
    }

    async fn delete_data_attempt(
        &self,
        session: &mut ClientSession,
        server_id: &str,
    ) -> Attempt<()> {
        let exists = self.server_exists(session, server_id).await?;
        if exists {
            // Only of a server on its way out: held, so no grant or claim
            // comes between. From here on there is no way back
            let result = self
                .col::<Document>(COL_PROTECTIONS)
                .update_one(
                    doc! {
                        "_id": server_id,
                        "state": { "$in": [
                            enum_bson(&ServerProtectionState::Ending)?,
                            enum_bson(&ServerProtectionState::Terminated)?
                        ] }
                    },
                    doc! {
                        "$set": { "ending_is_final": true },
                        "$inc": { "txn_serial": 1_i64 }
                    },
                )
                .session(&mut *session)
                .await
                .map_err(db_err("update_one", COL_PROTECTIONS))?;
            if result.matched_count == 0 {
                return Err(TxnFail::Refuse(create_error!(InvalidOperation)));
            }
        }

        for (collection, filter) in [
            (COL_SLOTS, doc! { "server_id": server_id }),
            (COL_RESERVATIONS, doc! { "server_id": server_id }),
            (COL_SEAT_REQUESTS, doc! { "server_id": server_id }),
            (COL_STORAGE, doc! { "_id": server_id }),
            (COL_EGRESS, doc! { "server_id": server_id }),
        ] {
            self.col::<Document>(collection)
                .delete_many(filter)
                .session(&mut *session)
                .await
                .map_err(db_err("delete_many", collection))?;
        }

        if !exists {
            self.col::<Document>(COL_PROTECTIONS)
                .delete_one(doc! { "_id": server_id })
                .session(&mut *session)
                .await
                .map_err(db_err("delete_one", COL_PROTECTIONS))?;
        }
        Ok(())
    }

    /// The channels that follow the server: those whose rows still tell who
    /// is seated, and those whose content is over
    async fn scoped_channels(
        &self,
        session: &mut ClientSession,
        server_id: &str,
    ) -> Attempt<(BTreeSet<String>, BTreeSet<String>)> {
        let rows: Vec<crate::ChannelEntitlement> = find_all(
            &self.col(COL_ENTITLEMENTS),
            doc! { "server_id": server_id, "server_scope": true },
            session,
            COL_ENTITLEMENTS,
        )
        .await?;
        let (gone, kept): (Vec<_>, Vec<_>) = rows
            .into_iter()
            .partition(|row| row.state == crate::ChannelEntitlementState::Deleted);
        let ids = |rows: Vec<crate::ChannelEntitlement>| -> BTreeSet<String> {
            rows.into_iter().map(|row| row.channel_id).collect()
        };
        Ok((ids(kept), ids(gone)))
    }

    /// Everyone with a seat in one of the server's channels or a slot in it.
    /// `None` = the server is gone
    async fn slot_people_attempt(
        &self,
        session: &mut ClientSession,
        server_id: &str,
    ) -> Attempt<Option<BTreeSet<String>>> {
        if !self.server_exists(session, server_id).await? {
            return Ok(None);
        }
        let (kept, _) = self.scoped_channels(session, server_id).await?;
        let kept: Vec<String> = kept.into_iter().collect();
        let mut people = BTreeSet::new();
        for (collection, filter) in [
            (COL_SEATS, doc! { "channel_id": { "$in": kept } }),
            (COL_SLOTS, doc! { "server_id": server_id }),
        ] {
            let users = self
                .col::<Document>(collection)
                .distinct("user_id", filter)
                .session(&mut *session)
                .await
                .map_err(db_err("distinct", collection))?;
            people.extend(
                users
                    .into_iter()
                    .filter_map(|user| user.as_str().map(str::to_string)),
            );
        }
        Ok(Some(people))
    }

    /// Rebuild one person's slot, in one transaction. It writes the slot and
    /// every seat it read, so whatever happens to them in between makes this
    /// one start again: a claim changes the slot (or makes it), and a
    /// release or the deletion of a channel changes a seat even where there
    /// is no slot. Every row is decoded: one that does not read changes
    /// nothing
    async fn repair_slot_attempt(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        user_id: &str,
        now: Timestamp,
    ) -> Attempt<bool> {
        let (kept, gone) = self.scoped_channels(session, server_id).await?;
        let kept: Vec<String> = kept.into_iter().collect();
        let seats: Vec<ChannelSeat> = find_all(
            &self.col(COL_SEATS),
            doc! { "user_id": user_id, "channel_id": { "$in": kept } },
            session,
            COL_SEATS,
        )
        .await?;
        let id = ServerSlot::composite_id(server_id, user_id);
        let stored: Option<ServerSlot> = self
            .col::<ServerSlot>(COL_SLOTS)
            .find_one(doc! { "_id": &id })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_SLOTS))?;

        // Test-only (compiled out of every build but `cargo test`): the
        // repair race test claims a seat here, after these reads
        #[cfg(test)]
        super::server_protection_tests::run_slot_repair_hook(user_id).await;

        let Some(slot) = plan_slot_repair(stored.as_ref(), server_id, user_id, &seats, &gone, now)
        else {
            return Ok(false);
        };
        // The seats before the slot, as everywhere
        let seat_ids: Vec<&str> = seats.iter().map(|seat| seat.id.as_str()).collect();
        self.col::<Document>(COL_SEATS)
            .update_many(
                doc! { "_id": { "$in": seat_ids } },
                doc! { "$inc": { "txn_serial": 1_i64 } },
            )
            .session(&mut *session)
            .await
            .map_err(db_err("update_many", COL_SEATS))?;

        let mut update = doc! {
            "$set": { "channels": &slot.channels },
            "$inc": { "txn_serial": 1_i64 },
            "$setOnInsert": { "server_id": server_id, "user_id": user_id }
        };
        if let Some(until) = &slot.cooldown_until {
            update.insert("$max", doc! { "cooldown_until": timestamp_bson(until) });
        }
        self.col::<Document>(COL_SLOTS)
            .update_one(doc! { "_id": &id }, update)
            .upsert(true)
            .session(&mut *session)
            .await
            .map_err(dup_or_db_err("update_one", COL_SLOTS))?;
        Ok(true)
    }

    async fn put_seat_request_attempt(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        user_id: &str,
        now: Timestamp,
    ) -> Attempt<bool> {
        // Held first, so a server that is closed at this moment takes no
        // request any more
        self.claim_active_grant(session, server_id).await?;

        // The membership is written, so leaving or being seated at this
        // moment meets this transaction on it
        let member = self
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
        if member.matched_count == 0 {
            return Err(TxnFail::Refuse(create_error!(InvalidOperation)));
        }

        let id = ServerSlot::composite_id(server_id, user_id);
        let slot: Option<ServerSlot> = self
            .col::<ServerSlot>(COL_SLOTS)
            .find_one(doc! { "_id": &id })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_SLOTS))?;
        if slot.is_some_and(|slot| !slot.channels.is_empty()) {
            return Err(TxnFail::Refuse(create_error!(InvalidOperation)));
        }

        let result = self
            .col::<Document>(COL_SEAT_REQUESTS)
            .update_one(
                doc! { "_id": &id },
                doc! {
                    "$set": { "at": date_bson(&now) },
                    "$setOnInsert": { "server_id": server_id, "user_id": user_id }
                },
            )
            .upsert(true)
            .session(&mut *session)
            .await
            .map_err(dup_or_db_err("update_one", COL_SEAT_REQUESTS))?;
        Ok(result.upserted_id.is_some())
    }

    /// Hold a Protected server that is over and whose messages are due at
    /// `now`. `Some` = nothing may be deleted, and why
    async fn claim_ended_server(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        now: Timestamp,
    ) -> Attempt<Option<EndedServerPiece>> {
        if !self.claim_protected_server(session, server_id).await? {
            return Ok(Some(EndedServerPiece::Refused));
        }
        // A date that is missing or no date is not before `now`
        let mut due = over_filter()?;
        due.insert("_id", server_id);
        due.insert("messages_delete_after", doc! { "$lte": date_bson(&now) });
        let result = self
            .col::<Document>(COL_PROTECTIONS)
            .update_one(due, doc! { "$inc": { "txn_serial": 1_i64 } })
            .session(&mut *session)
            .await
            .map_err(db_err("update_one", COL_PROTECTIONS))?;
        if result.matched_count == 0 {
            return Ok(Some(EndedServerPiece::Refused));
        }

        #[cfg(test)]
        super::server_protection_tests::read_of_a_hold()?;
        // Not a typed read: a row that is there holds, whatever is in it.
        // Setting a hold writes the row claimed above too, so one that is set
        // now either waits for this transaction or starts it again
        let hold: Option<Document> = self
            .col::<Document>(COL_LEGAL_HOLDS)
            .find_one(doc! { "_id": server_id })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_LEGAL_HOLDS))?;
        Ok(hold.map(|_| EndedServerPiece::Held))
    }

    /// Whether `channel_id` is a channel of this server that went with it.
    /// Its entitlement may be gone, but one that lives, or that is another
    /// server's or its own, says no
    async fn went_with_its_server(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        channel_id: &str,
    ) -> Attempt<bool> {
        let channel: Option<Document> = self
            .col::<Document>(COL_CHANNELS)
            .find_one(doc! { "_id": channel_id, "server": server_id })
            .projection(doc! { "_id": 1 })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_CHANNELS))?;
        if channel.is_none() {
            return Ok(false);
        }
        let other: Option<Document> = self
            .col::<Document>(COL_ENTITLEMENTS)
            .find_one(doc! {
                "channel_id": channel_id,
                "$nor": [{
                    "server_id": server_id,
                    "server_scope": true,
                    "state": enum_bson(&crate::ChannelEntitlementState::Deleted)?
                }]
            })
            .projection(doc! { "_id": 1 })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_ENTITLEMENTS))?;
        Ok(other.is_none())
    }

    /// Delete what `filter` finds in `collection`; how many rows
    async fn delete_rows(
        &self,
        session: &mut ClientSession,
        collection: &'static str,
        filter: Document,
    ) -> Attempt<u64> {
        let result = self
            .col::<Document>(collection)
            .delete_many(filter)
            .session(&mut *session)
            .await
            .map_err(db_err("delete_many", collection))?;
        Ok(result.deleted_count)
    }

    /// The first `limit` rows `filter` finds in `collection`, by id, with
    /// only the fields `wanted`
    async fn first_rows(
        &self,
        session: &mut ClientSession,
        collection: &'static str,
        filter: Document,
        wanted: Document,
        limit: i64,
    ) -> Attempt<Vec<Document>> {
        let mut cursor = self
            .col::<Document>(collection)
            .find(filter)
            .projection(wanted)
            .sort(doc! { "_id": 1 })
            .limit(limit)
            .session(&mut *session)
            .await
            .map_err(db_err("find", collection))?;
        let mut rows = Vec::new();
        while let Some(row) = cursor.next(&mut *session).await {
            rows.push(row.map_err(db_err("find", collection))?);
        }
        Ok(rows)
    }

    async fn delete_ended_messages_attempt(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        channel_id: &str,
        limit: u32,
        now: Timestamp,
    ) -> Attempt<EndedServerPiece> {
        if let Some(stop) = self.claim_ended_server(session, server_id, now).await? {
            return Ok(stop);
        }
        if !self
            .went_with_its_server(session, server_id, channel_id)
            .await?
        {
            return Ok(EndedServerPiece::Refused);
        }

        // Test-only (compiled out of every build but `cargo test`): a race
        // starts here, after the checks
        #[cfg(test)]
        super::server_protection_tests::run_ended_piece_hook(server_id).await;

        let rows = self
            .first_rows(
                session,
                COL_MESSAGES,
                doc! { "channel": channel_id },
                doc! { "encrypted.v": 1, "attachments._id": 1, "forwarded.attachments._id": 1 },
                i64::from(limit.max(1)),
            )
            .await?;
        let ids = row_ids(&rows);
        if ids.is_empty() {
            return Ok(EndedServerPiece::Deleted(0));
        }

        // Only files that say themselves that they are of these messages
        let files: Vec<Bson> = rows.iter().flat_map(file_ids).collect();
        if !files.is_empty() {
            self.col::<Document>(COL_FILES)
                .update_many(
                    doc! { "_id": { "$in": files }, "used_for.id": { "$in": ids.clone() } },
                    doc! { "$set": { "deleted": true } },
                )
                .session(&mut *session)
                .await
                .map_err(db_err("update_many", COL_FILES))?;
        }

        // An encrypted message has no poll and no sheet
        let plain: Vec<Bson> = rows
            .iter()
            .filter(|row| row.get_document("encrypted").is_err())
            .filter_map(|row| row.get("_id").cloned())
            .collect();
        if !plain.is_empty() {
            for (collection, answers, link) in [
                (COL_POLLS, COL_POLL_VOTES, "poll"),
                (COL_SHEETS, COL_SHEET_RESERVES, "sheet"),
            ] {
                let carried: Vec<Document> = find_all(
                    &self.col(collection),
                    doc! { "message": { "$in": plain.clone() } },
                    session,
                    collection,
                )
                .await?;
                let carried = row_ids(&carried);
                if carried.is_empty() {
                    continue;
                }
                let mut theirs = Document::new();
                theirs.insert(link, doc! { "$in": carried.clone() });
                self.delete_rows(session, answers, theirs).await?;
                self.delete_rows(session, collection, doc! { "_id": { "$in": carried } })
                    .await?;
            }
        }

        let deleted = self
            .delete_rows(
                session,
                COL_MESSAGES,
                doc! { "_id": { "$in": ids }, "channel": channel_id },
            )
            .await?;
        Ok(EndedServerPiece::Deleted(deleted))
    }

    async fn delete_ended_group_attempt(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        group_id: &str,
        limit: u32,
        now: Timestamp,
    ) -> Attempt<EndedServerPiece> {
        // FIRST operation: a commit and a history link write this row too, so
        // none can be added while this runs
        let group = doc! { "_id": group_id, "kind": KIND_TEXT };
        let result = self
            .col::<Document>(COL_GROUPS)
            .update_one(group.clone(), doc! { "$inc": { "txn_serial": 1_i64 } })
            .session(&mut *session)
            .await
            .map_err(db_err("update_one", COL_GROUPS))?;
        if result.matched_count == 0 {
            return Ok(EndedServerPiece::Deleted(0));
        }
        let row: Option<Document> = self
            .col::<Document>(COL_GROUPS)
            .find_one(group.clone())
            .projection(doc! { "channel_id": 1 })
            .session(&mut *session)
            .await
            .map_err(db_err("find_one", COL_GROUPS))?;
        let Some(channel_id) = row.as_ref().and_then(|row| row.get_str("channel_id").ok()) else {
            return Ok(EndedServerPiece::Refused);
        };

        if let Some(stop) = self.claim_ended_server(session, server_id, now).await? {
            return Ok(stop);
        }
        if !self
            .went_with_its_server(session, server_id, channel_id)
            .await?
        {
            return Ok(EndedServerPiece::Refused);
        }
        #[cfg(test)]
        super::server_protection_tests::run_ended_piece_hook(server_id).await;

        let mut left = i64::from(limit.max(1));
        let mut deleted = 0;
        for collection in [COL_COMMITS, COL_HISTORY_LINKS, COL_JOIN_INTENTS] {
            let rows = self
                .first_rows(
                    session,
                    collection,
                    doc! { "group_id": group_id },
                    doc! { "_id": 1 },
                    left,
                )
                .await?;
            if !rows.is_empty() {
                left -= rows.len() as i64;
                deleted += self
                    .delete_rows(
                        session,
                        collection,
                        doc! { "_id": { "$in": row_ids(&rows) }, "group_id": group_id },
                    )
                    .await?;
            }
            if left <= 0 {
                // There may be more: the group stays, and is found again
                return Ok(EndedServerPiece::Deleted(deleted));
            }
        }
        deleted += self.delete_rows(session, COL_GROUPS, group).await?;
        Ok(EndedServerPiece::Deleted(deleted))
    }

    async fn finish_ended_attempt(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        now: Timestamp,
    ) -> Attempt<bool> {
        if self
            .claim_ended_server(session, server_id, now)
            .await?
            .is_some()
        {
            return Ok(false);
        }
        let channels: Vec<Document> = find_all(
            &self.col(COL_CHANNELS),
            doc! { "server": server_id },
            session,
            COL_CHANNELS,
        )
        .await?;
        let channels = row_ids(&channels);
        for (collection, filter) in [
            (
                COL_MESSAGES,
                doc! { "channel": { "$in": channels.clone() } },
            ),
            (
                COL_GROUPS,
                doc! { "channel_id": { "$in": channels }, "kind": KIND_TEXT },
            ),
        ] {
            let left: Option<Document> = self
                .col::<Document>(collection)
                .find_one(filter)
                .projection(doc! { "_id": 1 })
                .session(&mut *session)
                .await
                .map_err(db_err("find_one", collection))?;
            if left.is_some() {
                return Ok(false);
            }
        }
        self.col::<Document>(COL_PROTECTIONS)
            .update_one(
                doc! { "_id": server_id },
                doc! { "$set": { "messages_deleted_at": date_bson(&now) } },
            )
            .session(&mut *session)
            .await
            .map_err(db_err("update_one", COL_PROTECTIONS))?;
        Ok(true)
    }

    async fn schedule_ended_attempt(
        &self,
        session: &mut ClientSession,
        server_id: &str,
        delete_after: Timestamp,
    ) -> Attempt<bool> {
        if !self.claim_protected_server(session, server_id).await? {
            return Ok(false);
        }
        let mut undecided = over_filter()?;
        undecided.insert("_id", server_id);
        // Missing, or something that is no date
        undecided.insert(
            "messages_delete_after",
            doc! { "$not": { "$type": "date" } },
        );
        let result = self
            .col::<Document>(COL_PROTECTIONS)
            .update_one(
                undecided,
                doc! {
                    "$set": { "messages_delete_after": date_bson(&delete_after) },
                    "$inc": { "txn_serial": 1_i64 }
                },
            )
            .session(&mut *session)
            .await
            .map_err(db_err("update_one", COL_PROTECTIONS))?;
        Ok(result.matched_count > 0)
    }

    /// Ids after `after` of `collection`'s `field`, ascending and each once,
    /// at most `limit` (0 = all of them). Read in the order of an index that
    /// starts with what `filter` asks for, and no further than `limit`
    async fn ids_after(
        &self,
        collection: &'static str,
        field: &str,
        filter: Document,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<String>> {
        use futures::StreamExt;

        let mut filter = filter;
        // After a string there are only strings: an id of another type is no
        // server
        filter.insert(field, doc! { "$gt": after.unwrap_or_default() });
        let mut wanted = doc! { "_id": 0 };
        // Puts `_id` back when that is the field
        wanted.insert(field, 1);
        let mut cursor = self
            .col::<Document>(collection)
            .find(filter)
            .projection(wanted)
            .sort(doc! { field: 1 })
            // Another field can repeat, so its rows are counted below
            .limit(if field == "_id" { limit } else { 0 })
            .await
            .map_err(|_| create_database_error!("find", collection))?;

        let mut ids: Vec<String> = Vec::new();
        while limit == 0 || (ids.len() as i64) < limit {
            let Some(row) = cursor.next().await else {
                break;
            };
            let row = row.map_err(|_| create_database_error!("find", collection))?;
            let id = row
                .get_str(field)
                .map_err(|_| create_database_error!("find", collection))?;
            if ids.last().is_none_or(|last| last != id) {
                ids.push(id.to_string());
            }
        }
        Ok(ids)
    }
}

/// `txn_serial` in an aggregation update; a row without one counts as 0
fn serial() -> Document {
    doc! { "$ifNull": ["$txn_serial", 0_i64] }
}

#[async_trait]
impl AbstractServerProtection for MongoDb {
    /// Fetch the protection row of a server, if there is one
    async fn fetch_server_protection(&self, server_id: &str) -> Result<Option<ServerProtection>> {
        // Not `query!`: under debug assertions it unwraps the driver error,
        // and the tests check that a row that does not decode is an error
        self.find_one_by_id(COL_PROTECTIONS, server_id)
            .await
            .map_err(|error| {
                revolt_config::capture_internal_error!(error);
                create_database_error!("find_one_by_id", COL_PROTECTIONS)
            })
    }

    async fn upsert_server_grant(
        &self,
        server_id: &str,
        slot_cap: u32,
        device_cap: u32,
        granted_by: &str,
        now: Timestamp,
    ) -> Result<ServerProtection> {
        check_grant_size(slot_cap, device_cap)?;
        let (row, fan_out) = run_transaction!(self, |session| self.upsert_grant_attempt(
            &mut session,
            server_id,
            slot_cap,
            device_cap,
            granted_by,
            now
        ))?;
        fan_out.report(server_id);
        Ok(row)
    }

    async fn set_server_protection_state(
        &self,
        server_id: &str,
        from: ServerProtectionState,
        to: ServerProtectionState,
        _now: Timestamp,
    ) -> Result<bool> {
        check_state_change(from, to)?;
        let fan_out = run_transaction!(self, |session| self.set_state_attempt(
            &mut session,
            server_id,
            from,
            to
        ))?;
        if let Some(fan_out) = &fan_out {
            fan_out.report(server_id);
        }
        Ok(fan_out.is_some())
    }

    async fn begin_server_ending(&self, server_id: &str, now: Timestamp) -> Result<()> {
        run_transaction!(self, |session| self.begin_ending_attempt(
            &mut session,
            server_id,
            now
        ))
    }

    async fn cancel_server_ending(&self, server_id: &str) -> Result<bool> {
        run_transaction!(self, |session| self.cancel_ending_attempt(
            &mut session,
            server_id,
            None
        ))
    }

    async fn cancel_stale_server_ending(
        &self,
        server_id: &str,
        began_before: Timestamp,
    ) -> Result<bool> {
        run_transaction!(self, |session| self.cancel_ending_attempt(
            &mut session,
            server_id,
            Some(began_before)
        ))
    }

    async fn mark_server_ending_final(&self, server_id: &str) -> Result<bool> {
        run_transaction!(self, |session| self
            .mark_final_attempt(&mut session, server_id))
    }

    async fn terminate_server_protection(
        &self,
        server_id: &str,
        by: &str,
        reason: &str,
        now: Timestamp,
    ) -> Result<()> {
        let fan_out = run_transaction!(self, |session| self.terminate_attempt(
            &mut session,
            server_id,
            by,
            reason,
            now
        ))?;
        fan_out.report(server_id);
        Ok(())
    }

    async fn delete_server_protection_data(&self, server_id: &str) -> Result<()> {
        run_transaction!(self, |session| self
            .delete_data_attempt(&mut session, server_id))
    }

    async fn reserve_channel(
        &self,
        server_id: &str,
        owner_id: &str,
        now: Timestamp,
    ) -> Result<ChannelReservation> {
        run_transaction!(self, |session| self.reserve_channel_attempt(
            &mut session,
            server_id,
            owner_id,
            now
        ))
    }

    async fn fetch_server_slots(&self, server_id: &str) -> Result<Vec<ServerSlot>> {
        use futures::TryStreamExt;

        // Not `query!`, for the reason given above
        let error = |error: mongodb::error::Error| {
            revolt_config::capture_internal_error!(error);
            create_database_error!("find", COL_SLOTS)
        };
        self.col::<ServerSlot>(COL_SLOTS)
            .find(doc! { "server_id": server_id })
            .sort(doc! { "_id": 1 })
            .await
            .map_err(error)?
            .try_collect()
            .await
            .map_err(error)
    }

    async fn repair_server_slots(
        &self,
        server_id: &str,
        now: Timestamp,
    ) -> Result<ServerSlotRepair> {
        let people = run_transaction!(self, |session| self
            .slot_people_attempt(&mut session, server_id))?;
        let Some(people) = people else {
            self.delete_server_protection_data(server_id).await?;
            return Ok(ServerSlotRepair {
                server_gone: true,
                ..Default::default()
            });
        };

        let mut repair = ServerSlotRepair::default();
        for user_id in &people {
            let result: Result<bool> = run_transaction!(self, |session| self.repair_slot_attempt(
                &mut session,
                server_id,
                user_id,
                now
            ));
            match result {
                Ok(true) => repair.repaired += 1,
                Ok(false) => {}
                Err(error) => {
                    log::error!("server slot repair failed: server={server_id} {error:?}");
                    repair.failed += 1;
                }
            }
        }

        // Slots that hold nothing any more
        self.col::<Document>(COL_SLOTS)
            .delete_many(doc! {
                "server_id": server_id,
                "channels": [],
                "$or": [
                    { "cooldown_until": null },
                    { "cooldown_until": { "$lte": timestamp_bson(&now) } }
                ]
            })
            .await
            .map_err(|_| create_database_error!("delete_many", COL_SLOTS))?;
        Ok(repair)
    }

    async fn fetch_channel_ids_by_server(&self, server_id: &str) -> Result<Vec<String>> {
        self.ids_after(COL_CHANNELS, "_id", doc! { "server": server_id }, None, 0)
            .await
    }

    async fn fetch_protected_server_ids(
        &self,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<String>> {
        if limit <= 0 {
            return Ok(vec![]);
        }
        let mut ids = BTreeSet::new();
        for (collection, field, filter) in [
            (COL_SERVERS, "_id", doc! { "protected_mode": true }),
            (COL_PROTECTIONS, "_id", doc! {}),
            (COL_STORAGE, "_id", doc! {}),
            (COL_SLOTS, "server_id", doc! {}),
        ] {
            ids.extend(
                self.ids_after(collection, field, filter, after, limit)
                    .await?,
            );
        }
        Ok(ids.into_iter().take(limit as usize).collect())
    }

    async fn stamp_no_text(&self, channel_id: &str) -> Result<bool> {
        let channel = self
            .col::<Document>(COL_CHANNELS)
            .find_one(doc! { "_id": channel_id, "channel_type": "TextChannel" })
            .projection(doc! { "server": 1 })
            .await
            .map_err(|_| create_database_error!("find_one", COL_CHANNELS))?;
        let Some(server_id) = channel
            .as_ref()
            .and_then(|channel| channel.get_str("server").ok())
        else {
            return Ok(false);
        };
        // A server's kind never changes, so nothing comes between this read
        // and the write
        let server = self
            .col::<Document>(COL_SERVERS)
            .find_one(doc! { "_id": server_id, "protected_mode": true })
            .projection(doc! { "_id": 1 })
            .await
            .map_err(|_| create_database_error!("find_one", COL_SERVERS))?;
        if server.is_none() {
            return Err(create_error!(InvalidOperation));
        }

        let result = self
            .col::<Document>(COL_CHANNELS)
            .update_one(
                doc! {
                    "_id": channel_id,
                    "channel_type": "TextChannel",
                    "protected": { "$ne": true }
                },
                doc! {
                    "$set": {
                        "no_text": true,
                        "voice.e2ee_mode": "EncryptedOnly"
                    },
                    "$unset": { "voice.allow_guests": "", "announcement": "" }
                },
            )
            .await
            .map_err(|_| create_database_error!("update_one", COL_CHANNELS))?;
        Ok(result.matched_count > 0)
    }

    async fn put_server_seat_request(
        &self,
        server_id: &str,
        user_id: &str,
        now: Timestamp,
    ) -> Result<bool> {
        run_transaction!(self, |session| self.put_seat_request_attempt(
            &mut session,
            server_id,
            user_id,
            now
        ))
    }

    async fn has_server_seat_request(&self, server_id: &str, user_id: &str) -> Result<bool> {
        self.col::<Document>(COL_SEAT_REQUESTS)
            .find_one(doc! { "_id": ServerSlot::composite_id(server_id, user_id) })
            .projection(doc! { "_id": 1 })
            .await
            .map(|row| row.is_some())
            .map_err(|_| create_database_error!("find_one", COL_SEAT_REQUESTS))
    }

    async fn fetch_server_seat_requests(&self, server_id: &str) -> Result<Vec<ServerSeatRequest>> {
        use futures::TryStreamExt;

        let error = |error: mongodb::error::Error| {
            revolt_config::capture_internal_error!(error);
            create_database_error!("find", COL_SEAT_REQUESTS)
        };
        self.col::<ServerSeatRequest>(COL_SEAT_REQUESTS)
            .find(doc! { "server_id": server_id })
            .sort(doc! { "at": 1, "_id": 1 })
            .await
            .map_err(error)?
            .try_collect()
            .await
            .map_err(error)
    }

    async fn fetch_server_seat_requests_after(
        &self,
        server_id: &str,
        after: Option<(i64, &str)>,
        limit: usize,
    ) -> Result<Vec<ServerSeatRequest>> {
        use futures::TryStreamExt;

        let error = |error: mongodb::error::Error| {
            revolt_config::capture_internal_error!(error);
            create_database_error!("find", COL_SEAT_REQUESTS)
        };
        let mut filter = doc! { "server_id": server_id };
        if let Some((at, user_id)) = after {
            let at = bson::DateTime::from_millis(at);
            filter.insert(
                "$or",
                vec![
                    doc! { "at": { "$gt": at } },
                    doc! { "at": at, "_id": { "$gt": format!("{server_id}:{user_id}") } },
                ],
            );
        }
        self.col::<ServerSeatRequest>(COL_SEAT_REQUESTS)
            .find(filter)
            .sort(doc! { "at": 1, "_id": 1 })
            .limit(limit as i64)
            .await
            .map_err(error)?
            .try_collect()
            .await
            .map_err(error)
    }

    async fn delete_server_seat_requests(
        &self,
        user_id: &str,
        server_id: Option<&str>,
    ) -> Result<()> {
        let mut filter = doc! { "user_id": user_id };
        if let Some(server_id) = server_id {
            filter.insert("server_id", server_id);
        }
        self.col::<Document>(COL_SEAT_REQUESTS)
            .delete_many(filter)
            .await
            .map(|_| ())
            .map_err(|_| create_database_error!("delete_many", COL_SEAT_REQUESTS))
    }

    async fn fetch_ended_servers(&self) -> Result<Vec<EndedServer>> {
        use futures::TryStreamExt;

        let filter = over_filter().map_err(|_| create_error!(InternalError))?;
        // The fields one by one: a row that does not read hides no other
        let rows: Vec<Document> = self
            .col::<Document>(COL_PROTECTIONS)
            .find(filter)
            .projection(doc! { "messages_delete_after": 1 })
            .sort(doc! { "messages_delete_after": 1, "_id": 1 })
            .await
            .map_err(|_| create_database_error!("find", COL_PROTECTIONS))?
            .try_collect()
            .await
            .map_err(|_| create_database_error!("find", COL_PROTECTIONS))?;
        if rows.is_empty() {
            return Ok(vec![]);
        }

        let these = doc! { "$and": [{ "_id": { "$in": row_ids(&rows) } }], "protected_mode": true };
        let servers: BTreeSet<String> = self
            .ids_after(COL_SERVERS, "_id", these, None, 0)
            .await?
            .into_iter()
            .collect();
        Ok(rows
            .iter()
            .filter_map(|row| {
                let id = row.get_str("_id").ok().filter(|id| servers.contains(*id))?;
                Some(EndedServer {
                    id: id.to_string(),
                    delete_after: date_of(row.get("messages_delete_after")),
                })
            })
            .collect())
    }

    async fn schedule_ended_server(
        &self,
        server_id: &str,
        delete_after: Timestamp,
    ) -> Result<bool> {
        run_transaction!(self, |session| self.schedule_ended_attempt(
            &mut session,
            server_id,
            delete_after
        ))
    }

    async fn delete_ended_server_messages(
        &self,
        server_id: &str,
        channel_id: &str,
        limit: u32,
        now: Timestamp,
    ) -> Result<EndedServerPiece> {
        run_transaction!(self, |session| self.delete_ended_messages_attempt(
            &mut session,
            server_id,
            channel_id,
            limit,
            now
        ))
    }

    async fn fetch_server_text_group_ids(&self, server_id: &str) -> Result<Vec<String>> {
        let channels = self.fetch_channel_ids_by_server(server_id).await?;
        self.ids_after(
            COL_GROUPS,
            "_id",
            doc! { "channel_id": { "$in": channels }, "kind": KIND_TEXT },
            None,
            0,
        )
        .await
    }

    async fn delete_ended_server_group(
        &self,
        server_id: &str,
        group_id: &str,
        limit: u32,
        now: Timestamp,
    ) -> Result<EndedServerPiece> {
        run_transaction!(self, |session| self.delete_ended_group_attempt(
            &mut session,
            server_id,
            group_id,
            limit,
            now
        ))
    }

    async fn finish_ended_server(&self, server_id: &str, now: Timestamp) -> Result<bool> {
        run_transaction!(self, |session| self.finish_ended_attempt(
            &mut session,
            server_id,
            now
        ))
    }

    async fn count_server_messages(&self, server_id: &str) -> Result<u64> {
        let channels = self.fetch_channel_ids_by_server(server_id).await?;
        self.col::<Document>(COL_MESSAGES)
            .count_documents(doc! { "channel": { "$in": channels } })
            .await
            .map_err(|_| create_database_error!("count_documents", COL_MESSAGES))
    }
}
