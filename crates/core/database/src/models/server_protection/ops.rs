use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::{
    ChannelReservation, EndedServer, EndedServerPiece, ServerProtection, ServerProtectionState,
    ServerSeatRequest, ServerSlot, ServerSlotRepair,
};

#[cfg(feature = "mongodb")]
mod mongodb;
mod reference;

/// The grant of a Protected server and the rows that hang on it.
///
/// Claims and releases of the slots happen where seats do: in
/// `AbstractProtectedChannels`, in the transaction of the seat. Every write
/// here of more than one row is one transaction too (or happens under the
/// Reference locks), in the same order: `servers -> server_protections ->
/// channel_entitlements -> server_members -> server_slots`.
#[async_trait]
pub trait AbstractServerProtection: Sync + Send {
    /// Fetch the protection row of a server. `None` = the server has none;
    /// any other failure is an error
    async fn fetch_server_protection(&self, server_id: &str) -> Result<Option<ServerProtection>>;

    /// Give a Protected server `slot_cap` seats by hand. The first grant
    /// also fixes the devices per person, which later ones must name too; its
    /// row starts `Active`, and a later one leaves the state as it
    /// is. The server's channel rows follow. Which sizes are on offer is the
    /// caller's business.
    ///
    /// `InvalidOperation` for a server that is gone, ordinary, ending, over
    /// or not granted by hand, and for other devices per person than were
    /// first granted; `SeatCapReached` below the slots in use.
    async fn upsert_server_grant(
        &self,
        server_id: &str,
        slot_cap: u32,
        device_cap: u32,
        granted_by: &str,
        now: Timestamp,
    ) -> Result<ServerProtection>;

    /// Move a server and every channel row that follows it from one state to
    /// another, in one transaction. `false`, with nothing written, when the
    /// server is not in `from`. A server whose channels and channel rows
    /// don't match is reported, and the rows there are change.
    ///
    /// Only between `Active`, `Grace` and `Frozen`, and from those to
    /// `Expired`; anything else is `InvalidOperation`.
    async fn set_server_protection_state(
        &self,
        server_id: &str,
        from: ServerProtectionState,
        to: ServerProtectionState,
        now: Timestamp,
    ) -> Result<bool>;

    /// Mark a Protected server as being deleted: from here on nothing can be
    /// granted, created or claimed in it, except the owner's own seat, which
    /// may come back so that they can still publish a list. The state it was
    /// in is kept, also when this is called again; `now` is when this
    /// attempt began. A server without a row gets one, so that a first grant
    /// can't slip in. Its channel rows stay as they are.
    async fn begin_server_ending(&self, server_id: &str, now: Timestamp) -> Result<()>;

    /// Undo `begin_server_ending`, for a delete that failed before it
    /// destroyed anything. `false`, with nothing changed, when the server is
    /// not ending (any more; a terminated server stays terminated), and when
    /// this or an earlier attempt already destroyed something: from the
    /// first channel or `delete_server_protection_data` on, an ending can
    /// only be finished.
    async fn cancel_server_ending(&self, server_id: &str) -> Result<bool>;

    /// `cancel_server_ending` for an ending that began before
    /// `began_before`, of a delete that stopped half way and left a living
    /// server marked. `false`, with nothing changed, also for one that began
    /// later. Should that delete still be running, its
    /// `mark_server_ending_final` answers `false` and it stops with nothing
    /// destroyed.
    async fn cancel_stale_server_ending(
        &self,
        server_id: &str,
        began_before: Timestamp,
    ) -> Result<bool>;

    /// Set the point from which a server's ending can only be finished:
    /// `cancel_server_ending` answers `false` from here on. `false`, with
    /// nothing changed, when the server is not ending. Repeating it is safe.
    async fn mark_server_ending_final(&self, server_id: &str) -> Result<bool>;

    /// End a Protected server for good, whatever state it is in and also
    /// when it has no row. Its channel rows become `Deleted`. Its row says
    /// who did it, when and why. Repeating it changes nothing of that.
    /// Running calls are the caller's to stop.
    async fn terminate_server_protection(
        &self,
        server_id: &str,
        by: &str,
        reason: &str,
        now: Timestamp,
    ) -> Result<()>;

    /// Delete what a Protected server leaves behind: slots, reservations,
    /// seat requests and storage counters, and its protection row once the
    /// server's own row is gone. Idempotent.
    ///
    /// Called twice when a server is deleted: after its channels are gone,
    /// and again after the server row is. In between, the row keeps saying
    /// that the server is ending, which can't be undone any more. A server
    /// that still exists and is neither ending nor terminated is refused
    /// (`InvalidOperation`).
    async fn delete_server_protection_data(&self, server_id: &str) -> Result<()>;

    /// Reserve an id for a channel `owner_id` is about to create. The owner
    /// only (`NotOwner`), in a Protected server with an active grant, and at
    /// most `MAX_CHANNEL_RESERVATIONS` at once (`InvalidOperation`).
    async fn reserve_channel(
        &self,
        server_id: &str,
        owner_id: &str,
        now: Timestamp,
    ) -> Result<ChannelReservation>;

    /// Every slot of a server, in use or not, sorted by id
    async fn fetch_server_slots(&self, server_id: &str) -> Result<Vec<ServerSlot>>;

    /// Bring a server's slots in line with its channel seats, one person at
    /// a time. A cooldown is never shortened or removed, and a person whose
    /// rows can't be read is left as they were (`failed`). For a server that
    /// is gone, everything `delete_server_protection_data` deletes goes.
    async fn repair_server_slots(
        &self,
        server_id: &str,
        now: Timestamp,
    ) -> Result<ServerSlotRepair>;

    /// The ids of every channel of a server, of any kind, as stored now
    async fn fetch_channel_ids_by_server(&self, server_id: &str) -> Result<Vec<String>>;

    /// Up to `limit` server ids after `after`, ascending: every Protected
    /// server, and every id that a protection row, a slot or a storage
    /// counter still names although its server is gone
    async fn fetch_protected_server_ids(
        &self,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<String>>;

    /// Turn a channel of a Protected server into one without a text chat
    /// that takes encrypted calls only and no guests, in one write. `false`
    /// for a protected channel and for one that is not a `TextChannel`;
    /// `InvalidOperation` in an ordinary server.
    async fn stamp_no_text(&self, channel_id: &str) -> Result<bool>;

    /// Store a member's request for a seat; `true` when they had none.
    /// `InvalidOperation` for someone who is no member or is seated already,
    /// and in a server whose grant is not active: its owner can give nobody a
    /// seat. How often one may ask is the caller's business.
    async fn put_server_seat_request(
        &self,
        server_id: &str,
        user_id: &str,
        now: Timestamp,
    ) -> Result<bool>;

    /// Whether a request of `user_id` is stored
    async fn has_server_seat_request(&self, server_id: &str, user_id: &str) -> Result<bool>;

    /// The requests of a server, oldest first
    async fn fetch_server_seat_requests(&self, server_id: &str) -> Result<Vec<ServerSeatRequest>>;

    /// At most `limit` requests of a server, oldest first, that come after
    /// the one `after`: when it was made, in milliseconds since 1970, and by
    /// whom. That one may be gone by now.
    async fn fetch_server_seat_requests_after(
        &self,
        server_id: &str,
        after: Option<(i64, &str)>,
        limit: usize,
    ) -> Result<Vec<ServerSeatRequest>>;

    /// Delete a person's request in one server, or in every server when none
    /// is named. A claimed seat deletes it by itself
    async fn delete_server_seat_requests(
        &self,
        user_id: &str,
        server_id: Option<&str>,
    ) -> Result<()>;

    /// The Protected servers that are over (`ServerProtection::is_over`) and
    /// whose messages are not known to be gone, those due first at the front
    async fn fetch_ended_servers(&self) -> Result<Vec<EndedServer>>;

    /// Decide that the messages of a server that is over may be deleted from
    /// `delete_after` on. `true` once: `false`, with nothing changed, when
    /// that was decided before, and for every other server.
    async fn schedule_ended_server(&self, server_id: &str, delete_after: Timestamp)
        -> Result<bool>;

    /// Delete the next messages of one channel of a server that is over, at
    /// most `limit` (one at least), with their files, polls and sheets. All
    /// or nothing, and everything it depends on is read again each time: a
    /// Protected server that is over and due at `now`, without a legal hold,
    /// and a channel of its own whose entitlement is not one that lives or
    /// belongs elsewhere.
    async fn delete_ended_server_messages(
        &self,
        server_id: &str,
        channel_id: &str,
        limit: u32,
        now: Timestamp,
    ) -> Result<EndedServerPiece>;

    /// The ids of the Text groups, open or closed, of a server's channels
    async fn fetch_server_text_group_ids(&self, server_id: &str) -> Result<Vec<String>>;

    /// `delete_ended_server_messages` for one Text group: at most `limit` of
    /// its commits, history links and join intents, and the group itself
    /// once none is left, which nothing can then be added to
    async fn delete_ended_server_group(
        &self,
        server_id: &str,
        group_id: &str,
        limit: u32,
        now: Timestamp,
    ) -> Result<EndedServerPiece>;

    /// Note that the messages of a server that is over are gone. `true`
    /// once: `false`, with nothing changed, while a message or a Text group
    /// of its channels is left, and whenever none could be deleted
    async fn finish_ended_server(&self, server_id: &str, now: Timestamp) -> Result<bool>;

    /// How many messages the channels of a server hold
    async fn count_server_messages(&self, server_id: &str) -> Result<u64>;
}

#[cfg(test)]
pub(crate) mod server_protection_tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;

    use iso8601_timestamp::{Duration, Timestamp};

    use crate::{ChannelEntitlementSource, Database, ServerProtection, ServerProtectionState};

    type Hook = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

    tokio::task_local! {
        /// What a slot repair of the named person runs between its reads and
        /// its write
        static SLOT_REPAIR_HOOK: (String, Hook);

        /// What a piece of the named server's deletion runs between its
        /// checks and its first delete
        static ENDED_PIECE_HOOK: (String, Hook);

        /// Set while the read of a legal hold fails
        static HOLD_READ_FAILS: ();
    }

    /// Called by the Mongo driver (`#[cfg(test)]` only)
    #[cfg(feature = "mongodb")]
    pub(super) async fn run_slot_repair_hook(user_id: &str) {
        let hook = SLOT_REPAIR_HOOK
            .try_with(|(user, hook)| (user == user_id).then(|| hook.clone()))
            .ok()
            .flatten();
        if let Some(hook) = hook {
            hook().await;
        }
    }

    /// Run `test` with `hook` called in every slot repair of `user_id`
    /// (task-local, so other tests are unaffected)
    pub(crate) async fn with_slot_repair_hook<F: Future>(
        user_id: &str,
        hook: Hook,
        test: F,
    ) -> F::Output {
        SLOT_REPAIR_HOOK
            .scope((user_id.to_string(), hook), test)
            .await
    }

    /// Called by the Mongo driver (`#[cfg(test)]` only)
    #[cfg(feature = "mongodb")]
    pub(super) async fn run_ended_piece_hook(server_id: &str) {
        let hook = ENDED_PIECE_HOOK
            .try_with(|(server, hook)| (server == server_id).then(|| hook.clone()))
            .ok()
            .flatten();
        if let Some(hook) = hook {
            hook().await;
        }
    }

    /// Run `test` with `hook` called in every piece deleted of `server_id`
    #[cfg(feature = "mongodb")]
    pub(crate) async fn with_ended_piece_hook<F: Future>(
        server_id: &str,
        hook: Hook,
        test: F,
    ) -> F::Output {
        ENDED_PIECE_HOOK
            .scope((server_id.to_string(), hook), test)
            .await
    }

    /// Called by both drivers (`#[cfg(test)]` only) where they read a hold
    pub(super) fn read_of_a_hold() -> revolt_result::Result<()> {
        if HOLD_READ_FAILS.try_with(|_| ()).is_ok() {
            return Err(create_error!(InternalError));
        }
        Ok(())
    }

    /// Run `test` while no legal hold can be read
    pub(crate) async fn without_reading_holds<F: Future>(test: F) -> F::Output {
        HOLD_READ_FAILS.scope((), test).await
    }

    /// A row in `state`, with everything else as a grant writes it
    pub(crate) fn protection(server_id: &str, state: ServerProtectionState) -> ServerProtection {
        ServerProtection {
            id: server_id.to_string(),
            source: ChannelEntitlementSource::AdminGrant,
            tank_id: None,
            slot_cap: 10,
            device_cap: 4,
            state,
            granted_by: "01ADMIN".to_string(),
            txn_serial: 0,
            // Whole milliseconds, as Mongo stores them
            created_at: Timestamp::UNIX_EPOCH
                .checked_add(Duration::milliseconds(1_790_812_800_000))
                .expect("timestamp"),
            ending_from: None,
            ending_is_final: false,
            ending_since: None,
            termination: None,
            messages_delete_after: None,
            messages_deleted_at: None,
        }
    }

    /// Store a row, replacing the server's row if there is one
    pub(crate) async fn put_protection(db: &Database, row: &ServerProtection) {
        match db {
            Database::Reference(reference) => {
                reference
                    .server_protections
                    .lock()
                    .await
                    .insert(row.id.clone(), row.clone());
            }
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => {
                mongo
                    .col::<ServerProtection>("server_protections")
                    .replace_one(bson::doc! { "_id": &row.id }, row)
                    .upsert(true)
                    .await
                    .expect("put protection");
            }
        }
    }

    #[tokio::test]
    async fn fetch_reads_the_servers_own_row_or_none() {
        database_test!(|db| async move {
            let row = protection("01PROTECTED", ServerProtectionState::Grace);
            put_protection(&db, &row).await;

            assert_eq!(
                db.fetch_server_protection("01PROTECTED")
                    .await
                    .expect("fetch"),
                Some(row)
            );
            assert_eq!(
                db.fetch_server_protection("01ORDINARY")
                    .await
                    .expect("fetch"),
                None
            );
        });
    }

    /// A row that does not decode is an error, never "no row"; a state this
    /// build does not know still decodes. Both need a stored document, so
    /// the Reference driver has nothing to check here
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn an_unreadable_row_is_an_error() {
        database_test!(|db| async move {
            if let Database::MongoDb(mongo) = &db {
                let rows = mongo.col::<bson::Document>("server_protections");
                rows.insert_one(bson::doc! { "_id": "01BROKEN", "state": "active" })
                    .await
                    .expect("insert");
                db.fetch_server_protection("01BROKEN")
                    .await
                    .expect_err("a row without its fields");

                put_protection(&db, &protection("01LATER", ServerProtectionState::Active)).await;
                rows.update_one(
                    bson::doc! { "_id": "01LATER" },
                    bson::doc! { "$set": { "state": "paused" } },
                )
                .await
                .expect("update");
                let row = db
                    .fetch_server_protection("01LATER")
                    .await
                    .expect("fetch")
                    .expect("a row");
                assert_eq!(row.state, ServerProtectionState::Frozen);
            }
        });
    }
}
