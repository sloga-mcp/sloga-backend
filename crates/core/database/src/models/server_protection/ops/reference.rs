//! Reference driver for the rows of a Protected server. Locks are taken in
//! the order at the head of `protected_channels/ops/reference.rs` and held
//! for the whole operation; every check runs before the first write.

use std::collections::{BTreeSet, HashMap};

use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::models::protected_channels::ops::reference::slots_of;
use crate::{
    check_grant_size, check_state_change, ending_is_stale, plan_ending_undo, plan_server_grant,
    plan_slot_repair, reservation_expiry, ungranted_protection, AbstractPolls, AbstractSoftRes,
    Channel, ChannelEntitlement, ChannelEntitlementState, ChannelFanOut, ChannelReservation,
    ChannelSeat, EndedServer, EndedServerPiece, EndingUndo, MemberCompositeKey, Message,
    MlsGroupKind, ReferenceDb, Server, ServerLegalHold, ServerProtection, ServerProtectionState,
    ServerSeatRequest, ServerSlot, ServerSlotRepair, ServerTermination, VoiceE2eeMode,
    MAX_CHANNEL_RESERVATIONS,
};

use super::AbstractServerProtection;

/// Change every channel row that follows the server, and count them against
/// the protected channels it has
fn fan_out(
    channels: &HashMap<String, Channel>,
    entitlements: &mut HashMap<String, ChannelEntitlement>,
    server_id: &str,
    change: impl Fn(&mut ChannelEntitlement),
) -> ChannelFanOut {
    let mut rows = 0;
    for row in entitlements
        .values_mut()
        .filter(|row| row.server_id == server_id && row.server_scope)
    {
        change(row);
        rows += 1;
    }
    let channels = channels
        .values()
        .filter(|channel| channel.is_protected() && channel.server() == Some(server_id))
        .count() as u64;
    ChannelFanOut { rows, channels }
}

/// Whether nothing may be deleted of this server at `now`, and why: only a
/// Protected server that is over and due, without a legal hold
fn ended_server_stop(
    servers: &HashMap<String, Server>,
    protections: &HashMap<String, ServerProtection>,
    holds: &HashMap<String, ServerLegalHold>,
    server_id: &str,
    now: Timestamp,
) -> Result<Option<EndedServerPiece>> {
    let protected = servers
        .get(server_id)
        .is_some_and(|server| server.protected_mode);
    let due = protections.get(server_id).is_some_and(|row| {
        row.is_over()
            && row.messages_deleted_at.is_none()
            && row.messages_delete_after.is_some_and(|after| after <= now)
    });
    if !protected || !due {
        return Ok(Some(EndedServerPiece::Refused));
    }
    #[cfg(test)]
    super::server_protection_tests::read_of_a_hold()?;
    Ok(holds
        .contains_key(server_id)
        .then_some(EndedServerPiece::Held))
}

/// Whether `channel_id` is a channel of this server that went with it. Its
/// entitlement may be gone, but one that lives, or that is another server's
/// or its own, says no
fn went_with_its_server(
    channels: &HashMap<String, Channel>,
    entitlements: &HashMap<String, ChannelEntitlement>,
    server_id: &str,
    channel_id: &str,
) -> bool {
    channels
        .get(channel_id)
        .is_some_and(|channel| channel.server() == Some(server_id))
        && entitlements
            .values()
            .filter(|row| row.channel_id == channel_id)
            .all(|row| {
                row.server_id == server_id
                    && row.server_scope
                    && row.state == ChannelEntitlementState::Deleted
            })
}

/// The ids of the files a message holds, its own and those of a message it
/// forwards
fn file_ids(message: &Message) -> impl Iterator<Item = String> + '_ {
    let forwarded = message
        .forwarded
        .iter()
        .flat_map(|snapshot| snapshot.attachments.iter());
    message
        .attachments
        .iter()
        .flatten()
        .chain(forwarded)
        .map(|file| file.id.clone())
}

/// Delete the first `limit` rows of `rows`, by id, that `of_group` finds; how
/// many
fn drop_first<T>(
    rows: &mut HashMap<String, T>,
    limit: usize,
    of_group: impl Fn(&T) -> bool,
) -> usize {
    let mut ids: Vec<String> = rows
        .iter()
        .filter(|(_, row)| of_group(row))
        .map(|(id, _)| id.clone())
        .collect();
    ids.sort();
    ids.truncate(limit);
    for id in &ids {
        rows.remove(id);
    }
    ids.len()
}

/// Put back the state a server had before its ending, given `began_before`
/// only if that began earlier. Whether something changed
fn undo_ending(
    protections: &mut HashMap<String, ServerProtection>,
    server_id: &str,
    began_before: Option<Timestamp>,
) -> bool {
    let Some(row) = protections.get_mut(server_id) else {
        return false;
    };
    if began_before.is_some_and(|before| !ending_is_stale(row.ending_since, before)) {
        return false;
    }
    match plan_ending_undo(
        row.state,
        row.ending_from,
        row.ending_is_final,
        row.slot_cap,
    ) {
        EndingUndo::Keep => false,
        EndingUndo::PutBack(state) => {
            row.state = state;
            row.ending_from = None;
            row.ending_since = None;
            row.txn_serial += 1;
            true
        }
        EndingUndo::Remove => {
            protections.remove(server_id);
            true
        }
    }
}

#[async_trait]
impl AbstractServerProtection for ReferenceDb {
    /// Fetch the protection row of a server, if there is one
    async fn fetch_server_protection(&self, server_id: &str) -> Result<Option<ServerProtection>> {
        let protections = self.server_protections.lock().await;
        Ok(protections.get(server_id).cloned())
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

        let channels = self.channels.lock().await;
        let mut entitlements = self.channel_entitlements.lock().await;
        let servers = self.servers.lock().await;
        let mut protections = self.server_protections.lock().await;
        let slots = self.server_slots.lock().await;

        if !servers
            .get(server_id)
            .is_some_and(|server| server.protected_mode)
        {
            return Err(create_error!(InvalidOperation));
        }
        let stored = protections.get(server_id);
        let mut row = plan_server_grant(
            stored,
            server_id,
            slot_cap,
            device_cap,
            granted_by,
            &slots_of(&slots, server_id),
            now,
        )?;
        if stored.is_some() {
            row.txn_serial += 1;
        }
        protections.insert(server_id.to_string(), row.clone());
        fan_out(&channels, &mut entitlements, server_id, |entitlement| {
            entitlement.slot_cap = slot_cap;
        })
        .report(server_id);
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
        let channel_state = to
            .channel_state()
            .ok_or_else(|| create_error!(InternalError))?;

        let channels = self.channels.lock().await;
        let mut entitlements = self.channel_entitlements.lock().await;
        let mut protections = self.server_protections.lock().await;

        let Some(row) = protections
            .get_mut(server_id)
            .filter(|row| row.state == from)
        else {
            return Ok(false);
        };
        row.state = to;
        row.txn_serial += 1;
        fan_out(&channels, &mut entitlements, server_id, |entitlement| {
            entitlement.state = channel_state.clone();
        })
        .report(server_id);
        Ok(true)
    }

    async fn begin_server_ending(&self, server_id: &str, now: Timestamp) -> Result<()> {
        let servers = self.servers.lock().await;
        let mut protections = self.server_protections.lock().await;

        if let Some(row) = protections.get_mut(server_id) {
            // Already ending: the state it was in before is the one to go
            // back to, not this one
            if row.state != ServerProtectionState::Ending {
                row.ending_from = Some(row.state);
                row.state = ServerProtectionState::Ending;
            }
            row.ending_since = Some(now);
            row.txn_serial += 1;
            return Ok(());
        }
        let server = servers
            .get(server_id)
            .filter(|server| server.protected_mode)
            .ok_or_else(|| create_error!(InvalidOperation))?;
        let state = ServerProtectionState::Ending;
        protections.insert(
            server_id.to_string(),
            ServerProtection {
                ending_since: Some(now),
                ..ungranted_protection(server_id, state, &server.owner, now)
            },
        );
        Ok(())
    }

    async fn cancel_server_ending(&self, server_id: &str) -> Result<bool> {
        Ok(undo_ending(
            &mut *self.server_protections.lock().await,
            server_id,
            None,
        ))
    }

    async fn cancel_stale_server_ending(
        &self,
        server_id: &str,
        began_before: Timestamp,
    ) -> Result<bool> {
        Ok(undo_ending(
            &mut *self.server_protections.lock().await,
            server_id,
            Some(began_before),
        ))
    }

    async fn mark_server_ending_final(&self, server_id: &str) -> Result<bool> {
        let mut protections = self.server_protections.lock().await;
        let Some(row) = protections
            .get_mut(server_id)
            .filter(|row| row.state == ServerProtectionState::Ending)
        else {
            return Ok(false);
        };
        row.ending_is_final = true;
        row.txn_serial += 1;
        Ok(true)
    }

    async fn terminate_server_protection(
        &self,
        server_id: &str,
        by: &str,
        reason: &str,
        now: Timestamp,
    ) -> Result<()> {
        let termination = ServerTermination {
            by: by.to_string(),
            at: now,
            reason: reason.to_string(),
        };
        let channels = self.channels.lock().await;
        let mut entitlements = self.channel_entitlements.lock().await;
        let servers = self.servers.lock().await;
        let mut protections = self.server_protections.lock().await;

        let state = ServerProtectionState::Terminated;
        if let Some(row) = protections.get_mut(server_id) {
            row.state = state;
            row.ending_from = None;
            row.ending_since = None;
            row.termination.get_or_insert(termination);
            row.txn_serial += 1;
        } else if servers
            .get(server_id)
            .is_some_and(|server| server.protected_mode)
        {
            protections.insert(
                server_id.to_string(),
                ServerProtection {
                    termination: Some(termination),
                    ..ungranted_protection(server_id, state, by, now)
                },
            );
        } else {
            return Err(create_error!(InvalidOperation));
        }
        fan_out(&channels, &mut entitlements, server_id, |entitlement| {
            entitlement.state = ChannelEntitlementState::Deleted;
        })
        .report(server_id);
        Ok(())
    }

    async fn delete_server_protection_data(&self, server_id: &str) -> Result<()> {
        let servers = self.servers.lock().await;
        let mut protections = self.server_protections.lock().await;
        let mut slots = self.server_slots.lock().await;
        let mut storage = self.protected_server_storage.lock().await;
        let mut egress = self.protected_server_egress.lock().await;
        let mut reservations = self.channel_reservations.lock().await;
        let mut requests = self.server_seat_requests.lock().await;

        let exists = servers.contains_key(server_id);
        if exists {
            // Only of a server on its way out, and from here on there is no
            // way back
            let row = protections
                .get_mut(server_id)
                .filter(|row| {
                    matches!(
                        row.state,
                        ServerProtectionState::Ending | ServerProtectionState::Terminated
                    )
                })
                .ok_or_else(|| create_error!(InvalidOperation))?;
            row.ending_is_final = true;
            row.txn_serial += 1;
        }
        slots.retain(|_, slot| slot.server_id != server_id);
        storage.remove(server_id);
        egress.retain(|_, day| day.server_id != server_id);
        reservations.retain(|_, held| held.server_id != server_id);
        requests.retain(|_, request| request.server_id != server_id);
        if !exists {
            protections.remove(server_id);
        }
        Ok(())
    }

    async fn reserve_channel(
        &self,
        server_id: &str,
        owner_id: &str,
        now: Timestamp,
    ) -> Result<ChannelReservation> {
        let servers = self.servers.lock().await;
        let protections = self.server_protections.lock().await;
        let mut reservations = self.channel_reservations.lock().await;

        let server = servers
            .get(server_id)
            .filter(|server| server.owner == owner_id)
            .ok_or_else(|| create_error!(NotOwner))?;
        let active = protections
            .get(server_id)
            .is_some_and(|row| row.state == ServerProtectionState::Active);
        if !server.protected_mode || !active {
            return Err(create_error!(InvalidOperation));
        }
        // No TTL index here: the lapsed ones go when they are in the way
        reservations.retain(|_, held| held.expires_at > now);
        let held = reservations
            .values()
            .filter(|held| held.server_id == server_id)
            .count();
        if held >= MAX_CHANNEL_RESERVATIONS {
            return Err(create_error!(InvalidOperation));
        }
        let reservation = ChannelReservation {
            id: ulid::Ulid::new().to_string(),
            server_id: server_id.to_string(),
            owner_id: owner_id.to_string(),
            expires_at: reservation_expiry(now)?,
        };
        reservations.insert(reservation.id.clone(), reservation.clone());
        Ok(reservation)
    }

    async fn fetch_server_slots(&self, server_id: &str) -> Result<Vec<ServerSlot>> {
        let slots = self.server_slots.lock().await;
        let mut slots = slots_of(&slots, server_id);
        slots.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(slots)
    }

    async fn repair_server_slots(
        &self,
        server_id: &str,
        now: Timestamp,
    ) -> Result<ServerSlotRepair> {
        if !self.servers.lock().await.contains_key(server_id) {
            self.delete_server_protection_data(server_id).await?;
            return Ok(ServerSlotRepair {
                server_gone: true,
                ..Default::default()
            });
        }

        let entitlements = self.channel_entitlements.lock().await;
        let seats = self.channel_seats.lock().await;
        let mut slots = self.server_slots.lock().await;

        let (gone, kept): (Vec<&ChannelEntitlement>, Vec<&ChannelEntitlement>) = entitlements
            .values()
            .filter(|row| row.server_id == server_id && row.server_scope)
            .partition(|row| row.state == ChannelEntitlementState::Deleted);
        let gone: BTreeSet<String> = gone.iter().map(|row| row.channel_id.clone()).collect();
        let kept: BTreeSet<&str> = kept.iter().map(|row| row.channel_id.as_str()).collect();

        let mut people: BTreeSet<String> = slots
            .values()
            .filter(|slot| slot.server_id == server_id)
            .map(|slot| slot.user_id.clone())
            .collect();
        people.extend(
            seats
                .values()
                .filter(|seat| kept.contains(seat.channel_id.as_str()))
                .map(|seat| seat.user_id.clone()),
        );

        let mut repair = ServerSlotRepair::default();
        for user_id in &people {
            let theirs: Vec<ChannelSeat> = seats
                .values()
                .filter(|seat| seat.user_id == *user_id && kept.contains(seat.channel_id.as_str()))
                .cloned()
                .collect();
            let id = ServerSlot::composite_id(server_id, user_id);
            if let Some(slot) =
                plan_slot_repair(slots.get(&id), server_id, user_id, &theirs, &gone, now)
            {
                slots.insert(id, slot);
                repair.repaired += 1;
            }
        }
        // Slots that hold nothing any more
        slots.retain(|_, slot| slot.server_id != server_id || slot.is_used(now));
        Ok(repair)
    }

    async fn fetch_channel_ids_by_server(&self, server_id: &str) -> Result<Vec<String>> {
        let channels = self.channels.lock().await;
        let mut ids: Vec<String> = channels
            .values()
            .filter(|channel| channel.server() == Some(server_id))
            .map(|channel| channel.id().to_string())
            .collect();
        ids.sort();
        Ok(ids)
    }

    async fn fetch_protected_server_ids(
        &self,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<String>> {
        let Ok(limit) = usize::try_from(limit) else {
            return Ok(vec![]);
        };
        let servers = self.servers.lock().await;
        let protections = self.server_protections.lock().await;
        let slots = self.server_slots.lock().await;
        let storage = self.protected_server_storage.lock().await;

        let ids: BTreeSet<&str> = servers
            .values()
            .filter(|server| server.protected_mode)
            .map(|server| server.id.as_str())
            .chain(protections.keys().map(String::as_str))
            .chain(slots.values().map(|slot| slot.server_id.as_str()))
            .chain(storage.keys().map(String::as_str))
            .filter(|id| after.is_none_or(|after| *id > after))
            .collect();
        Ok(ids.into_iter().take(limit).map(str::to_string).collect())
    }

    async fn stamp_no_text(&self, channel_id: &str) -> Result<bool> {
        let mut channels = self.channels.lock().await;
        let servers = self.servers.lock().await;

        let Some(Channel::TextChannel {
            server,
            voice,
            announcement,
            protected,
            no_text,
            ..
        }) = channels.get_mut(channel_id)
        else {
            return Ok(false);
        };
        if !servers
            .get(server.as_str())
            .is_some_and(|server| server.protected_mode)
        {
            return Err(create_error!(InvalidOperation));
        }
        if *protected {
            return Ok(false);
        }
        *no_text = true;
        *announcement = None;
        let voice = voice.get_or_insert_with(Default::default);
        voice.e2ee_mode = Some(VoiceE2eeMode::EncryptedOnly);
        voice.allow_guests = None;
        Ok(true)
    }

    async fn put_server_seat_request(
        &self,
        server_id: &str,
        user_id: &str,
        now: Timestamp,
    ) -> Result<bool> {
        let protections = self.server_protections.lock().await;
        let members = self.server_members.lock().await;
        let slots = self.server_slots.lock().await;
        let mut requests = self.server_seat_requests.lock().await;

        let active = protections
            .get(server_id)
            .is_some_and(|row| row.state == ServerProtectionState::Active);
        let member = members.contains_key(&MemberCompositeKey {
            server: server_id.to_string(),
            user: user_id.to_string(),
        });
        let id = ServerSlot::composite_id(server_id, user_id);
        let seated = slots.get(&id).is_some_and(|slot| !slot.channels.is_empty());
        if !active || !member || seated {
            return Err(create_error!(InvalidOperation));
        }
        let request = ServerSeatRequest {
            id: id.clone(),
            server_id: server_id.to_string(),
            user_id: user_id.to_string(),
            at: now,
        };
        Ok(requests.insert(id, request).is_none())
    }

    async fn has_server_seat_request(&self, server_id: &str, user_id: &str) -> Result<bool> {
        let requests = self.server_seat_requests.lock().await;
        Ok(requests.contains_key(&ServerSlot::composite_id(server_id, user_id)))
    }

    async fn fetch_server_seat_requests(&self, server_id: &str) -> Result<Vec<ServerSeatRequest>> {
        let requests = self.server_seat_requests.lock().await;
        let mut rows: Vec<ServerSeatRequest> = requests
            .values()
            .filter(|request| request.server_id == server_id)
            .cloned()
            .collect();
        rows.sort_by(|a, b| (a.at, &a.id).cmp(&(b.at, &b.id)));
        Ok(rows)
    }

    async fn fetch_server_seat_requests_after(
        &self,
        server_id: &str,
        after: Option<(i64, &str)>,
        limit: usize,
    ) -> Result<Vec<ServerSeatRequest>> {
        // Whole milliseconds, as Mongo stores them
        let place = |request: &ServerSeatRequest| {
            let at = request.at.duration_since(Timestamp::UNIX_EPOCH);
            (at.whole_milliseconds() as i64, request.id.clone())
        };
        let after = after.map(|(at, user_id)| (at, format!("{server_id}:{user_id}")));
        let mut rows = self.fetch_server_seat_requests(server_id).await?;
        rows.retain(|request| after.as_ref().is_none_or(|after| place(request) > *after));
        rows.sort_by_key(place);
        rows.truncate(limit);
        Ok(rows)
    }

    async fn delete_server_seat_requests(
        &self,
        user_id: &str,
        server_id: Option<&str>,
    ) -> Result<()> {
        let mut requests = self.server_seat_requests.lock().await;
        requests.retain(|_, request| {
            request.user_id != user_id
                || server_id.is_some_and(|server_id| request.server_id != server_id)
        });
        Ok(())
    }

    async fn fetch_ended_servers(&self) -> Result<Vec<EndedServer>> {
        let servers = self.servers.lock().await;
        let protections = self.server_protections.lock().await;
        let mut ended: Vec<EndedServer> = protections
            .values()
            .filter(|row| row.is_over() && row.messages_deleted_at.is_none())
            .filter(|row| {
                servers
                    .get(&row.id)
                    .is_some_and(|server| server.protected_mode)
            })
            .map(|row| EndedServer {
                id: row.id.clone(),
                delete_after: row.messages_delete_after,
            })
            .collect();
        ended.sort_by(|a, b| (a.delete_after, &a.id).cmp(&(b.delete_after, &b.id)));
        Ok(ended)
    }

    async fn schedule_ended_server(
        &self,
        server_id: &str,
        delete_after: Timestamp,
    ) -> Result<bool> {
        let servers = self.servers.lock().await;
        let mut protections = self.server_protections.lock().await;
        if !servers
            .get(server_id)
            .is_some_and(|server| server.protected_mode)
        {
            return Ok(false);
        }
        let Some(row) = protections.get_mut(server_id).filter(|row| {
            row.is_over()
                && row.messages_deleted_at.is_none()
                && row.messages_delete_after.is_none()
        }) else {
            return Ok(false);
        };
        row.messages_delete_after = Some(delete_after);
        row.txn_serial += 1;
        Ok(true)
    }

    async fn delete_ended_server_messages(
        &self,
        server_id: &str,
        channel_id: &str,
        limit: u32,
        now: Timestamp,
    ) -> Result<EndedServerPiece> {
        let channels = self.channels.lock().await;
        let mut messages = self.messages.lock().await;
        let entitlements = self.channel_entitlements.lock().await;
        let servers = self.servers.lock().await;
        let mut protections = self.server_protections.lock().await;
        let holds = self.server_legal_holds.lock().await;

        if let Some(stop) = ended_server_stop(&servers, &protections, &holds, server_id, now)? {
            return Ok(stop);
        }
        if !went_with_its_server(&channels, &entitlements, server_id, channel_id) {
            return Ok(EndedServerPiece::Refused);
        }

        let mut rows: Vec<&Message> = messages
            .values()
            .filter(|message| message.channel == channel_id)
            .collect();
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        rows.truncate(limit.max(1) as usize);
        let files: Vec<String> = rows.iter().copied().flat_map(file_ids).collect();
        // An encrypted message has no poll and no sheet
        let plain: Vec<String> = rows
            .iter()
            .filter(|message| message.encrypted.is_none())
            .map(|message| message.id.clone())
            .collect();
        let ids: Vec<String> = rows.iter().map(|message| message.id.clone()).collect();

        for id in &ids {
            messages.remove(id);
        }
        if let Some(row) = protections.get_mut(server_id) {
            row.txn_serial += 1;
        }
        // What hangs on the messages has locks of its own, taken once these
        // are free
        drop((
            channels,
            messages,
            entitlements,
            servers,
            protections,
            holds,
        ));

        let mut stored = self.files.lock().await;
        for id in &files {
            // Only one that says itself that it is of these messages
            if let Some(file) = stored.get_mut(id).filter(|file| {
                file.used_for
                    .as_ref()
                    .is_some_and(|used_for| ids.contains(&used_for.id))
            }) {
                file.deleted = Some(true);
            }
        }
        drop(stored);
        self.delete_polls_for_messages(&plain).await?;
        self.delete_softres_for_messages(&plain).await?;
        Ok(EndedServerPiece::Deleted(ids.len() as u64))
    }

    async fn fetch_server_text_group_ids(&self, server_id: &str) -> Result<Vec<String>> {
        let channels = self.fetch_channel_ids_by_server(server_id).await?;
        let groups = self.mls_groups.lock().await;
        let mut ids: Vec<String> = groups
            .values()
            .filter(|group| {
                group.kind == MlsGroupKind::Text && channels.contains(&group.channel_id)
            })
            .map(|group| group.id.clone())
            .collect();
        ids.sort();
        Ok(ids)
    }

    async fn delete_ended_server_group(
        &self,
        server_id: &str,
        group_id: &str,
        limit: u32,
        now: Timestamp,
    ) -> Result<EndedServerPiece> {
        let channels = self.channels.lock().await;
        let entitlements = self.channel_entitlements.lock().await;
        let servers = self.servers.lock().await;
        let mut protections = self.server_protections.lock().await;
        let mut groups = self.mls_groups.lock().await;
        let mut commits = self.mls_commits.lock().await;
        let mut links = self.mls_history_links.lock().await;
        let mut intents = self.mls_join_intents.lock().await;
        let holds = self.server_legal_holds.lock().await;

        let Some(group) = groups
            .get(group_id)
            .filter(|group| group.kind == MlsGroupKind::Text)
        else {
            return Ok(EndedServerPiece::Deleted(0));
        };
        if let Some(stop) = ended_server_stop(&servers, &protections, &holds, server_id, now)? {
            return Ok(stop);
        }
        if !went_with_its_server(&channels, &entitlements, server_id, &group.channel_id) {
            return Ok(EndedServerPiece::Refused);
        }

        let limit = limit.max(1) as usize;
        let mut deleted = drop_first(&mut *commits, limit, |row| row.group_id == group_id);
        deleted += drop_first(&mut *links, limit - deleted, |row| row.group_id == group_id);
        deleted += drop_first(&mut *intents, limit - deleted, |row| {
            row.group_id == group_id
        });
        // At the limit there may be more: the group stays, and is found again
        if deleted < limit {
            groups.remove(group_id);
            deleted += 1;
        }
        if let Some(row) = protections.get_mut(server_id) {
            row.txn_serial += 1;
        }
        Ok(EndedServerPiece::Deleted(deleted as u64))
    }

    async fn finish_ended_server(&self, server_id: &str, now: Timestamp) -> Result<bool> {
        let channels = self.channels.lock().await;
        let messages = self.messages.lock().await;
        let servers = self.servers.lock().await;
        let mut protections = self.server_protections.lock().await;
        let groups = self.mls_groups.lock().await;
        let holds = self.server_legal_holds.lock().await;

        if ended_server_stop(&servers, &protections, &holds, server_id, now)?.is_some() {
            return Ok(false);
        }
        let of_server = |channel_id: &str| {
            channels
                .get(channel_id)
                .is_some_and(|channel| channel.server() == Some(server_id))
        };
        let left = messages.values().any(|message| of_server(&message.channel))
            || groups
                .values()
                .any(|group| group.kind == MlsGroupKind::Text && of_server(&group.channel_id));
        if left {
            return Ok(false);
        }
        let Some(row) = protections.get_mut(server_id) else {
            return Ok(false);
        };
        row.messages_deleted_at = Some(now);
        row.txn_serial += 1;
        Ok(true)
    }

    async fn count_server_messages(&self, server_id: &str) -> Result<u64> {
        let channels = self.fetch_channel_ids_by_server(server_id).await?;
        let messages = self.messages.lock().await;
        Ok(messages
            .values()
            .filter(|message| channels.contains(&message.channel))
            .count() as u64)
    }
}
