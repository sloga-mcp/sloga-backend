//! Reference driver for protected-channel data.
//!
//! LOCK ORDER (design 2.5 (d), extended by this lane): every path that holds
//! more than one of these collection locks takes them in this order and
//! holds them for the whole operation:
//!
//! `channels -> messages -> channel_entitlements -> servers ->
//!  server_protections -> server_members -> channel_seat_lists ->
//!  channel_seats -> server_slots -> mls_groups -> mls_commits ->
//!  mls_history_links -> mls_join_intents -> e2ee_identities ->
//!  e2ee_queue -> protected_channel_blobs -> protected_channel_storage ->
//!  protected_server_storage -> protected_channel_egress ->
//!  protected_server_egress -> protected_upload_releases ->
//!  channel_reservations -> server_seat_requests`
//!
//! The rows of a Protected server stand where the Mongo claim order puts
//! them: its grant after the server, its slots after the seats they count.
//! `protected_server_storage` and `protected_server_egress` stand beside
//! the channel counters they replace for its files.
//!
//! `protected_upload_releases` (Phase 4 slice 2, the daily release
//! counter) is APPENDED: only the chunked-reservation releases take it,
//! after `protected_channel_storage`.
//!
//! `e2ee_queue` is APPENDED (A6, W2 audit: the M9 eviction deletes the
//! squat's queued envelopes); every other Reference path takes that lock
//! alone. `mls_history_links` sits right after `mls_commits` (S4, doc 2.8);
//! here only the delete cascade holds it.
//!
//! The doc's order starts at `channel_seat_lists`. `channels` (protect sets
//! the flag atomically with the genesis list, and refuses a channel with
//! threads), `messages` (protect refuses a channel that already holds a
//! message), `channel_entitlements` (the slot cap read together with the
//! seat claims, and the admin grant's seats-in-use check), `servers`
//! (protect's owner check, decision 13 (W2)) and `server_members` (the
//! membership of every newly seated user, decision 13 (W2)) are PREFIXED,
//! so the doc's order is a suffix of this one and every path it pins stays
//! valid. Apart from the server rows (`server_protection`, same order), no
//! other Reference path holds `servers` or `server_members` together with
//! another lock (`delete_role` takes them one at a time).
//!
//! Decision 13's claim order `groups -> servers -> server_members -> seats`
//! is the Mongo write order (a liveness rule: the first write fixes the
//! snapshot). Here every lock is taken up front and held for the whole
//! operation, so the 2.5 (d) order, which puts `mls_groups` after
//! `channel_seats`, is kept; the release and Text commit paths rely on it.

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, SystemTime};

use iso8601_timestamp::Timestamp;
use revolt_result::Result;
use sha2::{Digest, Sha256};
use ulid::Ulid;

use crate::{
    channel_seats_used, check_channel_protectable, check_channel_wipeable,
    check_protect_genesis_history, check_slot_claims, check_text_first_generation,
    check_text_successor, is_genesis_reprotect, mirrored_entitlement, plan_device_removal_effect,
    plan_new_protected_channel, plan_release_group_effect, plan_seat_list_write,
    prepare_text_group, report_signer_lost, seat_list_channel_server, seat_list_signed_by_key,
    slot_releases, submitted_history_boundary, text_group_user_ids, Channel, ChannelEntitlement,
    ChannelSeat, DeviceRemovalEffect, E2EEIdentity, Member, MemberCompositeKey, MlsGroup,
    MlsGroupCreateOutcome, MlsGroupKind, ProtServerLaunch, ProtectedChannelRows,
    RatelimitEventType, ReferenceDb, ReleaseGroupEffect, SeatList, SeatListBody, SeatListCaller,
    SeatListSnapshot, SeatListSubmission, SeatListWriteDecision, SeatListWriteInput,
    SeatListWriteKind, SeatListWriteOutcome, SeatReleaseCause, ServerChannelLimits,
    ServerProtectionState, ServerSeatRequest, ServerSlot, SlotRelease, TextGroupCreator,
    MAX_CHANNEL_SLOT_CAP,
};

use super::{AbstractProtectedChannels, SeatListFlags};

fn is_open_text_group_of(group: &MlsGroup, channel_id: &str) -> bool {
    group.channel_id == channel_id && group.open && group.kind == MlsGroupKind::Text
}

/// The time in the id of a stored limit
pub(super) fn limited_at(id: &str) -> Result<SystemTime> {
    Ulid::from_string(id)
        .map(|id| id.datetime())
        .map_err(|_| create_error!(InternalError))
}

/// Text group id derivation context (design 0.4, WIRE FORMAT, never rename)
const CONTEXT_TEXT_GROUP: &str = "sloga-text-group-v1";

/// M9 (W3a audit), shared by both drivers: whether a Text create's id
/// really derives from its channel and generation (design 3.1).
///
/// Text group ids are public and deterministic, while a Call create takes
/// any 64-hex id on any channel its caller can call in. A Call row at the
/// id a Text create derives is therefore a squat by construction (a random
/// Call id equals a derived one with probability 2^-256), and
/// `create_text_mls_group` evicts it in the same atomic unit as its insert.
/// The database cannot see that the route checked the derivation, so the
/// eviction is bounded here: a create naming any other id (another call's
/// random id) keeps the `InvalidOperation` refusal and deletes nothing.
/// This is the design 3.1 equation; delta's `routes/mls/text.rs`
/// `text_group_id` is the route's copy, and the tests pin this one to the
/// 5.5 vectors.
pub(super) fn is_derived_text_group_id(group: &MlsGroup) -> bool {
    let Some(generation) = group.generation else {
        return false;
    };
    let digest = Sha256::digest(format!(
        "{CONTEXT_TEXT_GROUP}\n{}\n{generation}",
        group.channel_id
    ));
    let derived: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    derived == group.id
}

/// The audit line of an M9 eviction (ids only): the Text group, its
/// channel, and the evicted Call row's channel and creator
pub(super) fn log_call_squat_evicted(group: &MlsGroup, call_channel_id: &str, call_creator: &str) {
    log::warn!(
        "AUDIT mls_text_squat_evicted group={} channel={} call_channel={} call_creator={}",
        group.id,
        group.channel_id,
        call_channel_id,
        call_creator
    );
}

/// Decision 13 (W2): every newly seated user is a member of the server
/// (Reference has no soft deletion: a removed member is gone from the map)
fn check_members(
    members: &HashMap<MemberCompositeKey, Member>,
    server_id: &str,
    decision: &SeatListWriteDecision,
) -> Result<()> {
    let SeatListWriteDecision::Apply(plan) = decision else {
        return Ok(());
    };
    for user_id in &plan.claimed {
        let key = MemberCompositeKey {
            server: server_id.to_string(),
            user: user_id.clone(),
        };
        if !members.contains_key(&key) {
            return Err(create_error!(FailedValidation {
                error: "seated user is not a member of the server".to_string()
            }));
        }
    }
    Ok(())
}

/// Apply a seat-list plan to the locked maps. Infallible: every check ran
/// in the planner, so nothing here can fail half-way.
fn apply_decision(
    decision: &SeatListWriteDecision,
    seat_lists: &mut HashMap<String, SeatList>,
    seats: &mut HashMap<String, ChannelSeat>,
    groups: &mut HashMap<String, MlsGroup>,
    text_group_id: Option<&str>,
) {
    let SeatListWriteDecision::Apply(plan) = decision else {
        return;
    };

    seat_lists.insert(plan.row.id.clone(), plan.row.clone());
    for seat in &plan.seat_rows {
        seats.insert(seat.id.clone(), seat.clone());
    }
    if let Some(group) = text_group_id.and_then(|id| groups.get_mut(id)) {
        group.seat_list_ad_sha256 = Some(plan.seat_list_ad_sha256.clone());
        group
            .pending_removals
            .extend(plan.pending_added.iter().cloned());
        if let Some(pending) = &plan.pending_device_removals {
            group.pending_device_removals = pending.clone();
        }
        if plan.clear_signer_lost {
            group.signer_lost = None;
        }
    }
}

/// The slots of one server
pub(in crate::models) fn slots_of(
    slots: &HashMap<String, ServerSlot>,
    server_id: &str,
) -> Vec<ServerSlot> {
    slots
        .values()
        .filter(|slot| slot.server_id == server_id)
        .cloned()
        .collect()
}

/// Everyone a list claims a seat for has a slot in the server or can take
/// one. A list that adds no one is not counted
fn check_slots(
    slots: &HashMap<String, ServerSlot>,
    server_id: &str,
    slot_cap: u32,
    decision: &SeatListWriteDecision,
    now: Timestamp,
) -> Result<()> {
    match decision {
        SeatListWriteDecision::Apply(plan) if !plan.signer_returns => {
            check_slot_claims(&slots_of(slots, server_id), slot_cap, &plan.claimed, now)
        }
        _ => Ok(()),
    }
}

/// Take released seats out of their server's slots. A slot that is not there
/// is made only to hold a cooldown
fn release_slots(
    slots: &mut HashMap<String, ServerSlot>,
    server_id: &str,
    releases: &[SlotRelease],
) {
    for release in releases {
        let id = ServerSlot::composite_id(server_id, &release.user_id);
        if let Some(slot) = slots.get_mut(&id) {
            slot.release(release);
        } else if release.cooldown_until.is_some() {
            let mut slot = ServerSlot::new(server_id, &release.user_id);
            slot.release(release);
            slots.insert(id, slot);
        }
    }
}

/// What a list write does to its server's slots: the seats it claims (which
/// also settles those people's requests), then the ones it releases.
/// Infallible, as `apply_decision`
fn apply_slots(
    decision: &SeatListWriteDecision,
    server_id: &str,
    slots: &mut HashMap<String, ServerSlot>,
    requests: &mut HashMap<String, ServerSeatRequest>,
) {
    let SeatListWriteDecision::Apply(plan) = decision else {
        return;
    };
    for user_id in &plan.claimed {
        let id = ServerSlot::composite_id(server_id, user_id);
        requests.remove(&id);
        slots
            .entry(id)
            .or_insert_with(|| ServerSlot::new(server_id, user_id))
            .claim(&plan.row.id);
    }
    let releases = slot_releases(plan.seat_rows.iter().filter(|seat| !seat.is_active()));
    release_slots(slots, server_id, &releases);
}

/// The server whose slots the seats of `channel_id` count in, if any
fn slot_server(
    entitlements: &HashMap<String, ChannelEntitlement>,
    channel_id: &str,
) -> Option<String> {
    entitlements
        .values()
        .find(|row| row.channel_id == channel_id && row.server_scope)
        .map(|row| row.server_id.clone())
}

/// Apply a release primitive's effect on one open Text group (S2-D15);
/// `true` when the group was written
fn apply_release_effect(group: &mut MlsGroup, effect: ReleaseGroupEffect, path: &str) -> bool {
    match effect {
        ReleaseGroupEffect::Nothing => false,
        ReleaseGroupEffect::PendingRemoval(pending) => {
            group.pending_removals.push(pending);
            true
        }
        ReleaseGroupEffect::SignerLost(lost) => {
            report_signer_lost(path, &group.channel_id, &lost);
            group.signer_lost = Some(lost);
            true
        }
    }
}

/// The stored list's signer `(user, device)` of `channel_id`
fn stored_signer<'a>(
    seat_lists: &'a HashMap<String, SeatList>,
    channel_id: &str,
) -> Option<(&'a str, &'a str)> {
    seat_lists
        .get(channel_id)
        .map(|list| (list.signer_user_id.as_str(), list.signer_device_id.as_str()))
}

/// Whether `group`, an open Text group whose user holds an active seat in
/// its channel, loses its `signer_lost` when the device `device_id` of
/// `user_id` publishes `identity_key` (`clear_returned_signer_lost`; both
/// drivers decide it here, on rows read under their lock or inside their
/// transaction): the mark names the device, the stored list `list` names it
/// as its signer and verifies under the published key, and the device still
/// holds a leaf in the group
pub(super) fn returned_signer_clears(
    group: &MlsGroup,
    list: &SeatList,
    user_id: &str,
    device_id: &str,
    identity_key: &str,
) -> bool {
    group
        .signer_lost
        .as_ref()
        .is_some_and(|lost| lost.user_id == user_id && lost.device_id == device_id)
        && list.signer_user_id == user_id
        && list.signer_device_id == device_id
        && seat_list_signed_by_key(list, identity_key)
        && group.has_member(user_id, device_id)
}

#[async_trait]
impl AbstractProtectedChannels for ReferenceDb {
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

        let mut entitlements = self.channel_entitlements.lock().await;
        let servers = self.servers.lock().await;
        let seats = self.channel_seats.lock().await;

        // Nothing is granted to, or changed in, one channel of a Protected
        // server
        let existing = entitlements
            .values()
            .find(|existing| existing.channel_id == entitlement.channel_id);
        if entitlement.server_scope
            || existing.is_some_and(|existing| existing.server_scope)
            || std::iter::once(entitlement)
                .chain(existing)
                .filter_map(|row| servers.get(&row.server_id))
                .any(|server| server.protected_mode)
        {
            return Err(create_error!(InvalidOperation));
        }

        let channel_seats: Vec<ChannelSeat> = seats
            .values()
            .filter(|seat| seat.channel_id == entitlement.channel_id)
            .cloned()
            .collect();
        if channel_seats_used(&channel_seats, now) > entitlement.slot_cap as usize {
            return Err(create_error!(SeatCapReached {
                max: entitlement.slot_cap as usize
            }));
        }

        let stored = match entitlements
            .values()
            .find(|existing| existing.channel_id == entitlement.channel_id)
        {
            Some(existing) if existing.source != crate::ChannelEntitlementSource::AdminGrant => {
                return Err(create_error!(InvalidOperation));
            }
            Some(existing) => ChannelEntitlement {
                slot_cap: entitlement.slot_cap,
                device_cap: entitlement.device_cap,
                granted_by: entitlement.granted_by.clone(),
                ..existing.clone()
            },
            None => entitlement.clone(),
        };

        entitlements.insert(stored.id.clone(), stored.clone());
        Ok(stored)
    }

    async fn fetch_channel_entitlement(
        &self,
        channel_id: &str,
    ) -> Result<Option<ChannelEntitlement>> {
        let entitlements = self.channel_entitlements.lock().await;
        Ok(entitlements
            .values()
            .find(|entitlement| entitlement.channel_id == channel_id)
            .cloned())
    }

    async fn fetch_entitled_channel_ids(&self, server_id: &str) -> Result<Vec<String>> {
        let entitlements = self.channel_entitlements.lock().await;
        let channel_ids: BTreeSet<String> = entitlements
            .values()
            .filter(|entitlement| entitlement.server_id == server_id)
            .map(|entitlement| entitlement.channel_id.clone())
            .collect();
        Ok(channel_ids.into_iter().collect())
    }

    async fn delete_unused_admin_grants(
        &self,
        server_id: &str,
        granted_by: &str,
    ) -> Result<Vec<String>> {
        let channels = self.channels.lock().await;
        let mut entitlements = self.channel_entitlements.lock().await;

        let unused: Vec<(String, String)> = entitlements
            .values()
            .filter(|row| {
                row.server_id == server_id
                    && row.granted_by == granted_by
                    && row.source == crate::ChannelEntitlementSource::AdminGrant
                    && !row.server_scope
                    && !channels
                        .get(&row.channel_id)
                        .is_some_and(Channel::is_protected)
            })
            .map(|row| (row.id.clone(), row.channel_id.clone()))
            .collect();

        let mut channel_ids = BTreeSet::new();
        for (id, channel_id) in unused {
            entitlements.remove(&id);
            channel_ids.insert(channel_id);
        }
        Ok(channel_ids.into_iter().collect())
    }

    async fn fetch_channel_seats(&self, channel_id: &str) -> Result<Vec<ChannelSeat>> {
        let seats = self.channel_seats.lock().await;
        let mut rows: Vec<ChannelSeat> = seats
            .values()
            .filter(|seat| seat.channel_id == channel_id)
            .cloned()
            .collect();
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(rows)
    }

    async fn fetch_channel_seats_for_user(&self, user_id: &str) -> Result<Vec<ChannelSeat>> {
        let seats = self.channel_seats.lock().await;
        let mut rows: Vec<ChannelSeat> = seats
            .values()
            .filter(|seat| seat.user_id == user_id)
            .cloned()
            .collect();
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(rows)
    }

    async fn fetch_seat_list(&self, channel_id: &str) -> Result<Option<SeatList>> {
        let seat_lists = self.channel_seat_lists.lock().await;
        Ok(seat_lists.get(channel_id).cloned())
    }

    async fn fetch_seat_list_snapshot(&self, channel_id: &str) -> Result<SeatListSnapshot> {
        let seat_lists = self.channel_seat_lists.lock().await;
        let groups = self.mls_groups.lock().await;

        Ok(SeatListSnapshot {
            list: seat_lists.get(channel_id).cloned(),
            text_group: groups
                .values()
                .find(|group| is_open_text_group_of(group, channel_id))
                .cloned(),
        })
    }

    async fn fetch_readable_channels(&self, ids: &[String]) -> Result<(Vec<Channel>, Vec<String>)> {
        let channels = self.channels.lock().await;
        let stored = ids.iter().filter_map(|id| channels.get(id).cloned());
        // Nothing is encoded here, so there is nothing that can't be decoded
        Ok((stored.collect(), Vec::new()))
    }

    async fn fetch_protected_channel_rows(
        &self,
        channel_ids: &[String],
    ) -> Result<HashMap<String, ProtectedChannelRows>> {
        let seat_lists = self.channel_seat_lists.lock().await;
        let seats = self.channel_seats.lock().await;
        let groups = self.mls_groups.lock().await;
        let intents = self.mls_join_intents.lock().await;

        let rows_of = |channel_id: &String| {
            let group = groups
                .values()
                .find(|group| is_open_text_group_of(group, channel_id));
            ProtectedChannelRows {
                list: Ok(seat_lists.get(channel_id).cloned()),
                text_group: Ok(group.cloned()),
                join_intents: Ok(intents
                    .values()
                    .filter(|intent| group.is_some_and(|group| group.id == intent.group_id))
                    .cloned()
                    .collect()),
                seats: seats
                    .values()
                    .filter(|seat| seat.channel_id == *channel_id)
                    .cloned()
                    .collect(),
                unreadable_seats: Vec::new(),
            }
        };
        Ok(channel_ids
            .iter()
            .map(|id| (id.clone(), rows_of(id)))
            .collect())
    }

    async fn fetch_last_limited_at(
        &self,
        target_id: &str,
        kind: RatelimitEventType,
        within: Duration,
    ) -> Result<Option<SystemTime>> {
        let events = self.ratelimit_events.lock().await;
        let since = Ulid::from_datetime(SystemTime::now() - within).to_string();
        events
            .values()
            .filter(|event| event.target_id == target_id && event.event_type == kind)
            .filter(|event| event.id >= since)
            .map(|event| event.id.as_str())
            .max()
            .map(limited_at)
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

        let mut channels = self.channels.lock().await;
        let messages = self.messages.lock().await;
        let entitlements = self.channel_entitlements.lock().await;
        let servers = self.servers.lock().await;
        let members = self.server_members.lock().await;
        let mut seat_lists = self.channel_seat_lists.lock().await;
        let mut seats = self.channel_seats.lock().await;
        let mut groups = self.mls_groups.lock().await;

        let server_id = channels
            .get(channel_id)
            .and_then(seat_list_channel_server)
            .map(str::to_string);
        let owned_by = |user_id: &str| {
            server_id
                .as_deref()
                .and_then(|server_id| servers.get(server_id))
                .is_some_and(|server| server.owner == user_id)
        };

        // N3 (#128, decision 4 (W2)): the byte-identical retry of a protect
        // that landed is the stored success, decided before the protect
        // preconditions (which that protect made false); nothing is written
        if let Some(stored) = seat_lists.get(channel_id) {
            if is_genesis_reprotect(submission, stored) && owned_by(&stored.signer_user_id) {
                return Ok(SeatListWriteDecision::Unchanged(stored.clone()).outcome());
            }
        }

        check_channel_protectable(
            channels.get(channel_id),
            submitted_history_boundary(submission).as_deref(),
        )?;

        // Decision 13 (W2): the list's signer owns the server
        let body = SeatListBody::parse(&submission.body)?;
        if !owned_by(&body.signer_user_id) {
            return Err(create_error!(NotOwner));
        }
        let server_id = server_id.ok_or_else(|| create_error!(InvalidOperation))?;

        // S4 (4.3 "S4"): the genesis's history rules, before the message
        // probe, so a refused genesis never answers `ProtectHistoryMoved`
        check_protect_genesis_history(&body, flags.history_setting, wipe_history, now)?;

        // Decision 13 (W2): a channel with threads is refused
        if channels.values().any(|channel| {
            matches!(channel, Channel::Thread { parent_channel, .. } if parent_channel == channel_id)
        }) {
            return Err(create_error!(InvalidOperation));
        }

        // The message probe, under the `messages` lock (7.2 "S4"): with an
        // empty boundary no message at all (S1; `last_message_id` is written
        // asynchronously, so it can lag a stored message: ask the messages
        // themselves); with a boundary B no message newer than B, else
        // `ProtectHistoryMoved`. Nothing has been written yet.
        let boundary = body
            .v2
            .as_ref()
            .and_then(|lines| lines.history_boundary.as_deref());
        if messages.values().any(|message| {
            message.channel == channel_id
                && boundary.is_none_or(|boundary| message.id.as_str() > boundary)
        }) {
            return Err(match boundary {
                None => create_error!(InvalidOperation),
                Some(_) => create_error!(ProtectHistoryMoved),
            });
        }

        let entitlement = entitlements
            .values()
            .find(|entitlement| entitlement.channel_id == channel_id)
            .cloned();
        if !entitlement.as_ref().is_some_and(|entitlement| {
            entitlement.is_active() && entitlement.server_id == server_id
        }) {
            return Err(create_error!(InvalidOperation));
        }

        let channel_seats: Vec<ChannelSeat> = seats
            .values()
            .filter(|seat| seat.channel_id == channel_id)
            .cloned()
            .collect();
        let text_group = groups
            .values()
            .find(|group| is_open_text_group_of(group, channel_id))
            .cloned();
        let text_group_users = text_group_user_ids(groups.values(), channel_id);

        let decision = plan_seat_list_write(&SeatListWriteInput {
            kind: SeatListWriteKind::Protect,
            channel_id,
            submission,
            stored: seat_lists.get(channel_id),
            entitlement: entitlement.as_ref(),
            seats: &channel_seats,
            text_group: text_group.as_ref(),
            allow_claims: true,
            // A channel of a Protected server is born protected
            // (`create_protected_channel`)
            server_slots: false,
            formats_v2: flags.formats_v2,
            history_setting: flags.history_setting,
            wipe_history,
            text_group_users: &text_group_users,
            removal_reason: None,
            recovery_signer_rule: flags.recovery_signer_rule,
            // A genesis has no stored list to follow from
            caller: None,
            now,
        })?;
        check_members(&members, &server_id, &decision)?;

        apply_decision(
            &decision,
            &mut seat_lists,
            &mut seats,
            &mut groups,
            text_group.as_ref().map(|group| group.id.as_str()),
        );
        if let Some(Channel::TextChannel {
            protected,
            protected_history,
            ..
        }) = channels.get_mut(channel_id)
        {
            *protected = true;
            // S4 (2.1 "S4"): with the flag, from the signed genesis
            if let SeatListWriteDecision::Apply(plan) = &decision {
                if let Some(history) = &plan.protected_history {
                    *protected_history = Some(Box::new(history.clone()));
                }
            }
        }

        Ok(decision.outcome())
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

        let entitlements = self.channel_entitlements.lock().await;
        let protections = self.server_protections.lock().await;
        let members = self.server_members.lock().await;
        let mut seat_lists = self.channel_seat_lists.lock().await;
        let mut seats = self.channel_seats.lock().await;
        let mut slots = self.server_slots.lock().await;
        let mut groups = self.mls_groups.lock().await;
        let mut requests = self.server_seat_requests.lock().await;

        let entitlement = entitlements
            .values()
            .find(|entitlement| entitlement.channel_id == channel_id)
            .cloned();
        let channel_seats: Vec<ChannelSeat> = seats
            .values()
            .filter(|seat| seat.channel_id == channel_id)
            .cloned()
            .collect();
        let text_group = groups
            .values()
            .find(|group| is_open_text_group_of(group, channel_id))
            .cloned();
        let text_group_users = text_group_user_ids(groups.values(), channel_id);

        // The slots of the channel's server, while it takes new people
        let slot_server = entitlement
            .as_ref()
            .filter(|entitlement| entitlement.server_scope)
            .map(|entitlement| entitlement.server_id.clone());
        let slot_cap = slot_server
            .as_ref()
            .and_then(|server_id| protections.get(server_id))
            .filter(|protection| protection.state == ServerProtectionState::Active)
            .map(|protection| protection.slot_cap);

        let decision = plan_seat_list_write(&SeatListWriteInput {
            kind: SeatListWriteKind::Put,
            channel_id,
            submission,
            stored: seat_lists.get(channel_id),
            entitlement: entitlement.as_ref(),
            seats: &channel_seats,
            text_group: text_group.as_ref(),
            allow_claims,
            server_slots: slot_cap.is_some(),
            formats_v2: flags.formats_v2,
            history_setting: flags.history_setting,
            wipe_history: None,
            text_group_users: &text_group_users,
            removal_reason,
            recovery_signer_rule: flags.recovery_signer_rule,
            caller,
            now,
        })?;
        // Claims need an active entitlement (the planner refused
        // otherwise), whose server it is; without one nobody is a member
        let server_id = entitlement
            .as_ref()
            .map(|entitlement| entitlement.server_id.as_str())
            .unwrap_or_default();
        check_members(&members, server_id, &decision)?;
        if let Some(slot_cap) = slot_cap {
            check_slots(&slots, server_id, slot_cap, &decision, now)?;
        }

        apply_decision(
            &decision,
            &mut seat_lists,
            &mut seats,
            &mut groups,
            text_group.as_ref().map(|group| group.id.as_str()),
        );
        if let Some(server_id) = &slot_server {
            apply_slots(&decision, server_id, &mut slots, &mut requests);
        }

        Ok(decision.outcome())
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
        let channel_id = new.channel.id();

        let mut channels = self.channels.lock().await;
        let mut entitlements = self.channel_entitlements.lock().await;
        let mut servers = self.servers.lock().await;
        let protections = self.server_protections.lock().await;
        let members = self.server_members.lock().await;
        let mut seat_lists = self.channel_seat_lists.lock().await;
        let mut seats = self.channel_seats.lock().await;
        let mut slots = self.server_slots.lock().await;
        let mut groups = self.mls_groups.lock().await;
        let mut reservations = self.channel_reservations.lock().await;
        let mut requests = self.server_seat_requests.lock().await;

        // The byte-identical retry of a create that landed, before anything
        // that create made false (the reservation, the channel limit)
        if let Some(stored) = channels.get(channel_id) {
            if seat_list_channel_server(stored) == Some(new.server_id.as_str()) {
                if let Some(list) = seat_lists.get(channel_id) {
                    let owned = servers
                        .get(&new.server_id)
                        .is_some_and(|server| server.owner == list.signer_user_id);
                    if owned && is_genesis_reprotect(submission, list) {
                        return Ok(SeatListWriteDecision::Unchanged(list.clone()).outcome());
                    }
                }
            }
            return Err(create_error!(InvalidOperation));
        }

        let server = servers
            .get_mut(&new.server_id)
            .filter(|server| server.owner == new.owner_id)
            .ok_or_else(|| create_error!(NotOwner))?;
        if !server.protected_mode {
            return Err(create_error!(InvalidOperation));
        }
        let text = channels
            .values()
            .filter(|channel| {
                matches!(
                    channel,
                    Channel::TextChannel { server, no_text: false, .. }
                        if *server == new.server_id
                )
            })
            .count();
        limits.check(text, server.channels.len())?;

        let protection = protections
            .get(&new.server_id)
            .ok_or_else(|| create_error!(InvalidOperation))?;
        let entitlement = mirrored_entitlement(protection, channel_id, now)?;

        if !reservations.get(channel_id).is_some_and(|held| {
            held.server_id == new.server_id
                && held.owner_id == new.owner_id
                && held.expires_at > now
        }) {
            return Err(create_error!(InvalidOperation));
        }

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
        check_members(&members, &new.server_id, &decision)?;
        check_slots(&slots, &new.server_id, entitlement.slot_cap, &decision, now)?;

        // Every check is done: nothing below can fail half-way
        server.channels.push(channel_id.to_string());
        reservations.remove(channel_id);
        entitlements.insert(entitlement.id.clone(), entitlement);
        channels.insert(channel_id.to_string(), new.channel.clone());
        apply_decision(&decision, &mut seat_lists, &mut seats, &mut groups, None);
        apply_slots(&decision, &new.server_id, &mut slots, &mut requests);

        Ok(decision.outcome())
    }

    async fn request_history_wipe_as(
        &self,
        channel_id: &str,
        submission: &SeatListSubmission,
        now: Timestamp,
        caller: Option<&SeatListCaller>,
    ) -> Result<SeatListWriteOutcome> {
        let flags = SeatListFlags::read().await;

        // A subsequence of the module's order. No memberships: the wipe
        // claims no seat (4.3 "S4"). The entitlement says whether the
        // channel is one of a Protected server.
        let mut channels = self.channels.lock().await;
        let entitlements = self.channel_entitlements.lock().await;
        let mut seat_lists = self.channel_seat_lists.lock().await;
        let mut seats = self.channel_seats.lock().await;
        let mut groups = self.mls_groups.lock().await;

        let channel_seats: Vec<ChannelSeat> = seats
            .values()
            .filter(|seat| seat.channel_id == channel_id)
            .cloned()
            .collect();
        let text_group = groups
            .values()
            .find(|group| is_open_text_group_of(group, channel_id))
            .cloned();
        let text_group_users = text_group_user_ids(groups.values(), channel_id);

        let decision = plan_seat_list_write(&SeatListWriteInput {
            kind: SeatListWriteKind::Wipe,
            channel_id,
            submission,
            stored: seat_lists.get(channel_id),
            entitlement: entitlements
                .values()
                .find(|entitlement| entitlement.channel_id == channel_id),
            seats: &channel_seats,
            text_group: text_group.as_ref(),
            allow_claims: false,
            server_slots: false,
            formats_v2: flags.formats_v2,
            history_setting: flags.history_setting,
            wipe_history: None,
            text_group_users: &text_group_users,
            removal_reason: None,
            recovery_signer_rule: flags.recovery_signer_rule,
            caller,
            now,
        })?;
        // The byte-identical retry (N3) writes nothing
        let SeatListWriteDecision::Apply(plan) = &decision else {
            return Ok(decision.outcome());
        };
        let history = plan
            .protected_history
            .as_ref()
            .ok_or_else(|| create_error!(InternalError))?;
        let request = check_channel_wipeable(channels.get(channel_id), &history.boundary)?;

        apply_decision(
            &decision,
            &mut seat_lists,
            &mut seats,
            &mut groups,
            text_group.as_ref().map(|group| group.id.as_str()),
        );
        if request {
            if let Some(Channel::TextChannel {
                protected_history: Some(stored),
                ..
            }) = channels.get_mut(channel_id)
            {
                stored.wipe = history.wipe.clone();
            }
        }

        Ok(decision.outcome())
    }

    async fn create_text_mls_group_as(
        &self,
        group: &MlsGroup,
        supersedes: Option<&str>,
        creator: &TextGroupCreator,
    ) -> Result<MlsGroupCreateOutcome> {
        let seat_lists = self.channel_seat_lists.lock().await;
        let mut groups = self.mls_groups.lock().await;
        // M9: a Call squat at this id goes with its commits, join intents
        // and queued envelopes (A6)
        let mut commits = self.mls_commits.lock().await;
        let mut intents = self.mls_join_intents.lock().await;
        // Read only: a recovery create is decided on the creating user's
        // devices as registered now
        let identities = self.e2ee_identities.lock().await;
        let mut queue = self.e2ee_queue.lock().await;

        let list = seat_lists.get(&group.channel_id).ok_or_else(|| {
            create_error!(FailedValidation {
                error: "channel has no seat list".to_string()
            })
        })?;

        let open = groups
            .values()
            .find(|existing| is_open_text_group_of(existing, &group.channel_id))
            .cloned();

        match supersedes {
            Some(superseded_id) => {
                let superseded = groups
                    .get(superseded_id)
                    .ok_or_else(|| create_error!(NotFound))?;
                check_text_successor(superseded, group)?;
                if let Some(open) = open.filter(|open| open.id != superseded_id) {
                    return Ok(MlsGroupCreateOutcome::Conflict {
                        open_group_id: open.id,
                        channel_id: open.channel_id,
                    });
                }
            }
            None => {
                check_text_first_generation(group)?;
                if let Some(open) = open {
                    return Ok(MlsGroupCreateOutcome::Conflict {
                        open_group_id: open.id,
                        channel_id: open.channel_id,
                    });
                }
            }
        }

        // The superseded group as this create reads it, under the locks: a
        // recovery create is decided on its mark
        let superseded = supersedes.and_then(|id| groups.get(id));
        // The route's device list is older than these locks: a signer that
        // registered again since is no longer lost
        let creator = if creator.reads_registered_devices() {
            creator.with_registered_devices(
                identities
                    .values()
                    .filter(|identity| identity.user_id == group.created_by.user_id)
                    .map(|identity| (identity.device_id.clone(), identity.ed25519_key.clone()))
                    .collect(),
            )
        } else {
            creator.clone()
        };
        let mut prepared = prepare_text_group(group, list, &creator, superseded)?;
        // #213: a successor carries `signer_lost` over
        if let Some(superseded) = superseded {
            prepared.signer_lost = superseded.signer_lost.clone();
        }

        // A row already at the id: a Call squat at a derived id is evicted
        // (M9, see `is_derived_text_group_id`) with its Call-plane
        // dependents (the `sweep_mls_groups` cascade, plus the envelopes
        // queued for the id (A6), which would otherwise reach the Text
        // group's members as that group's; KeyPackages are keyed by device,
        // not group); any other row is refused as before
        let evicted = match groups.get(&prepared.id) {
            None => None,
            Some(taken)
                if taken.kind == MlsGroupKind::Call && is_derived_text_group_id(&prepared) =>
            {
                Some((taken.channel_id.clone(), taken.created_by.user_id.clone()))
            }
            Some(_) => return Err(create_error!(InvalidOperation)),
        };
        if evicted.is_some() {
            groups.remove(&prepared.id);
            commits.retain(|_, commit| commit.group_id != prepared.id);
            intents.retain(|_, intent| intent.group_id != prepared.id);
            queue.retain(|_, envelope| envelope.group_id.as_deref() != Some(prepared.id.as_str()));
        }

        if let Some(superseded) = supersedes.and_then(|id| groups.get_mut(id)) {
            if superseded.open {
                superseded.open = false;
                superseded.closed_at = Some(group.created_at);
                superseded.superseded_by = Some(group.id.clone());
            }
        }
        groups.insert(prepared.id.clone(), prepared);

        if let Some((call_channel_id, call_creator)) = evicted {
            log_call_squat_evicted(group, &call_channel_id, &call_creator);
        }

        Ok(MlsGroupCreateOutcome::Created)
    }

    async fn release_channel_seats_for_user(
        &self,
        user_id: &str,
        server_id: Option<&str>,
        now: Timestamp,
    ) -> Result<Vec<String>> {
        let entitlements = self.channel_entitlements.lock().await;
        let seat_lists = self.channel_seat_lists.lock().await;
        let mut seats = self.channel_seats.lock().await;
        let mut slots = self.server_slots.lock().await;
        let mut groups = self.mls_groups.lock().await;

        let scope: Option<BTreeSet<String>> = server_id.map(|server_id| {
            entitlements
                .values()
                .filter(|entitlement| entitlement.server_id == server_id)
                .map(|entitlement| entitlement.channel_id.clone())
                .collect()
        });
        let in_scope = |channel_id: &str| {
            scope
                .as_ref()
                .is_none_or(|scope| scope.contains(channel_id))
        };

        let mut affected = BTreeSet::new();

        // Plan every seat first, so a failure writes nothing
        let mut released = Vec::new();
        for seat in seats.values() {
            if seat.user_id == user_id && seat.is_active() && in_scope(&seat.channel_id) {
                let in_text_group =
                    text_group_user_ids(groups.values(), &seat.channel_id).contains(user_id);
                let mut seat = seat.clone();
                seat.release(now, SeatReleaseCause::ServerRemoval, in_text_group)?;
                released.push(seat);
            }
        }
        for seat in released {
            if let Some(server_id) = slot_server(&entitlements, &seat.channel_id) {
                release_slots(&mut slots, &server_id, &slot_releases([&seat]));
            }
            affected.insert(seat.channel_id.clone());
            seats.insert(seat.id.clone(), seat);
        }

        for group in groups.values_mut() {
            if group.open && group.kind == MlsGroupKind::Text && in_scope(&group.channel_id) {
                let signer = stored_signer(&seat_lists, &group.channel_id);
                let effect = plan_release_group_effect(group, user_id, signer, now);
                if apply_release_effect(group, effect, "server_removal") {
                    affected.insert(group.channel_id.clone());
                }
            }
        }

        Ok(affected.into_iter().collect())
    }

    async fn release_channel_seat(
        &self,
        channel_id: &str,
        user_id: &str,
        expected_seated_at: Timestamp,
        cause: SeatReleaseCause,
        now: Timestamp,
    ) -> Result<bool> {
        let entitlements = self.channel_entitlements.lock().await;
        let seat_lists = self.channel_seat_lists.lock().await;
        let mut seats = self.channel_seats.lock().await;
        let mut slots = self.server_slots.lock().await;
        let mut groups = self.mls_groups.lock().await;

        let id = ChannelSeat::composite_id(channel_id, user_id);
        let Some(seat) = seats
            .get(&id)
            .filter(|seat| seat.is_active() && seat.seated_at == expected_seated_at)
        else {
            return Ok(false);
        };

        let in_text_group = text_group_user_ids(groups.values(), channel_id).contains(user_id);
        let mut seat = seat.clone();
        seat.release(now, cause, in_text_group)?;
        if let Some(server_id) = slot_server(&entitlements, channel_id) {
            release_slots(&mut slots, &server_id, &slot_releases([&seat]));
        }
        seats.insert(id, seat);

        if let Some(group) = groups
            .values_mut()
            .find(|group| is_open_text_group_of(group, channel_id))
        {
            let signer = stored_signer(&seat_lists, channel_id);
            let effect = plan_release_group_effect(group, user_id, signer, now);
            apply_release_effect(group, effect, "release_channel_seat");
        }
        Ok(true)
    }

    async fn add_pending_device_removal(
        &self,
        user_id: &str,
        device_id: &str,
        now: Timestamp,
    ) -> Result<Vec<String>> {
        let seat_lists = self.channel_seat_lists.lock().await;
        let mut groups = self.mls_groups.lock().await;

        let mut touched = BTreeSet::new();
        for group in groups.values_mut() {
            if !(group.open && group.kind == MlsGroupKind::Text) {
                continue;
            }
            let signer = stored_signer(&seat_lists, &group.channel_id);
            match plan_device_removal_effect(group, user_id, device_id, signer, now) {
                None => {}
                Some(DeviceRemovalEffect::Pending(pending)) => {
                    group.pending_device_removals.push(pending);
                    touched.insert(group.channel_id.clone());
                }
                Some(DeviceRemovalEffect::SignerLost(lost)) => {
                    report_signer_lost("device_revoked", &group.channel_id, &lost);
                    group.signer_lost = Some(lost);
                    touched.insert(group.channel_id.clone());
                }
            }
        }
        Ok(touched.into_iter().collect())
    }

    async fn clear_returned_signer_lost(
        &self,
        user_id: &str,
        device_id: &str,
        identity_key: &str,
    ) -> Result<Vec<String>> {
        let seat_lists = self.channel_seat_lists.lock().await;
        let seats = self.channel_seats.lock().await;
        let mut groups = self.mls_groups.lock().await;
        // Held until the marks are cleared. Removing a device deletes this
        // row under the same lock and marks the signer lost again only
        // after that delete, so the delete lands either before this check
        // (nothing is cleared) or after the clear (the removal's marking
        // step then finds no mark and sets one): a removed device never
        // ends with its mark cleared. (That marking step runs while
        // `formats_v2` is on; with it off a removal marks nothing, whether
        // or not a clear ran.)
        let identities = self.e2ee_identities.lock().await;
        let registered = identities
            .get(&E2EEIdentity::composite_id(user_id, device_id))
            .is_some_and(|identity| identity.ed25519_key == identity_key);
        if !registered {
            return Ok(vec![]);
        }

        // From the user's ACTIVE seats: a mark set by releasing the
        // signer's own seat is never undone here
        let seated: BTreeSet<&str> = seats
            .values()
            .filter(|seat| seat.user_id == user_id && seat.is_active())
            .map(|seat| seat.channel_id.as_str())
            .collect();

        let mut cleared = BTreeSet::new();
        for group in groups.values_mut() {
            if !(group.open
                && group.kind == MlsGroupKind::Text
                && seated.contains(group.channel_id.as_str()))
            {
                continue;
            }
            let Some(list) = seat_lists.get(&group.channel_id) else {
                continue;
            };
            if returned_signer_clears(group, list, user_id, device_id, identity_key) {
                group.signer_lost = None;
                cleared.insert(group.channel_id.clone());
            }
        }
        Ok(cleared.into_iter().collect())
    }

    async fn fetch_channels_with_active_seats(
        &self,
        after: Option<String>,
        limit: i64,
    ) -> Result<Vec<String>> {
        let Ok(limit) = usize::try_from(limit) else {
            return Ok(vec![]);
        };
        let seats = self.channel_seats.lock().await;
        let channel_ids: BTreeSet<&str> = seats
            .values()
            .filter(|seat| seat.is_active())
            .map(|seat| seat.channel_id.as_str())
            .filter(|channel_id| after.as_deref().is_none_or(|after| *channel_id > after))
            .collect();
        Ok(channel_ids
            .into_iter()
            .take(limit)
            .map(str::to_string)
            .collect())
    }

    async fn delete_protected_channel_data(&self, channel_id: &str) -> Result<()> {
        use crate::{AbstractProtectedChannelBlobs, ProtectedBlobDeletedReason};

        let mut entitlements = self.channel_entitlements.lock().await;
        let mut protections = self.server_protections.lock().await;
        let mut seat_lists = self.channel_seat_lists.lock().await;
        let mut seats = self.channel_seats.lock().await;
        let mut slots = self.server_slots.lock().await;
        let mut groups = self.mls_groups.lock().await;
        let mut commits = self.mls_commits.lock().await;
        let mut links = self.mls_history_links.lock().await;
        let mut intents = self.mls_join_intents.lock().await;

        // The seats go, but not the cooldowns they would have left on their
        // server's slots: an active one is released on the normal terms
        if let Some(server_id) = slot_server(&entitlements, channel_id) {
            let now = Timestamp::now_utc();
            let in_group = text_group_user_ids(groups.values(), channel_id);
            let mut released = Vec::new();
            for seat in seats.values().filter(|seat| seat.channel_id == channel_id) {
                let mut seat = seat.clone();
                if seat.is_active() {
                    let in_group = in_group.contains(&seat.user_id);
                    seat.release(now, SeatReleaseCause::ServerRemoval, in_group)?;
                }
                released.push(seat);
            }
            release_slots(&mut slots, &server_id, &slot_releases(&released));
            // If the server is ending, this can't be undone any more
            if let Some(row) = protections
                .get_mut(&server_id)
                .filter(|row| row.state == ServerProtectionState::Ending)
            {
                row.ending_is_final = true;
                row.txn_serial += 1;
            }
        }

        entitlements.retain(|_, entitlement| entitlement.channel_id != channel_id);
        seat_lists.remove(channel_id);
        seats.retain(|_, seat| seat.channel_id != channel_id);

        // C7: the Text group rows go too, open or closed
        let text_group_ids: BTreeSet<String> = groups
            .values()
            .filter(|group| group.channel_id == channel_id && group.kind == MlsGroupKind::Text)
            .map(|group| group.id.clone())
            .collect();
        groups.retain(|id, _| !text_group_ids.contains(id));

        commits.retain(|_, commit| !text_group_ids.contains(&commit.group_id));
        // S4 (2.8): the history links these groups hold go with them
        links.retain(|_, link| !text_group_ids.contains(&link.group_id));
        intents.retain(|_, intent| !text_group_ids.contains(&intent.group_id));

        // S4 (7.5): the `history_wipes` job's lease row, under its own lock
        // alone (it is never held with another)
        drop((
            entitlements,
            protections,
            seat_lists,
            seats,
            slots,
            groups,
            commits,
            links,
            intents,
        ));
        self.history_wipe_leases.lock().await.remove(channel_id);

        // S3: after the cascade, as on Mongo, and with no map held (the mark
        // takes its own locks)
        let reason = ProtectedBlobDeletedReason::ChannelDeleted;
        self.mark_protected_blobs_deleted_for_channel(channel_id, reason)
            .await?;
        Ok(())
    }
}
