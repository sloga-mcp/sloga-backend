use revolt_config::config;
use revolt_database::{
    util::{permissions::perms, reference::Reference},
    voice::{
        assert_call_caps_admit, drop_voice_participant_session, get_channel_node,
        get_user_voice_channel_in_server, get_user_voice_channels, get_voice_channel_members,
        join_call_occupancy_refuses, raise_if_in_voice, recorded_voice_connections,
        set_call_answer_marker, set_call_notification_recipients, set_call_video_hint,
        set_channel_node, set_voice_participant_session, take_call_answer_marker,
        take_call_video_hint, tear_down_removed_connections, voice_mode_gate,
        voice_mode_refusal_error, EvictionFailure, UserVoiceChannel, VoiceClient,
    },
    Channel, Database, GuestOrUserSession, Session, User, VoiceE2eeMode, VoiceSeat,
    VOICE_MODE_APP_TOO_OLD, VOICE_MODE_MIN_CLIENT_LEVEL,
};
use revolt_models::v0;
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, Result, ToRevoltError};

use rocket::{serde::json::Json, State};

/// Device-qualified join (media E2EE, plan Q4): the claimed device must be a
/// registered E2EE device of the calling user AND the calling session must be
/// bound to it — a stolen web token cannot then impersonate a device identity
/// on the SFU. A bare join (no device id) is the pre-E2EE path and passes.
///
/// Shared by `join_call` and `screen_leg` (android-screen-share plan §2.1
/// step 5) rather than copied: a duplicated security check drifts, and the
/// leg's identity is derived from a device claim exactly as the primary's is.
pub(crate) async fn assert_device_bound_session(
    db: &Database,
    user: &User,
    session: &Session,
    device_id: Option<&str>,
) -> Result<()> {
    let Some(device_id) = device_id else {
        return Ok(());
    };

    crate::routes::mls::require_media_e2ee_enabled().await?;

    let identity = db
        .fetch_e2ee_identity(&user.id, device_id)
        .await
        .map_err(|_| {
            create_error!(FailedValidation {
                error: "joining device is not registered".to_string()
            })
        })?;

    identity.assert_bound_session(&session.id)
}

/// Whether this is a guest on its way out: one that is being removed, or one
/// that is being turned into a full account. The request guard looks at
/// neither, so `join_call` asks. Never true for an account that is not a
/// guest.
fn guest_is_leaving(user: &User) -> bool {
    user.is_guest() && (user.guest_purge.is_some() || user.guest_upgrading())
}

/// The seat a join asks for: a device seat when the request names an
/// encryption device, a bare one when it does not. The device itself is
/// proven by `assert_device_bound_session`.
fn request_seat(names_device: bool) -> VoiceSeat {
    if names_device {
        VoiceSeat::Device
    } else {
        VoiceSeat::Bare
    }
}

/// Whether the app is too old to join a channel in this mode: the channel
/// needs an encryption device and the app did not report a level that knows
/// the Encrypted-only rules. Shipped apps report no level, and nothing asks
/// for one in an Automatic or Open channel.
///
/// CLIENT-CLAIMED: `level` is only the app's word about itself. It grants
/// nothing: it can only add this one refusal, which keeps honest older apps,
/// with their "stay unencrypted" paths, out of Encrypted-only calls.
fn app_too_old_for_mode(mode: VoiceE2eeMode, level: Option<u32>) -> bool {
    mode.requires_device()
        && !matches!(level, Some(level) if level >= VOICE_MODE_MIN_CLIENT_LEVEL)
}

/// The mode a join reply names: none for Automatic, so the reply for a
/// channel with no stored mode is what it always was.
fn reply_mode(mode: VoiceE2eeMode) -> Option<v0::VoiceE2eeMode> {
    (mode != VoiceE2eeMode::Automatic).then(|| mode.into())
}

/// # Join Call
///
/// Asks the voice server for a token to join the call.
#[openapi(tag = "Voice")]
#[post("/<target>/join_call", data = "<data>")]
pub async fn call(
    db: &State<Database>,
    voice_client: &State<VoiceClient>,
    guard: GuestOrUserSession,
    target: Reference<'_>,
    data: Json<v0::DataJoinCall>,
) -> Result<Json<v0::CreateVoiceUserResponse>> {
    // The one voice route a guest's session gets into. The guard says who is
    // calling and nothing more: what a guest may join is decided below, by
    // the permission check and then by the mode gate.
    let GuestOrUserSession { user, session } = guard;

    if !voice_client.is_enabled() {
        return Err(create_error!(LiveKitUnavailable));
    }

    let v0::DataJoinCall {
        node,
        force_disconnect,
        recipients,
        device_id,
        rejoin,
        answer,
        video,
        voice_mode_level,
    } = data.into_inner();

    if user.bot.is_some() && force_disconnect == Some(true) {
        return Err(create_error!(IsBot));
    }

    // A guest that is being removed, or is being turned into a full account,
    // joins no call. Asked before anything is read for the request, so such
    // a guest learns nothing about the channel.
    if guest_is_leaving(&user) {
        return Err(create_error!(GuestNotAllowed));
    }

    assert_device_bound_session(db, &user, &session, device_id.as_deref()).await?;

    let channel = target.as_channel(db).await?;

    let mut permissions = perms(db, &user).channel(&channel);

    let current_permissions = calculate_channel_permissions(&mut permissions).await;
    current_permissions.throw_if_lacking_channel_permission(ChannelPermission::Connect)?;

    // A protected channel is refused by name (decision 18 (W2)), after
    // Connect, so a caller who cannot connect gets the same error whether
    // or not the channel is protected, and before the voice shape is read
    // or anything is torn down, minted or recorded. It carries no voice
    // today (`Channel::update` refuses one), so without this it would
    // answer `NotAVoiceChannel`. Keyed on the channel alone, never on a
    // feature flag. The voice shape is read after Connect for the same
    // reason: a caller who cannot connect learns nothing of the channel.
    if channel.is_protected() {
        return Err(create_error!(ChannelProtected));
    }

    let Some(voice_info) = channel.voice() else {
        return Err(create_error!(NotAVoiceChannel));
    };

    // The channel's call encryption mode and the guest rules, as one gate
    // shared with every other way into a call. It stands after the
    // permission check because it binds the server owner and staff too, and
    // before the roster is read, so before anything is torn down, minted or
    // recorded. The seat is the one this request asks for. A guest gets in
    // only where the gate says so: an Open channel with guests turned on,
    // in a server that takes guests, on a bare seat.
    let seat = request_seat(device_id.is_some());
    if let Err(refusal) = voice_mode_gate(db, &user, &channel, seat).await? {
        return Err(voice_mode_refusal_error(refusal));
    }

    // Past the gate, so a seat with a device where one is needed. An app
    // that does not say it knows the Encrypted-only rules is still kept out
    // of such a channel.
    if app_too_old_for_mode(channel.voice_mode(), voice_mode_level) {
        return Err(create_error!(FailedValidation {
            error: VOICE_MODE_APP_TOO_OLD.to_string()
        }));
    }

    let user_voice_channel = UserVoiceChannel::from_channel(&channel);

    // The occupancy rule is the database crate's, the one a tokenless move
    // asks before it sends its target here (merge slice M2B-1, RRB-5), so the
    // two can never disagree about whether this channel is full for this
    // joiner.
    let members = get_voice_channel_members(&user_voice_channel).await?;
    if join_call_occupancy_refuses(
        members.as_deref(),
        voice_info.max_users,
        current_permissions.has(ChannelPermission::ManageChannel as u64),
    ) {
        return Err(create_error!(CannotJoinCall));
    }

    // Call-admission caps (D12 video-participant cap + T-20 MLS SFU-token
    // coupling), enforced against THIS channel for the joining user. This is
    // the shared front-door check (`assert_call_caps_admit`); the moderator
    // voice-move path enforces the identical caps so a privileged door cannot
    // bypass them. Both run OUTSIDE the E2EE device block above (which is
    // gated by require_media_e2ee_enabled), so a non-E2EE / downgraded client
    // that omits device_id cannot bypass them. The only reconnect exemption is
    // server-written membership (same-channel voice state for D12, MLS group
    // membership by user_id for T-20) — NEVER the client-controlled
    // `force_disconnect`, which the real client always sends (6.6 blocker).
    assert_call_caps_admit(db, &user_voice_channel, &user.id).await?;

    let existing_node = get_channel_node(channel.id()).await?;
    let has_existing_node = existing_node.is_some(); // we move existing_node in the next statement so this is the quickest way to know if we need to set it.

    let config = config().await;

    // A server-level voice region only decides where a room is OPENED; it
    // must never move a live room out from under its participants.
    let server_region = match channel.server() {
        Some(server_id) if !has_existing_node => {
            db.fetch_server(server_id).await?.voice_region
        }
        _ => None,
    };

    let node = resolve_join_node(existing_node, server_region, node, |candidate| {
        config.hosts.livekit.contains_key(candidate)
    })
    .ok_or_else(|| create_error!(UnknownNode))?;

    let node_host = config
        .hosts
        .livekit
        .get(&node)
        .ok_or_else(|| create_error!(UnknownNode))?
        .clone();

    // An automatic rejoin must not take the seat back from a connection
    // that is live in another channel (AFK plan Wave 5b-2 S-b, Stage 1
    // I-10): a sibling that was offline when this user was moved would
    // otherwise force-disconnect the moved seat out of its destination.
    // Checked before anything below is torn down. `vc:{user}` alone can be
    // stale after a lost `participant_left` (P2-3), so a listed channel only
    // counts while its `{user}:{server}` pointer still names it; that
    // pointer is keyed by the channel id itself for a DM or group
    // (`create_voice_state`).
    if rejoin == Some(true) {
        let mut previous = Vec::new();
        for previous_channel in get_user_voice_channels(&user.id).await? {
            let pointer = get_user_voice_channel_in_server(
                &user.id,
                previous_channel
                    .server_id
                    .as_deref()
                    .unwrap_or(&previous_channel.id),
            )
            .await?;
            previous.push((previous_channel.id, pointer));
        }

        if rejoin_conflict(&previous, channel.id()) {
            return Err(create_error!(AlreadyConnected));
        }
    }

    // CLIENT-CLAIMED: `answer` and `video` are only the app's word for which
    // button its user pressed. They grant nothing. Every refusal above has
    // already run for this join as for any other, the token below is minted
    // from the permissions alone, and all `answer` can do is add one more
    // refusal. Both count only where a call rings, a direct message or a
    // group, never a channel of a server, and only while `call_signals` is
    // on: otherwise this is the join it always was. Whether a join answers
    // in the sense the voice server and a decline care about (it lands in a
    // call somebody else is in) is read from the roster, not from `answer`:
    // an older app, or a plain "Join" button, never sends it.
    let rings = config.features.call_signals
        && matches!(
            channel,
            Channel::DirectMessage { .. } | Channel::Group { .. }
        );
    let answering = join_answers_a_ring(rings, answer, rejoin);
    let video_ring = rings && video == Some(true);
    // A join its user asked for, where calls ring: not the app putting a
    // dropped connection back.
    let fresh_join = rings && rejoin != Some(true);
    // Such a join into a call somebody else is already in: it takes the call,
    // whether or not the app said it answers.
    let joins_somebody = fresh_join && !answer_finds_nobody(members.as_deref(), &user.id);

    // Answering a call that nobody is in any more must not start a new one
    // and ring everybody back. The roster is the one the occupancy rule read
    // above. Refused here, before the force-disconnect, the token, the room
    // and the session record, so a refused answer leaves the user's other
    // call, and everything else, exactly as it was.
    if answering && answer_finds_nobody(members.as_deref(), &user.id) {
        return Err(create_error!(CallEnded));
    }

    if force_disconnect == Some(true) {
        // Finds and disconnects any existing voice connections by the user,
        // should only ever loop once but just to cover our backs. Every
        // channel is tried: a failure in one never stops the next.
        //
        // Each channel follows the same removal rule as
        // `remove_user_from_voice_channel` in the database crate (AFK S-3
        // D-2, amended by WA-R / RA2-1): every connection of the user the SFU
        // lists is evicted, then EXACTLY the connection records this removal
        // knows about are deleted, through the set mode of the teardown
        // script. It is spelled out here because this route's failures are
        // best-effort: a channel whose removal cannot be decided is left as
        // it is and the join still proceeds, so a dead SFU node or a stale
        // entry can never lock a user out of rejoining.
        //
        // ORDERING RULE: the recorded connections are read BEFORE the SFU
        // listing, never after. Read after, a sibling that records between
        // the listing and the read looks stale (recorded but not listed) and
        // is deleted while live (S-3 WA-1). Read before, such a sibling is in
        // neither set, and `delete_voice_connections`' survivor scan keeps
        // its state. This path decides from a listing, so it NEVER runs the
        // whole-user `delete_voice_state`: that would erase the late
        // sibling's state.
        for previous_channel in get_user_voice_channels(&user.id).await? {
            // The kicked participant's session no longer owns anything here,
            // and the record written below is for THIS channel only, which
            // may not be this one. Dropped before the removal, so a move in
            // flight out of this channel fails its re-check instead of
            // handing the session this join kicks a token for the
            // destination (lane 6a4). A kick is not a reconnect: the reason
            // a leave keeps the record does not apply.
            //
            // A failed drop skips THIS channel, as a failed record read or
            // eviction below does: nothing of it is released, evicted or torn
            // down, and the join proceeds (merge slice M2A-2). Evicting
            // anyway would be the unsafe direction: the kicked session would
            // keep a record a move could still hand a token to. What the
            // record that could not be dropped names then depends on where
            // this join goes (merge slice SEC6-4 / S6A-13):
            //
            // - into ANOTHER channel: that record is left alone and still
            //   names a session that is still connected here, because it was
            //   not kicked, so a later move out of here reaches a live owner.
            // - into THIS same channel: the record written at the end of this
            //   join replaces it and hands ownership to the new session,
            //   while the old seat, never kicked, survives beside it. No
            //   token can reach that old seat (a move is announced to the
            //   recorded session alone), and the next move out of the channel
            //   evicts it with every other connection of the user there.
            if let Err(error) = drop_voice_participant_session(&previous_channel.id, &user.id).await
            {
                log::warn!(
                    "force-disconnect of {} from {}: the session record could not be \
                     dropped, so nothing there is evicted or torn down: {error:?}",
                    user.id,
                    previous_channel.id
                );
                continue;
            }

            // Reconnect ends any remote-control grant (plan §1): this path
            // removes the participant and the fresh token below is minted
            // with `can_publish_data: false`, so a controller's capability
            // silently dies here while Redis would keep reading "active".
            // Terminate explicitly — and never "helpfully" re-grant on
            // rejoin.
            revolt_database::voice::remote_control::release_remote_control_for_user(
                db,
                voice_client,
                &previous_channel,
                &user.id,
                "reconnected",
                // The old participant is still connected here — the
                // removal below is best-effort (a failed eviction leaves it
                // in place and the join proceeds), so the capability must
                // be revoked rather than assumed gone.
                false,
            )
            .await;

            // 1. The recorded sids, first. A failed read is never taken for
            //    an empty set: nothing of this channel is evicted or torn
            //    down (ERROR + Sentry through `to_internal_error`), and the
            //    remaining channels are still tried. It is not propagated,
            //    because the failure is this channel's cleanup, not the join
            //    itself: whatever of it is live stays as it was, visible.
            let recorded: Vec<String> =
                match recorded_voice_connections(&previous_channel, &user.id)
                    .await
                    .to_internal_error()
                {
                    Ok(recorded) => recorded.into_iter().map(|(sid, _)| sid).collect(),
                    Err(error) => {
                        log::warn!(
                            "force-disconnect of {} from {}: the connection records could not \
                             be read, so nothing there is evicted or torn down: {error:?}",
                            user.id,
                            previous_channel.id
                        );
                        continue;
                    }
                };

            // 2. ONE listing of the channel's room, every connection of the
            //    user in it evicted (primaries and screen legs). `Ok(None)`:
            //    the SFU has no such room. `Ok(Some(sids))`: the primaries
            //    it listed and evicted, empty when it listed nothing of the
            //    user. `Err`: a listed connection may still be live, so
            //    NOTHING of this channel is torn down, and the survivor stays
            //    visible and syncable. A failure of the SFU itself was
            //    already reported (ERROR + Sentry) where it arose; a node
            //    name no configuration knows (`UnknownNode`) is reported only
            //    by the WARN below. Either way the join proceeds, as it always
            //    has on a failed eviction here, so whether the room was
            //    listed (`EvictionFailure`, AFK S-3 WBR-3) changes nothing
            //    on this path and both cases map back to the plain error. No
            //    node pinned: the call has ended, there is nothing to evict,
            //    and its ghost is torn down below from the recorded sids.
            let evicted = match get_channel_node(&previous_channel.id).await? {
                Some(node) => match voice_client
                    .remove_user_if_present_sids(&node, &user.id, &previous_channel.id)
                    .await
                    .map_err(EvictionFailure::into_error)
                {
                    Ok(evicted) => evicted,
                    Err(error) => {
                        log::warn!(
                            "force-disconnect of {} from {}: the eviction failed, so nothing \
                             there is torn down and the join proceeds: {error:?}",
                            user.id,
                            previous_channel.id
                        );
                        continue;
                    }
                },
                None => None,
            };

            // 3. `returned ∪ (recorded − returned)`: every sid the eviction
            //    returned, then every sid recorded BEFORE the listing that it
            //    did not list (stale), each once. With no listing (no node,
            //    or no room), the recorded sids alone. An EMPTY set is the
            //    script's pure survivor check: with nothing of the user
            //    recorded it is `Last` and the full teardown, which a legacy
            //    connection or a ghost with state and no record needs. A
            //    connection recorded after step 1 that the listing did not
            //    see is in neither set, so the script answers `Survivor` and
            //    it keeps its state. The channel came from `vc:{user}`, so
            //    the user holds state here and the teardown always runs.
            //
            //    The teardown is the database crate's own
            //    (`tear_down_removed_connections`, AFK S-3 WC-3), shared with
            //    `remove_user_from_voice_channel` and the moderator
            //    disconnect: the union (`removal_teardown_sids`, WB-6), the
            //    set delete, and the `VoiceChannelLeave` of a `Last` that no
            //    webhook will announce (WB-8). That is a ghost of an ended
            //    call (no node, so nothing evicted): without the Leave every
            //    other client kept it on the roster. `recorded` was read in
            //    step 1, BEFORE the listing, as that function requires.
            tear_down_removed_connections(&previous_channel, &user.id, evicted, recorded).await?;
        }
    } else {
        raise_if_in_voice(&user, &user_voice_channel).await?;
    }

    let token = voice_client
        .create_token(
            &node,
            db,
            &user,
            current_permissions,
            &channel,
            device_id.as_deref(),
        )
        .await?;

    let room = voice_client.create_room(&node, &channel).await?;

    if !has_existing_node {
        set_channel_node(channel.id(), &node).await?;
    }

    log::debug!("Created room {}", room.name);

    // A guest never chooses who is told about a call.
    if let Some(recipients) = recipients {
        if room.num_participants == 0 && !recipients.is_empty() && !user.is_guest() {
            set_call_notification_recipients(channel.id(), &user.id, &recipients).await?;
        }
    }

    // Two notes for the voice server, which hears of this join only when the
    // media server reports it. The answer marker: if the caller hangs up
    // before then, the answerer arrives in an empty call, and without the
    // marker that would ring everybody as a new call; and until then it
    // tells a decline from this user's other device that the call is being
    // taken, so the caller is not told "declined" while the callee is still
    // connecting. It is left by every fresh join that finds somebody else
    // there, an answer or not (an `answer` that finds nobody was refused
    // above, so every answer that got here is one of them). The video hint: the
    // ring this join sends is shown as a video call. Both are written only
    // here, once every check has passed and the room exists, so a join that
    // was refused or failed above leaves neither behind for a later call to
    // pick up. Both are best-effort: a note that could not be written costs
    // at worst a wrong ring in that narrow case, never the join.
    //
    // A note can still be left over: its join got this far and then never
    // reached the media server, so nobody collected it. A fresh join that
    // does not leave the note therefore removes one (for the marker: a join
    // into a call nobody else is in, which starts it), or the leftover
    // marker would silence the ring of this user's own call back, and the
    // leftover hint would show a voice call as video. A rejoin neither
    // leaves nor removes anything: the report of the connection it puts
    // back may still be on its way, and must still find the notes that
    // connection left.
    if joins_somebody {
        if let Err(error) = set_call_answer_marker(channel.id(), &user.id).await {
            log::warn!(
                "join of {} by {}: the answer marker could not be left: {error:?}",
                channel.id(),
                user.id
            );
        }
    } else if fresh_join {
        if let Err(error) = take_call_answer_marker(channel.id(), &user.id).await {
            log::warn!(
                "join of {} by {}: a leftover answer marker could not be removed: {error:?}",
                channel.id(),
                user.id
            );
        }
    }

    if video_ring {
        if let Err(error) = set_call_video_hint(channel.id(), &user.id).await {
            log::warn!(
                "join of {} by {}: the video hint could not be left: {error:?}",
                channel.id(),
                user.id
            );
        }
    } else if fresh_join {
        if let Err(error) = take_call_video_hint(channel.id(), &user.id).await {
            log::warn!(
                "join of {} by {}: a leftover video hint could not be removed: {error:?}",
                channel.id(),
                user.id
            );
        }
    }

    // This session now owns the user's participant in this channel. A move
    // event goes to it alone, so a session this join kicked above cannot be
    // told to rejoin somewhere (media-e2ee final audit F1). The record also
    // names the seat the token above was minted for, from the same
    // `device_id`: `Some(device)` for the identity `{user}:{device}`, `None`
    // for the bare `{user}`. A move mints exactly the recorded seat kind
    // (merge slice RRB-1, Option A), so a record naming any other seat would
    // mint a moved session an identity it never joined as. Recorded last,
    // once nothing else can refuse the join.
    set_voice_participant_session(channel.id(), &user.id, &session.id, device_id.as_deref())
        .await?;

    Ok(Json(v0::CreateVoiceUserResponse {
        token,
        url: node_host.clone(),
        e2ee_mode: reply_mode(channel.voice_mode()),
    }))
}

/// Whether a rejoin to `target` would take the seat from a live connection
/// elsewhere. `prev` is every channel in `vc:{user}` with the value of its
/// `{user}:{server}` pointer. A channel is a conflict only when it is not the
/// target AND its pointer still names it: an entry whose pointer is gone, or
/// names another channel, is a stale leftover of a lost leave.
fn rejoin_conflict(prev: &[(String, Option<String>)], target: &str) -> bool {
    prev.iter().any(|(channel_id, pointer)| {
        channel_id != target && pointer.as_deref() == Some(channel_id.as_str())
    })
}

/// Whether a join is taken as the answer to a ring. `rings` is whether a
/// call in this channel rings at all (a direct message or group, with call
/// signals on). The app's own automatic rejoin is never an answer, whatever
/// it sends: it puts back a connection that dropped, and refusing it would
/// leave a user who was in the call out of it.
fn join_answers_a_ring(rings: bool, answer: Option<bool>, rejoin: Option<bool>) -> bool {
    rings && answer == Some(true) && rejoin != Some(true)
}

/// Whether an answer would land in a call nobody is in: no roster, or a
/// roster of nobody but the answerer. Their own entry never counts as
/// somebody to talk to. It is either the leftover of a leave that was never
/// seen, or another of their own devices sitting alone in the call.
fn answer_finds_nobody(members: Option<&[String]>, self_id: &str) -> bool {
    members
        .unwrap_or_default()
        .iter()
        .all(|member| member == self_id)
}

/// Which LiveKit node a join lands on, in priority order:
/// 1. the node the room is already pinned to (first joiner decided),
/// 2. the server's configured voice region — only if that node is still
///    configured, so a region naming a decommissioned node degrades to
///    Auto instead of bricking the server's voice channels,
/// 3. the client's latency pick.
pub(crate) fn resolve_join_node(
    existing_node: Option<String>,
    server_region: Option<String>,
    requested: Option<String>,
    is_configured: impl Fn(&str) -> bool,
) -> Option<String> {
    existing_node
        .or_else(|| server_region.filter(|region| is_configured(region)))
        .or(requested)
}

// NB: these tests share the process-global redis_kiss connection, so (like
// the routes::mls suite) they are only reliable one-per-process — nextest,
// the repo's canonical runner, isolates them; under plain `cargo test` run
// with `--test-threads=1`.
#[cfg(test)]
mod test {
    use crate::util::test::TestHarness;
    use iso8601_timestamp::Timestamp;
    use revolt_database::{
        events::client::EventV1,
        voice::{
            create_voice_state, delete_channel_node, delete_channel_voice_state, get_channel_node,
            get_user_voice_channel_in_server, get_user_voice_channels, get_voice_channel_members,
            is_in_voice_channel, mls_cap_would_refuse, record_voice_connection,
            recorded_voice_connections, set_channel_node, update_voice_state,
            video_roster_over_cap, UserVoiceChannel, MAX_VIDEO_PARTICIPANTS,
        },
        Channel, Member, MlsGroup, MlsGroupCreateOutcome, MlsMemberDevice, User,
        MAX_MLS_GROUP_MEMBERS,
    };
    use revolt_models::v0;
    use rocket::http::{ContentType, Header, Status};

    /// A server voice channel owned by `owner` with `members` added
    async fn voice_channel(harness: &TestHarness, owner: &User, members: &[&User]) -> Channel {
        let (server, _channels) = harness.new_server(owner).await;

        let channel = Channel::create_server_channel(
            &harness.db,
            &mut server.clone(),
            v0::DataCreateServerChannel {
                channel_type: v0::LegacyServerChannelType::Text,
                name: "Voice".to_string(),
                description: None,
                nsfw: Some(false),
                spoiler: None,
                voice: Some(voice_settings(None, None)),
                announcement: None,
                ..Default::default()
            },
            true,
        )
        .await
        .expect("voice channel");

        for member in members {
            Member::create(&harness.db, &server, member, None)
                .await
                .expect("member");
        }

        channel
    }

    /// POST join_call with NO node: a request that passes the cap checks then
    /// fails deterministically at node resolution (400 UnknownNode) — the
    /// caps refuse with 409 BEFORE that point, so the two outcomes cleanly
    /// distinguish "cap fired" from "cap exempted" without a live LiveKit.
    async fn join_call<'a>(
        harness: &'a TestHarness,
        session_token: &str,
        channel_id: &str,
        force_disconnect: bool,
    ) -> rocket::local::asynchronous::LocalResponse<'a> {
        harness
            .client
            .post(format!("/channels/{channel_id}/join_call"))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", session_token.to_string()))
            .body(
                serde_json::to_string(&v0::DataJoinCall {
                    node: None,
                    force_disconnect: Some(force_disconnect),
                    recipients: None,
                    device_id: None,
                    rejoin: None,
                    answer: None,
                    video: None,
                    voice_mode_level: None,
                })
                .unwrap(),
            )
            .dispatch()
            .await
    }

    async fn assert_refused(
        response: rocket::local::asynchronous::LocalResponse<'_>,
        error_type: &str,
    ) {
        assert_eq!(response.status(), Status::Conflict);
        assert!(
            response.into_string().await.unwrap().contains(error_type),
            "the refusal must be the distinguishable {error_type} error"
        );
    }

    async fn assert_past_caps(response: rocket::local::asynchronous::LocalResponse<'_>) {
        assert_eq!(response.status(), Status::BadRequest);
        assert!(
            response.into_string().await.unwrap().contains("UnknownNode"),
            "an exempt join must get past the caps to node resolution"
        );
    }

    #[test]
    fn video_cap_refuses_overflow_join_despite_force_disconnect() {
        crate::util::test::rt().block_on(video_cap_refuses_overflow_join_despite_force_disconnect_case())
    }

    async fn video_cap_refuses_overflow_join_despite_force_disconnect_case() {
        let harness = TestHarness::new().await;
        let (_account_a, _session_a, user_a) = harness.new_user().await;
        let (_account_b, session_b, user_b) = harness.new_user().await;
        let (_account_c, session_c, user_c) = harness.new_user().await;

        let channel = voice_channel(&harness, &user_a, &[&user_b, &user_c]).await;
        let voice_channel = UserVoiceChannel::from_channel(&channel);

        // Roster at EXACTLY the cap: B (a real member who will reconnect)
        // plus synthetic members, one of which has its camera on — the
        // voice-ingress-shaped Redis state the cap check reads
        create_voice_state(&voice_channel, &user_b.id, Timestamp::now_utc())
            .await
            .expect("voice state");
        let synthetic_ids: Vec<String> = (0..MAX_VIDEO_PARTICIPANTS - 1)
            .map(|index| format!("0SYNTHVOICEUSER{index:011}"))
            .collect();
        for user_id in &synthetic_ids {
            create_voice_state(&voice_channel, user_id, Timestamp::now_utc())
                .await
                .expect("voice state");
        }
        update_voice_state(
            &voice_channel,
            &synthetic_ids[0],
            &v0::PartialUserVoiceState {
                camera: Some(true),
                ..Default::default()
            },
        )
        .await
        .expect("camera flag");

        // The real client ALWAYS sends force_disconnect:true — the flag must
        // not void the cap (6.6 live-proof blocker)
        let response = join_call(&harness, &session_c.token, channel.id(), true).await;
        assert_refused(response, "VideoCallFull").await;

        // ...and the non-force path stays refused
        let response = join_call(&harness, &session_c.token, channel.id(), false).await;
        assert_refused(response, "VideoCallFull").await;

        // B already holds voice state in THIS channel: a genuine same-channel
        // reconnect at the cap is exempt (it never grows the roster)
        let response = join_call(&harness, &session_b.token, channel.id(), true).await;
        assert_past_caps(response).await;

        // Redis is shared and the synthetic ids are fixed strings — drop the
        // seeded voice state so it does not accumulate across runs
        let mut seeded = synthetic_ids;
        seeded.push(user_b.id.clone());
        delete_channel_voice_state(&voice_channel, &seeded)
            .await
            .expect("cleanup");
    }

    #[test]
    fn mls_cap_refuses_overflow_join_despite_force_disconnect() {
        crate::util::test::rt().block_on(mls_cap_refuses_overflow_join_despite_force_disconnect_case())
    }

    async fn mls_cap_refuses_overflow_join_despite_force_disconnect_case() {
        let harness = TestHarness::new().await;
        let (_account_a, _session_a, user_a) = harness.new_user().await;
        let (_account_b, session_b, user_b) = harness.new_user().await;
        let (_account_c, session_c, user_c) = harness.new_user().await;

        let channel = voice_channel(&harness, &user_a, &[&user_b, &user_c]).await;

        // Open MLS group at EXACTLY the roster cap, seeded at the DB layer
        // (the cap check reads the members mirror; no enrollment needed) —
        // B is a group member, C is not
        let mut members: Vec<MlsMemberDevice> = (0..MAX_MLS_GROUP_MEMBERS - 1)
            .map(|index| MlsMemberDevice {
                user_id: format!("0SYNTHETICUSER{index:012}"),
                device_id: format!("{index:032x}"),
            })
            .collect();
        members.push(MlsMemberDevice {
            user_id: user_b.id.clone(),
            device_id: "bb".repeat(16),
        });
        let outcome = harness
            .db
            .create_mls_group(
                &MlsGroup {
                    id: "11".repeat(32),
                    channel_id: channel.id().to_string(),
                    open: true,
                    created_by: members[0].clone(),
                    created_at: Timestamp::now_utc(),
                    current_epoch: 1,
                    members,
                    closed_at: None,
                    superseded_by: None,
                    kind: revolt_database::MlsGroupKind::Call,
                    generation: None,
                    seat_list_ad_sha256: None,
                    pending_removals: vec![],
                    member_added: vec![],
                    pending_device_removals: vec![],
                    signer_lost: None,
                    rejoin_readd: vec![],
                    history_visible_at_create: None,
                },
                None,
            )
            .await
            .expect("group seed");
        assert!(matches!(outcome, MlsGroupCreateOutcome::Created));

        // A non-member at the ceiling is refused the SFU token even with
        // force_disconnect:true (T-20 / CR-HIGH-2; 6.6 live-proof blocker)
        let response = join_call(&harness, &session_c.token, channel.id(), true).await;
        assert_refused(response, "MlsCallFull").await;

        // An existing group member (any device) rejoining at the ceiling is
        // exempt — blocking it would lock a crashed member out of a full call
        let response = join_call(&harness, &session_b.token, channel.id(), true).await;
        assert_past_caps(response).await;
    }

    /// The voice-ingress TOCTOU backstop predicates (`video_roster_over_cap` /
    /// `mls_cap_would_refuse`): after a join is recorded they must detect the
    /// overflow the check-then-act join leg could let race past — but stay
    /// inert at/below the cap so the legitimate cap-th member is never evicted.
    #[test]
    fn ingress_backstop_predicates_fire_only_over_cap() {
        crate::util::test::rt().block_on(ingress_backstop_predicates_fire_only_over_cap_case())
    }

    async fn ingress_backstop_predicates_fire_only_over_cap_case() {
        let harness = TestHarness::new().await;
        let (_account_a, _session_a, user_a) = harness.new_user().await;
        let (_account_b, _session_b, user_b) = harness.new_user().await;

        let channel = voice_channel(&harness, &user_a, &[&user_b]).await;
        let voice_channel = UserVoiceChannel::from_channel(&channel);

        // Seed the roster to EXACTLY the cap with one camera on (video active).
        let at_cap: Vec<String> = (0..MAX_VIDEO_PARTICIPANTS)
            .map(|index| format!("0SYNTHVIDEOUSER{index:011}"))
            .collect();
        for user_id in &at_cap {
            create_voice_state(&voice_channel, user_id, Timestamp::now_utc())
                .await
                .expect("voice state");
        }
        update_voice_state(
            &voice_channel,
            &at_cap[0],
            &v0::PartialUserVoiceState {
                camera: Some(true),
                ..Default::default()
            },
        )
        .await
        .expect("camera flag");

        // At exactly the cap: NOT over (strict `>`) — the cap-th member stays.
        assert!(
            !video_roster_over_cap(&voice_channel).await.unwrap(),
            "roster at the cap must not be flagged over-cap"
        );

        // One more (the raced overflow) → over cap.
        create_voice_state(&voice_channel, &user_b.id, Timestamp::now_utc())
            .await
            .expect("voice state");
        assert!(
            video_roster_over_cap(&voice_channel).await.unwrap(),
            "roster past the cap must be flagged over-cap"
        );

        // No open MLS group → the ghost predicate never fires.
        assert!(!mls_cap_would_refuse(&harness.db, channel.id(), &user_b.id)
            .await
            .unwrap());

        // Open group at the roster cap: a non-member is a ghost (refuse), an
        // existing member is not.
        let mut members: Vec<MlsMemberDevice> = (0..MAX_MLS_GROUP_MEMBERS - 1)
            .map(|index| MlsMemberDevice {
                user_id: format!("0SYNTHETICUSER{index:012}"),
                device_id: format!("{index:032x}"),
            })
            .collect();
        members.push(MlsMemberDevice {
            user_id: user_a.id.clone(),
            device_id: "aa".repeat(16),
        });
        harness
            .db
            .create_mls_group(
                &MlsGroup {
                    id: "22".repeat(32),
                    channel_id: channel.id().to_string(),
                    open: true,
                    created_by: members[0].clone(),
                    created_at: Timestamp::now_utc(),
                    current_epoch: 1,
                    members,
                    closed_at: None,
                    superseded_by: None,
                    kind: revolt_database::MlsGroupKind::Call,
                    generation: None,
                    seat_list_ad_sha256: None,
                    pending_removals: vec![],
                    member_added: vec![],
                    pending_device_removals: vec![],
                    signer_lost: None,
                    rejoin_readd: vec![],
                    history_visible_at_create: None,
                },
                None,
            )
            .await
            .expect("group seed");
        assert!(
            mls_cap_would_refuse(&harness.db, channel.id(), &user_b.id)
                .await
                .unwrap(),
            "a non-member at the ceiling is a ghost the backstop must evict"
        );
        assert!(
            !mls_cap_would_refuse(&harness.db, channel.id(), &user_a.id)
                .await
                .unwrap(),
            "an existing member is exempt"
        );

        let mut seeded = at_cap;
        seeded.push(user_b.id.clone());
        delete_channel_voice_state(&voice_channel, &seeded)
            .await
            .expect("cleanup");
    }

    // ---- rejoin preemption (AFK plan Wave 5b-2 S-b) ----------------------

    #[test]
    fn rejoin_conflict_counts_only_a_live_other_channel() {
        use super::rejoin_conflict;
        let entry = |id: &str, pointer: Option<&str>| (id.to_string(), pointer.map(str::to_string));

        // Live in another channel: the seat a moderator or the sweep moved.
        assert!(rejoin_conflict(&[entry("B", Some("B"))], "A"));
        // The target itself is never a conflict (a same-channel reconnect).
        assert!(!rejoin_conflict(&[entry("A", Some("A"))], "A"));
        // In no channel at all.
        assert!(!rejoin_conflict(&[], "A"));
        // P2-3: a stale `vc:` entry whose pointer already names the target
        // (the moved seat's own rejoin after a lost leave of `from`).
        assert!(!rejoin_conflict(&[entry("B", Some("A"))], "A"));
        assert!(!rejoin_conflict(
            &[entry("B", Some("A")), entry("A", Some("A"))],
            "A"
        ));
        // An entry whose pointer is gone.
        assert!(!rejoin_conflict(&[entry("B", None)], "A"));
        // One live conflict among stale entries is still a conflict.
        assert!(rejoin_conflict(
            &[entry("C", None), entry("B", Some("B"))],
            "A"
        ));
    }

    /// `call`'s body, comment lines dropped and whitespace collapsed.
    fn call_body() -> String {
        const SOURCE: &str = include_str!("voice_join.rs");
        let at = SOURCE
            .find("pub async fn call(")
            .expect("voice_join.rs no longer defines `call`");
        let open = at + SOURCE[at..].find('\u{7b}').expect("a body");
        let mut depth = 0usize;
        let mut close = None;
        for (i, ch) in SOURCE[open..].char_indices() {
            match ch {
                '\u{7b}' => depth += 1,
                '\u{7d}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        SOURCE[open..=close.expect("a closed body")]
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// S-b: the rejoin refusal runs before anything is torn down. Moved
    /// below the force branch, a sibling's rejoin would already have kicked
    /// the moved seat out of its destination by the time it was refused.
    #[test]
    fn rejoin_check_precedes_every_side_effect() {
        let body = call_body();
        let at = |needle: &str| {
            body.find(needle)
                .unwrap_or_else(|| panic!("`call` lost `{}`: {}", needle, body))
        };

        let guard = at("if rejoin == Some(true)");
        // P2-3: the pointer is read per listed channel, keyed by its server
        // (or by the channel itself for a DM or group).
        let pointer = at(
            "get_user_voice_channel_in_server( &user.id, previous_channel \
             .server_id .as_deref() .unwrap_or(&previous_channel.id), )",
        );
        let check = at("if rejoin_conflict(&previous, channel.id())");
        let refuse = at("return Err(create_error!(AlreadyConnected));");
        assert!(
            guard < pointer && pointer < check && check < refuse,
            "{}",
            body
        );

        // The force-disconnect's side effects (AFK S-3 B5): the session
        // record's drop, the record read, the eviction and the set teardown
        // all come after the refusal. The session record and the ring notes
        // (their writes and their removals) joined the list with the answer
        // refusal below, which must come before them; the rejoin refusal
        // always did.
        const EFFECTS: [&str; 15] = [
            "if force_disconnect == Some(true)",
            "drop_voice_participant_session(",
            "release_remote_control_for_user(",
            "recorded_voice_connections(",
            "remove_user_if_present_sids(",
            "tear_down_removed_connections(",
            "create_token(",
            "create_room(",
            "set_channel_node(",
            "set_call_notification_recipients(",
            "set_call_answer_marker(",
            "take_call_answer_marker(",
            "set_call_video_hint(",
            "take_call_video_hint(",
            "set_voice_participant_session(",
        ];
        for effect in EFFECTS {
            assert!(
                refuse < at(effect),
                "`{}` runs before the rejoin refusal: {}",
                effect,
                body
            );
        }

        // The answer to a call nobody is in any more is refused at the same
        // place, for the same reason: a refused answer must change nothing.
        // Refused any later, it would already have kicked the user out of the
        // call they are in elsewhere, or opened a room and recorded a session
        // for a call that then never starts, or left a note that silences
        // their own next ring. It stands after the rejoin refusal, whose
        // `AlreadyConnected` an automatic rejoin keeps getting first, and its
        // whole refusal, the `CallEnded` return included, before the first
        // side effect. The flag is read once, into `answering`, and that is
        // what the refusal asks.
        let answering = at("let answering = join_answers_a_ring(rings, answer, rejoin);");
        let ended = at(
            "if answering && answer_finds_nobody(members.as_deref(), &user.id) \u{7b} \
             return Err(create_error!(CallEnded)); \u{7d}",
        );
        let ended_end = at("return Err(create_error!(CallEnded));")
            + "return Err(create_error!(CallEnded));".len();
        assert_eq!(
            body.matches("create_error!(CallEnded)").count(),
            1,
            "`CallEnded` has one cause: {}",
            body
        );
        assert!(
            refuse < answering && answering < ended && ended < ended_end,
            "{}",
            body
        );
        for effect in EFFECTS {
            assert!(
                ended_end < at(effect),
                "`{}` runs before the answer refusal: {}",
                effect,
                body
            );
        }
    }

    // ---- force-disconnect (AFK S-3 B5) ----------------------------------

    /// The force-disconnect block of `call`, as `call_body` flattens it.
    fn force_disconnect_block() -> String {
        let body = call_body();
        let start = body
            .find("if force_disconnect == Some(true)")
            .expect("`call` lost its force-disconnect block");
        let end = start
            + body[start..]
                .find("else \u{7b} raise_if_in_voice(")
                .expect("the force-disconnect block lost its else arm");
        body[start..end].to_string()
    }

    /// AFK S-3 D-2 (amended by WA-R / RA2-1) for the force-disconnect, per
    /// previous channel: the remote-control release, then the recorded
    /// connections, read BEFORE the one SFU listing the eviction takes, then
    /// the set teardown of the evicted sids plus the recorded ones. Read
    /// after the listing, a sibling that records in between would look stale
    /// and be deleted while live (WA-1). A listing-decided path never runs
    /// the whole-user teardown, never the bool eviction that cannot name the
    /// sids it evicted, and never reads the per-server pointer.
    ///
    /// Both failure arms skip THIS channel and go on to the next: a failed
    /// record read or a failed eviction tears nothing of the channel down
    /// (no teardown on Err), and neither may leave the loop early.
    ///
    /// The listed arms (`Ok(Some)`, `Ok(None)`) need a live SFU and are
    /// pinned here by text only. The no-node and eviction-Err arms are
    /// driven for real in the two tests below.
    ///
    /// AFK S-3 WC-3: the teardown is the database crate's shared
    /// `tear_down_removed_connections`, which also publishes the Leave no
    /// webhook will. A bare `delete_voice_connections(` here would skip that
    /// Leave, so it is banned. S6B-3: the release passes
    /// `participant_already_gone: false`: the eviction below is best-effort,
    /// and `true` would end a controller's grant without revoking a
    /// capability that a failed eviction left live (F-9). Mutations: the
    /// teardown put back to the bare set delete; the release's `false`
    /// turned `true`.
    #[test]
    fn force_disconnect_removes_only_what_it_knows_about() {
        let block = force_disconnect_block();
        let once = |needle: &str| {
            assert_eq!(
                block.matches(needle).count(),
                1,
                "`{}` must appear exactly once in the force-disconnect block: {}",
                needle,
                block
            );
            block.find(needle).unwrap()
        };

        let loop_head = once("for previous_channel in get_user_voice_channels(&user.id).await?");
        let release = once("release_remote_control_for_user(");
        once(
            "release_remote_control_for_user( db, voice_client, &previous_channel, &user.id, \
             \"reconnected\", false, ) .await;",
        );
        let recorded = once(
            "recorded_voice_connections(&previous_channel, &user.id) .await .to_internal_error()",
        );
        let evict = once(
            "remove_user_if_present_sids(&node, &user.id, &previous_channel.id) .await \
             .map_err(EvictionFailure::into_error)",
        );
        // AFK S-3 WC-3: the teardown (and, inside it, the WB-6 union) is the
        // database crate's own, not a copy of it.
        let teardown = once(
            "tear_down_removed_connections(&previous_channel, &user.id, evicted, recorded).await?;",
        );
        assert!(
            loop_head < release && release < recorded && recorded < evict && evict < teardown,
            "the order must be release, recorded read, eviction, set teardown: {}",
            block
        );

        // `remove_user_if_present(` (the bool answer, which cannot name the
        // sids the set teardown needs) replaces the `.remove_user(` ban,
        // which went vacuous when the S-3 cleanup deleted that method.
        for banned in [
            "delete_voice_state(",
            "delete_voice_connections(",
            "remove_user_if_present(",
            "get_user_voice_channel_in_server(",
        ] {
            assert!(
                !block.contains(banned),
                "the force-disconnect decides from a listing and must not call `{}`: {}",
                banned,
                block
            );
        }

        // Each failure arm: an Err arm between its step and the next one,
        // whose only exit is `continue;`, reached before that next step.
        for (step, next, what) in [
            (recorded, evict, "record read"),
            (evict, teardown, "eviction"),
        ] {
            let arm = step
                + block[step..]
                    .find("Err(error) =>")
                    .unwrap_or_else(|| panic!("the {} lost its Err arm: {}", what, block));
            let skip = arm
                + block[arm..].find("continue;").unwrap_or_else(|| {
                    panic!("the failed {} no longer skips the channel: {}", what, block)
                });
            assert!(
                arm < next && skip < next,
                "the failed {} must skip to the next channel before anything after it: {}",
                what,
                block
            );
            let arm_text = &block[arm + "Err(error) =>".len()..skip];
            for banned in [
                "=>",
                "tear_down_removed_connections(",
                "break",
                "return",
                ".await?",
            ] {
                assert!(
                    !arm_text.contains(banned),
                    "the failed {} arm must hold `{}` nowhere: {}",
                    what,
                    banned,
                    arm_text
                );
            }
        }
    }

    /// The observable end state of `user_id` in `uvc`: its connection
    /// records, then whether it is in the user's channel set, in the
    /// channel's member set, and named by the per-server pointer.
    async fn voice_traces(
        uvc: &UserVoiceChannel,
        user_id: &str,
    ) -> (Vec<(String, String)>, bool, bool, bool) {
        let recorded = recorded_voice_connections(uvc, user_id)
            .await
            .expect("recorded read");
        let listed = is_in_voice_channel(user_id, uvc).await.expect("vc read");
        let member = get_voice_channel_members(uvc)
            .await
            .expect("members read")
            .is_some_and(|members| members.iter().any(|id| id == user_id));
        let pointer = get_user_voice_channel_in_server(
            user_id,
            uvc.server_id.as_deref().expect("a server channel"),
        )
        .await
        .expect("pointer read")
        .as_deref()
            == Some(uvc.id.as_str());
        (recorded, listed, member, pointer)
    }

    /// A join as voice-ingress records it: the connection first, then the
    /// state, created only for the user's first connection.
    async fn join_recorded(uvc: &UserVoiceChannel, user_id: &str, sid: &str, identity: &str) {
        if record_voice_connection(uvc, user_id, sid, identity)
            .await
            .expect("record")
        {
            create_voice_state(uvc, user_id, Timestamp::now_utc())
                .await
                .expect("voice state");
        }
    }

    /// A node name no configuration knows: every SFU call addressed to it
    /// fails with `UnknownNode` before any network.
    const ABSENT_NODE: &str = "test-node-with-no-sfu";

    /// The node of the workspace `Revolt.toml`, configured in both
    /// `hosts.livekit` and `api.livekit.nodes`, so a join pinned to it gets
    /// past node resolution and past the force-disconnect. Its SFU address
    /// does not resolve from a test run, so the join then fails at
    /// `create_room` with 500, after everything these tests assert on.
    const JOINABLE_NODE: &str = "worldwide";

    /// POST join_call with force_disconnect into `target`, pinned to
    /// JOINABLE_NODE. Asserts the answer came from past the force-disconnect
    /// (the unreachable SFU's 500) and not from an error raised in it: an
    /// eviction error there answers 400 `UnknownNode`.
    async fn force_join_past_the_disconnect(
        harness: &TestHarness,
        session_token: &str,
        target: &Channel,
    ) {
        set_channel_node(target.id(), JOINABLE_NODE)
            .await
            .expect("pin the target");
        let response = join_call(harness, session_token, target.id(), true).await;
        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();
        delete_channel_node(target.id())
            .await
            .expect("unpin the target");
        assert_eq!(
            status,
            Status::InternalServerError,
            "the join must get past the force-disconnect to the (unreachable) SFU: {}",
            body
        );
        assert!(!body.contains("UnknownNode"), "{}", body);
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn force_disconnect_clears_the_ghost_of_every_ended_call() {
        crate::util::test::rt().block_on(force_disconnect_clears_the_ghost_of_every_ended_call_case())
    }

    /// Two calls that ended without their webhooks (no node pinned) leave
    /// the user on both rosters: one with two recorded connections, one
    /// legacy (state, no record, which the empty set tears down as `Last`).
    /// A force-disconnect join elsewhere tears both down from the recorded
    /// sids, as the whole-user teardown did before. Mutations: the recorded
    /// sids dropped from the set (the records survive, the script answers
    /// `Survivor`, the first ghost stays); the teardown skipped.
    ///
    /// AFK S-3 WC-3: each teardown publishes the user's `VoiceChannelLeave`
    /// on that channel's topic. No node is pinned, so nothing is evicted and
    /// no `participant_left` webhook will ever announce the departure;
    /// without it every other client kept the ghost on its roster. Mutation:
    /// the teardown put back to the bare `delete_voice_connections` (the
    /// wait times out).
    async fn force_disconnect_clears_the_ghost_of_every_ended_call_case() {
        let mut harness = TestHarness::new().await;
        let (_account, session, user) = harness.new_user().await;

        let recorded_call = voice_channel(&harness, &user, &[]).await;
        let legacy_call = voice_channel(&harness, &user, &[]).await;
        let target = voice_channel(&harness, &user, &[]).await;
        let recorded_uvc = UserVoiceChannel::from_channel(&recorded_call);
        let legacy_uvc = UserVoiceChannel::from_channel(&legacy_call);

        join_recorded(&recorded_uvc, &user.id, "PA_ghost_bare", &user.id).await;
        join_recorded(
            &recorded_uvc,
            &user.id,
            "PA_ghost_device",
            &format!("{}:DEV", user.id),
        )
        .await;
        create_voice_state(&legacy_uvc, &user.id, Timestamp::now_utc())
            .await
            .expect("legacy voice state");

        // The fixture holds what it claims to, and no node is pinned.
        let (recorded, listed, member, pointer) = voice_traces(&recorded_uvc, &user.id).await;
        assert_eq!(recorded.len(), 2, "two recorded connections");
        assert!(listed && member && pointer, "the recorded ghost has state");
        let (recorded, listed, member, pointer) = voice_traces(&legacy_uvc, &user.id).await;
        assert!(recorded.is_empty(), "the legacy ghost has no record");
        assert!(listed && member && pointer, "the legacy ghost has state");
        for call in [&recorded_call, &legacy_call] {
            assert!(
                get_channel_node(call.id())
                    .await
                    .expect("node read")
                    .is_none(),
                "the call has ended: no node"
            );
        }

        force_join_past_the_disconnect(&harness, &session.token, &target).await;

        for uvc in [&recorded_uvc, &legacy_uvc] {
            let (recorded, listed, member, pointer) = voice_traces(uvc, &user.id).await;
            assert!(
                recorded.is_empty() && !listed && !member && !pointer,
                "the ghost in {} must be torn down, left: recorded {:?}, vc {}, \
                 vc_members {}, pointer {}",
                uvc.id,
                recorded,
                listed,
                member,
                pointer
            );
        }

        for uvc in [&recorded_uvc, &legacy_uvc] {
            harness
                .wait_for_event(&uvc.id, |event| {
                    matches!(
                        event,
                        EventV1::VoiceChannelLeave { id, user: left }
                            if id == &uvc.id && left == &user.id
                    )
                })
                .await;
        }

        for uvc in [&recorded_uvc, &legacy_uvc] {
            delete_channel_voice_state(uvc, &[user.id.clone()])
                .await
                .expect("cleanup");
        }
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_failed_force_disconnect_eviction_tears_nothing_down() {
        crate::util::test::rt().block_on(a_failed_force_disconnect_eviction_tears_nothing_down_case())
    }

    /// An eviction that fails may have left a listed connection live, so
    /// NOTHING of that channel is torn down, and the join still proceeds: a
    /// dead SFU node must not lock the user out of rejoining. The other
    /// channel is still cleared. ABSENT_NODE makes the eviction fail with
    /// `UnknownNode` before any network.
    ///
    /// The failing channel is the one the user's channel set lists FIRST
    /// (the route walks it in the same order), so an early exit on the
    /// failure cannot reach the second channel. Mutations: a teardown on the
    /// Err arm (the failed channel's record and state go); `break` on it (the
    /// second channel's ghost stays); `?` on it (400 `UnknownNode`).
    ///
    /// The session records go in BOTH channels (lane 6a4, merge slice M2a):
    /// the kick drops a channel's record before it tries the eviction, so a
    /// record in the failing channel is gone even though its participant is
    /// not. A move out of it then reaches nobody, the safe direction; a kept
    /// record would still name the session this join kicked. Mutation: the
    /// drop moved after the eviction (the failing channel's record stays).
    async fn a_failed_force_disconnect_eviction_tears_nothing_down_case() {
        use revolt_database::voice::{
            get_voice_participant_session, set_voice_participant_session,
        };

        let harness = TestHarness::new().await;
        let (_account, session, user) = harness.new_user().await;

        let first = voice_channel(&harness, &user, &[]).await;
        let second = voice_channel(&harness, &user, &[]).await;
        let target = voice_channel(&harness, &user, &[]).await;
        join_recorded(
            &UserVoiceChannel::from_channel(&first),
            &user.id,
            "PA_first",
            &user.id,
        )
        .await;
        join_recorded(
            &UserVoiceChannel::from_channel(&second),
            &user.id,
            "PA_second",
            &user.id,
        )
        .await;

        // Assign the roles by the order the route will walk: the set's order
        // is the server's, not the insertion order.
        let walked = get_user_voice_channels(&user.id).await.expect("vc read");
        assert_eq!(walked.len(), 2, "the user is in both calls");
        let (failing, cleared) = (walked[0].clone(), walked[1].clone());
        set_channel_node(&failing.id, ABSENT_NODE)
            .await
            .expect("node");
        let failing_sid = if failing.id == first.id() {
            "PA_first"
        } else {
            "PA_second"
        };
        // Both connections are the bare identity, so both records are bare.
        for channel in [&failing, &cleared] {
            set_voice_participant_session(&channel.id, &user.id, &session.id, None)
                .await
                .expect("record");
        }

        force_join_past_the_disconnect(&harness, &session.token, &target).await;

        for channel in [&failing, &cleared] {
            assert_eq!(
                get_voice_participant_session(&channel.id, &user.id)
                    .await
                    .expect("record read"),
                None,
                "the kick drops the record in {} before its eviction, failed or not",
                channel.id
            );
        }

        let (recorded, listed, member, pointer) = voice_traces(&failing, &user.id).await;
        assert_eq!(
            recorded,
            vec![(failing_sid.to_string(), user.id.clone())],
            "a failed eviction must leave the record in place"
        );
        assert!(
            listed && member && pointer,
            "a failed eviction must leave the voice state in place: vc {}, vc_members {}, \
             pointer {}",
            listed,
            member,
            pointer
        );

        let (recorded, listed, member, pointer) = voice_traces(&cleared, &user.id).await;
        assert!(
            recorded.is_empty() && !listed && !member && !pointer,
            "the channel after the failed one must still be cleared, left: recorded {:?}, \
             vc {}, vc_members {}, pointer {}",
            recorded,
            listed,
            member,
            pointer
        );

        delete_channel_node(&failing.id).await.expect("unpin");
        for uvc in [&failing, &cleared] {
            delete_channel_voice_state(uvc, &[user.id.clone()])
                .await
                .expect("cleanup");
        }
    }

    // ---- server voice region -------------------------------------------

    /// Pure resolution order: pinned room > server region > client pick,
    /// with a region naming an unconfigured node degrading to the client
    /// pick rather than failing the join.
    #[test]
    fn resolve_join_node_priority() {
        use super::resolve_join_node;
        let configured = |node: &str| node == "brazil" || node == "worldwide";
        let s = |v: &str| Some(v.to_string());

        // no room yet: the server's region beats the client's latency pick
        assert_eq!(
            resolve_join_node(None, s("brazil"), s("worldwide"), configured),
            s("brazil")
        );
        // a live room keeps its node even against a (newer) server region
        assert_eq!(
            resolve_join_node(s("worldwide"), s("brazil"), s("brazil"), configured),
            s("worldwide")
        );
        // no region (Auto): the client's pick
        assert_eq!(
            resolve_join_node(None, None, s("brazil"), configured),
            s("brazil")
        );
        // region names a decommissioned node: fall through to the client
        assert_eq!(
            resolve_join_node(None, s("moon"), s("worldwide"), configured),
            s("worldwide")
        );
        // nothing to go on at all
        assert_eq!(resolve_join_node(None, None, None, configured), None);
    }

    async fn edit_server_region(
        harness: &TestHarness,
        session_token: &str,
        server_id: &str,
        body: serde_json::Value,
    ) -> (Status, String) {
        let response = harness
            .client
            .patch(format!("/servers/{server_id}"))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", session_token.to_string()))
            .body(body.to_string())
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    /// The server region only applies where a room is OPENED: with no room
    /// the join lands on the region's node; with a pinned room the pin wins
    /// and the region is ignored. A fake node on a closed port makes the
    /// "region won" outcome observable without a live LiveKit: the join gets
    /// past node resolution (no 400 UnknownNode) and fails on the SFU call
    /// instead, while the pinned bogus node fails AT resolution.
    #[test]
    fn server_region_decides_where_a_room_opens() {
        crate::util::test::rt().block_on(server_region_decides_where_a_room_opens_case())
    }

    async fn server_region_decides_where_a_room_opens_case() {
        // overwrite_config is once-per-process and must run BEFORE the
        // harness primes the config cache (nextest isolates processes)
        revolt_config::overwrite_config(|settings| {
            settings.api.livekit.nodes.insert(
                "testregion".to_string(),
                revolt_config::LiveKitNode {
                    url: "http://127.0.0.1:1".to_string(),
                    lat: 0.0,
                    lon: 0.0,
                    key: "testkey".to_string(),
                    secret: "testsecret-testsecret-testsecret".to_string(),
                    private: true,
                    remote: false,
                },
            );
            settings
                .hosts
                .livekit
                .insert("testregion".to_string(), "ws://127.0.0.1:1".to_string());
        })
        .await;

        let mut harness = TestHarness::new().await;
        let (_account, session, owner) = harness.new_user().await;
        let channel = voice_channel(&harness, &owner, &[]).await;
        let server_id = channel.server().expect("server channel").to_string();

        // unknown region is rejected on edit, and nothing is stored
        let (status, body) = edit_server_region(
            &harness,
            &session.token,
            &server_id,
            serde_json::json!({ "voice_region": "atlantis" }),
        )
        .await;
        assert_eq!(status, Status::BadRequest);
        assert!(body.contains("UnknownNode"), "{}", body);
        assert_eq!(
            harness.db.fetch_server(&server_id).await.unwrap().voice_region,
            None
        );

        // a configured region is stored, returned, and fanned out
        let (status, body) = edit_server_region(
            &harness,
            &session.token,
            &server_id,
            serde_json::json!({ "voice_region": "testregion" }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        let returned: v0::Server = serde_json::from_str(&body).unwrap();
        assert_eq!(returned.voice_region.as_deref(), Some("testregion"));
        harness
            .wait_for_event(&server_id, |event| {
                matches!(
                    event,
                    revolt_database::events::client::EventV1::ServerUpdate { data, .. }
                        if data.voice_region.as_deref() == Some("testregion")
                )
            })
            .await;

        // no room yet + no client node: the region decides, so the join
        // gets PAST node resolution and dies on the (unreachable) SFU
        {
            let response = join_call(&harness, &session.token, &channel.id(), false).await;
            assert_eq!(
                response.status(),
                Status::InternalServerError,
                "region must resolve the node when no room exists"
            );
        }

        // a room pinned elsewhere keeps its node: the bogus pin is not a
        // configured host, so resolution itself fails — proving the region
        // was NOT consulted
        revolt_database::voice::set_channel_node(channel.id(), "pinned-elsewhere")
            .await
            .expect("pin");
        {
            let response = join_call(&harness, &session.token, &channel.id(), false).await;
            assert_past_caps(response).await;
        }
        revolt_database::voice::delete_channel_node(channel.id())
            .await
            .expect("unpin");

        // removing the field returns the server to Auto
        let (status, body) = edit_server_region(
            &harness,
            &session.token,
            &server_id,
            serde_json::json!({ "remove": ["VoiceRegion"] }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
        let returned: v0::Server = serde_json::from_str(&body).unwrap();
        assert_eq!(returned.voice_region, None);
        harness
            .wait_for_event(&server_id, |event| {
                matches!(
                    event,
                    revolt_database::events::client::EventV1::ServerUpdate { clear, .. }
                        if clear.contains(&v0::FieldsServer::VoiceRegion)
                )
            })
            .await;

        // back on Auto with no client pick there is nothing to resolve
        let response = join_call(&harness, &session.token, &channel.id(), false).await;
        assert_past_caps(response).await;
    }

    /// ManageServer gates the region like every other server setting.
    #[test]
    fn server_region_requires_manage_server() {
        crate::util::test::rt().block_on(server_region_requires_manage_server_case())
    }

    async fn server_region_requires_manage_server_case() {
        let harness = TestHarness::new().await;
        let (_account, _owner_session, owner) = harness.new_user().await;
        let (_account_b, member_session, member) = harness.new_user().await;
        let channel = voice_channel(&harness, &owner, &[&member]).await;
        let server_id = channel.server().expect("server channel").to_string();

        let (status, _) = edit_server_region(
            &harness,
            &member_session.token,
            &server_id,
            serde_json::json!({ "voice_region": "worldwide" }),
        )
        .await;
        assert_eq!(status, Status::Forbidden);
    }

    /// `join_call`'s shipping source, comments and whitespace stripped
    /// (`crate::util::test::{without_comments, without_whitespace}`).
    fn join_call_body() -> String {
        use crate::util::test::{without_comments, without_whitespace};

        let source = include_str!("voice_join.rs");
        let shipping = without_whitespace(&without_comments(
            &source[..source.find("#[cfg(test)]").expect("test module")],
        ));
        let start = shipping
            .find("pubasyncfncall(")
            .expect("join_call left voice_join.rs");
        let end = start
            + shipping[start..]
                .find("pub(crate)fnresolve_join_node(")
                .expect("the fn after join_call");
        shipping[start..end].to_string()
    }

    /// The block that opens at the first `\u{7b}` at or after `from` in the
    /// whitespace-free `code`: its text without the braces, and the index
    /// just past its closing brace. Textual brace matching, which holds for
    /// `join_call`'s shipping text: its literals keep their braces paired.
    fn block_from(code: &str, from: usize) -> (&str, usize) {
        let open = from + code[from..].find('\u{7b}').expect("a block");
        let mut depth = 0usize;
        for (i, ch) in code[open..].char_indices() {
            match ch {
                '\u{7b}' => depth += 1,
                '\u{7d}' => {
                    depth -= 1;
                    if depth == 0 {
                        return (&code[open + 1..open + i], open + i + 1);
                    }
                }
                _ => {}
            }
        }
        panic!("an unclosed block at byte {}: {}", open, code);
    }

    /// The top-level arguments of the ONE call of `callee` (its name with
    /// the opening parenthesis) in the whitespace-free `code`, a trailing
    /// comma dropped, and the index just past its closing parenthesis.
    fn only_call_args<'a>(code: &'a str, callee: &str) -> (Vec<&'a str>, usize) {
        assert!(callee.ends_with('('), "`{}` is not a call", callee);
        assert_eq!(
            code.matches(callee).count(),
            1,
            "`{callee}` must be called exactly once: {code}"
        );
        let open = code.find(callee).expect("counted above") + callee.len() - 1;
        let (mut depth, mut start, mut args) = (0usize, open + 1, Vec::new());
        for (i, ch) in code[open..].char_indices() {
            let at = open + i;
            match ch {
                '(' | '[' | '\u{7b}' => depth += 1,
                ')' | ']' | '\u{7d}' => {
                    depth -= 1;
                    if depth == 0 {
                        if start < at {
                            args.push(&code[start..at]);
                        }
                        return (args, at + 1);
                    }
                }
                ',' if depth == 1 => {
                    args.push(&code[start..at]);
                    start = at + 1;
                }
                _ => {}
            }
        }
        panic!("an unclosed call of `{}`: {}", callee, code);
    }

    /// `join_call`'s kick in `join_call_body`: the byte range of the
    /// `force_disconnect` branch's body, and inside it the range of the body
    /// of its loop over the user's channels. The loop is looked for FROM the
    /// branch, never from the top of `call`: the rejoin check above walks the
    /// same channels with an identical loop head (merge slice RT-8), and a
    /// pin that found the first head would hold a drop moved into the rejoin
    /// loop, where it kicks nothing.
    fn kick(body: &str) -> (std::ops::Range<usize>, std::ops::Range<usize>) {
        const BRANCH: &str = "ifforce_disconnect==Some(true)";
        const HEAD: &str = "forprevious_channelinget_user_voice_channels(&user.id).await?";

        assert_eq!(
            body.matches(BRANCH).count(),
            1,
            "join_call has one force_disconnect branch: {body}"
        );
        let branch_at = body.find(BRANCH).expect("counted above");
        let (branch, branch_end) = block_from(body, branch_at);
        let branch_start = branch_end - 1 - branch.len();
        assert!(
            body[branch_end..].starts_with("else\u{7b}raise_if_in_voice("),
            "the force_disconnect branch lost its else arm: {}",
            body
        );

        assert!(
            branch.starts_with(HEAD) && branch.matches(HEAD).count() == 1,
            "the force_disconnect branch is its one loop over the user's channels: {}",
            branch
        );
        let (kick_loop, loop_end) = block_from(body, branch_start);
        let loop_start = loop_end - 1 - kick_loop.len();
        assert!(
            branch_start < loop_start && loop_end < branch_end,
            "the kick loop lies inside the branch"
        );
        (branch_start..branch_end - 1, loop_start..loop_end - 1)
    }

    /// The statement `join_call` records its session with (merge slice
    /// R2-M2b, "P4 MUST pin"), whitespace stripped.
    const RECORD: &str =
        "set_voice_participant_session(channel.id(),&user.id,&session.id,device_id.as_deref()).await?;";

    /// Every join records its session as the participant's owner, which is
    /// where a move event goes (media-e2ee final audit F1). A route test
    /// cannot see it: without a live LiveKit, `create_room` fails first. So
    /// the whole statement is pinned textually, comments stripped: made
    /// exactly once, on its own with its `.await?`, with THIS request's
    /// session and seat, after the device check, the kick loop and
    /// `create_room` (a refused join must not take the record over), and as
    /// the LAST statement before the response. Controls VJ (the line
    /// commented out), VJLET (`let _ = …;`), VJTRAIL (a statement with the
    /// record in a trailing comment), AB (the line deleted), REC-EARLY (the
    /// record moved above `.create_token(`).
    #[test]
    fn join_call_records_the_joining_session_after_every_refusal() {
        use crate::util::test::statement_at;

        let body = join_call_body();
        assert_eq!(
            body.matches("set_voice_participant_session(").count(),
            1,
            "join_call records the session exactly once"
        );
        let recorded_at = statement_at(&body, RECORD);

        let (branch, _) = kick(&body);
        assert!(
            branch.end < recorded_at,
            "the session is recorded only after the kick loop"
        );
        for earlier in [
            "assert_device_bound_session(",
            "raise_if_in_voice(",
            ".create_token(",
            ".create_room(",
            "set_call_notification_recipients(",
        ] {
            let at = body
                .find(earlier)
                .unwrap_or_else(|| panic!("`{}` left join_call", earlier));
            assert!(
                at < recorded_at,
                "the session is recorded only after `{}`",
                earlier
            );
        }

        assert!(
            body[recorded_at + RECORD.len()..].starts_with("Ok(Json(v0::CreateVoiceUserResponse"),
            "the record is the last statement before the response: {}",
            &body[recorded_at..]
        );
    }

    /// Merge slice RRB-1 (Option A): the record names the seat the join
    /// MINTED, because a move mints exactly the recorded seat kind. The
    /// request's `device_id` is bound ONCE, by the destructure, and never
    /// rebound, and that one binding is what the device check admits, what
    /// the token is minted for (`Some(device)` = `{user}:{device}`, `None` =
    /// the bare `{user}`) and what the record stores. A second binding (a
    /// `let`, a shadowing pattern, a closure parameter) would add a mention
    /// of `device_id` and fails the count. No route test can see the seat:
    /// the record is written after `create_room`, which fails without a live
    /// LiveKit. Controls REC-NONE (`None` as the fourth argument), REC-OTHER
    /// (`Some(session.id.as_str())` as the fourth argument), REC-EARLY.
    ///
    /// Two pins moved when the call encryption mode came in. The destructure
    /// gained `voice_mode_level`, the app's own report of the mode rules it
    /// knows. And `device_id` has a fourth read: the mode gate is told
    /// whether the request names a device (`device_id.is_some()`, a device
    /// seat or a bare one). That read binds nothing and passes no device on,
    /// so the three `as_deref()` reads are still the only places the device
    /// itself goes.
    #[test]
    fn the_record_names_the_seat_the_join_minted() {
        use crate::util::test::statement_at;

        const SEAT: &str = "device_id.as_deref()";

        let body = join_call_body();
        statement_at(
            &body,
            "letv0::DataJoinCall\u{7b}node,force_disconnect,recipients,device_id,rejoin,answer,video,voice_mode_level,\u{7d}=data.into_inner();",
        );
        assert_eq!(
            body.matches(SEAT).count(),
            3,
            "the device check, the token and the record each read the request's device: {body}"
        );
        assert_eq!(
            body.matches("device_id.is_some()").count(),
            1,
            "the mode gate is told once whether the request names a device: {body}"
        );
        statement_at(&body, "letseat=request_seat(device_id.is_some());");
        assert_eq!(
            body.matches("device_id").count(),
            1 + 3 + 1,
            "`device_id` is the destructure's binding, its three reads of the device and the \
             gate's one question, nothing else: {body}"
        );

        let checked_at = statement_at(
            &body,
            "assert_device_bound_session(db,&user,&session,device_id.as_deref()).await?;",
        );
        let (minted, _) = only_call_args(&body, ".create_token(");
        assert_eq!(
            minted,
            [
                "&node",
                "db",
                "&user",
                "current_permissions",
                "&channel",
                SEAT
            ],
            "the token is minted for the request's device"
        );
        let (recorded, _) = only_call_args(&body, "set_voice_participant_session(");
        assert_eq!(
            recorded,
            ["channel.id()", "&user.id", "&session.id", SEAT],
            "the record names this channel, this user, this session and the minted seat"
        );

        let minted_at = body.find(".create_token(").expect("pinned above");
        let recorded_at = statement_at(&body, RECORD);
        assert!(
            checked_at < minted_at && minted_at < recorded_at,
            "the device check, then the token, then the record: {}",
            body
        );
    }

    /// Merge slice RRB-5: `join_call` refuses a full channel through the
    /// database crate's own occupancy rule, the one a tokenless move asks
    /// before it sends its target here, called once with exactly the three
    /// things the inline rule read: the roster of THIS channel, its cap and
    /// THIS joiner's ManageChannel, and the same refusal at the same place
    /// (after Connect, before the caps). The rule's values are the database
    /// crate's (`the_tokenless_move_asks_join_calls_own_occupancy_rule`).
    /// Controls OCC-EXEMPT (`|| true` on the ManageChannel flag), OCC-TWICE
    /// (a second call), OCC-ARGS (`None` for the cap).
    #[test]
    fn join_call_asks_the_shared_occupancy_rule_for_this_joiner() {
        use crate::util::test::statement_at;

        let body = join_call_body();
        let connect_at = statement_at(
            &body,
            "current_permissions.throw_if_lacking_channel_permission(ChannelPermission::Connect)?;",
        );
        statement_at(
            &body,
            "letcurrent_permissions=calculate_channel_permissions(&mutpermissions).await;",
        );
        statement_at(
            &body,
            "letuser_voice_channel=UserVoiceChannel::from_channel(&channel);",
        );
        let read_at = statement_at(
            &body,
            "letmembers=get_voice_channel_members(&user_voice_channel).await?;",
        );
        for binding in ["current_permissions=", "user_voice_channel=", "members="] {
            assert_eq!(
                body.matches(binding).count(),
                1,
                "`{binding}` is bound once: {body}"
            );
        }

        let (args, end) = only_call_args(&body, "join_call_occupancy_refuses(");
        assert_eq!(
            args,
            [
                "members.as_deref()",
                "voice_info.max_users",
                "current_permissions.has(ChannelPermission::ManageChannelasu64)",
            ],
            "the roster read, the channel's cap and this joiner's ManageChannel"
        );
        let asked_at = body.find("join_call_occupancy_refuses(").expect("counted");
        assert!(
            body[..asked_at].ends_with(";if")
                && body[end..].starts_with("\u{7b}returnErr(create_error!(CannotJoinCall));\u{7d}"),
            "a full channel is refused with CannotJoinCall and nothing else: {}",
            body
        );

        let caps_at = body
            .find("assert_call_caps_admit(")
            .expect("join_call's caps");
        assert!(
            connect_at < read_at && read_at < asked_at && asked_at < caps_at,
            "Connect, then the roster, then the occupancy rule, then the caps: {}",
            body
        );
    }

    /// The force-disconnect loop drops the kicked channel's session record
    /// FIRST, before it releases, reads, evicts or tears down anything there
    /// (lane 6a4), and only there: in the KICK loop (merge slice RT-8, never
    /// the rejoin loop above it, found by `kick`), bounded by the loop's
    /// closing brace (RRB-2). A failed drop skips the channel through an arm
    /// that logs and continues and does nothing else (M2A-2): never `?`,
    /// which fails the join, and never on to the eviction, which would leave
    /// the kicked session a record. The route tests below see the record go
    /// but cannot see the order, nor a drop that fails. Controls NODROP (the
    /// drop deleted), DROPLOOP (moved into the rejoin loop), DROPLATE (after
    /// the channel's teardown), DROPAFTER (just after the kick loop),
    /// DROP-QMARK (the old `.await?;` statement).
    #[test]
    fn a_kick_drops_the_kicked_channels_record_before_the_removal() {
        const DROP: &str =
            "ifletErr(error)=drop_voice_participant_session(&previous_channel.id,&user.id).await";

        let body = join_call_body();
        assert_eq!(
            body.matches("drop_voice_participant_session(").count(),
            1,
            "join_call drops a record only in the kick loop: {body}"
        );
        let (branch, lp) = kick(&body);
        let kick_loop = &body[lp.clone()];
        let dropped_at = body
            .find("drop_voice_participant_session(")
            .expect("counted above");
        assert!(
            lp.start < dropped_at && dropped_at < lp.end && lp.end < branch.end,
            "the drop lies inside the kick loop: {}",
            body
        );

        assert!(
            kick_loop.starts_with(DROP) && kick_loop[DROP.len()..].starts_with('\u{7b}'),
            "the drop is the kick loop's first statement, its failure handled on the spot: {}",
            kick_loop
        );
        let (arm, arm_end) = block_from(kick_loop, DROP.len());
        let logged = arm
            .strip_prefix("log::warn!(")
            .and_then(|rest| rest.strip_suffix(");continue;"))
            .unwrap_or_else(|| {
                panic!(
                    "a failed drop logs, then skips the channel, and nothing else: {}",
                    arm
                )
            });
        assert!(
            !logged.contains(';') && logged.contains("error:?"),
            "the arm is one WARN naming the error, then `continue`: {}",
            arm
        );
        assert!(
            !kick_loop[arm_end..].starts_with("else"),
            "a drop that succeeded goes on to the removal: {}",
            kick_loop
        );

        for later in [
            "release_remote_control_for_user(",
            "recorded_voice_connections(",
            "remove_user_if_present_sids(",
            "tear_down_removed_connections(",
        ] {
            let at = kick_loop
                .find(later)
                .unwrap_or_else(|| panic!("`{}` left the kick loop", later));
            assert!(
                arm_end <= at,
                "the record is dropped before `{}`: {kick_loop}",
                later
            );
        }
    }

    /// Every shipping Rust source of this crate as (`src`-relative path,
    /// text), comments and then `#[cfg(test)]` items stripped. Comments are
    /// cut first (`util::test::without_comments`), so neither a comment that
    /// names the attribute nor a brace in a comment matters. The items are
    /// then matched on that text with its literals blanked too (offsets
    /// kept), so an attribute or a brace inside a string or char literal does
    /// not count either. An item is a brace-matched body or a bodyless one
    /// ending in `;`; a variant, a match arm or a field ends at its own comma.
    /// An item that never closes is a panic, never a silent truncation of the
    /// shipping text below it.
    fn delta_shipping_sources() -> Vec<(String, String)> {
        fn rust_sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).expect("read the source directory") {
                let path = entry.expect("read a source directory entry").path();
                if path.is_dir() {
                    rust_sources(&path, out);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    out.push(path);
                }
            }
        }

        /// Whether `code` starts with an item or a `let` (after any further
        /// attributes), as opposed to an enum variant, a match arm or a field.
        fn starts_an_item(code: &str) -> bool {
            const HEADS: [&str; 15] = [
                "fn", "async", "const", "enum", "extern", "impl", "let", "macro_rules", "mod",
                "static", "struct", "trait", "type", "unsafe", "use",
            ];
            let mut rest = code.trim_start();
            while rest.starts_with("#[") {
                let mut depth = 0i64;
                let end = rest
                    .char_indices()
                    .find(|(_, ch)| {
                        depth += match ch {
                            '[' => 1,
                            ']' => -1,
                            _ => 0,
                        };
                        *ch == ']' && depth == 0
                    })
                    .map(|(i, _)| i + 1)
                    .expect("an attribute is never closed");
                rest = rest[end..].trim_start();
            }
            // A field can carry a visibility too: what follows it decides.
            if let Some(after) = rest.strip_prefix("pub") {
                if after.starts_with(|ch: char| ch.is_whitespace() || ch == '(') {
                    rest = after.trim_start();
                    if let Some(scope) = rest.strip_prefix('(') {
                        let end = scope.find(')').expect("a visibility is never closed");
                        rest = scope[end + 1..].trim_start();
                    }
                }
            }
            let head: String = rest
                .chars()
                .take_while(|ch| ch.is_alphanumeric() || *ch == '_')
                .collect();
            HEADS.contains(&head.as_str())
        }

        /// `code` (comments already cut) with the inside of every string and
        /// char literal blanked, byte offsets and newlines kept.
        fn without_literals(code: &str) -> String {
            let chars: Vec<char> = code.chars().collect();
            let char_at = |at: usize| chars.get(at).copied();
            let ident = |c: char| c.is_alphanumeric() || c == '_';
            let mut out = String::with_capacity(code.len());
            let mut at = 0;
            while let Some(c) = char_at(at) {
                let raw = c == 'r'
                    && (at == 0
                        || !ident(chars[at - 1])
                        || (matches!(chars[at - 1], 'b' | 'c')
                            && (at == 1 || !ident(chars[at - 2]))));
                let hashes = chars[at + 1..].iter().take_while(|c| **c == '#').count();
                // One past the literal's last char, if one starts here
                let end = if raw && char_at(at + 1 + hashes) == Some('"') {
                    let mut quote = at + 2 + hashes;
                    while char_at(quote).expect("an unclosed raw string") != '"'
                        || chars[quote + 1..].iter().take_while(|c| **c == '#').count() < hashes
                    {
                        quote += 1;
                    }
                    Some(quote + 1 + hashes)
                } else if c == '"'
                    || (c == '\''
                        && (char_at(at + 1) == Some('\\') || char_at(at + 2) == Some('\'')))
                {
                    let mut close = at + 1;
                    while char_at(close).expect("an unclosed literal") != c {
                        close += if chars[close] == '\\' { 2 } else { 1 };
                    }
                    Some(close + 1)
                } else {
                    None
                };
                let Some(end) = end else {
                    out.push(c);
                    at += 1;
                    continue;
                };
                for inside in &chars[at..end] {
                    if *inside == '\n' {
                        out.push('\n');
                    } else {
                        out.extend(std::iter::repeat_n(' ', inside.len_utf8()));
                    }
                }
                at = end;
            }
            assert_eq!(out.len(), code.len(), "the offsets are kept");
            out
        }

        fn strip_test_items(rel: &str, source: &str) -> String {
            const ATTR: &str = "#[cfg(test)]";
            let code = without_literals(source);
            let mut shipping = String::with_capacity(source.len());
            let mut kept_from = 0;
            while let Some(found) = code[kept_from..].find(ATTR) {
                let attr = kept_from + found;
                shipping.push_str(&source[kept_from..attr]);
                let after = &code[attr + ATTR.len()..];
                // An enum variant, a match arm or a field ends at its own
                // comma, or just before the brace that closes its list.
                let listed = !starts_an_item(after);
                let mut depth = 0usize;
                let mut nested = 0i64;
                let mut item_end = None;
                for (i, ch) in after.char_indices() {
                    match ch {
                        ';' if depth == 0 => {
                            item_end = Some(i + 1);
                            break;
                        }
                        ',' if listed && depth == 0 && nested == 0 => {
                            item_end = Some(i + 1);
                            break;
                        }
                        '\u{7d}' if listed && depth == 0 => {
                            item_end = Some(i);
                            break;
                        }
                        '(' | '[' => nested += 1,
                        ')' | ']' => nested -= 1,
                        '\u{7b}' => depth += 1,
                        '\u{7d}' => {
                            depth = depth.checked_sub(1).unwrap_or_else(|| {
                                panic!("unbalanced braces after {} in {}", ATTR, rel)
                            });
                            if depth == 0 {
                                item_end = Some(i + 1);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let item_end =
                    item_end.unwrap_or_else(|| panic!("a {} item in {} never closes", ATTR, rel));
                kept_from = attr + ATTR.len() + item_end;
            }
            shipping.push_str(&source[kept_from..]);
            shipping
        }

        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        rust_sources(&src, &mut files);
        assert!(
            files.len() > 100,
            "suspiciously small scan of {} ({} files): asserting over nothing",
            src.display(),
            files.len()
        );
        files
            .iter()
            .map(|path| {
                let text = std::fs::read_to_string(path)
                    .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
                let rel = path
                    .strip_prefix(&src)
                    .expect("scanned file outside src/")
                    .to_string_lossy()
                    .replace('\\', "/");
                let shipping = strip_test_items(&rel, &crate::util::test::without_comments(&text));
                (rel, shipping)
            })
            .collect()
    }

    /// Merge slice R2-M2b ("P4 MUST pin"): in this crate only `join_call`
    /// writes a session record, at ONE call site. The other mint paths, the
    /// Android screen leg (`create_screen_leg_token`) and remote control
    /// (`update_permissions_identity`), never do: a record written there
    /// would name a session, or a seat, that no `join_call` admitted, and a
    /// move would mint for it. The name is counted too, so an alias or a
    /// function pointer cannot hide a second writer.
    #[test]
    fn only_join_call_writes_a_session_record_in_this_crate() {
        const JOIN: &str = "routes/channels/voice_join.rs";
        const WRITER: &str = "set_voice_participant_session";

        let sources = delta_shipping_sources();
        let mentions: Vec<(&str, usize, usize)> = sources
            .iter()
            .map(|(rel, shipping)| {
                (
                    rel.as_str(),
                    shipping.matches(WRITER).count(),
                    shipping.matches(&format!("{WRITER}(")).count(),
                )
            })
            .filter(|(_, named, _)| *named > 0)
            .collect();
        assert_eq!(
            mentions,
            [(JOIN, 2, 1)],
            "only {JOIN} names the writer (its import and its one call): {mentions:?}"
        );
        assert_eq!(
            join_call_body().matches(&format!("{WRITER}(")).count(),
            1,
            "the one call is join_call's"
        );

        for (rel, mint) in [
            (
                "routes/channels/voice_screen_leg.rs",
                ".create_screen_leg_token(",
            ),
            (
                "routes/channels/remote_control.rs",
                ".update_permissions_identity(",
            ),
        ] {
            let shipping = &sources
                .iter()
                .find(|(path, _)| path == rel)
                .unwrap_or_else(|| panic!("{} left the crate", rel))
                .1;
            assert!(
                shipping.contains(mint),
                "{} no longer calls `{}`, so this pin checks nothing there",
                rel,
                mint
            );
            assert!(
                !shipping.contains(WRITER),
                "{} writes a session record",
                rel
            );
        }
    }

    /// A move in flight out of channel A must not reach a session a join
    /// into ANOTHER channel kicked (lane 6a4): the kick drops A's record, so
    /// the move's re-check refuses it, and another user's record in A stays,
    /// seat kind and all. Recast for the merge (RT-8): the old shape pinned A
    /// to a configured node, so the kick's eviction there asked an SFU no
    /// test run reaches, failed, and (AFK S-3) tore nothing of A down, which
    /// turned its "the voice state in A is gone" assertion red. A holds no
    /// node here, as a call whose room is gone: nothing is evicted, the
    /// teardown runs from A's records, and the join into X gets past the
    /// kick (`force_join_past_the_disconnect`). The seats recorded match the
    /// identities connected (merge slice SEC4-5): the user bare, the other
    /// user as a device. Control NODROP.
    #[test]
    fn a_kick_from_a_join_elsewhere_drops_the_kicked_channels_record() {
        crate::util::test::rt().block_on(a_kick_from_a_join_elsewhere_case())
    }

    async fn a_kick_from_a_join_elsewhere_case() {
        use revolt_database::voice::{
            get_voice_participant_session, get_voice_participant_session_seat,
            set_voice_participant_session, SeatKind,
        };

        let harness = TestHarness::new().await;
        let (_account, session_w, user) = harness.new_user().await;
        let (_account_o, _session_o, other) = harness.new_user().await;

        let kicked = voice_channel(&harness, &user, &[&other]).await;
        let joined = voice_channel(&harness, &user, &[]).await;
        let kicked_voice = UserVoiceChannel::from_channel(&kicked);
        let joined_voice = UserVoiceChannel::from_channel(&joined);

        // The user's desktop session "DESKTOP" owns the user's bare seat in
        // A, and the other user's session owns their device seat there.
        join_recorded(&kicked_voice, &user.id, "PA_kicked_user", &user.id).await;
        join_recorded(
            &kicked_voice,
            &other.id,
            "PA_kicked_other",
            &format!("{}:ODEV", other.id),
        )
        .await;
        set_voice_participant_session(kicked.id(), &user.id, "DESKTOP", None)
            .await
            .expect("record");
        set_voice_participant_session(kicked.id(), &other.id, "OTHER", Some("ODEV"))
            .await
            .expect("record");
        assert!(
            get_channel_node(kicked.id())
                .await
                .expect("node read")
                .is_none(),
            "A's room is gone: no node"
        );

        // Session W joins X with force_disconnect.
        force_join_past_the_disconnect(&harness, &session_w.token, &joined).await;

        let (recorded, listed, member, pointer) = voice_traces(&kicked_voice, &user.id).await;
        assert!(
            recorded.is_empty() && !listed && !member && !pointer,
            "the kick loop ran: the user's state in A is gone, left: recorded {:?}, vc {}, \
             vc_members {}, pointer {}",
            recorded,
            listed,
            member,
            pointer
        );
        assert_eq!(
            get_voice_participant_session(kicked.id(), &user.id)
                .await
                .unwrap(),
            None,
            "the kick must drop A's record, or a move out of A still reaches DESKTOP"
        );
        assert_eq!(
            get_voice_participant_session_seat(kicked.id(), &other.id)
                .await
                .unwrap(),
            Some(("OTHER".to_string(), SeatKind::Device("ODEV".to_string()))),
            "only the kicked user's record goes"
        );
        assert_eq!(
            get_voice_participant_session(joined.id(), &user.id)
                .await
                .unwrap(),
            None,
            "a join that failed at the SFU records nothing in X"
        );

        for voice in [&kicked_voice, &joined_voice] {
            delete_channel_voice_state(voice, &[user.id.clone(), other.id.clone()])
                .await
                .expect("cleanup");
        }
    }

    // ---- protected channels (W2 decision 18) ------------------------------

    /// `join_call`'s status and raw body, as `join_call` sends the request.
    async fn join_status_and_body(
        harness: &TestHarness,
        session_token: &str,
        channel_id: &str,
        force_disconnect: bool,
    ) -> (Status, String) {
        let response = join_call(harness, session_token, channel_id, force_disconnect).await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn join_call_refuses_a_protected_channel_before_any_side_effect() {
        crate::util::test::rt()
            .block_on(join_call_refuses_a_protected_channel_before_any_side_effect_case())
    }

    /// A protected channel never carries voice (`Channel::update` refuses
    /// it), so before W2 a join answered `NotAVoiceChannel`. With Connect it
    /// is now refused by name, `ChannelProtected`, and the refusal comes
    /// before the force-disconnect: the owner's ghost in an ended call
    /// elsewhere keeps its records and state, no `VoiceChannelLeave` reaches
    /// that channel's topic (proven against a marker published after the
    /// join), and no node or session record is written for the protected
    /// channel. An unprotected text channel still answers `NotAVoiceChannel`,
    /// and the same request into an unprotected voice channel gets past the
    /// refusal and the kick to the (unreachable) SFU, tearing the ghost down
    /// with its Leave, so the negatives above could have seen one.
    async fn join_call_refuses_a_protected_channel_before_any_side_effect_case() {
        use revolt_database::voice::get_voice_participant_session;

        let mut harness = TestHarness::new().await;
        let (_account, session, owner) = harness.new_user().await;

        let protected = harness.new_protected_channel(&owner, &session, &[]).await;
        assert!(
            protected.channel.is_protected() && protected.channel.voice().is_none(),
            "the fixture is a protected channel with no voice"
        );
        let unprotected = harness.new_channel(&protected.server).await;
        assert!(!unprotected.is_protected() && unprotected.voice().is_none());

        let ghost = voice_channel(&harness, &owner, &[]).await;
        let ghost_voice = UserVoiceChannel::from_channel(&ghost);
        join_recorded(&ghost_voice, &owner.id, "PA_protected_ghost", &owner.id).await;
        let before = voice_traces(&ghost_voice, &owner.id).await;
        assert_eq!(before.0.len(), 1, "the ghost has one recorded connection");
        assert!(before.1 && before.2 && before.3, "the ghost has state");

        let (status, body) =
            join_status_and_body(&harness, &session.token, protected.channel.id(), true).await;
        assert_eq!(status, Status::BadRequest, "{}", body);
        assert!(body.contains("\"type\":\"ChannelProtected\""), "{}", body);

        assert_eq!(
            voice_traces(&ghost_voice, &owner.id).await,
            before,
            "a refused join must tear nothing down"
        );
        assert_eq!(
            get_voice_participant_session(protected.channel.id(), &owner.id)
                .await
                .expect("record read"),
            None,
            "a refused join records no session"
        );
        assert!(
            get_channel_node(protected.channel.id())
                .await
                .expect("node read")
                .is_none(),
            "a refused join pins no node"
        );

        let marker = ulid::Ulid::new().to_string();
        EventV1::ChannelAck {
            id: ghost.id().to_string(),
            user: owner.id.clone(),
            message_id: marker.clone(),
        }
        .p(ghost.id().to_string())
        .await;
        harness
            .wait_for_event(ghost.id(), |event| {
                matches!(event, EventV1::ChannelAck { message_id, .. } if message_id == &marker)
            })
            .await;
        harness.assert_no_buffered_event(ghost.id(), |event| {
            matches!(event, EventV1::VoiceChannelLeave { .. })
        });

        let (status, body) =
            join_status_and_body(&harness, &session.token, unprotected.id(), true).await;
        assert_eq!(status, Status::BadRequest, "{}", body);
        assert!(body.contains("\"type\":\"NotAVoiceChannel\""), "{}", body);

        let open = voice_channel(&harness, &owner, &[]).await;
        force_join_past_the_disconnect(&harness, &session.token, &open).await;
        harness
            .wait_for_event(ghost.id(), |event| {
                matches!(
                    event,
                    EventV1::VoiceChannelLeave { id, user: left }
                        if id == ghost.id() && left == &owner.id
                )
            })
            .await;

        for voice in [&ghost_voice, &UserVoiceChannel::from_channel(&open)] {
            delete_channel_voice_state(voice, &[owner.id.clone()])
                .await
                .expect("cleanup");
        }
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn join_call_answers_a_caller_without_connect_alike_protected_or_not() {
        crate::util::test::rt()
            .block_on(join_call_answers_a_caller_without_connect_alike_protected_or_not_case())
    }

    /// Decision 18 (W2): a caller who fails Connect gets the same answer,
    /// byte for byte (the body never carries the error's `location`), from a
    /// protected channel and an unprotected one of the same server, so the
    /// refusal tells a caller who cannot connect nothing about the channel.
    /// Control: the refusal moved above the permission calculation (the
    /// protected join answers `ChannelProtected`).
    async fn join_call_answers_a_caller_without_connect_alike_protected_or_not_case() {
        let harness = TestHarness::new().await;
        let (_account, session, owner) = harness.new_user().await;
        let (_account_o, outsider_session, _outsider) = harness.new_user().await;

        let protected = harness.new_protected_channel(&owner, &session, &[]).await;
        let unprotected = harness.new_channel(&protected.server).await;

        for force_disconnect in [false, true] {
            let refused = join_status_and_body(
                &harness,
                &outsider_session.token,
                protected.channel.id(),
                force_disconnect,
            )
            .await;
            let plain = join_status_and_body(
                &harness,
                &outsider_session.token,
                unprotected.id(),
                force_disconnect,
            )
            .await;
            assert_eq!(
                refused, plain,
                "a caller without Connect must not tell the two apart"
            );
            assert_eq!(refused.0, Status::Forbidden, "{}", refused.1);
            assert!(
                refused.1.contains("\"type\":\"MissingPermission\"")
                    && refused.1.contains("Connect")
                    && !refused.1.contains("\"location\""),
                "{}",
                refused.1
            );
        }
    }

    // ---- answering a ring -------------------------------------------------

    /// Who an answer would find in the call. The answerer's own entry is
    /// never somebody to talk to: it is the leftover of a leave nobody saw,
    /// or another of their own devices alone in the call. Controls: `.all(`
    /// turned `.any(` (an empty call is no longer nobody); `member ==
    /// self_id` turned `false` (the answerer's own entry counts as somebody).
    #[test]
    fn an_answer_finds_nobody_when_only_the_answerer_is_on_the_roster() {
        use super::answer_finds_nobody;
        let roster = |ids: &[&str]| ids.iter().map(|id| id.to_string()).collect::<Vec<_>>();

        // No roster recorded: the call is over.
        assert!(answer_finds_nobody(None, "ME"));
        // A roster with nobody on it.
        assert!(answer_finds_nobody(Some(roster(&[]).as_slice()), "ME"));
        // Only the answerer's own entry.
        assert!(answer_finds_nobody(Some(roster(&["ME"]).as_slice()), "ME"));
        // The answerer's own entry and somebody else, in either order.
        assert!(!answer_finds_nobody(
            Some(roster(&["ME", "CALLER"]).as_slice()),
            "ME"
        ));
        assert!(!answer_finds_nobody(
            Some(roster(&["CALLER", "ME"]).as_slice()),
            "ME"
        ));
        // Somebody else only: the ordinary answer.
        assert!(!answer_finds_nobody(
            Some(roster(&["CALLER"]).as_slice()),
            "ME"
        ));
    }

    /// The whole question `call` asks before it answers `CallEnded`, as a
    /// truth table. Only a join that says it answers, where calls ring, and
    /// that is not the app's own rejoin can be refused, and only when nobody
    /// else is there. Where calls do not ring (a channel of a server, or the
    /// call signals switched off) no combination of flags and roster is
    /// ever refused on this ground. Controls: `rings &&` dropped from
    /// `join_answers_a_ring`; `answer == Some(true)` turned `answer !=
    /// Some(false)` (a plain join can no longer start a call); `&& rejoin !=
    /// Some(true)` dropped.
    #[test]
    fn only_an_answer_where_calls_ring_can_be_refused() {
        use super::{answer_finds_nobody, join_answers_a_ring};

        let refused = |rings: bool,
                       answer: Option<bool>,
                       rejoin: Option<bool>,
                       members: Option<&[String]>| {
            join_answers_a_ring(rings, answer, rejoin) && answer_finds_nobody(members, "ME")
        };
        let alone = vec!["ME".to_string()];
        let with_caller = vec!["ME".to_string(), "CALLER".to_string()];
        let rosters = [None, Some(alone.as_slice()), Some(with_caller.as_slice())];
        let flags = [None, Some(false), Some(true)];

        // The one refusal: an answer that finds nobody.
        assert!(refused(true, Some(true), None, None));
        assert!(refused(
            true,
            Some(true),
            Some(false),
            Some(alone.as_slice())
        ));
        // Somebody is there: the answer joins them.
        assert!(!refused(
            true,
            Some(true),
            None,
            Some(with_caller.as_slice())
        ));

        for members in rosters {
            // Not an answer: a call can still be started, into any roster.
            for answer in [None, Some(false)] {
                for rejoin in flags {
                    assert!(
                        !refused(true, answer, rejoin, members),
                        "a join that does not answer was refused: {answer:?} {rejoin:?} {members:?}"
                    );
                }
            }
            // The app's own rejoin is never an answer.
            assert!(!refused(true, Some(true), Some(true), members));
            // Where calls do not ring, nothing is refused on this ground.
            for answer in flags {
                for rejoin in flags {
                    assert!(
                        !refused(false, answer, rejoin, members),
                        "a join where calls do not ring was refused: {answer:?} {rejoin:?} \
                         {members:?}"
                    );
                }
            }
        }
    }

    /// `answer` and `video` are the app's own claim, so they must be able to
    /// add a refusal and nothing else. Pinned on `call`'s text: each is read
    /// in ONE statement, behind `rings` (the call signals switch, and a
    /// direct message or group only: a channel of a server never rings), and
    /// those statements stand after every refusal an ordinary join meets on
    /// its way there, with neither flag named anywhere before them. So no
    /// check above can be skipped, softened or reordered by a flag. What
    /// they are folded into, `answering` and `video_ring`, is used exactly
    /// where it should be: `answering` the one refusal, `video_ring` the
    /// hint. Beside them stands `fresh_join`, the fold that lets a join
    /// remove a leftover note: behind `rings` too, so nothing is removed
    /// where calls do not ring, and never for a rejoin. It counts as
    /// `rings`' third fold, which is why `rings` has four uses. The answer
    /// marker is left on `joins_somebody`, `fresh_join` plus the roster (a
    /// join that takes the call, `answer` sent or not, since an older app or
    /// a plain "Join" button never sends it), so `answering` is no longer
    /// read past the refusal. The token's
    /// arguments are pinned whole in
    /// `the_record_names_the_seat_the_join_minted`, so neither reaches a
    /// grant. Controls: `config.features.call_signals &&` dropped;
    /// `| Channel::Group { .. }` widened to `| Channel::TextChannel { .. }`;
    /// `if answer == Some(true) && voice_info.max_users.is_some()` put
    /// around the occupancy refusal; the statements moved above the Connect
    /// check; `rings &&` dropped from `fresh_join`; `fresh_join &&` dropped
    /// from `joins_somebody` (a rejoin would leave the marker).
    #[test]
    fn the_ring_flags_are_read_after_every_refusal_and_only_where_calls_ring() {
        use crate::util::test::statement_at;

        // `voice_mode_level` joined the destructure with the call encryption
        // mode. It is read once, well before `rings`, by the level rule.
        const BOUND: &str = "letv0::DataJoinCall\u{7b}node,force_disconnect,recipients,device_id,\
             rejoin,answer,video,voice_mode_level,\u{7d}=data.into_inner();";
        const RINGS: &str = "letrings=config.features.call_signals&&matches!(channel,\
             Channel::DirectMessage\u{7b}..\u{7d}|Channel::Group\u{7b}..\u{7d});";
        const ANSWERING: &str = "letanswering=join_answers_a_ring(rings,answer,rejoin);";
        const VIDEO_RING: &str = "letvideo_ring=rings&&video==Some(true);";
        const FRESH_JOIN: &str = "letfresh_join=rings&&rejoin!=Some(true);";
        const JOINS_SOMEBODY: &str = "letjoins_somebody=fresh_join\
             &&!answer_finds_nobody(members.as_deref(),&user.id);";

        let body = join_call_body();
        let call = &body[..body
            .find("fnrejoin_conflict(")
            .expect("the fn after `call`")];

        let bound_end = statement_at(call, BOUND) + BOUND.len();
        let rings_at = statement_at(call, RINGS);
        let answering_at = statement_at(call, ANSWERING);
        let video_ring_at = statement_at(call, VIDEO_RING);
        assert!(
            call[rings_at + RINGS.len()..].starts_with(ANSWERING)
                && call[answering_at + ANSWERING.len()..].starts_with(VIDEO_RING)
                && call[video_ring_at + VIDEO_RING.len()..].starts_with(FRESH_JOIN),
            "the flags are folded side by side, right behind `rings`: {}",
            call
        );
        let fresh_join_at = statement_at(call, FRESH_JOIN);
        assert!(
            call[fresh_join_at + FRESH_JOIN.len()..].starts_with(JOINS_SOMEBODY),
            "`joins_somebody` is folded right behind `fresh_join`: {}",
            call
        );
        statement_at(call, JOINS_SOMEBODY);

        let unread = &call[bound_end..rings_at];
        assert!(
            !unread.contains("answer") && !unread.contains("video"),
            "nothing before `rings` may name either flag: {}",
            unread
        );
        for refusal in [
            "returnErr(create_error!(IsBot));",
            "assert_device_bound_session(db,&user,&session,device_id.as_deref()).await?;",
            "current_permissions.throw_if_lacking_channel_permission(ChannelPermission::Connect)?;",
            "returnErr(create_error!(ChannelProtected));",
            "returnErr(create_error!(NotAVoiceChannel));",
            "returnErr(create_error!(CannotJoinCall));",
            "assert_call_caps_admit(db,&user_voice_channel,&user.id).await?;",
            "returnErr(create_error!(AlreadyConnected));",
        ] {
            assert!(
                statement_at(call, refusal) < rings_at,
                "`{}` must already have run when the flags are read",
                refusal
            );
        }
        assert!(
            call.rfind("create_error!(UnknownNode)")
                .expect("join_call's node resolution")
                < rings_at,
            "the node is resolved before the flags are read"
        );

        // Past their one read, the raw flags are never asked again, and what
        // they were folded into has exactly its known uses.
        let folded = &call[video_ring_at + VIDEO_RING.len()..];
        for raw in ["answer==", "answer!=", "video==", "video!="] {
            assert!(
                !folded.contains(raw),
                "`{}` reads a raw flag a second time: {}",
                raw,
                folded
            );
        }
        for (name, uses, what) in [
            ("rings", 4, "its binding and the three folds"),
            ("answering", 2, "its binding and the refusal"),
            ("video_ring", 2, "its binding and the hint"),
            (
                "fresh_join",
                4,
                "its binding, `joins_somebody` and the two removals",
            ),
            ("joins_somebody", 2, "its binding and the marker"),
        ] {
            assert_eq!(
                call.matches(name).count(),
                uses,
                "`{}` appears as {} and nowhere else: {}",
                name,
                what,
                call
            );
        }
    }

    /// The answer marker and the video hint are for the voice server, which
    /// collects them when the join is reported to it. One left by a join
    /// that never happened would be collected by the user's NEXT join of the
    /// channel: a stale answer marker silences the ring of their own call
    /// back, a stale hint shows a voice call as video. So each is written at
    /// one site, for this channel and this user, behind its own fold of the
    /// flags, after the answer refusal and after the room exists, and before
    /// the session record, which stays the last statement. Each write is
    /// best-effort: its failure is one WARN naming the error and nothing
    /// else, never `?`, so a note can never refuse a join. The marker's gate
    /// is `joins_somebody` (a fresh join into a call somebody else is in,
    /// `answer` sent or not), not `answering`: a join from an app that never
    /// sends `answer` takes the call just the same, and a decline from the
    /// user's other device must see that. Controls: the marker's `if
    /// joins_somebody` turned `if answering` or `if fresh_join`; either block
    /// moved above `create_room`; `.await?;` in place of the logged arm.
    ///
    /// Extended for the leftover a join can still leave (it got its room,
    /// then never reached the media server, so nobody collected its note):
    /// the join that does NOT ask for a note removes one, in the `else` arm
    /// of that note's own write, behind `fresh_join` (where calls ring, and
    /// never a rejoin, whose first connection's report may still be on its
    /// way and must find the note), through the database crate's
    /// get-and-delete, at one site, with the same arguments, the same
    /// best-effort arm, and still before the session record. Controls:
    /// `else if fresh_join` turned a bare `else` (a rejoin, a server
    /// channel and the switched-off case would all remove); the marker's
    /// removal dropped; a removal's `if let Err` arm turned `.await?;`.
    #[test]
    fn the_ring_notes_are_left_only_by_a_join_that_got_its_room() {
        use crate::util::test::statement_at;

        /// `block` is one call of `callee` for this channel and this user,
        /// whose failure is one WARN naming the error, and nothing else.
        fn assert_one_logged_call(block: &str, callee: &str) {
            let attempt = format!("ifletErr(error)={callee}channel.id(),&user.id).await");
            assert!(
                block.starts_with(&attempt),
                "`{}` is tried once, its failure handled on the spot: {}",
                callee,
                block
            );
            let (arm, arm_end) = block_from(block, attempt.len());
            assert!(
                arm.starts_with("log::warn!(")
                    && arm.ends_with(");")
                    && arm.matches(';').count() == 1
                    && arm.contains("error:?")
                    && !arm.contains(".await"),
                "a failed `{}` is one WARN naming the error, and nothing else: {}",
                callee,
                arm
            );
            assert_eq!(
                arm_end,
                block.len(),
                "`{}` is the block's only statement: {}",
                callee,
                block
            );
        }

        const REMOVES: &str = "elseiffresh_join\u{7b}";

        let body = join_call_body();
        let refused_at = statement_at(&body, "returnErr(create_error!(CallEnded));");
        let room_at = body.find(".create_room(").expect("join_call's room");
        let rung_at = body
            .find("set_call_notification_recipients(")
            .expect("join_call's ring recipients");
        let recorded_at = statement_at(&body, RECORD);
        assert_eq!(
            body.matches(REMOVES).count(),
            2,
            "a leftover is removed in two places, one per note: {}",
            body
        );

        for (gate, setter, remover) in [
            (
                "ifjoins_somebody\u{7b}",
                "set_call_answer_marker(",
                "take_call_answer_marker(",
            ),
            (
                "ifvideo_ring\u{7b}",
                "set_call_video_hint(",
                "take_call_video_hint(",
            ),
        ] {
            for callee in [setter, remover] {
                let (args, _) = only_call_args(&body, callee);
                assert_eq!(
                    args,
                    ["channel.id()", "&user.id"],
                    "`{}` is called for this channel and this user",
                    callee
                );
            }
            assert_eq!(
                body.matches(gate).count(),
                1,
                "`{}` opens one block: {}",
                gate,
                body
            );
            let gate_at = body.find(gate).expect("counted above");
            let (noted, gate_end) = block_from(&body, gate_at);
            assert_one_logged_call(noted, setter);

            assert!(
                body[gate_end..].starts_with(REMOVES),
                "the join that does not ask for the note removes a leftover one, and only \
                 a fresh join does: {}",
                &body[gate_end..]
            );
            let (removed, removal_end) = block_from(&body, gate_end);
            assert_one_logged_call(removed, remover);
            assert!(
                !body[removal_end..].starts_with("else"),
                "writing and removing are the only two arms: {}",
                &body[removal_end..]
            );

            assert!(
                refused_at < gate_at
                    && room_at < gate_at
                    && rung_at < gate_at
                    && removal_end <= recorded_at,
                "`{}` and `{}` run after the answer refusal and the room, and before the \
                 session record: {}",
                setter,
                remover,
                body
            );
        }
    }

    /// A loopback stand-in for the media server, so that a join can get its
    /// room and run to its end. Without one, every join in this module dies
    /// at `create_room`, before the ring notes and the session record. It
    /// answers every request the way LiveKit answers a call that worked, a
    /// Twirp 200 with an empty protobuf body (which decodes as the default
    /// message: a room with nobody in it), and remembers the path of each.
    /// Modeled on the stub of the sibling-close tests in
    /// `routes::mls::join_intent`.
    mod sfu_stub {
        use std::{
            io::{Read, Write},
            net::{SocketAddr, TcpListener, TcpStream},
            sync::{
                atomic::{AtomicBool, Ordering},
                Arc, Mutex, PoisonError,
            },
            thread::JoinHandle,
            time::Duration,
        };

        /// The node the stub is registered under (in no `Revolt.toml`).
        pub(super) const NODE: &str = "answer-ring-stub-node";

        /// The one SFU call of a join that kicks nothing off a live room.
        pub(super) const CREATE_ROOM: &str = "/twirp/livekit.RoomService/CreateRoom";

        pub(super) struct SfuStub {
            addr: SocketAddr,
            stop: Arc<AtomicBool>,
            seen: Arc<Mutex<Vec<String>>>,
            thread: Option<JoinHandle<()>>,
        }

        impl SfuStub {
            /// Start the stub and register it as [`NODE`] in the config this
            /// process runs with, after `change` has made any change of its
            /// own. `overwrite_config` works once per process and must run
            /// before the harness primes the config cache (nextest gives
            /// every test its own process), so a test calls this first, and
            /// once.
            pub(super) async fn start(
                change: impl FnOnce(&mut revolt_config::Settings),
            ) -> SfuStub {
                let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
                let addr = listener.local_addr().expect("local addr");
                let stop = Arc::new(AtomicBool::new(false));
                let seen = Arc::new(Mutex::new(Vec::new()));

                let thread = {
                    let (stop, seen) = (stop.clone(), seen.clone());
                    std::thread::spawn(move || {
                        for stream in listener.incoming() {
                            if stop.load(Ordering::SeqCst) {
                                break;
                            }
                            let Ok(mut stream) = stream else { continue };
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let Some(path) = read_request_path(&mut stream) else {
                                continue;
                            };
                            seen.lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .push(path);
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\ncontent-type: application/protobuf\r\n\
                                  content-length: 0\r\nconnection: close\r\n\r\n",
                            );
                        }
                    })
                };

                revolt_config::overwrite_config(move |settings| {
                    change(settings);
                    settings.api.livekit.nodes.insert(
                        NODE.to_string(),
                        revolt_config::LiveKitNode {
                            url: format!("http://{addr}"),
                            lat: 0.0,
                            lon: 0.0,
                            key: "stubkey".to_string(),
                            secret: "stubsecret-stubsecret-stubsecret".to_string(),
                            private: true,
                            remote: false,
                        },
                    );
                    settings
                        .hosts
                        .livekit
                        .insert(NODE.to_string(), "ws://127.0.0.1:1".to_string());
                })
                .await;

                SfuStub {
                    addr,
                    stop,
                    seen,
                    thread: Some(thread),
                }
            }

            /// The path of every request read so far, in order.
            pub(super) fn seen(&self) -> Vec<String> {
                self.seen
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
            }
        }

        impl Drop for SfuStub {
            fn drop(&mut self) {
                if let Some(thread) = self.thread.take() {
                    self.stop.store(true, Ordering::SeqCst);
                    // Wake the blocking accept; the loop sees `stop` and ends
                    let _ = TcpStream::connect(self.addr);
                    let _ = thread.join();
                }
            }
        }

        /// Read one whole HTTP request (head plus `content-length` body, so
        /// closing never resets an unread request) and return its path.
        /// `None` if the peer closed or stalled first.
        fn read_request_path(stream: &mut TcpStream) -> Option<String> {
            let mut request = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let read = stream.read(&mut chunk).ok()?;
                if read == 0 {
                    return None;
                }
                request.extend_from_slice(&chunk[..read]);

                if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&request[..end]).to_string();
                    let length = head
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|value| value.trim().to_string())
                        })
                        .and_then(|value| value.parse::<usize>().ok())
                        .unwrap_or(0);

                    if request.len() >= end + 4 + length {
                        return head.split_whitespace().nth(1).map(str::to_string);
                    }
                }
            }
        }
    }

    use sfu_stub::{SfuStub, CREATE_ROOM};

    /// A direct message between two friends, so each holds Connect in it.
    async fn direct_message(harness: &TestHarness, a: &User, b: &User) -> Channel {
        use revolt_database::RelationshipStatus;

        for (from, to) in [(a, b), (b, a)] {
            harness
                .db
                .set_relationship(&from.id, &to.id, &RelationshipStatus::Friend, None)
                .await
                .expect("relationship");
        }
        Channel::create_dm(&harness.db, a, b)
            .await
            .expect("direct message")
    }

    /// POST join_call as an app sends it when its user presses a call
    /// button: with force_disconnect, and naming the stub's node, so a join
    /// into a call with no room yet gets past node resolution. Answers the
    /// status and the raw body.
    async fn press_call(
        harness: &TestHarness,
        session_token: &str,
        channel_id: &str,
        answer: Option<bool>,
        video: Option<bool>,
        rejoin: Option<bool>,
    ) -> (Status, String) {
        let response = harness
            .client
            .post(format!("/channels/{channel_id}/join_call"))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", session_token.to_string()))
            .body(
                serde_json::to_string(&v0::DataJoinCall {
                    node: Some(sfu_stub::NODE.to_string()),
                    force_disconnect: Some(true),
                    recipients: None,
                    device_id: None,
                    rejoin,
                    answer,
                    video,
                    voice_mode_level: None,
                })
                .unwrap(),
            )
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    fn assert_call_ended(answer: &(Status, String)) {
        assert_eq!(answer.0, Status::BadRequest, "{}", answer.1);
        assert!(answer.1.contains("\"type\":\"CallEnded\""), "{}", answer.1);
    }

    /// The join passed every refusal, got its room from the stub and was
    /// handed its token.
    fn assert_joined(answer: &(Status, String)) {
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert!(answer.1.contains("\"token\""), "{}", answer.1);
    }

    /// The notes waiting for `user_id`'s join of `channel_id`, COLLECTED as
    /// the voice server collects them when the join is reported to it:
    /// (an answer marker was there, a video hint was there). Both are gone
    /// afterwards, so each call reads what the joins since the last one left.
    async fn ring_notes(channel_id: &str, user_id: &str) -> (bool, bool) {
        use revolt_database::voice::{take_call_answer_marker, take_call_video_hint};

        (
            take_call_answer_marker(channel_id, user_id)
                .await
                .expect("marker read"),
            take_call_video_hint(channel_id, user_id)
                .await
                .expect("hint read"),
        )
    }

    /// Redis is shared: drop what a test's joins left there for `channel`
    /// (its roster and node, and each user's session record and notes).
    async fn forget_call(channel: &UserVoiceChannel, user_ids: &[String]) {
        use revolt_database::voice::drop_voice_participant_session;

        delete_channel_voice_state(channel, user_ids)
            .await
            .expect("cleanup");
        for user_id in user_ids {
            drop_voice_participant_session(&channel.id, user_id)
                .await
                .expect("cleanup");
            ring_notes(&channel.id, user_id).await;
        }
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn an_answer_to_a_call_nobody_is_in_is_refused_and_changes_nothing() {
        crate::util::test::rt()
            .block_on(an_answer_to_a_call_nobody_is_in_is_refused_and_changes_nothing_case())
    }

    /// An answer into a direct message whose call nobody is in (no roster,
    /// then a roster of only the answerer's own leftover entry) is refused
    /// with `CallEnded`, and the refusal comes before anything is changed:
    /// the call the user is in elsewhere keeps its records and state and no
    /// `VoiceChannelLeave` reaches its topic (proven against a marker
    /// published after the joins), the answerer's own entry stays, no node
    /// and no session record are written, neither note is left, and the SFU
    /// is asked for nothing, a room least of all. The same press WITHOUT
    /// `answer` then starts the call: it gets its room, kicks the other call
    /// with its Leave and records its session, so every negative above could
    /// have been seen. Controls: `join_answers_a_ring` returning `false`
    /// (the answer starts a call); `member == self_id` turned `false` (the
    /// second answer joins its own leftover); the refusal moved below the
    /// force-disconnect block (the other call is torn down).
    async fn an_answer_to_a_call_nobody_is_in_is_refused_and_changes_nothing_case() {
        use revolt_database::voice::get_voice_participant_session;

        let stub = SfuStub::start(|_| ()).await;
        let mut harness = TestHarness::new().await;
        let (_account, session, user) = harness.new_user().await;
        let (_account_c, _session_c, caller) = harness.new_user().await;
        let call = direct_message(&harness, &user, &caller).await;
        let call_voice = UserVoiceChannel::from_channel(&call);

        // The call the user is in elsewhere, as a force-disconnect finds it:
        // recorded, with state, its room gone (no node), so the kick would
        // tear it down without asking the SFU anything.
        let elsewhere = voice_channel(&harness, &user, &[]).await;
        let elsewhere_voice = UserVoiceChannel::from_channel(&elsewhere);
        join_recorded(&elsewhere_voice, &user.id, "PA_answer_elsewhere", &user.id).await;
        let before = voice_traces(&elsewhere_voice, &user.id).await;
        assert_eq!(
            before.0.len(),
            1,
            "the other call has one recorded connection"
        );
        assert!(before.1 && before.2 && before.3, "the other call has state");

        // Nobody was ever in the call: no roster at all.
        let refused = press_call(
            &harness,
            &session.token,
            call.id(),
            Some(true),
            Some(true),
            None,
        )
        .await;
        assert_call_ended(&refused);

        // The roster holds only the answerer's own entry, a leftover.
        create_voice_state(&call_voice, &user.id, Timestamp::now_utc())
            .await
            .expect("voice state");
        let refused = press_call(
            &harness,
            &session.token,
            call.id(),
            Some(true),
            Some(true),
            None,
        )
        .await;
        assert_call_ended(&refused);
        assert_eq!(
            get_voice_channel_members(&call_voice)
                .await
                .expect("members read"),
            Some(vec![user.id.clone()]),
            "a refused answer must not tear the answerer's own entry down"
        );

        assert_eq!(
            voice_traces(&elsewhere_voice, &user.id).await,
            before,
            "a refused answer must not disconnect the user's other call"
        );
        assert_eq!(
            get_voice_participant_session(call.id(), &user.id)
                .await
                .expect("record read"),
            None,
            "a refused answer records no session"
        );
        assert!(
            get_channel_node(call.id())
                .await
                .expect("node read")
                .is_none(),
            "a refused answer pins no node"
        );
        assert_eq!(
            ring_notes(call.id(), &user.id).await,
            (false, false),
            "a refused answer leaves no marker and no hint"
        );
        assert!(
            stub.seen().is_empty(),
            "a refused answer asks the SFU for nothing, a room least of all: {:?}",
            stub.seen()
        );

        let marker = ulid::Ulid::new().to_string();
        EventV1::ChannelAck {
            id: elsewhere.id().to_string(),
            user: user.id.clone(),
            message_id: marker.clone(),
        }
        .p(elsewhere.id().to_string())
        .await;
        harness
            .wait_for_event(elsewhere.id(), |event| {
                matches!(event, EventV1::ChannelAck { message_id, .. } if message_id == &marker)
            })
            .await;
        harness.assert_no_buffered_event(elsewhere.id(), |event| {
            matches!(event, EventV1::VoiceChannelLeave { .. })
        });

        // The same press without `answer` starts a call.
        let started = press_call(&harness, &session.token, call.id(), None, Some(true), None).await;
        assert_joined(&started);
        assert_eq!(
            stub.seen(),
            [CREATE_ROOM],
            "a started call opens its room, and asks the SFU nothing else"
        );
        let (recorded, listed, member, pointer) = voice_traces(&elsewhere_voice, &user.id).await;
        assert!(
            recorded.is_empty() && !listed && !member && !pointer,
            "a started call kicks the user's other call, left: recorded {:?}, vc {}, \
             vc_members {}, pointer {}",
            recorded,
            listed,
            member,
            pointer
        );
        harness
            .wait_for_event(elsewhere.id(), |event| {
                matches!(
                    event,
                    EventV1::VoiceChannelLeave { id, user: left }
                        if id == elsewhere.id() && left == &user.id
                )
            })
            .await;
        assert_eq!(
            get_voice_participant_session(call.id(), &user.id)
                .await
                .expect("record read"),
            Some(session.id.clone()),
            "a started call records its session"
        );
        assert_eq!(
            get_channel_node(call.id())
                .await
                .expect("node read")
                .as_deref(),
            Some(sfu_stub::NODE),
            "a started call pins its node"
        );
        assert_eq!(
            ring_notes(call.id(), &user.id).await,
            (false, true),
            "a started video call leaves its hint, and no answer marker"
        );

        forget_call(&call_voice, &[user.id.clone(), caller.id.clone()]).await;
        forget_call(&elsewhere_voice, &[user.id.clone()]).await;
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn an_accepted_answer_leaves_its_marker_for_the_voice_server() {
        crate::util::test::rt()
            .block_on(an_accepted_answer_leaves_its_marker_for_the_voice_server_case())
    }

    /// The caller is in the call, so the answer joins it: it gets its room
    /// and token, records its session, and leaves the answer marker for the
    /// answerer alone (the read the decline route makes sees it without
    /// taking it), with no video hint beside it. The marker is collected
    /// once. What the voice server then does with it is that daemon's to
    /// test. Controls: the marker's `if joins_somebody` turned `if false`
    /// (no marker); the hint's `if video_ring` turned `if joins_somebody` (a
    /// hint nobody asked for).
    async fn an_accepted_answer_leaves_its_marker_for_the_voice_server_case() {
        use revolt_database::voice::{get_voice_participant_session, has_call_answer_marker};

        let stub = SfuStub::start(|_| ()).await;
        let harness = TestHarness::new().await;
        let (_account, session, user) = harness.new_user().await;
        let (_account_c, _session_c, caller) = harness.new_user().await;
        let call = direct_message(&harness, &user, &caller).await;
        let call_voice = UserVoiceChannel::from_channel(&call);

        // The caller is in the call, ringing.
        create_voice_state(&call_voice, &caller.id, Timestamp::now_utc())
            .await
            .expect("voice state");

        let answered =
            press_call(&harness, &session.token, call.id(), Some(true), None, None).await;
        assert_joined(&answered);
        assert_eq!(stub.seen(), [CREATE_ROOM], "the answer gets its room");
        assert_eq!(
            get_voice_participant_session(call.id(), &user.id)
                .await
                .expect("record read"),
            Some(session.id.clone()),
            "the answer records its session"
        );
        assert!(
            has_call_answer_marker(call.id(), &user.id)
                .await
                .expect("marker read"),
            "an accepted answer leaves its marker"
        );
        assert!(
            !has_call_answer_marker(call.id(), &caller.id)
                .await
                .expect("marker read"),
            "the marker is the answerer's alone"
        );
        assert_eq!(
            ring_notes(call.id(), &user.id).await,
            (true, false),
            "the marker is there to be collected, with no video hint beside it"
        );
        assert_eq!(
            ring_notes(call.id(), &user.id).await,
            (false, false),
            "collected, it is gone"
        );

        forget_call(&call_voice, &[user.id.clone(), caller.id.clone()]).await;
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_plain_join_into_a_call_somebody_is_in_leaves_the_marker_as_an_answer_does() {
        crate::util::test::rt().block_on(
            a_plain_join_into_a_call_somebody_is_in_leaves_the_marker_as_an_answer_does_case(),
        )
    }

    /// An older app, or the plain "Join" button, never sends `answer`, yet
    /// joining a call the caller is in takes it all the same. So the join
    /// leaves the answer marker an answer leaves: until its report reaches
    /// the voice server, a decline from the same user's phone must see that
    /// the call is being taken, and not tell the caller "declined". The
    /// same goes for a join that says `answer: false`, and for one whose
    /// user also has a leftover entry of their own on the roster. The app's
    /// own rejoin leaves nothing. No video hint is left by any of them.
    /// Controls: the marker's `if joins_somebody` turned `if answering` (no
    /// marker for the plain join); `!` dropped from `joins_somebody` (the
    /// marker goes to the empty call instead); `fresh_join &&` dropped from
    /// `joins_somebody` (the rejoin leaves one).
    async fn a_plain_join_into_a_call_somebody_is_in_leaves_the_marker_as_an_answer_does_case() {
        use revolt_database::voice::has_call_answer_marker;

        let stub = SfuStub::start(|_| ()).await;
        let harness = TestHarness::new().await;
        let (_account, session, user) = harness.new_user().await;
        let (_account_c, _session_c, caller) = harness.new_user().await;
        let call = direct_message(&harness, &user, &caller).await;
        let call_voice = UserVoiceChannel::from_channel(&call);

        // The caller is in the call, ringing.
        create_voice_state(&call_voice, &caller.id, Timestamp::now_utc())
            .await
            .expect("voice state");

        for (answer, what) in [
            (None, "a join that sends no `answer`"),
            (Some(false), "a join that says it is no answer"),
        ] {
            let joined = press_call(&harness, &session.token, call.id(), answer, None, None).await;
            assert_joined(&joined);
            assert!(
                has_call_answer_marker(call.id(), &user.id)
                    .await
                    .expect("marker read"),
                "{} into a call somebody is in must leave the answer marker",
                what
            );
            assert_eq!(
                ring_notes(call.id(), &user.id).await,
                (true, false),
                "{} leaves the marker and no hint",
                what
            );
        }

        // The user's own leftover entry beside the caller: still somebody.
        create_voice_state(&call_voice, &user.id, Timestamp::now_utc())
            .await
            .expect("voice state");
        let joined = press_call(&harness, &session.token, call.id(), None, None, None).await;
        assert_joined(&joined);
        assert_eq!(
            ring_notes(call.id(), &user.id).await,
            (true, false),
            "the joiner's own entry does not hide the caller"
        );

        let rejoined =
            press_call(&harness, &session.token, call.id(), None, None, Some(true)).await;
        assert_joined(&rejoined);
        assert_eq!(
            ring_notes(call.id(), &user.id).await,
            (false, false),
            "the app's own rejoin leaves no marker"
        );
        assert!(
            stub.seen().iter().any(|path| path == CREATE_ROOM),
            "the joins got their rooms from the stub: {:?}",
            stub.seen()
        );

        forget_call(&call_voice, &[user.id.clone(), caller.id.clone()]).await;
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_later_plain_join_removes_the_notes_an_answer_left_behind() {
        crate::util::test::rt()
            .block_on(a_later_plain_join_removes_the_notes_an_answer_left_behind_case())
    }

    /// An accepted answer (to a video call) leaves its marker and hint. Its
    /// app then never reaches the media server, so nobody collects them, and
    /// the caller hangs up. When the same user calls back, a plain join into
    /// the now empty call, both leftovers are removed: collected as they
    /// were, the marker would silence the ring of this very call and the
    /// hint would show it as video. The app's own rejoin removes neither:
    /// the report of the connection it puts back may still be on its way,
    /// and must find the notes that connection left. Controls: the marker's
    /// `else if fresh_join` turned `else if false` (the marker survives the
    /// call back); `&& rejoin != Some(true)` dropped from `fresh_join` (the
    /// rejoin removes both).
    async fn a_later_plain_join_removes_the_notes_an_answer_left_behind_case() {
        use revolt_database::voice::{
            has_call_answer_marker, set_call_answer_marker, set_call_video_hint,
        };

        let _stub = SfuStub::start(|_| ()).await;
        let harness = TestHarness::new().await;
        let (_account, session, user) = harness.new_user().await;
        let (_account_c, _session_c, caller) = harness.new_user().await;
        let call = direct_message(&harness, &user, &caller).await;
        let call_voice = UserVoiceChannel::from_channel(&call);

        // The caller rings, and the answer is accepted.
        create_voice_state(&call_voice, &caller.id, Timestamp::now_utc())
            .await
            .expect("voice state");
        let answered = press_call(
            &harness,
            &session.token,
            call.id(),
            Some(true),
            Some(true),
            None,
        )
        .await;
        assert_joined(&answered);
        assert!(
            has_call_answer_marker(call.id(), &user.id)
                .await
                .expect("marker read"),
            "an accepted answer leaves its marker"
        );

        // Nobody collects the notes, and the caller hangs up.
        delete_channel_voice_state(&call_voice, &[caller.id.clone()])
            .await
            .expect("the caller leaves");

        // The user calls back.
        let called_back = press_call(&harness, &session.token, call.id(), None, None, None).await;
        assert_joined(&called_back);
        assert!(
            !has_call_answer_marker(call.id(), &user.id)
                .await
                .expect("marker read"),
            "a plain join must remove the marker an earlier answer left behind"
        );
        assert_eq!(
            ring_notes(call.id(), &user.id).await,
            (false, false),
            "a plain join must leave neither leftover for its own ring to collect"
        );

        // Both notes again, as an answer leaves them, and the app's rejoin.
        set_call_answer_marker(call.id(), &user.id)
            .await
            .expect("marker");
        set_call_video_hint(call.id(), &user.id)
            .await
            .expect("hint");
        let rejoined =
            press_call(&harness, &session.token, call.id(), None, None, Some(true)).await;
        assert_joined(&rejoined);
        assert_eq!(
            ring_notes(call.id(), &user.id).await,
            (true, true),
            "a rejoin must remove neither note"
        );

        forget_call(&call_voice, &[user.id.clone(), caller.id.clone()]).await;
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_call_can_still_be_started_and_only_a_video_call_leaves_a_hint() {
        crate::util::test::rt()
            .block_on(a_call_can_still_be_started_and_only_a_video_call_leaves_a_hint_case())
    }

    /// Nobody is in the call, and a join that is not an answer still starts
    /// it: a plain join, one that says `answer: false`, and the app's own
    /// rejoin even when it also says `answer: true`. Each gets its room and
    /// leaves no answer marker. The video hint is left by a join that says
    /// `video: true` and by no other. Controls: `answer == Some(true)`
    /// turned `answer != Some(false)` (the plain join is refused); `&& rejoin
    /// != Some(true)` dropped (the rejoin is refused); `video ==
    /// Some(true)` turned `video != Some(false)` (a plain join leaves a
    /// hint) or `false` (the video call leaves none).
    async fn a_call_can_still_be_started_and_only_a_video_call_leaves_a_hint_case() {
        let stub = SfuStub::start(|_| ()).await;
        let harness = TestHarness::new().await;
        let (_account, session, user) = harness.new_user().await;
        let (_account_c, _session_c, caller) = harness.new_user().await;
        let call = direct_message(&harness, &user, &caller).await;
        let call_voice = UserVoiceChannel::from_channel(&call);

        for (answer, rejoin, what) in [
            (None, None, "a plain join"),
            (Some(false), None, "a join that says it is no answer"),
            (Some(true), Some(true), "the app's own rejoin"),
        ] {
            let joined =
                press_call(&harness, &session.token, call.id(), answer, None, rejoin).await;
            assert_eq!(
                joined.0,
                Status::Ok,
                "{} into a call nobody is in must start it: {}",
                what,
                joined.1
            );
            assert_eq!(
                ring_notes(call.id(), &user.id).await,
                (false, false),
                "{} leaves no marker and no hint",
                what
            );
        }
        assert_eq!(
            stub.seen(),
            [CREATE_ROOM, CREATE_ROOM, CREATE_ROOM],
            "each of the three got its room"
        );

        for (video, hinted) in [(Some(true), true), (Some(false), false)] {
            let joined = press_call(&harness, &session.token, call.id(), None, video, None).await;
            assert_joined(&joined);
            assert_eq!(
                ring_notes(call.id(), &user.id).await,
                (false, hinted),
                "`video: {:?}` leaves a hint exactly when it is true",
                video
            );
        }

        forget_call(&call_voice, &[user.id.clone(), caller.id.clone()]).await;
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn with_call_signals_off_an_answer_is_the_join_it_always_was() {
        crate::util::test::rt()
            .block_on(with_call_signals_off_an_answer_is_the_join_it_always_was_case())
    }

    /// The kill switch: with `features.call_signals` off, `answer` and
    /// `video` are not read at all. An answer into a call nobody is in
    /// starts it, as every join did before the flag existed, and neither
    /// that join nor one into a call somebody is in leaves a marker or a
    /// hint. Control: `config.features.call_signals &&` dropped from
    /// `rings` (the first join is refused with `CallEnded`).
    async fn with_call_signals_off_an_answer_is_the_join_it_always_was_case() {
        let stub = SfuStub::start(|settings| settings.features.call_signals = false).await;
        let harness = TestHarness::new().await;
        let (_account, session, user) = harness.new_user().await;
        let (_account_c, _session_c, caller) = harness.new_user().await;
        let call = direct_message(&harness, &user, &caller).await;
        let call_voice = UserVoiceChannel::from_channel(&call);

        let joined = press_call(
            &harness,
            &session.token,
            call.id(),
            Some(true),
            Some(true),
            None,
        )
        .await;
        assert_joined(&joined);
        assert_eq!(stub.seen(), [CREATE_ROOM], "the join gets its room");
        assert_eq!(
            ring_notes(call.id(), &user.id).await,
            (false, false),
            "with the switch off a join leaves no marker and no hint"
        );

        create_voice_state(&call_voice, &caller.id, Timestamp::now_utc())
            .await
            .expect("voice state");
        let joined = press_call(
            &harness,
            &session.token,
            call.id(),
            Some(true),
            Some(true),
            None,
        )
        .await;
        assert_joined(&joined);
        assert_eq!(
            ring_notes(call.id(), &user.id).await,
            (false, false),
            "nor does an answer somebody is there for"
        );

        forget_call(&call_voice, &[user.id.clone(), caller.id.clone()]).await;
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_group_rings_as_a_direct_message_does_and_a_server_channel_never() {
        crate::util::test::rt()
            .block_on(a_group_rings_as_a_direct_message_does_and_a_server_channel_never_case())
    }

    /// A group is the other kind of call that rings: an answer nobody is
    /// there for is refused and leaves nothing, and one somebody is there
    /// for joins and leaves both notes it asked for. A voice channel of a
    /// server does not ring, so there the same two flags do nothing at all:
    /// an answer into an empty channel joins it, as anyone may sit in an
    /// empty voice channel, and no note is ever written for it, whoever is
    /// there. Controls: `| Channel::Group { .. }` dropped from `rings` (the
    /// group answer starts a call); the whole `matches!` dropped (the
    /// server channel answers `CallEnded`).
    async fn a_group_rings_as_a_direct_message_does_and_a_server_channel_never_case() {
        let stub = SfuStub::start(|_| ()).await;
        let harness = TestHarness::new().await;
        let (_account, session, user) = harness.new_user().await;
        // Somebody on a roster: an id of nobody, fresh so that no other run
        // shares its Redis keys.
        let somebody = ulid::Ulid::new().to_string();

        let group = Channel::create_group(
            &harness.db,
            v0::DataCreateGroup {
                name: "Ring".to_string(),
                ..Default::default()
            },
            user.id.clone(),
        )
        .await
        .expect("group");
        let group_voice = UserVoiceChannel::from_channel(&group);

        let refused = press_call(
            &harness,
            &session.token,
            group.id(),
            Some(true),
            Some(true),
            None,
        )
        .await;
        assert_call_ended(&refused);
        assert_eq!(
            ring_notes(group.id(), &user.id).await,
            (false, false),
            "a refused answer leaves no marker and no hint"
        );
        assert!(
            stub.seen().is_empty(),
            "a refused answer opens no room: {:?}",
            stub.seen()
        );

        create_voice_state(&group_voice, &somebody, Timestamp::now_utc())
            .await
            .expect("voice state");
        let answered = press_call(
            &harness,
            &session.token,
            group.id(),
            Some(true),
            Some(true),
            None,
        )
        .await;
        assert_joined(&answered);
        assert_eq!(
            ring_notes(group.id(), &user.id).await,
            (true, true),
            "an accepted answer leaves the notes it asked for"
        );

        let channel = voice_channel(&harness, &user, &[]).await;
        let channel_voice = UserVoiceChannel::from_channel(&channel);
        for occupied in [false, true] {
            if occupied {
                create_voice_state(&channel_voice, &somebody, Timestamp::now_utc())
                    .await
                    .expect("voice state");
            }
            let joined = press_call(
                &harness,
                &session.token,
                channel.id(),
                Some(true),
                Some(true),
                None,
            )
            .await;
            assert_joined(&joined);
            assert_eq!(
                ring_notes(channel.id(), &user.id).await,
                (false, false),
                "no note is ever written for a channel of a server (occupied: {})",
                occupied
            );
        }

        forget_call(&group_voice, &[user.id.clone(), somebody.clone()]).await;
        forget_call(&channel_voice, &[user.id.clone(), somebody]).await;
    }

    // ---- call encryption mode and guests ---------------------------------
    //
    // A mode is stored here through the model, which checks nothing, so
    // these run with `features.voice_e2ee_mode` off, as shipped: a stored
    // mode is obeyed whatever that switch says. The tests with a guest in
    // them turn `features.guests` on, once per process (nextest).

    use crate::util::guest_chat::test_support::{
        call as request, guest_room, protect_raw, refusal, GuestRoom,
    };
    use crate::util::test::{
        guests_on, new_guest_expiring, GUEST_TEST_ROOMY_CAP, OWNER_DEVICE_SEED,
    };
    use revolt_database::{
        Database, Session, VoiceE2eeMode, VoiceSeat, VOICE_MODE_APP_TOO_OLD,
        VOICE_MODE_DEVICE_REQUIRED,
    };
    use rocket::http::Method;
    use serde_json::{json, Value};

    /// Voice settings as stored: a mode and the channel's guest setting
    fn voice_settings(
        mode: Option<v0::VoiceE2eeMode>,
        allow_guests: Option<bool>,
    ) -> v0::VoiceInformation {
        v0::VoiceInformation {
            max_users: None,
            disabled: false,
            e2ee_mode: mode,
            allow_guests,
        }
    }

    /// An Open channel with "Guests can join" on
    fn open_to_guests() -> v0::VoiceInformation {
        voice_settings(Some(v0::VoiceE2eeMode::Open), Some(true))
    }

    /// A voice channel of the stored server `server_id`, its voice settings
    /// stored as given
    async fn voice_channel_in(
        harness: &TestHarness,
        server_id: &str,
        voice: v0::VoiceInformation,
        mature: bool,
    ) -> Channel {
        let mut server = harness.db.fetch_server(server_id).await.expect("server");
        Channel::create_server_channel(
            &harness.db,
            &mut server,
            v0::DataCreateServerChannel {
                channel_type: v0::LegacyServerChannelType::Text,
                name: "Voice".to_string(),
                description: None,
                nsfw: Some(mature),
                spoiler: None,
                voice: Some(voice),
                announcement: None,
                ..Default::default()
            },
            true,
        )
        .await
        .expect("voice channel")
    }

    /// POST join_call with exactly `body`, so a key that is left out is
    /// absent on the wire. The status and the JSON body.
    async fn join_with(
        harness: &TestHarness,
        session_token: &str,
        channel_id: &str,
        body: Value,
    ) -> (Status, Value) {
        request(
            harness,
            Method::Post,
            format!("/channels/{channel_id}/join_call"),
            session_token,
            Some(body),
        )
        .await
    }

    /// A join body with only the keys that are given
    fn join_body(device_id: Option<&str>, level: Option<u32>) -> Value {
        let mut body = serde_json::Map::new();
        if let Some(device_id) = device_id {
            body.insert("device_id".to_string(), json!(device_id));
        }
        if let Some(level) = level {
            body.insert("voice_mode_level".to_string(), json!(level));
        }
        Value::Object(body)
    }

    fn assert_refusal(
        answer: &(Status, Value),
        status: Status,
        kind: &str,
        error: &str,
        what: &str,
    ) {
        assert_eq!(answer.0, status, "{}: {}", what, answer.1);
        assert_eq!(
            refusal(&answer.1),
            (kind.to_string(), error.to_string()),
            "{}: {}",
            what,
            answer.1
        );
    }

    /// The join passed every refusal up to node resolution, which fails here
    /// for want of a node: nothing above it refused.
    fn assert_admitted(answer: &(Status, Value), what: &str) {
        assert_refusal(answer, Status::BadRequest, "UnknownNode", "", what);
    }

    /// A server with its owner and one more member: the server's id, the
    /// owner's session, and the member with their session
    async fn member_room(harness: &TestHarness) -> (String, Session, Session, User) {
        let (_, owner_session, owner) = harness.new_user().await;
        let (_, member_session, member) = harness.new_user().await;
        let (server, _) = harness.new_server(&owner).await;
        Member::create(&harness.db, &server, &member, None)
            .await
            .expect("member");
        (server.id, owner_session, member_session, member)
    }

    /// The small rules `call` asks, by value. Controls: `request_seat`
    /// answering `Bare` for a device; `>=` turned `>` in
    /// `app_too_old_for_mode` (level 2 is refused); `!=` turned `==` in
    /// `reply_mode` (Automatic is named, the others are not).
    #[test]
    fn the_seat_the_level_rule_and_the_reply_mode_by_value() {
        use super::{app_too_old_for_mode, reply_mode, request_seat};

        assert_eq!(request_seat(false), VoiceSeat::Bare);
        assert_eq!(request_seat(true), VoiceSeat::Device);

        // Only a channel that needs a device asks for a level at all
        for mode in [VoiceE2eeMode::Automatic, VoiceE2eeMode::Open] {
            for level in [None, Some(0), Some(1), Some(2), Some(u32::MAX)] {
                assert!(
                    !app_too_old_for_mode(mode, level),
                    "{mode:?} asked for a level ({level:?})"
                );
            }
        }
        for (level, too_old) in [
            (None, true),
            (Some(0), true),
            (Some(1), true),
            (Some(2), false),
            (Some(3), false),
            (Some(u32::MAX), false),
        ] {
            assert_eq!(
                app_too_old_for_mode(VoiceE2eeMode::EncryptedOnly, level),
                too_old,
                "Encrypted only, level {level:?}"
            );
        }

        assert_eq!(reply_mode(VoiceE2eeMode::Automatic), None);
        assert_eq!(
            reply_mode(VoiceE2eeMode::Open),
            Some(v0::VoiceE2eeMode::Open)
        );
        assert_eq!(
            reply_mode(VoiceE2eeMode::EncryptedOnly),
            Some(v0::VoiceE2eeMode::EncryptedOnly)
        );
    }

    /// What this change added to `call`, pinned on its text, because a
    /// route test cannot see an order: the guard that hands out the user and
    /// the session (bound under the names every other pin reads), the
    /// refusal of a guest that is on its way out before anything is read for
    /// it, and the mode gate with the level rule behind it, both after the
    /// voice shape and before the roster read, so before every token, room
    /// and record. The gate is asked once, about this user, this channel and
    /// the seat the request names. A guest never names who is told about a
    /// call, and the reply reads the mode off the channel. Each of these
    /// fails on the text from before the change. Controls: the gate moved
    /// below the roster read; `seat` replaced by `VoiceSeat::Device`; the
    /// level rule deleted; `&& !user.is_guest()` dropped.
    #[test]
    fn join_call_gates_the_mode_and_the_guest_before_the_roster() {
        use crate::util::test::statement_at;

        let body = join_call_body();
        let call = &body[..body
            .find("fnrejoin_conflict(")
            .expect("the fn after `call`")];

        assert!(
            call.contains("guard:GuestOrUserSession,")
                && !call.contains("user:User,")
                && !call.contains("session:Session,"),
            "the user and the session come from the one guard: {call}"
        );
        let unpacked_at = statement_at(
            call,
            "letGuestOrUserSession\u{7b}user,session\u{7d}=guard;",
        );

        let bot_at = statement_at(call, "returnErr(create_error!(IsBot));");
        const LEAVING: &str =
            "ifguest_is_leaving(&user)\u{7b}returnErr(create_error!(GuestNotAllowed));\u{7d}";
        assert_eq!(call.matches(LEAVING).count(), 1, "{call}");
        let leaving_at = call.find(LEAVING).expect("counted above");
        let device_at = call
            .find("assert_device_bound_session(")
            .expect("the device check");
        let fetched_at = call.find("target.as_channel(db)").expect("the channel read");
        assert!(
            unpacked_at < bot_at
                && bot_at < leaving_at
                && leaving_at < device_at
                && leaving_at < fetched_at,
            "a guest on its way out is refused before anything is read: {call}"
        );

        let shaped_at = statement_at(call, "returnErr(create_error!(NotAVoiceChannel));");
        let seat_at = statement_at(call, "letseat=request_seat(device_id.is_some());");
        const GATE: &str = "ifletErr(refusal)=voice_mode_gate(db,&user,&channel,seat).await?\
             \u{7b}returnErr(voice_mode_refusal_error(refusal));\u{7d}";
        assert_eq!(call.matches(GATE).count(), 1, "{call}");
        let gate_at = call.find(GATE).expect("counted above");
        let (asked, _) = only_call_args(call, "voice_mode_gate(");
        assert_eq!(
            asked,
            ["db", "&user", "&channel", "seat"],
            "the gate is asked once, about this user, this channel and this seat"
        );
        const LEVEL: &str = "ifapp_too_old_for_mode(channel.voice_mode(),voice_mode_level)\
             \u{7b}returnErr(create_error!(FailedValidation\u{7b}\
             error:VOICE_MODE_APP_TOO_OLD.to_string()\u{7d}));\u{7d}";
        assert_eq!(call.matches(LEVEL).count(), 1, "{call}");
        let level_at = call.find(LEVEL).expect("counted above");
        assert_eq!(
            call.matches("voice_mode_level").count(),
            2,
            "the level is bound once and read once: {call}"
        );
        let roster_at = statement_at(
            call,
            "letmembers=get_voice_channel_members(&user_voice_channel).await?;",
        );
        assert!(
            shaped_at < seat_at && seat_at < gate_at && gate_at < level_at && level_at < roster_at,
            "the voice shape, the seat, the gate, the level rule, then the roster: {call}"
        );
        for later in [
            "assert_call_caps_admit(",
            "get_channel_node(",
            "drop_voice_participant_session(",
            "raise_if_in_voice(",
            ".create_token(",
            ".create_room(",
            "set_channel_node(",
            "set_voice_participant_session(",
        ] {
            let at = call
                .find(later)
                .unwrap_or_else(|| panic!("`{}` left join_call", later));
            assert!(level_at < at, "`{}` runs before the mode gate", later);
        }

        assert_eq!(
            call.matches(
                "ifroom.num_participants==0&&!recipients.is_empty()&&!user.is_guest()\u{7b}"
            )
            .count(),
            1,
            "a guest names nobody to be told about a call: {call}"
        );
        assert!(
            call.contains(
                "Ok(Json(v0::CreateVoiceUserResponse\u{7b}token,url:node_host.clone(),\
                 e2ee_mode:reply_mode(channel.voice_mode()),\u{7d}))"
            ),
            "the reply names the mode of the channel that was joined: {call}"
        );
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_join_that_names_no_level_gets_in_where_no_mode_or_open_is_stored() {
        crate::util::test::rt()
            .block_on(a_join_that_names_no_level_gets_in_where_no_mode_or_open_is_stored_case())
    }

    /// Shipped apps send no `voice_mode_level`. On a channel with no stored
    /// mode, with Automatic stored, and on an Open channel (guests on or
    /// off) such a join is admitted exactly as before, bare or with its
    /// device, by a member and by the owner; a level, when one is sent,
    /// changes nothing there. Controls: `mode.requires_device() &&` dropped
    /// from `app_too_old_for_mode` (every level-less join is refused); the
    /// gate refusing a device seat in an Open channel.
    async fn a_join_that_names_no_level_gets_in_where_no_mode_or_open_is_stored_case() {
        let harness = TestHarness::new().await;
        let (server_id, owner_session, member_session, member) = member_room(&harness).await;
        let device = harness
            .new_e2ee_device(&member, &member_session.id, OWNER_DEVICE_SEED)
            .await;

        for (voice, stored) in [
            (voice_settings(None, None), "no mode"),
            (
                voice_settings(Some(v0::VoiceE2eeMode::Automatic), None),
                "Automatic",
            ),
            (voice_settings(Some(v0::VoiceE2eeMode::Open), None), "Open"),
            (open_to_guests(), "Open with guests"),
        ] {
            let channel = voice_channel_in(&harness, &server_id, voice, false).await;

            for (body, sent) in [
                (json!({}), "an empty body"),
                (json!({ "force_disconnect": true }), "force_disconnect only"),
                (join_body(Some(device.device_id.as_str()), None), "a device, no level"),
                (join_body(None, Some(1)), "level 1, bare"),
                (join_body(Some(device.device_id.as_str()), Some(2)), "a device, level 2"),
            ] {
                let answer = join_with(&harness, &member_session.token, channel.id(), body).await;
                assert_admitted(&answer, &format!("{stored} stored, member, {sent}"));
            }

            let answer = join_with(&harness, &owner_session.token, channel.id(), json!({})).await;
            assert_admitted(&answer, &format!("{stored} stored, owner, an empty body"));
        }
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn an_encrypted_only_channel_takes_a_device_from_a_new_app_only() {
        crate::util::test::rt()
            .block_on(an_encrypted_only_channel_takes_a_device_from_a_new_app_only_case())
    }

    /// Encrypted only, every row of device x level. Without a device the
    /// join is refused for the device whatever level it names; with one it
    /// is refused as too old unless it names level 2 or more. The owner is
    /// bound like anyone. Both refusals are `FailedValidation`, told apart
    /// by their text. Controls: the gate call deleted (a bare join is
    /// admitted or told "newer app"); the level rule deleted (a device with
    /// no level is admitted).
    async fn an_encrypted_only_channel_takes_a_device_from_a_new_app_only_case() {
        let harness = TestHarness::new().await;
        let (server_id, owner_session, member_session, member) = member_room(&harness).await;
        let device = harness
            .new_e2ee_device(&member, &member_session.id, OWNER_DEVICE_SEED)
            .await;
        let channel = voice_channel_in(
            &harness,
            &server_id,
            voice_settings(Some(v0::VoiceE2eeMode::EncryptedOnly), None),
            false,
        )
        .await;

        for (with_device, level, refused) in [
            (false, None, Some(VOICE_MODE_DEVICE_REQUIRED)),
            (false, Some(1), Some(VOICE_MODE_DEVICE_REQUIRED)),
            (false, Some(2), Some(VOICE_MODE_DEVICE_REQUIRED)),
            (true, None, Some(VOICE_MODE_APP_TOO_OLD)),
            (true, Some(0), Some(VOICE_MODE_APP_TOO_OLD)),
            (true, Some(1), Some(VOICE_MODE_APP_TOO_OLD)),
            (true, Some(2), None),
            (true, Some(3), None),
        ] {
            let what = format!("device {with_device}, level {level:?}");
            let body = join_body(with_device.then_some(device.device_id.as_str()), level);
            let answer = join_with(&harness, &member_session.token, channel.id(), body).await;
            match refused {
                Some(error) => assert_refusal(
                    &answer,
                    Status::BadRequest,
                    "FailedValidation",
                    error,
                    &what,
                ),
                None => assert_admitted(&answer, &what),
            }
        }

        // An explicit null is no level, as a missing key is
        let answer = join_with(
            &harness,
            &member_session.token,
            channel.id(),
            json!({ "device_id": device.device_id.clone(), "voice_mode_level": null }),
        )
        .await;
        assert_refusal(
            &answer,
            Status::BadRequest,
            "FailedValidation",
            VOICE_MODE_APP_TOO_OLD,
            "a device, level null",
        );

        let answer = join_with(
            &harness,
            &owner_session.token,
            channel.id(),
            join_body(None, Some(2)),
        )
        .await;
        assert_refusal(
            &answer,
            Status::BadRequest,
            "FailedValidation",
            VOICE_MODE_DEVICE_REQUIRED,
            "the owner, bare",
        );
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_stored_mode_is_obeyed_while_the_mode_switch_is_off() {
        crate::util::test::rt()
            .block_on(a_stored_mode_is_obeyed_while_the_mode_switch_is_off_case())
    }

    /// The kill switch stops new settings only. With
    /// `features.voice_e2ee_mode` off, a channel that already stores
    /// Encrypted only still refuses a join with no device and a join with no
    /// level. Control: the gate or the level rule made to read the switch.
    async fn a_stored_mode_is_obeyed_while_the_mode_switch_is_off_case() {
        let harness = TestHarness::new().await;
        assert!(
            !revolt_config::config()
                .await
                .features
                .voice_e2ee_mode
                .enabled,
            "the fixture: the mode switch is off"
        );
        let (server_id, _owner_session, member_session, member) = member_room(&harness).await;
        let device = harness
            .new_e2ee_device(&member, &member_session.id, OWNER_DEVICE_SEED)
            .await;
        let channel = voice_channel_in(
            &harness,
            &server_id,
            voice_settings(Some(v0::VoiceE2eeMode::EncryptedOnly), None),
            false,
        )
        .await;

        let answer = join_with(&harness, &member_session.token, channel.id(), json!({})).await;
        assert_refusal(
            &answer,
            Status::BadRequest,
            "FailedValidation",
            VOICE_MODE_DEVICE_REQUIRED,
            "no device, no level",
        );

        let answer = join_with(
            &harness,
            &member_session.token,
            channel.id(),
            join_body(Some(device.device_id.as_str()), None),
        )
        .await;
        assert_refusal(
            &answer,
            Status::BadRequest,
            "FailedValidation",
            VOICE_MODE_APP_TOO_OLD,
            "a device, no level",
        );
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn the_reply_names_the_mode_only_where_one_is_stored() {
        crate::util::test::rt()
            .block_on(the_reply_names_the_mode_only_where_one_is_stored_case())
    }

    /// Joins that get their room from the stub. With no mode stored the
    /// reply is what it always was, a token and a url and no other key; an
    /// Open channel and an Encrypted-only one name their mode. Controls:
    /// `reply_mode` answering `Some` for Automatic (a third key appears);
    /// `e2ee_mode: None` in the reply.
    async fn the_reply_names_the_mode_only_where_one_is_stored_case() {
        let stub = SfuStub::start(|_| ()).await;
        let harness = TestHarness::new().await;
        let (server_id, _owner_session, member_session, member) = member_room(&harness).await;
        let device = harness
            .new_e2ee_device(&member, &member_session.id, OWNER_DEVICE_SEED)
            .await;
        let press = |device_id: Option<&str>, level: Option<u32>| {
            let mut body = join_body(device_id, level);
            body["node"] = json!(sfu_stub::NODE);
            body["force_disconnect"] = json!(true);
            body
        };

        let plain = voice_channel_in(&harness, &server_id, voice_settings(None, None), false).await;
        let answer = join_with(
            &harness,
            &member_session.token,
            plain.id(),
            press(None, None),
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        let mut keys: Vec<&str> = answer
            .1
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["token", "url"], "no mode stored, no new key");

        let open = voice_channel_in(
            &harness,
            &server_id,
            voice_settings(Some(v0::VoiceE2eeMode::Open), None),
            false,
        )
        .await;
        let answer = join_with(
            &harness,
            &member_session.token,
            open.id(),
            press(None, None),
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert_eq!(answer.1["e2ee_mode"], "Open", "{}", answer.1);

        let encrypted = voice_channel_in(
            &harness,
            &server_id,
            voice_settings(Some(v0::VoiceE2eeMode::EncryptedOnly), None),
            false,
        )
        .await;
        let answer = join_with(
            &harness,
            &member_session.token,
            encrypted.id(),
            press(Some(device.device_id.as_str()), Some(2)),
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert_eq!(answer.1["e2ee_mode"], "EncryptedOnly", "{}", answer.1);
        assert!(
            stub.seen().iter().any(|path| path == CREATE_ROOM),
            "the joins got their rooms from the stub: {:?}",
            stub.seen()
        );

        for channel in [&plain, &open, &encrypted] {
            forget_call(
                &UserVoiceChannel::from_channel(channel),
                &[member.id.clone()],
            )
            .await;
        }
    }

    // ---- a mode this build does not know ----------------------------------

    /// Rewrite the stored `channel` so its mode is a string this build does
    /// not know, and return the channel as this build reads that document.
    /// The document is read from JSON first, which is the read that must not
    /// fail. On the reference driver the channel as read replaces the stored
    /// one (it holds values, not documents). On MongoDB the raw string is
    /// written into the stored document, so the row really carries
    /// "SomethingNew", which is checked.
    async fn store_a_mode_from_a_newer_build(harness: &TestHarness, channel: &Channel) -> Channel {
        let mut document = serde_json::to_value(channel).expect("the channel as JSON");
        document["voice"]["e2ee_mode"] = json!("SomethingNew");
        let read: Channel = serde_json::from_value(document)
            .expect("a channel with a mode this build does not know still reads");
        assert_eq!(read.voice_mode(), VoiceE2eeMode::Unknown);

        match &harness.db {
            Database::Reference(reference) => {
                reference
                    .channels
                    .lock()
                    .await
                    .insert(channel.id().to_string(), read.clone());
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};

                let result = mongo
                    .col::<Document>("channels")
                    .update_one(
                        doc! { "_id": channel.id() },
                        doc! { "$set": { "voice.e2ee_mode": "SomethingNew" } },
                    )
                    .await
                    .expect("raw mode");
                assert_eq!(result.matched_count, 1);

                let raw = mongo
                    .col::<Document>("channels")
                    .find_one(doc! { "_id": channel.id() })
                    .await
                    .expect("raw read")
                    .expect("the stored channel");
                assert_eq!(
                    raw.get_document("voice")
                        .expect("voice")
                        .get_str("e2ee_mode")
                        .expect("mode"),
                    "SomethingNew",
                    "the stored document carries the raw string"
                );
            }
        }

        read
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_channel_with_a_mode_this_build_does_not_know_reads_and_refuses_every_join() {
        crate::util::test::rt().block_on(
            a_channel_with_a_mode_this_build_does_not_know_reads_and_refuses_every_join_case(),
        )
    }

    /// A channel whose stored mode is a string from a newer build. It still
    /// loads, alone and with the rest of its server's channels, and the
    /// fetch route still answers it. Every join is refused with
    /// `InvalidOperation`: a member with a registered device and level 2, a
    /// bare join, and the owner. A sibling channel with no mode is joined as
    /// before, so the refusal is the mode's. Controls: the gate call
    /// deleted; the unknown mode treated as Encrypted only (the device join
    /// is admitted).
    async fn a_channel_with_a_mode_this_build_does_not_know_reads_and_refuses_every_join_case() {
        let harness = TestHarness::new().await;
        let (server_id, owner_session, member_session, member) = member_room(&harness).await;
        let device = harness
            .new_e2ee_device(&member, &member_session.id, OWNER_DEVICE_SEED)
            .await;
        let sibling =
            voice_channel_in(&harness, &server_id, voice_settings(None, None), false).await;
        let channel = voice_channel_in(
            &harness,
            &server_id,
            voice_settings(Some(v0::VoiceE2eeMode::EncryptedOnly), None),
            false,
        )
        .await;
        store_a_mode_from_a_newer_build(&harness, &channel).await;

        // (1) the channel still loads, by itself and with its server
        let fetched = harness
            .db
            .fetch_channel(channel.id())
            .await
            .expect("the channel still reads");
        assert_eq!(fetched.voice_mode(), VoiceE2eeMode::Unknown);
        assert!(fetched.voice().is_some(), "it is still a voice channel");
        let server = harness.db.fetch_server(&server_id).await.expect("server");
        assert!(
            server.channels.iter().any(|id| id == channel.id()),
            "the fixture: the server lists the channel"
        );
        let loaded = harness
            .db
            .fetch_channels(&server.channels)
            .await
            .expect("the server's channels still load");
        assert!(
            loaded.iter().any(|loaded| loaded.id() == channel.id())
                && loaded.iter().any(|loaded| loaded.id() == sibling.id()),
            "the load returns the channel and its sibling"
        );
        let (status, body) = request(
            &harness,
            Method::Get,
            format!("/channels/{}", channel.id()),
            &member_session.token,
            None,
        )
        .await;
        assert_eq!(status, Status::Ok, "{}", body);
        assert_eq!(body["_id"], channel.id(), "{}", body);

        // (2) a device and a new app are refused
        let answer = join_with(
            &harness,
            &member_session.token,
            channel.id(),
            join_body(Some(device.device_id.as_str()), Some(2)),
        )
        .await;
        assert_refusal(
            &answer,
            Status::BadRequest,
            "InvalidOperation",
            "",
            "a device, level 2",
        );

        // (3) and so is a bare join, the owner's included
        for (token, who) in [
            (&member_session.token, "a member"),
            (&owner_session.token, "the owner"),
        ] {
            for body in [json!({}), join_body(None, Some(2))] {
                let answer = join_with(&harness, token, channel.id(), body).await;
                assert_refusal(
                    &answer,
                    Status::BadRequest,
                    "InvalidOperation",
                    "",
                    &format!("{who}, bare"),
                );
            }
        }

        let answer = join_with(&harness, &member_session.token, sibling.id(), json!({})).await;
        assert_admitted(&answer, "the sibling with no mode");
    }

    // ---- guests ------------------------------------------------------------

    /// Guest access on, and a server with an owner, a member and a live
    /// guest. One config overwrite, so one of these per process.
    async fn guest_voice_room() -> (TestHarness, GuestRoom) {
        guests_on().await;
        let harness = TestHarness::new().await;
        let room = guest_room(&harness).await;
        (harness, room)
    }

    /// The guest of `room` joins a channel of its server that takes guests:
    /// the control every refusal below starts from.
    async fn assert_guest_gets_into_a_guest_channel(harness: &TestHarness, room: &GuestRoom) {
        let good = voice_channel_in(harness, &room.server.id, open_to_guests(), false).await;
        let answer = join_with(harness, &room.guest_token, good.id(), json!({})).await;
        assert_admitted(&answer, "the control: a guest channel");
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_guest_joins_an_open_channel_that_takes_guests_and_gets_its_room() {
        crate::util::test::rt()
            .block_on(a_guest_joins_an_open_channel_that_takes_guests_and_gets_its_room_case())
    }

    /// The whole way in, through the real guard, with guest access on: a
    /// live guest's own session token joins an Open channel with "Guests can
    /// join" on, gets its room from the stub and a token, is told the mode,
    /// and is recorded on a bare seat. The people it named to be told about
    /// the call are not stored. Controls: the route taking `User` and
    /// `Session` again (403 `GuestNotAllowed`); `&& !user.is_guest()`
    /// dropped (the names are stored).
    async fn a_guest_joins_an_open_channel_that_takes_guests_and_gets_its_room_case() {
        use revolt_database::voice::{
            get_call_notification_recipients, get_voice_participant_session_seat, SeatKind,
        };

        let stub = SfuStub::start(|settings| {
            let guests = &mut settings.features.guests;
            guests.enabled = true;
            guests.require_captcha = false;
            guests.per_ip_hour = GUEST_TEST_ROOMY_CAP;
            guests.site_hour = GUEST_TEST_ROOMY_CAP;
            guests.site_day = GUEST_TEST_ROOMY_CAP;
            guests.per_server_alive = GUEST_TEST_ROOMY_CAP;
        })
        .await;
        let harness = TestHarness::new().await;
        let room = guest_room(&harness).await;
        assert!(room.guest.is_guest(), "the fixture: a guest");
        let channel = voice_channel_in(&harness, &room.server.id, open_to_guests(), false).await;

        let answer = join_with(
            &harness,
            &room.guest_token,
            channel.id(),
            json!({
                "node": sfu_stub::NODE,
                "force_disconnect": true,
                "recipients": [room.member.id.clone()],
            }),
        )
        .await;
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        assert!(answer.1["token"].is_string(), "{}", answer.1);
        assert_eq!(answer.1["e2ee_mode"], "Open", "{}", answer.1);
        assert_eq!(stub.seen(), [CREATE_ROOM], "the guest gets its room");

        let seat = get_voice_participant_session_seat(channel.id(), &room.guest.id)
            .await
            .expect("record read")
            .expect("the join records its session");
        assert_eq!(seat.1, SeatKind::Bare, "a guest sits on a bare seat");
        assert_eq!(
            get_call_notification_recipients(channel.id(), &room.guest.id)
                .await
                .expect("recipients read"),
            None,
            "a guest names nobody to be told about a call"
        );

        forget_call(
            &UserVoiceChannel::from_channel(&channel),
            &[room.guest.id.clone()],
        )
        .await;
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_member_is_not_touched_by_the_guest_settings() {
        crate::util::test::rt().block_on(a_member_is_not_touched_by_the_guest_settings_case())
    }

    /// In a server with a guest in it, a member and the owner join an Open
    /// channel whether "Guests can join" is on or off, a channel with no
    /// mode, and all of them again once the server stops taking guests.
    /// Control: the guest rule applied to everybody (`is_guest` forced
    /// true in the gate).
    async fn a_member_is_not_touched_by_the_guest_settings_case() {
        use revolt_database::PartialServer;

        let (harness, room) = guest_voice_room().await;
        let mut channels = Vec::new();
        for voice in [
            voice_settings(None, None),
            voice_settings(Some(v0::VoiceE2eeMode::Open), None),
            open_to_guests(),
        ] {
            channels.push(voice_channel_in(&harness, &room.server.id, voice, false).await);
        }

        for server_takes_guests in [true, false] {
            if !server_takes_guests {
                harness
                    .db
                    .update_server(
                        &room.server.id,
                        &PartialServer {
                            allow_guests: Some(false),
                            ..Default::default()
                        },
                        vec![],
                    )
                    .await
                    .expect("guests off");
            }
            for channel in &channels {
                for (token, who) in [(&room.member_token, "member"), (&room.owner_token, "owner")] {
                    let answer = join_with(&harness, token, channel.id(), json!({})).await;
                    assert_admitted(
                        &answer,
                        &format!("{who}, server takes guests: {server_takes_guests}"),
                    );
                }
            }
        }
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_guest_is_refused_an_encrypted_only_channel() {
        crate::util::test::rt().block_on(a_guest_is_refused_an_encrypted_only_channel_case())
    }

    /// Fails if a guest gets into an Encrypted-only channel, or is refused
    /// with anything but `GuestCallEncrypted`.
    async fn a_guest_is_refused_an_encrypted_only_channel_case() {
        let (harness, room) = guest_voice_room().await;
        assert_guest_gets_into_a_guest_channel(&harness, &room).await;

        let channel = voice_channel_in(
            &harness,
            &room.server.id,
            voice_settings(Some(v0::VoiceE2eeMode::EncryptedOnly), None),
            false,
        )
        .await;
        for body in [json!({}), join_body(None, Some(2))] {
            let answer = join_with(&harness, &room.guest_token, channel.id(), body).await;
            assert_refusal(
                &answer,
                Status::Forbidden,
                "GuestCallEncrypted",
                "",
                "Encrypted only",
            );
        }
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_guest_is_refused_a_channel_with_no_mode() {
        crate::util::test::rt().block_on(a_guest_is_refused_a_channel_with_no_mode_case())
    }

    /// Automatic, stored or not: calls there may be encrypted, so a guest
    /// is refused with `GuestCallEncrypted`. This is every voice channel
    /// that exists today. Control: the gate call deleted (the guest holds
    /// Connect in the calculation and gets in).
    async fn a_guest_is_refused_a_channel_with_no_mode_case() {
        let (harness, room) = guest_voice_room().await;
        assert_guest_gets_into_a_guest_channel(&harness, &room).await;

        for voice in [
            voice_settings(None, None),
            voice_settings(Some(v0::VoiceE2eeMode::Automatic), None),
            // The guest setting alone, with no Open beside it, opens nothing
            voice_settings(None, Some(true)),
        ] {
            let channel = voice_channel_in(&harness, &room.server.id, voice, false).await;
            let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
            assert_refusal(
                &answer,
                Status::Forbidden,
                "GuestCallEncrypted",
                "",
                "Automatic",
            );
        }
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_guest_is_refused_an_open_channel_without_the_guest_setting() {
        crate::util::test::rt()
            .block_on(a_guest_is_refused_an_open_channel_without_the_guest_setting_case())
    }

    /// Open, with "Guests can join" unset and with it stored as false:
    /// `GuestNotAllowed`.
    async fn a_guest_is_refused_an_open_channel_without_the_guest_setting_case() {
        let (harness, room) = guest_voice_room().await;
        assert_guest_gets_into_a_guest_channel(&harness, &room).await;

        for allow_guests in [None, Some(false)] {
            let channel = voice_channel_in(
                &harness,
                &room.server.id,
                voice_settings(Some(v0::VoiceE2eeMode::Open), allow_guests),
                false,
            )
            .await;
            let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
            assert_refusal(
                &answer,
                Status::Forbidden,
                "GuestNotAllowed",
                "",
                &format!("Open, guests {allow_guests:?}"),
            );
        }
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_guest_is_refused_once_an_open_call_group_exists() {
        crate::util::test::rt().block_on(a_guest_is_refused_once_an_open_call_group_exists_case())
    }

    /// An Open channel that takes guests but has an open call group (left
    /// by a create that raced the mode change): the call may be encrypted,
    /// so the guest is refused with `GuestCallEncrypted`.
    async fn a_guest_is_refused_once_an_open_call_group_exists_case() {
        let (harness, room) = guest_voice_room().await;
        let channel = voice_channel_in(&harness, &room.server.id, open_to_guests(), false).await;
        let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
        assert_admitted(&answer, "the control: no call group yet");

        let creator = MlsMemberDevice {
            user_id: room.member.id.clone(),
            device_id: "cc".repeat(16),
        };
        let outcome = harness
            .db
            .create_mls_group(
                &MlsGroup {
                    id: "33".repeat(32),
                    channel_id: channel.id().to_string(),
                    open: true,
                    created_by: creator.clone(),
                    created_at: Timestamp::now_utc(),
                    current_epoch: 1,
                    members: vec![creator],
                    closed_at: None,
                    superseded_by: None,
                    kind: revolt_database::MlsGroupKind::Call,
                    generation: None,
                    seat_list_ad_sha256: None,
                    pending_removals: vec![],
                    member_added: vec![],
                    pending_device_removals: vec![],
                    signer_lost: None,
                    rejoin_readd: vec![],
                    history_visible_at_create: None,
                },
                None,
            )
            .await
            .expect("group seed");
        assert!(matches!(outcome, MlsGroupCreateOutcome::Created));

        let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
        assert_refusal(
            &answer,
            Status::Forbidden,
            "GuestCallEncrypted",
            "",
            "an open call group",
        );
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_guest_that_names_a_device_is_refused() {
        crate::util::test::rt().block_on(a_guest_that_names_a_device_is_refused_case())
    }

    /// A guest has no encryption device. One it names is not registered, so
    /// the device check answers first, in a channel it could otherwise join.
    async fn a_guest_that_names_a_device_is_refused_case() {
        let (harness, room) = guest_voice_room().await;
        let channel = voice_channel_in(&harness, &room.server.id, open_to_guests(), false).await;
        let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
        assert_admitted(&answer, "the control: no device named");

        let named = "ab".repeat(16);
        let answer = join_with(
            &harness,
            &room.guest_token,
            channel.id(),
            join_body(Some(named.as_str()), None),
        )
        .await;
        assert_refusal(
            &answer,
            Status::BadRequest,
            "FailedValidation",
            "joining device is not registered",
            "a guest naming a device",
        );
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_guest_is_refused_a_direct_message_call() {
        crate::util::test::rt().block_on(a_guest_is_refused_a_direct_message_call_case())
    }

    /// No guest is ever made a recipient of a direct message, so one is
    /// stored by hand. The guest holds nothing there: the permission check
    /// refuses it, before the voice shape is read.
    async fn a_guest_is_refused_a_direct_message_call_case() {
        let (harness, room) = guest_voice_room().await;
        assert_guest_gets_into_a_guest_channel(&harness, &room).await;

        let id = ulid::Ulid::new().to_string();
        let direct: Channel = serde_json::from_value(json!({
            "channel_type": "DirectMessage",
            "_id": id.clone(),
            "active": true,
            "recipients": [room.guest.id.clone(), room.member.id.clone()],
        }))
        .expect("a direct message");
        harness
            .db
            .insert_channel(&direct)
            .await
            .expect("stored by hand");

        let answer = join_with(&harness, &room.guest_token, &id, json!({})).await;
        assert_refusal(
            &answer,
            Status::Forbidden,
            "MissingPermission",
            "",
            "a direct message",
        );
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_guest_is_refused_a_group_call() {
        crate::util::test::rt().block_on(a_guest_is_refused_a_group_call_case())
    }

    /// As for a direct message: a group with the guest in it, stored by
    /// hand because nothing adds a guest to one.
    async fn a_guest_is_refused_a_group_call_case() {
        let (harness, room) = guest_voice_room().await;
        assert_guest_gets_into_a_guest_channel(&harness, &room).await;

        let id = ulid::Ulid::new().to_string();
        let group: Channel = serde_json::from_value(json!({
            "channel_type": "Group",
            "_id": id.clone(),
            "name": "Group",
            "owner": room.member.id.clone(),
            "recipients": [room.member.id.clone(), room.guest.id.clone()],
        }))
        .expect("a group");
        harness
            .db
            .insert_channel(&group)
            .await
            .expect("stored by hand");

        let answer = join_with(&harness, &room.guest_token, &id, json!({})).await;
        assert_refusal(
            &answer,
            Status::Forbidden,
            "MissingPermission",
            "",
            "a group",
        );
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_guest_is_refused_in_a_server_that_stopped_taking_guests() {
        crate::util::test::rt()
            .block_on(a_guest_is_refused_in_a_server_that_stopped_taking_guests_case())
    }

    /// The server's own switch turned off in its row (the edit route also
    /// removes the guests; this is the guest that is still there). The
    /// guest holds nothing in the server, so the permission check refuses a
    /// channel it could join a moment before.
    async fn a_guest_is_refused_in_a_server_that_stopped_taking_guests_case() {
        use revolt_database::PartialServer;

        let (harness, room) = guest_voice_room().await;
        let channel = voice_channel_in(&harness, &room.server.id, open_to_guests(), false).await;
        let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
        assert_admitted(&answer, "the control: the server takes guests");

        harness
            .db
            .update_server(
                &room.server.id,
                &PartialServer {
                    allow_guests: Some(false),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("guests off");

        let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
        assert_refusal(
            &answer,
            Status::Forbidden,
            "MissingPermission",
            "",
            "a server that takes no guests",
        );
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_guest_is_refused_a_mature_channel() {
        crate::util::test::rt().block_on(a_guest_is_refused_a_mature_channel_case())
    }

    /// A mature channel that is otherwise set up for guests. A guest holds
    /// nothing in a mature channel, so the permission check refuses.
    async fn a_guest_is_refused_a_mature_channel_case() {
        let (harness, room) = guest_voice_room().await;
        assert_guest_gets_into_a_guest_channel(&harness, &room).await;

        let channel = voice_channel_in(&harness, &room.server.id, open_to_guests(), true).await;
        let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
        assert_refusal(
            &answer,
            Status::Forbidden,
            "MissingPermission",
            "",
            "a mature channel",
        );
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_guest_is_refused_a_protected_channel() {
        crate::util::test::rt().block_on(a_guest_is_refused_a_protected_channel_case())
    }

    /// A channel set up for guests and then marked protected by hand (no
    /// route leaves a protected channel with voice). The guest could join
    /// it before the mark and holds nothing in it after.
    async fn a_guest_is_refused_a_protected_channel_case() {
        let (harness, room) = guest_voice_room().await;
        let channel = voice_channel_in(&harness, &room.server.id, open_to_guests(), false).await;
        let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
        assert_admitted(&answer, "the control: not protected yet");

        protect_raw(&harness.db, channel.id()).await;

        let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
        assert_refusal(
            &answer,
            Status::Forbidden,
            "MissingPermission",
            "",
            "a protected channel",
        );
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn the_gate_refuses_a_guest_in_the_welcome_server_and_with_guest_access_off() {
        crate::util::test::rt().block_on(
            the_gate_refuses_a_guest_in_the_welcome_server_and_with_guest_access_off_case(),
        )
    }

    /// No fixture can put a guest in the Welcome server (every way in
    /// refuses), and with guest access off the guard answers before the
    /// route. So the gate the route calls is asked directly, about a guest
    /// and a channel the route admits: with the guest's own server named as
    /// the Welcome server, and with guest access off, it refuses, and the
    /// refusal is the `GuestNotAllowed` the route would answer. With
    /// neither it admits, so the two refusals are those rules'.
    async fn the_gate_refuses_a_guest_in_the_welcome_server_and_with_guest_access_off_case() {
        use revolt_database::{
            voice::{voice_mode_gate_with, voice_mode_refusal_error},
            VoiceModeRefusal,
        };
        use revolt_result::ErrorType;

        let (harness, room) = guest_voice_room().await;
        let channel = voice_channel_in(&harness, &room.server.id, open_to_guests(), false).await;
        let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
        assert_admitted(&answer, "the control: the route admits this guest here");

        let guest = harness
            .db
            .fetch_user(&room.guest.id)
            .await
            .expect("the guest");

        assert_eq!(
            voice_mode_gate_with(&harness.db, &guest, &channel, VoiceSeat::Bare, true, None)
                .await
                .expect("gate read"),
            Ok(()),
            "the control: no Welcome server, guest access on"
        );

        for (guests_enabled, welcome, what) in [
            (true, Some(room.server.id.as_str()), "the Welcome server"),
            (false, None, "guest access off"),
        ] {
            let refused = voice_mode_gate_with(
                &harness.db,
                &guest,
                &channel,
                VoiceSeat::Bare,
                guests_enabled,
                welcome,
            )
            .await
            .expect("gate read")
            .expect_err(what);
            assert_eq!(refused, VoiceModeRefusal::GuestsOffHere, "{}", what);
            assert!(
                matches!(
                    voice_mode_refusal_error(refused).error_type,
                    ErrorType::GuestNotAllowed
                ),
                "{}",
                what
            );
        }
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_guest_session_is_refused_while_guest_access_is_off() {
        crate::util::test::rt()
            .block_on(a_guest_session_is_refused_while_guest_access_is_off_case())
    }

    /// The shipped config: guest access off. A guest stored by hand (nothing
    /// makes one then) is refused by the guard with `GuestsDisabled`,
    /// whatever the channel is set to.
    async fn a_guest_session_is_refused_while_guest_access_is_off_case() {
        use revolt_database::{Account, GuestInfo, PartialUser};

        let harness = TestHarness::new().await;
        assert!(
            !revolt_config::config().await.features.guests.enabled,
            "the fixture: guest access is off"
        );
        let (server_id, _owner_session, _member_session, _member) = member_room(&harness).await;
        let channel = voice_channel_in(&harness, &server_id, open_to_guests(), false).await;

        let account = Account::new_guest().expect("`Account`");
        harness.db.save_account(&account).await.expect("`Account`");
        let user = User::create(
            &harness.db,
            format!("guest_{}", &TestHarness::rand_string()[..6]),
            Some(account.id.clone()),
            Some(PartialUser {
                guest: Some(GuestInfo {
                    expires_at: Timestamp::now_utc()
                        .checked_add(iso8601_timestamp::Duration::days(1))
                        .expect("a timestamp"),
                    server: server_id.clone(),
                    upgrading: None,
                }),
                ..Default::default()
            }),
        )
        .await
        .expect("`User`");
        let session = Session {
            id: ulid::Ulid::new().to_string(),
            user_id: user.id.clone(),
            token: format!(
                "{}{}{}",
                TestHarness::rand_string(),
                TestHarness::rand_string(),
                TestHarness::rand_string()
            ),
            name: "Guest".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: None,
            guest: true,
        };
        harness.db.save_session(&session).await.expect("`Session`");

        let answer = join_with(&harness, &session.token, channel.id(), json!({})).await;
        assert_refusal(
            &answer,
            Status::Forbidden,
            "GuestsDisabled",
            "",
            "guest access off",
        );
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_guest_whose_time_is_up_is_signed_out() {
        crate::util::test::rt().block_on(a_guest_whose_time_is_up_is_signed_out_case())
    }

    /// An expired guest gets 401 from the guard, in a channel a live guest
    /// of the same server joins.
    async fn a_guest_whose_time_is_up_is_signed_out_case() {
        let (harness, room) = guest_voice_room().await;
        let channel = voice_channel_in(&harness, &room.server.id, open_to_guests(), false).await;
        let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
        assert_admitted(&answer, "the control: a live guest");

        let past = Timestamp::now_utc()
            .checked_sub(iso8601_timestamp::Duration::days(1))
            .expect("a timestamp");
        let (expired, expired_session) =
            new_guest_expiring(&harness.db, &room.server, past).await;
        assert!(expired.guest_expired(), "the fixture: out of time");

        let answer = join_with(&harness, &expired_session.token, channel.id(), json!({})).await;
        assert_eq!(answer.0, Status::Unauthorized, "{}", answer.1);
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_guest_that_is_being_removed_joins_no_call() {
        crate::util::test::rt().block_on(a_guest_that_is_being_removed_joins_no_call_case())
    }

    /// A removal claims the guest and ends its time in the same write, so
    /// the guard signs it out (401). The guard does not look at the claim
    /// itself, so the route does: a claimed guest that has time left again
    /// (set by hand, as a write racing the claim would leave it) is refused
    /// with `GuestNotAllowed`, in a channel it joined before the claim.
    /// Control: `user.guest_purge.is_some()` dropped from
    /// `guest_is_leaving` (the second join is admitted).
    async fn a_guest_that_is_being_removed_joins_no_call_case() {
        use revolt_database::PartialUser;

        let (harness, room) = guest_voice_room().await;
        let channel = voice_channel_in(&harness, &room.server.id, open_to_guests(), false).await;
        let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
        assert_admitted(&answer, "the control: before the removal");

        let claimed = harness
            .db
            .claim_guest_purge(
                &room.guest.id,
                None,
                Timestamp::now_utc(),
                "kicked",
                None,
            )
            .await
            .expect("claim")
            .expect("the control: the removal claimed the guest");

        let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
        assert_eq!(
            answer.0,
            Status::Unauthorized,
            "claimed and out of time: {}",
            answer.1
        );

        let mut details = claimed.guest.clone().expect("still a guest");
        details.expires_at = Timestamp::now_utc()
            .checked_add(iso8601_timestamp::Duration::days(1))
            .expect("a timestamp");
        harness
            .db
            .update_user(
                &room.guest.id,
                &PartialUser {
                    guest: Some(details),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("time left again");
        let stored = harness
            .db
            .fetch_user(&room.guest.id)
            .await
            .expect("the guest");
        assert!(
            stored.guest_purge.is_some() && !stored.guest_expired(),
            "the fixture: claimed, with time left"
        );

        let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
        assert_refusal(
            &answer,
            Status::Forbidden,
            "GuestNotAllowed",
            "",
            "claimed, with time left",
        );
    }

    // Needs RabbitMQ and Redis, as every route test in this module does.
    #[test]
    fn a_guest_that_is_becoming_an_account_joins_no_call() {
        crate::util::test::rt()
            .block_on(a_guest_that_is_becoming_an_account_joins_no_call_case())
    }

    /// A guest marked as being turned into a full account is still a guest
    /// to the guard. The route refuses it with `GuestNotAllowed`, in a
    /// channel it joined before the mark. Control: `user.guest_upgrading()`
    /// dropped from `guest_is_leaving`.
    async fn a_guest_that_is_becoming_an_account_joins_no_call_case() {
        use revolt_database::PartialUser;

        let (harness, room) = guest_voice_room().await;
        let channel = voice_channel_in(&harness, &room.server.id, open_to_guests(), false).await;
        let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
        assert_admitted(&answer, "the control: before the mark");

        let mut details = room.guest.guest.clone().expect("a guest");
        details.upgrading = Some(Timestamp::now_utc());
        harness
            .db
            .update_user(
                &room.guest.id,
                &PartialUser {
                    guest: Some(details),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("the mark");
        let stored = harness
            .db
            .fetch_user(&room.guest.id)
            .await
            .expect("the guest");
        assert!(
            stored.guest_upgrading() && !stored.guest_expired(),
            "the fixture: marked, with time left"
        );

        let answer = join_with(&harness, &room.guest_token, channel.id(), json!({})).await;
        assert_refusal(
            &answer,
            Status::Forbidden,
            "GuestNotAllowed",
            "",
            "being turned into an account",
        );
    }

    /// The calls of a Protected server take a member's device and refuse a
    /// staff account that is a member, whose permissions would let it
    /// connect; a staff account that is not a member lacks even those. The
    /// staff account that created and owns the server joins. Controls: the
    /// `refuse_call_outsider` call dropped from `voice_mode_gate_with` (the
    /// staff member is admitted); `are_we_privileged` answering `privileged`
    /// alone (the staff stranger is refused by the gate and not for want of a
    /// permission).
    #[test]
    fn a_protected_servers_call_takes_members_and_no_staff() {
        crate::util::test::rt().block_on(a_protected_servers_call_takes_members_and_no_staff_case())
    }

    async fn a_protected_servers_call_takes_members_and_no_staff_case() {
        use super::protected_calls_fixture::{make_staff, new_protected_calls};

        let harness = TestHarness::new().await;
        let (_, owner_session, mut owner) = harness.new_user().await;
        let (_, member_session, member) = harness.new_user().await;
        let (_, staff_session, mut staff) = harness.new_user().await;
        let (_, stranger_session, mut stranger) = harness.new_user().await;
        for user in [&mut owner, &mut staff, &mut stranger] {
            make_staff(&harness, user).await;
        }
        let (_, channel) = new_protected_calls(&harness, &owner, &[&member, &staff]).await;

        for (user, session, seed, refused, what) in [
            (&owner, &owner_session, 0x61, None, "the staff owner"),
            (&member, &member_session, 0x62, None, "a member"),
            (
                &staff,
                &staff_session,
                0x63,
                Some((Status::BadRequest, "InvalidOperation")),
                "a staff member",
            ),
            (
                &stranger,
                &stranger_session,
                0x64,
                Some((Status::Forbidden, "MissingPermission")),
                "a staff account that never joined",
            ),
        ] {
            let device = harness.new_e2ee_device(user, &session.id, seed).await;
            let body = join_body(Some(&device.device_id), Some(2));
            let answer = join_with(&harness, &session.token, channel.id(), body).await;
            match refused {
                None => assert_admitted(&answer, what),
                Some((status, kind)) => {
                    assert_eq!(answer.0, status, "{what}: {}", answer.1);
                    assert_eq!(answer.1["type"], kind, "{what}: {}", answer.1);
                }
            }
        }
    }
}

/// A Protected server with a voice channel for the tests of the routes that
/// seat somebody in a call, stored directly: no route makes one yet
#[cfg(test)]
pub(super) mod protected_calls_fixture {
    use crate::util::test::TestHarness;
    use revolt_database::{Channel, PartialUser, Server, User};

    /// Make a stored account a staff account
    pub async fn make_staff(harness: &TestHarness, user: &mut User) {
        user.update(
            &harness.db,
            PartialUser {
                privileged: Some(true),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("a staff account");
    }

    /// A Protected server that `owner` created and owns, with `owner` and
    /// `members` as its members, and its one voice channel, Encrypted-only
    /// and without a text chat
    pub async fn new_protected_calls(
        harness: &TestHarness,
        owner: &User,
        members: &[&User],
    ) -> (Server, Channel) {
        let (ordinary, _) = harness.new_server(owner).await;
        let server_id = ulid::Ulid::new().to_string();
        let channel: Channel = serde_json::from_value(serde_json::json!({
            "channel_type": "TextChannel",
            "_id": ulid::Ulid::new().to_string(),
            "server": server_id,
            "name": "calls",
            "voice": { "e2ee_mode": "EncryptedOnly" },
            "no_text": true,
        }))
        .expect("a voice channel");

        let server = Server {
            id: server_id,
            channels: vec![channel.id().to_string()],
            system_messages: None,
            protected_mode: true,
            ..ordinary
        };
        harness.db.insert_server(&server).await.expect("`Server`");
        harness
            .db
            .insert_channel(&channel)
            .await
            .expect("`Channel`");
        harness.join_server(&server, owner).await;
        for member in members {
            harness.join_server(&server, member).await;
        }

        (server, channel)
    }
}
