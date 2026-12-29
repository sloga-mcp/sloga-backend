use livekit_api::{access_token::TokenVerifier, webhooks::WebhookReceiver};
use livekit_protocol::{participant_info, ParticipantInfo, TrackType};
use revolt_database::{
    events::{
        client::EventV1,
        rabbit::{CALL_REASON_ANSWERED_ELSEWHERE, CALL_REASON_CANCELLED, CALL_REASON_ENDED},
    },
    iso8601_timestamp::{Duration, Timestamp},
    util::{permissions::DatabasePermissionQuery, reference::Reference},
    voice::{
        clear_voice_participant_identities, create_voice_state, delete_channel_voice_state,
        delete_screen_leg, delete_voice_connection, delete_voice_connections, get_call_ring,
        get_screen_leg_sid, get_user_moved_to_voice, get_user_voice_channels,
        get_voice_channel_members, get_voice_state, is_in_voice_channel, is_screen_leg,
        is_screenshare_video, is_video_source, mark_call_ring_answered, minted_mode_matches,
        mls_cap_would_refuse,
        participant_leg, record_screen_leg, record_voice_connection, recorded_voice_connections,
        remove_user_from_voice_channel, ring_mint_decision, ring_window_open, screen_leg_identity,
        screen_leg_left, set_call_ring, set_voice_participant_identity, take_call_answer_marker,
        take_call_ring, take_call_video_hint, update_voice_state, update_voice_state_tracks,
        user_id_from_participant_identity, video_roster_over_cap, voice_connect_still_allowed,
        voice_mode_gate, AfkGate, CallRing, ConnectionLeave, RingMint, RoomMetadata,
        UserVoiceChannel, VoiceClient, MAX_VIDEO_PARTICIPANTS, VOICE_MODE_ATTRIBUTE,
    },
    voice_seat_of_identity, Database, DmCallSignal, AMQP,
};
use revolt_models::v0::{PartialUserVoiceState, UserVoiceState};
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{ErrorType, Result, ToRevoltError};
use rocket::{post, State};
use rocket_empty::EmptyResponse;

use crate::guard::AuthHeader;

/// Aspect-ratio sanity band for SCREENSHARE video, used instead of the
/// configured `video_aspect_ratio` (which is sized for cameras).
///
/// A screenshare is whatever shape the user's monitor or window is, and the
/// camera band — `[0.3, 2.5]` in production — rejects perfectly ordinary
/// hardware: a 32:9 ultrawide is 3.56, and so is any side-by-side two-monitor
/// share (3840x1080). Five 16:9 displays in a row is 8.89. This band exists
/// only to reject the degenerate shapes the check was written for; the
/// pixel-area limit is what actually bounds cost, and it still applies.
const SCREENSHARE_ASPECT_MIN: f32 = 0.1;
const SCREENSHARE_ASPECT_MAX: f32 = 10.0;

#[post("/<node>", data = "<body>")]
pub async fn ingress(
    db: &State<Database>,
    voice_client: &State<VoiceClient>,
    amqp: &State<AMQP>,
    node: &str,
    auth_header: AuthHeader<'_>,
    body: &str,
) -> Result<EmptyResponse> {
    log::debug!("received event: {body:?}");

    let config = revolt_config::config().await;

    let node_info = config
        .api
        .livekit
        .nodes
        .get(node)
        .to_internal_error()
        .inspect_err(|_| {
            log::error!("Unknown node {node}, make sure livekit has the correct node name set and matches `hosts.livekit` and `api.livekit.nodes` in the Revolt config.")
        })?;

    let webhook_receiver = WebhookReceiver::new(TokenVerifier::with_api_key(
        &node_info.key,
        &node_info.secret,
    ));

    let event = webhook_receiver
        .receive(body, &auth_header)
        .to_internal_error()?;

    let channel_id = event.room.as_ref().map(|r| &r.name);
    // Participant identities may be device-qualified ({user_id}:{device_id},
    // media E2EE) — everything downstream keys on the bare user id
    let identity = event.participant.as_ref().map(|r| &r.identity);
    let user_id = identity.map(|i| user_id_from_participant_identity(i).to_string());
    let user_id = user_id.as_ref();
    // Track events arrive with an empty room.metadata — treat as absent
    // instead of failing to parse (was causing 500s + endless retries).
    let room_metadata = match event.room.as_ref() {
        Some(room) if !room.metadata.is_empty() => {
            Some(serde_json::from_str::<RoomMetadata>(&room.metadata).to_internal_error()?)
        }
        _ => None,
    };

    // Only a standard participant is a user's connection. Anything else the
    // media server can put in a room (an ingress, an egress, a SIP caller,
    // an agent) is no user, whatever its identity says, and takes no seat.
    // Nothing here creates one. Its join is removed before the identity is
    // read as a user's below, and nothing is written for it. A failed
    // removal answers 500 so LiveKit retries.
    if event.event == "participant_joined"
        && event
            .participant
            .as_ref()
            .is_some_and(|participant| !is_user_participant(participant.kind))
    {
        let identity = identity.to_internal_error()?;
        let channel_id = channel_id.to_internal_error()?;
        voice_client
            .remove_connection_if_present(node, identity, channel_id)
            .await?;
        log::warn!("Removed {identity} from {channel_id}: not a user's connection.");
        return Ok(EmptyResponse);
    }

    // Every other event of such a participant (its leave, and the publish,
    // unpublish, mute and unmute of its tracks) is ignored here, before any
    // arm below reads its identity. Neither arm may run for it: the user id
    // its identity names is not its user, so a leave would clear that
    // user's seat and announce it, and a track event would light, clear or
    // mute that user's flags. Nothing in this build seats one (its join is
    // removed above, writing nothing), so it holds nothing to clear. It is
    // not removed on these events either: nothing is written, published or
    // removed, and the answer is 200. The check names no event, so a newer
    // event that carries such a participant is ignored too; a
    // `room_finished` carries no participant and is never held here.
    if event
        .participant
        .as_ref()
        .is_some_and(|participant| !is_user_participant(participant.kind))
    {
        log::debug!(
            "Ignored {} from {identity:?} in {channel_id:?}: not a user's connection.",
            event.event
        );
        return Ok(EmptyResponse);
    }

    // A SCREEN LEG (identity `{user}:{device}:screen`, android-screen-share
    // plan §2.3) is a HELPER of the user it belongs to, never a member of the
    // call: no voice state, no identity mapping (that map is per USER, and
    // the remote-control, annotation, caption and screen-leg routes resolve
    // the user's connection through it — a leg writing there would point
    // them at the phone), no connection record, no roster slot, no
    // join/leave events and no ring. Everything it
    // touches hangs off its OWNER's voice state, which is why every branch
    // below checks that state first.
    //
    // Deliberately NOT gated on `features.screen_leg`: the route ships dark
    // while the viewer-side rollout lands, but a hand-minted probe leg still
    // has to be handled correctly (plan §0.8).
    if identity.is_some_and(|identity| is_screen_leg(identity)) {
        let identity = identity.to_internal_error()?;
        let channel_id = channel_id.to_internal_error()?;
        let user_id = user_id.to_internal_error()?;

        match event.event.as_str() {
            "participant_joined" => {
                // A room with no metadata whose channel is gone has no call
                // for the leg to join: it is ejected, as an orphan is below,
                // propagating the eviction's error, and nothing is recorded.
                let RoomServer::Known(server_id) =
                    room_server_id(db, room_metadata, channel_id).await?
                else {
                    voice_client
                        .remove_connection_if_present(node, identity, channel_id)
                        .await?;
                    log::info!("Ejected {identity} from {channel_id}: its channel is gone.");
                    return Ok(EmptyResponse);
                };
                let channel = UserVoiceChannel {
                    id: channel_id.clone(),
                    server_id,
                };

                // Channel-precise owner check (BE-1). The voice-state check
                // below reads a key scoped to the SERVER (`{user}:{server}`),
                // so it passes for an owner in ANY voice channel of this
                // server. After a same-server move (a moderator's, the AFK
                // sweep's, or the user's own) a leg that joins the OLD room
                // late would pass it, be recorded here, and never be ejected:
                // an ownerless leg every viewer of this room reads as a
                // stranger. Only `vc:{user}` names the exact channel, and it
                // is the set the route checked before minting.
                //
                // Fails CLOSED, on the read and on the eviction. A failed
                // read ejects the leg, as a refusal does: answering 500 there
                // would leave the leg live while LiveKit retries. A failed
                // eviction answers 500, so LiveKit retries the webhook:
                // nothing is recorded before it, and the retry re-runs this
                // check (a leg already gone is success).
                let in_this_channel = match is_in_voice_channel(user_id, &channel).await {
                    Ok(in_this_channel) => in_this_channel,
                    Err(error) => {
                        log::error!("Channel check for screen leg {identity} in {channel_id} failed ({error}); failing closed and removing the leg.");
                        // ERROR + Sentry with the cause; the answer is
                        // decided here, so the converted error is discarded.
                        let _ = Err::<(), _>(error).to_internal_error();
                        false
                    }
                };
                if !in_this_channel {
                    log::warn!("Removing orphan screen leg {identity} from channel {channel_id}: owner is not in this channel.");
                    // Propagates: a 500 makes LiveKit retry the webhook, and
                    // a 200 would leave the orphan leg live with nothing left
                    // to catch it.
                    voice_client
                        .remove_connection_if_present(node, identity, channel_id)
                        .await?;
                    return Ok(EmptyResponse);
                }

                // Orphan sanity check. The route refuses to mint a leg for a
                // user who is not in the call, so an owner with no voice state
                // here means a stale or hand-minted leg — eject it rather than
                // leave a participant nobody can attribute (viewer-side it
                // reads as a non-enrolled stranger and downgrades the call).
                // Nothing else is touched: the owner may be in another channel.
                if get_voice_state(&channel, user_id).await?.is_none() {
                    log::warn!("Removing orphan screen leg {identity} from channel {channel_id}: owner has no voice state here.");
                    // Propagates, as the BE-1 eject above: a 500 makes LiveKit
                    // retry, and a 200 would leave the orphan leg live.
                    voice_client
                        .remove_connection_if_present(node, identity, channel_id)
                        .await?;
                    return Ok(EmptyResponse);
                }

                let sid = &event.participant.as_ref().to_internal_error()?.sid;
                // The call mode the leg's own token was minted under, as this
                // join reports it (final audit FA-M1).
                let minted_mode = minted_mode_of(event.participant.as_ref().to_internal_error()?);

                // Publish re-check (BE-3). The leg token is minted with its
                // grant spelled out, and the leg lives seconds between the
                // mint and this join: a Video revoke or an AFK designation
                // landing in that window is otherwise never seen, and the leg
                // keeps the grant it was minted with. The channel's call mode
                // is read again with it, for the seat this leg's own identity
                // names: the leg never passes the member join's re-check, and
                // a mode stored since the mint binds it as it binds its
                // primary, as does the mode the leg's token was minted under.
                // Fails CLOSED exactly as the channel check above.
                let may_publish =
                    match screen_leg_owner_may_publish(db, channel_id, user_id, identity, minted_mode).await {
                        Ok(may_publish) => may_publish,
                        Err(error) => {
                            log::error!("Publish re-check for screen leg {identity} in {channel_id} failed ({error}); failing closed and removing the leg.");
                            // ERROR + Sentry with the cause; the answer is
                            // decided here, so the converted error is
                            // discarded.
                            let _ = Err::<(), _>(error).to_internal_error();
                            false
                        }
                    };
                if !may_publish {
                    log::warn!("Removing screen leg {identity} from channel {channel_id}: its owner may no longer publish video here.");
                    // Recorded BEFORE the eject. Webhooks are not ordered, so
                    // this leg's `track_published` may already have passed
                    // the track arm (owner in this channel, no marker yet)
                    // and lit the owner's flags. Unrecorded, the eject's
                    // `participant_left` meets no marker in `screen_leg_left`
                    // and the badge sticks until the owner leaves; recorded,
                    // that leave clears it through the sid guard. A failed
                    // record still ejects (fail closed), then answers 500.
                    //
                    // The eviction propagates its error (P2-7): answering 200
                    // would leave a leg holding a revoked grant live, with
                    // nothing left to catch it. A leg already gone is success.
                    //
                    // The BE-1 eject above needs no marker: with the owner
                    // out of this channel, the leave arm never clears flags.
                    let recorded = record_screen_leg(channel_id, user_id, sid).await;
                    voice_client
                        .remove_connection_if_present(node, identity, channel_id)
                        .await?;
                    recorded?;
                    return Ok(EmptyResponse);
                }

                record_screen_leg(channel_id, user_id, sid).await?;
            }
            "participant_left" => {
                // A gone channel is read from the OWNER's stored channels.
                // An owner who holds none here is not in this call, which
                // the check below answers by forgetting this leg only.
                let channel = match room_server_id(db, room_metadata, channel_id).await? {
                    RoomServer::Known(server_id) => UserVoiceChannel {
                        id: channel_id.clone(),
                        server_id,
                    },
                    RoomServer::ChannelGone => {
                        stored_room_channel(channel_id, std::slice::from_ref(user_id)).await?
                    }
                };

                let sid = &event.participant.as_ref().to_internal_error()?.sid;

                // Channel-precise owner check (BE-1), ahead of
                // `screen_leg_left`, whose voice-state guard is scoped to the
                // SERVER. An owner who moved to another channel of this server
                // still has voice state, and `screensharing` / `screen_video`
                // are the flags the NEW channel shows: clearing them from this
                // room's stale leg would blank a share the owner may be
                // running there, announce it here, and trip the
                // remote-control release. So such a leave only forgets this
                // room's marker, and only while it still names this leg; no
                // flag is written and nothing is announced. A failed read
                // touches nothing and answers 500 so LiveKit retries.
                if !is_in_voice_channel(user_id, &channel)
                    .await
                    .inspect_err(|error| {
                        log::error!("Channel check for departed screen leg {identity} in {channel_id} failed ({error}); nothing was changed.");
                    })?
                {
                    forget_screen_leg_if_current(channel_id, user_id, sid).await?;
                    return Ok(EmptyResponse);
                }

                // This is what actually clears the "X is sharing" badge:
                // LiveKit does not reliably emit `track_unpublished` for a
                // participant that simply vanished (process death, swipe-away,
                // SFU timeout). Both guards — owner voice state FIRST, then
                // the sid — live in `screen_leg_left`; `None` means the event
                // must be ignored entirely. No `delete_voice_state` (the owner
                // is still in the call) and no remote-control release (their
                // primary is still connected).
                if let Some(partial) = screen_leg_left(&channel, user_id, sid).await? {
                    EventV1::UserVoiceStateUpdate {
                        id: user_id.clone(),
                        channel_id: channel_id.clone(),
                        data: partial,
                    }
                    .p(channel_id.clone())
                    .await;
                }
            }
            "track_published" | "track_unpublished" | "track_unmuted" | "track_muted" => {
                let track = event.track.as_ref().to_internal_error()?;

                // Track events carry no room metadata; recover the channel
                // from the OWNER's channel set. Unrecoverable means the owner
                // is not in this channel, which the guard below handles.
                let channel = match room_metadata {
                    Some(metadata) => Some(UserVoiceChannel {
                        id: channel_id.clone(),
                        server_id: metadata.server,
                    }),
                    None => get_user_voice_channels(user_id)
                        .await?
                        .into_iter()
                        .find(|channel| &channel.id == channel_id),
                };

                // Channel-precise owner check (BE-1), ahead of the
                // voice-state guard below, which is scoped to the SERVER and
                // so passes for an owner who moved to another channel of it.
                // Writing the flags then would set or clear the share the NEW
                // channel shows, announce it in this one, and (on a clear)
                // trip the remote-control release. So for a leg whose owner
                // is not in this channel:
                // - a publish (or an unmute) is an orphan going live, and the
                //   LEG is ejected, as the join arm ejects one;
                // - an unpublish only forgets this room's marker, and only
                //   while it still names this leg;
                // and no flag is written and nothing is announced. A failed
                // read touches nothing and answers 500 so LiveKit retries.
                let in_this_channel = match &channel {
                    Some(channel) => is_in_voice_channel(user_id, channel)
                        .await
                        .inspect_err(|error| {
                            log::error!("Channel check for screen leg {identity} track event in {channel_id} failed ({error}); nothing was changed.");
                        })?,
                    None => false,
                };
                let channel = match channel {
                    Some(channel) if in_this_channel => channel,
                    _ => {
                        match event.event.as_str() {
                            "track_published" | "track_unmuted" => {
                                log::warn!("Removing orphan screen leg {identity} from channel {channel_id}: it went live while its owner is not in this channel.");
                                // Propagates: a 500 makes LiveKit retry,
                                // and a 200 would leave the orphan leg live
                                // with nothing left to catch it.
                                voice_client
                                    .remove_connection_if_present(node, identity, channel_id)
                                    .await?;
                            }
                            "track_unpublished" => {
                                let sid = &event.participant.as_ref().to_internal_error()?.sid;
                                forget_screen_leg_if_current(channel_id, user_id, sid).await?;
                            }
                            _ => {}
                        }
                        return Ok(EmptyResponse);
                    }
                };

                // Voice-state guard, as on every leg path: with the owner gone
                // `update_voice_state_tracks` would SET `screensharing:` /
                // `screen_video:` for a user who has left, and nothing would
                // ever clean those keys up (plan §0-R.13).
                if get_voice_state(&channel, user_id).await?.is_none() {
                    return Ok(EmptyResponse);
                }

                // Sid guard, the same one `screen_leg_left` applies and in the
                // same order (voice state first, then the sid). A user's leg
                // marker is per USER, so a NEWER leg overwrites it while an
                // older one may still be draining: without this, the old leg's
                // `track_unpublished` on its way out runs
                // `update_voice_state_tracks(.., false, ..)` and blanks
                // `screensharing`/`screen_video` for a share that is still
                // live on the new leg — announcing it to the channel, and
                // tripping the remote-control release hook, which keys on
                // `screen_video == Some(false)`.
                //
                // Found by the §10.1 live leg (plan §13.4 F1), which isolated
                // it with a matched pair: a stale leg that HAD published drove
                // the flags to 0/0 mid-share, while one that never published —
                // and so emitted no track event — left them at 1/1 because
                // `screen_leg_left` already guards this way.
                // A marker that is ABSENT deliberately allows the event
                // through. Webhook delivery is not ordered — a leg's first
                // `track_published` can beat its own `participant_joined`, and
                // `record_screen_leg` runs in the latter — so refusing on
                // `None` would mean a share whose join webhook was merely slow
                // never lights the badge at all. Only a marker naming a
                // DIFFERENT participant proves this event came from a leg that
                // has already been superseded.
                let sid = &event.participant.as_ref().to_internal_error()?.sid;

                if get_screen_leg_sid(channel_id, user_id)
                    .await?
                    .is_some_and(|marker| marker != *sid)
                {
                    return Ok(EmptyResponse);
                }

                let user = Reference::from_unchecked(user_id).as_user(db).await?;

                let user_limits = user.limits().await;

                // The SAME limit rules as a primary publisher — but every
                // remedy addresses the LEG identity, so enforcement can never
                // eject or mute the MEMBER over what their phone published.
                if event.event == "track_published" {
                    let mut disconnect = false;
                    let mut mute_offending = false;

                    if track.r#type == TrackType::Data as i32 {
                        log::warn!("Screen leg {identity} published data — removing it from channel {channel_id}.");
                        disconnect = true;
                    };

                    if track.r#type != TrackType::Audio as i32
                        && track.source == 0
                    /* TrackSource::Unknown */
                    {
                        log::warn!("Screen leg {identity} published a non-audio track on the whisper source — removing it from channel {channel_id}.");
                        disconnect = true;
                    };

                    if track.r#type == TrackType::Video as i32 {
                        let area = track.width as u64 * track.height as u64;
                        let limit_area = user_limits.video_resolution[0] as u64
                            * user_limits.video_resolution[1] as u64;

                        if user_limits.video_resolution[0] != 0
                            && user_limits.video_resolution[1] != 0
                            && area > limit_area
                        {
                            log::warn!(
                                "Screen leg {identity} published video over the resolution limit ({}x{}) — removing it from channel {channel_id}.",
                                track.width,
                                track.height
                            );
                            disconnect = true;
                        };

                        if track.width > 0 && track.height > 0 {
                            let aspect = track.width as f32 / track.height as f32;

                            // A phone panel is 20:9 in landscape and 9:20 in
                            // portrait (0.45), both comfortably inside the
                            // screenshare band — which is why the leg's own
                            // quality table caps the long side rather than
                            // relying on this.
                            if is_screenshare_video(track.source) {
                                if !(SCREENSHARE_ASPECT_MIN..=SCREENSHARE_ASPECT_MAX)
                                    .contains(&aspect)
                                {
                                    log::warn!(
                                        "Muting screen leg {identity} in channel {channel_id}: aspect {aspect} outside {SCREENSHARE_ASPECT_MIN}..={SCREENSHARE_ASPECT_MAX} ({}x{}).",
                                        track.width,
                                        track.height
                                    );
                                    mute_offending = true;
                                };
                            } else if user_limits.video_aspect_ratio[0]
                                != user_limits.video_aspect_ratio[1]
                                && !(user_limits.video_aspect_ratio[0]
                                    ..=user_limits.video_aspect_ratio[1])
                                    .contains(&aspect)
                            {
                                log::warn!("Screen leg {identity} published video with out of bounds aspect ratio ({aspect}) — removing it from channel {channel_id}.");
                                disconnect = true;
                            };
                        };
                    };

                    if disconnect {
                        // Eject the LEG, never the member. No
                        // `delete_voice_state` — the user never left the call
                        // — and no remote-control release, since their primary
                        // is still connected and may still be sharing from it.
                        let _ = voice_client
                            .remove_identity(node, identity, channel_id)
                            .await;

                        return Ok(EmptyResponse);
                    };

                    if mute_offending {
                        let _ = voice_client
                            .mute_track_identity(node, identity, channel_id, &track.sid)
                            .await;

                        return Ok(EmptyResponse);
                    };

                    // D12 video cap. A leg never reaches `vc_members`, so it
                    // consumes no roster slot of its own — the count it is
                    // measured against is the same one the route checked.
                    if is_video_source(track.source) {
                        let members = get_voice_channel_members(&channel)
                            .await?
                            .map(|m| m.len())
                            .unwrap_or(0);
                        if members > MAX_VIDEO_PARTICIPANTS {
                            log::debug!("Muting over-cap screen leg track {} for {identity} in channel {channel_id} (>{MAX_VIDEO_PARTICIPANTS} present).", track.sid);
                            let _ = voice_client
                                .mute_track_identity(node, identity, channel_id, &track.sid)
                                .await;
                            return Ok(EmptyResponse);
                        };
                    };
                };

                // The leg's tracks ARE the user's share: this sets
                // `screen_video` / `screensharing` on the OWNER's voice state,
                // which is the "X is sharing" signal every client renders. One
                // slot per user, exactly as for a desktop share.
                let partial = update_voice_state_tracks(
                    &channel,
                    user_id,
                    event.event == "track_published" || event.event == "track_unmuted",
                    track.source,
                )
                .await?;

                // Unchanged from the primary path: control over a screen the
                // controller can no longer see is worse than no control.
                if partial.screen_video == Some(false) {
                    revolt_database::voice::remote_control::release_remote_control_for_user(
                        db,
                        voice_client,
                        &channel,
                        user_id,
                        "screenshare_ended",
                        false,
                    )
                    .await;
                }

                EventV1::UserVoiceStateUpdate {
                    id: user_id.clone(),
                    channel_id: channel_id.clone(),
                    data: partial,
                }
                .p(channel_id.clone())
                .await;
            }
            _ => {}
        };

        return Ok(EmptyResponse);
    };

    match event.event.as_str() {
        // User joined a channel
        "participant_joined" => {
            let channel_id = channel_id.to_internal_error()?;
            let user_id = user_id.to_internal_error()?;
            // A room whose channel is gone is keyed to no server: it is
            // evicted right after the ring switch below, before anything is
            // written.
            let room_server = room_server_id(db, room_metadata, channel_id).await?;
            let server_id = match &room_server {
                RoomServer::Known(server_id) => server_id.clone(),
                RoomServer::ChannelGone => None,
            };
            let channel = UserVoiceChannel {
                id: channel_id.clone(),
                server_id: server_id.clone(),
            };

            let identity = identity.to_internal_error()?;
            let sid = &event.participant.as_ref().to_internal_error()?.sid;

            let joined_at = event_joined_at(event.created_at);

            // The one switch for everything the ring signals add to this
            // arm: the answer marker and the video hint, the ring record
            // with its call id, and the "answered elsewhere" signal. They
            // exist for a direct message or a group only (a channel with no
            // server), and only while the feature is on. With the switch
            // off no marker is read, no record is read or written, and the
            // ring below is the push it has always been.
            let ring_signals = config.features.call_signals && channel.server_id.is_none();

            // A room with no metadata whose channel is gone has no call to
            // join. Evicted by its exact identity before anything is written,
            // as a refused connection is below (whose re-check would refuse
            // it too). A failed eviction answers 500 so LiveKit retries. The
            // markers are drained as on every exit of this join; the channel
            // reads as one with no server, so they are whenever the feature
            // is on, which is right for a gone direct message or group.
            if room_server == RoomServer::ChannelGone {
                voice_client
                    .remove_connection_if_present(node, identity, channel_id)
                    .await?;
                let _ = get_user_moved_to_voice(channel_id, user_id).await;
                log::info!("Evicted {identity} from {channel_id}: its channel is gone.");
                take_join_markers(ring_signals, channel_id, user_id).await;
                return Ok(EmptyResponse);
            }

            // Connect re-check (AFK S-3 D-3), FIRST, before anything is
            // written. A join token lives for seconds, so a ban, kick or
            // Connect denial that lands between the mint and the SFU join is
            // otherwise never seen: the connection arrives carrying a grant
            // minted before the change. A refused connection is evicted by
            // its exact identity and leaves no trace: no mapping, no record,
            // no voice state, no event.
            //
            // A failed permission read fails CLOSED (decision DS-2): the
            // connection is evicted exactly as a refused one, and the failure
            // is reported. If the EVICTION fails, the `?` answers 500 so
            // LiveKit retries this webhook (P2-7): answering 200 would leave
            // a live connection nothing has recorded.
            //
            // A moderator's or the AFK sweep's move may put a user who lacks
            // Connect here: the move writes a `move_admit:` key naming the
            // identity it minted the token for, and the re-check admits THIS
            // event identity only if the key names exactly it (merge slice
            // P2A-4). The ingress only peeks it through the re-check; it never
            // drains or deletes it (see `voice_connect_still_allowed`).
            //
            // The re-check is handed the call mode this connection's token
            // was minted under, as this join reports it, and refuses it when
            // the channel stores another mode now (final audit FA-M1).
            let minted_mode = minted_mode_of(event.participant.as_ref().to_internal_error()?);
            let allowed = match voice_connect_still_allowed(db, channel_id, user_id, identity, minted_mode).await
            {
                Ok(allowed) => allowed,
                Err(error) => {
                    log::error!("Connect re-check for {identity} in {channel_id} failed ({error}); failing closed and evicting the connection.");
                    // ERROR + Sentry with the cause; the answer is decided
                    // here, so the converted error is discarded.
                    let _ = Err::<(), _>(error).to_internal_error();
                    false
                }
            };
            if !allowed {
                voice_client
                    .remove_connection_if_present(node, identity, channel_id)
                    .await?;
                // Drain any pending move marker for THIS channel, as the cap
                // backstop below does, so a later join within its TTL isn't
                // mis-announced as a move.
                let _ = get_user_moved_to_voice(channel_id, user_id).await;
                log::info!("Evicted {identity} from {channel_id}: not confirmed allowed to connect.");
                // The answer marker and the video hint are drained for the
                // same reason as the move marker: this join is over, and one
                // left behind would be read by this user's next join here,
                // which could then start a call that rings nobody.
                take_join_markers(ring_signals, channel_id, user_id).await;
                return Ok(EmptyResponse);
            }

            // Registration check, its own and NOT part of the Connect
            // re-check above: a device whose registration is gone cannot hold
            // a seat. `join_call` checks the registration when it mints a
            // token, and a token outlives that check, so the join re-reads
            // it. A device-qualified connection whose identity row is gone is
            // evicted here, before anything is written, by its exact
            // identity, and leaves no trace, as a refused one does above (the
            // move marker drained the same way).
            //
            // It fails OPEN, unlike the re-check: only a lookup answering
            // NotFound evicts, and a failed read admits the connection as it
            // was admitted before this check existed (`seat_registration`
            // logs it). A failed eviction answers 500 so LiveKit retries. A
            // bare identity names no device and is not read; screen legs
            // never reach this arm.
            if seat_registration(db, channel_id, identity).await == SeatRegistration::Gone {
                voice_client
                    .remove_connection_if_present(node, identity, channel_id)
                    .await?;
                let _ = get_user_moved_to_voice(channel_id, user_id).await;
                log::info!(
                    "Evicted a connection from {channel_id}: its device is no longer registered."
                );
                // Drained as on the refusal above.
                take_join_markers(ring_signals, channel_id, user_id).await;
                return Ok(EmptyResponse);
            }

            // Record THIS connection by its sid (S-3 D-1). `true` means the
            // user had no voice state in this channel: a real join, which
            // resets the flags and is announced. `false` means the user
            // already holds voice state here, which the record tells apart
            // below (AFK S-3 WB-1).
            let first_connection = record_voice_connection(&channel, user_id, sid, identity).await?;

            // Record the full (possibly device-qualified) identity so
            // server-side participant operations can address the SFU
            set_voice_participant_identity(channel_id, user_id, identity).await?;

            // A `false` answer is either a second connection or LiveKit
            // retrying THIS join (WB-1): any 500 after the state is written
            // below (a cap read, the backstop's eviction or teardown, the
            // move marker) is retried, and the retry finds the state the
            // first attempt wrote. Returning on every `false` left a live
            // user no roster shows, with no ring and no cap backstop.
            //
            // `retried_join` decides (WBR-1), from the state and the record
            // read after this sid was recorded:
            // - A state whose `joined_at` is THIS event's: a retry. Only
            //   `create_voice_state` writes `joined_at`, from the
            //   `created_at` of the event that created the state, and a
            //   retry resends the same event. It holds whatever else was
            //   recorded meanwhile: a sibling that joined between the failed
            //   attempt and its retry, the over-cap sibling a failed
            //   backstop removal left behind, or a stale sid.
            // - A state with any other `joined_at`: another connection
            //   created it, and this is a second connection. A state from
            //   before the record existed, or a ghost, is one of these too.
            // - No state (a teardown between the record and this read, or a
            //   state missing a key `get_voice_state` needs; the roster
            //   membership the record checks is written LAST, RA2-5): a
            //   retry only when this sid is the user's ONLY recorded
            //   connection (`retried_first_connection`).
            //
            // A retry runs the backstop and is announced, on the state the
            // first attempt wrote. That state is read, not re-created: track
            // events may have set flags since, and the reset would wipe them
            // (F-15). Only a missing state is created. A second connection
            // refreshes only the mapping hint above: no flag reset, no
            // second Join/Move or ring, and no backstop, since both caps are
            // membership-based and a second connection of a member adds no
            // member.
            //
            // `created_at` is in whole seconds, so a sibling whose own join
            // event was created in the same second as the first connection's
            // reads as a retry: a duplicate Join (or Move) and ring on a
            // state every roster already shows, and a second run of the cap
            // backstop, which removes the user only if the roster is over a
            // cap at that moment (a residual, as narrow as that window).
            // Correctness also rests on LiveKit resending an identical body
            // on a retry (release blocker WB-5).
            let existing_state = if first_connection {
                None
            } else {
                let recorded = recorded_voice_connections(&channel, user_id).await?;
                let state = get_voice_state(&channel, user_id).await?;
                if !retried_join(state.as_ref(), joined_at, &recorded, sid) {
                    // A second connection goes no further, so the markers
                    // its join left are drained here. This is the exit an
                    // answer pressed on two devices takes for the second
                    // one: its marker would otherwise outlive the call and
                    // keep this user's own next call from ringing.
                    take_join_markers(ring_signals, channel_id, user_id).await;
                    return Ok(EmptyResponse);
                }
                state
            };

            let voice_state = match existing_state {
                Some(voice_state) => voice_state,
                None => create_voice_state(&channel, user_id, joined_at).await?,
            };

            // TOCTOU backstop (6.6 review finding 1): the join-leg caps in
            // join_call / member_edit are check-then-act — a burst of joins at
            // the ceiling can each read below-cap and all mint a token, so
            // overflow the front door meant to refuse still reaches the SFU.
            // Now that this join is RECORDED, re-check and evict anyone the caps
            // would have refused, BEFORE announcing them. T-20 (a non-enrolled
            // MLS ghost, the CR-HIGH-2 downgrade-DoS) is membership-based so the
            // join-leg predicate applies directly; D12 uses a strict `>` on the
            // post-join roster so the legitimate cap-th member is kept and only
            // genuine excess is dropped. Inert below the ceiling — normal calls
            // never hit this.
            if video_roster_over_cap(&channel).await?
                || mls_cap_would_refuse(db, channel_id, user_id).await?
            {
                log::debug!("Evicting over-cap participant {user_id} from {channel_id} (join-leg admission-race backstop).");
                // THIS connection, by its exact identity and sid (S-3 D-2).
                // A failed eviction answers 500 with NO teardown: tearing the
                // record down would leave a live connection nothing tracks.
                // The retried webhook finds this sid the user's only recorded
                // connection, so it re-runs this backstop (WB-1).
                voice_client
                    .remove_connection_if_present(node, identity, channel_id)
                    .await?;
                // Both caps are per USER (WB-3). A sibling connection that
                // recorded meanwhile keeps the state (`Survivor`), and would
                // stay in the call over the cap, never announced. So a
                // `Survivor` removes the user from this channel as moderation
                // does, by the ordering rule: the record read first, then the
                // listing, then the set delete, never the whole-user
                // `delete_voice_state`. Nothing is announced. A failure
                // answers 500; its retry records this sid again next to the
                // sibling's, but the state still carries this event's
                // `joined_at`, so it reads as a retry and re-runs this
                // backstop (WBR-1).
                match delete_voice_connection(&channel, user_id, sid).await? {
                    ConnectionLeave::Last => {}
                    ConnectionLeave::Survivor => {
                        remove_user_from_voice_channel(db, voice_client, &channel, user_id).await?;
                    }
                }
                // Drain any pending move marker for THIS channel so a rejoin
                // within its TTL isn't mis-announced as a VoiceChannelMove from
                // the old channel.
                let _ = get_user_moved_to_voice(channel_id, user_id).await;
                // The answer marker and the video hint, drained for the same
                // reason: an evicted join must not leave them for the next.
                take_join_markers(ring_signals, channel_id, user_id).await;
                return Ok(EmptyResponse);
            }

            // A join the voice move marked is announced as a move from the
            // source. The source's Leave has already gone out on its own
            // (see `participant_left`), and a Move after it is harmless.
            if let Some(source_channel) = get_user_moved_to_voice(channel_id, user_id).await? {
                EventV1::VoiceChannelMove {
                    user: user_id.to_string(),
                    from: source_channel.id,
                    to: channel_id.to_string(),
                    state: voice_state,
                }
                .p(channel_id.to_string())
                .await;
            } else {
                EventV1::VoiceChannelJoin {
                    id: channel_id.to_string(),
                    state: voice_state,
                }
                .p(channel_id.to_string())
                .await;
            };

            // Ring other recipients via push notification when the first
            // participant starts the call. Uses our own voice state (not
            // LiveKit's `num_participants`, which is unreliable — see #457).
            //
            // Nothing after the announce above may answer 500 (WBR-2): the
            // retry would announce the join a second time (a Move as a Join,
            // since this attempt drained the marker), ring again, and re-run
            // the cap backstop after the join went out. So a failed roster
            // read is reported (ERROR + Sentry) and the ring is skipped: with
            // the roster unknown, ringing could repeat on every join, and a
            // missed ring costs less.
            //
            // Everything the ring signals add from here on obeys the same
            // rule. Each marker read, each read or write of the ring record
            // and each publish sits behind a helper that cannot return an
            // error: it logs its own failure and answers as if nothing were
            // stored. So a failing store or broker costs a signal its call
            // id, or costs a stop-ringing signal altogether, and never
            // costs the ring or the webhook its answer.
            //
            // The answer marker and the video hint are collected here, ahead
            // of the roster read and whatever it says. A join that answers a
            // ring normally finds the caller there and never reaches the
            // ring; a marker collected only on the way to the ring would
            // outlive the call it answered and keep this user's own next
            // call from ringing anybody. And they are collected only now
            // that the join can no longer be retried: a retry of a join
            // that had already used them up would read an answer as a new
            // call. The exits above, which end the join for good, drain
            // them instead.
            let markers = take_join_markers(ring_signals, channel_id, user_id).await;
            match get_voice_channel_members(&channel).await {
                Ok(members) => {
                    let alone = members.map_or(0, |m| m.len()) <= 1;
                    if !ring_signals {
                        // Ring signals are off, or this is a channel of a
                        // server: the ring exactly as it was before them.
                        if alone {
                            let now = joined_at.to_string();
                            if let Err(e) = amqp
                                .dm_call_updated(user_id, channel_id, Some(&now), false, None)
                                .await
                            {
                                log::error!("failed to publish call ring push: {e:?}");
                            }
                        }
                    } else {
                        // Every app rings for the same length of time, and
                        // this is the one rule they all read it through.
                        let ring_secs = revolt_config::effective_call_ring_secs(
                            config.api.livekit.call_ring_duration,
                        );

                        if alone {
                            // Nobody else is here, so this join starts a
                            // call, unless it answered one whose caller has
                            // left since (`lone_join`). "Now" is the moment
                            // of the join as the media server stamped it,
                            // the same on every retry of this event.
                            let stored = stored_call_ring(channel_id).await;
                            match lone_join(
                                markers,
                                stored.as_ref(),
                                user_id,
                                ulid::Ulid::new().to_string(),
                                joined_at.to_string(),
                                event.created_at,
                                ring_secs,
                            ) {
                                LoneJoin::Silent => {}
                                // The ring already stored is this very ring
                                // (a retry, or the lone caller reconnecting
                                // while it still rings): it goes out again
                                // as it was, and nothing is stored.
                                LoneJoin::RingAgain(ring) => {
                                    publish_call_signal(
                                        amqp,
                                        ring_signal(&ring, channel_id),
                                        "ring",
                                    )
                                    .await;
                                }
                                // A new ring. The record is stored before
                                // the ring goes out, so a decline that
                                // comes straight back finds it, and storing
                                // it is what replaces a record left over
                                // from an earlier call.
                                LoneJoin::RingNew(ring) => {
                                    store_call_ring(channel_id, &ring).await;
                                    publish_call_signal(
                                        amqp,
                                        ring_signal(&ring, channel_id),
                                        "ring",
                                    )
                                    .await;
                                }
                            }
                        } else if let Some(ring) = stored_call_ring(channel_id).await {
                            // Somebody else is already in the call. Anyone
                            // but the caller joining it has answered the
                            // ring, whenever they do it: that is what the
                            // end of the call reports as "ended" and not
                            // "cancelled". It is marked on a key of its
                            // own, never by writing the record back, which
                            // could overwrite a newer ring.
                            if answers_call_ring(&ring, user_id) {
                                note_call_ring_answered(channel_id, &ring).await;
                            }

                            // And while the ring may still be ringing, the
                            // joiner's other devices are told to stop. The
                            // signal names the CALLER as its initiator and
                            // the joiner as its only recipient: the push
                            // daemon never delivers to the initiator, and
                            // delivers this signal to nobody it does not
                            // name.
                            if answered_elsewhere_applies(
                                &ring,
                                user_id,
                                event.created_at,
                                ring_secs,
                            ) {
                                publish_call_signal(
                                    amqp,
                                    answered_elsewhere_signal(&ring, channel_id, user_id),
                                    "answered elsewhere",
                                )
                                .await;
                            }
                        }
                    }
                }
                Err(error) => {
                    log::error!("Roster read after announcing {identity} in {channel_id} failed ({error}); the call ring is skipped.");
                    // ERROR + Sentry with the cause; the join is already
                    // announced, so the converted error is discarded.
                    let _ = Err::<(), _>(error).to_internal_error();

                    // With the roster unknown, nobody can say whose ring the
                    // stored record is. If this join started a call, no
                    // ring went out and no record was stored for it, so the
                    // record is an earlier call's, and left in place it
                    // would speak for this one when it ends: the end push
                    // would name the wrong caller and the wrong ring. So it
                    // is removed. If the record was this call's own after
                    // all, the cost is that its end is announced the way it
                    // was before ring records existed.
                    if ring_signals {
                        take_stored_call_ring(channel_id).await;
                    }
                }
            }

            // TODO: fix `num_participants` being incorrect sometimes see (#457)
            // First user who joined - send call started system message.
            // if event.room.as_ref().unwrap().num_participants == 1 {
            //     let user = Reference::from_unchecked(user_id).as_user(db).await?;

            //     let message_id =
            //         Ulid::from_datetime(DateTime::from_timestamp_secs(event.created_at).unwrap())
            //             .to_string();

            //     let mut call_started_message = SystemMessage::CallStarted {
            //         by: user_id.to_string(),
            //         finished_at: None,
            //     }
            //     .into_message(channel.id().to_string());

            //     call_started_message.id = message_id;

            //     set_channel_call_started_system_message(channel.id(), &call_started_message.id)
            //         .await?;

            //     call_started_message
            //         .send(
            //             db,
            //             Some(amqp),
            //             v0::MessageAuthor::System {
            //                 username: &user.username,
            //                 avatar: user.avatar.as_ref().map(|file| file.id.as_ref()),
            //             },
            //             None,
            //             None,
            //             &channel,
            //             false,
            //         )
            //         .await?;

            //     let recipients = get_call_notification_recipients(&channel_id, &user_id).await?;
            //     let now = joined_at.format_short().to_string();

            //     if let Err(e) = amqp
            //         .dm_call_updated(&user.id, channel.id(), Some(&now), false, recipients)
            //         .await
            //     {
            //         revolt_config::capture_error(&e);
            //     }
            // }
        }
        // User left a channel
        "participant_left" => {
            let channel_id = channel_id.to_internal_error()?;
            let user_id = user_id.to_internal_error()?;
            // A gone channel is read from this user's stored channels, so
            // the leave still clears what the join wrote.
            let channel = match room_server_id(db, room_metadata, channel_id).await? {
                RoomServer::Known(server_id) => UserVoiceChannel {
                    id: channel_id.clone(),
                    server_id,
                },
                RoomServer::ChannelGone => {
                    stored_room_channel(channel_id, std::slice::from_ref(user_id)).await?
                }
            };
            let identity = identity.to_internal_error()?;
            let sid = &event.participant.as_ref().to_internal_error()?.sid;

            // The one switch for the ring record in this arm, the same as in
            // the join: a direct message or a group, with the feature on.
            // With it off the end of a call reads nothing and publishes the
            // end push it always did.
            let ring_signals = config.features.call_signals && channel.server_id.is_none();

            // Remote-control release hook (plan §1), scoped to THIS
            // connection (S-3 D-7): a sharer grant ends, with a revoke, on
            // any connection leave of the sharer; a controller grant ends,
            // also with a revoke (WB-11: a bare `{user}` reconnect reuses the
            // identity, so the grant may already be a newer connection's),
            // only if `identity` is the connection that held it.
            // It runs BEFORE the teardown so it still runs when the
            // teardown's `?` fails.
            revolt_database::voice::remote_control::release_remote_control_for_connection(
                db,
                voice_client,
                &channel,
                user_id,
                identity,
                "participant_left",
            )
            .await;

            // A phone leg must not outlive the WebView that owns it. This
            // addresses the SFU with a target derived from the EVENT identity,
            // so it still works when the identity MAPPING is already gone —
            // the documented gap in the derive-from-mapping path (plan §2.2),
            // which makes this hook load-bearing rather than redundant.
            //
            // 🔴 There is no grace here: a WebView full reconnect (wifi →
            // cellular) fires this event, so it also ends the share. The phone
            // reports `stopped{disconnected}` and offers "share again" (plan
            // §7.5); an ingress leave grace is a follow-up, not v1.
            //
            // 🔴 Only the LEG, never the event identity itself: a bare
            // `{user}` reconnect reuses the identity, so evicting it on a
            // late leave would kick the NEW live connection.
            //
            // `remove_identity_if_present` answers "not found" as `Ok(false)`
            // with no log, and a real failure at WARN only. Every ordinary
            // leave reaches here and almost nobody has a leg, so an ERROR per
            // leave would bury real errors (plan §13.4 F2). The result is
            // discarded: the leg is best-effort.
            let _ = voice_client
                .remove_identity_if_present(node, &screen_leg_identity(identity), channel_id)
                .await;

            // THIS connection leaves the record (S-3 D-1). The mapping is not
            // HDELed here: the script does that on `Last`, and on `Survivor`
            // it has re-pointed the mapping at the surviving connection, which
            // an HDEL here would undo (P2-4).
            let mut leave = delete_voice_connection(&channel, user_id, sid).await?;

            // A `Survivor` answer can rest on a stale sid (a connection whose
            // own leave never arrived), so it is confirmed against the SFU
            // (P2-1, amended by WA-R/RA2-1).
            //
            // 🔴 ORDERING: the record is read BEFORE the SFU listing, never
            // after. Read after, a sibling that records between the listing
            // and the read looks stale and is deleted while live (WA-1).
            // Read before, such a sibling is in neither set, is never named,
            // and the set delete's survivor scan keeps its state. And never a
            // whole-user teardown here: that is exactly the WA-1 erasure.
            //
            // A failed read or listing answers 500 so LiveKit retries the
            // webhook (RA2-2). The retry is idempotent: this sid is no longer
            // recorded, so it answers `Survivor` again and re-confirms.
            // Evidence for the retry: the deployed SFU is the stoatchat fork
            // `ghcr.io/stoatchat/livekit-server:v1.9.13` (compose.yml), built
            // on upstream livekit v1.9.0, whose go.mod pins livekit/protocol
            // v1.39.1-0.20250604205715-2227c44329ee and go-retryablehttp
            // v0.7.7. At that commit `webhook/url_notifier.go` sends through
            // `retryablehttp.NewClient()` and never inspects the status, so
            // the library's DefaultRetryPolicy retries connection errors and
            // every 5xx except 501, RetryMax 4, backoff 1 s to 30 s.
            // livekit.example.yml sets no webhook retry option (only
            // `api_key` and `urls`). The FORK's own source was not checked.
            // Once the retries run out (or the notifier's DropWhenFull queue
            // drops the event) the stale connection stays a ghost until
            // `room_finished` or the reconcile sweep: a recorded residual.
            if leave == ConnectionLeave::Survivor {
                let recorded = recorded_voice_connections(&channel, user_id).await?;
                let listed = voice_client
                    .list_participants_reported(node, channel_id)
                    .await?
                    // No such room: nothing is connected to it.
                    .unwrap_or_default();

                let stale = stale_connections(&recorded, &listed);
                if !stale.is_empty() {
                    log::info!("Dropping {} stale connection record(s) of {user_id} in {channel_id} the SFU no longer lists.", stale.len());
                    leave = delete_voice_connections(&channel, user_id, &stale).await?;

                    // The confirmation turned `Survivor` into `Last` (WB-10):
                    // the stale connections were the user's only others, so
                    // nothing of theirs is left in the call. The release at
                    // the top of this arm ends a controller grant only when
                    // THIS connection held it; one held by a stale
                    // connection names that connection's identity, and would
                    // outlive the user. So the whole-user release runs here.
                    // It revokes (`participant_already_gone: false`): the
                    // listing shows the recorded connections gone, not the
                    // grant's controller identity (a bare `{user}` reconnect
                    // reuses it), and revoking a participant who is gone
                    // answers Ok (D-7). A failed set delete answers 500 before
                    // this; the retry answers `Survivor` again and gets here.
                    if leave == ConnectionLeave::Last {
                        revolt_database::voice::remote_control::release_remote_control_for_user(
                            db,
                            voice_client,
                            &channel,
                            user_id,
                            "participant_left",
                            false,
                        )
                        .await;
                    }
                }

                // Still a survivor: the departed connection's camera/share/mic
                // flags must not stick, and LiveKit does not reliably send
                // `track_unpublished` for a participant that vanished. So the
                // flags are recomputed from what the survivors publish in the
                // SAME listing (P2-5).
                if leave == ConnectionLeave::Survivor {
                    let partial = survivor_track_flags(&listed, user_id, sid);
                    update_voice_state(&channel, user_id, &partial).await?;

                    EventV1::UserVoiceStateUpdate {
                        id: user_id.clone(),
                        channel_id: channel_id.clone(),
                        data: partial,
                    }
                    .p(channel_id.clone())
                    .await;
                }
            }

            if leave == ConnectionLeave::Last {
                // Everyone left — dismiss the ring notification on recipients
                let members = get_voice_channel_members(&channel).await?;
                if members.is_none_or(|m| m.is_empty()) {
                    // The call is over, and its ring record goes with it:
                    // taken, not read, so the record cannot speak for the
                    // next call here, and of two leaves racing to end the
                    // call only one is handed it. Only a direct message or
                    // a group has one, and only while ring signals are on;
                    // otherwise nothing is read. Best effort: a record
                    // that cannot be taken is logged and the end push goes
                    // out as it always did.
                    let ring = if ring_signals {
                        take_stored_call_ring(channel_id).await
                    } else {
                        None
                    };
                    match ring {
                        // The push daemon tells everyone in the
                        // conversation except the user named as initiator,
                        // so that has to be the caller, whose devices are
                        // not the ones ringing. The record knows who rang;
                        // whoever happens to leave last may be anyone. It
                        // also says whether the ring was ever answered.
                        Some(ring) => {
                            publish_call_signal(amqp, call_ended_signal(&ring, channel_id), "end")
                                .await;
                        }
                        // No record (ring signals off, a channel of a
                        // server, or a record that was lost): the end push
                        // exactly as it was before ring records existed.
                        None => {
                            if let Err(e) = amqp
                                .dm_call_updated(user_id, channel_id, None, true, None)
                                .await
                            {
                                log::error!("failed to publish call end push: {e:?}");
                            }
                        }
                    }
                }

                // Published on EVERY last leave, a voice move's included
                // (Wave 5b-2 M4-b); only a surviving connection of the same
                // user withholds it (S-3 D-1), since the user is still in the
                // call. A move used to suppress this and leave the
                // destination's Move event to take the user off the source
                // roster, so when no destination join followed (a dropped
                // event, a refused connect, a session that never redeemed its
                // token) every other client kept a ghost in the source
                // channel. Redis was already right; only the event was
                // missing. The cost is a brief Leave-then-Move on the other
                // clients' rosters (stoat.js applies a Leave per channel, and
                // a Move after it is idempotent: Wave 5b-2 Stage 2).
                EventV1::VoiceChannelLeave {
                    id: channel_id.clone(),
                    user: user_id.clone(),
                }
                .p(channel_id.clone())
                .await;
            }

            // See above for why this is commented out

            // // Update CallStarted system message if everyone has left with the end time
            // let members = get_voice_channel_members(channel_id).await?;

            // if members.is_none_or(|m| m.is_empty()) {
            //     // The channel is empty so send out an "end" message for ringing
            //     if let Err(e) = amqp
            //         .dm_call_updated(user_id, channel_id, None, true, None)
            //         .await
            //     {
            //         revolt_config::capture_internal_error!(&e);
            //     }

            //     if let Some(system_message_id) =
            //         take_channel_call_started_system_message(channel_id).await?
            //     {
            //         // Could have been deleted
            //         if let Ok(mut message) = Reference::from_unchecked(&system_message_id)
            //             .as_message(db)
            //             .await
            //         {
            //             if let Some(SystemMessage::CallStarted { finished_at, .. }) =
            //                 &mut message.system
            //             {
            //                 *finished_at = Some(Timestamp::now_utc());

            //                 message
            //                     .update(
            //                         db,
            //                         PartialMessage {
            //                             system: message.system.clone(),
            //                             ..Default::default()
            //                         },
            //                         Vec::new(),
            //                     )
            //                     .await?;
            //             } else {
            //                 log::error!("Broken State: Call started message ID ({}) does not contain a CallStarted system message.", &message.id)
            //             }
            //         };
            //     };
            // }
        }
        // Audio/video track was started/stopped/unmuted/muted
        "track_published" | "track_unpublished" | "track_unmuted" | "track_muted" => {
            let channel_id = channel_id.to_internal_error()?;
            let user_id = user_id.to_internal_error()?;
            // Every remedy below addresses the EVENT connection, by its exact
            // identity and sid (S-3 D-2/SR-2), never another connection of
            // the same user and never through the identity mapping.
            let identity = identity.to_internal_error()?;
            let track = event.track.as_ref().to_internal_error()?;
            // Track events carry no room metadata; recover the channel from
            // the user's stored voice state instead.
            let channel = match room_metadata {
                Some(metadata) => UserVoiceChannel {
                    id: channel_id.clone(),
                    server_id: metadata.server,
                },
                None => get_user_voice_channels(user_id)
                    .await?
                    .into_iter()
                    .find(|c| &c.id == channel_id)
                    .to_internal_error()?,
            };

            let user = Reference::from_unchecked(user_id).as_user(db).await?;

            let user_limits = user.limits().await;

            // forbid any size which goes over the limit and also limit the aspect ratio to stop people from making too tall or too wide and bypassing the limit.
            // TODO: figure out how to track audio stream quality

            if event.event == "track_published" {
                let mut disconnect = false;
                let mut mute_offending = false;

                if track.r#type == TrackType::Data as i32 {
                    log::warn!(
                        "User {user_id} published data — removing from channel {channel_id}."
                    );
                    disconnect = true;
                };

                // The `unknown` (0) source is granted to speakers ONLY to carry
                // the whisper AUDIO track (a second audio track fenced to one
                // recipient by subscription permissions). A non-audio track
                // declaring source `unknown` is a bypass attempt: the video-cap
                // and per-source permission gates below key on the declared
                // source (`is_video_source` excludes 0), so an `unknown`-source
                // VIDEO track would otherwise dodge both the roster cap and the
                // Video-permission requirement, and it is invisible in voice
                // state (source 0 → default partial). No stock client ever does
                // this, so treat it like a data publish and eject.
                if track.source == 0 /* TrackSource::Unknown */
                    && track.r#type != TrackType::Audio as i32
                {
                    log::warn!(
                        "User {user_id} published a non-audio track on the whisper source — removing from channel {channel_id}."
                    );
                    disconnect = true;
                };

                if track.r#type == TrackType::Video as i32 {
                    // Widened before multiplying: both sides are u32, and a
                    // client-declared 65536x65536 wraps to exactly 0 in
                    // release, clearing this check and the aspect band below
                    // (its ratio is a perfectly ordinary 1.0).
                    let area = track.width as u64 * track.height as u64;
                    let limit_area = user_limits.video_resolution[0] as u64
                        * user_limits.video_resolution[1] as u64;

                    if user_limits.video_resolution[0] != 0
                        && user_limits.video_resolution[1] != 0
                        && area > limit_area
                    {
                        log::warn!(
                            "User {user_id} published video over the resolution limit ({}x{}) — removing from channel {channel_id}.",
                            track.width,
                            track.height
                        );
                        disconnect = true;
                    };

                    // A zero on either axis makes `aspect` NaN, and NaN lies
                    // outside every RangeInclusive, so a track that arrives
                    // without dimensions would read as a violation and eject
                    // its publisher. Missing dimensions are not evidence of a
                    // bad shape — skip the band rather than guess.
                    if track.width > 0 && track.height > 0 {
                        let aspect = track.width as f32 / track.height as f32;

                        // A screenshare's aspect ratio is whatever the user's
                        // DISPLAY is, so holding it to the camera band ejects
                        // people for owning an ultrawide or spanning two monitors
                        // — both 3.56 against a 2.5 ceiling. That is not abuse,
                        // and it removed a real user from two calls ~60ms after
                        // publish on 2026-08-08. Screenshares get the wide sanity
                        // band instead, and a violation MUTES the track rather
                        // than removing the member from the call: the same
                        // remedy, for the same reason, as the video cap below.
                        if is_screenshare_video(track.source) {
                            if !(SCREENSHARE_ASPECT_MIN..=SCREENSHARE_ASPECT_MAX).contains(&aspect) {
                                log::warn!(
                                    "Muting screenshare from user {user_id} in channel {channel_id}: aspect {aspect} outside {SCREENSHARE_ASPECT_MIN}..={SCREENSHARE_ASPECT_MAX} ({}x{}).",
                                    track.width,
                                    track.height
                                );
                                mute_offending = true;
                            };
                        } else if user_limits.video_aspect_ratio[0]
                            != user_limits.video_aspect_ratio[1]
                            && !(user_limits.video_aspect_ratio[0]
                                ..=user_limits.video_aspect_ratio[1])
                                .contains(&aspect)
                        {
                            log::warn!(
                                "User {user_id} published camera video with out of bounds aspect ratio ({aspect}) — removing from channel {channel_id}."
                            );
                            disconnect = true;
                        };
                    };
                };

                if disconnect {
                    log::debug!("Removing user {user_id} from channel {channel_id} {event:?} due to forbidden track.");

                    // This removal is ingress-initiated and may fail (its
                    // error answers 500 just below), so the capability is
                    // actively revoked rather than assumed moot.
                    revolt_database::voice::remote_control::release_remote_control_for_user(
                        db,
                        voice_client,
                        &channel,
                        user_id,
                        "participant_left",
                        false,
                    )
                    .await;

                    // THIS connection only. A failed eviction answers 500
                    // with NO teardown, so LiveKit retries the event and the
                    // still-live connection keeps its record and its state.
                    let sid = &event.participant.as_ref().to_internal_error()?.sid;
                    voice_client
                        .remove_connection_if_present(node, identity, channel_id)
                        .await?;
                    delete_voice_connection(&channel, user_id, sid).await?;

                    return Ok(EmptyResponse);
                };

                // Out-of-band screenshare: refuse the TRACK, keep the MEMBER.
                // Muting enforces the limit just as well (the track is never
                // forwarded) without the disproportionate remedy of ejecting
                // someone mid-call over the shape of their monitor.
                if mute_offending {
                    let _ = voice_client
                        .mute_track_identity(node, identity, channel_id, &track.sid)
                        .await;

                    return Ok(EmptyResponse);
                };

                // D12 / A3(b) video-cap ENABLE leg (plan §0.2 ">30 present ⇒
                // video enable refused"): once the call exceeds
                // MAX_VIDEO_PARTICIPANTS members, a new camera/screenshare-video
                // publish is refused by server-side MUTE — the member stays
                // connected audio-only (matching the client's "video is full,
                // you're still connected" toast), NOT disconnected. Product gate
                // over all calls. Audio-only screenshare (source 4) is exempt.
                if is_video_source(track.source) {
                    let members = get_voice_channel_members(&channel)
                        .await?
                        .map(|m| m.len())
                        .unwrap_or(0);
                    if members > MAX_VIDEO_PARTICIPANTS {
                        log::debug!("Muting over-cap video track {} for user {user_id} in channel {channel_id} (>{MAX_VIDEO_PARTICIPANTS} present).", track.sid);
                        let _ = voice_client
                            .mute_track_identity(node, identity, channel_id, &track.sid)
                            .await;
                        return Ok(EmptyResponse);
                    };
                };
            };

            let partial = update_voice_state_tracks(
                &channel,
                user_id,
                event.event == "track_published" || event.event == "track_unmuted", // to avoid duplicating this entire case twice
                track.source,
            )
            .await?;

            // Remote control: the sharer's screen VIDEO track just ended
            // (source 3 only — a screen-AUDIO event never touches this
            // flag). Control over a screen the controller can no longer
            // see is worse than no control, so end the grant here rather
            // than waiting for the sharer's heartbeat to notice. This is
            // the server-authoritative signal; the heartbeat re-check is
            // the backstop for a sharer who simply stops heartbeating.
            if partial.screen_video == Some(false) {
                revolt_database::voice::remote_control::release_remote_control_for_user(
                    db,
                    voice_client,
                    &channel,
                    user_id,
                    "screenshare_ended",
                    false,
                )
                .await;
            }

            EventV1::UserVoiceStateUpdate {
                id: user_id.clone(),
                channel_id: channel_id.clone(),
                data: partial,
            }
            .p(channel_id.clone())
            .await;
        }
        "room_finished" => {
            let channel_id = channel_id.to_internal_error()?;
            // A gone channel's server is read from the stored channels of
            // whoever is still on its roster; it feeds the watch-flag clear
            // below. The channel-wide delete names no users, so per-user
            // state is not cleared here, gone or not.
            let channel = match room_server_id(db, room_metadata, channel_id).await? {
                RoomServer::Known(server_id) => UserVoiceChannel {
                    id: channel_id.clone(),
                    server_id,
                },
                RoomServer::ChannelGone => {
                    let unknown = UserVoiceChannel {
                        id: channel_id.clone(),
                        server_id: None,
                    };
                    let roster = get_voice_channel_members(&unknown)
                        .await?
                        .unwrap_or_default();
                    stored_room_channel(channel_id, &roster).await?
                }
            };

            // Remote-control release hook: the room is gone, so no SFU
            // capability survives — end every grant in the channel (records
            // + events). This is also the backstop against grants leaked by
            // missed participant_left webhooks.
            revolt_database::voice::remote_control::release_remote_control_for_channel(
                db,
                voice_client,
                channel_id,
                "call_ended",
                // The SFU has told us the room is finished: every
                // capability in it is already gone, so records and events
                // only. This is the only caller that may skip the revoke.
                false,
            )
            .await;

            delete_channel_voice_state(&channel, &[]).await?;
            clear_voice_participant_identities(channel_id).await?;

            // The roster was just cleared, so no leave is left to end this
            // call and collect its ring record: a record still stored (the
            // leaves were missed) would otherwise stay behind and speak for
            // the next call in this channel. Removed here, best effort, for
            // a direct message or a group with ring signals on; nothing is
            // read otherwise. No end push is sent from here, as none ever
            // was.
            let ring_signals = config.features.call_signals && channel.server_id.is_none();
            if ring_signals {
                take_stored_call_ring(channel_id).await;
            }

            // Media E2EE: the call ended — close the channel's open MLS
            // group so members wipe state and the crond sweep reclaims it
            // (plan §1.4 end-of-call / §2.5)
            if let Some(group) = db
                .fetch_open_mls_group_for_channel(channel_id, revolt_database::MlsGroupKind::Call)
                .await?
            {
                db.close_mls_group(&group.id).await?;
            }
        }
        _ => {}
    };

    Ok(EmptyResponse)
}

/// Whether a participant of this `kind` is a user's own connection: only a
/// standard one is. An ingress, an egress, a SIP caller, an agent and any
/// kind this build does not know are not. A webhook that carries no kind
/// reads as standard. Pure.
fn is_user_participant(kind: i32) -> bool {
    kind == participant_info::Kind::Standard as i32
}

/// The server of a call room, as [`room_server_id`] finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RoomServer {
    /// The server the room belongs to: `None` for a DM or group call.
    Known(Option<String>),
    /// The room has no metadata and no channel goes by its name.
    ChannelGone,
}

/// The server the call room `channel_id` belongs to.
///
/// The room's metadata answers when it is there, with no database read. A
/// room can exist without it (one LiveKit made by itself, which `create_room`
/// never wrote), and then the channel answers: the database is the authority
/// for which server a channel is in, and the room name is the channel id of a
/// signed webhook. That fallback is logged at WARN, naming the channel, so
/// its rate is visible.
///
/// A room with no metadata whose channel row is gone is
/// [`RoomServer::ChannelGone`]: the joins evict the connection, and the
/// leaves and `room_finished` read the channel from stored voice state
/// ([`stored_room_channel`]). Any other read failure is returned as it is,
/// so the webhook answers 500 and LiveKit retries it; it is never read as a
/// DM call.
async fn room_server_id(
    db: &Database,
    room_metadata: Option<RoomMetadata>,
    channel_id: &str,
) -> Result<RoomServer> {
    if let Some(metadata) = room_metadata {
        return Ok(RoomServer::Known(metadata.server));
    }

    let channel = match Reference::from_unchecked(channel_id).as_channel(db).await {
        Ok(channel) => channel,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => {
            log::warn!("Room {channel_id} has no metadata and its channel is gone.");
            return Ok(RoomServer::ChannelGone);
        }
        Err(error) => return Err(error),
    };
    log::warn!("Room {channel_id} has no metadata; its server is read from the channel.");

    Ok(RoomServer::Known(channel.server().map(str::to_string)))
}

/// The channel of a room whose channel row is gone
/// ([`RoomServer::ChannelGone`]), server included, as the stored voice state
/// names it: from the `vc:{user}` set of the first of `user_ids` that holds
/// it. With none, the channel with no server, under which everything the
/// call keyed by the channel id alone is still found.
async fn stored_room_channel(channel_id: &str, user_ids: &[String]) -> Result<UserVoiceChannel> {
    for user_id in user_ids {
        if let Some(channel) = get_user_voice_channels(user_id)
            .await?
            .into_iter()
            .find(|channel| channel.id == channel_id)
        {
            return Ok(channel);
        }
    }

    Ok(UserVoiceChannel {
        id: channel_id.to_string(),
        server_id: None,
    })
}

/// Whether the OWNER of a screen leg may still publish it in `channel_id`,
/// re-checked when the leg reaches the SFU (BE-3).
///
/// The two conditions the route minted the leg's video grant on that can
/// change in the seconds between the mint and the join: the channel's
/// `Video` permission, read by the calculus exactly as the member join's
/// Connect re-check reads Connect (`voice_connect_still_allowed`: the query
/// built from `(db, user)` plus the channel, the member fetched lazily), and
/// the AFK gate, which is a hard gate AFTER the calculus because the calculus
/// answers `GrantAllSafe` for the server owner and privileged accounts
/// before it reads any override.
///
/// Between the two sits the channel's call mode, for the seat `identity`
/// (the leg's own) names, on the channel as it is stored now: the gate a
/// join asks, and a hard gate after the calculus too. A leg whose primary
/// has no encryption device is refused where a device is required, and a
/// guest has no leg anywhere. No feature flag is read for it here: a stored
/// mode is always enforced.
///
/// Ahead of all three, the mode the leg's own token was minted under
/// (`minted_mode`, its `VOICE_MODE_ATTRIBUTE` as the join reports it, `None`
/// for Automatic) must be the mode the channel stores now (final audit
/// FA-M1): a leg minted before the mode changed is refused, as its primary
/// is by the member join's re-check.
///
/// A user or channel that no longer exists is `Ok(false)`. Any other read
/// failure is returned, and the caller fails CLOSED on it.
async fn screen_leg_owner_may_publish(
    db: &Database,
    channel_id: &str,
    user_id: &str,
    identity: &str,
    minted_mode: Option<&str>,
) -> Result<bool> {
    let user = match db.fetch_user(user_id).await {
        Ok(user) => user,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => return Ok(false),
        Err(error) => return Err(error),
    };
    let channel = match db.fetch_channel(channel_id).await {
        Ok(channel) => channel,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => return Ok(false),
        Err(error) => return Err(error),
    };

    if !minted_mode_matches(minted_mode, channel.voice_mode()) {
        log::info!("Screen leg {identity} in {channel_id} was minted under another call mode.");
        return Ok(false);
    }

    let mut query = DatabasePermissionQuery::new(db, &user).channel(&channel);
    if !calculate_channel_permissions(&mut query)
        .await
        .has_channel_permission(ChannelPermission::Video)
    {
        return Ok(false);
    }

    if let Err(refusal) =
        voice_mode_gate(db, &user, &channel, voice_seat_of_identity(identity)).await?
    {
        log::info!("Screen leg {identity} in {channel_id} is refused by the channel's call mode ({refusal:?}).");
        return Ok(false);
    }

    Ok(!AfkGate::resolve(db, &channel, None)
        .await?
        .denies_publishing())
}

/// The call mode a joining connection's token was minted under: its
/// `VOICE_MODE_ATTRIBUTE` as the join event's participant carries it, `None`
/// when the token set none (minted under Automatic). The attribute is set
/// only at the mint and no grant lets a client change it after joining
/// (join-time override: see `VOICE_MODE_ATTRIBUTE`). Read on the two joins
/// only, and the only reader of a participant's attributes in this crate.
/// Pure.
fn minted_mode_of(participant: &ParticipantInfo) -> Option<&str> {
    participant
        .attributes
        .get(VOICE_MODE_ATTRIBUTE)
        .map(String::as_str)
}

/// What the member join's registration check found for a connection: a
/// device whose registration is gone cannot hold a seat, and only `Gone`
/// evicts. Every other answer admits the connection unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeatRegistration {
    /// Not a device-qualified primary ([`registered_device`]): nothing is
    /// read.
    Unchecked,
    /// The device's identity row is there.
    Registered,
    /// The lookup answered NotFound, by error type: the row is gone.
    Gone,
    /// The lookup failed otherwise. Fails OPEN: admitted as before.
    Unread,
}

/// The `(user, device)` a device-qualified PRIMARY identity names: exactly
/// two segments, both non-empty. `None` for a bare identity, for any
/// identity with a third segment (a screen leg among them, read through
/// `participant_leg`), and for an empty segment. Pure.
fn registered_device(identity: &str) -> Option<(&str, &str)> {
    if participant_leg(identity).is_some() {
        return None;
    }
    let user_id = user_id_from_participant_identity(identity);
    let device_id = identity.strip_prefix(user_id)?.strip_prefix(':')?;
    (!user_id.is_empty() && !device_id.is_empty()).then_some((user_id, device_id))
}

/// How an identity-row lookup reads for the registration check: `Ok` is
/// `Registered`, an error whose TYPE is NotFound is `Gone`, and any other
/// error is `Unread`. Pure.
fn registration_of<T>(lookup: &Result<T>) -> SeatRegistration {
    match lookup {
        Ok(_) => SeatRegistration::Registered,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => SeatRegistration::Gone,
        Err(_) => SeatRegistration::Unread,
    }
}

/// The member join's registration check for the connection `identity` in
/// `channel_id`: one point read of the device's identity row, for a
/// device-qualified primary only. An `Unread` is logged at WARN, with the
/// channel and the cause only.
async fn seat_registration(db: &Database, channel_id: &str, identity: &str) -> SeatRegistration {
    let Some((user_id, device_id)) = registered_device(identity) else {
        return SeatRegistration::Unchecked;
    };
    let lookup = db.fetch_e2ee_identity(user_id, device_id).await;
    let registration = registration_of(&lookup);
    if let (Err(error), SeatRegistration::Unread) = (&lookup, registration) {
        log::warn!("Device registration read for a connection in {channel_id} failed ({error}); admitting it unchecked.");
    }
    registration
}

/// Forget this room's screen-leg marker for `user_id`, but only while it
/// still names the leg `sid` (BE-1): a leg whose owner is no longer in this
/// channel left, or stopped publishing. A marker naming another sid belongs
/// to a NEWER leg and is left alone. Nothing else is touched: the owner's
/// flags are scoped to the server, and belong to whichever channel the owner
/// is in now.
///
/// A failed read or delete changes nothing more and is returned, so the
/// webhook answers 500 and LiveKit retries it.
async fn forget_screen_leg_if_current(channel_id: &str, user_id: &str, sid: &str) -> Result<()> {
    if get_screen_leg_sid(channel_id, user_id)
        .await
        .inspect_err(|error| {
            log::error!("Reading the screen-leg marker of {user_id} in {channel_id} failed ({error}); it was left in place.");
        })?
        .as_deref()
        == Some(sid)
    {
        delete_screen_leg(channel_id, user_id)
            .await
            .inspect_err(|error| {
                log::error!("Forgetting the screen-leg marker of {user_id} in {channel_id} failed ({error}).");
            })?;
    }

    Ok(())
}

/// The sids of `recorded` connections (this user's, from
/// `recorded_voice_connections`) that the SFU does not list in `listed`:
/// the connections whose own leave never arrived, which a `Survivor`
/// confirmation deletes (S-3 D-1, WA-R). Only primaries are ever recorded,
/// so a listed leg can never shield or name one. Pure.
///
/// `recorded` must have been read BEFORE `listed` was taken (the WA-R
/// ordering rule): a connection recorded after the listing is then in
/// neither set, so it is never named here.
fn stale_connections(recorded: &[(String, String)], listed: &[ParticipantInfo]) -> Vec<String> {
    recorded
        .iter()
        .filter(|(sid, _)| !listed.iter().any(|participant| &participant.sid == sid))
        .map(|(sid, _)| sid.clone())
        .collect()
}

/// The `joined_at` a `participant_joined` stamps on the voice state it
/// creates: the event's `created_at`, in unix SECONDS, as a timestamp.
///
/// `create_voice_state` stores it as whole milliseconds and
/// `get_voice_state` reads those back, so a whole-second value survives the
/// round trip exactly, and a retried event (the same body, the same
/// `created_at`) compares equal to the state its first attempt wrote
/// ([`retried_join`], WBR-1). Anything finer than a millisecond added here
/// would make that comparison never hold. Pure.
fn event_joined_at(created_at: i64) -> Timestamp {
    Timestamp::UNIX_EPOCH
        .checked_add(Duration::seconds(created_at))
        .unwrap()
}

/// Whether a `participant_joined` for the connection `sid`, whose record
/// answered `false` (the user already holds voice state in the channel), is
/// LiveKit retrying the join that created that state rather than a second
/// connection (AFK S-3 WB-1, WBR-1). `state` is the user's voice state in
/// the channel, `joined_at` this event's ([`event_joined_at`]), and
/// `recorded` the user's `recorded_voice_connections`, both read after `sid`
/// was recorded. Pure.
///
/// - A state decides alone: a retry exactly when its `joined_at` is this
///   event's. Only `create_voice_state` writes `joined_at`, from the event
///   that created the state, and a retry resends that event, so whatever
///   else the record holds (a sibling recorded between the failed attempt
///   and its retry, an over-cap sibling a failed backstop removal left, a
///   stale sid) cannot hide a retry. A state some other event created (a
///   sibling's, a state from before the record existed, a ghost) makes this
///   a second connection, whatever the record holds.
/// - No state: [`retried_first_connection`] decides from the record.
fn retried_join(
    state: Option<&UserVoiceState>,
    joined_at: Timestamp,
    recorded: &[(String, String)],
    sid: &str,
) -> bool {
    match state {
        Some(state) => state.joined_at == joined_at,
        None => retried_first_connection(recorded, sid),
    }
}

/// Whether a `participant_joined` for the connection `sid`, whose record
/// answered `false`, is a retry of the user's FIRST connection when NO voice
/// state is left to compare against (a teardown between the record and the
/// read, or a state missing a key `get_voice_state` needs); [`retried_join`]
/// consults it only then.
/// `recorded` is this user's `recorded_voice_connections`, read after `sid`
/// was recorded. Pure.
///
/// A retry is `sid` as the user's ONLY recorded connection: no other
/// connection can hold the state, so the state is created and the join
/// announced. Any other recorded sid is a sibling. A record without `sid` (a
/// teardown removed it since) is neither, and is not announced.
fn retried_first_connection(recorded: &[(String, String)], sid: &str) -> bool {
    matches!(recorded, [(only, _)] if only == sid)
}

/// The `camera` / `screensharing` / `screen_video` / `is_publishing` flags of
/// `user_id` recomputed from what their SURVIVING connections publish in the
/// SFU's `listed` participants, after the connection `departed_sid` left
/// (S-3 D-1, P2-5). Pure.
///
/// Survivors are the user's listed primaries other than `departed_sid`. A
/// screen leg counts for the survivor it derives from
/// (`screen_leg_identity`), because the leg track handler writes a leg's
/// tracks onto its OWNER's flags; the departed connection's leg does not
/// count unless a survivor shares its identity.
///
/// The source-to-flag mapping is `update_voice_state_tracks`' own: camera
/// (1) sets `camera`, microphone (2) `is_publishing`, screen video (3) both
/// `screensharing` and `screen_video`, screen audio (4) `screensharing`
/// only, and the whisper source (0) nothing. A MUTED track counts as off,
/// as `track_muted` turns its flag off. Every flag is set, so a flag no
/// survivor backs is written `false`. Deriving from the live set also
/// agrees with that function's removal rule, where a screen-audio track
/// going away leaves `screensharing` set while screen video is live.
fn survivor_track_flags(
    listed: &[ParticipantInfo],
    user_id: &str,
    departed_sid: &str,
) -> PartialUserVoiceState {
    let survivors: Vec<&ParticipantInfo> = listed
        .iter()
        .filter(|participant| {
            !is_screen_leg(&participant.identity)
                && user_id_from_participant_identity(&participant.identity) == user_id
                && participant.sid != departed_sid
        })
        .collect();
    let legs = listed.iter().filter(|participant| {
        is_screen_leg(&participant.identity)
            && survivors
                .iter()
                .any(|survivor| screen_leg_identity(&survivor.identity) == participant.identity)
    });

    let (mut camera, mut is_publishing, mut screensharing, mut screen_video) =
        (false, false, false, false);
    for track in survivors
        .iter()
        .copied()
        .chain(legs)
        .flat_map(|participant| &participant.tracks)
        .filter(|track| !track.muted)
    {
        match track.source {
            /* TrackSource::Camera */
            1 => camera = true,
            /* TrackSource::Microphone */
            2 => is_publishing = true,
            /* TrackSource::ScreenShare */
            3 => {
                screensharing = true;
                screen_video = true;
            }
            /* TrackSource::ScreenShareAudio */
            4 => screensharing = true,
            _ => {}
        }
    }

    PartialUserVoiceState {
        camera: Some(camera),
        is_publishing: Some(is_publishing),
        screensharing: Some(screensharing),
        screen_video: Some(screen_video),
        ..Default::default()
    }
}

/// What the join route left waiting for a join of a direct message or group:
/// whether the join answers a ring, and whether the caller pressed the video
/// button.
///
/// CLIENT-CLAIMED, both of them: the join route wrote them down from what
/// the app said about its own join. They grant nothing. `answer` can only
/// keep a join from ringing anybody, and `video` only says how the ring
/// should look.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct JoinMarkers {
    answer: bool,
    video: bool,
}

/// Collect the answer marker and the video hint waiting for `user_id`'s join
/// of `channel_id`, removing both, so each is acted on at most once and
/// neither is left for a later join to pick up.
///
/// With `ring_signals` off (the feature is off, or the channel belongs to a
/// server) nothing is read and both answer `false`.
///
/// Best effort, and it cannot return an error: a marker that could not be
/// read is logged and reads as absent. A failing store can so cost a ring
/// its video look, or let an answer that arrived after the caller left ring
/// as a new call, but it can never stop a ring or fail the webhook.
async fn take_join_markers(ring_signals: bool, channel_id: &str, user_id: &str) -> JoinMarkers {
    if !ring_signals {
        return JoinMarkers::default();
    }

    let answer = match take_call_answer_marker(channel_id, user_id).await {
        Ok(answer) => answer,
        Err(error) => {
            log::error!("Reading the answer marker of a join in {channel_id} failed ({error}); it is read as absent.");
            false
        }
    };
    let video = match take_call_video_hint(channel_id, user_id).await {
        Ok(video) => video,
        Err(error) => {
            log::error!("Reading the video hint of a join in {channel_id} failed ({error}); it is read as absent.");
            false
        }
    };

    JoinMarkers { answer, video }
}

/// The ring record stored for `channel_id`, left in place. Best effort, and
/// it cannot return an error: a failed read is logged and answers `None`, as
/// if no ring were stored.
async fn stored_call_ring(channel_id: &str) -> Option<CallRing> {
    match get_call_ring(channel_id).await {
        Ok(ring) => ring,
        Err(error) => {
            log::error!("Reading the call ring of {channel_id} failed ({error}); it is read as absent.");
            None
        }
    }
}

/// The ring record stored for `channel_id`, removed in the same step: for a
/// call that is over, or a record that belongs to an earlier call. Best
/// effort, and it cannot return an error: a failed removal is logged and
/// answers `None`. A record that could not be removed expires on its own.
async fn take_stored_call_ring(channel_id: &str) -> Option<CallRing> {
    match take_call_ring(channel_id).await {
        Ok(ring) => ring,
        Err(error) => {
            log::error!("Removing the call ring of {channel_id} failed ({error}); it is left to expire.");
            None
        }
    }
}

/// Store `ring` as the ring record of `channel_id`, replacing whatever was
/// there. Best effort, and it cannot return an error: a failed write is
/// logged, and the ring still goes out. Without its record that ring cannot
/// be declined, and the end of its call is announced as it was before ring
/// records existed.
async fn store_call_ring(channel_id: &str, ring: &CallRing) {
    if let Err(error) = set_call_ring(channel_id, ring).await {
        log::error!("Storing the call ring of {channel_id} failed ({error}); the ring goes out without a record.");
    }
}

/// Note that somebody other than its caller has joined the call `ring`
/// started. The mark is a key of its own, named by the call id, and never
/// the record written back: a write-back could overwrite a newer ring, or
/// bring back a record that was just taken. Best effort, and it cannot
/// return an error: a failed write is logged, and the end of the call then
/// reports a ring nobody answered.
async fn note_call_ring_answered(channel_id: &str, ring: &CallRing) {
    if let Err(error) = mark_call_ring_answered(&ring.call_id).await {
        log::error!("Marking the call ring of {channel_id} as answered failed ({error}).");
    }
}

/// Hand one call signal to the push daemon. Best effort, and it cannot
/// return an error: a failed publish is logged, with `what` naming the
/// signal, and nothing else follows from it.
async fn publish_call_signal(amqp: &AMQP, signal: DmCallSignal, what: &str) {
    if let Err(e) = amqp.dm_call_signal(signal).await {
        log::error!("failed to publish call {what} push: {e:?}");
    }
}

/// What a join that leaves the joiner alone in a direct message or group
/// does about ringing.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LoneJoin {
    /// The join answered a ring, and its caller has left since. An answer
    /// never starts a call: nobody is rung and nothing is stored.
    Silent,
    /// The ring already stored is this joiner's own and still ringing. It
    /// goes out again exactly as stored, and nothing is stored.
    RingAgain(CallRing),
    /// A new ring: this record is stored, then the ring goes out with it.
    RingNew(CallRing),
}

/// What the join of `joiner_id`, which leaves them alone in the call, does
/// about ringing. Pure.
///
/// `markers` are what the join route left for this join, `stored` the ring
/// record the channel has now, and `now_unix` the moment of the join.
/// `new_call_id` and `started_at` (that same moment, as the ring push
/// carries it) are used only if a new ring is started.
///
/// - An answer rings nobody, whatever is stored.
/// - Otherwise the stored ring is sent again only when it is this joiner's
///   own, unanswered, and still ringing (`ring_mint_decision`): a webhook
///   delivered twice, or the lone caller reconnecting. It keeps the call id
///   and start time it had, so every device still counts the same ring down
///   from the same moment, and it keeps the video look it had: the hint for
///   it was used up when it was first sent.
/// - Anything else stored is left over from an earlier call, and a new ring
///   replaces it.
fn lone_join(
    markers: JoinMarkers,
    stored: Option<&CallRing>,
    joiner_id: &str,
    new_call_id: String,
    started_at: String,
    now_unix: i64,
    ring_secs: usize,
) -> LoneJoin {
    if markers.answer {
        return LoneJoin::Silent;
    }

    match ring_mint_decision(stored, joiner_id, now_unix, ring_secs) {
        RingMint::Reuse(ring) => LoneJoin::RingAgain(ring),
        RingMint::Mint => LoneJoin::RingNew(CallRing {
            call_id: new_call_id,
            initiator_id: joiner_id.to_string(),
            started_at,
            started_unix: now_unix,
            video: markers.video,
            answered: false,
        }),
    }
}

/// Whether the join of `joiner_id`, into a call somebody else is already in,
/// is the first answer to `ring`: the joiner is not its caller, and nobody
/// has answered it yet. Pure.
///
/// How long ago the ring started plays no part. A call whose ring ran out
/// and was joined later was still answered, and its end must say so.
fn answers_call_ring(ring: &CallRing, joiner_id: &str) -> bool {
    ring.initiator_id != joiner_id && !ring.answered
}

/// Whether the join of `joiner_id`, into a call somebody else is already in,
/// tells the joiner's other devices to stop ringing: the joiner is not the
/// caller of `ring`, and the ring may still be ringing somewhere, which it
/// may until its length and the grace for slow devices have both run out.
/// Pure.
///
/// Whether somebody has already answered plays no part. In a group, a third
/// member who answers after the second still has other devices ringing. So
/// the window is asked about the ring as if nobody had answered it.
fn answered_elsewhere_applies(
    ring: &CallRing,
    joiner_id: &str,
    now_unix: i64,
    ring_secs: usize,
) -> bool {
    let unanswered = CallRing {
        answered: false,
        ..ring.clone()
    };

    ring.initiator_id != joiner_id && ring_window_open(&unanswered, now_unix, ring_secs)
}

/// The ring push for `ring`, sent to everyone in the conversation but its
/// caller. It carries the record's own call id and start time, never "now",
/// so a ring sent a second time is the same ring to every device. Pure.
fn ring_signal(ring: &CallRing, channel_id: &str) -> DmCallSignal {
    DmCallSignal {
        initiator_id: ring.initiator_id.clone(),
        channel_id: channel_id.to_string(),
        started_at: Some(ring.started_at.clone()),
        ended: false,
        recipients: None,
        call_id: Some(ring.call_id.clone()),
        reason: None,
        video: ring.video.then_some(true),
    }
}

/// The signal that stops `ring` ringing on the other devices of `joiner_id`,
/// who has just joined the call. Pure.
///
/// The push daemon never delivers a call signal to the user named as its
/// initiator, and delivers this one only to the users it names. So the
/// initiator stays the ring's caller, and the joiner is the one recipient:
/// named as initiator, the joiner would be the one user it cannot reach.
fn answered_elsewhere_signal(ring: &CallRing, channel_id: &str, joiner_id: &str) -> DmCallSignal {
    DmCallSignal {
        initiator_id: ring.initiator_id.clone(),
        channel_id: channel_id.to_string(),
        started_at: None,
        ended: true,
        recipients: Some(vec![joiner_id.to_string()]),
        call_id: Some(ring.call_id.clone()),
        reason: Some(CALL_REASON_ANSWERED_ELSEWHERE.to_string()),
        video: None,
    }
}

/// The end push for the call `ring` started, sent to everyone in the
/// conversation but its caller. Pure.
///
/// It is addressed from the ring's caller, whoever was the last to leave,
/// and names the ring. A ring nobody but the caller ever joined was
/// cancelled; anything else ended.
fn call_ended_signal(ring: &CallRing, channel_id: &str) -> DmCallSignal {
    let reason = if ring.answered {
        CALL_REASON_ENDED
    } else {
        CALL_REASON_CANCELLED
    };

    DmCallSignal {
        initiator_id: ring.initiator_id.clone(),
        channel_id: channel_id.to_string(),
        started_at: None,
        ended: true,
        recipients: None,
        call_id: Some(ring.call_id.clone()),
        reason: Some(reason.to_string()),
        video: None,
    }
}

#[cfg(test)]
mod tests {
    /// This file as it ships: everything above its test module.
    fn shipping() -> &'static str {
        const SOURCE: &str = include_str!("api.rs");
        let tests_at = SOURCE
            .find("#[cfg(test)]\nmod tests")
            .expect("api.rs has a test module");
        &SOURCE[..tests_at]
    }

    /// The shipping code with every comment cut out, whole-line and trailing
    /// ([`without_comments`]), so a comment can neither satisfy nor trip a
    /// pin (merge slice S6B-4: only whole-line comments used to be dropped).
    fn code() -> String {
        without_comments(shipping())
    }

    /// `source` with its comments cut out, as delta's
    /// `util::test::without_comments` does it (this crate cannot reach that
    /// one): `// ...` to the end of the line, whole-line or trailing (doc
    /// comments too), and `/* ... */` blocks, nested as Rust nests them.
    /// Newlines stay, so the line structure survives. Literals are copied as
    /// they are, so a `//` or `/*` inside one (a URL) is not taken for a
    /// comment: strings and byte strings with their escapes, raw strings
    /// (`r"..."`, `r#"..."#`, raw byte and raw C strings `br"..."`,
    /// `cr#"..."#` among them, HD re-audit HDA-8), and char literals (`'"'`,
    /// `'\''`, longer escapes), told from a lifetime by their closing quote.
    fn without_comments(source: &str) -> String {
        fn is_ident(c: char) -> bool {
            c.is_alphanumeric() || c == '_'
        }

        let chars: Vec<char> = source.chars().collect();
        let char_at = |at: usize| chars.get(at).copied();
        let mut out = String::with_capacity(source.len());
        let mut at = 0;

        while let Some(c) = char_at(at) {
            match (c, char_at(at + 1)) {
                ('/', Some('/')) => {
                    while char_at(at).is_some_and(|c| c != '\n') {
                        at += 1;
                    }
                }
                ('/', Some('*')) => {
                    let mut depth = 0usize;
                    loop {
                        match (char_at(at), char_at(at + 1)) {
                            (Some('/'), Some('*')) => {
                                depth += 1;
                                at += 2;
                            }
                            (Some('*'), Some('/')) => {
                                depth -= 1;
                                at += 2;
                                if depth == 0 {
                                    break;
                                }
                            }
                            (Some('\n'), _) => {
                                out.push('\n');
                                at += 1;
                            }
                            (Some(_), _) => at += 1,
                            (None, _) => panic!("an unclosed /* comment"),
                        }
                    }
                }
                ('"', _) => {
                    out.push('"');
                    at += 1;
                    loop {
                        let c = char_at(at).expect("an unclosed string literal");
                        out.push(c);
                        at += 1;
                        match c {
                            '\\' => {
                                out.push(char_at(at).expect("an unclosed string literal"));
                                at += 1;
                            }
                            '"' => break,
                            _ => {}
                        }
                    }
                }
                ('r', _)
                    if at == 0
                        || !is_ident(chars[at - 1])
                        || (matches!(chars[at - 1], 'b' | 'c')
                            && (at == 1 || !is_ident(chars[at - 2]))) =>
                {
                    let mut quote = at + 1;
                    while char_at(quote) == Some('#') {
                        quote += 1;
                    }
                    if char_at(quote) != Some('"') {
                        // `r` starting an identifier, or a raw identifier `r#name`
                        out.push('r');
                        at += 1;
                        continue;
                    }
                    // The closing quote, followed by as many `#` as opened it
                    let hashes = quote - at - 1;
                    let mut close = quote + 1;
                    while !(char_at(close).expect("an unclosed raw string literal") == '"'
                        && (1..=hashes).all(|offset| char_at(close + offset) == Some('#')))
                    {
                        close += 1;
                    }
                    let end = close + hashes + 1;
                    out.extend(&chars[at..end]);
                    at = end;
                }
                ('\'', Some('\\')) => {
                    // An escaped char literal: `'\''`, `'\\'` and longer escapes
                    let close = (at + 3..chars.len())
                        .find(|&close| chars[close] == '\'')
                        .expect("an unclosed char literal");
                    out.extend(&chars[at..=close]);
                    at = close + 1;
                }
                ('\'', Some(_)) if char_at(at + 2) == Some('\'') => {
                    // A plain char literal, `'"'` included
                    out.extend(&chars[at..at + 3]);
                    at += 3;
                }
                _ => {
                    // Everything else, a lifetime's `'` included
                    out.push(c);
                    at += 1;
                }
            }
        }

        out
    }

    /// `without_comments` cuts whole-line, trailing and block comments and
    /// nothing else: code and literals (a `//` in a URL) stay, and so do the
    /// lines.
    #[test]
    fn without_comments_cuts_trailing_comments_too() {
        let source = concat!(
            "keep(1);\n",
            "    // gone(1);\n",
            "/// gone(2);\n",
            "keep(2); /* gone(3); */ keep(3);\n",
            "keep(4).await?; // gone(4) trailing\n",
            "/* outer /* gone(5); */ gone(6); */ keep(5);\n",
            "let url = \"http://127.0.0.1:1\"; keep(6); // gone(7);\n",
            "let raw = r#\"a // \"quoted\" /* b\"#; keep(7);\n",
            "let quote = '\"'; let tick = '\\''; keep(8); // gone(8);\n",
            "fn f<'a>(x: &'a str) -> &'a str { x } // gone(9);\n",
        );
        let code = without_comments(source);
        assert!(!code.contains("gone("), "{code}");
        for kept in 1..=8 {
            assert!(code.contains(&format!("keep({kept})")), "{code}");
        }
        for literal in [
            "\"http://127.0.0.1:1\"",
            "r#\"a // \"quoted\" /* b\"#",
            "'\"'",
            "'\\''",
            "fn f<'a>(x: &'a str) -> &'a str { x }",
        ] {
            assert!(code.contains(literal), "`{literal}` lost: {code}");
        }
        assert_eq!(code.lines().count(), source.lines().count());
    }

    /// HD re-audit HDA-8: a raw C string is a raw string. Read as a plain
    /// string, `cr"C:\"` would escape its own closing quote and run on, so
    /// the comment after it would be kept and the code after the next quote
    /// cut. Control: `c` dropped from the raw prefixes (this goes red).
    #[test]
    fn without_comments_reads_raw_c_strings_as_raw() {
        let source = concat!(
            "let path = cr\"C:\\\"; keep(1); // gone(1)\n",
            "let hashed = cr#\"a \"b // c\"#; keep(2); // gone(2)\n",
            "let cr = 1; let plain = c\"d // e\"; keep(3); // gone(3)\n",
        );
        let code = without_comments(source);
        assert!(!code.contains("gone("), "{code}");
        for kept in 1..=3 {
            assert!(code.contains(&format!("keep({kept})")), "{code}");
        }
        for literal in [
            "cr\"C:\\\"",
            "cr#\"a \"b // c\"#",
            "let cr = 1;",
            "c\"d // e\"",
        ] {
            assert!(code.contains(literal), "`{literal}` lost: {code}");
        }
        assert_eq!(code.lines().count(), source.lines().count());
    }

    /// [`code`] with ALL whitespace removed, for call-shape pins that must
    /// not depend on how rustfmt wraps a call.
    fn dense() -> String {
        code().split_whitespace().collect()
    }

    /// The body of the MEMBER arm for `event`, between its braces, with
    /// whitespace collapsed to single spaces. The member arm is the LAST
    /// `"<event>" =>` arm in the file; the first belongs to the screen-leg
    /// branch.
    fn member_arm(event: &str) -> String {
        let code = code();
        let arm = code
            .rfind(&format!("\"{event}\" => {}", '\u{7b}'))
            .unwrap_or_else(|| panic!("the member {event} arm"));
        let open = arm + code[arm..].find('\u{7b}').unwrap();
        let mut depth = 0i64;
        let mut body_end = None;
        for (i, ch) in code[open..].char_indices() {
            match ch {
                '\u{7b}' => depth += 1,
                '\u{7d}' => {
                    depth -= 1;
                    if depth == 0 {
                        body_end = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        code[open + 1..body_end.expect("a closed arm")]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The position of the ONE occurrence of `needle` in `body`.
    fn once(body: &str, needle: &str) -> usize {
        assert_eq!(
            body.matches(needle).count(),
            1,
            "expected exactly one `{needle}`: {body}"
        );
        body.find(needle).unwrap()
    }

    /// The argument lists of every call to `callee` (which ends in `(`) in
    /// the whitespace-free `dense` text, each split on its commas.
    fn call_args(dense: &str, callee: &str) -> Vec<Vec<String>> {
        dense
            .match_indices(callee)
            .map(|(at, _)| {
                let args = &dense[at + callee.len()..];
                let close = args.find(')').expect("a closed call");
                args[..close].split(',').map(str::to_string).collect()
            })
            .collect()
    }

    /// M4-b (Wave 5b-2), narrowed by AFK S-3 D-1: the MEMBER
    /// `participant_left` arm publishes its `VoiceChannelLeave` under exactly
    /// ONE condition, `leave == ConnectionLeave::Last` — the user's last
    /// connection in the channel left. A surviving connection of the same
    /// user withholds it, since the user is still in the call; nothing else
    /// may, and no early `return` may skip it.
    ///
    /// Mutations this catches: the Leave put back under any other
    /// conditional (the old `moved_from` check, or any other), which brings
    /// back the ghost a move left on every other client's roster when no
    /// destination join followed; and the Leave made unconditional again,
    /// which would announce a departure for a user whose other device is
    /// still connected. The `?`s ahead of it are deliberate: a failed
    /// teardown or confirmation answers 500 and LiveKit retries the webhook.
    #[test]
    fn a_member_leave_is_always_published() {
        assert!(
            !shipping().contains("moved_from"),
            "the moved_from marker is back in the ingress"
        );

        let body = member_arm("participant_left");
        let leave = body
            .find("EventV1::VoiceChannelLeave")
            .expect("the member arm must publish a VoiceChannelLeave");
        let before = &body[..leave];

        // The braces still open at the Leave: exactly one, and the text that
        // opens it (back to the previous statement boundary) is the `Last`
        // condition and nothing else.
        let mut open = Vec::new();
        for (i, ch) in before.char_indices() {
            match ch {
                '\u{7b}' => open.push(i),
                '\u{7d}' => {
                    open.pop().expect("balanced braces");
                }
                _ => {}
            }
        }
        assert_eq!(
            open.len(),
            1,
            "the Leave must sit exactly one block deep, under the `Last` \
             condition alone: {body}"
        );
        let opener = open[0];
        let from = before[..opener]
            .rfind([';', '\u{7b}', '\u{7d}'])
            .map_or(0, |at| at + 1);
        assert_eq!(
            before[from..opener].trim(),
            "if leave == ConnectionLeave::Last",
            "the ONLY condition allowed on the Leave is the `Last` answer: {body}"
        );
        assert!(
            !before.contains("return"),
            "nothing before the Leave may return early and skip it: {body}"
        );

        assert!(
            body[leave..].starts_with(
                "EventV1::VoiceChannelLeave \u{7b} id: channel_id.clone(), \
                 user: user_id.clone(), \u{7d} .p(channel_id.clone()) .await;"
            ),
            "the Leave must be published to the channel it names: {body}"
        );
    }

    /// WA-R ordering rule (S-3 WA-1): a `Survivor` answer is confirmed by
    /// reading the record FIRST and listing the SFU AFTER. Mutation this
    /// catches: the listing moved ahead of the record read, which names a
    /// sibling that records in between as stale and deletes it while live.
    #[test]
    fn a_member_leave_reads_the_record_before_listing_the_sfu() {
        let body = member_arm("participant_left");
        let recorded = once(&body, "recorded_voice_connections(");
        let listed = once(&body, "list_participants_reported(");
        assert!(
            recorded < listed,
            "the record must be read BEFORE the SFU listing: {body}"
        );
        // The stale set is what the set delete is handed.
        let stale = once(&body, "stale_connections(&recorded, &listed)");
        let deleted = once(&body, "delete_voice_connections(&channel, user_id, &stale)");
        assert!(listed < stale && stale < deleted, "{body}");
    }

    /// WB-4 (the Wave B audit's N3): the `Survivor` confirmation propagates a
    /// failed record read AND a failed listing with `?`, so the webhook
    /// answers 500 and LiveKit retries it. Mutations this catches: either
    /// call's `?` swapped for `.unwrap_or_default()`, which compiles. A
    /// failed listing then reads as an empty room, every recorded sibling as
    /// stale, and the set delete tears a live sibling down (WA-1 again). A
    /// failed record read reads as nothing recorded, which keeps the stale
    /// sid the confirmation exists to find.
    #[test]
    fn a_member_leave_propagates_a_failed_record_read_or_listing() {
        let body = member_arm("participant_left");
        once(
            &body,
            "let recorded = recorded_voice_connections(&channel, user_id).await?;",
        );
        once(
            &body,
            "let listed = voice_client .list_participants_reported(node, channel_id) \
             .await? .unwrap_or_default();",
        );
    }

    /// RA2-1: the leave path never tears the WHOLE user down, since it is
    /// decided by an SFU listing that a later sibling is absent from.
    /// Mutation this catches: the stale delete swapped for the whole-user
    /// `delete_voice_state`, which erases a sibling recorded after the
    /// listing (WA-1).
    #[test]
    fn a_member_leave_never_tears_down_the_whole_user() {
        let body = member_arm("participant_left");
        assert!(
            !body.contains("delete_voice_state("),
            "no whole-user teardown on the leave path: {body}"
        );
        once(&body, "delete_voice_connection(&channel, user_id, sid)");
    }

    /// P2-4: the leave path does not HDEL the identity mapping. The script
    /// drops it on `Last`, and on `Survivor` has re-pointed it at the
    /// surviving connection, which an HDEL would undo. Mutation this
    /// catches: the old unconditional `delete_voice_participant_identity`
    /// put back.
    #[test]
    fn a_member_leave_never_drops_the_identity_mapping() {
        let body = member_arm("participant_left");
        assert!(
            !body.contains("delete_voice_participant_identity("),
            "the leave path must not HDEL the mapping: {body}"
        );
    }

    /// D-7 / P2-5: the connection-scoped remote-control release runs BEFORE
    /// the teardown, so it still runs when the teardown's `?` fails, and the
    /// whole-user release is never what a single connection's leave runs: it
    /// appears once, after the `Survivor` confirmation's set delete (WB-10,
    /// pinned in full below). Mutations this catches: the release moved after
    /// `delete_voice_connection`, and the whole-user release put back at the
    /// top of the arm, which ends a controller grant held by the user's
    /// OTHER, still-live connection.
    #[test]
    fn a_member_leave_releases_remote_control_before_the_teardown() {
        let body = member_arm("participant_left");
        let release = once(&body, "release_remote_control_for_connection(");
        let teardown = once(&body, "delete_voice_connection(");
        assert!(
            release < teardown,
            "the release must run before the teardown: {body}"
        );
        let whole_user = once(&body, "release_remote_control_for_user(");
        let set_delete = once(&body, "delete_voice_connections(&channel, user_id, &stale)");
        assert!(
            set_delete < whole_user,
            "the whole-user release runs only after the set delete: {body}"
        );
    }

    /// WB-10: when the `Survivor` confirmation's set delete answers `Last`,
    /// no connection of the user is left, so the WHOLE-USER release runs
    /// (with a revoke), under that condition alone and right after the set
    /// delete. The per-connection release at the top of the arm ends a
    /// controller grant only when the departing connection held it; one held
    /// by a stale connection would otherwise outlive the user. Mutations this
    /// catches: the release dropped, run without the `Last` condition (which
    /// ends grants of a user still in the call), and told the participant is
    /// already gone (which skips the revoke).
    #[test]
    fn a_survivor_confirmed_as_last_releases_remote_control_for_the_whole_user() {
        let body = member_arm("participant_left");
        once(
            &body,
            "leave = delete_voice_connections(&channel, user_id, &stale).await?; \
             if leave == ConnectionLeave::Last \u{7b} \
             revolt_database::voice::remote_control::release_remote_control_for_user( \
             db, voice_client, &channel, user_id, \"participant_left\", false, ) .await; \
             \u{7d} \u{7d}",
        );
    }

    /// WBR-2: once the join is announced, nothing in the member join may
    /// answer 500, since the retry would announce it again (a Move as a
    /// Join), ring again and re-run the cap backstop after the announce. The
    /// ring's roster read is matched, never `?`-propagated, and its failure
    /// is reported through `to_internal_error` (ERROR + Sentry). Mutation
    /// this catches: `get_voice_channel_members(&channel).await?` put back.
    #[test]
    fn nothing_after_the_join_announce_answers_500() {
        let body = member_arm("participant_joined");
        let announce = once(
            &body,
            "if let Some(source_channel) = get_user_moved_to_voice(channel_id, user_id).await? \u{7b}",
        );
        let after = &body[announce..];
        let after = &after[after.find('\u{7b}').unwrap()..];
        assert!(
            !after.contains(".await?") && !after.contains(")?"),
            "a `?` after the announce answers 500 and re-announces on retry: {after}"
        );
        let read = once(
            after,
            "match get_voice_channel_members(&channel).await \u{7b} Ok(members) => \u{7b}",
        );
        let failed = once(after, "Err(error) => \u{7b}");
        let reported = once(after, "let _ = Err::<(), _>(error).to_internal_error();");
        assert!(read < failed && failed < reported, "{after}");
    }

    /// The leg cleanup on a leave addresses ONLY the leg derived from the
    /// event identity. A bare `{user}` reconnect reuses the identity, so
    /// evicting the event identity itself on a late leave would kick the new
    /// live connection. Mutation this catches: the cleanup addressed to
    /// `identity`.
    #[test]
    fn a_member_leave_evicts_only_the_screen_leg() {
        let body = member_arm("participant_left");
        let dense: String = body.split_whitespace().collect();
        once(&dense, "remove_identity_if_present(");
        once(
            &dense,
            "remove_identity_if_present(node,&screen_leg_identity(identity),channel_id)",
        );
        assert!(
            !dense.contains("remove_connection_if_present("),
            "a leave evicts no primary: {body}"
        );
    }

    /// D-3: the Connect re-check runs FIRST in the member join, before the
    /// mapping, the record or the voice state is written, and a refused
    /// connection RETURNS once evicted (AFK S-3 S6B-4): the refused branch
    /// ends in the one `return Ok(EmptyResponse);` between the guard and
    /// the record. Mutations this catches: the re-check moved after
    /// `set_voice_participant_identity`, which leaves a refused connection's
    /// mapping behind; that `return` deleted, which lets a refused
    /// connection (a banned user's pre-ban token) fall through to be
    /// recorded, announced with `VoiceChannelJoin` and rung, and left as a
    /// ghost if its leave is processed first.
    #[test]
    fn a_member_join_rechecks_connect_before_writing_anything() {
        let body = member_arm("participant_joined");
        let recheck = once(&body, "voice_connect_still_allowed(");
        for write in [
            "set_voice_participant_identity(",
            "record_voice_connection(",
            "create_voice_state(",
        ] {
            assert!(
                recheck < once(&body, write),
                "the Connect re-check must precede `{write}`: {body}"
            );
        }
        let refused = once(&body, "if !allowed \u{7b}");
        // The registration check follows the refused branch and has a return
        // of its own (pinned in `the_registration_check_evicts_and_returns`),
        // so the refused branch's one return is counted up to it.
        let registration = once(&body, "seat_registration(");
        let record = once(&body, "record_voice_connection(");
        assert!(refused < registration && registration < record, "{body}");
        assert_eq!(
            body[refused..registration]
                .matches("return Ok(EmptyResponse); \u{7d}")
                .count(),
            1,
            "the refused branch must return before the record: {body}"
        );
    }

    /// DS-2: a failed Connect re-check fails CLOSED — the connection is
    /// treated exactly as a refused one. Mutation this catches: the error
    /// arm answering `true`, which admits every connection while the
    /// permission read is failing.
    #[test]
    fn a_failed_connect_recheck_fails_closed() {
        let body = member_arm("participant_joined");
        let recheck = once(&body, "voice_connect_still_allowed(");
        let guard = once(&body, "if !allowed \u{7b}");
        let decision = &body[recheck..guard];
        assert!(
            decision.contains("Ok(allowed) => allowed, Err(error) => \u{7b}"),
            "{decision}"
        );
        assert!(
            decision.trim_end().ends_with("false \u{7d} \u{7d};"),
            "a failed re-check must answer `false` (evict): {decision}"
        );
    }

    /// The member join's registration check: its own check, after the
    /// Connect re-check's refused branch and before the record and the
    /// mapping are written, handed the EVENT identity. It evicts only on
    /// `Gone`, by that identity, propagating the eviction's error, and
    /// returns before anything is written. What `seat_registration` answers
    /// is pinned by value in `the_registration_check_reads_the_identity_row`.
    /// Mutations this catches: the guard widened past `Gone` (`!=
    /// SeatRegistration::Registered`, which evicts on a failed read and so
    /// fails closed); the check handed `user_id` or moved after
    /// `record_voice_connection` / `set_voice_participant_identity`; the
    /// eviction's error discarded (`let _ =`); and the `return` deleted,
    /// which records and announces an evicted connection.
    #[test]
    fn the_registration_check_evicts_and_returns() {
        let body = member_arm("participant_joined");
        let refused = once(&body, "if !allowed \u{7b}");
        let check = once(
            &body,
            "if seat_registration(db, channel_id, identity).await == SeatRegistration::Gone \u{7b}",
        );
        let record = once(&body, "record_voice_connection(");
        let mapping = once(&body, "set_voice_participant_identity(");
        assert!(
            refused < check && check < record && check < mapping,
            "{body}"
        );
        let end = check
            + body[check..]
                .find("return Ok(EmptyResponse); \u{7d}")
                .expect("the registration check returns");
        assert!(
            end < record,
            "the registration check must return before the record: {body}"
        );
        let branch = &body[check..end];
        once(
            branch,
            "voice_client .remove_connection_if_present(node, identity, channel_id) .await?;",
        );
        for banned in [
            "let _ = voice_client",
            "remove_identity(",
            "record_",
            "set_voice_",
            "create_voice_state(",
            "EventV1::",
        ] {
            assert!(
                !branch.contains(banned),
                "the registration check's eviction must write nothing and propagate its error \
                 (`{banned}`): {branch}"
            );
        }
        assert_eq!(
            dense().matches("seat_registration(").count(),
            2,
            "one definition and one call"
        );
    }

    /// D-1 / F-15, amended by WB-1: only a FIRST connection
    /// (`record_voice_connection` answered `true`) resets the flags. A retry
    /// of it reads the state its first attempt wrote, and creates one only
    /// when none exists; a second connection never reaches the reset.
    /// Mutations this catches: `create_voice_state` run unconditionally,
    /// which resets a live sibling's camera/share/mic flags on every extra
    /// device, and run on the retry path, which wipes the flags track events
    /// set since the first attempt.
    #[test]
    fn a_member_join_resets_state_only_for_the_first_connection() {
        let body = member_arm("participant_joined");
        let record = once(
            &body,
            "let first_connection = record_voice_connection(&channel, user_id, sid, identity).await?;",
        );
        let first = once(
            &body,
            "let existing_state = if first_connection \u{7b} None \u{7d} else \u{7b}",
        );
        let reuse = once(
            &body,
            "let state = get_voice_state(&channel, user_id).await?;",
        );
        once(&body, "return Ok(EmptyResponse); \u{7d} state \u{7d};");
        let create = once(
            &body,
            "let voice_state = match existing_state \u{7b} \
             Some(voice_state) => voice_state, \
             None => create_voice_state(&channel, user_id, joined_at).await?, \u{7d};",
        );
        once(&body, "create_voice_state(");
        let backstop = once(&body, "video_roster_over_cap(");
        assert!(
            record < first && first < reuse && reuse < create && create < backstop,
            "the state is created only when none was read, before the \
             backstop: {body}"
        );
    }

    /// WB-1 as amended by WBR-1: a `false` record answer is decided by
    /// `retried_join`, handed the state, THIS event's `joined_at` (the one
    /// `event_joined_at` derives, the value `create_voice_state` stores), the
    /// record and the sid. A retry runs the cap backstop and is announced.
    /// Only a second connection returns early, and that is the ONLY early
    /// return between the record and the backstop. Mutations this catches:
    /// the unconditional early return restored (`if !first_connection`), the
    /// decision inverted at the call site, and the route deciding by
    /// `retried_first_connection` alone, which reads a retry with anything
    /// else recorded as a sibling (the re-audit's residuals a, b and c-prime)
    /// and a legacy or ghost state as a retry (residual c).
    ///
    /// The pinned decision gained one statement, ahead of the sibling's
    /// return and changing nothing about when it returns: the second
    /// connection drains the answer marker and the video hint its join
    /// left. This exit is the one an answer pressed on a second device
    /// takes, and without the drain its marker would outlive the call and
    /// keep that user's own next call from ringing (pinned for every exit in
    /// `every_exit_of_the_member_join_drains_the_markers`). It is still the
    /// only `return` between the record and the backstop.
    #[test]
    fn a_retried_first_join_is_announced_and_runs_the_backstop() {
        let body = member_arm("participant_joined");
        let stamped = once(&body, "let joined_at = event_joined_at(event.created_at);");
        assert_eq!(body.matches("let joined_at").count(), 1, "{body}");
        let record = once(
            &body,
            "let first_connection = record_voice_connection(&channel, user_id, sid, identity).await?;",
        );
        let decision = once(
            &body,
            "let existing_state = if first_connection \u{7b} None \u{7d} else \u{7b} \
             let recorded = recorded_voice_connections(&channel, user_id).await?; \
             let state = get_voice_state(&channel, user_id).await?; \
             if !retried_join(state.as_ref(), joined_at, &recorded, sid) \u{7b} \
             take_join_markers(ring_signals, channel_id, user_id).await; \
             return Ok(EmptyResponse); \u{7d} \
             state \u{7d};",
        );
        assert!(
            !body.contains("retried_first_connection("),
            "the route decides through `retried_join` only: {body}"
        );
        assert!(stamped < record, "{body}");
        let backstop = once(&body, "video_roster_over_cap(");
        let announce = once(&body, "EventV1::VoiceChannelJoin");
        assert!(
            record < decision && decision < backstop && backstop < announce,
            "{body}"
        );
        assert_eq!(
            body[record..backstop].matches("return").count(),
            1,
            "the sibling return is the only exit between the record and the \
             backstop: {body}"
        );
    }

    /// WB-3: both caps are per USER. When the backstop's teardown of THIS
    /// connection answers `Survivor` (a sibling recorded meanwhile), the user
    /// is removed from the channel by `remove_user_from_voice_channel`, the
    /// ordering-rule removal, and nothing is announced. Mutation this
    /// catches: the `Survivor` arm emptied, which leaves the sibling in the
    /// call over the cap and never announced.
    #[test]
    fn the_cap_backstop_removes_the_user_when_a_sibling_survives() {
        let body = member_arm("participant_joined");
        let backstop = once(&body, "video_roster_over_cap(");
        let evict = backstop
            + body[backstop..]
                .find("remove_connection_if_present(node, identity, channel_id) .await?;")
                .expect("the backstop evicts this connection");
        let teardown = once(
            &body,
            "match delete_voice_connection(&channel, user_id, sid).await? \u{7b} \
             ConnectionLeave::Last => \u{7b}\u{7d} ConnectionLeave::Survivor => \u{7b} \
             remove_user_from_voice_channel(db, voice_client, &channel, user_id).await?; \
             \u{7d} \u{7d}",
        );
        let removal = once(&body, "remove_user_from_voice_channel(");
        let exit = teardown
            + body[teardown..]
                .find("return Ok(EmptyResponse);")
                .expect("the backstop returns");
        let announce = once(&body, "EventV1::VoiceChannelJoin");
        assert!(
            backstop < evict
                && evict < teardown
                && teardown < removal
                && removal < exit
                && exit < announce,
            "{body}"
        );
        assert!(
            !body[backstop..exit].contains("EventV1::"),
            "the backstop announces nothing: {body}"
        );
        assert!(
            !body.contains("delete_voice_state("),
            "no whole-user teardown on the join path: {body}"
        );
    }

    /// No ingress path resolves a connection through the identity mapping,
    /// which names at most one connection of the user (S-3 D-1/D-2): every
    /// remedy addresses the event's own identity, and the one whole-user
    /// removal goes through `remove_user_from_voice_channel`, which reads
    /// the record BEFORE it lists the SFU (the WA-R ordering rule). Mutations
    /// this catches: a mapping read put back (`get_voice_participant_identity`),
    /// and a direct `remove_user_if_present` / `remove_user_if_present_sids`
    /// call, which lists and evicts with no record read ahead of it. (The
    /// methods this test used to ban, `VoiceClient::remove_user` and
    /// `mute_track`, no longer exist, so banning them here pinned nothing.)
    #[test]
    fn no_ingress_path_resolves_a_connection_through_the_mapping() {
        let dense = dense();
        assert!(
            !dense.contains("get_voice_participant_identity("),
            "a mapping read is back"
        );
        assert!(
            !dense.contains("remove_user_if_present"),
            "a direct whole-user SFU removal is back"
        );
    }

    /// Every SFU call goes behind `VoiceClient` (S-3 D-2/D-5: its timeout and
    /// breaker). `RoomClient.client` is private now, so the old route to the
    /// raw client is closed; what is left is this crate building its own
    /// LiveKit room client. Mutations this catches: a `RoomClient` named here,
    /// and a raw `remove_participant` call.
    #[test]
    fn no_ingress_path_calls_the_room_client_directly() {
        let dense = dense();
        assert!(!dense.contains("RoomClient"), "a raw room client is back");
        assert!(
            !dense.contains(".remove_participant("),
            "a raw `remove_participant` is back"
        );
    }

    /// S-3 D-2/SR-2: every connection eviction and every track mute addresses
    /// the EVENT `identity`, and an eviction's failure is never discarded (it
    /// answers 500, so LiveKit retries). Mutations this catches: a mute
    /// addressed to `user_id`, and an eviction whose error is dropped. The
    /// fourth eviction is the screen-leg join's BE-3 refusal, whose leg must
    /// not stay live on a revoked grant; the fifth to seventh are the leg's
    /// orphan ejects (Wave 4j: the join's BE-1 and voice-state checks, and a
    /// track going live with its owner elsewhere), whose leg would otherwise
    /// stay live with nothing left to catch it; the eighth is the member
    /// join's registration check; the ninth and tenth are the member and leg
    /// joins of a room whose channel is gone; the eleventh removes a
    /// participant that is no user on its join, ahead of both arms (pinned in
    /// `a_participant_that_is_no_user_is_removed_before_its_identity_is_read`;
    /// the count went from ten to eleven when that removal was added). The
    /// one leg eject still best-effort, the limits disconnect's
    /// `remove_identity`, is not counted.
    #[test]
    fn every_ingress_enforcement_addresses_the_event_identity() {
        let dense = dense();
        let removals = call_args(&dense, "remove_connection_if_present(");
        let mutes = call_args(&dense, "mute_track_identity(");
        assert_eq!(
            removals.len(),
            11,
            "the three member eviction sites, the leg's BE-3 eviction, its \
             three orphan ejects, the member join's registration check, \
             the two gone-channel evictions and the removal of a participant \
             that is no user"
        );
        assert_eq!(mutes.len(), 4, "two leg mutes and two member mutes");
        for args in removals.iter().chain(&mutes) {
            assert_eq!(args[1], "identity", "{args:?}");
        }
        assert_eq!(
            dense
                .matches("remove_connection_if_present(node,identity,channel_id).await?;")
                .count(),
            removals.len(),
            "every eviction must propagate its error"
        );
    }

    /// Every shipping source of this crate, found on disk so a file added
    /// later is scanned too: `(path under src, text above its test module
    /// with every comment cut out)`. Trailing comments too (merge slice
    /// S6B-4): lens B's RECON4C, `voice_session_key(room)` commented out
    /// behind code on the same line, used to pass the pins below.
    fn crate_shipping_sources() -> Vec<(String, String)> {
        let root = std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/src"));
        let mut pending = vec![root.clone()];
        let mut files = Vec::new();
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).expect("a readable source directory") {
                let path = entry.expect("a directory entry").path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    let text = std::fs::read_to_string(&path).expect("a readable source");
                    let shipping = match text.find("#[cfg(test)]\nmod ") {
                        Some(at) => &text[..at],
                        None => &text[..],
                    };
                    let code = without_comments(shipping);
                    let rel = path
                        .strip_prefix(&root)
                        .expect("a source under src")
                        .to_string_lossy()
                        .replace('\\', "/");
                    files.push((rel, code));
                }
            }
        }
        files.sort();
        // Found AND non-empty (merge slice M2B-9): a split that cut a known
        // file's shipping text down to nothing would let every scan over it
        // pass while asserting over nothing. Each of these three has a
        // `fn ` well above its test module.
        for known in ["api.rs", "reconcile.rs", "main.rs"] {
            let code = files
                .iter()
                .find(|(rel, _)| rel == known)
                .map(|(_, code)| code.as_str())
                .unwrap_or_else(|| panic!("the crate scan missed {known}: asserting over nothing"));
            assert!(
                code.contains("fn "),
                "the crate scan found no shipping code in {known}: asserting over nothing"
            );
        }
        files
    }

    /// Merge slice P2A-4: the D-3 re-check is handed the EVENT identity, the
    /// one LiveKit reports for this connection, as the identity a move
    /// admission must name. Never `user_id`, which would let any device of a
    /// moved user (or a bare seat when a device seat was moved) ride one
    /// device's admission, and never a mapping read, which names whatever
    /// connection wrote the mapping last. Mutations this catches: `user_id`
    /// (or anything else) passed as the fourth argument, and `identity`
    /// rebound in the member join before the re-check.
    #[test]
    fn the_connect_recheck_admits_by_the_event_identity() {
        let dense = dense();
        let calls = call_args(&dense, "voice_connect_still_allowed(");
        assert_eq!(calls.len(), 1, "one Connect re-check: {calls:?}");
        assert_eq!(
            calls[0],
            ["db", "channel_id", "user_id", "identity", "minted_mode"],
            "the re-check must be handed the event identity (and, FA-M1, the minted mode)"
        );
        assert_eq!(
            dense
                .matches("letidentity=event.participant.as_ref().map(|r|&r.identity);")
                .count(),
            1,
            "`identity` is the event participant's"
        );

        let body = member_arm("participant_joined");
        let bound = once(&body, "let identity = ");
        assert!(
            body[bound..].starts_with("let identity = identity.to_internal_error()?;"),
            "the member join binds `identity` from the event only: {body}"
        );
        assert!(
            bound < once(&body, "voice_connect_still_allowed("),
            "{body}"
        );
    }

    /// Merge slice P2A-4/P2A-6: the move admission key is PEEKED by the
    /// re-check and nothing else in this crate touches it. Its only reader
    /// here is `voice_connect_still_allowed`; no shipping file names the key
    /// or any admission helper, so none can drain, delete or rewrite it (a
    /// drain would refuse livekit's reconnect of the moved connection).
    /// Mutation this catches: any `move_admit` DEL, GETDEL or HDEL, or a
    /// call to an admission helper, in any shipping file of this crate.
    #[test]
    fn the_ingress_never_consumes_a_move_admission() {
        for (file, code) in crate_shipping_sources() {
            let lower = code.to_lowercase();
            for banned in ["move_admit", "move_admission"] {
                assert!(
                    !lower.contains(banned),
                    "{file} names `{banned}`: only the re-check may read an admission"
                );
            }
        }
    }

    /// Merge slice (B6/R8): the ingress writes no `voice_session` record.
    /// Recording, carrying and dropping one per user belongs to the join
    /// route and the move. What it may do is clear a DEAD call's records
    /// whole: the two hand-built delete lists of the reconcile sweep (steps
    /// 2 and 4, both pinned in `reconcile.rs`), and `delete_channel_voice_state`
    /// from `room_finished` and the sweep's ghost-channel step. Mutations this
    /// catches: a per-user session helper called here, the key built by
    /// hand, and one more `voice_session_key` or `delete_channel_voice_state`
    /// call site anywhere in this crate.
    #[test]
    fn the_ingress_writes_no_voice_session_record_but_the_dead_call_cleanup() {
        let sources = crate_shipping_sources();
        for (file, code) in &sources {
            for banned in [
                "set_voice_participant_session(",
                "carry_voice_participant_session(",
                "drop_voice_participant_session(",
                "voice_session:",
            ] {
                assert!(!code.contains(banned), "{file} calls or names `{banned}`");
            }
        }

        let sites = |needle: &str| -> Vec<(String, usize)> {
            sources
                .iter()
                .map(|(file, code)| (file.clone(), code.matches(needle).count()))
                .filter(|(_, count)| *count > 0)
                .collect()
        };
        assert_eq!(
            sites("voice_session_key("),
            [("reconcile.rs".to_string(), 2)],
            "the session key is taken only by the sweep's two dead-call delete lists"
        );
        assert_eq!(
            sites("delete_channel_voice_state("),
            [("api.rs".to_string(), 1), ("reconcile.rs".to_string(), 1)],
            "a whole call's state is cleared only when the call is gone"
        );
        assert_eq!(
            member_arm("room_finished")
                .matches("delete_channel_voice_state(&channel, &[]).await?;")
                .count(),
            1,
            "the ingress clears a call's state only once `room_finished` says it is gone"
        );

        let reconcile: String = sources
            .iter()
            .find(|(file, _)| file == "reconcile.rs")
            .expect("reconcile.rs")
            .1
            .split_whitespace()
            .collect();
        assert_eq!(
            reconcile
                .matches("conn.del::<_,()>(&[format!(\"node:\u{7b}\u{7d}\",entry.id),voice_session_key(&entry.id)])")
                .count(),
            1,
            "step 2 drops the session records with the dead entry's node key"
        );
        let ghost = reconcile
            .find("format!(\"room_participants:\u{7b}room\u{7d}\"),")
            .expect("step 4's delete list");
        let list = &reconcile[ghost..ghost + reconcile[ghost..].find("])").expect("its end")];
        assert!(
            list.ends_with("voice_session_key(room),"),
            "step 4 drops the session records of the ghost room only: {list}"
        );
    }

    /// The text of the braced block that opens at the first `\u{7b}` at or
    /// after byte `from` of `code`, between its braces, with whitespace
    /// collapsed to single spaces (as [`member_arm`] reads an arm).
    fn block_from(code: &str, from: usize) -> String {
        let open = from + code[from..].find('\u{7b}').expect("an opening brace");
        let mut depth = 0i64;
        let mut body_end = None;
        for (i, ch) in code[open..].char_indices() {
            match ch {
                '\u{7b}' => depth += 1,
                '\u{7d}' => {
                    depth -= 1;
                    if depth == 0 {
                        body_end = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        code[open + 1..body_end.expect("a closed block")]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The SCREEN-LEG arm whose pattern is `head`. The leg arms come first
    /// in the file, inside the `is_screen_leg` branch; the member arms that
    /// [`member_arm`] reads share their patterns and come after them.
    fn leg_arm(head: &str) -> String {
        let code = code();
        let needle = format!("{head} => {}", '\u{7b}');
        let leg = code
            .find(&needle)
            .unwrap_or_else(|| panic!("the leg {head} arm"));
        let branch = code
            .find("if identity.is_some_and(|identity| is_screen_leg(identity))")
            .expect("the screen-leg branch");
        assert!(branch < leg, "the first {head} arm is not the leg's");
        block_from(&code, leg)
    }

    /// The body of the shipping function whose definition starts with `def`.
    fn fn_body(def: &str) -> String {
        let code = code();
        let at = code
            .find(def)
            .unwrap_or_else(|| panic!("`{def}` is not defined"));
        block_from(&code, at)
    }

    const LEG_TRACK_ARM: &str =
        "\"track_published\" | \"track_unpublished\" | \"track_unmuted\" | \"track_muted\"";

    /// The failure arm of a fail-closed decision `decision` (the text from
    /// the `match` to its refusal check) answers `false`, so the leg is
    /// ejected exactly as a refused one.
    fn assert_fails_closed(decision: &str, ok: &str) {
        assert!(
            decision.contains(&format!("{ok}, Err(error) => {}", '\u{7b}')),
            "{decision}"
        );
        assert!(
            decision.trim_end().ends_with("false \u{7d} \u{7d};"),
            "a failed re-check must answer `false` (eject the leg): {decision}"
        );
    }

    /// The branch of `body` opened by `opener` up to the first early return
    /// after it, which must eject the LEG (the event identity, a leg here),
    /// propagating the eviction's error, and return. Wave 4j: a discarded
    /// error (`let _ =`) answers 200 on a failed eject, and LiveKit never
    /// retries it, so the orphan leg stays live.
    fn assert_ejects_and_returns(body: &str, opener: &str) {
        let at = once(body, opener);
        let end = at
            + body[at..]
                .find("return Ok(EmptyResponse); \u{7d}")
                .unwrap_or_else(|| panic!("`{opener}` must return: {body}"));
        let branch = &body[at..end];
        assert!(
            branch.ends_with(
                "voice_client .remove_connection_if_present(node, identity, channel_id) \
                 .await?; "
            ),
            "`{opener}` must eject the leg, propagating the error, then return: {branch}"
        );
        assert!(
            !branch.contains("let _ =") && !branch.contains("remove_identity("),
            "`{opener}` must not discard the eviction's error: {branch}"
        );
    }

    /// A room can reach the ingress with no metadata (one LiveKit made by
    /// itself after a refused reconnect). Every arm that needs the room's
    /// server used to answer 500 for it, so the join was never recorded and
    /// the call could not be encrypted until the room closed. Each of the
    /// five now asks `room_server_id`, once, for THIS room and channel, and
    /// opens by handing its answer to the channel it works on. A room whose
    /// channel is gone is evicted by the two joins (pinned in
    /// `a_join_into_a_gone_channel_evicts_and_returns`) and read from stored
    /// voice state by the two leaves and `room_finished`. Mutations this
    /// catches: any one arm put back on
    /// `room_metadata.to_internal_error()?.server`, an arm that resolves the
    /// server and drops the answer, a cleanup arm that does not fall back to
    /// the stored channel, and a sixth caller added without a pin.
    #[test]
    fn every_arm_that_needs_the_server_asks_room_server_id() {
        let call = "room_server_id(db, room_metadata, channel_id).await?";
        let known =
            "RoomServer::Known(server_id) => UserVoiceChannel \u{7b} id: channel_id.clone(), \
                     server_id, \u{7d},";
        let (open, close) = ('\u{7b}', '\u{7d}');
        let leg_leave = format!(
            "let channel = match {call} {open} {known} RoomServer::ChannelGone => {open} \
             stored_room_channel(channel_id, std::slice::from_ref(user_id)).await? {close} {close};"
        );
        let finished = format!(
            "let channel = match {call} {open} {known} RoomServer::ChannelGone => {open} \
             let unknown = UserVoiceChannel {open} id: channel_id.clone(), server_id: None, {close}; \
             let roster = get_voice_channel_members(&unknown) .await? .unwrap_or_default(); \
             stored_room_channel(channel_id, &roster).await? {close} {close};"
        );
        for (arm, body, opening) in [
            (
                "leg participant_joined",
                leg_arm("\"participant_joined\""),
                format!("let RoomServer::Known(server_id) = {call} else {open}"),
            ),
            (
                "leg participant_left",
                leg_arm("\"participant_left\""),
                leg_leave.clone(),
            ),
            (
                "participant_joined",
                member_arm("participant_joined"),
                format!(
                    "let channel_id = channel_id.to_internal_error()?; \
                     let user_id = user_id.to_internal_error()?; \
                     let room_server = {call}; \
                     let server_id = match &room_server {open} \
                     RoomServer::Known(server_id) => server_id.clone(), \
                     RoomServer::ChannelGone => None, {close}; \
                     let channel = UserVoiceChannel {open} id: channel_id.clone(), \
                     server_id: server_id.clone(), {close};"
                ),
            ),
            (
                "participant_left",
                member_arm("participant_left"),
                format!(
                    "let channel_id = channel_id.to_internal_error()?; \
                     let user_id = user_id.to_internal_error()?; {leg_leave}"
                ),
            ),
            (
                "room_finished",
                member_arm("room_finished"),
                format!("let channel_id = channel_id.to_internal_error()?; {finished}"),
            ),
        ] {
            assert_eq!(body.matches(call).count(), 1, "the {arm} arm: {body}");
            assert!(
                body.starts_with(&opening),
                "the {arm} arm must open by resolving its channel through \
                 `room_server_id`:\n{opening}\n{body}"
            );
        }
        let member_join = member_arm("participant_joined");
        assert!(
            member_join.contains(
                "let channel = UserVoiceChannel \u{7b} id: channel_id.clone(), \
                 server_id: server_id.clone(), \u{7d};"
            ),
            "{member_join}"
        );

        let squeezed: String = code().split_whitespace().collect();
        assert!(
            !squeezed.contains("room_metadata.to_internal_error()"),
            "a room without metadata must not be an internal error"
        );
        assert_eq!(
            squeezed.matches("room_server_id(").count(),
            6,
            "the definition and its five callers"
        );
        assert_eq!(
            squeezed.matches("stored_room_channel(").count(),
            4,
            "the definition and the three cleanup arms"
        );
    }

    /// The two joins evict a connection to a room whose channel is gone, by
    /// the EVENT identity, propagating the eviction's error, and return
    /// before anything is written or announced. Mutations this catches: the
    /// eviction dropped or its error discarded, the `return` deleted (the
    /// join then records a call keyed to no server), and the member join's
    /// eviction moved after a write.
    #[test]
    fn a_join_into_a_gone_channel_evicts_and_returns() {
        let leg = leg_arm("\"participant_joined\"");
        let gone = once(&leg, "let RoomServer::Known(server_id) =");
        let channel = once(&leg, "let channel = UserVoiceChannel");
        assert!(
            leg[gone..channel].ends_with(
                "else \u{7b} voice_client .remove_connection_if_present(node, identity, channel_id) \
                 .await?; log::info!(\"Ejected \u{7b}identity\u{7d} from \
                 \u{7b}channel_id\u{7d}: its channel is gone.\"); \
                 return Ok(EmptyResponse); \u{7d}; "
            ),
            "{leg}"
        );

        let member = member_arm("participant_joined");
        let switch = once(
            &member,
            "let ring_signals = config.features.call_signals && channel.server_id.is_none();",
        );
        let gone = once(&member, "if room_server == RoomServer::ChannelGone \u{7b}");
        let end = gone
            + member[gone..]
                .find("return Ok(EmptyResponse); \u{7d}")
                .expect("the gone-channel branch returns");
        let branch = &member[gone..end];
        assert!(
            branch.starts_with(
                "if room_server == RoomServer::ChannelGone \u{7b} \
                 voice_client .remove_connection_if_present(node, identity, channel_id) \
                 .await?;"
            ),
            "{branch}"
        );
        for banned in [
            "let _ = voice_client",
            "record_",
            "set_voice_",
            "create_voice_state(",
            "EventV1::",
            "publish_call_signal(",
        ] {
            assert!(!branch.contains(banned), "`{banned}` in {branch}");
        }
        assert!(
            switch < gone && end < once(&member, "voice_connect_still_allowed("),
            "the gone-channel eviction follows the switch and precedes the re-check: {member}"
        );
        for write in [
            "set_voice_participant_identity(",
            "record_voice_connection(",
            "create_voice_state(",
        ] {
            assert!(gone < once(&member, write), "`{write}`: {member}");
        }
    }

    /// `room_server_id` answers from the metadata before anything is read,
    /// and reads the channel only for a room without it; a channel that is
    /// gone is told apart, and every other read failure is returned, never
    /// read as a DM call. Mutations this catches: the metadata branch falling
    /// through to the read, the read dropped or handed another id, NotFound
    /// passed through (a 404 LiveKit never retries) or read as a DM call, a
    /// failed read answered as anything but its error, the fallback no longer
    /// logged, and the answer taken from anything but the channel's server.
    #[test]
    fn room_server_id_reads_the_channel_only_without_metadata() {
        let body = fn_body("async fn room_server_id(");
        assert!(
            body.starts_with(
                "if let Some(metadata) = room_metadata \u{7b} \
                 return Ok(RoomServer::Known(metadata.server)); \u{7d}"
            ),
            "{body}"
        );
        let fetch = once(
            &body,
            "match Reference::from_unchecked(channel_id).as_channel(db).await \u{7b}",
        );
        let missing = once(
            &body,
            "Err(error) if matches!(error.error_type, ErrorType::NotFound) => \u{7b}",
        );
        let gone = once(&body, "return Ok(RoomServer::ChannelGone);");
        let failed = once(&body, "Err(error) => return Err(error),");
        let warned = body.rfind("log::warn!(").expect("the fallback is logged");
        assert!(
            fetch < missing && missing < gone && gone < failed && failed < warned,
            "{body}"
        );
        assert_eq!(body.matches("Ok(").count(), 4, "{body}");
        assert!(
            body.ends_with("Ok(RoomServer::Known(channel.server().map(str::to_string)))"),
            "{body}"
        );
    }

    /// BE-1: the screen-leg JOIN ejects a leg whose owner is not in THIS
    /// channel, read from `vc:{user}` (`is_in_voice_channel`, the set the
    /// route checked before minting), and it does so before the leg is
    /// recorded. The voice-state check after it reads `{user}:{server}`, which
    /// passes for an owner in ANY channel of the server, so on its own a leg
    /// that joins the OLD room after a same-server move is recorded and never
    /// ejected. Mutations this catches: the check deleted or handed another
    /// channel, moved after `record_screen_leg`, its refusal left without the
    /// eject or the `return`, and its error arm answering `true` (a Redis
    /// failure then admits every leg). Wave 4j: both orphan ejects of the
    /// join (this one and the voice-state check after it) propagate their
    /// error, so a mutation back to a discarded `let _ =` eject goes red.
    #[test]
    fn a_screen_leg_join_needs_its_owner_in_this_channel() {
        let body = leg_arm("\"participant_joined\"");
        assert!(
            body.starts_with(
                "let RoomServer::Known(server_id) = \
                 room_server_id(db, room_metadata, channel_id).await? else \u{7b} \
                 voice_client .remove_connection_if_present(node, identity, channel_id) \
                 .await?; log::info!(\"Ejected \u{7b}identity\u{7d} from \
                 \u{7b}channel_id\u{7d}: its channel is gone.\"); \
                 return Ok(EmptyResponse); \u{7d}; \
                 let channel = UserVoiceChannel \u{7b} id: channel_id.clone(), server_id, \u{7d};"
            ),
            "the check must be handed THIS channel: {body}"
        );
        let check = once(
            &body,
            "let in_this_channel = match is_in_voice_channel(user_id, &channel).await \u{7b}",
        );
        let refused = once(&body, "if !in_this_channel \u{7b}");
        // The FIRST record: the BE-3 refusal records too (see the next pin),
        // and both come after this check.
        let record = body
            .find("record_screen_leg(channel_id, user_id, sid)")
            .expect("the leg join records the leg");
        assert!(check < refused && refused < record, "{body}");
        assert_fails_closed(
            &body[check..refused],
            "Ok(in_this_channel) => in_this_channel",
        );
        assert_ejects_and_returns(&body, "if !in_this_channel \u{7b}");

        // The voice-state orphan check comes after BE-1 and before the
        // record, and ejects the same way.
        let orphan = once(
            &body,
            "if get_voice_state(&channel, user_id).await?.is_none() \u{7b}",
        );
        assert!(refused < orphan && orphan < record, "{body}");
        assert_ejects_and_returns(
            &body,
            "if get_voice_state(&channel, user_id).await?.is_none() \u{7b}",
        );
    }

    /// BE-3: the screen-leg JOIN re-checks that the owner may still publish
    /// video here, before the leg is recorded as admitted: the channel's
    /// `Video` permission from the calculus, and the AFK gate as a hard gate
    /// after it (the calculus answers `GrantAllSafe` for the owner and
    /// staff). A failed read ejects the leg.
    ///
    /// A refused leg is recorded BEFORE it is ejected, so the eject's own
    /// `participant_left` clears, through the sid guard, flags its earlier
    /// `track_published` may have lit (webhooks are not ordered). The
    /// eviction propagates its error (P2-7), and a failed record is
    /// answered only after the eject (fail closed, then 500).
    ///
    /// Mutations this catches: the re-check deleted or moved after the
    /// admitted record, either condition dropped from it (a Video revoke or
    /// an AFK designation in the mint-to-join window then leaves the leg its
    /// minted grant), the AFK gate read as a permission, the error arm
    /// answering `true`, the refusal's record dropped or moved after the
    /// eject (a stuck "sharing" badge), the eviction's error discarded, and
    /// a failed record answered before the eject.
    #[test]
    fn a_screen_leg_join_rechecks_video_and_the_afk_gate() {
        let body = leg_arm("\"participant_joined\"");
        // The call hands over the leg's identity as well since the call mode
        // joined this re-check (`a_screen_leg_join_is_held_to_the_channel_mode`),
        // and the mode its token was minted under since FA-M1.
        let check = once(
            &body,
            "let may_publish = match screen_leg_owner_may_publish(db, channel_id, user_id, identity, minted_mode).await \u{7b}",
        );
        let refused = once(&body, "if !may_publish \u{7b}");
        assert!(check < refused, "{body}");
        assert_fails_closed(&body[check..refused], "Ok(may_publish) => may_publish");

        let end = refused
            + body[refused..]
                .find("return Ok(EmptyResponse); \u{7d}")
                .expect("the refusal returns");
        let branch = &body[refused..end];
        assert!(
            branch.ends_with(
                "let recorded = record_screen_leg(channel_id, user_id, sid).await; \
                 voice_client .remove_connection_if_present(node, identity, channel_id) \
                 .await?; recorded?; "
            ),
            "a refused leg is recorded, THEN evicted with the error propagated, \
             THEN a failed record answered: {branch}"
        );
        assert!(
            !branch.contains("let _ ="),
            "the refusal discards no error: {branch}"
        );
        // The admitted record comes only after the refusal has returned.
        once(
            &body[end..],
            "record_screen_leg(channel_id, user_id, sid).await?;",
        );
        assert_eq!(
            body.matches("record_screen_leg(").count(),
            2,
            "the refusal's record and the admitted one: {body}"
        );

        let helper = fn_body("async fn screen_leg_owner_may_publish(");
        let query = once(
            &helper,
            "let mut query = DatabasePermissionQuery::new(db, &user).channel(&channel);",
        );
        let video = once(
            &helper,
            "if !calculate_channel_permissions(&mut query) .await \
             .has_channel_permission(ChannelPermission::Video) \u{7b} return Ok(false); \u{7d}",
        );
        let afk = once(
            &helper,
            "Ok(!AfkGate::resolve(db, &channel, None) .await? .denies_publishing())",
        );
        assert!(query < video && video < afk, "{helper}");
        assert!(
            !helper.contains("Ok(true)"),
            "every early answer of the re-check is a refusal: {helper}"
        );
    }

    /// BE-1: every screen-leg TRACK event checks that the owner is in THIS
    /// channel before anything is written, ahead of the server-scoped
    /// voice-state guard and the F1 sid guard. For an owner elsewhere, a
    /// publish or an unmute ejects the leg, an unpublish only forgets this
    /// room's marker (sid-gated, `forget_screen_leg_if_current`), and nothing
    /// writes the owner's flags, announces, or releases remote control: those
    /// flags are the ones the owner's NEW channel shows. Mutations this
    /// catches: the check deleted or moved after the flag write, an
    /// unrecoverable channel read as "in it", the eject dropped, the
    /// unpublish clearing the flags, and any write or event in the branch.
    #[test]
    fn screen_leg_track_events_need_their_owner_in_this_channel() {
        let body = leg_arm(LEG_TRACK_ARM);
        let check = once(
            &body,
            "Some(channel) => is_in_voice_channel(user_id, channel) .await",
        );
        once(&body, "None => false, \u{7d};");
        let guard = once(&body, "Some(channel) if in_this_channel => channel,");
        let voice_state = once(&body, "get_voice_state(&channel, user_id)");
        let sid_guard = once(&body, "get_screen_leg_sid(channel_id, user_id)");
        let write = once(&body, "update_voice_state_tracks(");
        assert!(
            check < guard && guard < voice_state && voice_state < sid_guard && sid_guard < write,
            "{body}"
        );

        let end = guard
            + body[guard..]
                .find("return Ok(EmptyResponse); \u{7d} \u{7d};")
                .expect("the stranded branch returns");
        assert!(
            end < voice_state,
            "a leg whose owner is elsewhere must return before any write: {body}"
        );
        let stranded = &body[guard..end];
        let live = once(
            stranded,
            "\"track_published\" | \"track_unmuted\" => \u{7b}",
        );
        let gone = once(stranded, "\"track_unpublished\" => \u{7b}");
        let eject = once(
            stranded,
            "voice_client .remove_connection_if_present(node, identity, channel_id) .await?;",
        );
        let forget = once(
            stranded,
            "forget_screen_leg_if_current(channel_id, user_id, sid).await?;",
        );
        assert!(live < eject && eject < gone && gone < forget, "{stranded}");
        // Wave 4j: the eject is the live arm's last statement and its error
        // propagates (a 500, so LiveKit retries); nothing in the arm is
        // discarded.
        let live_arm = &stranded[live..gone];
        assert!(
            live_arm.ends_with(
                "voice_client .remove_connection_if_present(node, identity, channel_id) \
                 .await?; \u{7d} "
            ),
            "the orphan eject must propagate its error: {live_arm}"
        );
        assert!(
            !live_arm.contains("let _ =") && !live_arm.contains("remove_identity("),
            "the orphan eject must not discard its error: {live_arm}"
        );
        for banned in [
            "update_voice_state",
            "EventV1",
            "release_remote_control",
            "record_screen_leg(",
            "delete_screen_leg(",
        ] {
            assert!(
                !stranded.contains(banned),
                "a leg whose owner is elsewhere must not reach `{banned}`: {stranded}"
            );
        }
    }

    /// BE-1: the screen-leg LEAVE checks that the owner is in THIS channel
    /// before `screen_leg_left`, whose voice-state guard is server-scoped.
    /// For an owner elsewhere it only forgets this room's marker, sid-gated,
    /// and returns: no flag write, no event, no remote-control release.
    /// Mutations this catches: the check deleted or moved after
    /// `screen_leg_left` (a stale leg's leave then blanks the share the owner
    /// runs in the NEW channel and announces it here), and the branch
    /// clearing the marker unconditionally or writing anything else.
    #[test]
    fn a_screen_leg_leave_needs_its_owner_in_this_channel() {
        let body = leg_arm("\"participant_left\"");
        let check = once(&body, "if !is_in_voice_channel(user_id, &channel) .await");
        let left = once(&body, "screen_leg_left(&channel, user_id, sid)");
        assert!(check < left, "{body}");
        let stranded = &body[check..left];
        once(
            stranded,
            "forget_screen_leg_if_current(channel_id, user_id, sid).await?; \
             return Ok(EmptyResponse); \u{7d}",
        );
        for banned in [
            "update_voice_state",
            "EventV1",
            "release_remote_control",
            "delete_screen_leg(",
        ] {
            assert!(
                !stranded.contains(banned),
                "a leg whose owner is elsewhere must not reach `{banned}`: {stranded}"
            );
        }
    }

    /// BE-1: a stranded leg's marker is deleted ONLY while it still names
    /// that leg's sid. A marker naming another sid belongs to a NEWER leg,
    /// whose share deleting it would orphan. The helper is the only shipping
    /// `delete_screen_leg` call in this file, and it writes nothing else.
    /// Mutations this catches: the sid comparison dropped or inverted, and a
    /// bare `delete_screen_leg` call anywhere else in the ingress.
    #[test]
    fn a_stranded_leg_marker_is_deleted_only_when_it_names_this_leg() {
        let helper = fn_body("async fn forget_screen_leg_if_current(");
        let read = once(&helper, "if get_screen_leg_sid(channel_id, user_id) .await");
        let matched = once(&helper, ".as_deref() == Some(sid) \u{7b}");
        let delete = once(&helper, "delete_screen_leg(channel_id, user_id)");
        assert!(read < matched && matched < delete, "{helper}");
        for banned in ["update_voice_state", "EventV1", "release_remote_control"] {
            assert!(!helper.contains(banned), "{helper}");
        }
        assert_eq!(
            dense().matches("delete_screen_leg(").count(),
            1,
            "the sid-gated helper is the only marker delete in the ingress"
        );
    }

    /// A participant that is no user (an ingress, an egress, a SIP caller,
    /// an agent) is removed on its join before its identity is read at all:
    /// ahead of the screen-leg split, so it reaches neither join arm and is
    /// never taken for a user's seat, whatever identity it carries. It is
    /// removed by the event identity, the removal's error propagated, and
    /// nothing is written or announced for it. Mutations this catches: the
    /// filter dropped or moved below the split (a participant whose identity
    /// is a user id is then seated as that user, on a bare seat), the
    /// removal's error discarded, the `return` deleted, and any write added
    /// to the branch (its body is pinned whole).
    #[test]
    fn a_participant_that_is_no_user_is_removed_before_its_identity_is_read() {
        let code = code();
        // The first of the two kind checks, the join's. The second, every
        // other event's, is pinned in
        // `every_other_event_of_a_participant_that_is_no_user_is_ignored`.
        let filter = code
            .find("is_user_participant(participant.kind)")
            .expect("the join's kind check");
        let split = once(&code, "if identity.is_some_and(|identity| is_screen_leg(identity))");
        assert!(filter < split, "the kind is read before the identity");
        for reader in [
            "is_screen_leg(",
            "participant_leg(",
            "voice_seat_of_identity(",
            "registered_device(",
            "voice_connect_still_allowed(",
            "minted_mode_of(",
        ] {
            assert!(
                !code[..filter].contains(reader),
                "`{reader}` reads an identity before the kind is checked"
            );
        }

        let flat = code.split_whitespace().collect::<Vec<_>>().join(" ");
        once(
            &flat,
            "if event.event == \"participant_joined\" && event .participant .as_ref() \
             .is_some_and(|participant| !is_user_participant(participant.kind)) \u{7b}",
        );
        assert_eq!(
            block_from(&code, filter),
            "let identity = identity.to_internal_error()?; \
             let channel_id = channel_id.to_internal_error()?; \
             voice_client .remove_connection_if_present(node, identity, channel_id) .await?; \
             log::warn!(\"Removed \u{7b}identity\u{7d} from \u{7b}channel_id\u{7d}: \
             not a user's connection.\"); \
             return Ok(EmptyResponse);",
            "the branch removes the participant and writes nothing"
        );
    }

    /// Every other event of a participant that is no user (its leave, and
    /// the publish, unpublish, mute and unmute of its tracks) is ignored, by
    /// a second kind check that sits right after the join's removal and
    /// right before the screen-leg split. So in every arm, the leg arms and
    /// the member arms alike, the kind is checked before the identity is
    /// parsed, and none of them runs with the user id such an identity
    /// names. The branch logs at debug and writes, publishes and removes
    /// nothing, and answers 200; it names no event, so no event that
    /// carries such a participant gets past it. Mutations this catches: the
    /// branch dropped, moved below the split or into one arm (a leave then
    /// clears the seat of the user the identity names and announces it, a
    /// track event lights or mutes that user's flags), its condition
    /// narrowed to a list of events, its `return` deleted, and a removal or
    /// any write added to it (its text is pinned whole, between its two
    /// neighbours).
    #[test]
    fn every_other_event_of_a_participant_that_is_no_user_is_ignored() {
        let code = code();
        let kinds: Vec<usize> = code
            .match_indices("is_user_participant(participant.kind)")
            .map(|(at, _)| at)
            .collect();
        assert_eq!(kinds.len(), 2, "the join's kind check and every other event's");
        let (removal, ignore) = (kinds[0], kinds[1]);
        let split = once(&code, "if identity.is_some_and(|identity| is_screen_leg(identity))");
        assert!(removal < ignore && ignore < split, "both kind checks precede the split");

        let flat = code.split_whitespace().collect::<Vec<_>>().join(" ");
        once(
            &flat,
            "not a user's connection.\"); return Ok(EmptyResponse); \u{7d} \
             if event .participant .as_ref() \
             .is_some_and(|participant| !is_user_participant(participant.kind)) \u{7b} \
             log::debug!( \"Ignored \u{7b}\u{7d} from \u{7b}identity:?\u{7d} in \
             \u{7b}channel_id:?\u{7d}: not a user's connection.\", event.event ); \
             return Ok(EmptyResponse); \u{7d} \
             if identity.is_some_and(|identity| is_screen_leg(identity)) \u{7b}",
        );

        for head in [
            "\"participant_joined\" => \u{7b}",
            "\"participant_left\" => \u{7b}",
            LEG_TRACK_ARM,
        ] {
            let arms: Vec<usize> = code.match_indices(head).map(|(at, _)| at).collect();
            assert_eq!(arms.len(), 2, "a leg arm and a member arm: `{head}`");
            assert!(arms.iter().all(|&arm| split < arm), "`{head}` above the split");
        }
        for parse in [
            "identity.to_internal_error()",
            "user_id.to_internal_error()",
            "is_screen_leg(",
            "participant_leg(",
            "voice_seat_of_identity(",
            "registered_device(",
            "voice_connect_still_allowed(",
            "minted_mode_of(",
        ] {
            for (at, _) in code.match_indices(parse) {
                assert!(
                    ignore < at || (removal < at && parse == "identity.to_internal_error()"),
                    "`{parse}` at byte {at} reads an identity before the kind is checked"
                );
            }
        }
    }

    /// The screen-leg JOIN is held to the channel's call mode. The leg arm
    /// never reaches the member join's Connect re-check, so its own re-check
    /// asks the shared mode gate, for the seat the EVENT identity names, on
    /// the user and the channel it has just read. The gate sits after the
    /// `Video` check and ahead of the AFK gate; a refusal answers `false`
    /// (the leg is recorded and ejected as any refused leg, pinned in
    /// `a_screen_leg_join_rechecks_video_and_the_afk_gate`), and a failed
    /// read is returned, which the arm fails closed on. Mutations this
    /// catches: the gate dropped (a leg of a primary with no device then
    /// publishes into a channel that requires one, and a guest gets a leg),
    /// the gate handed anything but the leg's identity, its refusal ignored,
    /// and its error swallowed.
    #[test]
    fn a_screen_leg_join_is_held_to_the_channel_mode() {
        let body = leg_arm("\"participant_joined\"");
        once(
            &body,
            "screen_leg_owner_may_publish(db, channel_id, user_id, identity, minted_mode)",
        );
        assert!(
            !body.contains("let identity"),
            "the leg join hands over the event identity: {body}"
        );

        let flat = code().split_whitespace().collect::<Vec<_>>().join(" ");
        once(
            &flat,
            "async fn screen_leg_owner_may_publish( db: &Database, channel_id: &str, \
             user_id: &str, identity: &str, minted_mode: Option<&str>, ) -> Result<bool> \u{7b}",
        );

        let helper = fn_body("async fn screen_leg_owner_may_publish(");
        let video = once(&helper, ".has_channel_permission(ChannelPermission::Video)");
        let gate = once(
            &helper,
            "if let Err(refusal) = voice_mode_gate(db, &user, &channel, \
             voice_seat_of_identity(identity)).await? \u{7b}",
        );
        let afk = once(&helper, "AfkGate::resolve(");
        assert!(video < gate && gate < afk, "{helper}");
        assert!(
            helper[gate..afk].ends_with("return Ok(false); \u{7d} Ok(!"),
            "a leg the mode refuses may not publish: {helper}"
        );
        assert!(
            !helper.contains("let identity"),
            "the gate reads the identity it was handed: {helper}"
        );
        let dense = dense();
        for (call, count) in [("voice_mode_gate(", 1), ("voice_seat_of_identity(", 1)] {
            assert_eq!(dense.matches(call).count(), count, "`{call}`");
        }
    }

    /// FA-M1: the call mode a connection's token was minted under is read
    /// off the JOIN event's participant, in the two join arms only, and
    /// handed to the re-check each join asks (the member join's Connect
    /// re-check, the leg join's publish re-check). `minted_mode_of` is the
    /// only reader of a participant's attributes in this crate, so no other
    /// event (a leave, a track event) can feed a re-check. The leg's re-check
    /// compares it first, refusing before the permission calculus. Mutations
    /// this catches: either join not reading it, or reading it after its
    /// re-check; an attribute read anywhere else; the reader handed another
    /// key; and the leg's comparison dropped or not refusing.
    #[test]
    fn the_minted_mode_is_read_off_the_join_and_rechecked() {
        const READ: &str =
            "let minted_mode = minted_mode_of(event.participant.as_ref().to_internal_error()?);";
        let member = member_arm("participant_joined");
        let read = once(&member, READ);
        assert!(read < once(&member, "voice_connect_still_allowed("), "{member}");
        let leg = leg_arm("\"participant_joined\"");
        let read = once(&leg, READ);
        assert!(read < once(&leg, "screen_leg_owner_may_publish("), "{leg}");

        let dense = dense();
        assert_eq!(
            dense.matches("minted_mode_of(").count(),
            3,
            "the definition and the two joins"
        );
        assert_eq!(
            dense.matches(".attributes").count(),
            1,
            "only `minted_mode_of` reads a participant's attributes"
        );
        assert_eq!(
            fn_body("fn minted_mode_of("),
            "participant .attributes .get(VOICE_MODE_ATTRIBUTE) .map(String::as_str)"
        );

        let helper = fn_body("async fn screen_leg_owner_may_publish(");
        let minted = once(
            &helper,
            "if !minted_mode_matches(minted_mode, channel.voice_mode()) \u{7b}",
        );
        let refused = minted
            + helper[minted..]
                .find("return Ok(false); \u{7d}")
                .expect("the minted mode refuses");
        assert!(
            once(&helper, "let channel = match db.fetch_channel(channel_id)") < minted
                && refused < once(&helper, "DatabasePermissionQuery::new("),
            "the reads, then the minted mode, then the calculus: {helper}"
        );
    }

    /// A stored call mode is enforced whatever the mode feature flag says:
    /// that flag only gates setting a mode, in the API. So no shipping file
    /// of this crate reads it, and both joins put their question to the
    /// database crate, which answers from the stored channel: the member
    /// join through the Connect re-check, handed the event identity, and the
    /// leg join through the mode gate, handed the leg's. Mutations this
    /// catches: the flag read anywhere in this crate (switching it off would
    /// then let a seat with no device into a call that requires one), and
    /// either join losing its question.
    #[test]
    fn a_stored_call_mode_is_enforced_whatever_the_flag_says() {
        for (file, code) in crate_shipping_sources() {
            assert!(!code.contains("voice_e2ee_mode"), "{file} reads the call mode flag");
        }
        let dense = dense();
        for question in [
            "voice_connect_still_allowed(db,channel_id,user_id,identity,minted_mode)",
            "voice_mode_gate(db,&user,&channel,voice_seat_of_identity(identity))",
        ] {
            assert_eq!(dense.matches(question).count(), 1, "`{question}`");
        }
    }

    use super::{
        create_voice_state, delete_channel_voice_state, event_joined_at, get_voice_state,
        record_voice_connection, recorded_voice_connections, retried_first_connection,
        retried_join, stale_connections, survivor_track_flags, UserVoiceChannel,
    };
    use livekit_protocol::{ParticipantInfo, TrackInfo};
    use revolt_models::v0::{PartialUserVoiceState, UserVoiceState};

    /// A listed participant publishing `(source, muted)` tracks.
    fn participant(identity: &str, sid: &str, tracks: &[(i32, bool)]) -> ParticipantInfo {
        ParticipantInfo {
            identity: identity.to_string(),
            sid: sid.to_string(),
            tracks: tracks
                .iter()
                .map(|&(source, muted)| TrackInfo {
                    source,
                    muted,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    /// `(camera, is_publishing, screensharing, screen_video)`.
    fn flags(partial: &PartialUserVoiceState) -> [Option<bool>; 4] {
        [
            partial.camera,
            partial.is_publishing,
            partial.screensharing,
            partial.screen_video,
        ]
    }

    const OFF: [Option<bool>; 4] = [Some(false); 4];

    #[test]
    fn stale_connections_are_the_recorded_sids_the_sfu_does_not_list() {
        let recorded = vec![
            ("PA_a".to_string(), "u:A".to_string()),
            ("PA_b".to_string(), "u:B".to_string()),
            ("PA_c".to_string(), "u".to_string()),
        ];
        let listed = vec![
            participant("u:A", "PA_a", &[]),
            participant("u", "PA_c", &[]),
            participant("u:A:screen", "PA_leg", &[]),
            participant("v", "PA_v", &[]),
        ];
        assert_eq!(stale_connections(&recorded, &listed), vec!["PA_b".to_string()]);
        assert_eq!(
            stale_connections(&recorded, &[]),
            vec!["PA_a".to_string(), "PA_b".to_string(), "PA_c".to_string()],
            "a room the SFU no longer has lists nothing"
        );
        assert!(stale_connections(&[], &listed).is_empty());
    }

    /// This user's recorded connections, as `recorded_voice_connections`
    /// returns them: `(sid, identity)`, ordered by sid.
    fn record(sids: &[&str]) -> Vec<(String, String)> {
        sids.iter()
            .map(|sid| (sid.to_string(), format!("u:{sid}")))
            .collect()
    }

    #[test]
    fn only_this_sid_recorded_is_a_retry_of_the_first_connection() {
        assert!(retried_first_connection(&record(&["PA_a"]), "PA_a"));
    }

    #[test]
    fn a_recorded_sibling_makes_a_second_connection() {
        let both = record(&["PA_a", "PA_b"]);
        assert!(!retried_first_connection(&both, "PA_a"));
        assert!(!retried_first_connection(&both, "PA_b"));
    }

    #[test]
    fn a_sid_the_record_no_longer_holds_is_not_announced() {
        assert!(!retried_first_connection(&record(&[]), "PA_a"));
        assert!(!retried_first_connection(&record(&["PA_b"]), "PA_a"));
    }

    /// The `created_at` (unix seconds) of the join event that created the
    /// state, and of a later join event.
    const FIRST: i64 = 1_790_000_000;
    const LATER: i64 = FIRST + 7;

    /// A voice state as `create_voice_state` writes it for a join event
    /// created at `created_at`.
    fn state_of(created_at: i64) -> UserVoiceState {
        UserVoiceState {
            id: "u".to_string(),
            joined_at: event_joined_at(created_at),
            is_receiving: true,
            is_publishing: false,
            screensharing: false,
            camera: false,
            screen_video: false,
            recording: false,
            rc_capable: false,
            watching: false,
        }
    }

    #[test]
    fn a_retry_matches_the_joined_at_its_first_attempt_wrote() {
        let state = state_of(FIRST);
        assert!(retried_join(
            Some(&state),
            event_joined_at(FIRST),
            &record(&["PA_a"]),
            "PA_a"
        ));
    }

    /// Residual (a) of the Wave B re-audit: the backstop's removal after a
    /// `Survivor` failed, so the over-cap sibling is still recorded next to
    /// the retried connection. The retry must re-run the backstop.
    #[test]
    fn a_retry_after_a_failed_backstop_removal_is_still_a_retry() {
        let state = state_of(FIRST);
        assert!(retried_join(
            Some(&state),
            event_joined_at(FIRST),
            &record(&["PA_a", "PA_b"]),
            "PA_a"
        ));
    }

    /// Residual (b): a sibling recorded between the first attempt's failure
    /// and its retry. The retry is announced; the sibling's own join, a
    /// later event, is not a retry.
    #[test]
    fn a_sibling_recorded_before_the_retry_does_not_hide_it() {
        let state = state_of(FIRST);
        let both = record(&["PA_a", "PA_b"]);
        assert!(retried_join(
            Some(&state),
            event_joined_at(FIRST),
            &both,
            "PA_a"
        ));
        assert!(!retried_join(
            Some(&state),
            event_joined_at(LATER),
            &both,
            "PA_b"
        ));
    }

    /// Residual (c-prime): a stale sid (a connection whose own leave never
    /// arrived) recorded next to the retried connection.
    #[test]
    fn a_stale_recorded_sid_does_not_hide_a_retry() {
        let state = state_of(FIRST);
        assert!(retried_join(
            Some(&state),
            event_joined_at(FIRST),
            &record(&["PA_a", "PA_stale"]),
            "PA_a"
        ));
    }

    /// Residual (c): a state no connection in the record created (one from
    /// before the record existed, or a ghost), with this sid the only one
    /// recorded. That is a second connection of a user every roster already
    /// shows: not announced again, and the state's flags are not reset.
    #[test]
    fn a_legacy_or_ghost_state_is_not_a_retry() {
        let ghost = state_of(FIRST);
        assert!(!retried_join(
            Some(&ghost),
            event_joined_at(LATER),
            &record(&["PA_c"]),
            "PA_c"
        ));
        assert!(!retried_join(
            Some(&ghost),
            event_joined_at(LATER),
            &record(&[]),
            "PA_c"
        ));
    }

    #[test]
    fn a_second_connection_is_not_a_retry() {
        let state = state_of(FIRST);
        assert!(!retried_join(
            Some(&state),
            event_joined_at(LATER),
            &record(&["PA_a", "PA_b"]),
            "PA_b"
        ));
        assert!(!retried_join(
            Some(&state),
            event_joined_at(FIRST - 1),
            &record(&["PA_b"]),
            "PA_b"
        ));
    }

    /// With no state left to compare against, the record decides
    /// (`retried_first_connection`).
    #[test]
    fn with_no_state_the_record_decides() {
        let at = event_joined_at(FIRST);
        assert!(retried_join(None, at, &record(&["PA_a"]), "PA_a"));
        assert!(!retried_join(None, at, &record(&["PA_a", "PA_b"]), "PA_a"));
        assert!(!retried_join(None, at, &record(&["PA_b"]), "PA_a"));
        assert!(!retried_join(None, at, &record(&[]), "PA_a"));
    }

    /// One process-lifetime runtime for the async tests below.
    /// `redis_kiss` pools connections globally, and a pooled connection made
    /// on a runtime that has since shut down is dead; the db crate's voice
    /// tests share one runtime for the same reason.
    fn rt() -> &'static rocket::tokio::runtime::Runtime {
        static RT: std::sync::OnceLock<rocket::tokio::runtime::Runtime> =
            std::sync::OnceLock::new();
        RT.get_or_init(|| {
            rocket::tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap()
        })
    }

    /// WBR-1 through the REAL storage path, on live Redis: the `joined_at` a
    /// retried event derives (`event_joined_at`, seconds) compares EQUAL to
    /// the one `create_voice_state` stored (milliseconds) and
    /// `get_voice_state` read back, so the retry rule can hold; a sibling's
    /// later event does not. Also WBR-7 (the Wave B audit's N1): recording
    /// the same sid again once its first attempt wrote the state answers
    /// `false` and leaves ONE record entry. Needs Redis, like the db crate's
    /// voice tests. Everything is read before the cleanup and asserted
    /// after it, so a failure leaves no keys behind.
    #[test]
    fn a_retried_join_matches_the_state_its_first_attempt_stored_in_redis() {
        rt().block_on(async {
            let channel = UserVoiceChannel {
                id: format!("C2TEST{}", ulid::Ulid::new()),
                server_id: None,
            };
            let user = format!("C2USER{}", ulid::Ulid::new());
            let sibling = format!("{user}:B");
            let created_at: i64 = 1_790_000_000;

            // The first attempt: recorded with no state yet, then the state.
            let first = record_voice_connection(&channel, &user, "PA_a", &user).await;
            let created = create_voice_state(&channel, &user, event_joined_at(created_at)).await;
            // Its retry records the same sid again; then a sibling records.
            let retried = record_voice_connection(&channel, &user, "PA_a", &user).await;
            let recorded_once = recorded_voice_connections(&channel, &user).await;
            let second = record_voice_connection(&channel, &user, "PA_b", &sibling).await;
            let recorded = recorded_voice_connections(&channel, &user).await;
            let state = get_voice_state(&channel, &user).await;

            let cleanup = delete_channel_voice_state(&channel, std::slice::from_ref(&user)).await;
            let state_after = get_voice_state(&channel, &user).await;
            let recorded_after = recorded_voice_connections(&channel, &user).await;

            assert!(first.unwrap(), "no state yet: a first connection");
            assert_eq!(created.unwrap().joined_at, event_joined_at(created_at));
            assert!(!retried.unwrap(), "the retry finds the state (WBR-7)");
            assert_eq!(
                recorded_once.unwrap(),
                vec![("PA_a".to_string(), user.clone())],
                "the same sid recorded twice is ONE entry"
            );
            assert!(!second.unwrap(), "the sibling finds the state");

            let recorded = recorded.unwrap();
            assert_eq!(recorded.len(), 2, "{recorded:?}");
            let state = state.unwrap().expect("the state the first attempt wrote");
            assert_eq!(
                state.joined_at,
                event_joined_at(created_at),
                "the stored joined_at must read back exactly"
            );
            assert!(
                retried_join(Some(&state), event_joined_at(created_at), &recorded, "PA_a"),
                "the retry is a retry, sibling recorded or not"
            );
            assert!(
                !retried_join(
                    Some(&state),
                    event_joined_at(created_at + 1),
                    &recorded,
                    "PA_b"
                ),
                "a sibling created a second later is not"
            );

            cleanup.unwrap();
            assert!(state_after.unwrap().is_none(), "the state is cleaned up");
            assert!(
                recorded_after.unwrap().is_empty(),
                "the record is cleaned up"
            );
        });
    }

    #[test]
    fn survivor_flags_a_camera_sets_camera_only() {
        let listed = vec![participant("u:A", "PA_a", &[(1, false)])];
        assert_eq!(
            flags(&survivor_track_flags(&listed, "u", "PA_gone")),
            [Some(true), Some(false), Some(false), Some(false)]
        );
    }

    #[test]
    fn survivor_flags_a_microphone_sets_is_publishing_only() {
        let listed = vec![participant("u:A", "PA_a", &[(2, false)])];
        assert_eq!(
            flags(&survivor_track_flags(&listed, "u", "PA_gone")),
            [Some(false), Some(true), Some(false), Some(false)]
        );
    }

    #[test]
    fn survivor_flags_screen_video_sets_screensharing_and_screen_video() {
        let listed = vec![participant("u", "PA_a", &[(3, false)])];
        assert_eq!(
            flags(&survivor_track_flags(&listed, "u", "PA_gone")),
            [Some(false), Some(false), Some(true), Some(true)]
        );
    }

    #[test]
    fn survivor_flags_screen_audio_is_screensharing_but_not_screen_video() {
        let listed = vec![participant("u:A", "PA_a", &[(4, false), (0, false)])];
        assert_eq!(
            flags(&survivor_track_flags(&listed, "u", "PA_gone")),
            [Some(false), Some(false), Some(true), Some(false)]
        );
    }

    #[test]
    fn survivor_flags_a_muted_track_is_off() {
        let listed = vec![participant(
            "u:A",
            "PA_a",
            &[(1, true), (2, true), (3, true), (4, true)],
        )];
        assert_eq!(flags(&survivor_track_flags(&listed, "u", "PA_gone")), OFF);
    }

    #[test]
    fn survivor_flags_every_flag_is_written_when_nothing_survives() {
        assert_eq!(flags(&survivor_track_flags(&[], "u", "PA_gone")), OFF);
    }

    #[test]
    fn survivor_flags_the_departed_connection_does_not_count() {
        let listed = vec![
            participant("u:B", "PA_gone", &[(1, false), (3, false)]),
            participant("u:A", "PA_a", &[(2, false)]),
        ];
        assert_eq!(
            flags(&survivor_track_flags(&listed, "u", "PA_gone")),
            [Some(false), Some(true), Some(false), Some(false)]
        );
    }

    #[test]
    fn survivor_flags_another_user_does_not_count() {
        let listed = vec![
            participant("uu:A", "PA_x", &[(1, false), (2, false), (3, false)]),
            participant("v", "PA_v", &[(4, false)]),
        ];
        assert_eq!(flags(&survivor_track_flags(&listed, "u", "PA_gone")), OFF);
    }

    #[test]
    fn survivor_flags_a_survivors_leg_counts_and_the_departed_leg_does_not() {
        // The survivor's leg shares a screen: it is the owner's share.
        let listed = vec![
            participant("u:A", "PA_a", &[]),
            participant("u:A:screen", "PA_leg_a", &[(3, false)]),
        ];
        assert_eq!(
            flags(&survivor_track_flags(&listed, "u", "PA_gone")),
            [Some(false), Some(false), Some(true), Some(true)]
        );

        // A leg of the connection that left (still listed) is not.
        let listed = vec![
            participant("u", "PA_a", &[]),
            participant("u:B:screen", "PA_leg_b", &[(3, false), (4, false)]),
        ];
        assert_eq!(flags(&survivor_track_flags(&listed, "u", "PA_gone")), OFF);
    }

    #[test]
    fn survivor_flags_a_leg_is_never_a_survivor() {
        // Only the departed connection's leg is listed: nothing survives.
        let listed = vec![participant("u:B:screen", "PA_leg_b", &[(3, false)])];
        assert_eq!(flags(&survivor_track_flags(&listed, "u", "PA_gone")), OFF);
    }

    use super::{
        registered_device, registration_of, seat_registration, Database, SeatRegistration,
    };
    use revolt_database::{iso8601_timestamp::Timestamp, E2EEIdentity, E2EESignedKey};
    use revolt_result::create_error;

    /// Only a device-qualified primary is read: exactly two segments, both
    /// non-empty. Mutations this catches: the `participant_leg` guard
    /// dropped (a screen leg, or any third segment, then reads as device
    /// `d:screen`), and the empty-segment guard dropped.
    #[test]
    fn registered_device_reads_only_a_two_segment_primary() {
        assert_eq!(registered_device("u:d"), Some(("u", "d")));
        for skipped in [
            "u",
            "u:d:screen",
            "u::screen",
            "u:d:x",
            "u:d:",
            "u:",
            ":d",
            ":",
            "",
        ] {
            assert_eq!(registered_device(skipped), None, "`{skipped}`");
        }
    }

    /// NotFound is read by error TYPE; every other failure fails open.
    /// Mutations this catches: every error read as `Gone` (a failed read
    /// then evicts, failing closed), NotFound read as `Unread` (nothing is
    /// ever evicted), and a match on the error's text rather than its type
    /// (the `FailedValidation` case says "not found").
    #[test]
    fn registration_of_reads_not_found_by_type() {
        let ok: revolt_result::Result<()> = Ok(());
        assert_eq!(registration_of(&ok), SeatRegistration::Registered);

        let not_found: revolt_result::Result<()> = Err(create_error!(NotFound));
        assert_eq!(registration_of(&not_found), SeatRegistration::Gone);

        for failed in [
            create_error!(DatabaseError {
                operation: "find_one".to_string(),
                collection: "e2ee_identities".to_string()
            }),
            create_error!(InternalError),
            create_error!(FailedValidation {
                error: "not found".to_string()
            }),
        ] {
            let lookup: revolt_result::Result<()> = Err(failed);
            assert_eq!(
                registration_of(&lookup),
                SeatRegistration::Unread,
                "{lookup:?}"
            );
        }
    }

    fn identity_row(user_id: &str, device_id: &str) -> E2EEIdentity {
        E2EEIdentity {
            id: E2EEIdentity::composite_id(user_id, device_id),
            user_id: user_id.to_string(),
            device_id: device_id.to_string(),
            protocol_version: 1,
            ed25519_key: "ed25519".to_string(),
            curve25519_key: "curve25519".to_string(),
            signature: "signature".to_string(),
            fallback_key: E2EESignedKey {
                key_id: "fallback0".to_string(),
                key: "key".to_string(),
                signature: "signature".to_string(),
            },
            previous_fallback_key: None,
            created_at: Timestamp::now_utc(),
            last_seen_at: Timestamp::now_utc(),
            last_session_id: "session0".to_string(),
            features: 0,
            features_signature: None,
        }
    }

    /// The registration check through the real lookup, on the reference
    /// database: a registered device is `Registered`; a device-qualified
    /// connection with no identity row is `Gone`, which is what the real
    /// lookup's NotFound reads as (the join then evicts it and records
    /// nothing, pinned in `the_registration_check_evicts_and_returns`); and
    /// a bare identity or a screen leg is `Unchecked` even with no row behind
    /// it, so it is never evicted. A failed read cannot be injected here; it
    /// is pinned by value in `registration_of_reads_not_found_by_type`.
    /// Mutations this catches: the lookup handed the wrong user or device
    /// (the registered device reads `Gone`), and the `registered_device`
    /// filter removed so every identity is read (the bare identity and the
    /// legs then read `Gone`).
    #[test]
    fn the_registration_check_reads_the_identity_row() {
        rt().block_on(async {
            let db = Database::Reference(Default::default());
            db.insert_e2ee_identity(&identity_row("RUSER1", "dev1"))
                .await
                .unwrap();

            for (identity, want) in [
                ("RUSER1:dev1", SeatRegistration::Registered),
                ("RUSER1:dev2", SeatRegistration::Gone),
                ("RUSER2:dev1", SeatRegistration::Gone),
                ("RUSER2", SeatRegistration::Unchecked),
                ("RUSER2:dev1:screen", SeatRegistration::Unchecked),
                ("RUSER1:dev2:screen", SeatRegistration::Unchecked),
            ] {
                assert_eq!(
                    seat_registration(&db, "RCHANNEL", identity).await,
                    want,
                    "`{identity}`"
                );
            }
        });
    }

    use super::is_user_participant;
    use livekit_protocol::participant_info::Kind as ParticipantKind;
    use revolt_database::{
        voice::{is_screen_leg, screen_leg_identity},
        voice_mode_admits, voice_seat_of_identity, VoiceAdmission, VoiceModeRefusal, VoiceSeat,
    };

    /// Only a standard participant is a user. Every other kind the media
    /// server knows is not, nor is a number this build does not know; a
    /// webhook that carries no kind reads as standard, so no user is ever
    /// filtered out. Mutation this catches: the rule turned into a list of
    /// refused kinds (`kind != Egress`), which lets every kind not listed
    /// through.
    #[test]
    fn only_a_standard_participant_is_a_user() {
        assert!(is_user_participant(ParticipantKind::Standard as i32));
        assert!(is_user_participant(ParticipantInfo::default().kind));
        for kind in [
            ParticipantKind::Ingress,
            ParticipantKind::Egress,
            ParticipantKind::Sip,
            ParticipantKind::Agent,
            ParticipantKind::Connector,
            ParticipantKind::Bridge,
        ] {
            assert!(!is_user_participant(kind as i32), "{kind:?}");
        }
        for unknown in [5, 6, 9, 99, -1, i32::MAX] {
            assert!(!is_user_participant(unknown), "{unknown}");
        }
    }

    /// A `participant_joined` body as the media server posts it, decoded the
    /// way the handler decodes it. `WebhookReceiver::receive` checks the
    /// signature and then runs `serde_json::from_str` into a `WebhookEvent`;
    /// this runs that last step alone, since a test holds no signed token.
    /// A participant whose body carries no `kind`, or `STANDARD`, or `0`,
    /// is a user and goes on to the join arms (a screen leg here); an
    /// egress, spelled `EGRESS` or `2`, is not. So a media server that never
    /// sends the field has nobody filtered out. Mutations this catches: the
    /// rule comparing against anything but the decoded standard value, and
    /// the handler reading another field than the decoded `kind`.
    #[test]
    fn a_decoded_join_is_a_user_only_when_its_kind_is_standard() {
        let body = |kind: &str| {
            [
                r#"{"event":"participant_joined","room":{"sid":"RM_test","name":"01CHANNEL","#,
                r#""metadata":"{\"server\":\"01SERVER\"}"},"participant":{"sid":"PA_test","#,
                r#""identity":"01USER:dev1:screen","state":"ACTIVE","joinedAt":"1790000000","#,
                r#""isPublisher":true"#,
                kind,
                r#"},"id":"EV_test","createdAt":"1790000000"}"#,
            ]
            .concat()
        };

        for (kind, is_user) in [
            ("", true),
            (r#","kind":"STANDARD""#, true),
            (r#","kind":0"#, true),
            (r#","kind":"EGRESS""#, false),
            (r#","kind":2"#, false),
        ] {
            let decoded = serde_json::from_str::<livekit_protocol::WebhookEvent>(&body(kind));
            let event = decoded.unwrap_or_else(|error| panic!("`{kind}`: {error}"));
            assert_eq!(event.event, "participant_joined", "`{kind}`");
            assert_eq!(
                event.room.as_ref().map(|room| room.name.as_str()),
                Some("01CHANNEL"),
                "`{kind}`"
            );

            let participant = event.participant.as_ref().expect("a participant");
            assert_eq!(participant.identity, "01USER:dev1:screen", "`{kind}`");
            assert!(is_screen_leg(&participant.identity), "`{kind}`");
            assert_eq!(is_user_participant(participant.kind), is_user, "`{kind}`");

            // The condition the handler removes a join on, as it writes it.
            let removed = event.event == "participant_joined"
                && event
                    .participant
                    .as_ref()
                    .is_some_and(|participant| !is_user_participant(participant.kind));
            assert_eq!(removed, !is_user, "`{kind}`");
        }
    }

    /// Each event that carries a participant, as the media server posts it
    /// and decoded as the handler decodes it, put through the handler's two
    /// kind checks in its order and as it writes them. A participant that is
    /// no user (every kind but standard, by name or by number) is removed on
    /// its join and ignored on its leave and on every track event, whatever
    /// its identity says: a bare user id, a device seat or a screen leg. A
    /// user (no kind, `STANDARD` or `0`) is held by neither and goes on to
    /// the arms. A `room_finished` carries no participant and is held by
    /// neither. Mutations this catches: the ignore narrowed to the leave or
    /// to the track events, the join ignored instead of removed, and either
    /// check reading another field than the decoded `kind`.
    #[test]
    fn a_decoded_event_of_no_user_is_removed_on_its_join_and_ignored_otherwise() {
        let body = |event: &str, identity: &str, kind: &str| {
            let track = if event.starts_with("track_") {
                r#","track":{"sid":"TR_test"}"#
            } else {
                ""
            };
            [
                r#"{"event":""#,
                event,
                r#"","room":{"sid":"RM_test","name":"01CHANNEL"},"#,
                r#""participant":{"sid":"PA_test","identity":""#,
                identity,
                r#"","state":"ACTIVE","joinedAt":"1790000000","isPublisher":true"#,
                kind,
                "\u{7d}",
                track,
                r#","id":"EV_test","createdAt":"1790000000"}"#,
            ]
            .concat()
        };
        // The two checks the handler makes, in its order, as it writes them.
        let held = |event: &livekit_protocol::WebhookEvent| {
            let removed = event.event == "participant_joined"
                && event
                    .participant
                    .as_ref()
                    .is_some_and(|participant| !is_user_participant(participant.kind));
            let ignored = !removed
                && event
                    .participant
                    .as_ref()
                    .is_some_and(|participant| !is_user_participant(participant.kind));
            (removed, ignored)
        };

        let mut kinds = vec![
            (String::new(), true),
            (r#","kind":"STANDARD""#.to_string(), true),
            (r#","kind":0"#.to_string(), true),
        ];
        for kind in [
            ParticipantKind::Ingress,
            ParticipantKind::Egress,
            ParticipantKind::Sip,
            ParticipantKind::Agent,
            ParticipantKind::Connector,
            ParticipantKind::Bridge,
        ] {
            kinds.push((format!(r#","kind":"{}""#, kind.as_str_name()), false));
            kinds.push((format!(r#","kind":{}"#, kind as i32), false));
        }

        for name in [
            "participant_joined",
            "participant_left",
            "track_published",
            "track_unpublished",
            "track_muted",
            "track_unmuted",
        ] {
            for identity in ["01USER", "01USER:dev1", "01USER:dev1:screen"] {
                for (kind, is_user) in kinds.iter() {
                    let what = format!("`{name}` `{identity}` `{kind}`");
                    let text = body(name, identity, kind.as_str());
                    let decoded = serde_json::from_str::<livekit_protocol::WebhookEvent>(&text);
                    let event = decoded.unwrap_or_else(|error| panic!("{what}: {error}"));
                    assert_eq!(event.event, name, "{what}");
                    let participant = event.participant.as_ref().expect("a participant");
                    assert_eq!(participant.identity, identity, "{what}");
                    assert_eq!(is_user_participant(participant.kind), *is_user, "{what}");

                    let joined = name == "participant_joined";
                    let no_user = !*is_user;
                    assert_eq!(held(&event), (joined && no_user, !joined && no_user), "{what}");
                }
            }
        }

        let finished = concat!(
            r#"{"event":"room_finished","room":{"sid":"RM_test","name":"01CHANNEL"},"#,
            r#""id":"EV_test","createdAt":"1790000000"}"#,
        );
        let event = serde_json::from_str::<livekit_protocol::WebhookEvent>(finished)
            .expect("a room_finished");
        assert!(event.participant.is_none());
        assert_eq!(held(&event), (false, false));
    }

    /// The split the ingress makes on an identity (`is_screen_leg`: the leg
    /// arm, or else the member arm) against the seat the mode rules read
    /// from the same identity. A leg seat is only ever met in the leg arm
    /// and a primary seat only in the member arm, and everything else is
    /// malformed in whichever arm it lands, where the mode gate refuses it:
    /// `u:d:screen:extra` and `u:` are no primaries although the member arm
    /// gets them. The registration check reads a device exactly where the
    /// seat is a device seat. Mutations this catches: either parser changed
    /// alone (a fourth segment read as a leg, an empty device segment read
    /// as a bare or a device seat).
    #[test]
    fn the_join_arms_and_the_seat_rules_read_an_identity_alike() {
        let leg = |primary_has_device| VoiceSeat::ScreenLeg { primary_has_device };
        for (identity, in_leg_arm, seat) in [
            ("u", false, VoiceSeat::Bare),
            ("u:d", false, VoiceSeat::Device),
            ("u:d:screen", true, leg(true)),
            ("u::screen", true, leg(false)),
            ("u:d:screen:extra", false, VoiceSeat::Malformed),
            ("u::screen:extra", false, VoiceSeat::Malformed),
            ("u:d:x", false, VoiceSeat::Malformed),
            ("u:d:", false, VoiceSeat::Malformed),
            ("u:", false, VoiceSeat::Malformed),
            ("u::", false, VoiceSeat::Malformed),
            (":d", false, VoiceSeat::Malformed),
            (":d:screen", true, VoiceSeat::Malformed),
            ("::screen", true, VoiceSeat::Malformed),
            ("", false, VoiceSeat::Malformed),
        ] {
            let got = voice_seat_of_identity(identity);
            assert_eq!(got, seat, "`{identity}`");
            assert_eq!(is_screen_leg(identity), in_leg_arm, "`{identity}`");
            if matches!(got, VoiceSeat::ScreenLeg { .. }) {
                assert!(in_leg_arm, "a leg seat in the member arm: `{identity}`");
            }
            if matches!(got, VoiceSeat::Bare | VoiceSeat::Device) {
                assert!(!in_leg_arm, "a primary seat in the leg arm: `{identity}`");
            }
            assert_eq!(
                registered_device(identity).is_some(),
                got == VoiceSeat::Device,
                "`{identity}`"
            );
        }
    }

    /// The leg identity built for a primary names that primary's seat: the
    /// leg of a bare primary reads as a leg with no device, the leg of a
    /// device primary as a leg with one, and both go to the leg arm. The two
    /// primaries are the two shapes a join or a move token carries (`{user}`
    /// and `{user}:{device}`). Mutation this catches: `screen_leg_identity`
    /// building `user:screen` for a bare primary, which reads as a device
    /// seat named `screen`.
    #[test]
    fn a_leg_identity_names_the_seat_of_its_primary() {
        for (primary, primary_seat, primary_has_device) in [
            ("U", VoiceSeat::Bare, false),
            ("U:D", VoiceSeat::Device, true),
        ] {
            assert_eq!(voice_seat_of_identity(primary), primary_seat, "`{primary}`");
            assert!(!is_screen_leg(primary), "`{primary}`");

            let leg = screen_leg_identity(primary);
            assert!(is_screen_leg(&leg), "`{leg}`");
            assert_eq!(
                voice_seat_of_identity(&leg),
                VoiceSeat::ScreenLeg { primary_has_device },
                "`{leg}`"
            );
        }
    }

    /// The mode rule as it reads a leg's identity, on channel rows as they
    /// are stored. A malformed identity is refused in every channel, first.
    /// A channel that stores a mode this build does not know refuses every
    /// other seat with `UnknownMode` (plan F19), a member's leg with a device
    /// or without one and a guest's leg alike: nobody is seated there until
    /// the server is updated. Otherwise a member's leg is refused only where
    /// the channel requires a device (Encrypted-only) and its primary has
    /// none, and that holds for a disabled channel too; a channel with no
    /// stored mode, and an Open one, take every well-formed leg, as before
    /// the mode existed; and a guest has no leg in any channel. Mutations
    /// this catches: an unknown mode read as Automatic, or as Encrypted-only
    /// (a leg with a device then gets in), the mode read through the
    /// enabled-only voice settings (a disabled channel then reads as
    /// Automatic), and a guest's leg let into an Open channel.
    #[test]
    fn a_leg_is_refused_where_the_mode_refuses_its_primary() {
        let voice_channel = |voice: &serde_json::Value| {
            channel_row(serde_json::json!({
                "channel_type": "TextChannel",
                "_id": "RVOICE",
                "server": "RSERVER",
                "name": "voice",
                "voice": voice,
            }))
        };
        let admits = |channel: &Channel, is_guest: bool, identity: &str| {
            voice_mode_admits(&VoiceAdmission::for_channel(
                channel,
                None,
                false,
                None,
                is_guest,
                voice_seat_of_identity(identity),
                false,
            ))
        };

        let device_required = Err(VoiceModeRefusal::DeviceRequired);
        let unknown_mode = Err(VoiceModeRefusal::UnknownMode);
        let not_open = Err(VoiceModeRefusal::GuestChannelNotOpen);
        for (voice, bare_leg, device_leg, guest_leg) in [
            (serde_json::json!({}), Ok(()), Ok(()), not_open),
            (
                serde_json::json!({ "max_users": 5 }),
                Ok(()),
                Ok(()),
                not_open,
            ),
            (
                serde_json::json!({ "e2ee_mode": "Open" }),
                Ok(()),
                Ok(()),
                not_open,
            ),
            (
                serde_json::json!({ "e2ee_mode": "Open", "allow_guests": true }),
                Ok(()),
                Ok(()),
                not_open,
            ),
            (
                serde_json::json!({ "e2ee_mode": "EncryptedOnly" }),
                device_required,
                Ok(()),
                not_open,
            ),
            (
                serde_json::json!({ "e2ee_mode": "EncryptedOnly", "disabled": true }),
                device_required,
                Ok(()),
                not_open,
            ),
            (
                serde_json::json!({ "e2ee_mode": "SomethingNewer" }),
                unknown_mode,
                unknown_mode,
                unknown_mode,
            ),
        ] {
            let channel = voice_channel(&voice);
            assert_eq!(admits(&channel, false, "u::screen"), bare_leg, "{voice}");
            assert_eq!(admits(&channel, false, "u:d:screen"), device_leg, "{voice}");
            for leg in ["u::screen", "u:d:screen"] {
                assert_eq!(
                    admits(&channel, true, leg),
                    guest_leg,
                    "a guest's leg `{leg}`: {voice}"
                );
            }
            for malformed in ["u:d:screen:extra", "u:", "::screen"] {
                assert_eq!(
                    admits(&channel, false, malformed),
                    Err(VoiceModeRefusal::MalformedSeat),
                    "`{malformed}`: {voice}"
                );
            }
        }
    }

    /// A join as the media server posts it, decoded the way the handler
    /// decodes it: the `mode` attribute the token set reaches
    /// `minted_mode_of`, and a participant whose token set none (minted
    /// under Automatic) reads `None`, whatever other attributes it carries.
    /// Mutation this catches: the reader handed another key than `mode`.
    #[test]
    fn a_decoded_join_carries_the_mode_its_token_was_minted_under() {
        use super::minted_mode_of;

        let body = |attributes: &str| {
            [
                r#"{"event":"participant_joined","room":{"sid":"RM_test","name":"01CHANNEL"},"#,
                r#""participant":{"sid":"PA_test","identity":"01USER:dev1","state":"ACTIVE","#,
                r#""joinedAt":"1790000000""#,
                attributes,
                r#"},"id":"EV_test","createdAt":"1790000000"}"#,
            ]
            .concat()
        };

        for (attributes, minted) in [
            ("", None),
            (r#","attributes":{"conn":"n1"}"#, None),
            (
                r#","attributes":{"conn":"n1","mode":"EncryptedOnly"}"#,
                Some("EncryptedOnly"),
            ),
            (r#","attributes":{"mode":"Open"}"#, Some("Open")),
        ] {
            let decoded = serde_json::from_str::<livekit_protocol::WebhookEvent>(&body(attributes));
            let event = decoded.unwrap_or_else(|error| panic!("`{attributes}`: {error}"));
            let participant = event.participant.as_ref().expect("a participant");
            assert_eq!(minted_mode_of(participant), minted, "`{attributes}`");
        }
    }

    /// FA-M1, the leg join: a leg whose token was minted under Open, on a
    /// channel that stores Encrypted-only now, is refused by the publish
    /// re-check, as is a leg minted under Automatic (no attribute) or under a
    /// value this build does not mint. The control: the same leg minted under
    /// Encrypted-only is admitted, so the refusals are the minted mode's and
    /// not the seat's, the permission's or the AFK gate's. The owner is used
    /// so that the permission calculus admits (`GrantAllSafe`); the mode
    /// binds the owner like anybody. Reference database.
    #[test]
    fn a_leg_minted_under_another_mode_is_refused() {
        use super::screen_leg_owner_may_publish;
        use revolt_database::{Server, User};
        use revolt_models::v0::DataCreateServer;

        rt().block_on(async {
            let db = Database::Reference(Default::default());
            let owner = User::create(&db, "LegModeOwner".to_string(), None, None)
                .await
                .expect("`User`");
            let server = Server::create(
                &db,
                DataCreateServer {
                    name: "LegModeServer".to_string(),
                    description: None,
                    nsfw: None,
                    protected_mode: None,
                },
                &owner,
                false,
            )
            .await
            .expect("`Server`")
            .0;
            db.insert_channel(&channel_row(serde_json::json!({
                "channel_type": "TextChannel",
                "_id": "RLEGMODE",
                "server": server.id.clone(),
                "name": "voice",
                "voice": { "e2ee_mode": "EncryptedOnly" },
            })))
            .await
            .unwrap();
            let leg = format!("{}:D1:screen", owner.id);

            for (minted, expected) in [
                (Some("EncryptedOnly"), true),
                (Some("Open"), false),
                (None, false),
                (Some("SomethingNewer"), false),
            ] {
                assert_eq!(
                    screen_leg_owner_may_publish(&db, "RLEGMODE", &owner.id, &leg, minted)
                        .await
                        .expect("the re-check reads"),
                    expected,
                    "a leg minted under {minted:?} on an Encrypted-only channel"
                );
            }
        });
    }

    /// The leg re-check in a call of a Protected server: a member's leg may
    /// publish. A staff account that is a member is refused, although its
    /// permissions and its leg are the member's, and a staff account that is
    /// not a member is refused too. Controls: the `refuse_call_outsider` call
    /// dropped from `voice_mode_gate_with` in the database crate (the staff
    /// member's leg is admitted); `voice_mode_gate` dropped from the re-check
    /// (the same). Reference database.
    #[test]
    fn a_staff_leg_in_a_protected_servers_call_is_refused() {
        use super::screen_leg_owner_may_publish;
        use revolt_database::{Member, MemberCompositeKey, PartialUser, Server, User};
        use revolt_models::v0::DataCreateServer;

        rt().block_on(async {
            let db = Database::Reference(Default::default());
            let mut people = Vec::new();
            for (name, staff) in [
                ("CallsOwner", false),
                ("CallsMember", false),
                ("CallsStaff", true),
                ("CallsStranger", true),
            ] {
                let mut user = User::create(&db, name.to_string(), None, None)
                    .await
                    .expect("`User`");
                if staff {
                    let partial = PartialUser {
                        privileged: Some(true),
                        ..Default::default()
                    };
                    user.update(&db, partial, vec![]).await.expect("staff");
                }
                people.push(user);
            }

            let ordinary = Server::create(
                &db,
                DataCreateServer {
                    name: "CallsServer".to_string(),
                    description: None,
                    nsfw: None,
                    protected_mode: None,
                },
                &people[0],
                false,
            )
            .await
            .expect("`Server`")
            .0;
            let server = Server {
                id: "RCALLSSERVER".to_string(),
                channels: vec!["RCALLS".to_string()],
                system_messages: None,
                protected_mode: true,
                ..ordinary
            };
            db.insert_server(&server).await.expect("`Server`");
            db.insert_channel(&channel_row(serde_json::json!({
                "channel_type": "TextChannel",
                "_id": "RCALLS",
                "server": server.id.clone(),
                "name": "calls",
                "voice": { "e2ee_mode": "EncryptedOnly" },
                "no_text": true,
            })))
            .await
            .expect("`Channel`");
            for member in &people[..3] {
                db.insert_or_merge_member(&Member {
                    id: MemberCompositeKey {
                        server: server.id.clone(),
                        user: member.id.clone(),
                    },
                    ..Default::default()
                })
                .await
                .expect("`Member`");
            }

            for (user, expected) in people.iter().zip([true, true, false, false]) {
                let leg = format!("{}:D1:screen", user.id);
                assert_eq!(
                    screen_leg_owner_may_publish(
                        &db,
                        "RCALLS",
                        &user.id,
                        &leg,
                        Some("EncryptedOnly")
                    )
                    .await
                    .expect("the re-check reads"),
                    expected,
                    "{}",
                    user.username
                );
            }
        });
    }

    use super::{room_server_id, stored_room_channel, RoomMetadata, RoomServer};
    use revolt_database::Channel;

    fn channel_row(row: serde_json::Value) -> Channel {
        serde_json::from_value(row).expect("a channel row")
    }

    fn metadata(server: Option<&str>) -> Option<RoomMetadata> {
        Some(RoomMetadata {
            server: server.map(str::to_string),
        })
    }

    /// `room_server_id` on the reference database. Metadata wins and nothing
    /// is read for it: it answers for a room that is not a channel at all,
    /// and over what the channel row says. Without metadata a server channel
    /// answers its server, a DM and a group answer `None`, and a room that is
    /// not a channel is `ChannelGone`, never a DM call. Mutations this
    /// catches: the channel read ahead of the metadata, the fallback
    /// answering `None` for a server channel (the join would be recorded as a
    /// DM call), and a missing channel read as a DM call or an error.
    #[test]
    fn room_server_id_answers_from_metadata_then_the_channel() {
        rt().block_on(async {
            let db = Database::Reference(Default::default());
            for row in [
                serde_json::json!({
                    "channel_type": "TextChannel",
                    "_id": "RTEXT",
                    "server": "RSERVER",
                    "name": "voice",
                }),
                serde_json::json!({
                    "channel_type": "DirectMessage",
                    "_id": "RDM",
                    "active": true,
                    "recipients": ["RUSER1", "RUSER2"],
                }),
                serde_json::json!({
                    "channel_type": "Group",
                    "_id": "RGROUP",
                    "name": "group",
                    "owner": "RUSER1",
                    "recipients": ["RUSER1", "RUSER2"],
                }),
            ] {
                db.insert_channel(&channel_row(row)).await.unwrap();
            }

            let known = |server: Option<&str>| RoomServer::Known(server.map(str::to_string));
            for (room_metadata, channel_id, want) in [
                (metadata(Some("ROTHER")), "RMISSING", known(Some("ROTHER"))),
                (metadata(Some("ROTHER")), "RTEXT", known(Some("ROTHER"))),
                (metadata(None), "RTEXT", known(None)),
                (None, "RTEXT", known(Some("RSERVER"))),
                (None, "RDM", known(None)),
                (None, "RGROUP", known(None)),
                (None, "RMISSING", RoomServer::ChannelGone),
            ] {
                assert_eq!(
                    room_server_id(&db, room_metadata.clone(), channel_id)
                        .await
                        .unwrap(),
                    want,
                    "{room_metadata:?} in `{channel_id}`"
                );
            }
        });
    }

    /// `stored_room_channel` passes a failed Redis read through (500, so
    /// LiveKit retries) and falls back to the channel with no server only
    /// after every user was read. Mutations this catches: the read's error
    /// swallowed (a blip then tears down under the wrong keys and answers
    /// 200), the match on the channel id dropped, and the fallback moved
    /// into the loop.
    #[test]
    fn stored_room_channel_passes_its_read_error_through() {
        let body = fn_body("async fn stored_room_channel(");
        assert!(body.starts_with("for user_id in user_ids \u{7b}"), "{body}");
        let read = once(&body, "get_user_voice_channels(user_id) .await?");
        let found = once(&body, ".find(|channel| channel.id == channel_id)");
        let held = once(&body, "return Ok(channel);");
        assert!(read < found && found < held, "{body}");
        assert!(
            body.ends_with(
                "\u{7d} \u{7d} Ok(UserVoiceChannel \u{7b} id: channel_id.to_string(), \
                 server_id: None, \u{7d})"
            ),
            "{body}"
        );
        assert_eq!(body.matches("Ok(").count(), 2, "{body}");
        for banned in ["unwrap_or", ".ok()", "let _ =", "Err("] {
            assert!(!body.contains(banned), "`{banned}` in {body}");
        }
    }

    /// `stored_room_channel` on live Redis (like the retried-join test
    /// above): the channel as the first listed user who holds it stores it,
    /// server included, skipping a user who holds none; with nobody holding
    /// it, the channel with no server. Mutations this catches: the server
    /// dropped from the stored channel, a user who holds no state answering
    /// for the room, and another channel of the same user answering.
    #[test]
    fn stored_room_channel_reads_the_server_from_stored_voice_state() {
        rt().block_on(async {
            let channel = UserVoiceChannel {
                id: format!("C2GONE{}", ulid::Ulid::new()),
                server_id: Some(format!("C2SERVER{}", ulid::Ulid::new())),
            };
            let other = UserVoiceChannel {
                id: format!("C2OTHER{}", ulid::Ulid::new()),
                server_id: None,
            };
            let holder = format!("C2USER{}", ulid::Ulid::new());
            let stranger = format!("C2USER{}", ulid::Ulid::new());

            let created =
                create_voice_state(&channel, &holder, event_joined_at(1_790_000_000)).await;
            let created_other =
                create_voice_state(&other, &stranger, event_joined_at(1_790_000_000)).await;
            let both = stored_room_channel(&channel.id, &[stranger.clone(), holder.clone()]).await;
            let nobody = stored_room_channel(&channel.id, std::slice::from_ref(&stranger)).await;
            let empty = stored_room_channel(&channel.id, &[]).await;

            let cleanup = delete_channel_voice_state(&channel, std::slice::from_ref(&holder)).await;
            let cleanup_other =
                delete_channel_voice_state(&other, std::slice::from_ref(&stranger)).await;

            created.unwrap();
            created_other.unwrap();
            cleanup.unwrap();
            cleanup_other.unwrap();
            let unknown = UserVoiceChannel {
                id: channel.id.clone(),
                server_id: None,
            };
            assert_eq!(both.unwrap(), channel);
            assert_eq!(nobody.unwrap(), unknown);
            assert_eq!(empty.unwrap(), unknown);
        });
    }

    use super::{
        answered_elsewhere_applies, answered_elsewhere_signal, answers_call_ring,
        call_ended_signal, lone_join, ring_signal, CallRing, DmCallSignal, JoinMarkers, LoneJoin,
        CALL_REASON_ANSWERED_ELSEWHERE, CALL_REASON_CANCELLED, CALL_REASON_ENDED,
    };
    use revolt_database::voice::CALL_RING_GRACE_SECS;

    /// `text` with all whitespace removed and the trailing comma of a wrapped
    /// argument list dropped, so a pin reads the same however the call it is
    /// about is wrapped.
    fn squeezed(text: &str) -> String {
        text.split_whitespace()
            .collect::<String>()
            .replace(",)", ")")
    }

    /// The position, in the squeezed `text`, of the ONE place it reads
    /// `shape` (squeezed the same way).
    fn once_squeezed(text: &str, shape: &str) -> usize {
        once(&squeezed(text), &squeezed(shape))
    }

    /// The member join from its announce to its end: everything that runs
    /// once the join has gone out, when the webhook may no longer fail.
    fn after_the_join_announce() -> String {
        let body = member_arm("participant_joined");
        let announce = once(
            &body,
            "if let Some(source_channel) = get_user_moved_to_voice(channel_id, user_id).await? \u{7b}",
        );
        let after = &body[announce..];
        after[after.find('\u{7b}').unwrap()..].to_string()
    }

    /// With ring signals off this file reads no marker, keeps no ring record
    /// and publishes the pushes it always did. Each arm that does anything
    /// about a ring derives ONE switch, the feature flag together with "the
    /// channel has no server", and the flag is read nowhere else. With the
    /// switch off the join's ring is the old publish to the letter, and
    /// everything new sits in the branch after it. Mutations this catches:
    /// the join's switch reduced to `channel.server_id.is_none()` (the flag
    /// no longer turns anything off) or to the flag alone (a server voice
    /// channel gets a ring record), and the old ring changed, dropped, or
    /// moved in with the new code.
    #[test]
    fn the_ring_signals_hang_off_one_switch_in_each_arm() {
        let dense = dense();
        assert_eq!(
            dense
                .matches(
                    "letring_signals=config.features.call_signals&&channel.server_id.is_none();"
                )
                .count(),
            3,
            "the join, the leave and room_finished each derive the same switch"
        );
        assert_eq!(dense.matches("letring_signals").count(), 3);
        assert_eq!(
            dense.matches("call_signals").count(),
            3,
            "the flag is read through the switch and nowhere else"
        );
        for arm in ["participant_joined", "participant_left", "room_finished"] {
            once(
                &member_arm(arm),
                "let ring_signals = config.features.call_signals && channel.server_id.is_none();",
            );
        }

        let after = squeezed(&after_the_join_announce());
        let old_ring = squeezed(
            "let alone = members.map_or(0, |m| m.len()) <= 1; \
             if !ring_signals \u{7b} if alone \u{7b} let now = joined_at.to_string(); \
             if let Err(e) = amqp.dm_call_updated(user_id, channel_id, Some(&now), false, None).await \u{7b} \
             log::error!(\"failed to publish call ring push: \u{7b}e:?\u{7d}\"); \
             \u{7d} \u{7d} \u{7d} else \u{7b}",
        );
        let behind_the_switch = once(&after, &old_ring) + old_ring.len();
        for added in [
            "effective_call_ring_secs(",
            "stored_call_ring(",
            "lone_join(",
            "store_call_ring(",
            "note_call_ring_answered(",
            "answered_elsewhere_applies(",
            "publish_call_signal(",
        ] {
            let first = after
                .find(added)
                .unwrap_or_else(|| panic!("`{added}` is gone from the join: {after}"));
            assert!(
                behind_the_switch <= first,
                "`{added}` must sit behind the switch: {after}"
            );
        }
    }

    /// The answer marker and the video hint are collected on every announced
    /// join of a direct message or group, ahead of the roster read and under
    /// no condition, and both values are carried to the ring decision. A join
    /// that answers a ring finds the caller there and never reaches the ring,
    /// so a marker collected only on the way to the ring would outlive the
    /// call it answered and keep that user's own next call from ringing.
    /// Mutation this catches: the `let markers = ...` line moved from above
    /// the roster `match` into its `Ok(members)` arm, or into the branch
    /// that rings.
    #[test]
    fn the_join_markers_are_collected_before_the_roster_is_read() {
        let after = after_the_join_announce();
        let take = once(
            &after,
            "let markers = take_join_markers(ring_signals, channel_id, user_id).await;",
        );
        let roster = once(
            &after,
            "match get_voice_channel_members(&channel).await \u{7b}",
        );
        assert!(
            take < roster,
            "the markers are collected before the roster is read: {after}"
        );
        let before = &after[..take];
        assert_eq!(
            before.matches('\u{7b}').count(),
            before.matches('\u{7d}').count(),
            "the markers are collected under no condition: {after}"
        );
        once_squeezed(&after, "match lone_join(markers, stored.as_ref(), user_id,");
    }

    /// No exit of the member join leaves a marker behind: each of its five
    /// early returns (a channel that is gone, the refused connection, the
    /// unregistered device, the second connection, the cap backstop) drains
    /// the markers right before
    /// it returns, and the announced join collects them. One left behind
    /// would be read by that user's next join of the channel, up to two
    /// minutes later, and an answer marker read by a join that starts a call
    /// makes it ring nobody. Mutation this catches: any one of the five
    /// drains deleted.
    #[test]
    fn every_exit_of_the_member_join_drains_the_markers() {
        let body = member_arm("participant_joined");
        let drain = "take_join_markers(ring_signals, channel_id, user_id).await;";
        let exits = body.matches("return Ok(EmptyResponse);").count();
        assert_eq!(
            exits, 5,
            "a gone channel, the refusal, the registration check, the second connection \
             and the cap backstop: {body}"
        );
        assert_eq!(
            body.matches(&format!("{drain} return Ok(EmptyResponse);"))
                .count(),
            exits,
            "every early return drains the markers first: {body}"
        );
        assert_eq!(
            body.matches("take_join_markers(").count(),
            exits + 1,
            "the four exits, and the announced join: {body}"
        );
        assert!(
            body.rfind("return Ok(EmptyResponse);").unwrap()
                < once(&body, "EventV1::VoiceChannelJoin"),
            "{body}"
        );
        assert_eq!(
            dense().matches("take_join_markers(").count(),
            exits + 2,
            "no other arm reads a marker (the definition is the sixth)"
        );
    }

    /// The marker take reads nothing with the switch off, takes BOTH markers
    /// with it on (the video hint whatever the answer marker said), and
    /// reads a marker it could not read as absent. Mutations this catches:
    /// the `if !ring_signals` guard deleted (markers read with the feature
    /// off, and in server channels), and the answer marker's failure arm
    /// answering `true` (a failing store would then stop every ring).
    #[test]
    fn the_marker_take_reads_nothing_with_the_switch_off_and_fails_open() {
        let helper = fn_body("async fn take_join_markers(");
        assert!(
            helper.starts_with(
                "if !ring_signals \u{7b} return JoinMarkers::default(); \u{7d} let answer = "
            ),
            "nothing is read before the switch is checked: {helper}"
        );
        let answer = once(
            &helper,
            "let answer = match take_call_answer_marker(channel_id, user_id).await \u{7b} \
             Ok(answer) => answer, Err(error) => \u{7b}",
        );
        let video = once(
            &helper,
            "\u{7d}; let video = match take_call_video_hint(channel_id, user_id).await \u{7b} \
             Ok(video) => video, Err(error) => \u{7b}",
        );
        assert!(answer < video, "{helper}");
        assert_eq!(
            helper.matches("false \u{7d} \u{7d};").count(),
            2,
            "a marker that could not be read is read as absent: {helper}"
        );
        assert!(
            helper.ends_with("JoinMarkers \u{7b} answer, video \u{7d}"),
            "{helper}"
        );
        assert_eq!(
            JoinMarkers::default(),
            JoinMarkers {
                answer: false,
                video: false
            }
        );
    }

    /// Once the join is announced, nothing the ring signals add can fail the
    /// webhook or cut the arm short (a 500 there makes the media server
    /// retry, and the retry announces the join a second time). The arm calls
    /// none of the store's or the broker's fallible functions itself: each
    /// has exactly one home, a helper whose signature cannot return an error
    /// and whose body logs the failure and carries on. Mutations this
    /// catches: `stored_call_ring(channel_id).await` in the arm swapped for
    /// `get_call_ring(channel_id).await?` (or any other direct call), a
    /// `return` added after the announce, and a helper given a `Result` to
    /// return.
    #[test]
    fn nothing_the_ring_signals_add_can_fail_the_webhook() {
        let after = after_the_join_announce();
        assert!(
            !after.contains("return"),
            "nothing after the announce may cut the join short: {after}"
        );

        let dense = dense();
        for (call, home) in [
            ("take_call_answer_marker(", "take_join_markers"),
            ("take_call_video_hint(", "take_join_markers"),
            ("get_call_ring(", "stored_call_ring"),
            ("take_call_ring(", "take_stored_call_ring"),
            ("set_call_ring(", "store_call_ring"),
            ("mark_call_ring_answered(", "note_call_ring_answered"),
            (".dm_call_signal(", "publish_call_signal"),
        ] {
            assert!(
                !after.contains(call),
                "the join calls `{call}` directly: {after}"
            );
            assert_eq!(
                dense.matches(call).count(),
                1,
                "`{call}` is called in one place only, `{home}`"
            );
            once(&fn_body(&format!("async fn {home}(")), call);
        }

        for (name, signature) in [
            (
                "take_join_markers",
                "asyncfntake_join_markers(ring_signals:bool,channel_id:&str,user_id:&str)->JoinMarkers\u{7b}",
            ),
            (
                "stored_call_ring",
                "asyncfnstored_call_ring(channel_id:&str)->Option<CallRing>\u{7b}",
            ),
            (
                "take_stored_call_ring",
                "asyncfntake_stored_call_ring(channel_id:&str)->Option<CallRing>\u{7b}",
            ),
            (
                "store_call_ring",
                "asyncfnstore_call_ring(channel_id:&str,ring:&CallRing)\u{7b}",
            ),
            (
                "note_call_ring_answered",
                "asyncfnnote_call_ring_answered(channel_id:&str,ring:&CallRing)\u{7b}",
            ),
            (
                "publish_call_signal",
                "asyncfnpublish_call_signal(amqp:&AMQP,signal:DmCallSignal,what:&str)\u{7b}",
            ),
        ] {
            assert_eq!(
                dense.matches(signature).count(),
                1,
                "`{name}` must not be able to return an error"
            );
            let body = fn_body(&format!("async fn {name}("));
            for banned in [".await?", ")?", "return Err", "unwrap(", "expect(", "panic!"] {
                assert!(
                    !body.contains(banned),
                    "`{name}` must log a failure and carry on (`{banned}`): {body}"
                );
            }
        }
    }

    /// A join that leaves the joiner alone reads the stored ring, decides
    /// through `lone_join` (handed the markers, the stored ring, the joiner,
    /// and the join's own moment both as the push carries it and in unix
    /// seconds), and then: an answer does nothing; a repeated ring is sent
    /// as stored and NOT stored again; a new ring is stored first and then
    /// sent. Mutations this catches: `stored.as_ref()` swapped for `None`
    /// (every retry mints a new call id), a `store_call_ring` added to the
    /// repeated ring (its record rewritten on every retry), and the new
    /// ring's store dropped (a ring nobody can decline, ended as an old one).
    #[test]
    fn a_lone_join_stores_a_new_ring_only_and_sends_the_ring_it_decided_on() {
        let after = after_the_join_announce();
        let read = once_squeezed(&after, "let stored = stored_call_ring(channel_id).await;");
        let decide = once_squeezed(
            &after,
            "match lone_join(markers, stored.as_ref(), user_id, ulid::Ulid::new().to_string(), \
             joined_at.to_string(), event.created_at, ring_secs) \u{7b} \
             LoneJoin::Silent => \u{7b}\u{7d}",
        );
        let again = once_squeezed(
            &after,
            "LoneJoin::RingAgain(ring) => \u{7b} \
             publish_call_signal(amqp, ring_signal(&ring, channel_id), \"ring\").await; \u{7d}",
        );
        let new = once_squeezed(
            &after,
            "LoneJoin::RingNew(ring) => \u{7b} store_call_ring(channel_id, &ring).await; \
             publish_call_signal(amqp, ring_signal(&ring, channel_id), \"ring\").await; \u{7d}",
        );
        assert!(read < decide && decide < again && again < new, "{after}");
        assert_eq!(after.matches("store_call_ring(").count(), 1, "{after}");
        assert_eq!(after.matches("ring_signal(").count(), 2, "{after}");
    }

    /// A join into a call somebody else is already in reads the stored ring
    /// and does two separate things with it. It marks the ring answered when
    /// `answers_call_ring` says so, through the mark helper and never by
    /// writing the record back. And it publishes "answered elsewhere" only
    /// when `answered_elsewhere_applies` says so, handed the join's own
    /// moment and the ring length. Mutations this catches: the
    /// `answered_elsewhere_applies` condition dropped (every join silences,
    /// the caller's own and one long after the ring included), the mark made
    /// conditional on it, and the mark swapped for a `set_call_ring` of the
    /// record.
    #[test]
    fn a_join_into_a_live_call_marks_the_ring_and_silences_only_when_it_applies() {
        let after = after_the_join_announce();
        once_squeezed(
            &after,
            "\u{7d} else if let Some(ring) = stored_call_ring(channel_id).await \u{7b} \
             if answers_call_ring(&ring, user_id) \u{7b} \
             note_call_ring_answered(channel_id, &ring).await; \u{7d} \
             if answered_elsewhere_applies(&ring, user_id, event.created_at, ring_secs) \u{7b} \
             publish_call_signal(amqp, answered_elsewhere_signal(&ring, channel_id, user_id), \
             \"answered elsewhere\").await; \
             \u{7d} \u{7d} \u{7d} \u{7d} Err(error) => \u{7b}",
        );

        let mark = fn_body("async fn note_call_ring_answered(");
        assert!(
            mark.starts_with(
                "if let Err(error) = mark_call_ring_answered(&ring.call_id).await \u{7b}"
            ),
            "{mark}"
        );
        assert!(
            !mark.contains("set_call_ring") && !mark.contains("store_call_ring"),
            "the ring is marked answered on its own key, never by rewriting the record: {mark}"
        );
    }

    /// A ring skipped because the roster could not be read stores no record,
    /// so a record still stored belongs to an earlier call, and it is
    /// removed: left in place, the end push of THIS call would name the
    /// earlier call's caller and ring. Under the switch, and after the
    /// failure is reported. Mutation this catches: the
    /// `take_stored_call_ring(channel_id).await;` in the failure arm deleted.
    #[test]
    fn a_ring_skipped_on_a_failed_roster_read_removes_the_record_left_behind() {
        let after = after_the_join_announce();
        assert!(
            after.ends_with(
                "let _ = Err::<(), _>(error).to_internal_error(); \
                 if ring_signals \u{7b} take_stored_call_ring(channel_id).await; \u{7d} \u{7d} \u{7d}"
            ),
            "{after}"
        );
    }

    /// The end of a call: once the last connection has left and the roster
    /// is read as empty, the ring record is TAKEN (under the switch; nothing
    /// is read with it off), and with a record the end push is built from
    /// the record alone, by a function that is not handed the leaver at all.
    /// Without one it is the old end push to the letter. Mutations this
    /// catches: the `Some(ring)` arm publishing the old
    /// `dm_call_updated(user_id, ...)` (the push addressed from whoever left
    /// last, so the caller's own devices are told and the last leaver's are
    /// not), the take swapped for a read that leaves the record behind, the
    /// switch dropped from the take, and the take moved ahead of the roster
    /// read.
    #[test]
    fn the_end_of_a_call_takes_its_ring_and_is_addressed_from_it() {
        let body = member_arm("participant_left");
        once_squeezed(
            &body,
            "if leave == ConnectionLeave::Last \u{7b} \
             let members = get_voice_channel_members(&channel).await?; \
             if members.is_none_or(|m| m.is_empty()) \u{7b} \
             let ring = if ring_signals \u{7b} take_stored_call_ring(channel_id).await \u{7d} \
             else \u{7b} None \u{7d}; \
             match ring \u{7b} \
             Some(ring) => \u{7b} \
             publish_call_signal(amqp, call_ended_signal(&ring, channel_id), \"end\").await; \u{7d} \
             None => \u{7b} \
             if let Err(e) = amqp.dm_call_updated(user_id, channel_id, None, true, None).await \u{7b} \
             log::error!(\"failed to publish call end push: \u{7b}e:?\u{7d}\"); \
             \u{7d} \u{7d} \u{7d} \u{7d} EventV1::VoiceChannelLeave",
        );
        assert_eq!(body.matches("take_stored_call_ring(").count(), 1, "{body}");
        assert_eq!(body.matches("call_ended_signal(").count(), 1, "{body}");
        assert!(
            !body.contains("stored_call_ring(channel_id).await;"),
            "the record is taken, never read and left: {body}"
        );
        assert_eq!(
            dense()
                .matches("fncall_ended_signal(ring:&CallRing,channel_id:&str)->DmCallSignal\u{7b}")
                .count(),
            1,
            "the end push is built from the record and the channel, and cannot name the leaver"
        );
    }

    /// `room_finished` clears the roster without any leave, so it removes
    /// the ring record too, under the switch, and sends nothing (it never
    /// sent an end push). With the leave's end of call and the skipped ring,
    /// these are the only places this file removes a record. Mutation this
    /// catches: the `take_stored_call_ring(channel_id).await;` in
    /// `room_finished` deleted.
    #[test]
    fn a_finished_room_leaves_no_ring_record_behind() {
        let body = member_arm("room_finished");
        let cleared = once(&body, "delete_channel_voice_state(&channel, &[]).await?;");
        let removed = once(
            &body,
            "let ring_signals = config.features.call_signals && channel.server_id.is_none(); \
             if ring_signals \u{7b} take_stored_call_ring(channel_id).await; \u{7d}",
        );
        assert!(cleared < removed, "{body}");
        assert!(
            !body.contains("publish_call_signal(") && !body.contains("dm_call_"),
            "room_finished publishes no call push: {body}"
        );
        assert_eq!(
            dense().matches("take_stored_call_ring(").count(),
            4,
            "the definition, the leave's end of call, the skipped ring and room_finished"
        );
    }

    /// Every app rings for the same length of time, so the ring length is
    /// read in one place and only through the rule they all share (zero
    /// reads as 45 seconds, anything else is brought into range). Mutation
    /// this catches: `let ring_secs = config.api.livekit.call_ring_duration;`.
    #[test]
    fn the_ring_length_is_read_through_the_shared_rule() {
        let code = squeezed(&code());
        assert_eq!(code.matches("call_ring_duration").count(), 1);
        assert_eq!(code.matches("letring_secs").count(), 1);
        once(
            &code,
            "letring_secs=revolt_config::effective_call_ring_secs(config.api.livekit.call_ring_duration);",
        );
    }

    const CALLER: &str = "01CALLER";
    const CALLEE: &str = "01CALLEE";
    const RING_CHANNEL: &str = "01CHANNEL";
    const STORED_CALL: &str = "01STOREDCALL";
    const STORED_START: &str = "the start the stored ring carries";
    const NEW_CALL: &str = "01NEWCALL";
    const NEW_START: &str = "the start a new ring would carry";

    const RING_SECS: usize = 45;
    /// When the stored ring started, the last second it rings, and the last
    /// second of the grace after that.
    const RANG_AT: i64 = 1_790_000_000;
    const RING_END: i64 = RANG_AT + RING_SECS as i64;
    const GRACE_END: i64 = RING_END + CALL_RING_GRACE_SECS;

    /// The ring record of a voice call `caller` started at `RANG_AT`, which
    /// nobody has answered.
    fn stored_ring(caller: &str) -> CallRing {
        CallRing {
            call_id: STORED_CALL.to_string(),
            initiator_id: caller.to_string(),
            started_at: STORED_START.to_string(),
            started_unix: RANG_AT,
            video: false,
            answered: false,
        }
    }

    fn picked_up(ring: CallRing) -> CallRing {
        CallRing {
            answered: true,
            ..ring
        }
    }

    /// The record a new ring by `caller` at `now` would store.
    fn new_ring(caller: &str, now: i64, video: bool) -> CallRing {
        CallRing {
            call_id: NEW_CALL.to_string(),
            initiator_id: caller.to_string(),
            started_at: NEW_START.to_string(),
            started_unix: now,
            video,
            answered: false,
        }
    }

    /// `lone_join` for a join by `joiner` at `now`, with the id and start a
    /// new ring would get.
    fn lone(
        markers: JoinMarkers,
        stored: Option<&CallRing>,
        joiner: &str,
        now: i64,
    ) -> LoneJoin {
        lone_join(
            markers,
            stored,
            joiner,
            NEW_CALL.to_string(),
            NEW_START.to_string(),
            now,
            RING_SECS,
        )
    }

    /// Every field of the two signals, by way of `Debug`: a field added to
    /// the signal later is compared without this helper having to learn it.
    fn assert_same_signal(got: &DmCallSignal, want: &DmCallSignal) {
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
    }

    /// An answer never starts a call and never rings anybody: a join that
    /// carries the answer marker and finds nobody rings nobody and stores
    /// nothing, whatever ring is stored, whenever it happens, video or not.
    /// Mutation this catches: `if markers.answer` in `lone_join` made
    /// `if false` (an answer whose caller just left rings everybody back as
    /// a new call).
    #[test]
    fn an_answer_that_finds_nobody_rings_nobody() {
        let own = stored_ring(CALLEE);
        let other = stored_ring(CALLER);
        let answered = picked_up(stored_ring(CALLER));
        for stored in [None, Some(&own), Some(&other), Some(&answered)] {
            for video in [false, true] {
                for now in [RANG_AT, RING_END, GRACE_END + 1] {
                    assert_eq!(
                        lone(
                            JoinMarkers {
                                answer: true,
                                video
                            },
                            stored,
                            CALLEE,
                            now
                        ),
                        LoneJoin::Silent,
                        "stored {stored:?}, video {video}, now {now}"
                    );
                }
            }
        }
    }

    /// Without an answer marker a lone join rings. It sends the stored ring
    /// again only when that ring is the joiner's own, unanswered, and still
    /// inside its ring length (no grace: a ring older than its length is
    /// dropped before it reaches a device); the repeated ring is the stored
    /// record to the letter, call id and start time included. Anything else
    /// starts a new ring, made by the joiner at the join's own moment.
    /// Mutations this catches: `ring_mint_decision(stored, ...)` handed
    /// `None` (a retry mints a second call id), and the new record's
    /// `initiator_id` or `started_unix` taken from anywhere but the join.
    #[test]
    fn a_lone_join_repeats_its_own_live_ring_and_replaces_anything_else() {
        let plain = JoinMarkers::default();
        let own = stored_ring(CALLER);
        let answered = picked_up(stored_ring(CALLER));
        let again = LoneJoin::RingAgain(own.clone());
        let new = |joiner: &str, now: i64| LoneJoin::RingNew(new_ring(joiner, now, false));

        for (stored, joiner, now, want) in [
            (None, CALLER, RANG_AT, new(CALLER, RANG_AT)),
            (Some(&own), CALLER, RANG_AT, again.clone()),
            (Some(&own), CALLER, RING_END, again.clone()),
            (Some(&own), CALLER, RING_END + 1, new(CALLER, RING_END + 1)),
            (Some(&own), CALLER, GRACE_END, new(CALLER, GRACE_END)),
            (Some(&own), CALLEE, RANG_AT, new(CALLEE, RANG_AT)),
            (Some(&own), CALLEE, RING_END, new(CALLEE, RING_END)),
            (Some(&answered), CALLER, RANG_AT, new(CALLER, RANG_AT)),
            (Some(&answered), CALLEE, RANG_AT, new(CALLEE, RANG_AT)),
        ] {
            assert_eq!(
                lone(plain, stored, joiner, now),
                want,
                "stored {stored:?}, joiner {joiner}, now {now}"
            );
        }

        let LoneJoin::RingAgain(ring) = lone(plain, Some(&own), CALLER, RING_END) else {
            panic!("the caller's own live ring is sent again");
        };
        assert_eq!(ring.call_id, STORED_CALL);
        assert_eq!(ring.started_at, STORED_START);
        assert_eq!(ring.started_unix, RANG_AT);
    }

    /// The video hint decides how a NEW ring looks, and nothing else: a ring
    /// sent again keeps the look it was stored with, because the hint for it
    /// was used up when it was first sent. Mutations this catches:
    /// `video: markers.video` in `lone_join` made `video: false` (no ring is
    /// ever shown as a video call), and a repeated ring rebuilt from the
    /// markers (a retried video ring turns into a voice one).
    #[test]
    fn the_video_hint_marks_a_new_ring_and_never_a_repeated_one() {
        let plain = JoinMarkers::default();
        let hint = JoinMarkers {
            answer: false,
            video: true,
        };
        assert_eq!(
            lone(hint, None, CALLER, RANG_AT),
            LoneJoin::RingNew(new_ring(CALLER, RANG_AT, true))
        );
        assert_eq!(
            lone(plain, None, CALLER, RANG_AT),
            LoneJoin::RingNew(new_ring(CALLER, RANG_AT, false))
        );

        let voice = stored_ring(CALLER);
        let video = CallRing {
            video: true,
            ..stored_ring(CALLER)
        };
        assert_eq!(
            lone(hint, Some(&voice), CALLER, RING_END),
            LoneJoin::RingAgain(voice.clone())
        );
        assert_eq!(
            lone(plain, Some(&video), CALLER, RING_END),
            LoneJoin::RingAgain(video.clone())
        );
    }

    /// The ring push is the record as stored: its caller, its call id, its
    /// start time, for everyone in the conversation (no recipient list), and
    /// `video` only when the record says video. Mutations this catches:
    /// `video: ring.video.then_some(true)` made `Some(ring.video)` (a voice
    /// ring gains a `video` key), and `started_at` or `call_id` taken from
    /// anywhere but the record.
    #[test]
    fn the_ring_push_carries_the_record_as_it_is_stored() {
        let voice = stored_ring(CALLER);
        assert_same_signal(
            &ring_signal(&voice, RING_CHANNEL),
            &DmCallSignal {
                initiator_id: CALLER.to_string(),
                channel_id: RING_CHANNEL.to_string(),
                started_at: Some(STORED_START.to_string()),
                ended: false,
                recipients: None,
                call_id: Some(STORED_CALL.to_string()),
                reason: None,
                video: None,
            },
        );

        let video = CallRing {
            video: true,
            ..stored_ring(CALLER)
        };
        assert_eq!(ring_signal(&video, RING_CHANNEL).video, Some(true));
    }

    /// Anyone but the caller joining a call somebody is in has answered its
    /// ring, once: the caller's own join never does, and a ring already
    /// answered is not marked again. Time plays no part, so there is none to
    /// hand in: a call joined after its ring ran out was still answered.
    /// Mutations this catches: `ring.initiator_id != joiner_id` dropped (the
    /// caller reconnecting marks their own unanswered ring answered, and its
    /// end reads "ended" instead of "cancelled"), and `!ring.answered`
    /// dropped (the mark is written again on every join).
    #[test]
    fn anyone_but_the_caller_joining_is_the_first_answer_once() {
        let ring = stored_ring(CALLER);
        let answered = picked_up(stored_ring(CALLER));
        for (record, joiner, want) in [
            (&ring, CALLER, false),
            (&ring, CALLEE, true),
            (&ring, "01THIRD", true),
            (&answered, CALLER, false),
            (&answered, CALLEE, false),
        ] {
            assert_eq!(
                answers_call_ring(record, joiner),
                want,
                "answered {}, joiner {joiner}",
                record.answered
            );
        }
    }

    /// "Answered elsewhere" is sent only for somebody other than the caller,
    /// and only while the ring may still be ringing: up to the ring length
    /// plus the grace for slow devices, to the second. Whether the ring was
    /// already answered plays no part: in a group, a third member answering
    /// after the second still has other devices ringing. Mutations this
    /// catches: `ring.initiator_id != joiner_id` dropped (the caller's own
    /// join publishes a signal addressed from and to the caller, which
    /// reaches nobody), the window dropped (a join an hour into a call tells
    /// devices to stop a ring long over), and the window asked of the ring
    /// as it is (`ring_window_open(ring, ...)`: the third member's other
    /// devices keep ringing).
    #[test]
    fn only_a_callee_inside_the_ring_window_is_answered_elsewhere() {
        let ring = stored_ring(CALLER);
        let answered = picked_up(stored_ring(CALLER));
        for (record, joiner, now, want) in [
            (&ring, CALLER, RANG_AT, false),
            (&ring, CALLER, RING_END, false),
            (&ring, CALLER, GRACE_END + 1, false),
            (&answered, CALLER, RANG_AT, false),
            (&ring, CALLEE, RANG_AT, true),
            (&ring, CALLEE, RING_END, true),
            (&ring, CALLEE, RING_END + 1, true),
            (&ring, CALLEE, GRACE_END, true),
            (&ring, CALLEE, GRACE_END + 1, false),
            (&answered, CALLEE, RANG_AT, true),
            (&answered, CALLEE, GRACE_END, true),
            (&answered, CALLEE, GRACE_END + 1, false),
        ] {
            assert_eq!(
                answered_elsewhere_applies(record, joiner, now, RING_SECS),
                want,
                "answered {}, joiner {joiner}, now {now}",
                record.answered
            );
        }
    }

    /// The "answered elsewhere" signal names the ring's CALLER as its
    /// initiator and the joiner as its ONE recipient. The push daemon never
    /// delivers a call signal to its initiator, and delivers this one to
    /// nobody it does not name: with the joiner as initiator it would reach
    /// nobody, and with no list it is dropped. It repeats the ring's call id
    /// and carries no start time and no video. Mutations this catches:
    /// `initiator_id` made the joiner, and `recipients` made `None`.
    #[test]
    fn the_answered_elsewhere_signal_names_the_caller_and_reaches_only_the_joiner() {
        assert_same_signal(
            &answered_elsewhere_signal(&stored_ring(CALLER), RING_CHANNEL, CALLEE),
            &DmCallSignal {
                initiator_id: CALLER.to_string(),
                channel_id: RING_CHANNEL.to_string(),
                started_at: None,
                ended: true,
                recipients: Some(vec![CALLEE.to_string()]),
                call_id: Some(STORED_CALL.to_string()),
                reason: Some(CALL_REASON_ANSWERED_ELSEWHERE.to_string()),
                video: None,
            },
        );
    }

    /// The end push comes from the ring's caller and names the ring, for
    /// everyone in the conversation (no recipient list). A ring nobody but
    /// the caller ever joined was cancelled; one somebody answered ended.
    /// Mutations this catches: the two reasons swapped (`if !ring.answered`),
    /// and `call_id` dropped from the push.
    #[test]
    fn the_end_push_comes_from_the_ring_caller_and_says_how_the_ring_went() {
        let ended = |reason: &str| DmCallSignal {
            initiator_id: CALLER.to_string(),
            channel_id: RING_CHANNEL.to_string(),
            started_at: None,
            ended: true,
            recipients: None,
            call_id: Some(STORED_CALL.to_string()),
            reason: Some(reason.to_string()),
            video: None,
        };
        assert_same_signal(
            &call_ended_signal(&stored_ring(CALLER), RING_CHANNEL),
            &ended(CALL_REASON_CANCELLED),
        );
        assert_same_signal(
            &call_ended_signal(&picked_up(stored_ring(CALLER)), RING_CHANNEL),
            &ended(CALL_REASON_ENDED),
        );
        // A video ring's end carries no `video`: only a ring does.
        let video = CallRing {
            video: true,
            ..stored_ring(CALLER)
        };
        assert_eq!(call_ended_signal(&video, RING_CHANNEL).video, None);
    }
}

/// (i) with a REAL webhook body.
#[cfg(test)]
mod real_webhook_tests {
    use super::{is_user_participant, minted_mode_matches, minted_mode_of};
    use revolt_database::VoiceE2eeMode;

    /// The `participant_joined` body livekit-server (ghcr.io/stoatchat/livekit-server:v1.9.13)
    /// sent for a token shaped like the one `VoiceClient` mints (`conn` and
    /// `mode` attributes, no `canUpdateOwnMetadata`), minted under
    /// Encrypted-only, on an isolated rig on 2026-12-10: rig key, room and
    /// identities, no Sloga data; only the room's TURN password is cut out.
    /// The participant carries no `kind` (protojson leaves out the default),
    /// which reads as a standard connection.
    const REAL_JOIN: &str = r#"{"event":"participant_joined","room":{"sid":"RM_PqdmQpVifhWD","name":"vmode-webhook-1796874320146","emptyTimeout":300,"departureTimeout":20,"creationTime":"1796874320","creationTimeMs":"1796874320437","enabledCodecs":[{"mime":"audio/PCMU"},{"mime":"audio/PCMA"},{"mime":"audio/opus"},{"mime":"audio/red"},{"mime":"video/VP8"},{"mime":"video/H264"},{"mime":"video/VP9"},{"mime":"video/AV1"},{"mime":"video/H265"},{"mime":"video/rtx"}]},"participant":{"sid":"PA_D2Qx4uGAP7Es","identity":"u1:dev1","state":"ACTIVE","metadata":"{\"id\":\"u1:dev1\"}","joinedAt":"1796874322","joinedAtMs":"1796874322113","version":2,"permission":{"canSubscribe":true,"canPublish":true,"canPublishSources":["MICROPHONE"]},"attributes":{"conn":"n1","mode":"EncryptedOnly"}},"id":"EV_wgSDkNDrUoGD","createdAt":"1796874322"}"#;
    const ATTRIBUTES: &str = r#","attributes":{"conn":"n1","mode":"EncryptedOnly"}"#;

    fn minted(body: &str) -> Option<String> {
        // What `WebhookReceiver::receive` returns once the signature checks.
        let event: livekit_protocol::WebhookEvent =
            serde_json::from_str(body).expect("the webhook body parses");
        assert_eq!(event.event, "participant_joined");
        let participant = event.participant.expect("a participant");
        assert!(is_user_participant(participant.kind), "{:?}", participant);
        minted_mode_of(&participant).map(str::to_string)
    }

    /// The join reads as a user's connection minted under Encrypted-only, so
    /// the connect re-check admits it into an Encrypted-only channel and
    /// refuses it everywhere else. Controls: the same body without the
    /// attribute reads as Automatic (refused by Encrypted-only), and with
    /// `Open` in it reads as Open.
    #[test]
    fn a_real_participant_joined_webhook_carries_the_minted_mode() {
        assert_eq!(REAL_JOIN.matches(ATTRIBUTES).count(), 1);
        let mode = minted(REAL_JOIN);
        assert_eq!(mode.as_deref(), Some("EncryptedOnly"));
        assert!(minted_mode_matches(mode.as_deref(), VoiceE2eeMode::EncryptedOnly));
        assert!(!minted_mode_matches(mode.as_deref(), VoiceE2eeMode::Open));
        assert!(!minted_mode_matches(mode.as_deref(), VoiceE2eeMode::Automatic));

        let stripped = minted(&REAL_JOIN.replace(ATTRIBUTES, ""));
        assert_eq!(stripped, None);
        assert!(!minted_mode_matches(stripped.as_deref(), VoiceE2eeMode::EncryptedOnly));
        assert!(minted_mode_matches(stripped.as_deref(), VoiceE2eeMode::Automatic));

        let open = minted(&REAL_JOIN.replace("\"mode\":\"EncryptedOnly\"", "\"mode\":\"Open\""));
        assert_eq!(open.as_deref(), Some("Open"));
        assert!(!minted_mode_matches(open.as_deref(), VoiceE2eeMode::EncryptedOnly));
    }
}
