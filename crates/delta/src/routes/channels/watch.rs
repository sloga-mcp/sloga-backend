//! Watch-together session routes (watch-together plan §1.1).
//!
//! Sloga carries ONLY the control state of a synced playback session —
//! "item X, position P, playing, host H" — over these routes and the
//! private bonfire fan-out. The media itself (a YouTube embed, an item on a
//! viewer's own Jellyfin) is fetched by every viewer from the provider on
//! their own machine; nothing is hosted, proxied or relayed here, ever.
//!
//! Authority: the HOST (the user who started the session) is the only user
//! whose control writes are accepted, plus `ManageChannel` as the moderation
//! override. Starting requires the `UseWatchTogether` bit in server
//! channels; VIEWING (the GET, and receiving the events) needs only
//! `Connect` + being in the call, like annotations — a listen-only
//! participant is exactly who watches. DMs / group DMs do not consult the
//! bit (the remote-control table's reasoning: non-owners of existing groups
//! hold only ViewChannel + ReadMessageHistory).
//!
//! A Sloga TV item names a home server by its id. Its host must have access
//! to that server: checked when a party starts, changes to such an item or
//! gets another host, and again on every host write and every read. A party
//! whose host has lost it ends there.
//!
//! Every route requires the caller to be IN the call right now — you cannot
//! drive, or read, a call you are not in.

use revolt_config::{config, FeaturesTv};
use revolt_database::{
    events::client::EventV1,
    util::{e2ee_only, permissions::perms, reference::Reference},
    voice::{
        get_voice_state, is_in_voice_channel, update_voice_state,
        watch::{
            clear_watching_flags, create_watch_session, delete_watch_session,
            end_watch_session_if_unchanged, fan_watch_end, fan_watch_update, fetch_watch_session,
            now_ms, update_watch_session,
        },
        UserVoiceChannel,
    },
    Channel, Database, Session, TvServerState, User,
};
use revolt_models::v0;
use revolt_permissions::{calculate_channel_permissions, ChannelPermission, PermissionValue};
use revolt_result::{create_error, ErrorType, Result};
use revolt_tv::standing::{standing_of, TvStanding};

use rocket::{serde::json::Json, State};
use rocket_empty::EmptyResponse;
use validator::Validate;

use crate::util::tv::{self, TvBody};

/// Shared guard: voice channel, `Connect`, caller currently in the call.
/// Returns the permission set too, so callers can layer the start/control
/// checks without a second calculation.
async fn require_call_participant(
    db: &Database,
    user: &User,
    channel: &Channel,
) -> Result<(UserVoiceChannel, PermissionValue)> {
    if channel.voice().is_none() {
        return Err(create_error!(NotAVoiceChannel));
    }

    let mut query = perms(db, user).channel(channel);
    let permissions = calculate_channel_permissions(&mut query).await;
    permissions.throw_if_lacking_channel_permission(ChannelPermission::Connect)?;

    let voice_channel = UserVoiceChannel::from_channel(channel);
    if !is_in_voice_channel(&user.id, &voice_channel).await? {
        return Err(create_error!(NotInVoiceChannel));
    }
    Ok((voice_channel, permissions))
}

/// `UseWatchTogether` gates STARTING in server channels only; DMs and group
/// DMs are Connect-only (see module docs).
fn require_start_permission(channel: &Channel, permissions: &PermissionValue) -> Result<()> {
    match channel {
        Channel::DirectMessage { .. } | Channel::Group { .. } => Ok(()),
        _ => permissions.throw_if_lacking_channel_permission(ChannelPermission::UseWatchTogether),
    }
}

/// A media reference (a video id, a server URL, a title) is readable text
/// fanned through the server, so a direct message or group that takes
/// encrypted messages only takes none. Only the writes that carry media
/// call this; host handoff, the watching flag, end and fetch carry none.
/// A direct message marked encrypted takes media only from a session bound
/// to one of the caller's devices (`auth_session`, the caller's login
/// session; a bot has none).
async fn require_plain_media_allowed(
    db: &Database,
    user: &User,
    channel: &Channel,
    auth_session: Option<&Session>,
) -> Result<()> {
    let e2ee_config = config().await.features.e2ee.clone();
    e2ee_only::plain_write_allowed(db, &e2ee_config, user, channel, None, auth_session).await
}

/// The home server a Sloga TV item is on; `None` for any other provider
fn tv_server(media: &v0::WatchMedia) -> Option<&str> {
    match media {
        v0::WatchMedia::SlogaTv { server_id, .. } => Some(server_id),
        v0::WatchMedia::YouTube { .. } | v0::WatchMedia::Jellyfin { .. } => None,
    }
}

/// Whether this person may show something from this home server: it is theirs
/// or they accepted a share of it, and nobody switched off the server, its
/// owner's account or theirs. False for a server that does not exist, so the
/// two cannot be told apart.
async fn may_host_from(
    db: &Database,
    cfg: &FeaturesTv,
    server_id: &str,
    host: &User,
) -> Result<bool> {
    if !cfg.allows(&host.id) {
        return Ok(false);
    }

    let access = match tv::access(db, server_id, host).await {
        Ok(access) => access,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => return Ok(false),
        Err(error) => return Err(error),
    };

    Ok(access.server.state != TvServerState::Suspended
        && cfg.allows(&access.owner.id)
        && standing_of(db, &access.owner).await? == TvStanding::Ok
        && (access.share.is_none() || standing_of(db, host).await? == TvStanding::Ok))
}

/// A Sloga TV item may only be put on by someone with access to its server,
/// in a party whose host has access too. Any other item passes.
async fn require_tv_access(
    db: &Database,
    user: &User,
    host_id: &str,
    media: &v0::WatchMedia,
) -> Result<()> {
    let Some(server_id) = tv_server(media) else {
        return Ok(());
    };

    let cfg = tv::gate(user).await?;
    let mut allowed = may_host_from(db, &cfg, server_id, user).await?;
    if allowed && host_id != user.id {
        let host = db.fetch_user(host_id).await?;
        allowed = may_host_from(db, &cfg, server_id, &host).await?;
    }

    if allowed {
        Ok(())
    } else {
        Err(create_error!(TvNoAccess))
    }
}

/// Whether a party may go on: one with a Sloga TV item only while the feature
/// is on and its host has access to the server, any other always.
async fn may_go_on(db: &Database, session: &v0::WatchSession) -> Result<bool> {
    let Some(server_id) = tv_server(&session.media) else {
        return Ok(true);
    };

    let cfg = config().await.features.tv;
    Ok(cfg.active()
        && match db.fetch_user(&session.host_id).await {
            Ok(host) => may_host_from(db, &cfg, server_id, &host).await?,
            Err(error) if matches!(error.error_type, ErrorType::NotFound) => false,
            Err(error) => return Err(error),
        })
}

/// The party that is running, given the one that was read. One that may not
/// go on is ended for everyone here and the answer is `NotFound`, as for a
/// party that is over. If it changed in the meantime, what is there now is
/// looked at instead, once. A failed read ends nothing.
async fn still_running(
    db: &Database,
    voice_channel: &UserVoiceChannel,
    session: v0::WatchSession,
) -> Result<v0::WatchSession> {
    if may_go_on(db, &session).await? {
        return Ok(session);
    }

    if !end_watch_session_if_unchanged(voice_channel, &session).await? {
        if let Some(current) = fetch_watch_session(&voice_channel.id).await? {
            if may_go_on(db, &current).await? {
                return Ok(current);
            }
            end_watch_session_if_unchanged(voice_channel, &current).await?;
        }
    }
    Err(create_error!(NotFound))
}

/// `still_running` for someone who is about to control the party: it may have
/// another host than the one that was read, so their right to it is checked
/// again.
async fn still_controlled(
    db: &Database,
    voice_channel: &UserVoiceChannel,
    user: &User,
    permissions: &PermissionValue,
    session: v0::WatchSession,
) -> Result<v0::WatchSession> {
    let session = still_running(db, voice_channel, session).await?;
    require_control(user, &session, permissions)?;
    Ok(session)
}

/// Host, or a channel manager (the moderation override).
fn require_control(
    user: &User,
    session: &v0::WatchSession,
    permissions: &PermissionValue,
) -> Result<()> {
    if session.host_id == user.id
        || permissions.has_channel_permission(ChannelPermission::ManageChannel)
    {
        Ok(())
    } else {
        Err(create_error!(NotWatchHost))
    }
}

fn respond(session: v0::WatchSession) -> Json<v0::WatchSessionResponse> {
    Json(v0::WatchSessionResponse {
        session,
        server_now: now_ms(),
    })
}

/// # Start Watching Together
///
/// Create this voice channel's watch-together session with the caller as
/// host, paused at position 0. One session per channel: 409 if one exists
/// (end it, or have the host swap the item with a PATCH). Requires being in
/// the call and, in server channels, `UseWatchTogether`; for a Sloga TV item
/// also access to its server (`TvNoAccess`).
#[openapi(tag = "Voice")]
#[post("/<target>/watch", data = "<data>")]
pub async fn watch_create(
    db: &State<Database>,
    user: User,
    auth_session: Option<Session>,
    target: Reference<'_>,
    data: TvBody<v0::DataWatchCreate>,
) -> Result<Json<v0::WatchSessionResponse>> {
    let TvBody(data) = data;
    let channel = target.as_channel(db).await?;
    let (voice_channel, permissions) = require_call_participant(db, &user, &channel).await?;
    require_start_permission(&channel, &permissions)?;

    // What is being watched is relayed in the clear, so there is no party in
    // a voice channel without a text chat
    channel.refuse_no_text()?;
    require_plain_media_allowed(db, &user, &channel, auth_session.as_ref()).await?;
    validate_media(&data.media)?;
    require_tv_access(db, &user, &user.id, &data.media).await?;

    let session = create_watch_session(channel.id(), &user.id, data.media)
        .await?
        .ok_or_else(|| create_error!(WatchSessionExists))?;

    fan_watch_update(&voice_channel, &session).await;
    Ok(respond(session))
}

/// # Update Watch Session
///
/// Host control write AND heartbeat: the FULL host-owned state (`playing`,
/// `position_ms`, `rate_permille`, optionally a new `media`). The server
/// stamps `position_at` with its own clock, mints a fresh monotonic `seq`,
/// refreshes the session TTL and fans the complete session to the call.
/// Returns the stamped session so the host adopts `seq`/`position_at`
/// without waiting for its own event. Host or `ManageChannel` only. To change
/// to a Sloga TV item, both the caller and the host need access to its server
/// (`TvNoAccess`). A running Sloga TV party whose host has lost access ends
/// with this write, which is then answered 404.
#[openapi(tag = "Voice")]
#[patch("/<target>/watch", data = "<data>")]
pub async fn watch_update(
    db: &State<Database>,
    user: User,
    auth_session: Option<Session>,
    target: Reference<'_>,
    data: TvBody<v0::DataWatchUpdate>,
) -> Result<Json<v0::WatchSessionResponse>> {
    let TvBody(data) = data;
    data.validate().map_err(|error| {
        create_error!(FailedValidation {
            error: error.to_string()
        })
    })?;
    if let Some(media) = &data.media {
        validate_media(media)?;
    }

    let channel = target.as_channel(db).await?;
    let (voice_channel, permissions) = require_call_participant(db, &user, &channel).await?;
    channel.refuse_no_text()?;

    let existing = fetch_watch_session(channel.id())
        .await?
        .ok_or_else(|| create_error!(NotFound))?;
    require_control(&user, &existing, &permissions)?;

    // Only a write that names new media is refused; a heartbeat carries
    // control state alone and stays allowed.
    if data.media.is_some() {
        require_plain_media_allowed(db, &user, &channel, auth_session.as_ref()).await?;
    }
    match &data.media {
        Some(media) => require_tv_access(db, &user, &existing.host_id, media).await?,
        None => {
            still_controlled(db, &voice_channel, &user, &permissions, existing).await?;
        }
    }

    let session = update_watch_session(channel.id(), |session| {
        session.playing = data.playing;
        session.position_ms = data.position_ms;
        session.rate_permille = data.rate_permille;
        if let Some(media) = data.media {
            session.media = media;
        }
    })
    .await?
    // Raced with an end between the fetch and the write — report it as
    // gone rather than resurrecting a session nobody is hosting.
    .ok_or_else(|| create_error!(NotFound))?;

    fan_watch_update(&voice_channel, &session).await;
    Ok(respond(session))
}

/// # Hand Off Watch Session Host
///
/// Give the session to a new host. Caller must be the current host or hold
/// `ManageChannel`. The target must be in the call RIGHT NOW (a host outside
/// the call would orphan the leave-teardown) and, in server channels, hold
/// `UseWatchTogether` themselves — a handoff must not launder the control
/// permission (DMs / group DMs stay exempt, the start-permission table).
/// The playing timeline is advanced to the server clock before the swap so
/// the write rewinds nothing. Same-host handoff is an idempotent no-op. A Sloga
/// TV party only goes to someone with access to its server (`TvNoAccess`).
#[openapi(tag = "Voice")]
#[put("/<target>/watch/host", data = "<data>")]
pub async fn watch_host(
    db: &State<Database>,
    user: User,
    target: Reference<'_>,
    data: Json<v0::DataWatchHost>,
) -> Result<Json<v0::WatchSessionResponse>> {
    let data = data.into_inner();
    let channel = target.as_channel(db).await?;
    let (voice_channel, permissions) = require_call_participant(db, &user, &channel).await?;
    channel.refuse_no_text()?;

    let mut existing = fetch_watch_session(channel.id())
        .await?
        .ok_or_else(|| create_error!(NotFound))?;
    require_control(&user, &existing, &permissions)?;

    if existing.host_id == data.user {
        existing = still_controlled(db, &voice_channel, &user, &permissions, existing).await?;
    }
    if existing.host_id == data.user {
        // Nothing to write — and no seq minted for a no-op.
        return Ok(respond(existing));
    }

    let new_host = Reference::from_unchecked(&data.user).as_user(db).await?;
    // A bot can hold voice state in two channels of one server under ONE
    // colliding key, and could never drive the session anyway.
    if new_host.bot.is_some() {
        return Err(create_error!(IsBot));
    }
    if !is_in_voice_channel(&new_host.id, &voice_channel).await? {
        return Err(create_error!(NotInVoiceChannel));
    }
    // The TARGET's permission set, not the caller's.
    let mut target_query = perms(db, &new_host).channel(&channel);
    let target_permissions = calculate_channel_permissions(&mut target_query).await;
    require_start_permission(&channel, &target_permissions)?;
    if let Some(server_id) = tv_server(&existing.media) {
        let cfg = tv::gate_open().await?;
        if !may_host_from(db, &cfg, server_id, &new_host).await? {
            return Err(create_error!(TvNoAccess));
        }
    }

    let new_host_id = new_host.id.clone();
    let swap = |session: &mut v0::WatchSession| {
        // update_watch_session re-stamps position_at AFTER this closure
        // runs; a playing timeline must be advanced first or the re-stamp
        // rewinds it by the gap since the last write.
        session.advance_to(now_ms());
        session.host_id = new_host_id.clone();
    };

    let mut session = update_watch_session(channel.id(), swap.clone())
        .await?
        .ok_or_else(|| create_error!(NotFound))?;

    // GET→mutate→SETEX is not atomic: a stale in-flight heartbeat from the
    // OLD host can overwrite this write, and unlike playing/position nothing
    // ever re-writes host_id — a silently reverted handoff would persist.
    // Verify against the store and retry once (bounded; no WATCH/Lua, the
    // house rule). The inverse interleaving — this write clobbering a
    // just-written pause — self-heals within one heartbeat from the new host.
    let stored = fetch_watch_session(channel.id())
        .await?
        .ok_or_else(|| create_error!(NotFound))?;
    if stored.host_id != new_host.id {
        update_watch_session(channel.id(), swap)
            .await?
            .ok_or_else(|| create_error!(NotFound))?;
        let stored = fetch_watch_session(channel.id())
            .await?
            .ok_or_else(|| create_error!(NotFound))?;
        if stored.host_id != new_host.id {
            return Err(create_error!(InternalError));
        }
        session = stored;
    }

    fan_watch_update(&voice_channel, &session).await;
    Ok(respond(session))
}

/// # Set Watching Flag
///
/// Set or clear the caller's `watching` roster flag — "this participant has
/// the channel's watch session attached". A bare boolean on the CHANNEL
/// topic (the `screensharing`/`recording` visibility class): people outside
/// the call learn that a watch party exists, never what it plays — the
/// session itself stays on the private fan-out. Client-claimed both ways
/// (attach and detach); a true claim is refused while the channel has no
/// session, and session teardown clears the flag for every member, so the
/// hint cannot outlive the party. Idempotent.
#[openapi(tag = "Voice")]
#[put("/<target>/watching", data = "<data>")]
pub async fn watching_set(
    db: &State<Database>,
    user: User,
    target: Reference<'_>,
    data: Json<v0::DataSetWatching>,
) -> Result<EmptyResponse> {
    let data = data.into_inner();
    let channel = target.as_channel(db).await?;

    // The rc_capable rule: per-member voice flags key `{user}:{server}`,
    // which COLLIDES for a bot in two voice channels of one server.
    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    let (voice_channel, _permissions) = require_call_participant(db, &user, &channel).await?;

    // Server-authoritative floor: a client can never advertise a party that
    // does not exist (§7.3 rev-2 review). Clearing is always allowed.
    if data.watching && fetch_watch_session(channel.id()).await?.is_none() {
        return Err(create_error!(NotFound));
    }

    // Idempotent against the DESIRED value — a retrying client must not fan
    // a duplicate roster update at the channel.
    let already = get_voice_state(&voice_channel, &user.id)
        .await?
        .is_some_and(|state| state.watching == data.watching);
    if already {
        return Ok(EmptyResponse);
    }

    // State before event (the recording/rc_capable discipline): the event is
    // the fast path, the voice state is what a late joiner's roster read
    // must already agree with.
    update_voice_state(
        &voice_channel,
        &user.id,
        &v0::PartialUserVoiceState {
            watching: Some(data.watching),
            ..Default::default()
        },
    )
    .await?;

    EventV1::UserVoiceStateUpdate {
        id: user.id.clone(),
        channel_id: channel.id().to_string(),
        data: v0::PartialUserVoiceState {
            id: Some(user.id.clone()),
            watching: Some(data.watching),
            ..Default::default()
        },
    }
    .p(channel.id().to_string())
    .await;

    Ok(EmptyResponse)
}

/// # End Watch Session
///
/// End this channel's session and tell the call. Host or `ManageChannel`.
/// Idempotent: 204 even when nothing was running.
#[openapi(tag = "Voice")]
#[delete("/<target>/watch")]
pub async fn watch_end(
    db: &State<Database>,
    user: User,
    target: Reference<'_>,
) -> Result<EmptyResponse> {
    let channel = target.as_channel(db).await?;
    let (voice_channel, permissions) = require_call_participant(db, &user, &channel).await?;

    if let Some(existing) = fetch_watch_session(channel.id()).await? {
        require_control(&user, &existing, &permissions)?;
        if let Some(session) = delete_watch_session(channel.id()).await? {
            fan_watch_end(&voice_channel, &session.id).await;
            // The party is over → nobody in the channel is "watching" any
            // more (the leave-teardown helpers do the same).
            clear_watching_flags(&voice_channel).await;
        }
    }

    Ok(EmptyResponse)
}

/// # Fetch Watch Session
///
/// The channel's current session, for late joiners and reconnects (a WS
/// reconnect fires no join event for self). 404 when none. Any current
/// call participant with `Connect` — viewing is not gated on the bit. A Sloga
/// TV party whose host has lost access to the server ends here, 404 as well.
#[openapi(tag = "Voice")]
#[get("/<target>/watch")]
pub async fn watch_fetch(
    db: &State<Database>,
    user: User,
    target: Reference<'_>,
) -> Result<Json<v0::WatchSessionResponse>> {
    let channel = target.as_channel(db).await?;
    let (voice_channel, _permissions) = require_call_participant(db, &user, &channel).await?;

    let session = fetch_watch_session(channel.id())
        .await?
        .ok_or_else(|| create_error!(NotFound))?;
    let session = still_running(db, &voice_channel, session).await?;
    Ok(respond(session))
}

/// The largest whole number a JavaScript client reads exactly
const MAX_RUNTIME_MS: u64 = 1 << 53;

/// Provider-reference sanity the derive can't express. Rejected, not
/// clamped: a client sending junk is a bug to surface.
fn validate_media(media: &v0::WatchMedia) -> Result<()> {
    let fail = |error: &str| {
        Err(create_error!(FailedValidation {
            error: error.to_string()
        }))
    };
    match media {
        v0::WatchMedia::YouTube { video_id, title } => {
            // Video ids are 11 chars of [A-Za-z0-9_-]; anything else is not
            // an id and would be fanned to the whole call as one.
            if video_id.len() != 11
                || !video_id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return fail("invalid YouTube video id");
            }
            if title.as_ref().is_some_and(|t| t.chars().count() > 200) {
                return fail("title too long");
            }
            Ok(())
        }
        v0::WatchMedia::Jellyfin {
            server_url,
            server_id,
            item_id,
            item_name,
            item_kind,
            ..
        } => {
            // Slice 2 fills in the provider; the reference shape is bounded
            // now so a slice-1 backend never fans unbounded strings.
            if !(server_url.starts_with("http://") || server_url.starts_with("https://"))
                || server_url.len() > 512
            {
                return fail("invalid Jellyfin server url");
            }
            if server_id.is_empty()
                || server_id.len() > 64
                || item_id.is_empty()
                || item_id.len() > 64
                || item_name.chars().count() > 200
                || item_kind.len() > 32
            {
                return fail("invalid Jellyfin item reference");
            }
            Ok(())
        }
        v0::WatchMedia::SlogaTv {
            server_id,
            item_id,
            runtime_ms,
            // Replaced before it is stored
            item_name: _,
        } => {
            let is_id = |id: &str| {
                (1..=64).contains(&id.len())
                    && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            };

            // Name the fields, never repeat what was sent
            let mut wrong = vec![];
            if !is_id(server_id) {
                wrong.push("server_id");
            }
            if !is_id(item_id) {
                wrong.push("item_id");
            }
            if *runtime_ms > MAX_RUNTIME_MS {
                wrong.push("runtime_ms");
            }
            if wrong.is_empty() {
                Ok(())
            } else {
                fail(&wrong.join(", "))
            }
        }
    }
}

#[cfg(test)]
mod test {
    use crate::util::test::TestHarness;
    use iso8601_timestamp::Timestamp;
    use revolt_database::{
        voice::{
            create_voice_state, delete_channel_voice_state, delete_voice_state,
            watch::fetch_watch_session, UserVoiceChannel,
        },
        Channel, Database, Member, PartialUser, User,
    };
    use revolt_models::v0;
    use rocket::http::{ContentType, Header, Status};

    async fn voice_channel(
        harness: &TestHarness,
        server: &revolt_database::Server,
        name: &str,
    ) -> Channel {
        Channel::create_server_channel(
            &harness.db,
            &mut server.clone(),
            v0::DataCreateServerChannel {
                channel_type: v0::LegacyServerChannelType::Text,
                name: name.to_string(),
                description: None,
                nsfw: Some(false),
                spoiler: None,
                voice: Some(v0::VoiceInformation {
                    max_users: None,
                    disabled: false,
                    ..Default::default()
                }),
                announcement: None,
                ..Default::default()
            },
            true,
        )
        .await
        .expect("voice channel")
    }

    /// Host A (owner) + viewer B (plain member), both in the call; C is a
    /// member who is NOT in the call.
    async fn setup() -> (
        TestHarness,
        Channel,
        UserVoiceChannel,
        User,
        String,
        User,
        String,
        User,
        String,
    ) {
        let harness = TestHarness::new().await;
        let (_, session_a, user_a) = harness.new_user().await; // host / owner
        let (_, session_b, user_b) = harness.new_user().await; // viewer
        let (_, session_c, user_c) = harness.new_user().await; // not in call
        let (server, _channels) = harness.new_server(&user_a).await;
        Member::create(&harness.db, &server, &user_b, None)
            .await
            .expect("member b");
        Member::create(&harness.db, &server, &user_c, None)
            .await
            .expect("member c");
        let channel = voice_channel(&harness, &server, "Voice").await;
        let uvc = UserVoiceChannel::from_channel(&channel);
        create_voice_state(&uvc, &user_a.id, Timestamp::now_utc())
            .await
            .expect("voice state a");
        create_voice_state(&uvc, &user_b.id, Timestamp::now_utc())
            .await
            .expect("voice state b");
        (
            harness,
            channel,
            uvc,
            user_a,
            session_a.token,
            user_b,
            session_b.token,
            user_c,
            session_c.token,
        )
    }

    fn yt(id: &str) -> serde_json::Value {
        serde_json::json!({ "media": { "provider": "youtube", "video_id": id } })
    }

    /// create → 409 on a second create → host PATCH bumps seq and stamps
    /// position_at → viewer GET sees it → non-host PATCH 403 → viewer
    /// DELETE 403 → host DELETE 204 → GET 404.
    // These tests run on the shared runtime from `util::test::rt` (see its
    // doc comment): they drive live Redis voice state through the global
    // `redis_kiss` pool, and per-test runtimes intermittently poison that
    // pool with connections whose I/O driver has died.
    #[test]
    fn watch_session_lifecycle() {
        crate::util::test::rt().block_on(watch_session_lifecycle_case())
    }

    async fn watch_session_lifecycle_case() {
        let (harness, channel, uvc, user_a, token_a, user_b, token_b, _user_c, _token_c) =
            setup().await;

        // Start.
        let response = harness
            .client
            .post(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(yt("YE7VzlLtp-4").to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let created: v0::WatchSessionResponse =
            response.into_json().await.expect("create response");
        assert_eq!(created.session.host_id, user_a.id);
        assert!(!created.session.playing);
        assert_eq!(created.session.position_ms, 0);
        assert_eq!(created.session.rate_permille, 1000);
        assert!(created.server_now >= created.session.started_at);
        let first_seq = created.session.seq;

        // Second start: 409.
        let response = harness
            .client
            .post(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_b.clone()))
            .body(yt("YE7VzlLtp-4").to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Conflict);

        // Host play + seek.
        let response = harness
            .client
            .patch(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(
                serde_json::json!({ "playing": true, "position_ms": 120000, "rate_permille": 1000 })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let updated: v0::WatchSessionResponse =
            response.into_json().await.expect("update response");
        assert!(updated.session.playing);
        assert_eq!(updated.session.position_ms, 120000);
        assert!(updated.session.seq > first_seq, "seq must be monotonic");
        assert!(updated.session.position_at >= created.session.position_at);
        assert_eq!(updated.session.id, created.session.id);

        // Viewer GET sees the same state.
        let response = harness
            .client
            .get(format!("/channels/{}/watch", channel.id()))
            .header(Header::new("x-session-token", token_b.clone()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let fetched: v0::WatchSessionResponse =
            response.into_json().await.expect("fetch response");
        assert_eq!(fetched.session, updated.session);

        // Viewer (plain member, not host, no ManageChannel) cannot drive.
        let response = harness
            .client
            .patch(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_b.clone()))
            .body(
                serde_json::json!({ "playing": false, "position_ms": 0, "rate_permille": 1000 })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Forbidden);

        // …nor end.
        let response = harness
            .client
            .delete(format!("/channels/{}/watch", channel.id()))
            .header(Header::new("x-session-token", token_b.clone()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Forbidden);
        assert!(fetch_watch_session(channel.id())
            .await
            .expect("session read")
            .is_some());

        // Host ends.
        let response = harness
            .client
            .delete(format!("/channels/{}/watch", channel.id()))
            .header(Header::new("x-session-token", token_a.clone()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NoContent);

        let response = harness
            .client
            .get(format!("/channels/{}/watch", channel.id()))
            .header(Header::new("x-session-token", token_b.clone()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NotFound);

        delete_channel_voice_state(&uvc, &[user_a.id.clone(), user_b.id.clone()])
            .await
            .expect("teardown");
    }

    /// Guards: a member not in the call can neither start nor read; a bad
    /// video id is rejected; an out-of-range rate is rejected.
    #[test]
    fn watch_session_guards() {
        crate::util::test::rt().block_on(watch_session_guards_case())
    }

    async fn watch_session_guards_case() {
        let (harness, channel, uvc, user_a, token_a, user_b, _token_b, _user_c, token_c) =
            setup().await;

        // Not in the call: cannot start.
        let response = harness
            .client
            .post(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_c.clone()))
            .body(yt("YE7VzlLtp-4").to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::BadRequest);

        // Bad id.
        let response = harness
            .client
            .post(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(yt("not an id").to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::BadRequest);

        // Good start.
        let response = harness
            .client
            .post(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(yt("YE7VzlLtp-4").to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);

        // Not in the call: cannot read either.
        let response = harness
            .client
            .get(format!("/channels/{}/watch", channel.id()))
            .header(Header::new("x-session-token", token_c.clone()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::BadRequest);

        // Rate out of range.
        let response = harness
            .client
            .patch(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(
                serde_json::json!({ "playing": true, "position_ms": 0, "rate_permille": 5000 })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::BadRequest);

        delete_channel_voice_state(&uvc, &[user_a.id.clone(), user_b.id.clone()])
            .await
            .expect("teardown");
    }

    /// `ManageChannel` override: a plain member (B, default permissions —
    /// which now carry `UseWatchTogether`) hosts; the owner (A, GrantAllSafe)
    /// may drive and end it without being host.
    #[test]
    fn watch_session_manager_override() {
        crate::util::test::rt().block_on(watch_session_manager_override_case())
    }

    async fn watch_session_manager_override_case() {
        let (harness, channel, uvc, user_a, token_a, user_b, token_b, _user_c, _token_c) =
            setup().await;

        let response = harness
            .client
            .post(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_b.clone()))
            .body(yt("YE7VzlLtp-4").to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let created: v0::WatchSessionResponse =
            response.into_json().await.expect("create response");
        assert_eq!(created.session.host_id, user_b.id);

        // Owner pauses at 30 s: allowed.
        let response = harness
            .client
            .patch(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(
                serde_json::json!({ "playing": false, "position_ms": 30000, "rate_permille": 1000 })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let updated: v0::WatchSessionResponse =
            response.into_json().await.expect("update response");
        assert_eq!(updated.session.host_id, user_b.id, "override must not steal host");
        assert_eq!(updated.session.position_ms, 30000);

        // Owner ends: allowed.
        let response = harness
            .client
            .delete(format!("/channels/{}/watch", channel.id()))
            .header(Header::new("x-session-token", token_a.clone()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NoContent);
        assert!(fetch_watch_session(channel.id())
            .await
            .expect("session read")
            .is_none());

        delete_channel_voice_state(&uvc, &[user_a.id.clone(), user_b.id.clone()])
            .await
            .expect("teardown");
    }

    /// The load-bearing teardown: the host's voice state going away (any
    /// leave path — they all pass through `delete_voice_state`) ends the
    /// session; a VIEWER leaving does not.
    #[test]
    fn watch_session_ends_when_host_leaves() {
        crate::util::test::rt().block_on(watch_session_ends_when_host_leaves_case())
    }

    async fn watch_session_ends_when_host_leaves_case() {
        let (harness, channel, uvc, user_a, token_a, user_b, _token_b, _user_c, _token_c) =
            setup().await;

        let response = harness
            .client
            .post(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(yt("YE7VzlLtp-4").to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);

        // Viewer leaves: session survives.
        delete_voice_state(&uvc, &user_b.id)
            .await
            .expect("viewer leave");
        assert!(fetch_watch_session(channel.id())
            .await
            .expect("session read")
            .is_some());

        // Host leaves: session gone.
        delete_voice_state(&uvc, &user_a.id)
            .await
            .expect("host leave");
        assert!(fetch_watch_session(channel.id())
            .await
            .expect("session read")
            .is_none());
    }

    /// Fan-out boundary (plan §1.2): watch events ride the PRIVATE topics of
    /// the call's members, never the channel topic — a member of the same
    /// server who is not in the call (a text-channel-only account) must see
    /// nothing at all, while a call member sees update AND end.
    #[test]
    fn watch_events_fan_to_call_members_only() {
        crate::util::test::rt().block_on(watch_events_fan_to_call_members_only_case())
    }

    async fn watch_events_fan_to_call_members_only_case() {
        use revolt_database::events::client::EventV1;
        use rocket::futures::StreamExt;

        let (harness, channel, uvc, user_a, token_a, user_b, _token_b, user_c, _token_c) =
            setup().await;
        let topic_b = format!("{}!", user_b.id);
        let topic_c = format!("{}!", user_c.id);

        // Subscribe BEFORE any watch traffic so nothing is missed.
        let mut pubsub = redis_kiss::open_pubsub_connection()
            .await
            .expect("pubsub connection");
        pubsub.subscribe(&topic_b).await.expect("subscribe b");
        pubsub.subscribe(&topic_c).await.expect("subscribe c");

        // create → fans an update; host PATCH → fans an update; host
        // DELETE → fans an end.
        let response = harness
            .client
            .post(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(yt("YE7VzlLtp-4").to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let created: v0::WatchSessionResponse =
            response.into_json().await.expect("create response");
        let response = harness
            .client
            .patch(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(
                serde_json::json!({ "playing": true, "position_ms": 1000, "rate_permille": 1000 })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let response = harness
            .client
            .delete(format!("/channels/{}/watch", channel.id()))
            .header(Header::new("x-session-token", token_a.clone()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NoContent);

        // Drain until quiet. ANY message on C's topic is the leak this test
        // exists to catch; on B's topic, count the watch events for this
        // session (unrelated traffic on the shared Redis is ignored). The
        // final 2 s quiet window after the last expected event doubles as
        // the chance for a trailing leak to C to surface.
        let mut b_updates = 0u32;
        let mut b_ends = 0u32;
        {
            let mut stream = pubsub.on_message();
            while let Ok(Some(msg)) =
                tokio::time::timeout(std::time::Duration::from_secs(2), stream.next()).await
            {
                let topic = msg.get_channel_name().to_string();
                assert_ne!(
                    topic, topic_c,
                    "watch event leaked to a server member who is not in the call"
                );
                if topic != topic_b {
                    continue;
                }
                match redis_kiss::decode_payload::<EventV1>(&msg) {
                    Ok(EventV1::WatchSessionUpdate { session, .. })
                        if session.id == created.session.id =>
                    {
                        b_updates += 1;
                    }
                    Ok(EventV1::WatchSessionEnd { id, .. }) if id == created.session.id => {
                        b_ends += 1;
                    }
                    _ => {}
                }
            }
        }
        assert!(
            b_updates >= 2,
            "call member must receive the create and PATCH updates, got {b_updates}"
        );
        assert_eq!(b_ends, 1, "call member must receive the end event");

        delete_channel_voice_state(&uvc, &[user_a.id.clone(), user_b.id.clone()])
            .await
            .expect("teardown");
    }

    fn host_body(user: &str) -> String {
        serde_json::json!({ "user": user }).to_string()
    }

    /// Handoff lifecycle: host hands to a viewer → control follows, the
    /// PLAYING timeline advances (never rewinds), leave-teardown follows the
    /// NEW host, same-host handoff is a no-op, and a manager can hand off
    /// without being host.
    #[test]
    fn watch_host_handoff_lifecycle() {
        crate::util::test::rt().block_on(watch_host_handoff_lifecycle_case())
    }

    async fn watch_host_handoff_lifecycle_case() {
        let (harness, channel, uvc, user_a, token_a, user_b, token_b, _user_c, _token_c) =
            setup().await;

        let response = harness
            .client
            .post(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(yt("YE7VzlLtp-4").to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);

        // Play from 60 s so the handoff has a moving timeline to preserve.
        let response = harness
            .client
            .patch(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(
                serde_json::json!({ "playing": true, "position_ms": 60000, "rate_permille": 1000 })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let playing: v0::WatchSessionResponse =
            response.into_json().await.expect("update response");

        // Host hands to the viewer.
        let response = harness
            .client
            .put(format!("/channels/{}/watch/host", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(host_body(&user_b.id))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let handed: v0::WatchSessionResponse =
            response.into_json().await.expect("handoff response");
        assert_eq!(handed.session.host_id, user_b.id);
        assert_eq!(handed.session.id, playing.session.id);
        assert!(handed.session.seq > playing.session.seq);
        assert!(handed.session.playing, "handoff must not pause");
        assert!(
            handed.session.position_ms >= playing.session.position_ms,
            "a playing timeline must advance across handoff, never rewind"
        );
        assert!(handed.session.position_at >= playing.session.position_at);

        // The old host may no longer drive…
        let response = harness
            .client
            .patch(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(
                serde_json::json!({ "playing": false, "position_ms": 0, "rate_permille": 1000 })
                    .to_string(),
            )
            .dispatch()
            .await;
        // …except A is the server owner (ManageChannel), so drive via the
        // override is still allowed — the HOST though must be B now.
        assert_eq!(response.status(), Status::Ok);
        let driven: v0::WatchSessionResponse =
            response.into_json().await.expect("override response");
        assert_eq!(driven.session.host_id, user_b.id, "override must not steal host");

        // The new host drives.
        let response = harness
            .client
            .patch(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_b.clone()))
            .body(
                serde_json::json!({ "playing": true, "position_ms": 5000, "rate_permille": 1000 })
                    .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);

        // Same-host handoff: idempotent, no seq minted.
        let before = fetch_watch_session(channel.id())
            .await
            .expect("session read")
            .expect("session");
        let response = harness
            .client
            .put(format!("/channels/{}/watch/host", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_b.clone()))
            .body(host_body(&user_b.id))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let same: v0::WatchSessionResponse =
            response.into_json().await.expect("idempotent response");
        assert_eq!(same.session.seq, before.seq, "no-op must not mint seq");

        // Leave semantics follow the CURRENT host: the old host leaving no
        // longer ends the session; the new host leaving does.
        delete_voice_state(&uvc, &user_a.id)
            .await
            .expect("old host leave");
        assert!(
            fetch_watch_session(channel.id())
                .await
                .expect("session read")
                .is_some(),
            "old host's leave must not end a handed-off session"
        );
        delete_voice_state(&uvc, &user_b.id)
            .await
            .expect("new host leave");
        assert!(fetch_watch_session(channel.id())
            .await
            .expect("session read")
            .is_none());
    }

    /// Handoff guards: target not in the call; caller neither host nor
    /// manager; and the permission-laundering case — a target IN the call
    /// but WITHOUT `UseWatchTogether` must be refused in a server channel,
    /// while a group DM (no voice bits at all) accepts handoff.
    #[test]
    fn watch_host_handoff_guards() {
        crate::util::test::rt().block_on(watch_host_handoff_guards_case())
    }

    async fn watch_host_handoff_guards_case() {
        use revolt_database::PartialServer;
        use revolt_permissions::ChannelPermission;

        let harness = TestHarness::new().await;
        let (_, session_a, user_a) = harness.new_user().await;
        let (_, session_b, user_b) = harness.new_user().await;
        let (_, _session_c, user_c) = harness.new_user().await;
        let (mut server, _channels) = harness.new_server(&user_a).await;
        Member::create(&harness.db, &server, &user_b, None)
            .await
            .expect("member b");
        Member::create(&harness.db, &server, &user_c, None)
            .await
            .expect("member c");
        let channel = voice_channel(&harness, &server, "Voice").await;
        let uvc = UserVoiceChannel::from_channel(&channel);
        create_voice_state(&uvc, &user_a.id, Timestamp::now_utc())
            .await
            .expect("voice state a");
        create_voice_state(&uvc, &user_b.id, Timestamp::now_utc())
            .await
            .expect("voice state b");
        let token_a = session_a.token;
        let token_b = session_b.token;

        let response = harness
            .client
            .post(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(yt("YE7VzlLtp-4").to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);

        // Target not in the call.
        let response = harness
            .client
            .put(format!("/channels/{}/watch/host", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(host_body(&user_c.id))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::BadRequest);

        // Caller is neither host nor manager.
        let response = harness
            .client
            .put(format!("/channels/{}/watch/host", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_b.clone()))
            .body(host_body(&user_b.id))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Forbidden);

        // Strip `UseWatchTogether` from the default role: the target is in
        // the call but the permission table would refuse them control —
        // handoff must refuse too (the laundering test).
        let stripped =
            (server.default_permissions as u64) & !(ChannelPermission::UseWatchTogether as u64);
        server
            .update(
                &harness.db,
                PartialServer {
                    default_permissions: Some(stripped as i64),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("strip permission");
        let response = harness
            .client
            .put(format!("/channels/{}/watch/host", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(host_body(&user_b.id))
            .dispatch()
            .await;
        assert_eq!(
            response.status(),
            Status::Forbidden,
            "handoff must not launder UseWatchTogether"
        );

        delete_channel_voice_state(&uvc, &[user_a.id.clone(), user_b.id.clone()])
            .await
            .expect("teardown");

        // Group DM: no voice bits exist — handoff succeeds on Connect alone.
        // Groups are callable by default; the explicit configuration below
        // keeps the test independent of that default.
        let mut group = Channel::create_group(
            &harness.db,
            v0::DataCreateGroup {
                name: "watch group".to_string(),
                description: None,
                icon: None,
                users: std::collections::HashSet::from([user_b.id.clone()]),
                nsfw: None,
                spoiler: None,
            },
            user_a.id.clone(),
        )
        .await
        .expect("group");
        group
            .update(
                &harness.db,
                revolt_database::PartialChannel {
                    voice: Some(revolt_database::VoiceInformation {
                        max_users: None,
                        disabled: false,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("enable group calling");
        let guvc = UserVoiceChannel::from_channel(&group);
        create_voice_state(&guvc, &user_a.id, Timestamp::now_utc())
            .await
            .expect("group voice a");
        create_voice_state(&guvc, &user_b.id, Timestamp::now_utc())
            .await
            .expect("group voice b");
        let response = harness
            .client
            .post(format!("/channels/{}/watch", group.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(yt("YE7VzlLtp-4").to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let response = harness
            .client
            .put(format!("/channels/{}/watch/host", group.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(host_body(&user_b.id))
            .dispatch()
            .await;
        assert_eq!(
            response.status(),
            Status::Ok,
            "group members hold no voice bits — handoff must stay Connect-only there"
        );

        delete_channel_voice_state(&guvc, &[user_a.id.clone(), user_b.id.clone()])
            .await
            .expect("group teardown");
    }

    /// The `watching` roster flag: refused while no session exists, set and
    /// cleared by the claim route, cleared for EVERY member when the session
    /// ends (host DELETE and host-leave both).
    #[test]
    fn watching_flag_roundtrip() {
        crate::util::test::rt().block_on(watching_flag_roundtrip_case())
    }

    async fn watching_flag_roundtrip_case() {
        use revolt_database::voice::get_voice_state;

        let (harness, channel, uvc, user_a, token_a, user_b, token_b, _user_c, _token_c) =
            setup().await;
        let watching = |value: bool| serde_json::json!({ "watching": value }).to_string();

        // No session yet: a true claim is refused, a clear is fine.
        let response = harness
            .client
            .put(format!("/channels/{}/watching", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_b.clone()))
            .body(watching(true))
            .dispatch()
            .await;
        assert_eq!(
            response.status(),
            Status::NotFound,
            "cannot advertise a party that does not exist"
        );
        let response = harness
            .client
            .put(format!("/channels/{}/watching", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_b.clone()))
            .body(watching(false))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NoContent);

        // Start a session; the viewer claims, clears, claims again.
        let response = harness
            .client
            .post(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(yt("YE7VzlLtp-4").to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);

        for (value, expect) in [(true, true), (true, true), (false, false), (true, true)] {
            let response = harness
                .client
                .put(format!("/channels/{}/watching", channel.id()))
                .header(ContentType::JSON)
                .header(Header::new("x-session-token", token_b.clone()))
                .body(watching(value))
                .dispatch()
                .await;
            assert_eq!(response.status(), Status::NoContent);
            let state = get_voice_state(&uvc, &user_b.id)
                .await
                .expect("state read")
                .expect("state");
            assert_eq!(state.watching, expect);
        }

        // Host DELETE ends the session → every member's flag clears.
        let response = harness
            .client
            .delete(format!("/channels/{}/watch", channel.id()))
            .header(Header::new("x-session-token", token_a.clone()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NoContent);
        // NB: the route DELETE path does not enumerate members itself — the
        // clearing rides the database end-helpers, which the route calls
        // through delete_watch_session + fan; assert the flag is gone.
        let state = get_voice_state(&uvc, &user_b.id)
            .await
            .expect("state read")
            .expect("state");
        assert!(
            !state.watching,
            "session end must clear every member's watching flag"
        );

        // Same through the host-LEAVE teardown.
        let response = harness
            .client
            .post(format!("/channels/{}/watch", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_a.clone()))
            .body(yt("YE7VzlLtp-4").to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let response = harness
            .client
            .put(format!("/channels/{}/watching", channel.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_b.clone()))
            .body(watching(true))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NoContent);
        delete_voice_state(&uvc, &user_a.id)
            .await
            .expect("host leave");
        let state = get_voice_state(&uvc, &user_b.id)
            .await
            .expect("state read")
            .expect("state");
        assert!(
            !state.watching,
            "host-leave teardown must clear the watching flags too"
        );

        delete_channel_voice_state(&uvc, &[user_b.id.clone()])
            .await
            .expect("teardown");
    }

    /// A group of host A and viewer B, stored directly and unmarked, with
    /// both in its call. Returns the group, its voice key, A, A's token, B
    /// and B's token.
    async fn group_call(
        harness: &TestHarness,
    ) -> (Channel, UserVoiceChannel, User, String, User, String) {
        let (_, session_a, user_a) = harness.new_user().await;
        let (_, session_b, user_b) = harness.new_user().await;
        let group = Channel::Group {
            id: ulid::Ulid::new().to_string(),
            name: "watch group".to_string(),
            owner: user_a.id.clone(),
            description: None,
            recipients: vec![user_a.id.clone(), user_b.id.clone()],
            icon: None,
            last_message_id: None,
            permissions: None,
            nsfw: false,
            spoiler: false,
            // Groups are call-capable by default
            voice: None,
            e2ee_only: false,
        };
        harness.db.insert_channel(&group).await.expect("group");
        let uvc = UserVoiceChannel::from_channel(&group);
        create_voice_state(&uvc, &user_a.id, Timestamp::now_utc())
            .await
            .expect("voice state a");
        create_voice_state(&uvc, &user_b.id, Timestamp::now_utc())
            .await
            .expect("voice state b");
        (group, uvc, user_a, session_a.token, user_b, session_b.token)
    }

    /// Set or clear a stored group's encrypted-only mark, raw: no route
    /// writes it after creation
    async fn mark_group_raw(db: &Database, channel_id: &str, marked: bool) {
        match db {
            Database::Reference(reference) => {
                match reference.channels.lock().await.get_mut(channel_id) {
                    Some(Channel::Group { e2ee_only, .. }) => *e2ee_only = marked,
                    other => panic!("expected a group, got {:?}", other),
                }
            }
            Database::MongoDb(mongo) => {
                use revolt_database::mongodb::bson::{doc, Document};

                let result = mongo
                    .col::<Document>("channels")
                    .update_one(
                        doc! { "_id": channel_id },
                        doc! { "$set": { "e2ee_only": marked } },
                    )
                    .await
                    .expect("raw mark");
                assert_eq!(result.matched_count, 1);
            }
        }
    }

    async fn set_e2ee_only(db: &Database, user: &User, e2ee_only: bool) {
        let mut user = user.clone();
        user.update(
            db,
            PartialUser {
                e2ee_only: Some(e2ee_only),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("e2ee_only");
    }

    async fn start(harness: &TestHarness, token: &str, channel_id: &str) -> (Status, String) {
        let response = harness
            .client
            .post(format!("/channels/{channel_id}/watch"))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token.to_string()))
            .body(yt("YE7VzlLtp-4").to_string())
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    async fn update(
        harness: &TestHarness,
        token: &str,
        channel_id: &str,
        body: serde_json::Value,
    ) -> (Status, String) {
        let response = harness
            .client
            .patch(format!("/channels/{channel_id}/watch"))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token.to_string()))
            .body(body.to_string())
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    fn assert_encryption_required(answer: &(Status, String), side: &str) {
        assert_eq!(answer.0, Status::Forbidden, "{}", answer.1);
        let error: serde_json::Value = serde_json::from_str(&answer.1).expect("error body");
        assert_eq!(error["type"], "EncryptionRequired", "{}", answer.1);
        assert_eq!(error["side"], side, "{}", answer.1);
    }

    fn video_id(session: &v0::WatchSession) -> &str {
        match &session.media {
            v0::WatchMedia::YouTube { video_id, .. } => video_id.as_str(),
            other => panic!("expected a YouTube item, got {:?}", other),
        }
    }

    /// Encrypted-only: a media reference is readable text fanned through the
    /// server. Starting a session is refused in a marked group (`group`) and
    /// for an encrypted-only host in an unmarked one (`sender`), leaving no
    /// session; with both lifted the same start succeeds (the control).
    /// Once running, an encrypted-only host's write that names new media is
    /// refused and leaves the item unchanged, while a heartbeat (control
    /// state only) and the watching flag stay allowed.
    ///
    /// Control: the `require_plain_media_allowed` calls removed → the first
    /// start succeeds, and the media swap applies.
    #[test]
    fn watch_media_in_an_encrypted_only_group_is_refused() {
        crate::util::test::rt().block_on(watch_media_in_an_encrypted_only_group_is_refused_case())
    }

    async fn watch_media_in_an_encrypted_only_group_is_refused_case() {
        let harness = TestHarness::new().await;
        let (group, uvc, user_a, token_a, user_b, token_b) = group_call(&harness).await;

        mark_group_raw(&harness.db, group.id(), true).await;
        assert_encryption_required(&start(&harness, &token_a, group.id()).await, "group");
        mark_group_raw(&harness.db, group.id(), false).await;

        set_e2ee_only(&harness.db, &user_a, true).await;
        assert_encryption_required(&start(&harness, &token_a, group.id()).await, "sender");
        set_e2ee_only(&harness.db, &user_a, false).await;

        assert!(fetch_watch_session(group.id())
            .await
            .expect("session read")
            .is_none());

        let started = start(&harness, &token_a, group.id()).await;
        assert_eq!(started.0, Status::Ok, "{}", started.1);

        // Running session, host now encrypted-only
        set_e2ee_only(&harness.db, &user_a, true).await;

        let heartbeat = update(
            &harness,
            &token_a,
            group.id(),
            serde_json::json!({ "playing": true, "position_ms": 1000, "rate_permille": 1000 }),
        )
        .await;
        assert_eq!(heartbeat.0, Status::Ok, "a heartbeat: {}", heartbeat.1);

        let swap = update(
            &harness,
            &token_a,
            group.id(),
            serde_json::json!({
                "playing": true,
                "position_ms": 0,
                "rate_permille": 1000,
                "media": { "provider": "youtube", "video_id": "aaaaaaaaaaa" }
            }),
        )
        .await;
        assert_encryption_required(&swap, "sender");
        let session = fetch_watch_session(group.id())
            .await
            .expect("session read")
            .expect("session");
        assert_eq!(video_id(&session), "YE7VzlLtp-4", "the refused swap applied");

        let response = harness
            .client
            .put(format!("/channels/{}/watching", group.id()))
            .header(ContentType::JSON)
            .header(Header::new("x-session-token", token_b.clone()))
            .body(serde_json::json!({ "watching": true }).to_string())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NoContent);

        set_e2ee_only(&harness.db, &user_a, false).await;
        let response = harness
            .client
            .delete(format!("/channels/{}/watch", group.id()))
            .header(Header::new("x-session-token", token_a.clone()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NoContent);

        delete_channel_voice_state(&uvc, &[user_a.id.clone(), user_b.id.clone()])
            .await
            .expect("teardown");
    }

    /// `only_enforced = false` lifts the refusals: start and a media swap in
    /// a marked group by an encrypted-only host both apply. Process-wide
    /// config, so nextest only (one process per test).
    #[test]
    fn watch_media_in_an_encrypted_only_group_is_allowed_when_not_enforced() {
        crate::util::test::rt()
            .block_on(watch_media_in_an_encrypted_only_group_is_allowed_when_not_enforced_case())
    }

    async fn watch_media_in_an_encrypted_only_group_is_allowed_when_not_enforced_case() {
        // Must run before the harness primes the config cache
        revolt_config::overwrite_config(|settings| {
            settings.features.e2ee.only_enforced = false;
        })
        .await;

        let harness = TestHarness::new().await;
        let (group, uvc, user_a, token_a, user_b, _token_b) = group_call(&harness).await;
        mark_group_raw(&harness.db, group.id(), true).await;
        set_e2ee_only(&harness.db, &user_a, true).await;

        let started = start(&harness, &token_a, group.id()).await;
        assert_eq!(started.0, Status::Ok, "{}", started.1);
        let swap = update(
            &harness,
            &token_a,
            group.id(),
            serde_json::json!({
                "playing": true,
                "position_ms": 0,
                "rate_permille": 1000,
                "media": { "provider": "youtube", "video_id": "aaaaaaaaaaa" }
            }),
        )
        .await;
        assert_eq!(swap.0, Status::Ok, "{}", swap.1);

        let response = harness
            .client
            .delete(format!("/channels/{}/watch", group.id()))
            .header(Header::new("x-session-token", token_a.clone()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::NoContent);

        delete_channel_voice_state(&uvc, &[user_a.id.clone(), user_b.id.clone()])
            .await
            .expect("teardown");
    }
}

/// Passkey-first Part 2: a direct message carrying the encrypted mark takes
/// watch-together media only from a session bound to one of the caller's
/// devices, while `[features.e2ee] dm_mark` is on
#[cfg(test)]
mod passkey_first_dm_mark_tests {
    use iso8601_timestamp::Timestamp;
    use revolt_config::config;
    use revolt_database::{
        voice::{
            create_voice_state, delete_channel_voice_state, watch::fetch_watch_session,
            UserVoiceChannel,
        },
        Channel, Session, User,
    };
    use rocket::http::{Method, Status};
    use serde_json::json;

    use super::super::message_send::test::{
        assert_accepted, assert_encryption_required, e2ee_request,
    };
    use super::super::poll_create::passkey_first_dm_mark_tests::{
        bind_author, dm_mark_on, marked_dm_with_unbound_author,
    };
    use crate::util::test::TestHarness;

    /// A marked direct message with both accounts in its call: the author's
    /// session (not bound), the author, the peer, the DM and its voice key
    async fn marked_dm_call(
        harness: &TestHarness,
    ) -> (Session, User, User, Channel, UserVoiceChannel) {
        let (author_session, author, _, peer, dm) = marked_dm_with_unbound_author(harness).await;
        let uvc = UserVoiceChannel::from_channel(&dm);
        for user in [&author, &peer] {
            create_voice_state(&uvc, &user.id, Timestamp::now_utc())
                .await
                .expect("voice state");
        }
        (author_session, author, peer, dm, uvc)
    }

    async fn start(
        harness: &TestHarness,
        session: &Session,
        channel_id: &str,
    ) -> (Status, serde_json::Value) {
        e2ee_request(
            harness,
            Method::Post,
            &format!("/channels/{channel_id}/watch"),
            session,
            Some(&json!({ "media": { "provider": "youtube", "video_id": "YE7VzlLtp-4" } })),
        )
        .await
    }

    async fn end(harness: &TestHarness, session: &Session, channel_id: &str) {
        let answer = e2ee_request(
            harness,
            Method::Delete,
            &format!("/channels/{channel_id}/watch"),
            session,
            None,
        )
        .await;
        assert_eq!(answer.0, Status::NoContent, "{}", answer.1);
    }

    /// With the switch on, starting a session from a login session that is
    /// not bound to any of the caller's devices is refused with `dm` and
    /// leaves no watch session. Control: from a bound session the same start
    /// succeeds, and so does a write naming new media.
    ///
    /// Killing controls: the mark rule absent from `plain_write_allowed`
    /// (the refusal fails), or either route passing `None` for the session
    /// (the bound start or the bound media swap is refused too).
    // Shared runtime: live Redis voice state through the global pool (see
    // `util::test::rt`).
    #[test]
    fn watch_media_in_a_marked_dm_needs_a_bound_session() {
        crate::util::test::rt().block_on(async {
            dm_mark_on().await;
            Box::pin(watch_media_in_a_marked_dm_needs_a_bound_session_case()).await
        })
    }

    async fn watch_media_in_a_marked_dm_needs_a_bound_session_case() {
        let harness = TestHarness::new().await;
        let (author_session, author, peer, dm, uvc) = marked_dm_call(&harness).await;

        let refused = start(&harness, &author_session, dm.id()).await;
        assert_encryption_required(&refused, "dm", "an unbound session in a marked DM");
        assert!(fetch_watch_session(dm.id())
            .await
            .expect("session read")
            .is_none());

        bind_author(&harness, &author, &author_session).await;
        let started = start(&harness, &author_session, dm.id()).await;
        assert_accepted(&started, "a bound start");

        let swap = e2ee_request(
            &harness,
            Method::Patch,
            &format!("/channels/{}/watch", dm.id()),
            &author_session,
            Some(&json!({
                "playing": true,
                "position_ms": 0,
                "rate_permille": 1000,
                "media": { "provider": "youtube", "video_id": "aaaaaaaaaaa" }
            })),
        )
        .await;
        assert_accepted(&swap, "a bound media swap");

        end(&harness, &author_session, dm.id()).await;
        delete_channel_voice_state(&uvc, &[author.id.clone(), peer.id.clone()])
            .await
            .expect("teardown");
    }

    /// With the switch off (the default) the stored mark refuses nothing:
    /// the same unbound start succeeds
    #[test]
    fn watch_media_in_a_marked_dm_with_the_switch_off() {
        crate::util::test::rt().block_on(Box::pin(
            watch_media_in_a_marked_dm_with_the_switch_off_case(),
        ))
    }

    async fn watch_media_in_a_marked_dm_with_the_switch_off_case() {
        assert!(
            !config().await.features.e2ee.dm_mark,
            "precondition: dm_mark off"
        );

        let harness = TestHarness::new().await;
        let (author_session, author, peer, dm, uvc) = marked_dm_call(&harness).await;

        let started = start(&harness, &author_session, dm.id()).await;
        assert_accepted(&started, "an unbound start, switch off");

        end(&harness, &author_session, dm.id()).await;
        delete_channel_voice_state(&uvc, &[author.id.clone(), peer.id.clone()])
            .await
            .expect("teardown");
    }
}

/// Sloga TV parties: who may show something from a home server, what of it is
/// stored and sent, and when a running party ends
#[cfg(test)]
mod tv_party_tests {
    use iso8601_timestamp::Timestamp;
    use redis_kiss::AsyncCommands;
    use revolt_database::{
        events::client::EventV1,
        tv_unlink_server,
        voice::{
            create_voice_state, delete_channel_voice_state, get_voice_state, update_voice_state,
            watch::{create_watch_session, delete_watch_session, fetch_watch_session},
            UserVoiceChannel,
        },
        Database, Member, RelationshipStatus, TvServer, TvServerState, TvShareState, User,
    };
    use revolt_models::v0;
    use revolt_result::ErrorType;
    use rocket::http::{ContentType, Header, Method, Status};
    use serde_json::{json, Value};

    use super::{still_controlled, still_running, PermissionValue, MAX_RUNTIME_MS};
    use crate::util::test::{rt, TestHarness};
    use crate::util::tv::testing::*;

    const TITLE: &str = "A Secret Film";
    const ADDRESS: &str = "home.example";

    struct Person {
        user: User,
        token: String,
    }

    /// A call in a server channel. `manager` owns the server and so may
    /// control any party in it; `host` and `viewer` are plain members.
    struct Call {
        harness: TestHarness,
        voice: UserVoiceChannel,
        manager: Person,
        host: Person,
        viewer: Person,
    }

    async fn call() -> Call {
        let harness = TestHarness::new().await;
        let (_, manager_session, manager) = harness.new_user().await;
        let (_, host_session, host) = harness.new_user().await;
        let (_, viewer_session, viewer) = harness.new_user().await;
        call_of(
            harness,
            Person {
                user: manager,
                token: manager_session.token,
            },
            Person {
                user: host,
                token: host_session.token,
            },
            Person {
                user: viewer,
                token: viewer_session.token,
            },
        )
        .await
    }

    async fn call_of(harness: TestHarness, manager: Person, host: Person, viewer: Person) -> Call {
        let (server, _) = harness.new_server(&manager.user).await;
        let channel = harness.new_voice_channel(&server).await;
        let voice = UserVoiceChannel::from_channel(&channel);
        for member in [&host, &viewer] {
            Member::create(&harness.db, &server, &member.user, None)
                .await
                .expect("a member");
        }
        for person in [&manager, &host, &viewer] {
            create_voice_state(&voice, &person.user.id, Timestamp::now_utc())
                .await
                .expect("a voice state");
        }
        Call {
            harness,
            voice,
            manager,
            host,
            viewer,
        }
    }

    impl Call {
        fn db(&self) -> &Database {
            &self.harness.db
        }

        async fn send(
            &self,
            method: Method,
            route: &str,
            person: &Person,
            body: Option<Value>,
        ) -> (Status, String) {
            let mut request = self
                .harness
                .client
                .req(method, format!("/channels/{}/{}", self.voice.id, route))
                .header(ContentType::JSON)
                .header(Header::new("x-session-token", person.token.clone()));
            if let Some(body) = body {
                request = request.body(body.to_string());
            }
            let response = request.dispatch().await;
            let status = response.status();
            (status, response.into_string().await.unwrap_or_default())
        }

        async fn start(&self, person: &Person, media: Value) -> (Status, String) {
            let body = json!({ "media": media });
            self.send(Method::Post, "watch", person, Some(body)).await
        }

        async fn swap(&self, person: &Person, media: Value) -> (Status, String) {
            let body = json!({
                "playing": false,
                "position_ms": 0,
                "rate_permille": 1000,
                "media": media
            });
            self.send(Method::Patch, "watch", person, Some(body)).await
        }

        async fn heartbeat(&self, person: &Person) -> (Status, String) {
            let body = json!({ "playing": true, "position_ms": 5000, "rate_permille": 1000 });
            self.send(Method::Patch, "watch", person, Some(body)).await
        }

        async fn hand_over(&self, person: &Person, to: &Person) -> (Status, String) {
            let body = json!({ "user": to.user.id });
            self.send(Method::Put, "watch/host", person, Some(body))
                .await
        }

        async fn fetch(&self, person: &Person) -> (Status, String) {
            self.send(Method::Get, "watch", person, None).await
        }

        async fn session(&self) -> Option<v0::WatchSession> {
            fetch_watch_session(&self.voice.id).await.expect("a read")
        }

        /// The session as it is stored, byte for byte
        async fn stored(&self) -> String {
            let mut conn = redis_kiss::get_connection().await.expect("redis");
            conn.get(format!("watch_session:{}", self.voice.id))
                .await
                .expect("a stored session")
        }

        /// Put a session in place of whatever is there, past the routes
        async fn place(&self, host: &Person, media: v0::WatchMedia) -> v0::WatchSession {
            delete_watch_session(&self.voice.id)
                .await
                .expect("a deletion");
            create_watch_session(&self.voice.id, &host.user.id, media)
                .await
                .expect("an answer")
                .expect("a session")
        }

        async fn hang_up(self) {
            let people = [
                self.manager.user.id.clone(),
                self.host.user.id.clone(),
                self.viewer.user.id.clone(),
            ];
            delete_channel_voice_state(&self.voice, &people)
                .await
                .expect("the end of the call");
        }
    }

    /// What a client sends, with more in it than it should
    fn film(server_id: &str) -> Value {
        json!({
            "provider": "sloga_tv",
            "server_id": server_id,
            "item_id": "0123456789abcdef0123456789abcdef",
            "runtime_ms": 5400000,
            "item_name": TITLE,
            "server_url": format!("https://{}", ADDRESS)
        })
    }

    fn film_media(server_id: &str) -> v0::WatchMedia {
        serde_json::from_value(film(server_id)).expect("a Sloga TV item")
    }

    /// The same item as it is stored and sent
    fn film_wire(server_id: &str) -> String {
        format!(
            concat!(
                r#"{{"provider":"sloga_tv","server_id":"{}","#,
                r#""item_id":"0123456789abcdef0123456789abcdef","runtime_ms":5400000,"#,
                r#""item_name":"Update Sloga to watch this"}}"#
            ),
            server_id
        )
    }

    fn clip() -> Value {
        json!({ "provider": "youtube", "video_id": "dQw4w9WgXcQ" })
    }

    const JELLYFIN: &str = concat!(
        r#"{"provider":"jellyfin","server_url":"https://home.example:8096","server_id":"s1","#,
        r#""item_id":"i1","item_name":"A Film","item_kind":"Movie","runtime_ms":5400000}"#
    );

    /// A whole session with this item on the wire
    fn session_wire(session: &v0::WatchSession, media: &str) -> String {
        format!(
            concat!(
                r#"{{"id":"{}","channel_id":"{}","host_id":"{}","media":{},"playing":{},"#,
                r#""position_ms":{},"position_at":{},"rate_permille":{},"seq":{},"started_at":{}}}"#
            ),
            session.id,
            session.channel_id,
            session.host_id,
            media,
            session.playing,
            session.position_ms,
            session.position_at,
            session.rate_permille,
            session.seq,
            session.started_at
        )
    }

    /// The session in a route's answer
    fn answered(answer: &(Status, String)) -> v0::WatchSession {
        assert_eq!(answer.0, Status::Ok, "{}", answer.1);
        serde_json::from_str::<v0::WatchSessionResponse>(&answer.1)
            .expect("a session")
            .session
    }

    fn assert_refused(answer: &(Status, String), status: Status, error: &str) {
        assert_eq!(answer.0, status, "{}", answer.1);
        let body: Value = serde_json::from_str(&answer.1).expect("an error body");
        assert_eq!(body["type"], error, "{}", answer.1);
    }

    fn assert_no_access(answer: &(Status, String)) {
        assert_refused(answer, Status::Forbidden, "TvNoAccess");
    }

    /// A server of a new owner, shared with this person and accepted
    async fn shared_with(db: &Database, viewer: &Person) -> TvServer {
        let owner = person(db).await;
        let server = stored_server(db, &owner.id, |_| {}).await;
        share(db, &server.id, &viewer.user.id, TvShareState::Accepted).await;
        server
    }

    /// Fails if: the title or the address a client sends along is stored,
    /// answered or sent to the call; if either form differs from the one
    /// written out here; or if a member of the call without access to the
    /// server cannot read the party.
    #[test]
    fn a_tv_party_carries_ids_only() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            Box::pin(a_tv_party_carries_ids_only_case()).await
        })
    }

    async fn a_tv_party_carries_ids_only_case() {
        let mut call = call().await;
        let first = shared_with(call.db(), &call.host).await;
        let second = shared_with(call.db(), &call.host).await;

        let answer = call.start(&call.host, film(&first.id)).await;
        let session = answered(&answer);
        let wire = session_wire(&session, &film_wire(&first.id));
        assert_eq!(call.stored().await, wire);
        assert!(
            answer
                .1
                .starts_with(&format!(r#"{{"session":{},"server_now":"#, wire)),
            "{}",
            answer.1
        );

        let answer = call.swap(&call.host, film(&second.id)).await;
        let session = answered(&answer);
        let wire = session_wire(&session, &film_wire(&second.id));
        assert_eq!(call.stored().await, wire);

        let topic = format!("{}!", call.viewer.user.id);
        let sent = call
            .harness
            .wait_for_event(&topic, |event| {
                matches!(event, EventV1::WatchSessionUpdate { session: sent, .. }
                    if sent.seq == session.seq)
            })
            .await;
        assert_eq!(
            serde_json::to_string(&sent).expect("json"),
            format!(
                r#"{{"type":"WatchSessionUpdate","channel_id":"{}","session":{}}}"#,
                call.voice.id, wire
            )
        );

        let read = call.fetch(&call.viewer).await;
        assert_eq!(answered(&read), session);
        for text in [&answer.1, &read.1, &wire] {
            assert!(!text.contains(TITLE) && !text.contains(ADDRESS), "{}", text);
        }

        call.hang_up().await;
    }

    /// Fails if: a Jellyfin party is stored or sent in another form than the
    /// one written out here, or asks for anything of Sloga TV, which is off.
    #[test]
    fn a_jellyfin_party_stays_as_it_was() {
        rt().block_on(Box::pin(a_jellyfin_party_stays_as_it_was_case()))
    }

    async fn a_jellyfin_party_stays_as_it_was_case() {
        let mut call = call().await;
        assert!(!revolt_config::config().await.features.tv.active());
        let media: Value = serde_json::from_str(JELLYFIN).expect("json");

        let answer = call.start(&call.host, media.clone()).await;
        let wire = session_wire(&answered(&answer), JELLYFIN);
        assert_eq!(call.stored().await, wire);
        assert!(
            answer
                .1
                .starts_with(&format!(r#"{{"session":{},"server_now":"#, wire)),
            "{}",
            answer.1
        );

        answered(&call.heartbeat(&call.host).await);
        answered(&call.swap(&call.manager, media).await);
        answered(&call.hand_over(&call.host, &call.viewer).await);
        let session = answered(&call.fetch(&call.host).await);
        let wire = session_wire(&session, JELLYFIN);
        assert_eq!(call.stored().await, wire);
        assert_eq!(session.host_id, call.viewer.user.id);

        let topic = format!("{}!", call.host.user.id);
        let sent = call
            .harness
            .wait_for_event(&topic, |event| {
                matches!(event, EventV1::WatchSessionUpdate { session: sent, .. }
                    if sent.seq == session.seq)
            })
            .await;
        assert_eq!(
            serde_json::to_string(&sent).expect("json"),
            format!(
                r#"{{"type":"WatchSessionUpdate","channel_id":"{}","session":{}}}"#,
                call.voice.id, wire
            )
        );

        call.hang_up().await;
    }

    /// Fails if: someone who neither owns a server nor accepted a share of
    /// it, or whose server is switched off, can start a party on it, or gets
    /// another answer than for a server that does not exist.
    #[test]
    fn a_start_needs_access_to_the_server() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            Box::pin(a_start_needs_access_to_the_server_case()).await
        })
    }

    async fn a_start_needs_access_to_the_server_case() {
        let call = call().await;
        let db = call.db();
        let me = &call.host.user.id;

        let missing = call.start(&call.host, film(&id())).await;
        assert_no_access(&missing);

        let stranger = person(db).await;
        let foreign = stored_server(db, &stranger.id, |_| {}).await;

        let invited = stored_server(db, &stranger.id, |_| {}).await;
        share(db, &invited.id, me, TvShareState::Pending).await;

        let removed = stored_server(db, &stranger.id, |_| {}).await;
        share(db, &removed.id, me, TvShareState::Removed).await;

        let blocked_me = shared_with(db, &call.host).await;
        relate(db, &blocked_me.owner_id, me, RelationshipStatus::Blocked).await;

        let blocked_by_me = shared_with(db, &call.host).await;
        relate(db, me, &blocked_by_me.owner_id, RelationshipStatus::Blocked).await;

        let unlinked = stored_server(db, me, |_| {}).await;
        assert!(tv_unlink_server(db, &unlinked.id).await.expect("unlinked"));

        let switched_off = stored_server(db, me, |server| {
            server.state = TvServerState::Suspended;
        })
        .await;

        let owner_suspended = shared_with(db, &call.host).await;
        account(db, &owner_suspended.owner_id, true, None).await;

        let ownerless = stored_server(db, &id(), |_| {}).await;
        share(db, &ownerless.id, me, TvShareState::Accepted).await;

        for (what, server) in [
            ("somebody else's", &foreign),
            ("an open invite", &invited),
            ("a removed share", &removed),
            ("blocked by the owner", &blocked_me),
            ("the owner blocked", &blocked_by_me),
            ("unlinked", &unlinked),
            ("switched off", &switched_off),
            ("the owner suspended", &owner_suspended),
            ("no owner", &ownerless),
        ]
        .iter()
        {
            let answer = call.start(&call.host, film(&server.id)).await;
            assert_eq!(answer, missing, "{}", what);
        }
        assert!(call.session().await.is_none());

        // The same person may start with a server of their own and with one
        // that is shared with them
        let own = stored_server(db, me, |_| {}).await;
        let shared = shared_with(db, &call.host).await;
        for server in [&own, &shared] {
            answered(&call.start(&call.host, film(&server.id)).await);
            let ended = call.send(Method::Delete, "watch", &call.host, None).await;
            assert_eq!(ended.0, Status::NoContent, "{}", ended.1);
        }

        call.hang_up().await;
    }

    /// Fails if: a running party can change to an item on a server that the
    /// caller or the host has no access to, or a refused change is applied.
    #[test]
    fn a_change_of_item_needs_access_for_caller_and_host() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            Box::pin(a_change_of_item_needs_access_for_caller_and_host_case()).await
        })
    }

    async fn a_change_of_item_needs_access_for_caller_and_host_case() {
        let call = call().await;
        let db = call.db();
        answered(&call.start(&call.host, clip()).await);

        let hosts = shared_with(db, &call.host).await;
        let managers = shared_with(db, &call.manager).await;
        let both = shared_with(db, &call.host).await;
        share(db, &both.id, &call.manager.user.id, TvShareState::Accepted).await;

        for (person, server) in [
            // Not even the caller
            (&call.host, &managers),
            // The caller, but not the host
            (&call.manager, &managers),
            // The host, but not the caller
            (&call.manager, &hosts),
        ]
        .iter()
        {
            assert_no_access(&call.swap(person, film(&server.id)).await);
            let session = call.session().await.expect("the party goes on");
            assert_eq!(serde_json::to_value(session.media).expect("json"), clip());
        }

        for (person, server) in [(&call.manager, &both), (&call.host, &hosts)].iter() {
            let session = answered(&call.swap(person, film(&server.id)).await);
            assert_eq!(
                serde_json::to_string(&session.media).expect("json"),
                film_wire(&server.id)
            );
            assert_eq!(session.host_id, call.host.user.id);
        }

        call.hang_up().await;
    }

    /// Fails if: a Sloga TV party can go to someone without access to its
    /// server, or a refused handoff changes the host.
    #[test]
    fn a_new_host_needs_access() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            Box::pin(a_new_host_needs_access_case()).await
        })
    }

    async fn a_new_host_needs_access_case() {
        let call = call().await;
        let db = call.db();
        let server = shared_with(db, &call.host).await;
        answered(&call.start(&call.host, film(&server.id)).await);

        // By the host, and by a manager who takes over
        assert_no_access(&call.hand_over(&call.host, &call.viewer).await);
        assert_no_access(&call.hand_over(&call.manager, &call.manager).await);
        share(db, &server.id, &call.viewer.user.id, TvShareState::Pending).await;
        assert_no_access(&call.hand_over(&call.host, &call.viewer).await);
        let session = call.session().await.expect("the party goes on");
        assert_eq!(session.host_id, call.host.user.id);

        db.accept_tv_share(&server.id, &call.viewer.user.id)
            .await
            .expect("an answer")
            .expect("an accepted share");
        for from in [&call.host, &call.viewer] {
            let session = answered(&call.hand_over(from, &call.viewer).await);
            assert_eq!(session.host_id, call.viewer.user.id);
        }

        // The party depends on its new host from here on
        assert!(db
            .end_tv_share(&server.id, &call.host.user.id)
            .await
            .expect("a removal"));
        answered(&call.heartbeat(&call.viewer).await);
        assert!(db
            .end_tv_share(&server.id, &call.viewer.user.id)
            .await
            .expect("a removal"));
        let answer = call.hand_over(&call.viewer, &call.viewer).await;
        assert_refused(&answer, Status::NotFound, "NotFound");
        assert!(call.session().await.is_none());

        call.hang_up().await;
    }

    /// Fails if: a party goes on after its host lost access to the server,
    /// whichever way, once the host writes or anyone in the call reads it; if
    /// the call is not told; or if a `watching` flag stays.
    #[test]
    fn a_party_ends_when_its_host_loses_access() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            Box::pin(a_party_ends_when_its_host_loses_access_case()).await
        })
    }

    async fn a_party_ends_when_its_host_loses_access_case() {
        let mut call = call().await;
        let topic = format!("{}!", call.viewer.user.id);

        for loss in [
            "share removed",
            "blocked",
            "switched off",
            "unlinked",
            "owner suspended",
        ]
        .iter()
        {
            for by_reading in [false, true].iter() {
                let db = call.db();
                let me = &call.host.user.id;
                let server = shared_with(db, &call.host).await;
                let session = call.place(&call.host, film_media(&server.id)).await;
                update_voice_state(
                    &call.voice,
                    &call.viewer.user.id,
                    &v0::PartialUserVoiceState {
                        watching: Some(true),
                        ..Default::default()
                    },
                )
                .await
                .expect("a flag");
                answered(&call.heartbeat(&call.host).await);
                answered(&call.fetch(&call.viewer).await);

                match *loss {
                    "share removed" => {
                        assert!(db.end_tv_share(&server.id, me).await.expect("a removal"));
                    }
                    "blocked" => {
                        relate(db, &server.owner_id, me, RelationshipStatus::Blocked).await;
                    }
                    "switched off" => {
                        db.set_tv_server_state(
                            &server.id,
                            &[TvServerState::Active],
                            TvServerState::Suspended,
                        )
                        .await
                        .expect("an answer")
                        .expect("a server");
                    }
                    "unlinked" => {
                        assert!(tv_unlink_server(db, &server.id).await.expect("unlinked"));
                    }
                    "owner suspended" => account(db, &server.owner_id, true, None).await,
                    other => panic!("{}", other),
                }

                let answer = if *by_reading {
                    call.fetch(&call.viewer).await
                } else {
                    call.heartbeat(&call.host).await
                };
                assert_eq!(answer.0, Status::NotFound, "{}: {}", loss, answer.1);
                assert!(call.session().await.is_none(), "{}", loss);
                let flag = get_voice_state(&call.voice, &call.viewer.user.id)
                    .await
                    .expect("a read")
                    .expect("a voice state");
                assert!(!flag.watching, "{}", loss);
                call.harness
                    .wait_for_event(&topic, |event| {
                        matches!(event, EventV1::WatchSessionEnd { id, .. } if *id == session.id)
                    })
                    .await;
            }
        }

        // The host's own account is suspended, or gone altogether
        let server = shared_with(call.db(), &call.host).await;
        call.place(&call.host, film_media(&server.id)).await;
        answered(&call.fetch(&call.viewer).await);
        account(call.db(), &call.host.user.id, true, None).await;
        let answer = call.fetch(&call.viewer).await;
        assert_refused(&answer, Status::NotFound, "NotFound");
        assert!(call.session().await.is_none());

        let nobody = Person {
            user: User {
                id: id(),
                ..Default::default()
            },
            token: String::new(),
        };
        call.place(&nobody, film_media(&server.id)).await;
        let answer = call.fetch(&call.viewer).await;
        assert_refused(&answer, Status::NotFound, "NotFound");
        assert!(call.session().await.is_none());

        call.hang_up().await;
    }

    /// Fails if: a party that changed after it was read is answered as over,
    /// although it goes on; if its old host may still control it; or if one
    /// that may not go on after the change either is let through.
    ///
    /// Each case hands a party that was read before the change to the check.
    #[test]
    fn a_change_during_the_check_is_looked_at() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            Box::pin(a_change_during_the_check_is_looked_at_case()).await
        })
    }

    async fn a_change_during_the_check_is_looked_at_case() {
        let call = call().await;
        let db = call.db();
        let none = PermissionValue::from(0_u64);
        let lost = shared_with(db, &call.host).await;
        share(db, &lost.id, &call.viewer.user.id, TvShareState::Accepted).await;

        // Handed to someone with access
        let read = call.place(&call.host, film_media(&lost.id)).await;
        answered(&call.hand_over(&call.host, &call.viewer).await);
        assert!(db
            .end_tv_share(&lost.id, &call.host.user.id)
            .await
            .expect("a removal"));
        let running = still_running(db, &call.voice, read.clone())
            .await
            .expect("the party goes on");
        assert_eq!(running.host_id, call.viewer.user.id);
        assert_eq!(call.session().await, Some(running));

        let old_host =
            still_controlled(db, &call.voice, &call.host.user, &none, read.clone()).await;
        assert!(
            matches!(&old_host, Err(error) if matches!(error.error_type, ErrorType::NotWatchHost)),
            "{:?}",
            old_host
        );
        still_controlled(db, &call.voice, &call.viewer.user, &none, read)
            .await
            .expect("the new host has control");

        // Changed to another item
        let read = call.place(&call.host, film_media(&lost.id)).await;
        answered(&call.swap(&call.host, clip()).await);
        let running = still_running(db, &call.voice, read)
            .await
            .expect("the party goes on");
        assert_eq!(serde_json::to_value(running.media).expect("json"), clip());

        // Replaced by one that may not go on either
        let read = call.place(&call.host, film_media(&lost.id)).await;
        call.place(&call.host, film_media(&lost.id)).await;
        let over = still_running(db, &call.voice, read).await;
        assert!(
            matches!(&over, Err(error) if matches!(error.error_type, ErrorType::NotFound)),
            "{:?}",
            over
        );
        assert!(call.session().await.is_none());

        call.hang_up().await;
    }

    /// Fails if: a viewer who loses access, or never had any, ends the party
    /// of the others.
    #[test]
    fn a_viewer_without_access_ends_nothing() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            Box::pin(a_viewer_without_access_ends_nothing_case()).await
        })
    }

    async fn a_viewer_without_access_ends_nothing_case() {
        let call = call().await;
        let db = call.db();
        let server = shared_with(db, &call.host).await;
        share(db, &server.id, &call.viewer.user.id, TvShareState::Removed).await;
        answered(&call.start(&call.host, film(&server.id)).await);

        for person in [&call.viewer, &call.manager] {
            answered(&call.fetch(person).await);
        }
        // A manager without access may still pause
        answered(&call.heartbeat(&call.manager).await);
        answered(&call.heartbeat(&call.host).await);

        call.hang_up().await;
    }

    /// Fails if: with Sloga TV off anyone can start such a party, change to
    /// one or take one over, a running one goes on, or its host cannot change
    /// to something else.
    #[test]
    fn with_the_switch_off_no_tv_party_runs() {
        rt().block_on(async {
            // Off is all that keeps people out here
            revolt_config::overwrite_config(|settings| {
                settings.features.tv.enabled = false;
                settings.features.tv.allowed_users = vec!["*".to_string()];
                settings.features.tv.code_key = "ab".repeat(32);
            })
            .await;
            Box::pin(with_the_switch_off_no_tv_party_runs_case()).await
        })
    }

    async fn with_the_switch_off_no_tv_party_runs_case() {
        let call = call().await;
        assert!(!revolt_config::config().await.features.tv.active());
        let server = shared_with(call.db(), &call.host).await;
        share(
            call.db(),
            &server.id,
            &call.viewer.user.id,
            TvShareState::Accepted,
        )
        .await;

        let refused = call.start(&call.host, film(&server.id)).await;
        assert_refused(&refused, Status::BadRequest, "FeatureDisabled");
        assert!(call.session().await.is_none());

        // Left over from before the switch went off
        call.place(&call.host, film_media(&server.id)).await;
        for refused in [
            call.swap(&call.host, film(&server.id)).await,
            call.hand_over(&call.host, &call.viewer).await,
        ]
        .iter()
        {
            assert_refused(refused, Status::BadRequest, "FeatureDisabled");
        }
        let session = answered(&call.swap(&call.host, clip()).await);
        assert_eq!(serde_json::to_value(session.media).expect("json"), clip());

        for by_reading in [false, true].iter() {
            call.place(&call.host, film_media(&server.id)).await;
            let answer = if *by_reading {
                call.fetch(&call.viewer).await
            } else {
                call.heartbeat(&call.host).await
            };
            assert_refused(&answer, Status::NotFound, "NotFound");
            assert!(call.session().await.is_none());
        }

        call.hang_up().await;
    }

    /// Fails if: someone who is not on the list of allowed people can start a
    /// party or take one over, or the server of such a person can be used.
    #[test]
    fn a_tv_party_is_for_allowed_people() {
        rt().block_on(Box::pin(a_tv_party_is_for_allowed_people_case()))
    }

    async fn a_tv_party_is_for_allowed_people_case() {
        let (allowed_owner, host, viewer) = (id(), id(), id());
        let allowed = vec![allowed_owner.clone(), host.clone()];
        tv_on(|settings| settings.features.tv.allowed_users = allowed).await;

        let harness = TestHarness::new().await;
        let (_, manager_session, manager) = harness.new_user().await;
        let mut members = vec![];
        for id in [host, viewer].iter() {
            let user = person_with(&harness.db, id.clone(), |_| {}).await;
            let (_, session) = harness.account_from_user(id.clone()).await;
            members.push(Person {
                user,
                token: session.token,
            });
        }
        let viewer = members.pop().expect("a viewer");
        let host = members.pop().expect("a host");
        let manager = Person {
            user: manager,
            token: manager_session.token,
        };
        let call = call_of(harness, manager, host, viewer).await;
        let db = call.db();

        // The server of an owner who is not on the list
        let closed = shared_with(db, &call.host).await;
        assert_no_access(&call.start(&call.host, film(&closed.id)).await);

        let owner = person_with(db, allowed_owner, |_| {}).await;
        let server = stored_server(db, &owner.id, |_| {}).await;
        for person in [&call.host, &call.viewer] {
            share(db, &server.id, &person.user.id, TvShareState::Accepted).await;
        }
        let refused = call.start(&call.viewer, film(&server.id)).await;
        assert_refused(&refused, Status::BadRequest, "FeatureDisabled");
        answered(&call.start(&call.host, film(&server.id)).await);
        assert_no_access(&call.hand_over(&call.host, &call.viewer).await);

        call.hang_up().await;
    }

    /// Fails if: an item with a field out of bounds gets as far as the access
    /// check, one just inside them does not, or the refusal says more than
    /// the names of the fields.
    #[test]
    fn a_bad_item_is_refused_by_field() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            Box::pin(a_bad_item_is_refused_by_field_case()).await
        })
    }

    async fn a_bad_item_is_refused_by_field_case() {
        let call = call().await;
        let item = |server_id: &str, item_id: &str, runtime_ms: u64| {
            json!({
                "provider": "sloga_tv",
                "server_id": server_id,
                "item_id": item_id,
                "runtime_ms": runtime_ms
            })
        };
        let long = "a".repeat(65);

        for (media, fields) in [
            (item("", "i1", 1), "server_id"),
            (item(&long, "i1", 1), "server_id"),
            (item("home.example", "i1", 1), "server_id"),
            (item("s1", "", 1), "item_id"),
            (item("s1", &long, 1), "item_id"),
            (item("s1", "../i1", 1), "item_id"),
            (item("s1", "i1", MAX_RUNTIME_MS + 1), "runtime_ms"),
            (
                item("s/1", "i/1", MAX_RUNTIME_MS + 1),
                "server_id, item_id, runtime_ms",
            ),
        ]
        .iter()
        {
            for answer in [
                call.start(&call.host, media.clone()).await,
                call.swap(&call.host, media.clone()).await,
            ]
            .iter()
            {
                assert_refused(answer, Status::BadRequest, "FailedValidation");
                let body: Value = serde_json::from_str(&answer.1).expect("json");
                assert_eq!(body["error"], *fields);
            }
        }

        let edge = item(&long[..64], &long[..64], MAX_RUNTIME_MS);
        assert_no_access(&call.start(&call.host, edge).await);

        call.hang_up().await;
    }

    /// Fails if: a server that cannot be read counts as one without access,
    /// so that the party ends or the caller is told so.
    #[test]
    fn a_failed_read_ends_no_party() {
        rt().block_on(async {
            tv_on(|_| {}).await;
            Box::pin(a_failed_read_ends_no_party_case()).await
        })
    }

    async fn a_failed_read_ends_no_party_case() {
        use revolt_database::mongodb::bson::{doc, Document};

        let call = call().await;
        let server = shared_with(call.db(), &call.host).await;
        answered(&call.start(&call.host, film(&server.id)).await);

        // Only a stored document can be damaged
        if let Database::MongoDb(mongo) = call.db() {
            mongo
                .col::<Document>("tv_servers")
                .update_one(
                    doc! { "_id": &server.id },
                    doc! { "$set": { "state": "damaged" } },
                )
                .await
                .expect("a damaged row");
            for answer in [
                call.heartbeat(&call.host).await,
                call.fetch(&call.viewer).await,
                call.swap(&call.host, film(&server.id)).await,
            ]
            .iter()
            {
                assert_eq!(answer.0, Status::InternalServerError, "{}", answer.1);
            }
        }
        assert!(call.session().await.is_some());

        call.hang_up().await;
    }
}
