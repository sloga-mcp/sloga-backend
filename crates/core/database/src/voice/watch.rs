//! Watch-together session state (watch-together plan §1).
//!
//! ONE session per voice channel, in Redis next to the voice state: the
//! host's control state (item, playing, position, rate) that every viewer's
//! client converges on. Sloga stores ONLY this control state — never media;
//! each viewer fetches the video from the provider (YouTube embed, their
//! own Jellyfin) on their own machine. Of a Sloga TV item it stores ids and
//! a length, neither the title nor an address.
//!
//! Write discipline (plan §1, rev 3):
//! - `seq` comes from `INCR watch_seq:{channel}` so concurrent writers (host
//!   heartbeat + a moderator's pause) never mint the same number; receivers
//!   drop anything ≤ the last `seq` they applied for the same session `id`.
//! - Every host write carries the FULL host-owned state, so an interleaved
//!   heartbeat cannot roll a control change back for longer than one write.
//!   No WATCH: this is enough.
//! - A write never brings back a session that has ended (`SET XX`), and a
//!   session that is ended because of what it holds goes only while it still
//!   holds exactly that (`END_SESSION`).
//! - Creation is `SET NX EX` (the remote-control offer rule: one atomic
//!   command, never SETNX-then-EXPIRE).
//!
//! Expiry: passive TTL, refreshed by every write. It is GARBAGE COLLECTION
//! behind the lifecycle teardown (`delete_voice_state` ends the session when
//! the host's voice state goes), not enforcement — an expiring key fires no
//! event, so the client also treats "no update for > 60 s while playing" as
//! host-unreachable and re-GETs.

use std::sync::LazyLock;

use redis_kiss::{redis::Script, AsyncCommands};
use revolt_models::v0::{
    PartialUserVoiceState, WatchMedia, WatchSession, WATCH_RATE_NORMAL_PERMILLE,
};
use revolt_result::{Result, ToRevoltError};

use crate::events::client::EventV1;

use super::{get_connection, get_voice_channel_members, UserVoiceChannel};

/// Session lifetime without a write. The host heartbeats every 5 s, so this
/// is ~180 missed heartbeats — a wedged client, not a slow one.
pub const WATCH_SESSION_TTL_SECS: usize = 15 * 60;

/// Remove a session (`KEYS[1]`) and its counter (`KEYS[2]`), but only while the
/// stored text is still `ARGV[1]`. Answers 1 if it did.
static END_SESSION: LazyLock<Script> = LazyLock::new(|| {
    Script::new(
        r"
        if redis.call('GET', KEYS[1]) == ARGV[1] then
            redis.call('DEL', KEYS[1], KEYS[2])
            return 1
        end
        return 0
        ",
    )
});

fn session_key(channel_id: &str) -> String {
    format!("watch_session:{channel_id}")
}

fn seq_key(channel_id: &str) -> String {
    format!("watch_seq:{channel_id}")
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn next_seq(conn: &mut redis_kiss::Conn, channel_id: &str) -> Result<u64> {
    let seq: u64 = conn.incr(seq_key(channel_id), 1u64).await.to_internal_error()?;
    // Keep the counter's lifetime tied to the session's: a counter that
    // outlives the session by the same TTL is harmless (monotonic across a
    // restart is a feature), an immortal one is litter.
    let _: () = conn
        .expire(seq_key(channel_id), WATCH_SESSION_TTL_SECS)
        .await
        .to_internal_error()?;
    Ok(seq)
}

/// Create the channel's session with `host_id` as host, paused at 0.
/// Returns `None` when a session already exists (`SET NX` lost).
pub async fn create_watch_session(
    channel_id: &str,
    host_id: &str,
    mut media: WatchMedia,
) -> Result<Option<WatchSession>> {
    use redis_kiss::redis::{ExistenceCheck, SetExpiry, SetOptions};

    let mut conn = get_connection().await?;
    let now = now_ms();
    let seq = next_seq(&mut conn, channel_id).await?;
    media.remove_tv_title();
    let session = WatchSession {
        id: ulid::Ulid::new().to_string(),
        channel_id: channel_id.to_string(),
        host_id: host_id.to_string(),
        media,
        playing: false,
        position_ms: 0,
        position_at: now,
        rate_permille: WATCH_RATE_NORMAL_PERMILLE,
        seq,
        started_at: now,
    };
    let serialized = serde_json::to_string(&session).to_internal_error()?;
    let stored: Option<String> = conn
        .set_options(
            session_key(channel_id),
            serialized,
            SetOptions::default()
                .conditional_set(ExistenceCheck::NX)
                .with_expiration(SetExpiry::EX(WATCH_SESSION_TTL_SECS)),
        )
        .await
        .to_internal_error()?;
    Ok(stored.map(|_| session))
}

pub async fn fetch_watch_session(channel_id: &str) -> Result<Option<WatchSession>> {
    let mut conn = get_connection().await?;
    let raw: Option<String> = conn.get(session_key(channel_id)).await.to_internal_error()?;
    let Some(raw) = raw else { return Ok(None) };
    match serde_json::from_str::<WatchSession>(&raw) {
        Ok(session) => Ok(Some(session)),
        Err(error) => {
            // A key this binary cannot read (a shape change across a deploy)
            // must not wedge the channel until the TTL: `create` would 409
            // on it and `end` could never find a host to authorize. Drop it.
            log::warn!("watch: dropping undeserializable session for {channel_id}: {error}");
            let _: () = conn
                .del(&[session_key(channel_id), seq_key(channel_id)])
                .await
                .to_internal_error()?;
            Ok(None)
        }
    }
}

/// Apply a host-owned state change: `apply` mutates the stored session, then
/// the server stamps `position_at` and a fresh `seq`, rewrites the key and
/// refreshes the TTL. Returns `None` if there is no session, also when it ended
/// while this ran.
pub async fn update_watch_session(
    channel_id: &str,
    apply: impl FnOnce(&mut WatchSession),
) -> Result<Option<WatchSession>> {
    let mut conn = get_connection().await?;
    let raw: Option<String> = conn.get(session_key(channel_id)).await.to_internal_error()?;
    let Some(mut session) = raw.and_then(|raw| serde_json::from_str::<WatchSession>(&raw).ok())
    else {
        return Ok(None);
    };
    apply(&mut session);
    write_back(&mut conn, channel_id, session).await
}

/// The second half of `update_watch_session`: stamp a session that was read
/// and store it in place of the one that is there. `None`, and nothing
/// stored, if there is none any more.
async fn write_back(
    conn: &mut redis_kiss::Conn,
    channel_id: &str,
    mut session: WatchSession,
) -> Result<Option<WatchSession>> {
    use redis_kiss::redis::{ExistenceCheck, SetExpiry, SetOptions};

    session.media.remove_tv_title();
    session.position_at = now_ms();
    session.seq = next_seq(conn, channel_id).await?;
    let serialized = serde_json::to_string(&session).to_internal_error()?;
    let stored: Option<String> = conn
        .set_options(
            session_key(channel_id),
            serialized,
            SetOptions::default()
                .conditional_set(ExistenceCheck::XX)
                .with_expiration(SetExpiry::EX(WATCH_SESSION_TTL_SECS)),
        )
        .await
        .to_internal_error()?;
    Ok(stored.map(|_| session))
}

/// Remove the session (and its counter). Returns what was removed.
pub async fn delete_watch_session(channel_id: &str) -> Result<Option<WatchSession>> {
    let mut conn = get_connection().await?;
    let raw: Option<String> = conn.get(session_key(channel_id)).await.to_internal_error()?;
    let _: () = conn
        .del(&[session_key(channel_id), seq_key(channel_id)])
        .await
        .to_internal_error()?;
    Ok(raw.and_then(|raw| serde_json::from_str(&raw).ok()))
}

/// End the session `seen` for the whole call: remove it, tell the members and
/// clear their `watching` flags. Does nothing and answers false if the channel
/// has another session by now, or the same one with another host or item, or if
/// it was written to in the meantime.
pub async fn end_watch_session_if_unchanged(
    channel: &UserVoiceChannel,
    seen: &WatchSession,
) -> Result<bool> {
    let raw: Option<String> = get_connection()
        .await?
        .get(session_key(&channel.id))
        .await
        .to_internal_error()?;
    let Some(raw) = raw else { return Ok(false) };
    let unchanged = serde_json::from_str::<WatchSession>(&raw).is_ok_and(|stored| {
        stored.id == seen.id && stored.host_id == seen.host_id && stored.media == seen.media
    });
    Ok(unchanged && end_if_stored(channel, &seen.id, &raw).await?)
}

/// The second half of `end_watch_session_if_unchanged`: end the session `id`
/// if what is stored is still `raw`, byte for byte.
async fn end_if_stored(channel: &UserVoiceChannel, id: &str, raw: &str) -> Result<bool> {
    let removed: i64 = {
        let mut conn = get_connection().await?.into_inner();
        END_SESSION
            .key(session_key(&channel.id))
            .key(seq_key(&channel.id))
            .arg(raw)
            .invoke_async(&mut conn)
            .await
            .to_internal_error()?
    };
    let ended = removed == 1;
    if ended {
        fan_watch_end(channel, id).await;
        clear_watching_flags(channel).await;
    }
    Ok(ended)
}

/// Fan the complete session to the call's members over private topics
/// (the `CallAnnotationConsent` shape — never the channel topic, whose
/// boundary is ViewChannel, not call membership). Sender included: the
/// host's other sessions need it too.
pub async fn fan_watch_update(channel: &UserVoiceChannel, session: &WatchSession) {
    if let Ok(Some(members)) = get_voice_channel_members(channel).await {
        for member_id in members {
            EventV1::WatchSessionUpdate {
                channel_id: channel.id.clone(),
                session: session.clone(),
            }
            .private(member_id)
            .await;
        }
    }
}

pub async fn fan_watch_end(channel: &UserVoiceChannel, session_id: &str) {
    if let Ok(Some(members)) = get_voice_channel_members(channel).await {
        for member_id in members {
            EventV1::WatchSessionEnd {
                channel_id: channel.id.clone(),
                id: session_id.to_string(),
            }
            .private(member_id)
            .await;
        }
    }
}

/// The session is over → nobody in the channel is "watching" any more.
/// Clears every member's `watching:` roster key and fans the partial on the
/// CHANNEL topic (the flag's visibility class — see the `watching` route),
/// so a viewer whose client wedged mid-party cannot advertise a phantom one
/// for the rest of their call (§7.3 rev-2 review). Best-effort, like the
/// teardown it rides on. Public: the delta DELETE route ends sessions
/// without passing through the leave-teardown helpers and must clear too.
pub async fn clear_watching_flags(channel: &UserVoiceChannel) {
    let Ok(Some(members)) = get_voice_channel_members(channel).await else {
        return;
    };
    let Ok(mut conn) = get_connection().await else {
        return;
    };
    let parent_id = channel.server_id.as_ref().unwrap_or(&channel.id);
    for member_id in members {
        let key = format!("watching:{member_id}:{parent_id}");
        // Only members whose flag was actually set fan an update — an
        // ordinary session end in a call where nobody claimed the flag
        // (older clients) costs nothing extra.
        let was: Option<bool> = conn.get(&key).await.ok().flatten();
        if was != Some(true) {
            continue;
        }
        if let Err(error) = conn.set::<_, _, ()>(&key, false).await {
            log::warn!("watch: failed clearing watching flag in {}: {error:?}", channel.id);
            continue;
        }
        EventV1::UserVoiceStateUpdate {
            id: member_id.clone(),
            channel_id: channel.id.clone(),
            data: PartialUserVoiceState {
                id: Some(member_id),
                watching: Some(false),
                ..Default::default()
            },
        }
        .p(channel.id.clone())
        .await;
    }
}

/// Lifecycle hook: the host's voice state is going away → the session ends.
/// Called from `delete_voice_state` BEFORE the member is removed from
/// `vc_members`, so the departing host's own sessions still get the end
/// event. Every leave path (ingress `participant_left`, forbidden-track
/// eject, delta kick/ban/server-delete/bot-delete, the reconciler) passes
/// through that one function — this is the chokepoint the plan names.
/// Best-effort: a Redis hiccup must not break the leave itself.
pub async fn end_watch_session_if_host(channel: &UserVoiceChannel, user_id: &str) {
    match fetch_watch_session(&channel.id).await {
        Ok(Some(session)) if session.host_id == user_id => {
            if let Err(error) = delete_watch_session(&channel.id).await {
                log::warn!("watch: failed to end session on host leave in {}: {error:?}", channel.id);
            }
            fan_watch_end(channel, &session.id).await;
            clear_watching_flags(channel).await;
        }
        Ok(_) => {}
        Err(error) => log::warn!("watch: session probe failed for {}: {error:?}", channel.id),
    }
}

/// Lifecycle hook: the whole call is being torn down.
pub async fn end_watch_session_for_channel(channel: &UserVoiceChannel) {
    match delete_watch_session(&channel.id).await {
        Ok(Some(session)) => {
            fan_watch_end(channel, &session.id).await;
            // The per-member flag keys are deleted with the voice states by
            // the caller; clearing here additionally fans the partials for
            // any client that outlives the teardown race.
            clear_watching_flags(channel).await;
        }
        Ok(None) => {}
        Err(error) => log::warn!("watch: failed to end session for {}: {error:?}", channel.id),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use revolt_models::v0::WatchMedia;

    /// One runtime shared by every Redis-backed test in this module — same
    /// rationale as the voice/mod.rs tests: `redis_kiss` pools connections
    /// in a GLOBAL mobc pool, and a connection created on one
    /// per-test runtime dies with it, poisoning the next test's draw.
    fn rt() -> &'static tokio::runtime::Runtime {
        static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
        RT.get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap()
        })
    }

    fn media() -> WatchMedia {
        WatchMedia::YouTube {
            video_id: "YE7VzlLtp-4".to_string(),
            title: None,
        }
    }

    /// TTL discipline (plan §1): create arms the TTL, every write re-arms
    /// it, and a lapsed session is simply GONE — fetch reports None
    /// (passive GC, no event) and the channel is free for a fresh create
    /// rather than wedged on a stale key until an operator intervenes.
    #[test]
    fn watch_session_ttl_expiry() {
        rt().block_on(ttl_case())
    }

    async fn ttl_case() {
        // Unique id so parallel runs against the shared Redis don't collide.
        let channel_id = ulid::Ulid::new().to_string();
        let created = create_watch_session(&channel_id, "host", media())
            .await
            .expect("create")
            .expect("fresh channel must accept a session");

        let mut conn = get_connection().await.expect("redis");
        let ttl: i64 = conn.ttl(session_key(&channel_id)).await.expect("ttl");
        assert!(
            ttl > 0 && ttl <= WATCH_SESSION_TTL_SECS as i64,
            "create must arm the session TTL, got {ttl}"
        );
        let seq_ttl: i64 = conn.ttl(seq_key(&channel_id)).await.expect("seq ttl");
        assert!(
            seq_ttl > 0 && seq_ttl <= WATCH_SESSION_TTL_SECS as i64,
            "the seq counter must not be immortal, got {seq_ttl}"
        );

        // Every write re-arms: shrink the TTL, write, and it is full again.
        let _: () = conn
            .expire(session_key(&channel_id), 5)
            .await
            .expect("shrink");
        let updated = update_watch_session(&channel_id, |s| s.playing = true)
            .await
            .expect("update")
            .expect("session still there");
        assert!(updated.seq > created.seq);
        let ttl: i64 = conn.ttl(session_key(&channel_id)).await.expect("ttl");
        assert!(ttl > 5, "a write must refresh the TTL, got {ttl}");

        // Lapse both keys: the session is gone with no event (passive GC) …
        let _: () = conn
            .pexpire(session_key(&channel_id), 1)
            .await
            .expect("lapse session");
        let _: () = conn
            .pexpire(seq_key(&channel_id), 1)
            .await
            .expect("lapse seq");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            fetch_watch_session(&channel_id)
                .await
                .expect("fetch")
                .is_none(),
            "an expired session must read as absent"
        );

        // … and the channel is NOT wedged: SET NX succeeds again.
        let recreated = create_watch_session(&channel_id, "host", media())
            .await
            .expect("re-create")
            .expect("expiry must free the channel for a fresh session");
        assert_ne!(recreated.id, created.id);

        delete_watch_session(&channel_id).await.expect("cleanup");
    }

    fn channel() -> UserVoiceChannel {
        UserVoiceChannel {
            id: ulid::Ulid::new().to_string(),
            server_id: None,
        }
    }

    fn film(server_id: &str) -> WatchMedia {
        WatchMedia::SlogaTv {
            server_id: server_id.to_string(),
            item_id: "i1".to_string(),
            runtime_ms: 1,
            item_name: "A Film".to_string(),
        }
    }

    async fn raw(channel: &UserVoiceChannel) -> Option<String> {
        let mut conn = get_connection().await.expect("redis");
        conn.get(session_key(&channel.id)).await.expect("a read")
    }

    /// Fails if: the title of a Sloga TV item reaches Redis, whether the
    /// session starts with it or changes to it, or the title of any other
    /// item is lost.
    #[test]
    fn a_tv_title_is_never_stored() {
        rt().block_on(async {
            let channel = channel();
            create_watch_session(&channel.id, "host", film("s1"))
                .await
                .expect("an answer")
                .expect("a session");
            let created = raw(&channel).await.expect("stored");
            update_watch_session(&channel.id, |session| session.media = film("s2"))
                .await
                .expect("an answer")
                .expect("a session");
            let updated = raw(&channel).await.expect("stored");
            for (stored, server_id) in [(created, "s1"), (updated, "s2")] {
                assert!(stored.contains(&format!(
                    concat!(
                        r#""media":{{"provider":"sloga_tv","server_id":"{}","item_id":"i1","#,
                        r#""runtime_ms":1,"item_name":"Update Sloga to watch this"}}"#
                    ),
                    server_id
                )));
                assert!(!stored.contains("A Film"));
            }

            update_watch_session(&channel.id, |session| {
                session.media = WatchMedia::YouTube {
                    video_id: "YE7VzlLtp-4".to_string(),
                    title: Some("A Clip".to_string()),
                }
            })
            .await
            .expect("an answer")
            .expect("a session");
            assert!(raw(&channel).await.expect("stored").contains("A Clip"));

            delete_watch_session(&channel.id).await.expect("cleanup");
        })
    }

    /// Fails if: a session is ended although its host or its item changed
    /// after it was read, or an unchanged one is not.
    #[test]
    fn only_an_unchanged_session_is_ended() {
        rt().block_on(async {
            let channel = channel();
            let seen = create_watch_session(&channel.id, "host", film("s1"))
                .await
                .expect("an answer")
                .expect("a session");
            let changes: [fn(&mut WatchSession); 3] = [
                |session| session.host_id = "other".to_string(),
                |session| session.media = film("s2"),
                |session| session.id = "another".to_string(),
            ];
            for change in changes {
                update_watch_session(&channel.id, change)
                    .await
                    .expect("an answer")
                    .expect("a session");
                assert!(!end_watch_session_if_unchanged(&channel, &seen)
                    .await
                    .expect("an answer"));
                assert!(raw(&channel).await.is_some());

                let back = seen.clone();
                update_watch_session(&channel.id, |session| *session = back)
                    .await
                    .expect("an answer")
                    .expect("a session");
            }

            // A heartbeat in between is no change
            update_watch_session(&channel.id, |session| session.playing = true)
                .await
                .expect("an answer")
                .expect("a session");
            assert!(end_watch_session_if_unchanged(&channel, &seen)
                .await
                .expect("an answer"));
            assert!(raw(&channel).await.is_none());
            assert!(!end_watch_session_if_unchanged(&channel, &seen)
                .await
                .expect("an answer"));
        })
    }

    /// Fails if: a change of item that lands between the read and the end of a
    /// session is lost, or the call is told that the session ended although it
    /// goes on.
    #[test]
    fn a_swap_before_the_end_keeps_the_session() {
        use futures::StreamExt;

        rt().block_on(async {
            let channel = channel();
            let member = ulid::Ulid::new().to_string();
            crate::voice::create_voice_state(
                &channel,
                &member,
                iso8601_timestamp::Timestamp::now_utc(),
            )
            .await
            .expect("a voice state");
            let mut pubsub = redis_kiss::open_pubsub_connection()
                .await
                .expect("pubsub connection");
            pubsub
                .subscribe(format!("{member}!"))
                .await
                .expect("subscribe");

            let seen = create_watch_session(&channel.id, &member, film("s1"))
                .await
                .expect("an answer")
                .expect("a session");
            let read = raw(&channel).await.expect("stored");
            let swapped = update_watch_session(&channel.id, |session| session.media = media())
                .await
                .expect("an answer")
                .expect("a session");

            assert!(!end_if_stored(&channel, &seen.id, &read)
                .await
                .expect("an answer"));
            assert_eq!(
                fetch_watch_session(&channel.id).await.expect("a read"),
                Some(swapped.clone())
            );

            // Everything the member was sent before this one
            fan_watch_end(&channel, "marker").await;
            assert!(end_watch_session_if_unchanged(&channel, &swapped)
                .await
                .expect("an answer"));
            assert!(raw(&channel).await.is_none());

            let mut stream = pubsub.on_message();
            let mut ends = vec![];
            while ends.len() < 2 {
                let message =
                    tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
                        .await
                        .expect("two end events within 5 s")
                        .expect("the subscription ended");
                if let Ok(EventV1::WatchSessionEnd { id, .. }) =
                    redis_kiss::decode_payload::<EventV1>(&message)
                {
                    ends.push(id);
                }
            }
            assert_eq!(ends, ["marker".to_string(), swapped.id]);

            crate::voice::delete_channel_voice_state(&channel, &[member])
                .await
                .expect("cleanup");
        })
    }

    /// Fails if: a write that read its session before the session ended
    /// stores it again.
    #[test]
    fn a_late_write_does_not_bring_a_session_back() {
        rt().block_on(async {
            let channel = channel();
            let seen = create_watch_session(&channel.id, "host", media())
                .await
                .expect("an answer")
                .expect("a session");
            assert!(end_watch_session_if_unchanged(&channel, &seen)
                .await
                .expect("an answer"));

            let mut conn = get_connection().await.expect("redis");
            assert!(write_back(&mut conn, &channel.id, seen)
                .await
                .expect("an answer")
                .is_none());
            assert!(raw(&channel).await.is_none());
        })
    }

    /// Fails if: a session with a provider this build does not know wedges
    /// its channel. Reading it removes it, also when somebody other than the
    /// host leaves the call; writing to it reports that there is none.
    #[test]
    fn a_session_of_an_unknown_provider_is_dropped() {
        rt().block_on(async {
            let channel = channel();
            for by_leaving in [false, true] {
                create_watch_session(&channel.id, "host", film("s1"))
                    .await
                    .expect("an answer")
                    .expect("the channel is free");
                let unknown = raw(&channel)
                    .await
                    .expect("stored")
                    .replace("sloga_tv", "later");
                let mut conn = get_connection().await.expect("redis");
                let _: () = conn
                    .set_ex(session_key(&channel.id), unknown, WATCH_SESSION_TTL_SECS)
                    .await
                    .expect("a write");

                assert!(update_watch_session(&channel.id, |_| {})
                    .await
                    .expect("an answer")
                    .is_none());
                assert!(raw(&channel).await.is_some());

                if by_leaving {
                    end_watch_session_if_host(&channel, "somebody else").await;
                } else {
                    assert!(fetch_watch_session(&channel.id)
                        .await
                        .expect("an answer")
                        .is_none());
                }
                assert!(raw(&channel).await.is_none());
            }
        })
    }
}
