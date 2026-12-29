use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use async_tungstenite::{
    tungstenite::{protocol::WebSocketConfig, Error as WsError, Message},
    WebSocketStream,
};
use fred::{
    error::RedisErrorKind,
    interfaces::{ClientLike, EventInterface, PubsubInterface},
    types::{ReconnectPolicy, RedisConfig},
};
use futures::{
    channel::oneshot,
    io::{AsyncRead, AsyncWrite},
    join, pin_mut, select, select_biased,
    stream::{SplitSink, SplitStream},
    FutureExt, Sink, SinkExt, StreamExt, TryStreamExt,
};
use redis_kiss::{get_connection, AsyncCommands, PayloadType, REDIS_PAYLOAD_TYPE, REDIS_URI};
use revolt_config::report_internal_error;
use revolt_database::{
    events::{client::EventV1, server::ClientMessage},
    iso8601_timestamp::Timestamp,
    voice::remote_control::remote_control_active_snapshot,
    Database, Member, User, UserHint,
};
use revolt_presence::{create_session, delete_session};

use tokio::{
    net::TcpStream,
    sync::{Mutex, RwLock},
    task::spawn,
};
use tokio_util::compat::{TokioAsyncReadCompatExt, Compat};
use revolt_result::{create_error, Error, ErrorType};
use sentry::Level;

use crate::config::{ProtocolConfiguration, WebsocketHandshakeCallback};
use crate::e2ee_claim_lock::{
    claim_lock_ttl, ClaimLockStore, ConnectionClaim, RedisClaimLock, REASON_HELD_ELSEWHERE,
    REASON_REMOVED,
};
use crate::events::state::{State, SubscriptionStateChange};
use revolt_models::v0;

/// Upper bound on envelopes pushed in one drain; comfortably above the
/// per-device queue-depth cap enforced at submission
const E2EE_DRAIN_LIMIT: i64 = 1024;

/// Maximum envelope ids per acknowledgement frame
const E2EE_MAX_ACK_BATCH: usize = 128;

/// Random 256-bit device-claim nonce, unpadded standard base64
fn e2ee_generate_nonce() -> String {
    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
    use rand::RngCore;

    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    STANDARD_NO_PAD.encode(bytes)
}

/// The session `device_id`'s row is bound to, if the row exists: the
/// fallback for [`ConnectionClaim::may_act`] when the claim lock is absent
/// or unreadable
async fn e2ee_bound_session(db: &Database, user_id: &str, device_id: &str) -> Option<String> {
    db.fetch_e2ee_identity(user_id, device_id)
        .await
        .ok()
        .map(|identity| identity.last_session_id)
}

/// What the worker sends after an `E2EEProveDevice` frame
#[derive(Debug, PartialEq, Eq)]
struct ClaimOutcome {
    /// `accepted` of the `E2EEClaimResult`
    accepted: bool,
    /// `reason` of the `E2EEClaimResult`
    reason: Option<&'static str>,
    /// Whether the device's queue is drained after the result
    drain: bool,
}

/// Decide an `E2EEProveDevice` claim for `device_id` against the
/// connection's pending `challenge` (already taken: single use), and apply
/// it: the lock, the device binding, the predecessor sweep and the
/// connection's `proven_device`.
///
/// - The signature is verified against the row before anything else; the
///   lock is consulted only after a valid proof, so a keyless token learns
///   nothing about where the device is live.
/// - A missing row of a removed device is refused as `removed` (plan D8);
///   every other unproven claim carries no reason and changes nothing.
/// - A valid proof ends this connection's rights on its previous device,
///   whatever the outcome. A claim held by another session is refused as
///   `held_elsewhere` with no rebind, no sweep and no drain.
#[allow(clippy::too_many_arguments)]
async fn decide_claim<S: ClaimLockStore>(
    db: &Database,
    lock: &mut ConnectionClaim<S>,
    proven_device: &mut Option<String>,
    user_id: &str,
    session_id: &str,
    challenge: Option<(String, String)>,
    device_id: &str,
    signature: &str,
    now: Instant,
) -> ClaimOutcome {
    // The row the proof verified against, read before any rebind
    let mut reason = None;
    let verified = match challenge {
        Some((challenged_device, nonce)) if challenged_device == device_id => {
            match db.fetch_e2ee_identity(user_id, device_id).await {
                Ok(identity) => identity
                    .verify_claim(&nonce, session_id, signature)
                    .then_some(identity),
                Err(err) => {
                    if matches!(err.error_type, ErrorType::NotFound)
                        && db
                            .is_e2ee_device_removed(user_id, device_id)
                            .await
                            .unwrap_or(false)
                    {
                        reason = Some(REASON_REMOVED);
                    }
                    None
                }
            }
        }
        _ => None,
    };

    let mut accepted = false;
    if let Some(identity) = &verified {
        *proven_device = None;
        if lock.acquire(device_id, now).await.is_accepted() {
            accepted = true;

            // Moving the binding off a session that still exists is how a
            // cloned install shows up
            let previous = &identity.last_session_id;
            if !previous.is_empty()
                && previous != session_id
                && db.fetch_session(previous).await.is_ok()
            {
                info!(
                    "E2EE claim moved the device binding: user={} device={} from_session={} to_session={}",
                    user_id, device_id, previous, session_id
                );
            }
        } else {
            reason = Some(REASON_HELD_ELSEWHERE);
        }
    }

    if accepted {
        *proven_device = Some(device_id.to_string());

        db.update_e2ee_identity_session(user_id, device_id, session_id, Timestamp::now_utc())
            .await
            .ok();

        // Same-session predecessor sweep (device-lifecycle fixes §2): an
        // accepted claim proves THIS install's store holds device_id; any
        // other row bound to this session is a dead predecessor. Recurring
        // self-heal for a crash between publish-insert and its sweep.
        revolt_database::E2EEIdentity::revoke_same_session_predecessors(
            db, user_id, session_id, device_id, None,
        )
        .await;
    }

    // The queue drain is gated like an acknowledgement (multi-device D4),
    // which right after an accepted claim holds
    let drain = accepted
        && lock
            .may_act(device_id, e2ee_bound_session(db, user_id, device_id))
            .await;

    ClaimOutcome {
        accepted,
        reason,
        drain,
    }
}

/// Apply an `E2EEAck` of `ids` (at most [`E2EE_MAX_ACK_BATCH`] are taken)
/// to the connection's proven device. Acknowledgement rights require a
/// proven device claim, and only while this SESSION still holds the
/// device's live claim or, with no readable lock, is still its bound
/// session (multi-device D4, audit m4): a proof made before another session
/// took the device over grants nothing. Acks are scoped to that device and
/// idempotent. Whether the ack was honoured.
async fn e2ee_ack<S: ClaimLockStore>(
    db: &Database,
    lock: &ConnectionClaim<S>,
    user_id: &str,
    session_id: &str,
    proven_device: Option<&str>,
    ids: &[String],
) -> bool {
    let Some(device_id) = proven_device else {
        return false;
    };

    if !lock
        .may_act(device_id, e2ee_bound_session(db, user_id, device_id))
        .await
    {
        debug!(
            "Ignored an E2EE acknowledgement: user={user_id} device={device_id} session={session_id} no longer holds the device"
        );
        return false;
    }

    for id in ids.iter().take(E2EE_MAX_ACK_BATCH) {
        db.delete_e2ee_envelope(id, user_id, device_id).await.ok();
    }

    true
}

type WsReader = SplitStream<WebSocketStream<Compat<TcpStream>>>;
type WsWriter = SplitSink<WebSocketStream<Compat<TcpStream>>, Message>;

/// Absolute bound on everything before authentication: the upgrade, the
/// configuration hand-off and waiting for a token. Kept above the 10 s
/// after which stoat.js gives up on a connect.
const PREAUTH_DEADLINE: Duration = Duration::from_secs(15);

/// Frames other than `Authenticate` tolerated while waiting for a token
const PREAUTH_MAX_OTHER_FRAMES: usize = 16;

/// Largest message, and largest single frame, accepted from a client.
/// The largest legitimate one is an `E2EEAck` of a few tens of KiB.
const MAX_INBOUND_SIZE: usize = 1 << 20;

/// Bound on the session lookup and the Ready database work, generous so a
/// large account's slow Ready is never cut into a reconnect loop
const BOOTSTRAP_DB_DEADLINE: Duration = Duration::from_secs(120);

/// Bound on a single send to a client that stopped reading
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Bound on sending the Ready payload, which can be large: a slow link must
/// not be cut into a reconnect loop
const READY_SEND_TIMEOUT: Duration = Duration::from_secs(120);

/// How often an authenticated socket is pinged
const PING_INTERVAL: Duration = Duration::from_secs(30);

/// Inbound silence after which an authenticated socket is dropped
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Room for typing requests queued from the worker to the listener; a full
/// queue makes the worker wait, so a typing flood slows its own reads
const LISTENER_SIGNAL_CAPACITY: usize = 64;

/// Keep-alive timing of an authenticated socket
#[derive(Clone, Copy, Debug)]
struct KeepAlive {
    ping_interval: Duration,
    idle_timeout: Duration,
    send_timeout: Duration,
}

const KEEP_ALIVE: KeepAlive = KeepAlive {
    ping_interval: PING_INTERVAL,
    idle_timeout: IDLE_TIMEOUT,
    send_timeout: SEND_TIMEOUT,
};

/// Socket limits for the whole connection; they cannot be changed after
/// the upgrade, so they already apply before authentication
fn websocket_config() -> WebSocketConfig {
    WebSocketConfig {
        max_message_size: Some(MAX_INBOUND_SIZE),
        max_frame_size: Some(MAX_INBOUND_SIZE),
        ..Default::default()
    }
}

/// Why a connection never got as far as a session token
#[derive(Debug)]
enum PreAuthError {
    /// The pre-auth deadline passed
    Timeout,
    /// The upgrade failed, or the socket failed while waiting for a token
    Socket(WsError),
    /// The upgrade finished without handing over a configuration
    NoConfiguration,
    /// The socket closed before a token arrived
    Closed,
    /// Too many frames other than `Authenticate`
    TooManyFrames,
}

/// Upgrade `stream` to a WebSocket, read the protocol configuration from
/// the request, and wait for a session token (from the query or an
/// `Authenticate` frame), all within one absolute `deadline`, so trickling
/// bytes or frames cannot extend it.
///
/// Only succeeds with a session token set on the configuration.
async fn preauth<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    deadline: Duration,
) -> Result<(WebSocketStream<S>, ProtocolConfiguration), PreAuthError> {
    let upgrade = async move {
        // The callback parses parameters such as
        // wss://example.com?format=json&version=1
        let (sender, receiver) = oneshot::channel();
        let mut ws = async_tungstenite::accept_hdr_async_with_config(
            stream,
            WebsocketHandshakeCallback::from(sender),
            Some(websocket_config()),
        )
        .await
        .map_err(PreAuthError::Socket)?;

        let mut config = receiver.await.map_err(|_| PreAuthError::NoConfiguration)?;

        let mut other_frames = 0;
        while config.get_session_token().is_none() {
            let message = match ws.try_next().await {
                Ok(Some(message)) => message,
                Ok(None) => return Err(PreAuthError::Closed),
                Err(err) => return Err(PreAuthError::Socket(err)),
            };

            if let Ok(ClientMessage::Authenticate { token }) = config.decode(&message) {
                config.set_session_token(token);
            } else {
                other_frames += 1;
                if other_frames > PREAUTH_MAX_OTHER_FRAMES {
                    return Err(PreAuthError::TooManyFrames);
                }
            }
        }

        Ok((ws, config))
    };

    tokio::time::timeout(deadline, upgrade)
        .await
        .unwrap_or(Err(PreAuthError::Timeout))
}

/// Outcome of one socket send under a time limit
#[derive(Debug)]
enum Sent {
    Done,
    Failed(WsError),
    TimedOut,
}

/// Send one frame, giving up after `limit` (a client that stopped reading)
async fn send_bounded<W>(write: &mut W, message: Message, limit: Duration) -> Sent
where
    W: Sink<Message, Error = WsError> + Unpin,
{
    match tokio::time::timeout(limit, write.send(message)).await {
        Ok(Ok(())) => Sent::Done,
        Ok(Err(err)) => Sent::Failed(err),
        Err(_) => Sent::TimedOut,
    }
}

/// A send before the presence session exists: a failure is reported as
/// before, a timeout is logged; either way the connection is dropped.
async fn bootstrap_send(
    write: &mut WsWriter,
    message: Message,
    limit: Duration,
    addr: SocketAddr,
    started: Instant,
) -> bool {
    match send_bounded(write, message, limit).await {
        Sent::Done => true,
        Sent::Failed(err) => {
            report_internal_error!(Err::<(), _>(err)).ok();
            false
        }
        Sent::TimedOut => {
            bootstrap_timed_out(addr, started, "a send");
            false
        }
    }
}

fn bootstrap_timed_out(addr: SocketAddr, started: Instant, step: &str) {
    warn!(
        "User {addr:?} timed out on {step} while connecting, {:?} after accept",
        started.elapsed()
    );
}

/// After the presence session exists, a send that timed out ends the
/// connection the normal way
fn slow_reader(addr: SocketAddr) {
    info!("User {addr:?} stopped reading, closing the connection");
}

/// When an authenticated socket last showed signs of life
#[derive(Clone, Copy, Debug)]
struct Liveness {
    last_inbound: Instant,
    idle_timeout: Duration,
}

impl Liveness {
    fn new(now: Instant, idle_timeout: Duration) -> Self {
        Liveness {
            last_inbound: now,
            idle_timeout,
        }
    }

    /// Any inbound frame counts, Pongs included
    fn record_inbound(&mut self, now: Instant) {
        self.last_inbound = self.last_inbound.max(now);
    }

    fn deadline(&self) -> Instant {
        self.last_inbound + self.idle_timeout
    }

    fn is_expired(&self, now: Instant) -> bool {
        now >= self.deadline()
    }
}

/// Requests from the worker to the listener task, which owns the state
#[derive(Debug)]
enum ListenerSignal {
    /// The active servers changed: re-run `apply_state`
    Topics,
    /// The client started (`begin`) or stopped typing in `channel`;
    /// published only if `typing_allowed`
    Typing { channel: String, begin: bool },
}

/// Whether this connection may publish a typing indicator to `id`: only a
/// channel (or thread) in the cache that the connection is also subscribed
/// to. `subscribed` alone also holds user, server, member and private
/// topics, and the cache alone can hold threads the user cannot see.
fn typing_allowed(state: &State, subscribed: &HashSet<String>, id: &str) -> bool {
    state.cache.channels.contains_key(id) && subscribed.contains(id)
}

/// The typing event the listener publishes to `channel` for this
/// connection's user, or `None` if `typing_allowed` refuses it
fn typing_event(
    state: &State,
    subscribed: &HashSet<String>,
    channel: &str,
    begin: bool,
) -> Option<EventV1> {
    if !typing_allowed(state, subscribed, channel) {
        return None;
    }

    let id = channel.to_string();
    let user = state.cache.user_id.clone();
    Some(if begin {
        EventV1::ChannelStartTyping { id, user }
    } else {
        EventV1::ChannelStopTyping { id, user }
    })
}

/// The typing event for `channel`, with the guest rule on top of
/// `typing_event`: a guest only shows as typing where it holds
/// `SendMessage`. Everyone else is decided by `typing_event` alone.
async fn typing_event_checked(
    db: &Database,
    state: &State,
    subscribed: &HashSet<String>,
    channel: &str,
    begin: bool,
) -> Option<EventV1> {
    let event = typing_event(state, subscribed, channel, begin)?;

    if state.cache.is_guest() && !state.cache.guest_can_send_in_channel(db, channel).await {
        return None;
    }

    Some(event)
}

/// The `Error` frame a refused token is answered with before the socket
/// closes, or `None` to close without one.
///
/// Clients stop reconnecting for good on any `Error` frame, so only a
/// refusal that is the server's answer gets one: a dead session (which is
/// also what a guest whose time is up gets), guest access being switched
/// off, and a token whose guest marks do not agree. Without the frame a
/// refused guest would reconnect forever. Anything else may be a database
/// or internal failure and closes bare, so the client backs off and retries.
fn auth_refusal_frame(err: &Error) -> Option<EventV1> {
    if matches!(
        err.error_type,
        ErrorType::InvalidSession | ErrorType::GuestsDisabled | ErrorType::GuestNotAllowed
    ) {
        Some(EventV1::Error { data: err.clone() })
    } else {
        None
    }
}

/// Whether a guest connection may send `frame`. There is no `_` arm on
/// purpose: a new client frame does not compile until it is decided here.
///
/// - the end-to-end encryption frames: no. A guest has no devices and no
///   encrypted conversations; the frames are dropped without an answer.
/// - typing: yes here; the listener then publishes it only where the guest
///   holds `SendMessage` (`typing_event_checked`).
/// - `Subscribe`: yes, it follows the member events of the guest's server.
/// - `Ping`: yes.
/// - `Authenticate`: nothing acts on it after the handshake, for anyone.
fn guest_may_send(frame: &ClientMessage) -> bool {
    match frame {
        ClientMessage::Authenticate { .. } => false,
        ClientMessage::BeginTyping { .. } | ClientMessage::EndTyping { .. } => true,
        ClientMessage::Subscribe { .. } => true,
        ClientMessage::Ping { .. } => true,
        ClientMessage::E2EERequestChallenge { .. }
        | ClientMessage::E2EEProveDevice { .. }
        | ClientMessage::E2EEAck { .. } => false,
    }
}

/// The longest a guest connection goes without reading its user again
const GUEST_RECHECK: Duration = Duration::from_secs(300);

/// When a guest check that could not read the database is tried again
const GUEST_CHECK_RETRY: Duration = Duration::from_secs(30);

/// How far past the expiry the check at the expiry runs, so that it finds
/// the time already up
const GUEST_CHECK_SLACK: Duration = Duration::from_millis(250);

/// What the worker keeps about a guest connection
#[derive(Clone, Debug)]
struct GuestWatch {
    /// The guest's expiry as last read. It is only ever lowered.
    expires_at: Timestamp,
    /// The one server the guest belongs to
    server: String,
    /// The longest the connection goes without reading its user again
    recheck: Duration,
}

/// What a look at a guest connection's user decides
#[derive(Debug, PartialEq, Eq)]
enum GuestCheck {
    /// Still a guest with time left, which runs out at the given time
    Keep(Timestamp),
    /// The stay is over: send `Logout`, then close
    Logout,
    /// Close with no frame, so the client connects again and is answered
    /// at the door
    Close,
    /// The database did not answer and the guest has time left: look again
    /// soon
    Retry,
}

/// Decide what happens to a guest connection from a fresh read of its user
/// and of its member row, the expiry it last knew and the time now.
///
/// - The user is gone, its time is up, or it is no longer in its server:
///   `Logout`.
/// - The user is no longer a guest (it became a full account): `Close`. A
///   `Logout` would sign the new account out on the client; closed bare, the
///   client connects again as that account.
/// - The user could not be read: nobody is signed out over a database
///   failure. While the known expiry is ahead, `Retry`. Once it has passed
///   (an expiry is never raised) the connection is closed bare and the next
///   connect decides.
/// - A member row that could not be read decides nothing.
fn guest_check(
    user: &revolt_result::Result<User>,
    member: &revolt_result::Result<Member>,
    known_expiry: Timestamp,
    now: Timestamp,
) -> GuestCheck {
    let user = match user {
        Ok(user) => user,
        Err(err) if matches!(err.error_type, ErrorType::NotFound) => return GuestCheck::Logout,
        Err(_) if known_expiry <= now => return GuestCheck::Close,
        Err(_) => return GuestCheck::Retry,
    };

    let Some(guest) = &user.guest else {
        return GuestCheck::Close;
    };

    if guest.expires_at <= now {
        return GuestCheck::Logout;
    }

    match member {
        Err(err) if matches!(err.error_type, ErrorType::NotFound) => GuestCheck::Logout,
        _ => GuestCheck::Keep(guest.expires_at),
    }
}

/// How long until a guest connection is looked at again: just past its
/// expiry, and never longer than `recheck`
fn guest_check_delay(expires_at: Timestamp, now: Timestamp, recheck: Duration) -> Duration {
    let left = expires_at.duration_since(now).whole_milliseconds().max(0);
    let left = Duration::from_millis(u64::try_from(left).unwrap_or(u64::MAX));

    left.saturating_add(GUEST_CHECK_SLACK).min(recheck)
}

/// Start a new WebSocket client worker given access to the database,
/// the relevant TCP stream and the remote address of the client.
pub async fn client(db: &'static Database, stream: TcpStream, addr: SocketAddr) {
    let started = Instant::now();

    // Upgrade the TCP connection to a WebSocket connection, parse any
    // additional parameters given and wait for a session token.
    let (ws, config) = match preauth(stream.compat(), PREAUTH_DEADLINE).await {
        Ok(upgraded) => upgraded,
        Err(PreAuthError::Socket(err)) => {
            debug!("User {addr:?} failed before authenticating: {err}");
            return;
        }
        Err(err) => {
            debug!("User {addr:?} left before authenticating: {err:?}");
            return;
        }
    };

    info!(
        "User {addr:?} provided protocol configuration (version = {}, format = {:?})",
        config.get_protocol_version(),
        config.get_protocol_format()
    );

    // Split the socket for simultaneously read and write.
    let (mut write, read) = ws.split();

    // Try to authenticate the user. `preauth` only succeeds with a token,
    // so the refusal below is unreachable; it stays as a defensive answer.
    let Some(token) = config.get_session_token().as_ref() else {
        send_bounded(
            &mut write,
            config.encode(&EventV1::Error {
                data: create_error!(InvalidSession),
            }),
            SEND_TIMEOUT,
        )
        .await;
        return;
    };

    // Everything up to `create_session` is bounded: database work by one
    // shared deadline, each send by `SEND_TIMEOUT`. Nothing after it is,
    // so the presence session is always cleaned up.
    let db_deadline = tokio::time::Instant::now() + BOOTSTRAP_DB_DEADLINE;

    let (user, session_id) = match tokio::time::timeout_at(
        db_deadline,
        User::from_token_for_events(db, token, UserHint::Any),
    )
    .await
    {
        Ok(Ok(user)) => user,
        Ok(Err(err)) => {
            // A refusal that is the server's answer is sent as an `Error`
            // frame before the close: a dead session, guest access being
            // off, a token whose guest marks do not agree.
            if let Some(frame) = auth_refusal_frame(&err) {
                send_bounded(&mut write, config.encode(&frame), SEND_TIMEOUT).await;
                return;
            }

            // Any other failure (database or internal) closes with no frame.
            // Shipped clients treat every Error frame as permanent and stop
            // reconnecting, while a plain close makes them back off and
            // retry. The jitter blunts immediate reconnects from other SDKs.
            warn!(
                "User {addr:?} could not be authenticated, closing without an error frame: {:?}",
                err.error_type
            );

            // `ThreadRng` is not Send: draw the value before any await.
            let jitter_ms = {
                use rand::Rng;
                rand::thread_rng().gen_range(1000..=3000u64)
            };
            tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
            return;
        }
        Err(_) => {
            bootstrap_timed_out(addr, started, "the session lookup");
            return;
        }
    };

    info!("User {addr:?} authenticated as @{}", user.username);

    if tokio::time::timeout_at(
        db_deadline,
        db.update_session_last_seen(&session_id, Timestamp::now_utc()),
    )
    .await
    .is_err()
    {
        bootstrap_timed_out(addr, started, "the session update");
        return;
    }

    // A guest connection is looked at again while it lives: see
    // `guest_check`. Nobody else is.
    let guest_watch = user.guest.as_ref().map(|guest| GuestWatch {
        expires_at: guest.expires_at,
        server: guest.server.clone(),
        recheck: GUEST_RECHECK,
    });

    // Create local state.
    let mut state = State::from(user, session_id);
    let user_id = state.cache.user_id.clone();

    // Notify socket we have authenticated.
    if !bootstrap_send(
        &mut write,
        config.encode(&EventV1::Authenticated),
        SEND_TIMEOUT,
        addr,
        started,
    )
    .await
    {
        return;
    }

    // Download required data to local cache and send Ready payload.
    let ready_payload = match tokio::time::timeout_at(
        db_deadline,
        state.generate_ready_payload(db, config.get_ready_payload_fields()),
    )
    .await
    {
        Ok(ready_payload) => match report_internal_error!(ready_payload) {
            Ok(ready_payload) => ready_payload,
            Err(_) => return,
        },
        Err(_) => {
            bootstrap_timed_out(addr, started, "the Ready payload");
            return;
        }
    };

    if !bootstrap_send(
        &mut write,
        config.encode(&ready_payload),
        READY_SEND_TIMEOUT,
        addr,
        started,
    )
    .await
    {
        return;
    }

    let slowmodes = match tokio::time::timeout_at(db_deadline, fetch_user_slowmodes(&user_id)).await
    {
        Ok(slowmodes) => slowmodes.unwrap_or_default(),
        Err(_) => {
            bootstrap_timed_out(addr, started, "the slowmode lookup");
            return;
        }
    };
    if !slowmodes.is_empty() {
        let event = EventV1::UserSlowmodes { slowmodes };
        if !bootstrap_send(
            &mut write,
            config.encode(&event),
            SEND_TIMEOUT,
            addr,
            started,
        )
        .await
        {
            return;
        }
    }

    // Backfill the channel-topic remote-control visibility pair: clients
    // source their "who is controlling" state from the
    // `RemoteControlActive`/`Ended` events and drop it with the socket, so a
    // session connecting after a grant went active would show nothing until
    // the next grant. Re-send the same redacted event for every live grant,
    // to this socket only. The candidate set is the Ready payload's own
    // voice states — already ViewChannel-filtered, and a grant cannot outlive
    // its call. Gated on the same flag as the delta routes: with remote
    // control disabled the reaper is mass-revoking whatever remains, and a
    // fresh session must not re-light a badge that is being torn down.
    // (Same caveat as every other Ready datum: an Ended fired between this
    // read and the pubsub listener attaching below is not replayed; the
    // frontend clears the map on the next reconnect.)
    if revolt_config::config().await.features.remote_control {
        if let EventV1::Ready {
            voice_states: Some(voice_states),
            ..
        } = &ready_payload
        {
            let channel_ids: Vec<&str> = voice_states
                .iter()
                .map(|voice_state| voice_state.id.as_str())
                .collect();
            let Ok(events) =
                tokio::time::timeout_at(db_deadline, remote_control_active_snapshot(&channel_ids))
                    .await
            else {
                bootstrap_timed_out(addr, started, "the remote-control snapshot");
                return;
            };
            for event in events {
                if !bootstrap_send(
                    &mut write,
                    config.encode(&event),
                    SEND_TIMEOUT,
                    addr,
                    started,
                )
                .await
                {
                    return;
                }
            }
        }
    }

    // Create presence session.
    let (first_session, session_id) = create_session(&user_id, 0).await;

    // If this was the first session, notify other users that we just went online.
    if first_session {
        state.broadcast_presence_change(true).await;
    }

    {
        // Setup channels and mutexes
        let write = Mutex::new(write);
        let subscribed = state.subscribed.clone();
        let active_servers = state.active_servers.clone();
        let session_id = state.session_id.clone();
        let (topic_signal_s, topic_signal_r) = async_channel::bounded(LISTENER_SIGNAL_CAPACITY);

        // TODO: this needs to be rewritten
        // Create channels through which the tasks can signal to each other they need to clean up
        let (kill_signal_1_s, kill_signal_1_r) = async_channel::bounded(1);
        let (kill_signal_2_s, kill_signal_2_r) = async_channel::bounded(1);

        // Create a PubSub connection to poll on.
        let listener = listener_with_kill_signal(
            db,
            &mut state,
            addr,
            &config,
            topic_signal_r,
            kill_signal_1_r,
            &write,
            kill_signal_2_s,
        );

        // Read from WebSocket stream.
        let worker = worker_with_kill_signal(
            db,
            addr,
            subscribed,
            active_servers,
            user_id.clone(),
            session_id,
            &config,
            topic_signal_s,
            kill_signal_2_r,
            read,
            &write,
            KEEP_ALIVE,
            guest_watch,
            kill_signal_1_s,
        );

        join!(listener, worker);
    }
    // Clean up presence session.
    let last_session = delete_session(&user_id, session_id).await;

    // If this was the last session, notify other users that we just went offline.
    if last_session {
        state.broadcast_presence_change(false).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn listener_with_kill_signal(
    db: &'static Database,
    state: &mut State,
    addr: SocketAddr,
    config: &ProtocolConfiguration,
    topic_signal_r: async_channel::Receiver<ListenerSignal>,
    kill_signal_r: async_channel::Receiver<()>,
    write: &Mutex<WsWriter>,
    kill_signal_s: async_channel::Sender<()>,
) {
    listener(
        db,
        state,
        addr,
        config,
        topic_signal_r,
        kill_signal_r,
        write,
    )
    .await;
    kill_signal_s.send(()).await.ok();
}

async fn listener(
    db: &'static Database,
    state: &mut State,
    addr: SocketAddr,
    config: &ProtocolConfiguration,
    topic_signal_r: async_channel::Receiver<ListenerSignal>,
    kill_signal_r: async_channel::Receiver<()>,
    write: &Mutex<WsWriter>,
) {
    let stoat_config = revolt_config::config().await;
    let url = stoat_config
        .database
        .redis_pubsub
        .unwrap_or(REDIS_URI.to_string());

    let redis_config = RedisConfig::from_url(&url).unwrap();
    let mut builder = fred::types::Builder::from_config(redis_config);
    builder.set_policy(ReconnectPolicy::new_exponential(8, 100, 30_000, 2));
    let subscriber = match report_internal_error!(builder.build_subscriber_client()) {
        Ok(subscriber) => subscriber,
        Err(_) => return,
    };

    if report_internal_error!(subscriber.init().await).is_err() {
        return;
    }

    // Let Fred automatically re-subscribe to tracked channels on reconnect.
    subscriber.manage_subscriptions();

    // Handle Redis connection dropping
    let (clean_up_s, clean_up_r) = async_channel::bounded(1);
    let clean_up_s = Arc::new(Mutex::new(clean_up_s));
    subscriber.on_error(move |err| {
        warn!("Redis subscriber error: {:?}", err);
        if let RedisErrorKind::Canceled = err.kind() {
            let clean_up_s = clean_up_s.clone();
            spawn(async move {
                clean_up_s.lock().await.send(()).await.ok();
            });
        }
        // Transient errors (IO, timeout) are handled by the reconnect policy.

        Ok(())
    });

    let mut message_rx = subscriber.message_rx();
    'out: loop {
        // Check for state changes for subscriptions.
        match state.apply_state().await {
            SubscriptionStateChange::Reset => {
                if report_internal_error!(subscriber.unsubscribe_all().await).is_err() {
                    break 'out;
                }

                let subscribed = state.subscribed.read().await;
                for id in subscribed.iter() {
                    if report_internal_error!(subscriber.subscribe(id).await).is_err() {
                        break 'out;
                    }
                }

                #[cfg(debug_assertions)]
                info!("{addr:?} has reset their subscriptions");
            }
            SubscriptionStateChange::Change { add, remove } => {
                for id in remove {
                    #[cfg(debug_assertions)]
                    info!("{addr:?} unsubscribing from {id}");

                    if report_internal_error!(subscriber.unsubscribe(id).await).is_err() {
                        break 'out;
                    }
                }

                for id in add {
                    #[cfg(debug_assertions)]
                    info!("{addr:?} subscribing to {id}");

                    if report_internal_error!(subscriber.subscribe(id).await).is_err() {
                        break 'out;
                    }
                }
            }
            SubscriptionStateChange::None => {}
        }

        let t1 = message_rx.recv().fuse();
        let t2 = topic_signal_r.recv().fuse();
        let t3 = kill_signal_r.recv().fuse();
        let t4 = clean_up_r.recv().fuse();

        pin_mut!(t1, t2, t3, t4);

        select! {
            _ = t4 => {
                break 'out;
            },
            _ = t3 => {
                break 'out;
            },
            signal = t2 => {
                // `Topics` only needs the `apply_state` at the top of the loop
                if let Ok(ListenerSignal::Typing { channel, begin }) = signal {
                    let event = {
                        let subscribed = state.subscribed.read().await;
                        typing_event_checked(db, state, &subscribed, &channel, begin).await
                    };

                    if let Some(event) = event {
                        event.p(channel).await;
                    }
                }
            },
            message = t1 => {
                // Handle incoming events.
                let message = match report_internal_error!(message) {
                    Ok(message) => message,
                    Err(_) => break 'out
                };

                let event = match *REDIS_PAYLOAD_TYPE {
                    PayloadType::Json => message
                        .value
                        .as_str()
                        .and_then(|s| report_internal_error!(serde_json::from_str::<EventV1>(s.as_ref())).ok()),
                    PayloadType::Msgpack => message
                        .value
                        .as_bytes()
                        .and_then(|b| report_internal_error!(rmp_serde::from_slice::<EventV1>(b)).ok()),
                    PayloadType::Bincode => message
                        .value
                        .as_bytes()
                        .and_then(|b| report_internal_error!(bincode::deserialize::<EventV1>(b)).ok()),
                };

                let Some(mut event) = event else {
                    let err = format!(
                        "Failed to deserialise event for {}: `{:?}`",
                        message.channel,
                        message
                            .value
                    );

                    error!("{}", err);
                    sentry::capture_message(&err, Level::Error);
                    break 'out;
                };

                if let EventV1::DeleteSession { session_id, .. } = &event {
                    if &state.session_id == session_id {
                        event = EventV1::Logout;
                    }
                } else if let EventV1::DeleteAllSessions {
                    exclude_session_id, ..
                } = &event
                {
                    if let Some(excluded) = exclude_session_id {
                        if &state.session_id != excluded {
                            event = EventV1::Logout;
                        }
                    } else {
                        event = EventV1::Logout;
                    }
                } else {
                    let should_send = state.handle_incoming_event_v1(db, &mut event).await;
                    if !should_send {
                        continue;
                    }
                }

                let result =
                    send_bounded(&mut *write.lock().await, config.encode(&event), SEND_TIMEOUT)
                        .await;
                match result {
                    Sent::Done => {}
                    Sent::Failed(e) => {
                        if !matches!(e, WsError::AlreadyClosed | WsError::ConnectionClosed) {
                            let err = format!("Error while sending an event to {addr:?}: {e:?}");
                            warn!("{}", err);
                            sentry::capture_message(&err, Level::Warning);
                        }

                        break 'out;
                    }
                    Sent::TimedOut => {
                        slow_reader(addr);
                        break 'out;
                    }
                }

                if let EventV1::Logout = event {
                    info!("User {addr:?} received log out event!");
                    break 'out;
                }
            }
        }
    }

    report_internal_error!(subscriber.quit().await).ok();
}

#[allow(clippy::too_many_arguments)]
async fn worker_with_kill_signal(
    db: &'static Database,
    addr: SocketAddr,
    subscribed: Arc<RwLock<HashSet<String>>>,
    active_servers: crate::events::state::SharedActiveServers,
    user_id: String,
    session_id: String,
    config: &ProtocolConfiguration,
    topic_signal_s: async_channel::Sender<ListenerSignal>,
    kill_signal_r: async_channel::Receiver<()>,
    read: WsReader,
    write: &Mutex<WsWriter>,
    keep_alive: KeepAlive,
    guest: Option<GuestWatch>,
    kill_signal_s: async_channel::Sender<()>,
) {
    worker(
        db,
        addr,
        subscribed,
        active_servers,
        user_id,
        session_id,
        config,
        topic_signal_s,
        kill_signal_r,
        read,
        write,
        keep_alive,
        guest,
    )
    .await;
    kill_signal_s.send(()).await.ok();
}

#[allow(clippy::too_many_arguments)]
async fn worker(
    db: &'static Database,
    addr: SocketAddr,
    subscribed: Arc<RwLock<HashSet<String>>>,
    active_servers: crate::events::state::SharedActiveServers,
    user_id: String,
    session_id: String,
    config: &ProtocolConfiguration,
    topic_signal_s: async_channel::Sender<ListenerSignal>,
    kill_signal_r: async_channel::Receiver<()>,
    mut read: WsReader,
    write: &Mutex<WsWriter>,
    keep_alive: KeepAlive,
    mut guest: Option<GuestWatch>,
) {
    let revolt_config = revolt_config::config().await;

    // E2EE device-claim state, local to this connection. A claim must be
    // proven (Ed25519 signature over a server nonce) before this connection
    // gains drain or acknowledgement rights — a stolen session token alone
    // must not be able to drain-and-ack (silently destroy) queued messages.
    let mut e2ee_pending_challenge: Option<(String, String)> = None;
    let mut e2ee_proven_device: Option<String> = None;

    // Live-claim lock on the proven device (multi-device D4). Dropped with
    // the worker, which releases it on every exit. Switched off
    // (`[features.e2ee] claim_lock`), it neither writes nor reads the lock.
    let mut e2ee_claim = ConnectionClaim::new(
        RedisClaimLock,
        &user_id,
        &session_id,
        claim_lock_ttl(keep_alive.idle_timeout),
        revolt_config.features.e2ee.claim_lock,
    );
    // The refresh's device-binding lookup, when the lock went absent
    let bound_user: &str = &user_id;

    // Ping the client regularly; a client that sends nothing at all (not
    // even the Pong) for `idle_timeout` is gone.
    let mut liveness = Liveness::new(Instant::now(), keep_alive.idle_timeout);
    let mut ping = tokio::time::interval_at(
        tokio::time::Instant::now() + keep_alive.ping_interval,
        keep_alive.ping_interval,
    );
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // When a guest connection is next looked at: at its expiry, and at
    // least every `recheck`. `None` for everyone else, who has no such timer.
    let mut guest_check_at = guest.as_ref().map(|watch| {
        tokio::time::Instant::now()
            + guest_check_delay(watch.expires_at, Timestamp::now_utc(), watch.recheck)
    });

    loop {
        let t1 = read.try_next().fuse();
        let t2 = kill_signal_r.recv().fuse();
        let t3 = ping.tick().fuse();
        let t4 = tokio::time::sleep_until(liveness.deadline().into()).fuse();
        let guest_check_due = guest_check_at;
        let t5 = async move {
            match guest_check_due {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        }
        .fuse();

        pin_mut!(t1, t2, t3, t4, t5);

        // Biased, in this order: a frame that is already waiting must win
        // over the idle timer, or a client whose frames queued up while
        // this loop was busy would be dropped as silent.
        select_biased! {
            _ = t2 => {
                return;
            },
            // Ahead of the reads, so a stream of frames cannot put it off
            _ = t5 => {
                let Some(watch) = guest.as_mut() else {
                    continue;
                };

                let user = db.fetch_user(&user_id).await;
                let member = db.fetch_member(&watch.server, &user_id).await;
                let now = Timestamp::now_utc();

                match guest_check(&user, &member, watch.expires_at, now) {
                    GuestCheck::Keep(expires_at) => {
                        watch.expires_at = expires_at;
                        guest_check_at = Some(
                            tokio::time::Instant::now()
                                + guest_check_delay(expires_at, now, watch.recheck),
                        );
                    }
                    GuestCheck::Retry => {
                        guest_check_at = Some(
                            tokio::time::Instant::now() + GUEST_CHECK_RETRY.min(watch.recheck),
                        );
                    }
                    GuestCheck::Logout => {
                        info!("Guest {addr:?} is no longer accepted, logging it out");

                        let sent = send_bounded(
                            &mut *write.lock().await,
                            config.encode(&EventV1::Logout),
                            keep_alive.send_timeout,
                        )
                        .await;
                        if matches!(sent, Sent::TimedOut) {
                            slow_reader(addr);
                        }
                        return;
                    }
                    GuestCheck::Close => {
                        info!("Guest {addr:?} is closed without a frame, to connect again");
                        return;
                    }
                }
            },
            result = t1 => {
                let msg = match result {
                    Ok(Some(msg)) => msg,
                    Ok(None) => {
                        warn!("Received a None message!");
                        sentry::capture_message("Received a None message!", Level::Warning);
                        return;
                    }
                    Err(e) => {
                        if !matches!(e, WsError::AlreadyClosed | WsError::ConnectionClosed) {
                            let err = format!("Error while reading an event from {addr:?}: {e:?}");
                            warn!("{}", err);
                            sentry::capture_message(&err, Level::Warning);
                        }

                        return;
                    }
                };

                liveness.record_inbound(Instant::now());
                e2ee_claim
                    .refresh_if_due(Instant::now(), |device| async move {
                        e2ee_bound_session(db, bound_user, &device).await
                    })
                    .await;

                let Ok(payload) = config.decode(&msg) else {
                    continue;
                };

                // A guest's frames are held to `guest_may_send`; the rest are
                // dropped without an answer
                if guest.is_some() && !guest_may_send(&payload) {
                    continue;
                }

                match payload {
                    ClientMessage::BeginTyping { channel } => {
                        if revolt_config.disable_events_dont_use {
                            continue;
                        }

                        forward_typing(&subscribed, &topic_signal_s, channel, true).await;
                    }
                    ClientMessage::EndTyping { channel } => {
                        if revolt_config.disable_events_dont_use {
                            continue;
                        }

                        forward_typing(&subscribed, &topic_signal_s, channel, false).await;
                    }
                    ClientMessage::Subscribe { server_id } => {
                        // Membership is checked by the listener against its
                        // server cache; here only junk ids are kept out of
                        // the bounded set.
                        if !crate::events::state::is_ulid_shaped(&server_id) {
                            continue;
                        }

                        // A new key changes the live set (and may evict
                        // another); refreshing an existing one does not.
                        let changed = {
                            let mut servers = active_servers.lock().await;
                            let is_new = !servers.contains(&server_id);
                            let evicted = servers.touch(server_id, std::time::Instant::now());
                            is_new || evicted.is_some()
                        };

                        if changed {
                            // Poke the listener to adjust subscriptions
                            topic_signal_s.send(ListenerSignal::Topics).await.ok();
                        }
                    }
                    ClientMessage::Ping { data, responded } => {
                        if responded.is_none() {
                            let sent = send_bounded(
                                &mut *write.lock().await,
                                config.encode(&EventV1::Pong { data }),
                                keep_alive.send_timeout,
                            )
                            .await;
                            if matches!(sent, Sent::TimedOut) {
                                slow_reader(addr);
                                return;
                            }
                        }
                    }
                    ClientMessage::E2EERequestChallenge { device_id } => {
                        if !revolt_config.features.e2ee_enabled {
                            continue;
                        }

                        // Fresh nonce per attempt; issuing a new challenge
                        // invalidates any previous one
                        let nonce = e2ee_generate_nonce();
                        e2ee_pending_challenge = Some((device_id, nonce.clone()));

                        let sent = send_bounded(
                            &mut *write.lock().await,
                            config.encode(&EventV1::E2EEChallenge { nonce }),
                            keep_alive.send_timeout,
                        )
                        .await;
                        if matches!(sent, Sent::TimedOut) {
                            slow_reader(addr);
                            return;
                        }
                    }
                    ClientMessage::E2EEProveDevice {
                        device_id,
                        signature,
                    } => {
                        if !revolt_config.features.e2ee_enabled {
                            continue;
                        }

                        // Single-use challenge: taken here so a failed proof
                        // cannot be retried against the same nonce
                        let challenge = e2ee_pending_challenge.take();

                        let outcome = decide_claim(
                            db,
                            &mut e2ee_claim,
                            &mut e2ee_proven_device,
                            &user_id,
                            &session_id,
                            challenge,
                            &device_id,
                            &signature,
                            Instant::now(),
                        )
                        .await;

                        {
                            let mut write = write.lock().await;

                            let sent = send_bounded(
                                &mut *write,
                                config.encode(&EventV1::E2EEClaimResult {
                                    device_id: device_id.clone(),
                                    accepted: outcome.accepted,
                                    reason: outcome.reason.map(str::to_string),
                                }),
                                keep_alive.send_timeout,
                            )
                            .await;
                            match sent {
                                Sent::Done => {}
                                Sent::Failed(_) => return,
                                Sent::TimedOut => {
                                    slow_reader(addr);
                                    return;
                                }
                            }

                            // Drain the queue for the proven device, ordered
                            // by envelope ULID. Envelopes stay queued until
                            // acknowledged; clients dedup against live pushes
                            // by envelope id. `decide_claim` gates it like an
                            // acknowledgement (multi-device D4).
                            if outcome.drain {
                                if let Ok(envelopes) = db
                                    .fetch_e2ee_envelopes(&user_id, &device_id, E2EE_DRAIN_LIMIT)
                                    .await
                                {
                                    for envelope in envelopes {
                                        let sent = send_bounded(
                                            &mut *write,
                                            config.encode(&EventV1::E2EEMessage(envelope.into())),
                                            keep_alive.send_timeout,
                                        )
                                        .await;
                                        match sent {
                                            Sent::Done => {}
                                            Sent::Failed(_) => return,
                                            Sent::TimedOut => {
                                                slow_reader(addr);
                                                return;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    ClientMessage::E2EEAck { ids } => {
                        if !revolt_config.features.e2ee_enabled {
                            continue;
                        }

                        e2ee_ack(
                            db,
                            &e2ee_claim,
                            &user_id,
                            &session_id,
                            e2ee_proven_device.as_deref(),
                            &ids,
                        )
                        .await;
                    }
                    _ => {}
                }
            },
            _ = t3 => {
                e2ee_claim
                    .refresh(Instant::now(), |device| async move {
                        e2ee_bound_session(db, bound_user, &device).await
                    })
                    .await;

                let sent = send_bounded(
                    &mut *write.lock().await,
                    Message::Ping(Vec::new()),
                    keep_alive.send_timeout,
                )
                .await;
                match sent {
                    Sent::Done => {}
                    Sent::Failed(e) => {
                        debug!("Failed to ping {addr:?}: {e:?}");
                        return;
                    }
                    Sent::TimedOut => {
                        slow_reader(addr);
                        return;
                    }
                }
            },
            _ = t4 => {
                if liveness.is_expired(Instant::now()) {
                    info!("User {addr:?} went silent, closing the connection");
                    return;
                }
            },
        }
    }
}

/// Hand a typing request to the listener, which alone sees the channel
/// cache and decides with `typing_allowed`. Ids this connection is not
/// subscribed to at all are dropped here already, so they never queue.
async fn forward_typing(
    subscribed: &RwLock<HashSet<String>>,
    topic_signal_s: &async_channel::Sender<ListenerSignal>,
    channel: String,
    begin: bool,
) {
    if !subscribed.read().await.contains(&channel) {
        return;
    }

    topic_signal_s
        .send(ListenerSignal::Typing { channel, begin })
        .await
        .ok();
}

async fn fetch_user_slowmodes(user_id: &str) -> Option<Vec<v0::ChannelSlowmode>> {
    let mut conn = get_connection().await.ok()?.into_inner();
    let idx_key = format!("slowmode_idx:{}", user_id);

    let channel_ids: Vec<String> = conn.smembers(&idx_key).await.unwrap_or_default();
    if channel_ids.is_empty() {
        return Some(vec![]);
    }

    // Bulk fetch all TTLs in one round trip
    let mut pipe = redis_kiss::redis::pipe();
    for channel_id in &channel_ids {
        pipe.ttl(format!("slowmode:{}:{}", user_id, channel_id));
    }
    let ttls: Vec<i64> = pipe.query_async(&mut conn).await.unwrap_or_default();

    // Partition into alive/expired in one pass
    let mut slowmodes = vec![];
    let mut expired = vec![];
    for (channel_id, ttl) in channel_ids.iter().zip(ttls.iter()) {
        if *ttl > 0 {
            slowmodes.push(v0::ChannelSlowmode {
                channel_id: channel_id.clone(),
                duration: *ttl as u64,
                retry_after: *ttl as u64,
            });
        } else {
            expired.push(channel_id.as_str());
        }
    }

    // Bulk remove all expired members in one SREM call
    if !expired.is_empty() {
        conn.srem::<_, _, ()>(&idx_key, expired).await.ok();
    }

    Some(slowmodes)
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        future::Future,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use revolt_database::{events::client::ReadyPayloadFields, Channel, DatabaseInfo};
    use tokio::io::{AsyncWriteExt, DuplexStream};

    use super::*;
    use crate::config::ProtocolFormat;
    use crate::events::state::ActiveServers;

    /// Pre-auth deadline the timing tests inject
    const DEADLINE: Duration = Duration::from_millis(300);

    /// Scheduling slack allowed past `DEADLINE`
    const SLACK: Duration = Duration::from_millis(250);

    type Upgraded = (WebSocketStream<Compat<DuplexStream>>, ProtocolConfiguration);

    /// Run `preauth` with `deadline` on one end of an in-memory pipe while
    /// `client` drives the other end. Fails, rather than hangs, once three
    /// deadlines pass. Returns the outcome and how long it took.
    async fn run_preauth<F, Fut>(
        deadline: Duration,
        client: F,
    ) -> (Result<Upgraded, PreAuthError>, Duration)
    where
        F: FnOnce(DuplexStream) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let client = tokio::spawn(client(client_io));

        let started = Instant::now();
        let outcome = tokio::time::timeout(deadline * 3, preauth(server_io.compat(), deadline))
            .await
            .expect("preauth outlived three times its deadline");
        let elapsed = started.elapsed();

        client.abort();
        (outcome, elapsed)
    }

    async fn upgrade(io: DuplexStream, url: &str) -> WebSocketStream<Compat<DuplexStream>> {
        async_tungstenite::client_async(url, io.compat())
            .await
            .expect("client handshake")
            .0
    }

    fn expect_err(outcome: Result<Upgraded, PreAuthError>) -> PreAuthError {
        match outcome {
            Ok(_) => panic!("preauth let the client through"),
            Err(err) => err,
        }
    }

    fn assert_deadline_hit(outcome: Result<Upgraded, PreAuthError>, elapsed: Duration) {
        let err = expect_err(outcome);
        assert!(
            matches!(err, PreAuthError::Timeout),
            "expected the deadline, got {err:?}"
        );
        assert!(elapsed < DEADLINE + SLACK, "took {elapsed:?}");
    }

    fn expect_token(outcome: Result<Upgraded, PreAuthError>) -> Option<String> {
        match outcome {
            Ok((_, config)) => config.get_session_token().clone(),
            Err(err) => panic!("expected a session token, got {err:?}"),
        }
    }

    fn junk() -> Message {
        Message::Text("{}".to_string())
    }

    fn authenticate() -> Message {
        Message::Text(r#"{"type":"Authenticate","token":"abc"}"#.to_string())
    }

    #[tokio::test]
    async fn sec005_preauth_drops_a_silent_client() {
        let (outcome, elapsed) = run_preauth(DEADLINE, |io| async move {
            let _io = io;
            std::future::pending::<()>().await
        })
        .await;

        assert_deadline_hit(outcome, elapsed);
    }

    #[tokio::test]
    async fn sec005_preauth_drops_a_header_trickle() {
        // tungstenite refuses a request after 64 tiny reads by itself; keep
        // that well past the outer guard so only the deadline can end it
        const INTERVAL: Duration = Duration::from_millis(100);
        assert!(INTERVAL * 64 > DEADLINE * 3);

        let (outcome, elapsed) = run_preauth(DEADLINE, |mut io| async move {
            let request = b"GET /?token=abc HTTP/1.1\r\nHost: localhost\r\n\
                Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
            for byte in request {
                if io.write_all(&[*byte]).await.is_err() {
                    break;
                }
                tokio::time::sleep(INTERVAL).await;
            }
            std::future::pending::<()>().await
        })
        .await;

        assert_deadline_hit(outcome, elapsed);
    }

    #[tokio::test]
    async fn sec005_preauth_drops_an_upgrade_without_a_token() {
        let (outcome, elapsed) = run_preauth(DEADLINE, |io| async move {
            let _ws = upgrade(io, "ws://localhost/").await;
            std::future::pending::<()>().await
        })
        .await;

        assert_deadline_hit(outcome, elapsed);
    }

    /// A frame every 50 ms would keep a per-read timeout alive forever (and
    /// reach the frame cap only after 850 ms); the deadline must still hold.
    #[tokio::test]
    async fn sec005_preauth_deadline_is_absolute_not_idle() {
        let (outcome, elapsed) = run_preauth(DEADLINE, |io| async move {
            let mut ws = upgrade(io, "ws://localhost/").await;
            while ws.send(junk()).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;

        assert_deadline_hit(outcome, elapsed);
    }

    #[tokio::test]
    async fn sec005_preauth_drops_after_sixteen_other_frames() {
        let (outcome, elapsed) = run_preauth(DEADLINE, |io| async move {
            let mut ws = upgrade(io, "ws://localhost/").await;
            for _ in 0..PREAUTH_MAX_OTHER_FRAMES + 1 {
                ws.send(junk()).await.ok();
            }
            std::future::pending::<()>().await
        })
        .await;

        let err = expect_err(outcome);
        assert!(
            matches!(err, PreAuthError::TooManyFrames),
            "expected the frame cap, got {err:?}"
        );
        assert!(elapsed < DEADLINE, "took {elapsed:?}");
    }

    #[tokio::test]
    async fn sec005_preauth_accepts_a_token_after_sixteen_other_frames() {
        let (outcome, _) = run_preauth(DEADLINE, |io| async move {
            let mut ws = upgrade(io, "ws://localhost/").await;
            for _ in 0..PREAUTH_MAX_OTHER_FRAMES {
                ws.send(junk()).await.ok();
            }
            ws.send(authenticate()).await.ok();
            std::future::pending::<()>().await
        })
        .await;

        assert_eq!(expect_token(outcome).as_deref(), Some("abc"));
    }

    #[tokio::test]
    async fn sec005_preauth_refuses_a_two_mib_frame() {
        // Long enough that only the size limit can end it in time
        let deadline = Duration::from_secs(2);

        let (outcome, elapsed) = run_preauth(deadline, |io| async move {
            let mut ws = upgrade(io, "ws://localhost/").await;
            ws.send(Message::Binary(vec![0; 2 << 20])).await.ok();
            std::future::pending::<()>().await
        })
        .await;

        let err = expect_err(outcome);
        assert!(
            matches!(err, PreAuthError::Socket(WsError::Capacity(_))),
            "expected the size limit, got {err:?}"
        );
        assert!(elapsed < Duration::from_secs(1), "took {elapsed:?}");
    }

    #[tokio::test]
    async fn sec005_preauth_accepts_a_token_in_the_query() {
        let (outcome, _) = run_preauth(DEADLINE, |io| async move {
            let _ws = upgrade(io, "ws://localhost/?version=1&token=abc").await;
            std::future::pending::<()>().await
        })
        .await;

        assert_eq!(expect_token(outcome).as_deref(), Some("abc"));
    }

    #[tokio::test]
    async fn sec005_preauth_accepts_an_authenticate_frame() {
        let (outcome, _) = run_preauth(DEADLINE, |io| async move {
            let mut ws = upgrade(io, "ws://localhost/").await;
            ws.send(authenticate()).await.ok();
            std::future::pending::<()>().await
        })
        .await;

        assert_eq!(expect_token(outcome).as_deref(), Some("abc"));
    }

    #[tokio::test]
    async fn sec005_send_gives_up_on_a_client_that_stops_reading() {
        let (server_io, client_io) = tokio::io::duplex(1024);
        let (server, client) = tokio::join!(
            async_tungstenite::accept_async(server_io.compat()),
            async_tungstenite::client_async("ws://localhost/", client_io.compat()),
        );
        let mut server = server.expect("server handshake");
        // Kept open and never read from
        let _client = client.expect("client handshake");

        let started = Instant::now();
        let sent = tokio::time::timeout(
            DEADLINE * 3,
            send_bounded(&mut server, Message::Binary(vec![0; 64 * 1024]), DEADLINE),
        )
        .await
        .expect("send outlived three times its limit");

        assert!(matches!(sent, Sent::TimedOut), "got {sent:?}");
        assert!(started.elapsed() < DEADLINE + SLACK);
    }

    #[test]
    fn sec005_liveness_starts_alive() {
        let now = Instant::now();
        let liveness = Liveness::new(now, IDLE_TIMEOUT);

        assert!(!liveness.is_expired(now));
        assert!(!liveness.is_expired(now + IDLE_TIMEOUT - Duration::from_secs(1)));
        assert_eq!(liveness.deadline(), now + IDLE_TIMEOUT);
    }

    #[test]
    fn sec005_liveness_inbound_frame_extends_it() {
        let now = Instant::now();
        let mut liveness = Liveness::new(now, IDLE_TIMEOUT);

        liveness.record_inbound(now + Duration::from_secs(100));
        assert!(!liveness.is_expired(now + Duration::from_secs(150)));
        assert!(liveness.is_expired(now + Duration::from_secs(220)));

        // An older timestamp never moves it back
        liveness.record_inbound(now);
        assert!(!liveness.is_expired(now + Duration::from_secs(150)));
    }

    /// Multi-device D4 (audit m3): the claim lock outlives the idle timeout
    /// by 30 s, and the ping tick refreshes it well inside that
    #[test]
    fn d4_claim_lock_ttl_is_the_idle_timeout_plus_thirty_seconds() {
        assert_eq!(claim_lock_ttl(IDLE_TIMEOUT), Duration::from_secs(150));
        assert!(PING_INTERVAL < claim_lock_ttl(IDLE_TIMEOUT) / 2);
    }

    #[test]
    fn sec005_liveness_expires_after_silence() {
        let now = Instant::now();
        let liveness = Liveness::new(now, IDLE_TIMEOUT);

        assert!(liveness.is_expired(now + IDLE_TIMEOUT));
        assert!(liveness.is_expired(now + IDLE_TIMEOUT + Duration::from_secs(1)));
    }

    /// Keep-alive timing the worker tests inject
    const TEST_KEEP_ALIVE: KeepAlive = KeepAlive {
        ping_interval: Duration::from_millis(100),
        idle_timeout: Duration::from_millis(300),
        send_timeout: Duration::from_millis(300),
    };

    /// An upgraded server and client over loopback TCP
    async fn tcp_pair() -> (
        WebSocketStream<Compat<TcpStream>>,
        WebSocketStream<Compat<TcpStream>>,
        SocketAddr,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("address");

        let (server, client) = tokio::join!(
            async {
                let (stream, _) = listener.accept().await.expect("accept");
                async_tungstenite::accept_async(stream.compat())
                    .await
                    .expect("server handshake")
            },
            async {
                let stream = TcpStream::connect(addr).await.expect("connect");
                async_tungstenite::client_async(format!("ws://{addr}/"), stream.compat())
                    .await
                    .expect("client handshake")
                    .0
            },
        );

        (server, client, addr)
    }

    /// Run the worker on `server` with `TEST_KEEP_ALIVE`; how long it ran,
    /// or `None` if it was still running after `limit`
    async fn run_worker(
        server: WebSocketStream<Compat<TcpStream>>,
        addr: SocketAddr,
        limit: Duration,
    ) -> Option<Duration> {
        run_worker_with(
            server,
            addr,
            limit,
            TEST_KEEP_ALIVE,
            HashSet::new(),
            Duration::ZERO,
        )
        .await
        .0
    }

    /// Run the worker on `server` with `keep_alive` and `subscribed`, the
    /// socket's write lock held elsewhere for its first `stall`; how long
    /// it ran (`None` if still running after `limit`), and what it
    /// signalled to the listener
    async fn run_worker_with(
        server: WebSocketStream<Compat<TcpStream>>,
        addr: SocketAddr,
        limit: Duration,
        keep_alive: KeepAlive,
        subscribed: HashSet<String>,
        stall: Duration,
    ) -> (Option<Duration>, async_channel::Receiver<ListenerSignal>) {
        let db: &'static Database = Box::leak(Box::new(
            DatabaseInfo::Reference.connect().await.expect("database"),
        ));

        run_worker_as(
            db, "user", None, server, addr, limit, keep_alive, subscribed, stall,
        )
        .await
    }

    /// As `run_worker_with`, on `db` and as `user_id`; a guest connection
    /// when `guest` is set
    #[allow(clippy::too_many_arguments)]
    async fn run_worker_as(
        db: &'static Database,
        user_id: &str,
        guest: Option<GuestWatch>,
        server: WebSocketStream<Compat<TcpStream>>,
        addr: SocketAddr,
        limit: Duration,
        keep_alive: KeepAlive,
        subscribed: HashSet<String>,
        stall: Duration,
    ) -> (Option<Duration>, async_channel::Receiver<ListenerSignal>) {
        let config = ProtocolConfiguration::from(
            1,
            ProtocolFormat::Json,
            None,
            ReadyPayloadFields::default(),
        );

        let (write, read) = server.split();
        let write = Mutex::new(write);
        let (topic_signal_s, topic_signal_r) = async_channel::bounded(LISTENER_SIGNAL_CAPACITY);
        // Held open: a dropped sender reads as the kill signal
        let (_kill_signal_s, kill_signal_r) = async_channel::bounded(1);

        let stalled = write.lock().await;
        let release = async move {
            tokio::time::sleep(stall).await;
            drop(stalled);
        };

        let started = Instant::now();
        let run = tokio::time::timeout(
            limit,
            worker(
                db,
                addr,
                Arc::new(RwLock::new(subscribed)),
                Arc::new(Mutex::new(ActiveServers::new(5, Duration::from_secs(900)))),
                user_id.to_string(),
                "session".to_string(),
                &config,
                topic_signal_s,
                kill_signal_r,
                read,
                &write,
                keep_alive,
                guest,
            ),
        );
        let (ran, ()) = tokio::join!(run, release);

        (ran.ok().map(|()| started.elapsed()), topic_signal_r)
    }

    #[tokio::test]
    async fn sec005_worker_drops_a_client_that_never_answers() {
        let (server, mut client, addr) = tcp_pair().await;

        let ran = run_worker(server, addr, TEST_KEEP_ALIVE.idle_timeout * 3)
            .await
            .expect("worker kept a silent client past three idle timeouts");
        assert!(ran >= TEST_KEEP_ALIVE.idle_timeout, "left after {ran:?}");

        // It pinged before giving up
        let first = tokio::time::timeout(Duration::from_secs(1), client.next())
            .await
            .expect("a frame in time")
            .expect("a frame")
            .expect("a readable frame");
        assert!(matches!(first, Message::Ping(_)), "got {first:?}");
    }

    #[tokio::test]
    async fn sec005_worker_keeps_a_client_that_answers_pings() {
        let (server, mut client, addr) = tcp_pair().await;

        // Reading is enough: tungstenite answers each Ping on the next read
        let pings = Arc::new(AtomicUsize::new(0));
        let counter = pings.clone();
        let reader = tokio::spawn(async move {
            while let Some(Ok(message)) = client.next().await {
                if let Message::Ping(_) = message {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
            }
        });

        let ran = run_worker(server, addr, TEST_KEEP_ALIVE.idle_timeout * 3).await;
        reader.abort();

        assert!(ran.is_none(), "worker dropped a live client after {ran:?}");
        assert!(pings.load(Ordering::SeqCst) >= 3);
    }

    /// Frames that queued up while the worker was stalled must be handled,
    /// not lost to an idle timer that expired meanwhile. The first Ping's
    /// answer waits on the write lock past the idle timeout; the second
    /// Ping is then buffered while the timer is due, and only reading first
    /// answers it. A fair pick would pass all runs one time in 1024.
    #[tokio::test]
    async fn sec005_worker_buffered_frame_beats_idle_timer() {
        const RUNS: usize = 10;
        const FRAMES: usize = 2;
        let keep_alive = KeepAlive {
            ping_interval: Duration::from_secs(3600),
            idle_timeout: Duration::from_millis(50),
            send_timeout: Duration::from_secs(1),
        };

        for run in 0..RUNS {
            let (server, mut client, addr) = tcp_pair().await;

            for n in 0..FRAMES {
                client
                    .send(Message::Text(format!(r#"{{"type":"Ping","data":{n}}}"#)))
                    .await
                    .expect("client send");
            }
            // Let them land in the server's socket before the worker polls
            tokio::time::sleep(Duration::from_millis(50)).await;

            let (ran, _) = run_worker_with(
                server,
                addr,
                Duration::from_secs(2),
                keep_alive,
                HashSet::new(),
                keep_alive.idle_timeout * 3,
            )
            .await;
            assert!(ran.is_some(), "run {run}: worker outlived its idle timeout");

            let mut pongs = 0;
            while let Ok(Some(Ok(message))) =
                tokio::time::timeout(Duration::from_secs(1), client.next()).await
            {
                if let Message::Text(text) = message {
                    if text.contains(r#""type":"Pong""#) {
                        pongs += 1;
                    }
                }
            }
            assert_eq!(pongs, FRAMES, "run {run}: buffered Pings left unanswered");
        }
    }

    /// The worker publishes nothing itself: typing requests for subscribed
    /// ids go to the listener, which alone applies `typing_event`
    #[tokio::test]
    async fn sec105_worker_forwards_typing_to_the_listener() {
        let (server, mut client, addr) = tcp_pair().await;

        for frame in [
            format!(r#"{{"type":"BeginTyping","channel":"{TEXT_ID}"}}"#),
            format!(r#"{{"type":"EndTyping","channel":"{TEXT_ID}"}}"#),
            // Not subscribed at all: dropped before it queues
            format!(r#"{{"type":"BeginTyping","channel":"{THREAD_ID}"}}"#),
        ] {
            client
                .send(Message::Text(frame))
                .await
                .expect("client send");
        }

        let subscribed = [TEXT_ID.to_string()].into_iter().collect();
        let (ran, signals) = run_worker_with(
            server,
            addr,
            TEST_KEEP_ALIVE.idle_timeout * 3,
            TEST_KEEP_ALIVE,
            subscribed,
            Duration::ZERO,
        )
        .await;
        assert!(ran.is_some(), "worker outlived its idle timeout");

        let got: Vec<ListenerSignal> = std::iter::from_fn(|| signals.try_recv().ok()).collect();
        assert!(
            matches!(
                got.as_slice(),
                [
                    ListenerSignal::Typing { channel: a, begin: true },
                    ListenerSignal::Typing { channel: b, begin: false },
                ] if a == TEXT_ID && b == TEXT_ID
            ),
            "got {got:?}"
        );
    }

    const SELF_ID: &str = "01USER00000000000000000SLF";
    const FRIEND_ID: &str = "01USER00000000000000000FRD";
    const SERVER_ID: &str = "01SERVER000000000000000SRV";
    const TEXT_ID: &str = "01CHANNEL00000000000000TXT";
    const THREAD_ID: &str = "01CHANNEL00000000000000THR";

    /// A user with a cached text channel and a cached thread under it. The
    /// connection subscribes the text channel, the server, a friend and its
    /// own topics, but not the thread.
    fn typing_fixture() -> (State, HashSet<String>) {
        let user = User {
            id: SELF_ID.to_string(),
            username: "self".to_string(),
            ..Default::default()
        };
        let mut state = State::from(user, "session".to_string());

        state.cache.channels.insert(
            TEXT_ID.to_string(),
            Channel::TextChannel {
                id: TEXT_ID.to_string(),
                server: SERVER_ID.to_string(),
                name: "text".to_string(),
                description: None,
                icon: None,
                last_message_id: None,
                default_permissions: None,
                role_permissions: HashMap::new(),
                nsfw: false,
                spoiler: false,
                voice: None,
                slowmode: None,
                announcement: None,
                protected: false,
                protected_history: None,
                no_text: false,
            },
        );
        state.cache.channels.insert(
            THREAD_ID.to_string(),
            Channel::Thread {
                id: THREAD_ID.to_string(),
                server: SERVER_ID.to_string(),
                parent_channel: TEXT_ID.to_string(),
                name: "thread".to_string(),
                creator: FRIEND_ID.to_string(),
                origin_message_id: None,
                last_message_id: None,
                archived: false,
                archived_timestamp: None,
                auto_archive_minutes: Channel::default_auto_archive_minutes(),
                locked: false,
                applied_tags: vec![],
            },
        );

        let subscribed = [
            SELF_ID.to_string(),
            format!("{SELF_ID}!"),
            FRIEND_ID.to_string(),
            SERVER_ID.to_string(),
            format!("{SERVER_ID}u"),
            TEXT_ID.to_string(),
        ]
        .into_iter()
        .collect();

        (state, subscribed)
    }

    #[test]
    fn sec105_typing_allowed_in_a_subscribed_cached_channel() {
        let (state, subscribed) = typing_fixture();
        assert!(typing_allowed(&state, &subscribed, TEXT_ID));
    }

    #[test]
    fn sec105_typing_refused_for_a_friend_id() {
        let (state, subscribed) = typing_fixture();
        assert!(!typing_allowed(&state, &subscribed, FRIEND_ID));
    }

    #[test]
    fn sec105_typing_refused_for_a_server_id() {
        let (state, subscribed) = typing_fixture();
        assert!(!typing_allowed(&state, &subscribed, SERVER_ID));
    }

    #[test]
    fn sec105_typing_refused_for_own_and_member_topics() {
        let (state, subscribed) = typing_fixture();
        for topic in [
            SELF_ID.to_string(),
            format!("{SELF_ID}!"),
            format!("{SERVER_ID}u"),
        ] {
            assert!(!typing_allowed(&state, &subscribed, &topic), "{topic}");
        }
    }

    #[test]
    fn sec105_typing_refused_in_a_cached_thread_not_subscribed() {
        let (state, subscribed) = typing_fixture();
        assert!(!typing_allowed(&state, &subscribed, THREAD_ID));
    }

    #[test]
    fn sec105_typing_event_for_a_subscribed_cached_channel() {
        let (state, subscribed) = typing_fixture();

        let start = typing_event(&state, &subscribed, TEXT_ID, true);
        assert!(
            matches!(
                &start,
                Some(EventV1::ChannelStartTyping { id, user }) if id == TEXT_ID && user == SELF_ID
            ),
            "got {start:?}"
        );

        let stop = typing_event(&state, &subscribed, TEXT_ID, false);
        assert!(
            matches!(
                &stop,
                Some(EventV1::ChannelStopTyping { id, user }) if id == TEXT_ID && user == SELF_ID
            ),
            "got {stop:?}"
        );
    }

    #[test]
    fn sec105_typing_event_refused_outside_subscribed_cached_channels() {
        let (state, subscribed) = typing_fixture();
        for id in [FRIEND_ID, SERVER_ID, THREAD_ID] {
            for begin in [true, false] {
                let event = typing_event(&state, &subscribed, id, begin);
                assert!(event.is_none(), "{id} begin={begin}: got {event:?}");
            }
        }
    }

    // ====================================================================
    // Guest connections: which frames they may send, where they may show
    // as typing, the answer a refused token gets, and when a live guest
    // connection ends
    // ====================================================================

    /// Text channel of the server where nobody may send
    const READ_ONLY_ID: &str = "01CHANNEL0000000000000READ";

    /// A day from now
    fn tomorrow() -> Timestamp {
        Timestamp::now_utc()
            .checked_add(revolt_database::iso8601_timestamp::Duration::days(1))
            .expect("a time")
    }

    /// A fixed time, `ms` after the epoch
    fn at(ms: i64) -> Timestamp {
        Timestamp::UNIX_EPOCH
            .checked_add(revolt_database::iso8601_timestamp::Duration::milliseconds(ms))
            .expect("a time")
    }

    /// The user row of `SELF_ID`: a guest of the server until `expires_at`,
    /// or an ordinary account for `None`
    fn user_row(expires_at: Option<Timestamp>) -> User {
        User {
            id: SELF_ID.to_string(),
            username: "self".to_string(),
            guest: expires_at.map(|expires_at| revolt_database::GuestInfo {
                expires_at,
                server: SERVER_ID.to_string(),
                upgrading: None,
            }),
            ..Default::default()
        }
    }

    /// The member row of `SELF_ID` in the server, timed out until `timeout`
    fn member_row(timeout: Option<Timestamp>) -> Member {
        Member {
            id: revolt_database::MemberCompositeKey {
                server: SERVER_ID.to_string(),
                user: SELF_ID.to_string(),
            },
            timeout,
            ..Default::default()
        }
    }

    /// The channels of `typing_fixture` plus a read-only text channel, all
    /// subscribed (the thread too), in a server that takes guests and lets
    /// everyone view and send. The connection is a guest's, or an ordinary
    /// member's for the controls.
    fn seated_typing_fixture(guest: bool, timed_out: bool) -> (State, HashSet<String>) {
        let mut state = State::from(user_row(guest.then(tomorrow)), "session".to_string());
        let (plain, mut subscribed) = typing_fixture();
        state.cache.channels = plain.cache.channels.clone();

        let mut read_only = state.cache.channels[TEXT_ID].clone();
        if let Channel::TextChannel {
            id,
            default_permissions,
            ..
        } = &mut read_only
        {
            *id = READ_ONLY_ID.to_string();
            *default_permissions = Some(revolt_permissions::OverrideField {
                a: 0,
                d: revolt_permissions::ChannelPermission::SendMessage as i64,
            });
        }
        state
            .cache
            .channels
            .insert(READ_ONLY_ID.to_string(), read_only);

        state.cache.servers.insert(
            SERVER_ID.to_string(),
            revolt_database::Server {
                id: SERVER_ID.to_string(),
                owner: FRIEND_ID.to_string(),
                name: "server".to_string(),
                description: None,
                channels: vec![TEXT_ID.to_string(), READ_ONLY_ID.to_string()],
                categories: None,
                system_messages: None,
                roles: HashMap::new(),
                default_permissions: revolt_permissions::ChannelPermission::ViewChannel as i64
                    | revolt_permissions::ChannelPermission::SendMessage as i64,
                icon: None,
                banner: None,
                flags: None,
                nsfw: false,
                analytics: false,
                discoverable: false,
                discovery_requested: false,
                allow_guests: true,
                voice_region: None,
                boost_count: None,
                boost_tier: None,
                afk_channel_id: None,
                afk_timeout: None,
                guest_voice_channel: None,
                owner_is_creator: None,
                protected_mode: false,
            },
        );
        state.cache.members.insert(
            SERVER_ID.to_string(),
            member_row(timed_out.then(tomorrow)),
        );

        subscribed.insert(READ_ONLY_ID.to_string());
        subscribed.insert(THREAD_ID.to_string());

        (state, subscribed)
    }

    /// Every client frame, with what a guest may do with it. A frame added
    /// to `ClientMessage` stops `guest_may_send` compiling; add its row
    /// here with the decision.
    #[test]
    fn guest_may_send_table() {
        let table = [
            (r#"{"type":"Authenticate","token":"t"}"#, false),
            (r#"{"type":"BeginTyping","channel":"c"}"#, true),
            (r#"{"type":"EndTyping","channel":"c"}"#, true),
            (r#"{"type":"Subscribe","server_id":"s"}"#, true),
            (r#"{"type":"Ping","data":0}"#, true),
            (r#"{"type":"E2EERequestChallenge","device_id":"d"}"#, false),
            (r#"{"type":"E2EEProveDevice","device_id":"d","signature":"s"}"#, false),
            (r#"{"type":"E2EEAck","ids":[]}"#, false),
        ];

        for (frame, allowed) in table {
            let decoded: ClientMessage = serde_json::from_str(frame).expect(frame);
            assert_eq!(guest_may_send(&decoded), allowed, "{frame}");
        }
    }

    /// A guest shows as typing only where it holds `SendMessage`: not in a
    /// read-only channel, not in a thread, not while timed out and not once
    /// its server stops taking guests. An ordinary member in the same seat
    /// is decided by `typing_event` alone, as before.
    #[tokio::test]
    async fn guest_typing_only_where_it_can_send() {
        let db = DatabaseInfo::Reference.connect().await.expect("database");

        let (guest, subscribed) = seated_typing_fixture(true, false);
        for begin in [true, false] {
            let event = typing_event_checked(&db, &guest, &subscribed, TEXT_ID, begin).await;
            assert!(event.is_some(), "open channel, begin={begin}");

            for id in [READ_ONLY_ID, THREAD_ID, FRIEND_ID, SERVER_ID] {
                let event = typing_event_checked(&db, &guest, &subscribed, id, begin).await;
                assert!(event.is_none(), "{id} begin={begin}: got {event:?}");
            }
        }

        let (timed_out, subscribed) = seated_typing_fixture(true, true);
        let event = typing_event_checked(&db, &timed_out, &subscribed, TEXT_ID, true).await;
        assert!(event.is_none(), "timed out guest: got {event:?}");

        let (mut closed, subscribed) = seated_typing_fixture(true, false);
        closed
            .cache
            .servers
            .get_mut(SERVER_ID)
            .expect("server")
            .allow_guests = false;
        let event = typing_event_checked(&db, &closed, &subscribed, TEXT_ID, true).await;
        assert!(event.is_none(), "server closed to guests: got {event:?}");

        // Control: without the guest marker the same seats are not checked
        for timed_out in [false, true] {
            let (member, subscribed) = seated_typing_fixture(false, timed_out);
            for id in [TEXT_ID, READ_ONLY_ID, THREAD_ID] {
                let event = typing_event_checked(&db, &member, &subscribed, id, true).await;
                assert!(event.is_some(), "member, {id}, timed_out={timed_out}");
            }
            for id in [FRIEND_ID, SERVER_ID] {
                let event = typing_event_checked(&db, &member, &subscribed, id, true).await;
                assert!(event.is_none(), "member, {id}: got {event:?}");
            }
        }
    }

    /// The three refusals that are the server's answer get an `Error` frame
    /// naming them; anything else closes without one.
    #[test]
    fn auth_refusal_frame_table() {
        for (err, name) in [
            (create_error!(InvalidSession), "InvalidSession"),
            (create_error!(GuestsDisabled), "GuestsDisabled"),
            (create_error!(GuestNotAllowed), "GuestNotAllowed"),
        ] {
            let frame = auth_refusal_frame(&err).unwrap_or_else(|| panic!("{name}: no frame"));
            let frame = serde_json::to_value(&frame).expect("json");
            assert_eq!(frame["type"], "Error", "{name}: {frame}");
            assert_eq!(frame["data"]["type"], name, "{frame}");
        }

        for err in [create_error!(InternalError), create_error!(NotFound)] {
            let frame = auth_refusal_frame(&err);
            assert!(frame.is_none(), "{:?}: got {frame:?}", err.error_type);
        }
    }

    #[test]
    fn guest_check_table() {
        let now = at(1_000_000);
        let later = at(2_000_000);
        let sooner = at(1_500_000);
        let earlier = at(999_999);

        let member: revolt_result::Result<Member> = Ok(member_row(None));
        let no_member: revolt_result::Result<Member> = Err(create_error!(NotFound));
        let member_unread: revolt_result::Result<Member> = Err(create_error!(InternalError));
        let guest = |expires_at| -> revolt_result::Result<User> { Ok(user_row(Some(expires_at))) };
        let upgraded: revolt_result::Result<User> = Ok(user_row(None));
        let gone: revolt_result::Result<User> = Err(create_error!(NotFound));
        let unread: revolt_result::Result<User> = Err(create_error!(InternalError));

        // Still fine; an expiry lowered since the last look is picked up
        assert_eq!(
            guest_check(&guest(later), &member, later, now),
            GuestCheck::Keep(later)
        );
        assert_eq!(
            guest_check(&guest(sooner), &member, later, now),
            GuestCheck::Keep(sooner)
        );
        assert_eq!(
            guest_check(&guest(later), &member_unread, later, now),
            GuestCheck::Keep(later),
            "a member row that could not be read decides nothing"
        );

        // The stay is over: time up (at the expiry itself too), user gone,
        // no longer in the server
        for expired in [now, earlier] {
            assert_eq!(
                guest_check(&guest(expired), &member, later, now),
                GuestCheck::Logout
            );
        }
        assert_eq!(guest_check(&gone, &member, later, now), GuestCheck::Logout);
        assert_eq!(
            guest_check(&guest(later), &no_member, later, now),
            GuestCheck::Logout
        );

        // A full account now: never a `Logout`, with or without a member row
        assert_eq!(guest_check(&upgraded, &member, later, now), GuestCheck::Close);
        assert_eq!(
            guest_check(&upgraded, &no_member, later, now),
            GuestCheck::Close
        );
        assert_eq!(
            guest_check(&upgraded, &member, earlier, now),
            GuestCheck::Close
        );

        // The database did not answer: nobody is signed out; the
        // connection is only kept while its known expiry is ahead
        assert_eq!(guest_check(&unread, &member, later, now), GuestCheck::Retry);
        assert_eq!(guest_check(&unread, &no_member, later, now), GuestCheck::Retry);
        for known in [now, earlier] {
            assert_eq!(guest_check(&unread, &member, known, now), GuestCheck::Close);
        }
    }

    #[test]
    fn guest_check_delay_is_the_expiry_capped_by_the_recheck() {
        let now = at(1_000_000);
        let recheck = Duration::from_secs(300);

        // Far away: the recheck interval
        assert_eq!(guest_check_delay(at(900_000_000), now, recheck), recheck);
        assert_eq!(
            guest_check_delay(tomorrow(), Timestamp::now_utc(), GUEST_RECHECK),
            GUEST_RECHECK
        );

        // Close: just past the expiry
        assert_eq!(
            guest_check_delay(at(1_010_000), now, recheck),
            Duration::from_secs(10) + GUEST_CHECK_SLACK
        );

        // Already past: at once, bar the slack
        assert_eq!(guest_check_delay(now, now, recheck), GUEST_CHECK_SLACK);
        assert_eq!(guest_check_delay(at(0), now, recheck), GUEST_CHECK_SLACK);

        // Never longer than the recheck, however short that is
        let short = Duration::from_millis(100);
        assert_eq!(guest_check_delay(at(900_000_000), now, short), short);
        assert_eq!(guest_check_delay(at(0), now, short), short);
    }

    /// No pings and no idle drop, so only the guest check can end the worker
    const QUIET_KEEP_ALIVE: KeepAlive = KeepAlive {
        ping_interval: Duration::from_secs(3600),
        idle_timeout: Duration::from_secs(3600),
        send_timeout: Duration::from_secs(1),
    };

    async fn leaked_db() -> &'static Database {
        Box::leak(Box::new(
            DatabaseInfo::Reference.connect().await.expect("database"),
        ))
    }

    /// A guest connection that believes it expires at `expires_at` and
    /// looks again every 100 ms
    fn watch(expires_at: Timestamp) -> GuestWatch {
        GuestWatch {
            expires_at,
            server: SERVER_ID.to_string(),
            recheck: Duration::from_millis(100),
        }
    }

    /// Run the worker for `SELF_ID` as a guest connection that still
    /// believes it has a day left; how long it ran (`None` if it was still
    /// running after `limit`) and the text frames the client got
    async fn run_guest_worker(
        db: &'static Database,
        limit: Duration,
    ) -> (Option<Duration>, Vec<String>) {
        let (server, mut client, addr) = tcp_pair().await;
        let (ran, _signals) = run_worker_as(
            db,
            SELF_ID,
            Some(watch(tomorrow())),
            server,
            addr,
            limit,
            QUIET_KEEP_ALIVE,
            HashSet::new(),
            Duration::ZERO,
        )
        .await;

        (ran, text_frames(&mut client).await)
    }

    /// The text frames `client` gets until the socket closes or goes quiet
    async fn text_frames(client: &mut WebSocketStream<Compat<TcpStream>>) -> Vec<String> {
        let mut frames = vec![];
        while let Ok(Some(Ok(message))) =
            tokio::time::timeout(Duration::from_millis(500), client.next()).await
        {
            if let Message::Text(text) = message {
                frames.push(text);
            }
        }
        frames
    }

    fn is_logout(frame: &String) -> bool {
        frame.contains(r#""type":"Logout""#)
    }

    /// The expiry was lowered in the database after the connection was set
    /// up (the guest was removed, or its server stopped taking guests): the
    /// next look finds it, sends `Logout` and ends the worker, long before
    /// the expiry the connection knew.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn guest_worker_logs_out_once_the_stored_expiry_is_lowered() {
        let db = leaked_db().await;
        db.insert_user(&user_row(Some(at(0))))
            .await
            .expect("insert user");
        db.insert_or_merge_member(&member_row(None))
            .await
            .expect("insert member");

        let (ran, frames) = run_guest_worker(db, Duration::from_secs(5)).await;
        let ran = ran.expect("the worker kept a guest whose time is up");
        assert!(ran < Duration::from_secs(3), "took {ran:?}");
        assert!(frames.iter().any(is_logout), "no Logout: {frames:?}");
    }

    /// The user row is gone, or the guest is no longer in its server: the
    /// same ending.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn guest_worker_logs_out_when_the_user_or_the_membership_is_gone() {
        // No user row at all
        let db = leaked_db().await;
        let (ran, frames) = run_guest_worker(db, Duration::from_secs(5)).await;
        assert!(ran.is_some(), "the worker kept a guest with no user row");
        assert!(frames.iter().any(is_logout), "no Logout: {frames:?}");

        // A live guest row, but no member row
        let db = leaked_db().await;
        db.insert_user(&user_row(Some(tomorrow())))
            .await
            .expect("insert user");
        let (ran, frames) = run_guest_worker(db, Duration::from_secs(5)).await;
        assert!(ran.is_some(), "the worker kept a guest with no member row");
        assert!(frames.iter().any(is_logout), "no Logout: {frames:?}");
    }

    /// The guest became a full account: the worker ends, and nothing is
    /// sent. A `Logout` here would sign the new account out on the client.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn upgraded_guest_worker_closes_without_a_frame() {
        let db = leaked_db().await;
        db.insert_user(&user_row(None)).await.expect("insert user");
        db.insert_or_merge_member(&member_row(None))
            .await
            .expect("insert member");

        let (ran, frames) = run_guest_worker(db, Duration::from_secs(5)).await;
        let ran = ran.expect("the worker kept a connection that is no longer a guest's");
        assert!(ran < Duration::from_secs(3), "took {ran:?}");
        assert!(frames.is_empty(), "a frame was sent: {frames:?}");
    }

    /// Control for the three tests above: a guest with time left, still in
    /// its server, is looked at several times and kept.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn live_guest_worker_is_kept() {
        let db = leaked_db().await;
        db.insert_user(&user_row(Some(tomorrow())))
            .await
            .expect("insert user");
        db.insert_or_merge_member(&member_row(None))
            .await
            .expect("insert member");

        let (ran, frames) = run_guest_worker(db, Duration::from_millis(800)).await;
        assert!(ran.is_none(), "a live guest was dropped after {ran:?}");
        assert!(frames.is_empty(), "a frame was sent: {frames:?}");
    }

    /// The worker answers a guest's `Ping` and drops its end-to-end
    /// encryption frame without an answer. Control: the same frames from a
    /// connection that is not a guest's get the challenge (this needs
    /// `features.e2ee_enabled`, which the shipped configuration turns on).
    #[tokio::test]
    async fn guest_worker_ignores_e2ee_frames() {
        for guest in [true, false] {
            let db = leaked_db().await;
            let (server, mut client, addr) = tcp_pair().await;

            for frame in [
                r#"{"type":"E2EERequestChallenge","device_id":"device"}"#,
                r#"{"type":"Ping","data":0}"#,
            ] {
                client
                    .send(Message::Text(frame.to_string()))
                    .await
                    .expect("client send");
            }

            // Never looked at again within this test
            let watch = guest.then(|| GuestWatch {
                recheck: Duration::from_secs(3600),
                ..watch(tomorrow())
            });
            let (ran, _signals) = run_worker_as(
                db,
                SELF_ID,
                watch,
                server,
                addr,
                Duration::from_millis(500),
                QUIET_KEEP_ALIVE,
                HashSet::new(),
                Duration::ZERO,
            )
            .await;
            assert!(ran.is_none(), "guest={guest}: the worker left after {ran:?}");

            let frames = text_frames(&mut client).await;
            let ponged = frames.iter().any(|f| f.contains(r#""type":"Pong""#));
            let challenged = frames
                .iter()
                .any(|f| f.contains(r#""type":"E2EEChallenge""#));
            assert!(ponged, "guest={guest}: Ping went unanswered: {frames:?}");
            assert_eq!(challenged, !guest, "guest={guest}: {frames:?}");
        }
    }

    // ====================================================================
    // E2EE device claim and acknowledgement, as the worker decides them
    // (multi-device D4/D8), over the in-memory lock and the Reference DB
    // ====================================================================

    mod e2ee_claims {
        use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
        use ed25519_dalek::{Signer, SigningKey};
        use revolt_database::{
            iso8601_timestamp::Timestamp, Database, DatabaseInfo, E2EEEnvelope, E2EEIdentity,
            E2EERemovedDevice, E2EESignedKey,
        };

        use super::super::{decide_claim, e2ee_ack, ClaimOutcome, E2EE_MAX_ACK_BATCH};
        use crate::e2ee_claim_lock::{
            fake::FakeLock, lock_key, ConnectionClaim, REASON_HELD_ELSEWHERE, REASON_REMOVED,
        };

        use std::time::Duration;

        const USER: &str = "U";
        const TTL: Duration = Duration::from_secs(150);
        const NONCE: &str = "bm9uY2U";

        async fn reference() -> Database {
            DatabaseInfo::Reference.connect().await.expect("database")
        }

        /// One connection of `session`, with its proven device
        struct Conn {
            session: String,
            claim: ConnectionClaim<FakeLock>,
            proven: Option<String>,
        }

        impl Conn {
            fn new(lock: &FakeLock, session: &str, conn_id: &str) -> Conn {
                Conn {
                    session: session.to_string(),
                    claim: ConnectionClaim::with_conn_id(lock.clone(), USER, session, conn_id, TTL),
                    proven: None,
                }
            }

            /// A connection with the claim lock switched off
            fn lock_off(lock: &FakeLock, session: &str, conn_id: &str) -> Conn {
                let mut conn = Conn::new(lock, session, conn_id);
                conn.claim = conn.claim.lock_enabled(false);
                conn
            }

            /// `E2EEProveDevice` for `device` with `signature`, against a
            /// pending challenge for `challenged` (none when `None`)
            async fn prove(
                &mut self,
                db: &Database,
                lock: &FakeLock,
                challenged: Option<&str>,
                device: &str,
                signature: &str,
            ) -> ClaimOutcome {
                let challenge = challenged.map(|device| (device.to_string(), NONCE.to_string()));
                decide_claim(
                    db,
                    &mut self.claim,
                    &mut self.proven,
                    USER,
                    &self.session,
                    challenge,
                    device,
                    signature,
                    lock.now(),
                )
                .await
            }

            /// A valid `E2EEProveDevice` for `device`
            async fn prove_valid(
                &mut self,
                db: &Database,
                lock: &FakeLock,
                device: &Device,
            ) -> ClaimOutcome {
                let signature = device.proof(&self.session, NONCE);
                self.prove(db, lock, Some(&device.id), &device.id, &signature)
                    .await
            }

            async fn ack(&self, db: &Database, ids: &[String]) -> bool {
                e2ee_ack(db, &self.claim, USER, &self.session, self.proven.as_deref(), ids).await
            }
        }

        /// A device row with a real identity key
        struct Device {
            id: String,
            key: SigningKey,
        }

        impl Device {
            /// A device whose row (bound to `session`) is stored when `stored`
            async fn new(db: &Database, session: &str, stored: bool) -> Device {
                let device = Device {
                    id: format!("{:032x}", rand::random::<u128>()),
                    key: SigningKey::from_bytes(&rand::random::<[u8; 32]>()),
                };
                if stored {
                    db.insert_e2ee_identity(&E2EEIdentity {
                        id: E2EEIdentity::composite_id(USER, &device.id),
                        user_id: USER.to_string(),
                        device_id: device.id.clone(),
                        protocol_version: 1,
                        ed25519_key: STANDARD_NO_PAD.encode(device.key.verifying_key().as_bytes()),
                        curve25519_key: STANDARD_NO_PAD.encode([7u8; 32]),
                        signature: String::new(),
                        fallback_key: E2EESignedKey {
                            key_id: "f0".to_string(),
                            key: STANDARD_NO_PAD.encode([8u8; 32]),
                            signature: String::new(),
                        },
                        previous_fallback_key: None,
                        created_at: Timestamp::now_utc(),
                        last_seen_at: Timestamp::now_utc(),
                        last_session_id: session.to_string(),
                        features: 0,
                        features_signature: None,
                    })
                    .await
                    .expect("insert identity");
                }
                device
            }

            /// The claim proof this device's key makes for `session`
            fn proof(&self, session: &str, nonce: &str) -> String {
                let payload = E2EEIdentity::claim_payload(&self.id, session, nonce);
                STANDARD_NO_PAD.encode(self.key.sign(payload.as_bytes()).to_bytes())
            }

            fn key(&self) -> String {
                lock_key(USER, &self.id)
            }

            async fn bound(&self, db: &Database) -> String {
                db.fetch_e2ee_identity(USER, &self.id)
                    .await
                    .expect("row")
                    .last_session_id
            }

            /// Queue one envelope for this device; its id
            async fn queue(&self, db: &Database) -> String {
                let id = ulid::Ulid::new().to_string();
                let envelope: E2EEEnvelope = serde_json::from_value(serde_json::json!({
                    "_id": id,
                    "recipient_user_id": USER,
                    "recipient_device_id": self.id,
                    "sender_user_id": "P",
                    "sender_device_id": "p".repeat(32),
                    "protocol_version": 1,
                    "sequence": 0,
                    "ciphertext": "Y2lwaGVy",
                    "timestamp": "1970-01-01T00:00:00.000Z"
                }))
                .expect("envelope");
                db.insert_e2ee_envelopes(&[envelope]).await.expect("queue");
                id
            }

            async fn queued(&self, db: &Database) -> u64 {
                db.count_e2ee_envelopes(USER, &self.id).await.expect("count")
            }
        }

        fn refused(reason: Option<&'static str>) -> ClaimOutcome {
            ClaimOutcome {
                accepted: false,
                reason,
                drain: false,
            }
        }

        const ACCEPTED: ClaimOutcome = ClaimOutcome {
            accepted: true,
            reason: None,
            drain: true,
        };

        /// D4 / audit m4: once another SESSION took the device over, an ack
        /// from a connection that proved it earlier deletes nothing, whether
        /// the lock or (with no lock) the row names the new session
        #[tokio::test]
        async fn d4_worker_ack_after_another_session_took_over_leaves_the_envelope() {
            let db = reference().await;
            let lock = FakeLock::new();
            let device = Device::new(&db, "S1", true).await;
            let mut old = Conn::new(&lock, "S1", "a");
            let mut new = Conn::new(&lock, "S2", "b");

            assert_eq!(old.prove_valid(&db, &lock, &device).await, ACCEPTED);
            let first = device.queue(&db).await;

            // The old connection's lock lapsed and S2 claimed the device
            lock.advance(TTL);
            assert_eq!(new.prove_valid(&db, &lock, &device).await, ACCEPTED);
            assert_eq!(device.bound(&db).await, "S2");

            assert!(!old.ack(&db, &[first.clone()]).await);
            assert_eq!(device.queued(&db).await, 1, "the stale ack deleted the envelope");

            // With no lock at all the row decides, and it names S2
            lock.remove(&device.key());
            assert!(!old.ack(&db, &[first.clone()]).await);
            assert_eq!(device.queued(&db).await, 1, "the stale ack deleted the envelope");

            // The holder's ack does delete, bounded per frame
            let mut ids = vec![first];
            for _ in 0..E2EE_MAX_ACK_BATCH {
                ids.push(device.queue(&db).await);
            }
            assert!(new.ack(&db, &ids).await);
            assert_eq!(device.queued(&db).await, 1, "one past the batch bound");
        }

        /// D4: a claim refused as `held_elsewhere` drains nothing, rebinds
        /// nothing, and ends this connection's rights on the device it
        /// proved before. An unproven claim never drains either, even while
        /// this connection holds the device's lock
        #[tokio::test]
        async fn d4_worker_refused_claim_drains_nothing_and_clears_the_proven_device() {
            let db = reference().await;
            let lock = FakeLock::new();
            let ours = Device::new(&db, "S1", true).await;
            let theirs = Device::new(&db, "S2", true).await;
            let mut conn = Conn::new(&lock, "S1", "a");

            assert_eq!(conn.prove_valid(&db, &lock, &ours).await, ACCEPTED);
            assert_eq!(conn.proven.as_deref(), Some(ours.id.as_str()));
            let envelope = ours.queue(&db).await;
            theirs.queue(&db).await;

            lock.put(&theirs.key(), "S2:x", TTL);
            assert_eq!(
                conn.prove_valid(&db, &lock, &theirs).await,
                refused(Some(REASON_HELD_ELSEWHERE))
            );
            assert_eq!(conn.proven, None, "the refused claim left the old device proven");
            assert_eq!(theirs.bound(&db).await, "S2", "a refused claim rebound the device");
            assert_eq!(lock.get(&theirs.key()).as_deref(), Some("S2:x"));
            assert_eq!(lock.get(&ours.key()), None, "the old device's lock was kept");

            // The old device's queue is out of reach now, though its row
            // still names this session
            assert!(!conn.ack(&db, &[envelope.clone()]).await);
            assert_eq!(ours.queued(&db).await, 1);
            assert_eq!(theirs.queued(&db).await, 1);

            // An unproven claim while holding the device's lock
            assert_eq!(conn.prove_valid(&db, &lock, &ours).await, ACCEPTED);
            let bad = theirs.proof("S1", NONCE);
            assert_eq!(
                conn.prove(&db, &lock, Some(&ours.id), &ours.id, &bad).await,
                refused(None)
            );
            assert_eq!(ours.queued(&db).await, 1);
        }

        /// D4: the lock is consulted only after a VALID proof, so a keyless
        /// token learns nothing about where a device is live: every
        /// unproven claim is the same bare refusal whether or not another
        /// session holds the device, and never reaches the lock
        #[tokio::test]
        async fn d4_worker_bad_proof_never_touches_the_lock() {
            let db = reference().await;
            let lock = FakeLock::new();
            let device = Device::new(&db, "S2", true).await;
            let other = Device::new(&db, "S1", true).await;
            let stranger = SigningKey::from_bytes(&[9u8; 32]);
            let mut conn = Conn::new(&lock, "S1", "a");

            let wrong_key = {
                let payload = E2EEIdentity::claim_payload(&device.id, "S1", NONCE);
                STANDARD_NO_PAD.encode(stranger.sign(payload.as_bytes()).to_bytes())
            };
            let (claimed, elsewhere) = (Some(device.id.as_str()), Some(other.id.as_str()));
            let cases: [(&str, Option<&str>, String); 6] = [
                ("another key", claimed, wrong_key),
                ("another nonce", claimed, device.proof("S1", "b3RoZXI")),
                ("another session", claimed, device.proof("S2", NONCE)),
                ("not base64", claimed, "!!!".to_string()),
                ("challenge for another device", elsewhere, device.proof("S1", NONCE)),
                ("no challenge", None, device.proof("S1", NONCE)),
            ];

            for held in [false, true] {
                if held {
                    lock.put(&device.key(), "S2:x", TTL);
                }
                for (name, challenged, signature) in &cases {
                    let outcome = conn
                        .prove(&db, &lock, *challenged, &device.id, signature)
                        .await;
                    assert_eq!(outcome, refused(None), "{name}, held={held}");
                    assert_eq!(lock.acquires(), 0, "{name}, held={held}: reached the lock");
                    assert_eq!(conn.proven, None, "{name}");
                    assert_eq!(device.bound(&db).await, "S2", "{name}");
                }
            }
            assert_eq!(lock.get(&device.key()).as_deref(), Some("S2:x"));

            // The same proof with the right key does reach it
            assert_eq!(
                conn.prove_valid(&db, &lock, &device).await,
                refused(Some(REASON_HELD_ELSEWHERE))
            );
            assert_eq!(lock.acquires(), 1);
        }

        /// Addendum A3(b): with the lock switched off, a verified claim is
        /// accepted even while another session holds the lock, no lock is
        /// written, and an ack counts only from the session the row is
        /// bound to: one from any other session is dropped, and a lock left
        /// in Redis naming it changes nothing
        #[tokio::test]
        async fn lock_off_worker_accepts_and_gates_acks_on_the_binding() {
            let db = reference().await;
            let lock = FakeLock::new();
            let device = Device::new(&db, "S2", true).await;
            lock.put(&device.key(), "S2:x", TTL);
            let mut first = Conn::lock_off(&lock, "S1", "a");
            let mut second = Conn::lock_off(&lock, "S2", "b");

            assert_eq!(first.prove_valid(&db, &lock, &device).await, ACCEPTED);
            assert_eq!(device.bound(&db).await, "S1");
            assert_eq!(lock.get(&device.key()).as_deref(), Some("S2:x"), "a lock was written");

            // The other session claims it back; the first one's ack is dropped
            assert_eq!(second.prove_valid(&db, &lock, &device).await, ACCEPTED);
            assert_eq!(device.bound(&db).await, "S2");
            let envelope = device.queue(&db).await;
            assert!(!first.ack(&db, &[envelope.clone()]).await);
            assert_eq!(device.queued(&db).await, 1, "an unbound session's ack deleted it");

            // A stale lock naming the first session grants it nothing
            lock.put(&device.key(), "S1:a", TTL);
            assert!(!first.ack(&db, &[envelope.clone()]).await);
            assert_eq!(device.queued(&db).await, 1, "a stale lock granted ack rights");
            assert_eq!(lock.calls(), 0, "the switched-off worker used the lock");

            // The bound session's ack is honoured
            assert!(second.ack(&db, &[envelope]).await);
            assert_eq!(device.queued(&db).await, 0);
            assert_eq!(lock.calls(), 0, "the switched-off worker used the lock");
        }

        /// D8: `reason: "removed"` only when the claimed device's row is
        /// missing AND the device has a tombstone, for a challenge issued
        /// for that device
        #[tokio::test]
        async fn d8_worker_removed_reason_only_for_a_missing_tombstoned_row() {
            let db = reference().await;
            let lock = FakeLock::new();
            let removed = Device::new(&db, "S1", false).await;
            let missing = Device::new(&db, "S1", false).await;
            let present = Device::new(&db, "S1", true).await;
            for device in [&removed, &present] {
                db.upsert_e2ee_removed_device(&E2EERemovedDevice::new(
                    USER,
                    &device.id,
                    Timestamp::now_utc(),
                ))
                .await
                .expect("tombstone");
            }
            let mut conn = Conn::new(&lock, "S1", "a");

            assert_eq!(
                conn.prove_valid(&db, &lock, &removed).await,
                refused(Some(REASON_REMOVED))
            );
            assert_eq!(conn.prove_valid(&db, &lock, &missing).await, refused(None));

            // A row that still exists is judged on its proof, tombstone or not
            let bad = missing.proof("S1", NONCE);
            assert_eq!(
                conn.prove(&db, &lock, Some(&present.id), &present.id, &bad).await,
                refused(None)
            );

            // Without a challenge for that device there is no verdict at all
            let proof = removed.proof("S1", NONCE);
            assert_eq!(
                conn.prove(&db, &lock, Some(&present.id), &removed.id, &proof).await,
                refused(None)
            );
            assert_eq!(conn.prove(&db, &lock, None, &removed.id, &proof).await, refused(None));
            assert_eq!(lock.acquires(), 0);
        }
    }
}
