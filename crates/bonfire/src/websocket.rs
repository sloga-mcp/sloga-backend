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
    account_admits_session,
    events::{client::EventV1, server::ClientMessage},
    iso8601_timestamp::Timestamp,
    voice::remote_control::remote_control_active_snapshot,
    Account, Database, Member, Session, User, UserHint,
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

/// Tell the client it is signed out. The caller ends the connection next,
/// whether or not the frame got through.
async fn send_logout(
    write: &Mutex<WsWriter>,
    config: &ProtocolConfiguration,
    limit: Duration,
    addr: SocketAddr,
) {
    let sent = send_bounded(
        &mut *write.lock().await,
        config.encode(&EventV1::Logout),
        limit,
    )
    .await;
    if matches!(sent, Sent::TimedOut) {
        slow_reader(addr);
    }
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

/// The topic every privileged connection is subscribed to
const GLOBAL_TOPIC: &str = "global";

/// Whether `event` is passed on to clients when it arrives on
/// `GLOBAL_TOPIC`: new reports, and nothing else
fn global_topic_forwards(event: &EventV1) -> bool {
    matches!(event, EventV1::ReportCreate(_))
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

/// The longest any connection goes without its sign-in being read again
const AUTH_RECHECK: Duration = Duration::from_secs(300);

/// How long after connecting the worker first reads a connection's sign-in
/// again. Short, because the look that follows the first subscribe may have
/// got no answer, and then this one is the first to decide.
const AUTH_FIRST_CHECK: Duration = Duration::from_secs(30);

/// Added on top of `AUTH_FIRST_CHECK` and of `AUTH_RECHECK`, a different
/// amount for each connection, so that connections made together do not all
/// read at the same moment
const AUTH_RECHECK_JITTER: Duration = Duration::from_secs(60);

/// When a sign-in check that could not read the database is tried again
const AUTH_CHECK_RETRY: Duration = Duration::from_secs(30);

/// Bound on the reads of one sign-in check. The worker answers no client
/// ping while a look runs, and the client gives up on a pong after 10 s.
const AUTH_CHECK_DEADLINE: Duration = Duration::from_secs(5);

/// Bound on the sign-in check that follows the first subscribe
const POST_SUBSCRIBE_DEADLINE: Duration = Duration::from_secs(10);

/// What the worker keeps to check that a connection is still signed in
#[derive(Clone, Debug)]
struct AuthWatch {
    /// Set for a bot socket only: it has no session row and is looked up by token
    bot_token: Option<String>,
    /// How long after connecting the first look comes (already includes
    /// this socket's jitter)
    first: Duration,
    /// How long between looks after that (already includes this socket's
    /// jitter)
    recheck: Duration,
    /// When a look that could not read the database is tried again
    retry: Duration,
}

/// What the worker keeps for a connection that came in with `token` under
/// `session_id`. A bot has no session row (its session id is empty) and is
/// looked up by its token instead. `jitter` is this connection's own share
/// of `AUTH_RECHECK_JITTER`, the same on the first look and on later ones.
fn auth_watch_for(session_id: &str, token: &str, jitter: Duration) -> AuthWatch {
    AuthWatch {
        bot_token: session_id.is_empty().then(|| token.to_string()),
        first: AUTH_FIRST_CHECK + jitter,
        recheck: AUTH_RECHECK + jitter,
        retry: AUTH_CHECK_RETRY,
    }
}

/// What a fresh look at a connection's sign-in decides
#[derive(Debug, PartialEq, Eq)]
enum SocketCheck {
    /// Still signed in
    Keep,
    /// No longer signed in: send `Logout`, then close
    Logout,
    /// The database did not answer. Nobody is signed out over that.
    Retry,
}

/// Decide what happens to an ordinary connection from a fresh read of its
/// session row and of its account row.
///
/// - The session row is gone, or belongs to someone else: `Logout`.
/// - The session row could not be read: `Retry`, whatever the account says.
/// - The account row is gone, or no longer lets its sessions in
///   (`account_admits_session`): `Logout`.
/// - The account row could not be read: `Retry`.
fn still_allowed(
    session: &revolt_result::Result<Session>,
    account: &revolt_result::Result<Account>,
    user_id: &str,
) -> SocketCheck {
    match session {
        Ok(session) if session.user_id != user_id => return SocketCheck::Logout,
        Ok(_) => {}
        Err(err) if matches!(err.error_type, ErrorType::UnknownUser) => return SocketCheck::Logout,
        Err(_) => return SocketCheck::Retry,
    }

    match account {
        Ok(account) if account_admits_session(account) => SocketCheck::Keep,
        Ok(_) => SocketCheck::Logout,
        Err(err) if matches!(err.error_type, ErrorType::UnknownUser) => SocketCheck::Logout,
        Err(_) => SocketCheck::Retry,
    }
}

/// Decide what happens to a bot connection from a fresh lookup of its
/// token. A refusal the door would answer (`auth_refusal_frame`) or a token
/// that now finds someone else is `Logout`; any other failure is `Retry`.
fn bot_still_allowed(found: &revolt_result::Result<(User, String)>, user_id: &str) -> SocketCheck {
    match found {
        Ok((user, _)) if user.id == user_id => SocketCheck::Keep,
        Ok(_) => SocketCheck::Logout,
        Err(err) if auth_refusal_frame(err).is_some() => SocketCheck::Logout,
        Err(_) => SocketCheck::Retry,
    }
}

/// Decide what happens to a connection from the token lookup made right
/// after its first subscribe; `None` when the lookup ran out of time.
///
/// - The same user and the same session (both empty for a bot): `Keep`.
/// - Someone else, another session, or a refusal the door would answer
///   (`auth_refusal_frame`): `Logout`.
/// - Any other failure, or no answer in time: `Retry`. The listener keeps
///   the connection, and the worker's first look decides.
fn post_subscribe_check(
    found: Option<&revolt_result::Result<(User, String)>>,
    user_id: &str,
    session_id: &str,
) -> SocketCheck {
    match found {
        Some(Ok((user, session))) if user.id == user_id && session == session_id => {
            SocketCheck::Keep
        }
        Some(Ok(_)) => SocketCheck::Logout,
        Some(Err(err)) if auth_refusal_frame(err).is_some() => SocketCheck::Logout,
        Some(Err(_)) | None => SocketCheck::Retry,
    }
}

/// What a look made under a deadline decides: its own answer, or `Retry`
/// when the deadline passed first (`None`). Nobody is signed out because
/// the database was slow.
fn look_in_time(found: Option<SocketCheck>) -> SocketCheck {
    found.unwrap_or(SocketCheck::Retry)
}

/// One look at whether a connection is still signed in. Its reads share one
/// deadline, and running out of time is `Retry` (`look_in_time`).
async fn auth_check(
    db: &Database,
    watch: &AuthWatch,
    user_id: &str,
    session_id: &str,
) -> SocketCheck {
    let look = async {
        match &watch.bot_token {
            Some(token) => {
                let found = User::from_token_for_events(db, token, UserHint::Bot).await;
                bot_still_allowed(&found, user_id)
            }
            None => {
                let session = db.fetch_session(session_id).await;
                let account = db.fetch_account(user_id).await;
                still_allowed(&session, &account, user_id)
            }
        }
    };

    let found = tokio::time::timeout(AUTH_CHECK_DEADLINE, look).await;
    look_in_time(found.ok())
}

/// When the worker's check timer fires next: at the earlier of its two
/// looks, or never when it has neither
fn next_check(
    auth: Option<tokio::time::Instant>,
    guest: Option<tokio::time::Instant>,
) -> Option<tokio::time::Instant> {
    match (auth, guest) {
        (Some(auth), Some(guest)) => Some(auth.min(guest)),
        (auth, guest) => auth.or(guest),
    }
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
    // `guest_check`. That is on top of the look every connection gets.
    let guest_watch = user.guest.as_ref().map(|guest| GuestWatch {
        expires_at: guest.expires_at,
        server: guest.server.clone(),
        recheck: GUEST_RECHECK,
    });

    // Every connection has its sign-in read again while it lives: see
    // `still_allowed`. A bot is looked up by its token instead: see
    // `auth_watch_for`.
    let auth_watch = {
        // `ThreadRng` is not Send: draw the value before any await.
        use rand::Rng;
        let jitter_ms = rand::thread_rng().gen_range(0..=AUTH_RECHECK_JITTER.as_millis() as u64);

        auth_watch_for(&session_id, token, Duration::from_millis(jitter_ms))
    };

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
            token,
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
            Some(auth_watch),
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
    token: &str,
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
        token,
        topic_signal_r,
        kill_signal_r,
        write,
    )
    .await;
    kill_signal_s.send(()).await.ok();
}

#[allow(clippy::too_many_arguments)]
async fn listener(
    db: &'static Database,
    state: &mut State,
    addr: SocketAddr,
    config: &ProtocolConfiguration,
    token: &str,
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

    // Whether the sign-in has been read again since the first subscribe
    let mut checked_after_subscribe = false;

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
                // Not held across the lookup below
                drop(subscribed);

                #[cfg(debug_assertions)]
                info!("{addr:?} has reset their subscriptions");

                // The token was checked before Ready was built, and nothing
                // was subscribed until now. Read it once more now that
                // events arrive, and require the same user and session.
                if !checked_after_subscribe {
                    checked_after_subscribe = true;

                    let found = tokio::time::timeout(
                        POST_SUBSCRIBE_DEADLINE,
                        User::from_token_for_events(db, token, UserHint::Any),
                    )
                    .await;

                    match post_subscribe_check(
                        found.as_ref().ok(),
                        &state.cache.user_id,
                        &state.session_id,
                    ) {
                        SocketCheck::Keep => {}
                        SocketCheck::Logout => {
                            info!("User {addr:?} is no longer signed in, logging it out");
                            send_logout(write, config, SEND_TIMEOUT, addr).await;
                            break 'out;
                        }
                        // The connection is kept. It has been sent Ready, so
                        // a client closed here connects again at once, and
                        // would keep doing so for as long as the database
                        // is slow. The worker's first look follows shortly.
                        SocketCheck::Retry => {
                            warn!(
                                "User {addr:?} could not be checked again, a periodic look decides"
                            );
                        }
                    }
                }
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

                let is_global = message.channel == GLOBAL_TOPIC;
                let length = message.value.as_bytes().map_or(0, |bytes| bytes.len());

                // A decoder's error text can quote the message, so it is
                // dropped here and not reported
                let event = match *REDIS_PAYLOAD_TYPE {
                    PayloadType::Json => message
                        .value
                        .as_str()
                        .and_then(|s| serde_json::from_str::<EventV1>(s.as_ref()).ok()),
                    PayloadType::Msgpack => message
                        .value
                        .as_bytes()
                        .and_then(|b| rmp_serde::from_slice::<EventV1>(b).ok()),
                    PayloadType::Bincode => message
                        .value
                        .as_bytes()
                        .and_then(|b| bincode::deserialize::<EventV1>(b).ok()),
                };

                let Some(mut event) = event else {
                    let err = format!(
                        "Failed to deserialise event for {}: {length} bytes",
                        message.channel
                    );

                    error!("{}", err);

                    // Shared by every privileged connection: one message
                    // that cannot be read must not close them all
                    if is_global {
                        sentry::capture_message(
                            "Failed to deserialise event for the global topic",
                            Level::Error,
                        );
                        continue;
                    }

                    sentry::capture_message(&err, Level::Error);
                    break 'out;
                };

                // Ahead of the rewrite below, which would turn an event that
                // is not passed on into a `Logout`
                if is_global && !global_topic_forwards(&event) {
                    warn!("Skipped an event that is not passed on from {}", message.channel);
                    continue;
                }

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
    auth: Option<AuthWatch>,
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
        auth,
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
    auth: Option<AuthWatch>,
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
    // least every `recheck`. `None` for everyone else.
    let mut guest_check_at = guest.as_ref().map(|watch| {
        tokio::time::Instant::now()
            + guest_check_delay(watch.expires_at, Timestamp::now_utc(), watch.recheck)
    });

    // When the connection's sign-in is next read again: `first` after
    // connecting, then every `recheck`. The first look comes early because
    // the listener's look after its first subscribe may have got no answer.
    // `None` only without a watch.
    let mut auth_check_at = auth
        .as_ref()
        .map(|watch| tokio::time::Instant::now() + watch.first);

    loop {
        let t1 = read.try_next().fuse();
        let t2 = kill_signal_r.recv().fuse();
        let t3 = ping.tick().fuse();
        let t4 = tokio::time::sleep_until(liveness.deadline().into()).fuse();
        // One timer serves both looks
        let check_due = next_check(auth_check_at, guest_check_at);
        let t5 = async move {
            match check_due {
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
                let fired = tokio::time::Instant::now();

                // The sign-in look first: once it says `Logout` there is
                // nothing left for the guest look to decide
                if let (Some(watch), Some(at)) = (auth.as_ref(), auth_check_at) {
                    if at <= fired {
                        match auth_check(db, watch, &user_id, &session_id).await {
                            SocketCheck::Keep => {
                                auth_check_at = Some(tokio::time::Instant::now() + watch.recheck);
                            }
                            SocketCheck::Retry => {
                                auth_check_at = Some(
                                    tokio::time::Instant::now() + watch.retry.min(watch.recheck),
                                );
                            }
                            SocketCheck::Logout => {
                                info!("User {addr:?} is no longer signed in, logging it out");

                                send_logout(write, config, keep_alive.send_timeout, addr).await;
                                return;
                            }
                        }
                    }
                }

                // The guest look, when its own time has come
                let guest_due = guest_check_at.is_some_and(|at| at <= fired);
                let Some(watch) = guest.as_mut().filter(|_| guest_due) else {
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

                        send_logout(write, config, keep_alive.send_timeout, addr).await;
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

    // Bulk fetch every TTL and value in one round trip. The value is the wait
    // the slot was taken for (see `util/slowmode.rs` in delta).
    let mut pipe = redis_kiss::redis::pipe();
    for channel_id in &channel_ids {
        let key = format!("slowmode:{}:{}", user_id, channel_id);
        pipe.ttl(&key).get(&key);
    }
    let slots: Vec<(i64, Option<u64>)> = pipe.query_async(&mut conn).await.unwrap_or_default();

    // Partition into alive/expired in one pass
    let mut slowmodes = vec![];
    let mut expired = vec![];
    for (channel_id, (ttl, held)) in channel_ids.iter().zip(slots.iter()) {
        if *ttl > 0 {
            let retry_after = *ttl as u64;
            slowmodes.push(v0::ChannelSlowmode {
                channel_id: channel_id.clone(),
                // A slot taken before the wait was stored holds `1`
                duration: held.unwrap_or(0).max(retry_after),
                retry_after,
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

    use revolt_database::{
        events::client::ReadyPayloadFields, Bot, Channel, DatabaseInfo, DeletionInfo, PartialBot,
    };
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

    /// The length of a wait comes from the slot; a slot taken before it was
    /// stored holds `1` and reports the seconds left
    #[tokio::test]
    async fn slowmodes_report_the_length_the_slot_was_taken_for() {
        let user = ulid::Ulid::new().to_string();
        let idx = format!("slowmode_idx:{user}");
        let slot = |channel: &str| format!("slowmode:{user}:{channel}");
        let mut conn = super::get_connection().await.expect("redis").into_inner();
        for (channel, value, ttl) in [("new", 21600, 21300), ("old", 1, 300)] {
            conn.set_ex::<_, _, ()>(slot(channel), value, ttl).await.unwrap();
            conn.sadd::<_, _, ()>(&idx, channel).await.unwrap();
        }
        conn.sadd::<_, _, ()>(&idx, "gone").await.unwrap();

        let mut found = super::fetch_user_slowmodes(&user).await.unwrap();
        let listed: Vec<String> = conn.smembers(&idx).await.unwrap();
        conn.del::<_, ()>(vec![idx.clone(), slot("new"), slot("old")])
            .await
            .unwrap();

        found.sort_by(|a, b| a.channel_id.cmp(&b.channel_id));
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].channel_id, "new");
        assert_eq!(found[0].duration, 21600);
        assert!((21298..=21300).contains(&found[0].retry_after));
        assert_eq!(found[1].channel_id, "old");
        assert_eq!(found[1].duration, found[1].retry_after);
        assert!(!listed.contains(&"gone".to_string()));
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
            db, "user", "session", None, None, server, addr, limit, keep_alive, subscribed, stall,
        )
        .await
    }

    /// As `run_worker_with`, on `db`, as `user_id` and under `session_id`;
    /// a guest connection when `guest` is set, and one whose sign-in is
    /// read again when `auth` is set
    #[allow(clippy::too_many_arguments)]
    async fn run_worker_as(
        db: &'static Database,
        user_id: &str,
        session_id: &str,
        guest: Option<GuestWatch>,
        auth: Option<AuthWatch>,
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
                session_id.to_string(),
                &config,
                topic_signal_s,
                kill_signal_r,
                read,
                &write,
                keep_alive,
                guest,
                auth,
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

    /// No pings and no idle drop, so only a check on the timer (the guest
    /// one or the sign-in one) can end the worker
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
            "session",
            Some(watch(tomorrow())),
            None,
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
                "session",
                watch,
                None,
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
    // Every connection: its sign-in is read again right after the first
    // subscribe, and then on a timer for as long as it lives
    // ====================================================================

    type SessionRead = revolt_result::Result<Session>;
    type AccountRead = revolt_result::Result<Account>;
    type TokenRead = revolt_result::Result<(User, String)>;

    /// The session row the sign-in tests run `SELF_ID` under
    const SESSION_ID: &str = "01SESSION0000000000000SELF";

    /// The token the bot in the bot tests connected with
    const BOT_TOKEN: &str = "bot-token-as-connected";

    /// A time far ahead, as it is stored
    const FAR_AHEAD: &str = "2100-01-01T00:00:00.000Z";

    /// How long the worker tests leave a connection's rows alone before
    /// changing them: time for a look or two that keeps it
    const UNDISTURBED: Duration = Duration::from_millis(250);

    /// No deletion, as it is stored
    fn no_deletion() -> serde_json::Value {
        serde_json::Value::Null
    }

    /// A deletion the owner asked for and has not confirmed, as it is stored
    fn deletion_waiting() -> serde_json::Value {
        serde_json::json!({
            "status": "WaitingForVerification",
            "token": "deletion-token",
            "expiry": FAR_AHEAD,
        })
    }

    /// A deletion the owner confirmed, as it is stored
    fn deletion_scheduled() -> serde_json::Value {
        serde_json::json!({ "status": "Scheduled", "after": FAR_AHEAD })
    }

    /// A deletion that was carried out, as it is stored
    fn deletion_done() -> serde_json::Value {
        serde_json::json!({ "status": "Deleted" })
    }

    /// The account row of `SELF_ID`. Deserialized, so that fields with a
    /// default can be left out.
    fn account_row(disabled: bool, deletion: serde_json::Value) -> Account {
        let address = format!("{}@example.test", SELF_ID.to_lowercase());
        serde_json::from_value(serde_json::json!({
            "_id": SELF_ID,
            "email": address,
            "email_normalised": address,
            "password": "hash",
            "disabled": disabled,
            "verification": { "status": "Verified" },
            "deletion": deletion,
            "mfa": { "totp_token": { "status": "Disabled" } },
        }))
        .expect("account")
    }

    /// The session row `SESSION_ID`, of `user_id`
    fn session_row(user_id: &str, guest: bool) -> Session {
        serde_json::from_value(serde_json::json!({
            "_id": SESSION_ID,
            "user_id": user_id,
            "token": "session-token",
            "name": "test",
            "last_seen": "1970-01-01T00:00:00.000Z",
            "guest": guest,
        }))
        .expect("session")
    }

    /// What a token lookup that found `user_id` under `session_id` gives
    fn token_found(user_id: &str, session_id: &str) -> TokenRead {
        let user = User {
            id: user_id.to_string(),
            ..Default::default()
        };
        Ok((user, session_id.to_string()))
    }

    /// Every pairing of what the session read and the account read can
    /// say.
    #[test]
    fn still_allowed_table() {
        use SocketCheck::{Keep, Logout, Retry};

        let own: SessionRead = Ok(session_row(SELF_ID, false));
        let foreign: SessionRead = Ok(session_row(FRIEND_ID, false));
        let no_session: SessionRead = Err(create_error!(UnknownUser));
        let session_unread: [SessionRead; 3] = [
            Err(create_error!(InternalError)),
            Err(revolt_result::create_database_error!("find_one", "sessions")),
            Err(create_error!(NotFound)),
        ];

        let plain: AccountRead = Ok(account_row(false, no_deletion()));
        let waiting: AccountRead = Ok(account_row(false, deletion_waiting()));
        let disabled: AccountRead = Ok(account_row(true, no_deletion()));
        let scheduled: AccountRead = Ok(account_row(false, deletion_scheduled()));
        let deleted: AccountRead = Ok(account_row(false, deletion_done()));
        let disabled_and_scheduled: AccountRead = Ok(account_row(true, deletion_scheduled()));
        let no_account: AccountRead = Err(create_error!(UnknownUser));
        let account_unread: [AccountRead; 3] = [
            Err(create_error!(InternalError)),
            Err(revolt_result::create_database_error!("find_one", "accounts")),
            Err(create_error!(NotFound)),
        ];

        // Prove the fixtures: each row is in the state its name says
        let state = |account: &AccountRead| {
            let account = account.as_ref().expect("an account");
            (account.disabled, account.deletion.clone())
        };
        assert_eq!(state(&plain), (false, None));
        assert!(matches!(
            state(&waiting),
            (false, Some(DeletionInfo::WaitingForVerification { .. }))
        ));
        assert_eq!(state(&disabled), (true, None));
        assert!(matches!(
            state(&scheduled),
            (false, Some(DeletionInfo::Scheduled { .. }))
        ));
        assert_eq!(state(&deleted), (false, Some(DeletionInfo::Deleted)));
        assert!(matches!(
            state(&disabled_and_scheduled),
            (true, Some(DeletionInfo::Scheduled { .. }))
        ));

        // The session row is there and is this user's: the account decides
        for (case, account, expected) in [
            ("in good standing", &plain, Keep),
            ("deletion not confirmed yet", &waiting, Keep),
            ("disabled", &disabled, Logout),
            ("deletion confirmed", &scheduled, Logout),
            ("deleted", &deleted, Logout),
            ("disabled, deletion confirmed", &disabled_and_scheduled, Logout),
            ("no account row", &no_account, Logout),
        ] {
            assert_eq!(still_allowed(&own, account, SELF_ID), expected, "{case}");
        }
        for unread in &account_unread {
            assert_eq!(still_allowed(&own, unread, SELF_ID), Retry, "{unread:?}");
        }

        let every_account: Vec<&AccountRead> = [
            &plain,
            &waiting,
            &disabled,
            &scheduled,
            &deleted,
            &disabled_and_scheduled,
            &no_account,
        ]
        .into_iter()
        .chain(account_unread.iter())
        .collect();

        for account in every_account {
            // No session row, or one that is someone else's: signed out,
            // whatever the account read says
            assert_eq!(
                still_allowed(&no_session, account, SELF_ID),
                Logout,
                "no session row, {account:?}"
            );
            assert_eq!(
                still_allowed(&foreign, account, SELF_ID),
                Logout,
                "session of another user, {account:?}"
            );

            // The session row could not be read: nobody is signed out,
            // and nobody counts as checked either
            for unread in &session_unread {
                assert_eq!(
                    still_allowed(unread, account, SELF_ID),
                    Retry,
                    "{unread:?}, {account:?}"
                );
            }
        }
    }

    /// A bot is kept while its token still finds it.
    #[test]
    fn bot_still_allowed_table() {
        assert_eq!(
            bot_still_allowed(&token_found(SELF_ID, ""), SELF_ID),
            SocketCheck::Keep
        );
        assert_eq!(
            bot_still_allowed(&token_found(FRIEND_ID, ""), SELF_ID),
            SocketCheck::Logout,
            "the token finds someone else"
        );

        // What the door answers with a frame ends the connection too
        for refusal in [
            create_error!(InvalidSession),
            create_error!(GuestsDisabled),
            create_error!(GuestNotAllowed),
        ] {
            assert!(auth_refusal_frame(&refusal).is_some());
            let found: TokenRead = Err(refusal);
            assert_eq!(
                bot_still_allowed(&found, SELF_ID),
                SocketCheck::Logout,
                "{found:?}"
            );
        }

        // Anything else may be the database: nobody is signed out
        for failure in [
            create_error!(InternalError),
            revolt_result::create_database_error!("find_one", "bots"),
            create_error!(NotFound),
        ] {
            let found: TokenRead = Err(failure);
            assert_eq!(
                bot_still_allowed(&found, SELF_ID),
                SocketCheck::Retry,
                "{found:?}"
            );
        }
    }

    /// The lookup after the first subscribe must find the same user under
    /// the same session.
    #[test]
    fn post_subscribe_check_table() {
        let check = |found: Option<&TokenRead>| post_subscribe_check(found, SELF_ID, SESSION_ID);

        assert_eq!(
            check(Some(&token_found(SELF_ID, SESSION_ID))),
            SocketCheck::Keep
        );
        assert_eq!(
            check(Some(&token_found(SELF_ID, "01SESSION000000000000OTHER"))),
            SocketCheck::Logout,
            "the same user under another session"
        );
        assert_eq!(
            check(Some(&token_found(FRIEND_ID, SESSION_ID))),
            SocketCheck::Logout,
            "another user under the same session"
        );
        assert_eq!(
            check(Some(&token_found(SELF_ID, ""))),
            SocketCheck::Logout,
            "a session token that now finds a bot"
        );

        // A bot has no session id on either side
        assert_eq!(
            post_subscribe_check(Some(&token_found(SELF_ID, "")), SELF_ID, ""),
            SocketCheck::Keep
        );
        assert_eq!(
            post_subscribe_check(Some(&token_found(SELF_ID, SESSION_ID)), SELF_ID, ""),
            SocketCheck::Logout,
            "a bot token that now finds a session"
        );

        // What the door answers with a frame
        for refusal in [
            create_error!(InvalidSession),
            create_error!(GuestsDisabled),
            create_error!(GuestNotAllowed),
        ] {
            let found: TokenRead = Err(refusal);
            assert_eq!(check(Some(&found)), SocketCheck::Logout, "{found:?}");
        }

        // The database did not answer, or not in time. The listener keeps
        // the connection on this answer and the worker's first look decides.
        for failure in [
            create_error!(InternalError),
            revolt_result::create_database_error!("find_one", "sessions"),
            create_error!(NotFound),
        ] {
            let found: TokenRead = Err(failure);
            assert_eq!(check(Some(&found)), SocketCheck::Retry, "{found:?}");
        }
        assert_eq!(check(None), SocketCheck::Retry, "the deadline passed");
    }

    /// A look that ran out of time decides nothing: it is tried again, and
    /// a look that answered in time is passed on as it is.
    #[test]
    fn look_in_time_table() {
        assert_eq!(look_in_time(None), SocketCheck::Retry, "the deadline passed");

        assert_eq!(look_in_time(Some(SocketCheck::Keep)), SocketCheck::Keep);
        assert_eq!(look_in_time(Some(SocketCheck::Logout)), SocketCheck::Logout);
        assert_eq!(look_in_time(Some(SocketCheck::Retry)), SocketCheck::Retry);
    }

    /// What `client()` hands the worker: a bot (no session id) is watched
    /// by its token and everyone else by their rows, and the first look
    /// comes early.
    #[test]
    fn auth_watch_for_table() {
        let jitter = Duration::from_secs(7);

        let bot = auth_watch_for("", BOT_TOKEN, jitter);
        assert_eq!(bot.bot_token.as_deref(), Some(BOT_TOKEN));

        let session = auth_watch_for(SESSION_ID, "session-token", jitter);
        assert_eq!(session.bot_token, None, "a session is read by its rows");

        for watch in [bot, session] {
            assert_eq!(watch.first, AUTH_FIRST_CHECK + jitter);
            assert_eq!(watch.recheck, AUTH_RECHECK + jitter);
            assert_eq!(watch.retry, AUTH_CHECK_RETRY);
        }

        // No jitter and all of it: the first look is the early one
        for jitter in [Duration::ZERO, AUTH_RECHECK_JITTER] {
            let watch = auth_watch_for(SESSION_ID, "session-token", jitter);
            assert_eq!(watch.first, AUTH_FIRST_CHECK + jitter);
            assert_eq!(watch.recheck, AUTH_RECHECK + jitter);
            assert!(watch.first < watch.recheck, "{watch:?}");
        }
    }

    /// The times the client depends on. The first look comes half a minute
    /// in, and one look is over in half the 10 s a client waits for a pong,
    /// because the worker answers no ping while it looks.
    #[test]
    fn sign_in_look_times() {
        assert_eq!(AUTH_FIRST_CHECK, Duration::from_secs(30));
        assert_eq!(AUTH_CHECK_DEADLINE, Duration::from_secs(5));
    }

    /// The one timer fires for whichever look is due first.
    #[test]
    fn check_timer_fires_at_the_earlier_look() {
        let sooner = tokio::time::Instant::now();
        let later = sooner + Duration::from_secs(1);

        assert_eq!(next_check(None, None), None);
        assert_eq!(next_check(Some(sooner), None), Some(sooner));
        assert_eq!(next_check(None, Some(later)), Some(later));
        assert_eq!(next_check(Some(sooner), Some(later)), Some(sooner));
        assert_eq!(next_check(Some(later), Some(sooner)), Some(sooner));
    }

    /// A connection whose sign-in is read again 100 ms after connecting
    /// and every 100 ms from then on; a bot's when `bot_token` is set
    fn auth_watch(bot_token: Option<&str>) -> AuthWatch {
        AuthWatch {
            bot_token: bot_token.map(str::to_string),
            first: Duration::from_millis(100),
            recheck: Duration::from_millis(100),
            retry: Duration::from_millis(100),
        }
    }

    /// Store `account`, and its deletion state too, which an insert leaves
    /// out; then check that the row reads back as given
    async fn plant_account(db: &Database, account: &Account) {
        db.insert_account(account).await.expect("insert account");
        if account.deletion.is_some() {
            db.set_account_deletion(&account.id, account.deletion.clone())
                .await
                .expect("set deletion");
        }

        let stored = db.fetch_account(&account.id).await.expect("account");
        assert_eq!(stored.disabled, account.disabled);
        assert_eq!(stored.deletion, account.deletion);
    }

    /// Store the session row `SESSION_ID` of `SELF_ID`
    async fn plant_session(db: &Database, guest: bool) {
        db.insert_session(&session_row(SELF_ID, guest))
            .await
            .expect("insert session");
    }

    /// Run the worker for `SELF_ID` under `session_id` with the given
    /// watches, while `meanwhile` runs beside it; how long it ran (`None`
    /// if it was still running after `limit`) and the text frames the
    /// client got
    async fn run_watched_worker<F>(
        db: &'static Database,
        session_id: &str,
        guest: Option<GuestWatch>,
        auth: AuthWatch,
        limit: Duration,
        meanwhile: F,
    ) -> (Option<Duration>, Vec<String>)
    where
        F: Future<Output = ()>,
    {
        let (server, mut client, addr) = tcp_pair().await;
        let run = run_worker_as(
            db,
            SELF_ID,
            session_id,
            guest,
            Some(auth),
            server,
            addr,
            limit,
            QUIET_KEEP_ALIVE,
            HashSet::new(),
            Duration::ZERO,
        );
        let ((ran, _signals), ()) = tokio::join!(run, meanwhile);

        (ran, text_frames(&mut client).await)
    }

    /// The worker ended by itself, after the rows were changed and well
    /// inside its limit, and the client was told it is signed out
    fn assert_logged_out_after_the_change(ran: Option<Duration>, frames: &[String]) {
        let ran = ran.expect("the worker kept a connection that is no longer signed in");
        assert!(
            ran >= UNDISTURBED / 2,
            "left after {ran:?}, before anything changed"
        );
        assert!(ran < Duration::from_secs(3), "took {ran:?}");
        assert!(frames.iter().any(is_logout), "no Logout: {frames:?}");
    }

    /// Control for the worker tests below: an account in good standing
    /// behind its session row is looked at several times and kept.
    #[tokio::test]
    async fn worker_keeps_a_connection_that_is_still_signed_in() {
        let db = leaked_db().await;
        plant_account(db, &account_row(false, no_deletion())).await;
        plant_session(db, false).await;

        let (ran, frames) = run_watched_worker(
            db,
            SESSION_ID,
            None,
            auth_watch(None),
            Duration::from_millis(800),
            async {},
        )
        .await;
        assert!(ran.is_none(), "a signed-in connection was dropped after {ran:?}");
        assert!(frames.is_empty(), "a frame was sent: {frames:?}");
    }

    /// The session row is deleted and no event reaches the connection (it
    /// was lost while Redis reconnected, say): the next look finds the row
    /// gone, sends `Logout` and ends the worker.
    #[tokio::test]
    async fn worker_logs_out_once_the_session_row_is_deleted() {
        let db = leaked_db().await;
        plant_account(db, &account_row(false, no_deletion())).await;
        plant_session(db, false).await;

        let (ran, frames) = run_watched_worker(
            db,
            SESSION_ID,
            None,
            auth_watch(None),
            Duration::from_secs(5),
            async {
                tokio::time::sleep(UNDISTURBED).await;
                db.delete_session(SESSION_ID).await.expect("delete session");
            },
        )
        .await;
        assert_logged_out_after_the_change(ran, &frames);
    }

    /// The account is disabled and its session row stays: the same ending.
    #[tokio::test]
    async fn worker_logs_out_once_the_account_is_disabled() {
        let db = leaked_db().await;
        plant_account(db, &account_row(false, no_deletion())).await;
        plant_session(db, false).await;

        let (ran, frames) = run_watched_worker(
            db,
            SESSION_ID,
            None,
            auth_watch(None),
            Duration::from_secs(5),
            async {
                tokio::time::sleep(UNDISTURBED).await;
                let disabled = db.set_account_disabled(SELF_ID, true).await;
                assert!(disabled.expect("disable"), "no account to disable");
            },
        )
        .await;
        assert_logged_out_after_the_change(ran, &frames);

        let session = db.fetch_session(SESSION_ID).await;
        assert!(session.is_ok(), "the session row was meant to stay");
    }

    /// A session row with no account row behind it: logged out at the
    /// first look.
    #[tokio::test]
    async fn worker_logs_out_a_connection_with_no_account_row() {
        let db = leaked_db().await;
        plant_session(db, false).await;

        let (ran, frames) = run_watched_worker(
            db,
            SESSION_ID,
            None,
            auth_watch(None),
            Duration::from_secs(5),
            async {},
        )
        .await;
        let ran = ran.expect("the worker kept a connection with no account row");
        assert!(ran < Duration::from_secs(3), "took {ran:?}");
        assert!(frames.iter().any(is_logout), "no Logout: {frames:?}");
    }

    /// The first look comes `first` after connecting, whatever `recheck`
    /// says, and nothing is read before it.
    #[tokio::test]
    async fn worker_first_look_comes_after_first_and_not_after_recheck() {
        // A session row with no account row: logged out at the first look
        let db = leaked_db().await;
        plant_session(db, false).await;

        // An early first look, an hour between looks after it
        let early = AuthWatch {
            recheck: Duration::from_secs(3600),
            ..auth_watch(None)
        };
        let (ran, frames) = run_watched_worker(
            db,
            SESSION_ID,
            None,
            early,
            Duration::from_secs(5),
            async {},
        )
        .await;
        let ran = ran.expect("the first look waited for `recheck`");
        assert!(ran < Duration::from_secs(3), "took {ran:?}");
        assert!(frames.iter().any(is_logout), "no Logout: {frames:?}");

        // The first look an hour away, 100 ms between looks after it:
        // the same rows are not read at all
        let late = AuthWatch {
            first: Duration::from_secs(3600),
            ..auth_watch(None)
        };
        let (ran, frames) = run_watched_worker(
            db,
            SESSION_ID,
            None,
            late,
            Duration::from_millis(800),
            async {},
        )
        .await;
        assert!(ran.is_none(), "a look came before `first`, after {ran:?}");
        assert!(frames.is_empty(), "a frame was sent: {frames:?}");
    }

    /// A deletion the owner has not confirmed yet changes nothing: the
    /// account is in use until then. Once it is confirmed the connection
    /// is logged out.
    #[tokio::test]
    async fn worker_keeps_an_unconfirmed_deletion_and_logs_out_a_confirmed_one() {
        let db = leaked_db().await;
        plant_account(db, &account_row(false, deletion_waiting())).await;
        plant_session(db, false).await;

        let (ran, frames) = run_watched_worker(
            db,
            SESSION_ID,
            None,
            auth_watch(None),
            Duration::from_millis(800),
            async {},
        )
        .await;
        assert!(ran.is_none(), "an account still in use was dropped after {ran:?}");
        assert!(frames.is_empty(), "a frame was sent: {frames:?}");

        let db = leaked_db().await;
        plant_account(db, &account_row(false, deletion_scheduled())).await;
        plant_session(db, false).await;

        let (ran, frames) = run_watched_worker(
            db,
            SESSION_ID,
            None,
            auth_watch(None),
            Duration::from_secs(5),
            async {},
        )
        .await;
        let ran = ran.expect("the worker kept an account whose deletion is confirmed");
        assert!(ran < Duration::from_secs(3), "took {ran:?}");
        assert!(frames.iter().any(is_logout), "no Logout: {frames:?}");
    }

    /// A bot has no session row and no account row, and is kept while its
    /// token still finds it. Once the token is reset it is logged out.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn bot_worker_is_kept_until_its_token_is_reset() {
        let db = leaked_db().await;
        db.insert_user(&user_row(None)).await.expect("insert user");
        db.insert_bot(&Bot {
            id: SELF_ID.to_string(),
            owner: FRIEND_ID.to_string(),
            token: BOT_TOKEN.to_string(),
            ..Default::default()
        })
        .await
        .expect("insert bot");

        let (ran, frames) = run_watched_worker(
            db,
            "",
            None,
            auth_watch(Some(BOT_TOKEN)),
            Duration::from_millis(800),
            async {},
        )
        .await;
        assert!(ran.is_none(), "a bot with a good token was dropped after {ran:?}");
        assert!(frames.is_empty(), "a frame was sent: {frames:?}");

        let (ran, frames) = run_watched_worker(
            db,
            "",
            None,
            auth_watch(Some(BOT_TOKEN)),
            Duration::from_secs(5),
            async {
                tokio::time::sleep(UNDISTURBED).await;
                let reset = PartialBot {
                    token: Some("bot-token-after-the-reset".to_string()),
                    ..Default::default()
                };
                db.update_bot(SELF_ID, &reset, vec![])
                    .await
                    .expect("reset the token");
            },
        )
        .await;
        assert_logged_out_after_the_change(ran, &frames);
    }

    /// A guest of the server until `expires_at`: its user, member, account
    /// and session rows
    #[allow(clippy::disallowed_methods)]
    async fn plant_guest(db: &Database, expires_at: Timestamp) {
        db.insert_user(&user_row(Some(expires_at)))
            .await
            .expect("insert user");
        db.insert_or_merge_member(&member_row(None))
            .await
            .expect("insert member");
        plant_account(db, &account_row(false, no_deletion())).await;
        plant_session(db, true).await;
    }

    /// A guest connection has both looks on the one timer, and either can
    /// end it.
    #[tokio::test]
    async fn guest_worker_with_both_watches_is_ended_by_either_look() {
        // Control: nothing wrong, both looks come round several times
        let db = leaked_db().await;
        plant_guest(db, tomorrow()).await;

        let (ran, frames) = run_watched_worker(
            db,
            SESSION_ID,
            Some(watch(tomorrow())),
            auth_watch(None),
            Duration::from_millis(800),
            async {},
        )
        .await;
        assert!(ran.is_none(), "a live guest was dropped after {ran:?}");
        assert!(frames.is_empty(), "a frame was sent: {frames:?}");

        // The session row goes while the guest look is an hour away: the
        // timer still fires for the sign-in look
        let guest_look_far_off = GuestWatch {
            recheck: Duration::from_secs(3600),
            ..watch(tomorrow())
        };
        let (ran, frames) = run_watched_worker(
            db,
            SESSION_ID,
            Some(guest_look_far_off),
            auth_watch(None),
            Duration::from_secs(5),
            async {
                tokio::time::sleep(UNDISTURBED).await;
                db.delete_session(SESSION_ID).await.expect("delete session");
            },
        )
        .await;
        assert_logged_out_after_the_change(ran, &frames);

        // The stored expiry was lowered while the sign-in look is an hour
        // away: the timer still fires for the guest look
        let db = leaked_db().await;
        plant_guest(db, at(0)).await;

        let sign_in_look_far_off = AuthWatch {
            first: Duration::from_secs(3600),
            recheck: Duration::from_secs(3600),
            ..auth_watch(None)
        };
        let (ran, frames) = run_watched_worker(
            db,
            SESSION_ID,
            Some(watch(tomorrow())),
            sign_in_look_far_off,
            Duration::from_secs(5),
            async {},
        )
        .await;
        let ran = ran.expect("the worker kept a guest whose time is up");
        assert!(ran < Duration::from_secs(3), "took {ran:?}");
        assert!(frames.iter().any(is_logout), "no Logout: {frames:?}");
    }

    /// The token lookup alone, with nothing around it
    const LOOKUP: &str = "User::from_token_for_events(db, token, UserHint::Any).await;";

    /// The lookup with everything the listener writes around it after its
    /// subscribe loop, cut down to what the scan reads
    fn guarded_lookup() -> String {
        [
            "if !checked_after_subscribe {",
            "    checked_after_subscribe = true;",
            "    let found = tokio::time::timeout(",
            "        POST_SUBSCRIBE_DEADLINE,",
            "        User::from_token_for_events(db, token, UserHint::Any),",
            "    )",
            "    .await;",
            "    match post_subscribe_check(found.as_ref().ok(), user_id, session_id) {",
            "        SocketCheck::Keep => {}",
            "        SocketCheck::Logout => {",
            "            send_logout(write, config, SEND_TIMEOUT, addr).await;",
            "            break 'out;",
            "        }",
            "        SocketCheck::Retry => {",
            "            warn!(\"could not be checked again\");",
            "        }",
            "    }",
            "}",
        ]
        .join("\n")
    }

    /// `text` with `from` rewritten to `to`, which must change something
    fn rewritten(text: &str, from: &str, to: &str) -> String {
        assert!(text.contains(from), "nothing to rewrite: {from}");
        text.replace(from, to)
    }

    /// The code of the listener in `source`: from `async fn listener(` to
    /// the next function, comment lines dropped. Everything from the test
    /// module on is cut off first, so the tests' own text is never scanned.
    fn listener_code(source: &str) -> Option<String> {
        let code = source.split("\n#[cfg(test)]\nmod tests {").next()?;
        let start = code.find("\nasync fn listener(")? + 1;
        let body = &code[start..];
        let end = body.find("\nasync fn ").unwrap_or(body.len());

        Some(
            body[..end]
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
    }

    /// Where the block that opens at the first `{` of `code` closes: the
    /// index just past its `}`
    fn block_end(code: &str) -> Option<usize> {
        let mut depth = 0_usize;
        for (at, character) in code.char_indices() {
            match character {
                '{' => depth += 1,
                '}' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(at + 1);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Whether the listener in `source` looks its token up again in the
    /// one right place and acts on the answer as it should:
    ///
    /// - once, in the `Reset` arm, after the loop that subscribes every
    ///   topic has closed;
    /// - behind the flag that makes it run once, under a deadline, and
    ///   judged by `post_subscribe_check`, in that order;
    /// - `Logout` leaves the loop, and `Keep` and `Retry` stay in it.
    fn post_subscribe_lookup_in_place(source: &str) -> Result<(), String> {
        const CALL: &str = "from_token_for_events(";
        const GUARD: &str = "if !checked_after_subscribe";
        const LEAVE: &str = "break 'out";

        let listener = listener_code(source).ok_or("no listener")?;

        let calls = listener.matches(CALL).count();
        if calls != 1 {
            return Err(format!("the listener looks the token up {calls} times"));
        }

        let arm = listener
            .find("SubscriptionStateChange::Reset =>")
            .map(|at| &listener[at..])
            .ok_or("no Reset arm")?;
        let arm = arm
            .find("SubscriptionStateChange::Change {")
            .map(|at| &arm[..at])
            .ok_or("no Change arm after the Reset arm")?;

        let loop_start = arm
            .find("for id in subscribed.iter()")
            .ok_or("no subscribe loop in the Reset arm")?;
        let loop_end = loop_start
            + block_end(&arm[loop_start..]).ok_or("the subscribe loop never closes")?;
        if !arm[loop_start..loop_end].contains("subscriber.subscribe(") {
            return Err("the loop in the Reset arm subscribes nothing".to_string());
        }

        match arm.find(CALL) {
            Some(at) if at >= loop_end => {}
            Some(_) => return Err("the lookup comes before every topic is subscribed".to_string()),
            None => return Err("the lookup is outside the Reset arm".to_string()),
        }

        // The lookup and all that is done with it sit in the guard's block
        let after_loop = &arm[loop_end..];
        let guard_start = after_loop
            .find(GUARD)
            .ok_or("no once-only guard after the subscribe loop")?;
        let guard_end = guard_start
            + block_end(&after_loop[guard_start..]).ok_or("the once-only guard never closes")?;

        let mut rest = &after_loop[guard_start..guard_end];
        for step in [
            "checked_after_subscribe = true;",
            "tokio::time::timeout(",
            CALL,
            "post_subscribe_check(",
        ] {
            let at = rest
                .find(step)
                .ok_or_else(|| format!("the guarded lookup has no `{step}` where it belongs"))?;
            rest = &rest[at + step.len()..];
        }

        // What each answer does, read up to where the next answer starts:
        // only `Logout` leaves the loop
        for (outcome, leaves) in [("Keep", false), ("Logout", true), ("Retry", false)] {
            let arm_start = format!("SocketCheck::{outcome} =>");
            let at = rest
                .find(&arm_start)
                .ok_or_else(|| format!("nothing is decided for `{outcome}`"))?;
            let body = &rest[at + arm_start.len()..];
            let body = &body[..body.find("SocketCheck::").unwrap_or(body.len())];

            if leaves && !body.contains(LEAVE) {
                return Err(format!("`{outcome}` does not leave the loop"));
            }
            if !leaves && body.contains(LEAVE) {
                return Err(format!("`{outcome}` leaves the loop"));
            }
        }

        Ok(())
    }

    /// A file with a listener that has `before`, `inside` and `after`
    /// placed before its subscribe loop, in it and after it, and `change`
    /// in its `Change` arm, followed by another function that holds `later`
    fn listener_sketch(
        before: &str,
        inside: &str,
        after: &str,
        change: &str,
        later: &str,
    ) -> String {
        [
            "use somewhere::User;",
            "",
            "async fn listener(",
            "    token: &str,",
            ") {",
            "    'out: loop {",
            "        match state.apply_state().await {",
            "            SubscriptionStateChange::Reset => {",
            before,
            "                for id in subscribed.iter() {",
            "                    subscriber.subscribe(id).await;",
            inside,
            "                }",
            after,
            "            }",
            "            SubscriptionStateChange::Change { add, remove } => {",
            change,
            "            }",
            "        }",
            "    }",
            "}",
            "",
            "async fn worker(",
            ") {",
            later,
            "}",
            "",
        ]
        .join("\n")
    }

    /// The listener cannot run here (it needs Redis), so its source is
    /// read instead: the token is looked up again once, after every topic
    /// is subscribed and before the first event is read, a refusal leaves
    /// the loop, and a lookup that got no answer does not.
    #[test]
    fn listener_looks_the_token_up_again_after_the_first_subscribe() {
        assert_eq!(
            post_subscribe_lookup_in_place(include_str!("websocket.rs")),
            Ok(())
        );
    }

    /// The source of the function that starts with `start`, up to the next
    /// line that closes a block at the left margin
    fn source_of(start: &str) -> &'static str {
        let source = include_str!("websocket.rs");
        let from = source.find(start).expect("the function is in this file");
        let body = &source[from..];
        &body[..body.find("\n\u{7d}").expect("the function ends")]
    }

    /// Fails if: a connection is served without the regular look at its
    /// sign-in, or a look has no deadline. `client` needs a socket and
    /// Redis, so its source is read instead.
    #[test]
    fn every_connection_is_looked_at_again_within_a_deadline() {
        let client = source_of("pub async fn client(");
        assert_eq!(client.matches("worker_with_kill_signal(").count(), 1);
        assert_eq!(client.matches("Some(auth_watch),").count(), 1);

        let look = source_of("async fn auth_check(");
        assert_eq!(
            look.matches("tokio::time::timeout(AUTH_CHECK_DEADLINE, look)")
                .count(),
            1
        );
    }

    /// The scan above accepts the lookup in one place only. Without this a
    /// scan that accepts anything would pass unnoticed.
    #[test]
    fn listener_scan_accepts_the_lookup_only_after_the_subscribe_loop() {
        let scan = |source: String| post_subscribe_lookup_in_place(&source);
        let whole = guarded_lookup();
        let commented_out = format!("// {LOOKUP}");

        // Control: where it belongs, written as it should be
        assert_eq!(scan(listener_sketch("", "", &whole, "", "")), Ok(()));

        for (case, source, reason) in [
            ("no lookup", listener_sketch("", "", "", "", ""), "0 times"),
            (
                "before the subscribe loop",
                listener_sketch(LOOKUP, "", "", "", ""),
                "before every topic",
            ),
            (
                "inside the subscribe loop",
                listener_sketch("", LOOKUP, "", "", ""),
                "before every topic",
            ),
            (
                "in the Change arm",
                listener_sketch("", "", "", LOOKUP, ""),
                "outside the Reset arm",
            ),
            (
                "in another function",
                listener_sketch("", "", "", "", LOOKUP),
                "0 times",
            ),
            (
                "twice",
                listener_sketch("", "", LOOKUP, LOOKUP, ""),
                "2 times",
            ),
            (
                "commented out",
                listener_sketch("", "", &commented_out, "", ""),
                "0 times",
            ),
            (
                "whole, before the subscribe loop",
                listener_sketch(&whole, "", "", "", ""),
                "before every topic",
            ),
            (
                "whole, inside the subscribe loop",
                listener_sketch("", &whole, "", "", ""),
                "before every topic",
            ),
            (
                "whole, in the Change arm",
                listener_sketch("", "", "", &whole, ""),
                "outside the Reset arm",
            ),
            (
                "whole, in another function",
                listener_sketch("", "", "", "", &whole),
                "0 times",
            ),
            (
                "whole, twice",
                listener_sketch("", "", &whole, &whole, ""),
                "2 times",
            ),
        ] {
            match scan(source) {
                Err(why) => assert!(why.contains(reason), "{case}: refused for: {why}"),
                Ok(()) => panic!("{case}: accepted"),
            }
        }

        // Only the code above the test module is read
        let in_the_tests = format!(
            "\n#[cfg(test)]\nmod tests {{\n{}",
            listener_sketch("", "", &whole, "", "")
        );
        assert_eq!(scan(in_the_tests), Err("no listener".to_string()));
    }

    /// The scan also reads how the lookup is written: each thing it needs,
    /// taken away or turned round, is refused, and for that reason. Without
    /// this the scan could stop reading at the lookup's place unnoticed.
    #[test]
    fn listener_scan_refuses_a_lookup_that_is_not_guarded_or_not_acted_on() {
        let whole = guarded_lookup();

        let alone = LOOKUP.to_string();
        let no_guard = rewritten(&whole, "if !checked_after_subscribe {", "{");
        let flag_never_set = rewritten(&whole, "checked_after_subscribe = true;", "");
        let no_deadline = rewritten(&whole, "tokio::time::timeout(", "no_deadline(");
        let deadline_after_the_lookup = rewritten(
            &no_deadline,
            "match post_subscribe_check(",
            "tokio::time::timeout(LATER, other()).await;\nmatch post_subscribe_check(",
        );
        let never_judged = rewritten(
            &whole,
            "match post_subscribe_check(found.as_ref().ok(), user_id, session_id) {",
            "match found {",
        );
        // The verdict is asked for, and nothing is done with it
        let (until_the_match, _) = whole
            .split_once("match post_subscribe_check(")
            .expect("the match");
        let verdict_ignored =
            format!("{until_the_match}let _ = post_subscribe_check(found.as_ref().ok());\n}}");
        let logout_stays = rewritten(&whole, "break 'out;", "");
        let retry_leaves = rewritten(&whole, "warn!(", "break 'out;\nwarn!(");
        let keep_leaves = rewritten(
            &whole,
            "SocketCheck::Keep => {}",
            "SocketCheck::Keep => break 'out,",
        );
        let retry_not_named = rewritten(&whole, "SocketCheck::Retry => {", "_ => {");
        // After the match, so whatever the answer was
        let every_answer_leaves = rewritten(&whole, "    }\n}", "    }\n    break 'out;\n}");

        for (case, lookup, reason) in [
            ("the lookup alone", &alone, "once-only guard"),
            ("guard removed", &no_guard, "once-only guard"),
            (
                "flag never set",
                &flag_never_set,
                "no `checked_after_subscribe = true;`",
            ),
            ("no deadline", &no_deadline, "no `tokio::time::timeout(`"),
            (
                "deadline after the lookup",
                &deadline_after_the_lookup,
                "no `from_token_for_events(`",
            ),
            (
                "answer never judged",
                &never_judged,
                "no `post_subscribe_check(`",
            ),
            ("verdict ignored", &verdict_ignored, "decided for `Keep`"),
            (
                "Logout stays in the loop",
                &logout_stays,
                "`Logout` does not leave",
            ),
            ("Retry leaves the loop", &retry_leaves, "`Retry` leaves"),
            ("Keep leaves the loop", &keep_leaves, "`Keep` leaves"),
            (
                "Retry not decided by name",
                &retry_not_named,
                "decided for `Retry`",
            ),
            (
                "every answer leaves the loop",
                &every_answer_leaves,
                "`Retry` leaves",
            ),
        ] {
            let source = listener_sketch("", "", lookup, "", "");
            match post_subscribe_lookup_in_place(&source) {
                Err(why) => assert!(why.contains(reason), "{case}: refused for: {why}"),
                Ok(()) => panic!("{case}: accepted"),
            }
        }
    }

    /// Fails if: anything but a new report is passed on from the global
    /// topic, or a new report is not
    #[test]
    fn global_topic_forwards_table() {
        let report = || {
            EventV1::ReportCreate(v0::Report {
                id: "01REPORT0000000000000000RP".to_string(),
                author_id: SELF_ID.to_string(),
                content: v0::ReportedContent::User {
                    id: FRIEND_ID.to_string(),
                    report_reason: v0::UserReportReason::NoneSpecified,
                    message_id: None,
                },
                additional_context: String::new(),
                status: v0::ReportStatus::Created {},
                notes: String::new(),
            })
        };

        for (event, forwarded) in [
            (report(), true),
            // Not opened to see what is inside
            (EventV1::Bulk { v: vec![report()] }, false),
            (
                EventV1::Error {
                    data: create_error!(InvalidSession),
                },
                false,
            ),
            (EventV1::Authenticated, false),
            (EventV1::Logout, false),
            (
                EventV1::DeleteSession {
                    user_id: SELF_ID.to_string(),
                    session_id: "session".to_string(),
                },
                false,
            ),
            (
                EventV1::DeleteAllSessions {
                    user_id: SELF_ID.to_string(),
                    exclude_session_id: None,
                },
                false,
            ),
            (
                EventV1::MessageDelete {
                    id: "message".to_string(),
                    channel: TEXT_ID.to_string(),
                },
                false,
            ),
            (
                EventV1::ChannelDelete {
                    id: TEXT_ID.to_string(),
                },
                false,
            ),
            (
                EventV1::UserPlatformWipe {
                    user_id: FRIEND_ID.to_string(),
                    flags: 0,
                },
                false,
            ),
        ] {
            assert_eq!(global_topic_forwards(&event), forwarded, "{event:?}");
        }
    }

    const FILTER: &str = "if is_global && !global_topic_forwards(&event) {";
    const DECODE: &str = "let event = match *REDIS_PAYLOAD_TYPE {";
    const DECODE_FAILURE: &str = "let Some(mut event) = event else {";

    /// This file's code above the test module
    fn code_above_the_tests() -> &'static str {
        include_str!("websocket.rs")
            .split("\n#[cfg(test)]\nmod tests {")
            .next()
            .expect("the code")
    }

    /// The block of `code` that starts with `start`, which must be there
    /// exactly once
    fn block_of<'a>(code: &'a str, start: &str) -> Result<&'a str, String> {
        let found = code.matches(start).count();
        if found != 1 {
            return Err(format!("`{start}` is there {found} times"));
        }

        let from = code.find(start).ok_or("no block")?;
        let end = block_end(&code[from..]).ok_or("the block never closes")?;
        Ok(&code[from..from + end])
    }

    /// Whether the listener in `source` skips what `global_topic_forwards`
    /// refuses, naming only the topic, before it rewrites, handles or sends
    /// the event
    fn global_topic_filter_in_place(source: &str) -> Result<(), String> {
        let listener = listener_code(source).ok_or("no listener")?;

        if !listener.contains("let is_global = message.channel == GLOBAL_TOPIC;") {
            return Err("the topic is not compared".to_string());
        }

        let filter = block_of(&listener, FILTER)?;
        if filter.matches("continue;").count() != 1 || filter.contains("break") {
            return Err("the filter does not skip the event".to_string());
        }
        if filter.matches("warn!(").count() != 1 || !filter.contains("message.channel") {
            return Err("the filter does not name the topic".to_string());
        }
        let body = &filter[FILTER.len()..];
        for shown in [".value", ":?", "{event", "event)", "event,"] {
            if body.contains(shown) {
                return Err(format!("the filter shows the event: `{shown}`"));
            }
        }

        let after = listener.find(FILTER).ok_or("no filter")? + filter.len();
        for step in [
            "EventV1::DeleteSession {",
            "EventV1::DeleteAllSessions {",
            "event = EventV1::Logout;",
            "handle_incoming_event_v1(",
            "config.encode(&event)",
        ] {
            let at = listener
                .find(step)
                .ok_or_else(|| format!("the listener has no `{step}`"))?;
            if at < after {
                return Err(format!("`{step}` comes before the filter"));
            }
        }

        Ok(())
    }

    /// Whether the listener in `source` keeps a message it cannot decode out
    /// of its logs and reports, stays on after one on the global topic, and
    /// leaves after one on any other
    fn decode_failure_in_place(source: &str) -> Result<(), String> {
        const LENGTH: &str =
            "let length = message.value.as_bytes().map_or(0, |bytes| bytes.len());";
        const ON_GLOBAL: &str = "if is_global {";

        let listener = listener_code(source).ok_or("no listener")?;

        // A macro in here could only log or report the decoder's error
        let decode = block_of(&listener, DECODE)?;
        for format in ["Json", "Msgpack", "Bincode"] {
            if !decode.contains(&format!("PayloadType::{format} =>")) {
                return Err(format!("`{format}` is not decoded"));
            }
        }
        if decode.contains("!(") || decode.contains("_err(") {
            return Err("the decoder's error is used".to_string());
        }

        // Beside decoding it, the message is only ever measured
        if listener.matches(LENGTH).count() != 1
            || listener.matches(".value").count() != decode.matches(".value").count() + 1
        {
            return Err("the message is used beyond its length".to_string());
        }

        let failure = block_of(&listener, DECODE_FAILURE)?;
        if failure.contains("value") || failure.contains(":?") {
            return Err("the failure shows the message".to_string());
        }
        if failure.matches("error!(").count() != 1
            || !failure.contains("message.channel")
            || !failure.contains("{length} bytes")
        {
            return Err("the failure does not name the topic and the length".to_string());
        }

        let on_global = block_of(failure, ON_GLOBAL)?;
        if on_global.matches("continue;").count() != 1 || on_global.contains("break") {
            return Err("a failure on the global topic does not stay".to_string());
        }
        let body = &on_global[ON_GLOBAL.len()..];
        if body.matches("sentry::capture_message(").count() != 1
            || ["{", "format!", "err", "message."]
                .iter()
                .any(|part| body.contains(part))
        {
            return Err("the report for the global topic is not fixed".to_string());
        }

        let elsewhere = failure.replace(on_global, "");
        if elsewhere.matches("break 'out;").count() != 1 || elsewhere.contains("continue") {
            return Err("a failure on another topic does not leave".to_string());
        }

        Ok(())
    }

    /// Fails if: an event on the global topic is rewritten, handled or sent
    /// before `global_topic_forwards` has let it through
    #[test]
    fn listener_filters_the_global_topic_before_it_uses_the_event() {
        assert_eq!(
            global_topic_filter_in_place(include_str!("websocket.rs")),
            Ok(())
        );
    }

    /// Fails if: a message that cannot be decoded reaches a log or a report,
    /// or one on the global topic ends the connection
    #[test]
    fn listener_never_shows_a_message_it_cannot_decode() {
        assert_eq!(
            decode_failure_in_place(include_str!("websocket.rs")),
            Ok(())
        );
    }

    /// The filter scan refuses a filter that is missing, late, or does
    /// something other than skip. Without this a scan that accepts anything
    /// would pass unnoticed.
    #[test]
    fn listener_scan_refuses_a_global_topic_filter_that_is_late_or_not_acted_on() {
        const SEND: &str = "let result =\n";

        let code = code_above_the_tests();
        let filter = block_of(code, FILTER).expect("the filter");
        let with = |from: &str, to: &str| rewritten(code, filter, &rewritten(filter, from, to));

        let removed = rewritten(code, filter, "");
        let before_the_send = rewritten(&removed, SEND, &format!("{filter}\n{SEND}"));
        let after_the_send = rewritten(
            &removed,
            "if let EventV1::Logout = event {",
            &format!("{filter}\nif let EventV1::Logout = event {{"),
        );

        // Control: the code as it is
        assert_eq!(global_topic_filter_in_place(code), Ok(()));

        for (case, source, reason) in [
            ("removed", removed, "0 times"),
            (
                "after the rewrite",
                before_the_send,
                "`EventV1::DeleteSession {` comes before",
            ),
            (
                "after the send",
                after_the_send,
                "`EventV1::DeleteSession {` comes before",
            ),
            (
                "commented out",
                rewritten(code, FILTER, &format!("// {FILTER}\n{{")),
                "0 times",
            ),
            (
                "another topic",
                rewritten(code, "message.channel == GLOBAL_TOPIC", "false"),
                "not compared",
            ),
            ("not skipped", with("continue;", ""), "does not skip"),
            ("leaves", with("continue;", "break 'out;"), "does not skip"),
            ("silent", with("warn!(", "drop("), "does not name"),
            (
                "shows the event",
                with("from {}\"", "from {}: {event:?}\""),
                "shows the event",
            ),
        ] {
            match global_topic_filter_in_place(&source) {
                Err(why) => assert!(why.contains(reason), "{case}: refused for: {why}"),
                Ok(()) => panic!("{case}: accepted"),
            }
        }
    }

    /// The same for the decode scan: each thing it reads, turned round, is
    /// refused, and for that reason
    #[test]
    fn listener_scan_refuses_a_decode_failure_that_shows_the_message() {
        let code = code_above_the_tests();
        let failure = block_of(code, DECODE_FAILURE).expect("the failure block");
        let with = |from: &str, to: &str| rewritten(code, failure, &rewritten(failure, from, to));

        // Control: the code as it is
        assert_eq!(decode_failure_in_place(code), Ok(()));

        let reported = |decoder: &str| {
            rewritten(
                code,
                &format!("{decoder}.ok()"),
                &format!("report_internal_error!({decoder}).ok()"),
            )
        };

        for (case, source, reason) in [
            (
                "Json error reported",
                reported("serde_json::from_str::<EventV1>(s.as_ref())"),
                "error is used",
            ),
            (
                "Msgpack error reported",
                reported("rmp_serde::from_slice::<EventV1>(b)"),
                "error is used",
            ),
            (
                "Bincode error reported",
                reported("bincode::deserialize::<EventV1>(b)"),
                "error is used",
            ),
            (
                "message printed",
                with("error!(\"{}\", err);", "error!(\"{:?}\", message.value);"),
                "beyond its length",
            ),
            (
                "message printed under another name",
                rewritten(
                    code,
                    DECODE,
                    &format!("let raw = message.value.clone();\n{DECODE}"),
                ),
                "beyond its length",
            ),
            (
                "whole message printed",
                with("error!(\"{}\", err);", "error!(\"{message:?}\");"),
                "shows the message",
            ),
            (
                "no length",
                with("{length} bytes", "no length"),
                "topic and the length",
            ),
            (
                "leaves on the global topic",
                with("continue;", "break 'out;"),
                "does not stay",
            ),
            (
                "global report not fixed",
                with(
                    "\"Failed to deserialise event for the global topic\"",
                    "&err",
                ),
                "is not fixed",
            ),
            (
                "stays on another topic",
                with("break 'out;", "continue;"),
                "does not leave",
            ),
        ] {
            match decode_failure_in_place(&source) {
                Err(why) => assert!(why.contains(reason), "{case}: refused for: {why}"),
                Ok(()) => panic!("{case}: accepted"),
            }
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
