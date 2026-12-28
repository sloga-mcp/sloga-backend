use revolt_result::Error;
use serde::{Deserialize, Serialize};

use std::collections::HashMap;

use revolt_models::v0;
use revolt_models::v0::{
    AnnotationStroke, AppendMessage, Channel, ChannelFollow, ChannelSlowmode, ChannelUnread, ChannelVoiceState, CommandChoice, E2EEMessage,
    Emoji, Event, EventRsvp, FieldsChannel, FieldsMember, FieldsMessage, FieldsRole, FieldsServer, FieldsUser,
    FieldsWebhook, Interaction, Member, MemberCompositeKey, Message, Modal, PartialChannel, PartialEmoji,
    PartialMember, PartialMessage, PartialRole, PartialServer, PartialSticker, PartialUser,
    PartialSoundboardSound, PartialUserVoiceState, PartialWebhook, PolicyChange, PollAnswerCount,
    RemovalIntention, Report, ScheduledMessage, Server, SoftRes, SoftResReserve, SoundboardSound,
    Sticker, User, UserSettings, UserVoiceState, WatchSession, Webhook,
};

use crate::Database;

/// Ping Packet
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(untagged)]
pub enum Ping {
    Binary(Vec<u8>),
    Number(usize),
}

/// Fields provided in Ready payload
#[derive(PartialEq, Debug, Clone, Deserialize)]
pub struct ReadyPayloadFields {
    pub users: bool,
    pub servers: bool,
    pub channels: bool,
    pub members: bool,
    pub emojis: bool,
    pub voice_states: bool,
    pub user_settings: Vec<String>,
    pub channel_unreads: bool,
    pub policy_changes: bool,
}

impl Default for ReadyPayloadFields {
    fn default() -> Self {
        Self {
            users: true,
            servers: true,
            channels: true,
            members: true,
            emojis: true,
            voice_states: true,
            user_settings: Vec::new(),
            channel_unreads: false,
            policy_changes: true,
        }
    }
}

/// Protocol Events
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "type")]
pub enum EventV1 {
    /// Multiple events
    Bulk {
        v: Vec<EventV1>,
    },
    /// Error event
    Error {
        data: Error,
    },

    /// Successfully authenticated
    Authenticated,
    /// Logged out
    Logout,
    /// Basic data to cache
    Ready {
        #[serde(skip_serializing_if = "Option::is_none")]
        users: Option<Vec<User>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        servers: Option<Vec<Server>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        channels: Option<Vec<Channel>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        members: Option<Vec<Member>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        emojis: Option<Vec<Emoji>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stickers: Option<Vec<Sticker>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        voice_states: Option<Vec<ChannelVoiceState>>,

        #[serde(skip_serializing_if = "Option::is_none")]
        user_settings: Option<UserSettings>,
        #[serde(skip_serializing_if = "Option::is_none")]
        channel_unreads: Option<Vec<ChannelUnread>>,

        #[serde(skip_serializing_if = "Option::is_none")]
        policy_changes: Option<Vec<PolicyChange>>,
    },

    /// Ping response
    Pong {
        data: Ping,
    },
    /// New message
    Message(Message),

    /// Update existing message
    MessageUpdate {
        id: String,
        channel: String,
        data: PartialMessage,
        #[serde(default)]
        clear: Vec<FieldsMessage>,
    },

    /// Append information to existing message
    MessageAppend {
        id: String,
        channel: String,
        append: AppendMessage,
    },

    /// Delete message
    MessageDelete {
        id: String,
        channel: String,
    },

    /// New reaction to a message
    MessageReact {
        id: String,
        channel_id: String,
        user_id: String,
        emoji_id: String,
    },

    /// Remove user's reaction from message
    MessageUnreact {
        id: String,
        channel_id: String,
        user_id: String,
        emoji_id: String,
    },

    /// Remove a reaction from message
    MessageRemoveReaction {
        id: String,
        channel_id: String,
        emoji_id: String,
    },

    /// Bulk delete messages
    BulkMessageDelete {
        channel: String,
        ids: Vec<String>,
    },

    /// New server
    ServerCreate {
        id: String,
        server: Server,
        channels: Vec<Channel>,
        emojis: Vec<Emoji>,
        stickers: Vec<Sticker>,
        voice_states: Vec<ChannelVoiceState>,
    },

    /// Update existing server
    ServerUpdate {
        id: String,
        data: PartialServer,
        #[serde(default)]
        clear: Vec<FieldsServer>,
    },

    /// Delete server
    ServerDelete {
        id: String,
    },

    /// Update existing server member
    ServerMemberUpdate {
        id: MemberCompositeKey,
        data: PartialMember,
        #[serde(default)]
        clear: Vec<FieldsMember>,
    },

    /// User joins server
    ServerMemberJoin {
        id: String,
        // Deprecated: use member.id.user
        #[deprecated = "Use member.id.user instead"]
        user: String,
        member: Member,
    },

    /// User left server
    ServerMemberLeave {
        id: String,
        user: String,
        reason: RemovalIntention,
    },

    /// Server role created or updated
    ServerRoleUpdate {
        id: String,
        role_id: String,
        data: PartialRole,
        #[serde(default)]
        clear: Vec<FieldsRole>,
    },

    /// Server role deleted
    ServerRoleDelete {
        id: String,
        role_id: String,
    },

    /// Server roles ranks updated
    ServerRoleRanksUpdate {
        id: String,
        ranks: Vec<String>,
    },

    /// Update existing user
    UserUpdate {
        id: String,
        data: PartialUser,
        #[serde(default)]
        clear: Vec<FieldsUser>,
        event_id: Option<String>,
    },

    /// Relationship with another user changed
    UserRelationship {
        id: String,
        user: User,
    },
    /// Settings updated remotely
    UserSettingsUpdate {
        id: String,
        update: UserSettings,
    },

    /// User has been platform banned or deleted their account
    ///
    /// Clients should remove the following associated data:
    /// - Messages
    /// - DM Channels
    /// - Relationships
    /// - Server Memberships
    ///
    /// User flags are specified to explain why a wipe is occurring though not all reasons will necessarily ever appear.
    UserPlatformWipe {
        user_id: String,
        flags: i32,
    },
    /// New emoji
    EmojiCreate(Emoji),

    /// Update existing emoji
    EmojiUpdate {
        id: String,
        data: PartialEmoji,
    },

    /// Delete emoji
    EmojiDelete {
        id: String,
    },

    /// New sticker
    StickerCreate(Sticker),

    /// Update existing sticker
    StickerUpdate {
        id: String,
        data: PartialSticker,
    },

    /// Delete sticker
    StickerDelete {
        id: String,
    },

    /// New soundboard sound (server topic — keeps every member's list live)
    SoundboardCreate(SoundboardSound),

    /// Update existing soundboard sound (server topic)
    SoundboardUpdate {
        id: String,
        data: PartialSoundboardSound,
    },

    /// Delete soundboard sound (server topic)
    SoundboardDelete {
        id: String,
    },

    /// A soundboard sound was triggered in a voice call. Published on the
    /// CHANNEL topic (ViewChannel = the authorization boundary); carries no
    /// audio, only the public `sound_id`. Played locally only by clients
    /// currently in the call — the clip never touches the LiveKit/SFU media
    /// path or the call's MLS E2EE (sounds are public per-server assets).
    SoundboardSound {
        /// Sound id (equals the Autumn file id — clients build the clip URL from it)
        id: String,
        channel_id: String,
        server_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        emoji: Option<String>,
    },

    /// One finalized live caption from a speaker in a voice call.
    ///
    /// Fanned to the call's CURRENT PARTICIPANTS over their private topics,
    /// deliberately NOT to the channel topic: the channel topic's
    /// authorization boundary is ViewChannel, so a text-channel lurker who
    /// never joined the call would otherwise receive a live transcript of it.
    /// Same reasoning as the remote-control offer events.
    ///
    /// Transient — never persisted. `identity` is the speaker's SFU identity
    /// (device-qualified on E2EE-capable calls), resolved server-side so a
    /// client can key the caption straight onto the right participant tile
    /// and cannot address someone else's.
    CallCaption {
        channel_id: String,
        /// Speaker's LiveKit identity — what the participant tiles are keyed by
        identity: String,
        /// Speaker's user id (identity minus any device qualifier)
        user_id: String,
        /// Transcript text, clamped to the client's display cap
        text: String,
        /// BCP-47 language the speaker was recognized in
        lang: String,
    },

    /// A batch of annotation strokes drawn on a screen-sharer's surface
    /// (tech-support-mode plan §2).
    ///
    /// OTHER-addressed, unlike `CallCaption` (which describes the sender's
    /// own speech): the annotator draws on the TARGET's surface, so both
    /// ends are stamped/validated server-side — the annotator from the
    /// authenticated caller, the target checked to be a live screen-sharer
    /// who has allowlisted this annotator. Fanned to the call's current
    /// participants over private topics for the same reason captions are.
    /// Transient — strokes are relayed, rendered, faded, never persisted.
    /// A stroke is a picture, never an input event (plan §0.3).
    CallAnnotation {
        channel_id: String,
        /// Annotator's LiveKit identity, resolved server-side — what the
        /// "✏️ is drawing" attribution is keyed by. The server ASSERTS this;
        /// the transport cannot prove it (§0.2 honesty rule), so client copy
        /// must not present it as verified.
        annotator_identity: String,
        /// Annotator's user id (stamped from the authenticated caller)
        annotator_id: String,
        /// Identity of the sharer whose surface is drawn on, resolved
        /// server-side — what receivers key the overlay's tile by
        target_identity: String,
        /// The sharer's user id (validated: live screen-sharer here)
        target_id: String,
        /// Strokes since the annotator's last coalescing tick
        strokes: Vec<AnnotationStroke>,
        /// Batch counter, monotonic within one capture session. Diagnostic
        /// ordering info only — receivers do NOT enforce it (a remounted
        /// capture legitimately restarts at 1); the revoke path drops ink
        /// by consent state, not by sequence.
        seq: u32,
    },

    /// A sharer's draw-consent allowlist changed (tech-support-mode plan
    /// §2.4). `allowed` is the COMPLETE new list: empty means revoked —
    /// receivers drop that sharer's rendered strokes immediately (revoke is
    /// the phishing backstop; the fade is not) and hide the draw affordance.
    /// Fanned to the call's current participants over private topics.
    CallAnnotationConsent {
        channel_id: String,
        sharer_id: String,
        allowed: Vec<String>,
    },

    /// A voice channel's watch-together session was created or its control
    /// state changed (watch-together plan §1.2). Carries the COMPLETE session
    /// every time — idempotent and small; receivers apply it iff
    /// `session.seq` is greater than the last one they applied for the same
    /// `session.id`, and derive the timeline from `position_ms`/`position_at`
    /// (server-stamped). Fanned to the call's current participants over
    /// private topics, never the channel topic — what the call is watching is
    /// call business, not ViewChannel business. Sloga relays only this
    /// control state; the media itself never touches a Sloga server.
    WatchSessionUpdate {
        channel_id: String,
        session: WatchSession,
    },

    /// The watch-together session ended (host stopped it, host left the
    /// call, call ended, or a moderator ended it). Receivers tear the player
    /// down regardless of `id` mismatch — `id` is diagnostic.
    WatchSessionEnd {
        channel_id: String,
        id: String,
    },

    /// New report
    ReportCreate(Report),
    /// New channel
    ChannelCreate(Channel),

    /// Update existing channel
    ChannelUpdate {
        id: String,
        data: PartialChannel,
        #[serde(default)]
        clear: Vec<FieldsChannel>,
    },

    /// Delete channel
    ChannelDelete {
        id: String,
    },

    /// User joins a group
    ChannelGroupJoin {
        id: String,
        user: String,
    },

    /// User leaves a group
    ChannelGroupLeave {
        id: String,
        user: String,
    },

    /// User joins a thread
    ThreadMemberJoin {
        id: String,
        user: String,
    },

    /// User leaves a thread
    ThreadMemberLeave {
        id: String,
        user: String,
    },

    /// User started typing in a channel
    ChannelStartTyping {
        id: String,
        user: String,
    },

    /// User stopped typing in a channel
    ChannelStopTyping {
        id: String,
        user: String,
    },

    /// User acknowledged message in channel
    ChannelAck {
        id: String,
        user: String,
        message_id: String,
    },

    /// A protected channel's seats or Text group changed (protected
    /// channels 7.5). Published on the CHANNEL topic, so only viewers
    /// receive it, and it carries no user ids. `scope` names what to
    /// refetch: `"seats"` (`GET .../seats`) or `"text_group"`
    /// (`GET .../text_group`). Clients refetch (debounced) and run the
    /// removal duty; the periodic refresh stays as the backstop. No push
    /// notification in S2.
    ProtectedChannelChanged {
        id: String,
        scope: Vec<String>,
    },

    /// New webhook
    WebhookCreate(Webhook),

    /// Update existing webhook
    WebhookUpdate {
        id: String,
        data: PartialWebhook,
        remove: Vec<FieldsWebhook>,
    },

    /// Delete webhook
    WebhookDelete {
        id: String,
    },

    /// A target channel started following a source announcement channel.
    /// Published to the TARGET server topic with the full follow (target
    /// members may see their own channel's follow). The source server only
    /// receives the privacy-trimmed `ChannelFollowersUpdate` refetch signal
    /// so target ids never leak to non-admin source members.
    ChannelFollowCreate {
        follow: ChannelFollow,
    },

    /// A follow was severed (explicit unfollow, webhook deletion, or channel
    /// deletion). Published to the TARGET server topic. The source server
    /// receives `ChannelFollowersUpdate` instead.
    ChannelFollowDelete {
        id: String,
        source_channel: String,
        target_channel: String,
    },

    /// A source announcement channel's follower set changed — a
    /// privacy-trimmed refetch signal published to the SOURCE server topic
    /// (carries no target ids; the full follower list stays behind the
    /// ManageChannel-gated GET /channels/<id>/followers endpoint).
    ChannelFollowersUpdate {
        channel: String,
    },

    /// Auth events
    DeleteSession {
        user_id: String,
        session_id: String,
    },
    DeleteAllSessions {
        user_id: String,
        exclude_session_id: Option<String>,
    },

    /// Voice events
    VoiceChannelJoin {
        id: String,
        state: UserVoiceState,
    },
    VoiceChannelLeave {
        id: String,
        user: String,
    },
    VoiceChannelMove {
        user: String,
        from: String,
        to: String,
        state: UserVoiceState,
    },
    /// Back-compat: `data` may carry the additive `screen_video` flag
    /// (screen VIDEO track live, source 3 only) alongside the historical
    /// `screensharing` flag (either screen track live — video OR audio,
    /// semantics unchanged). Consumers that need "there is actually video
    /// to look at" must read `screen_video` and treat its absence as false
    /// (older servers never send it).
    UserVoiceStateUpdate {
        id: String,
        channel_id: String,
        data: PartialUserVoiceState,
    },
    /// A moderator (or the server-side AFK sweep, or the user themselves from
    /// the session that owns their call) moved this user from one voice
    /// channel to another. Carries a fresh SFU token for the destination
    /// when the receiving session may hold one (see `token`).
    ///
    /// TWO STRING FIELDS THAT LOOK SYNONYMOUS AND ARE NOT — do not collapse
    /// them into one:
    ///
    /// - `node` is the LiveKit node NAME, i.e. a key into
    ///   `config.api.livekit.nodes`. It is retained for wire parity with the
    ///   shape clients have consumed since this event existed, and it is NOT
    ///   connectable. A client cannot turn it into a URL either: `root.rs`
    ///   filters `private` nodes out of what it advertises, so a name-to-URL
    ///   lookup on the client is structurally unable to resolve a self-hosted
    ///   private node.
    /// - `url` is the `wss://` address the client actually dials — it is what
    ///   `room.connect()` takes, and it is resolved server-side at the emit
    ///   site from the same `config.hosts.livekit` map the join leg uses.
    ///
    /// Delivered to ONE SESSION: the one recorded as owning the user's
    /// participant in `from` (`voice_session:{from}`, written by the join
    /// that put it there or carried by an earlier move), through
    /// `EventV1::private_session`, and NEVER through `EventV1::private`,
    /// which reaches every session of the user (media-e2ee final audit F1: a
    /// session the owner had kicked would obey the move and rejoin the
    /// destination with its microphone live). A move with no recorded owner
    /// publishes nothing at all: a moderator's is done as a disconnect, the
    /// AFK sweep's is refused (the sweep skips such a member), and a
    /// self-move is refused. So no other session of the user ever sees this
    /// event, and the one that does is the one being moved.
    ///
    /// Within that session, the addressing fields describe the ONE source
    /// connection the server chose to move, read from the SFU's own
    /// participant list for `from`, and they are sent only when that
    /// connection is proven the owning session's (its device is bound to
    /// it); otherwise both are absent:
    ///
    /// - `conn_nonce`, when present, IS THE GATE: the `"conn"` token
    ///   attribute of that connection, so it names exactly one connection. A
    ///   client acts ONLY on a match (or, connected to `from` under another
    ///   nonce, treats it as "moved elsewhere").
    /// - `device_id` is addressing only: when present it is the device the
    ///   token in the same event was minted for, and it drives the client's
    ///   E2EE identity assertion. It is never a grant of anything.
    ///
    /// Both absent (a bare seat, or a connection not proven the owner's):
    /// the client acts when it is connected to `from`.
    UserMoveVoiceChannel {
        node: String,
        /// Public LiveKit URL of the destination node, so the client can
        /// connect with `token` directly. Absent when the node has no public
        /// URL configured (a move never publishes then: an unknown node is
        /// refused before anything is written). Absent, not `null`, on the
        /// wire.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        /// Device suffix of the identity `token` was minted for, sent only
        /// when the moved connection is proven the receiving session's.
        /// ADDRESSING ONLY: absent means "not named", never "any device".
        ///
        /// Absent rather than `null` on the wire, matching every other
        /// optional field on this enum — and `default` so a payload minted
        /// before this field existed still deserializes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_id: Option<String>,
        /// The SOURCE connection's per-connection nonce: the `"conn"` token
        /// attribute of the connection being moved, as the SFU reported it in
        /// `from` at move time. It addresses exactly one connection of the
        /// user. NEVER the new token's nonce — that one is minted inside
        /// `token` and only becomes visible once the destination is joined.
        ///
        /// Absent when the SFU reported none (or an empty one) for that
        /// connection, or when that connection is not proven the receiving
        /// session's; the client then acts when it is connected to `from`.
        /// Serialized exactly like `device_id`, for the same reasons.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conn_nonce: Option<String>,
        from: String,
        to: String,
        /// The destination token, minted for EXACTLY the seat kind the
        /// receiving session (the one recorded as owning the participant)
        /// was recorded as holding at its join, and only when the moved
        /// connection is that seat (merge slice RRB-1):
        ///
        /// - a BARE token only when that session was recorded seated bare
        ///   and the moved connection is the user's bare seat;
        /// - a DEVICE token (for the identity `user:device`, the device named
        ///   by `device_id`) only when that session was recorded seated as
        ///   that device, the moved connection is that device's seat, media
        ///   E2EE is on, and the device is bound to the receiving session
        ///   (read when the move is planned and again right before this
        ///   event is published).
        ///
        /// ABSENT otherwise: a record with no readable seat kind (legacy or
        /// unknown), a device revoked or bound to another session, media
        /// E2EE off, or a moved connection that is not the recorded seat.
        /// The client then joins the destination through `join_call`, which
        /// checks the binding itself.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<String>,
    },

    /// Remote control (remote-control plan §1): a sharer offered control of
    /// their machine to a named participant. Addressed PRIVATELY to the
    /// target only — the channel topic's authorization boundary is
    /// ViewChannel, not call membership, so offers must never fan out there.
    /// Carries the sharer's ephemeral public key and control-session id as
    /// opaque base64 (slice-3 key agreement; the server never interprets
    /// them). NOTE `EventV1::private` reaches every session of the target,
    /// including off-call devices — the accept route is what enforces that
    /// the responding party is the live participant.
    RemoteControlOffered {
        channel_id: String,
        offer_id: String,
        sharer_id: String,
        target_id: String,
        sharer_ephemeral_pub: String,
        rc_session_id: String,
        /// `kbm` or `gamepad` (couch co-op §2.2). ADVISORY — the class the
        /// two ends actually derive under is bound into their HKDF
        /// transcript; this is what the target's native layer is told to
        /// bind, and if the server lied the two transcripts would simply
        /// not match and the session would fail closed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input_class: Option<String>,
        /// The sharer's control-protocol version. Relayed so the target
        /// refuses a skew at accept time with a legible message rather than
        /// deriving a transcript that can never match. Absent means v1.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        protocol_version: Option<u8>,
    },

    /// Remote control: the target declined an offer. Addressed PRIVATELY to
    /// the sharer only (a public decline would be a shaming vector).
    RemoteControlDeclined {
        channel_id: String,
        offer_id: String,
        sharer_id: String,
        target_id: String,
    },

    /// Remote control: the target accepted and the SFU grant is live.
    /// Addressed PRIVATELY to the SHARER only — this is the return path of
    /// the key exchange (the controller's ephemeral public key rides here;
    /// without it the sharer can never derive the session key, plan §1
    /// rev 8). The sharer's native layer matches it against the
    /// `rc_session_id` it minted. NEVER put this on the channel topic.
    RemoteControlAccepted {
        channel_id: String,
        offer_id: String,
        grant_id: String,
        sharer_id: String,
        controller_id: String,
        controller_ephemeral_pub: String,
        /// The CONTROLLER's control-protocol version, so the sharer can
        /// refuse a skew before its arming dialog and before it burns the
        /// session id. Absent means v1.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller_protocol_version: Option<u8>,
        /// The input class the CONTROLLER bound, so the sharer can refuse a
        /// class that moved between the offer and the accept — the one
        /// field this server relays and could therefore have changed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller_input_class: Option<String>,
    },

    /// Remote control: REDACTED channel-topic visibility event — third
    /// parties in the channel see that a control session is active and
    /// between whom (§8 third-party visibility), and nothing else: no grant
    /// id, no key material, no actionable fields. Emitted on the channel
    /// topic once per grant (at accept), and re-sent per-socket at Ready
    /// time for any grant still live (`remote_control_active_snapshot`,
    /// sessions whose Ready included `voice_states` only) — clients must
    /// treat re-delivery of the same triple as idempotent.
    /// Keyed per grant by (channel_id, sharer_id) — at most one active
    /// grant per sharer per channel — which is what `RemoteControlEnded`
    /// clears.
    RemoteControlActive {
        channel_id: String,
        sharer_id: String,
        controller_id: String,
        /// `kbm` or `gamepad`, so the channel badge can say which. Purely
        /// cosmetic: this event is already the REDACTED one and carries
        /// nothing actionable. A client that does not recognise the value
        /// must fall back to the classless wording rather than hiding the
        /// badge — a control session it cannot label is still a control
        /// session third parties are entitled to see.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input_class: Option<String>,
    },

    /// Remote control: a grant ended. Channel topic, keyed like
    /// `RemoteControlActive` so clients clear the active indicator by
    /// (channel_id, sharer_id).
    ///
    /// 🔴 `reason` is an OPEN vocabulary — treat it as an opaque string.
    /// Clients MUST clear on any value and must never switch over a fixed
    /// set: this enumeration was stale for several additions before it was
    /// rewritten, and a client that only recognises known values leaves a
    /// stale "X is controlling" claim on screen the first time a new one
    /// appears. The same computed string is stamped into the audit row, so
    /// it is descriptive, not a protocol.
    ///
    /// As of 2026-08-12 the values are, by origin:
    /// - client-informed via `?cause=`, re-validated server-side against a
    ///   fixed allowlist (`release_audit_reason`): "panic",
    ///   "connection_lost", "anti_cheat", "indicator_hidden",
    ///   "max_lifetime", "display_topology_changed", "calibration_rejected",
    ///   "turn_ended" (a "pass the controller" rotation handoff, NOT a yank);
    /// - role defaults when the cause is absent or unrecognised:
    ///   "revoked_by_sharer", "released_by_controller";
    /// - server-decided: "revoked_by_moderator", "screenshare_ended",
    ///   "participant_left", "permissions_changed", "reconnected",
    ///   "call_ended", and from the reaper "expired" / "disabled".
    ///
    /// ("released" is gone — it was the single collapsed value the
    /// sharer/controller split replaced.)
    RemoteControlEnded {
        channel_id: String,
        sharer_id: String,
        reason: String,
    },

    /// Remote control: a call participant asked a streaming participant for
    /// a control turn (pass-the-controller plan §2.4 "ask for a turn").
    /// Addressed PRIVATELY to the SHARER only — a raised hand is between the
    /// asker and the streamer, and the channel topic's boundary is
    /// ViewChannel, not call membership.
    ///
    /// `requester_id` is stamped server-side from the authenticated caller,
    /// never taken from the request body. Even so, the event is a
    /// SUGGESTION: it grants nothing, enters no queue by itself, and every
    /// actual turn still passes the native arm dialog on the sharer's
    /// machine. Like `RemoteControlOffered`, `EventV1::private` reaches
    /// every session of the sharer including off-call devices — receiving
    /// clients must scope to the call they are actually in.
    CallControlRequest {
        channel_id: String,
        requester_id: String,
        sharer_id: String,
    },

    /// User's active slowmodes
    UserSlowmodes {
        slowmodes: Vec<ChannelSlowmode>,
    },

    /// New E2EE envelope for one of the user's devices
    ///
    /// Pushed on the recipient's private topic; each device keeps envelopes
    /// addressed to its own device id and acknowledges them via E2EEAck.
    /// The envelope ULID is the client's dedup key against the
    /// drain-vs-live-push race.
    E2EEMessage(E2EEMessage),

    /// A user registered a new E2EE device
    ///
    /// Sent to the account's other devices and to DM peers — device-list
    /// changes are loud (both add and remove).
    E2EEDeviceCreate {
        user_id: String,
        device_id: String,
        /// The device this one was split from (multi-device D5): an install
        /// that shared `split_from` with another install became a separate
        /// device. The other install re-claims `split_from` on seeing it.
        /// Absent on an ordinary new device
        #[serde(default, skip_serializing_if = "Option::is_none")]
        split_from: Option<String>,
    },

    /// A user's E2EE device was revoked
    E2EEDeviceDelete {
        user_id: String,
        device_id: String,
    },

    /// A device signalled intent to join a call's MLS group (media E2EE).
    ///
    /// Fanned out to each member USER's private topic; member devices verify
    /// the intent signature against their own pins before admitting — the
    /// server relay is never the trust decision (plan §1.4).
    MlsJoinRequested {
        group_id: String,
        channel_id: String,
        user_id: String,
        device_id: String,
        key_package_ref: String,
        signature: String,
        /// The intent came from a device that is ALREADY a group member: its
        /// leaf is stale (the device wiped local state via rejoin-fresh) and
        /// verifying members should REMOVE it so the device's next normal
        /// intent can be admitted. `serde(default)` so a newer bonfire can
        /// relay events from an older delta during rollout.
        #[serde(default)]
        rejoin: bool,
        /// Text join payload only (protected channels design §3.13): the
        /// signed generation. Absent on Call intents and S1 intents.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        generation: Option<u32>,
        /// Text join payload only (design §3.13): the signed issue time (ms)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        issued_at: Option<i64>,
    },

    /// Live push of an MLS commit envelope (media E2EE).
    ///
    /// The envelope is ALSO queued in the device mailbox (queue-first);
    /// clients dedup by envelope ULID exactly like E2EEMessage, and order
    /// per group strictly by consecutive epoch, parking/refetching on gaps.
    MlsCommit(E2EEMessage),

    /// Live push of an MLS Welcome envelope to a newly added device
    /// (media E2EE). Same queue-first + ULID-dedup contract as MlsCommit.
    MlsWelcome(E2EEMessage),

    /// Live push of an MLS application-message envelope (media E2EE) — the
    /// §3.4 downgrade ctl-announce. Same queue-first + ULID-dedup contract
    /// as MlsCommit, but NO epoch ordering: a ctl never parks the drain.
    MlsCtl(E2EEMessage),

    /// Device-claim challenge (connection-local, issued by the events
    /// server; the client signs this with the device Ed25519 identity key)
    E2EEChallenge {
        nonce: String,
    },

    /// Device-claim result (connection-local). Only an accepted claim grants
    /// queue drain and acknowledgement rights.
    E2EEClaimResult {
        device_id: String,
        accepted: bool,
        /// Why a claim was refused (multi-device D4, D8): `held_elsewhere`
        /// (another session holds the device's live claim) or `removed`
        /// (the device was removed from the account). Absent otherwise;
        /// older clients ignore it
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },

    /// A poll's aggregate counts changed (vote cast, replaced or retracted).
    /// Published on the channel topic — the topic is the authorization
    /// boundary. Deliberately count-only: ballots (voter identities) are
    /// never broadcast; the voters list is REST and author-gated.
    PollVoteUpdate {
        id: String,
        channel_id: String,
        message_id: String,
        counts: Vec<PollAnswerCount>,
        total_votes: i64,
    },

    /// A poll closed (expiry, manual end, or lazy close). Published exactly
    /// once by the close winner with authoritative final results.
    PollClose {
        id: String,
        channel_id: String,
        message_id: String,
        counts: Vec<PollAnswerCount>,
        total_votes: i64,
    },

    /// A soft-reserve sheet's reserve rows changed (set, replaced or
    /// retracted). Published on the channel topic — the topic is the
    /// authorization boundary. For HIDDEN sheets both `reserve` AND
    /// `changed_item_counts` are omitted (`total_reserves` only): the
    /// per-item aggregates are exactly the signal `hidden` hides, and the
    /// channel topic has one audience — leaders refetch over REST. For
    /// visible sheets `changed_item_counts` carries only the CHANGED
    /// items' new absolute counts (the delta the write computed anyway),
    /// which clients merge — never the full map.
    SoftresReserveUpdate {
        id: String,
        channel_id: String,
        message_id: String,
        total_reserves: i64,
        #[serde(skip_serializing_if = "HashMap::is_empty", default)]
        changed_item_counts: HashMap<String, u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reserve: Option<SoftResReserve>,
        #[serde(skip_serializing_if = "Option::is_none")]
        removed_user: Option<String>,
    },

    /// A soft-reserve sheet's settings or lock state changed (edit, lock,
    /// unlock, or event-cancellation lock). The embedded `sheet` is the
    /// PUBLIC-gated model (reserves / item_counts omitted when hidden,
    /// even for the leader, who refetches) — the ungated form must never
    /// reach the channel topic.
    SoftresSheetUpdate {
        id: String,
        channel_id: String,
        message_id: String,
        sheet: SoftRes,
    },

    /// A calendar event was created. Published on the event's channel topic when
    /// it has a channel (only ViewChannel subscribers receive it), else the server
    /// topic — the topic IS the authorization boundary (finding C1).
    CalendarEventCreate {
        event: Event,
    },

    /// A calendar event was updated (or soft-cancelled — the payload's `cancelled`
    /// flag distinguishes). Same topic rule as create.
    CalendarEventUpdate {
        event: Event,
    },

    /// The current user was specifically invited to a calendar event.
    /// Delivered to the invited user's private topic.
    CalendarEventInvite {
        event: Event,
    },

    /// A user's RSVP to a calendar event changed. Published to the event audience.
    CalendarEventRsvp {
        rsvp: EventRsvp,
    },

    /// A slash command was invoked (later slices: component clicked). The
    /// payload carries the single-use response token, so this event is
    /// published ONLY on the target bot user's private topic — never on a
    /// channel or server topic.
    InteractionCreate {
        interaction: Interaction,
    },

    /// An ephemeral interaction response — a bot message that is NEVER
    /// persisted. Published ONLY on the invoking user's private topic; it
    /// must never reach the channel topic, the database, push
    /// notifications, or unread tracking. Gone on reload by design.
    InteractionEphemeralMessage {
        message: Message,
    },

    /// Suggestions a bot returned for the option the user is typing.
    /// Published ONLY on the invoking user's private topic — nobody else
    /// has any use for a half-typed argument.
    InteractionAutocompleteResult {
        interaction_id: String,
        choices: Vec<CommandChoice>,
    },

    /// A bot asked the invoking user to fill in a form. Published ONLY on
    /// that user's private topic.
    ///
    /// `interaction_id` is a FRESH interaction to submit the filled form
    /// against — deliberately not the one being answered, whose response
    /// slot this consumed. It carries no response token: the user
    /// authenticates the submission with their own session, and the bot
    /// only receives the token once the form comes back.
    InteractionModalOpen {
        interaction_id: String,
        source_id: String,
        modal: Modal,
    },

    /// A message was scheduled for later delivery. Published ONLY on the
    /// author's private topic — pending messages are never visible to
    /// other members. The eventual delivery is a normal `Message` event.
    MessageScheduled {
        message: ScheduledMessage,
    },

    /// A scheduled message was cancelled (by the author, or because its
    /// channel was deleted). Author's private topic only.
    MessageScheduleCancelled {
        id: String,
        channel: String,
    },

    /// A scheduled message could not be delivered (permissions revoked,
    /// channel gone, validation failed at fire time — permanent, never
    /// retried). Author's private topic only.
    ScheduledMessageFailed {
        id: String,
        channel: String,
        reason: String,
    },

    /// A Discord import advanced a stage. Published ONLY on the requesting
    /// user's private topic — an in-progress import is nobody else's
    /// business, and the half-built server is not yet visible to anyone.
    /// `stage` is the `ImportStage` variant name.
    DiscordImportProgress {
        job_id: String,
        stage: String,
        done: u32,
        total: u32,
    },

    /// A Discord import finished. Carries the created server and the
    /// invite minted for it. Requesting user's private topic only; the
    /// server itself becomes visible through the normal `ServerCreate`
    /// path, which MUST be emitted before this event.
    DiscordImportComplete {
        job_id: String,
        server_id: String,
        invite_code: String,
    },

    /// A Discord import failed permanently (bad template, provider
    /// unreachable, worker died and the heartbeat sweeper reaped it).
    /// `error` is a user-safe message, never a raw provider/internal
    /// error. Requesting user's private topic only.
    DiscordImportFailed {
        job_id: String,
        error: String,
    },

    /// The session user's Prot wallet balance changed. Published ONLY on the
    /// user's private topic; never on the User object other people see.
    ProtBalanceUpdate {
        balance: i64,
        /// The wallet account's `version` as read after the posting (section 4.2 step 4);
        /// clients drop an update whose version is <= the newest they hold
        version: u64,
    },

    /// A Protected channel's fuel tank changed (stage, balance, tier). Published on
    /// the CHANNEL topic (`.p(channel_id)`), so only sockets subscribed to the
    /// channel (its viewers) receive it. `tank: None` = the channel has no tank
    /// any more (an abandoned launch).
    ProtTankUpdate {
        channel: String,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        tank: Option<v0::ProtTankSummary>,
    },

    /// A callee declined a ringing DM or group call. Always published on the
    /// decliner's private topic (their other open apps stop ringing); in a DM
    /// also on the channel topic, so the caller learns of it. Never published
    /// for a call that was already answered.
    VoiceCallDeclined {
        channel_id: String,
        call_id: String,
        user_id: String,
    },

    /// Message status in a 1:1 direct message. `user` is whose pointers
    /// these are, always the OTHER person from the receiver's side.
    /// Published ONLY on the receiver's private topic. Sent to the other
    /// person when one of `user`'s pointers moved forward while status is on
    /// between them (both pointers, as stored); and to both people, with
    /// no pointers, when a settings change turned status on or off between
    /// them.
    ChannelStatus {
        channel: String,
        user: String,
        enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        delivered_to: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        opened_to: Option<String>,
    },

    /// Something about the user's Sloga TV servers, shares, devices or
    /// requests changed: fetch it again. Published ONLY on the private topics
    /// of the people concerned, and it never says what changed.
    TvUpdate {
        kind: v0::TvUpdateKind,
        /// The server it is about, if it is about one
        #[serde(skip_serializing_if = "Option::is_none", default)]
        server_id: Option<String>,
    },

    /// Something about a Protected server changed: fetch its state again.
    /// Published ONLY on the server's own topic, never on `global`, and it
    /// never says what changed. Sent when its grant, its size or its state
    /// changes; a change of seats has the channel's own event.
    ServerProtectionChanged { server_id: String },

    /// A user's device ledger gained a statement. `root` identifies the
    /// ledger and `seq` is the number of its newest statement. The event
    /// carries no statement: a client fetches the ones it does not have.
    E2EEDeviceLedgerUpdate {
        user_id: String,
        root: String,
        seq: u32,
    },
}

/// Redis topic that reaches exactly one session's bonfire connection
pub fn session_topic(session_id: &str) -> String {
    format!("session:{session_id}")
}

impl EventV1 {
    /// Publish helper wrapper
    pub async fn p(self, channel: String) {
        #[cfg(not(debug_assertions))]
        redis_kiss::p(channel, self).await;

        #[cfg(debug_assertions)]
        info!("Publishing event to {channel}: {self:?}");

        // Non-panicking like the release path above: a transient Redis
        // hiccup (parallel test runs hit this intermittently) must not
        // take down the caller — the event is simply lost, as in release.
        #[cfg(debug_assertions)]
        if let Err(err) = redis_kiss::publish(channel, self).await {
            error!("Failed to publish event: {err:?}");
        }
    }

    /// Publish user event
    pub async fn p_user(self, id: String, db: &Database) {
        self.clone().p(id.clone()).await;

        // TODO: this should be captured by member list in the future and not immediately fanned out to users
        if let Ok(members) = db.fetch_all_memberships(&id).await {
            for member in members {
                self.clone().server(member.id.server).await;
            }
        }
    }

    /// Publish private event
    pub async fn private(self, id: String) {
        self.p(format!("{id}!")).await;
    }

    /// Publish event to a single session (only that session's bonfire connection receives it)
    ///
    /// Bots have an empty session id; publishing to `session:` would not
    /// target any one connection, so an empty id publishes nothing.
    pub async fn private_session(self, session_id: String) {
        if session_id.is_empty() {
            warn!("Refusing to publish a session event with an empty session id");
            return;
        }

        self.p(session_topic(&session_id)).await;
    }

    /// Publish server member event
    pub async fn server(self, id: String) {
        self.p(format!("{id}u")).await;
    }

    /// Publish internal global event
    pub async fn global(self) {
        self.p("global".to_string()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::{session_topic, EventV1};

    fn move_event(conn_nonce: Option<&str>) -> EventV1 {
        EventV1::UserMoveVoiceChannel {
            node: "node".to_string(),
            url: Some("wss://node".to_string()),
            device_id: None,
            conn_nonce: conn_nonce.map(str::to_string),
            from: "FROM".to_string(),
            to: "TO".to_string(),
            token: Some("token".to_string()),
        }
    }

    /// The move's addressing nonce is on the wire as `conn_nonce` when
    /// present and absent (not `null`) when not, as the field's doc says. A
    /// `rename` on the field, or losing `skip_serializing_if`, compiles: the
    /// first moves the nonce to a key the client does not read, the second
    /// sends `null` where every other optional field on this enum is absent.
    #[test]
    fn the_move_event_carries_conn_nonce_only_when_present() {
        let present = serde_json::to_value(move_event(Some("n0nce"))).expect("serializes");
        assert_eq!(
            present.get("conn_nonce").and_then(|value| value.as_str()),
            Some("n0nce"),
            "a present nonce must be on the wire as `conn_nonce`: {present}"
        );

        let absent = serde_json::to_value(move_event(None)).expect("serializes");
        assert!(
            absent.get("conn_nonce").is_none(),
            "an absent nonce must be absent from the wire, not null: {absent}"
        );
        assert_eq!(
            absent.get("type").and_then(|value| value.as_str()),
            Some("UserMoveVoiceChannel"),
            "{absent}"
        );

        // And back: both shapes deserialize to the nonce they were built from.
        for (value, expected) in [(present, Some("n0nce")), (absent, None)] {
            match serde_json::from_value::<EventV1>(value).expect("deserializes") {
                EventV1::UserMoveVoiceChannel { conn_nonce, .. } => {
                    assert_eq!(conn_nonce.as_deref(), expected)
                }
                other => panic!("round-tripped to another event: {other:?}"),
            }
        }
    }

    /// Merge slice (R10, SessionNoToken): a move told to a session that may
    /// not hold a token carries none, and an absent `url` is absent too.
    /// Both are absent on the wire (not `null`) and come back `None`, and a
    /// present token and URL come back unchanged.
    #[test]
    fn a_none_token_or_url_is_absent_on_the_wire_and_round_trips() {
        type Fields = (
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            String,
            String,
            Option<String>,
        );
        fn fields(event: EventV1) -> Fields {
            match event {
                EventV1::UserMoveVoiceChannel {
                    node,
                    url,
                    device_id,
                    conn_nonce,
                    from,
                    to,
                    token,
                } => (node, url, device_id, conn_nonce, from, to, token),
                other => panic!("not a move event: {other:?}"),
            }
        }

        let tokenless = EventV1::UserMoveVoiceChannel {
            node: "node".to_string(),
            url: None,
            device_id: None,
            conn_nonce: None,
            from: "FROM".to_string(),
            to: "TO".to_string(),
            token: None,
        };
        let wire = serde_json::to_value(&tokenless).expect("serializes");
        for field in ["token", "url", "device_id", "conn_nonce"] {
            assert!(
                wire.get(field).is_none(),
                "an absent `{field}` must be absent from the wire, not null: {wire}"
            );
        }
        assert_eq!(
            fields(serde_json::from_value::<EventV1>(wire).expect("deserializes")),
            fields(tokenless)
        );
        let (_, url, _, _, _, _, token) = fields(
            serde_json::from_str(
                r#"{"type":"UserMoveVoiceChannel","node":"n","from":"F","to":"T"}"#,
            )
            .expect("a payload with neither field deserializes"),
        );
        assert_eq!((url, token), (None, None));

        let full = move_event(Some("n0nce"));
        let wire = serde_json::to_value(&full).expect("serializes");
        assert_eq!(wire.get("token").and_then(|v| v.as_str()), Some("token"));
        assert_eq!(wire.get("url").and_then(|v| v.as_str()), Some("wss://node"));
        assert_eq!(
            fields(serde_json::from_value::<EventV1>(wire).expect("deserializes")),
            fields(full)
        );
    }

    #[test]
    fn session_topic_prefixes_the_session_id() {
        assert_eq!(session_topic("abc"), "session:abc");
    }

    /// Protected channels 7.5: the event is exactly `type`, `id` and
    /// `scope` on the wire, in that shape, and nothing else (it goes to
    /// every viewer of the channel, so a field added here would reach
    /// them too). A `rename` on the variant or a field compiles and
    /// moves it to a key stoat.js does not read.
    #[test]
    fn protected_channel_changed_has_the_exact_wire_shape() {
        let event = EventV1::ProtectedChannelChanged {
            id: "01J9Z3K4M5N6P7Q8R9S0T1V2W3".to_string(),
            scope: vec!["seats".to_string()],
        };
        let json = serde_json::to_string(&event).expect("serializes");
        assert_eq!(
            json,
            r#"{"type":"ProtectedChannelChanged","id":"01J9Z3K4M5N6P7Q8R9S0T1V2W3","scope":["seats"]}"#
        );

        match serde_json::from_str::<EventV1>(&json).expect("deserializes") {
            EventV1::ProtectedChannelChanged { id, scope } => {
                assert_eq!(id, "01J9Z3K4M5N6P7Q8R9S0T1V2W3");
                assert_eq!(scope, vec!["seats".to_string()]);
            }
            other => panic!("round-tripped to another event: {other:?}"),
        }
    }

    /// Both scope items survive a round trip, in order, from the JSON a
    /// publisher sends for a change that touched seats and the Text group.
    #[test]
    fn protected_channel_changed_round_trips_both_scopes() {
        let wire = r#"{"type":"ProtectedChannelChanged","id":"C","scope":["seats","text_group"]}"#;
        let event = serde_json::from_str::<EventV1>(wire).expect("deserializes");
        match &event {
            EventV1::ProtectedChannelChanged { id, scope } => {
                assert_eq!(id, "C");
                assert_eq!(scope, &["seats", "text_group"]);
            }
            other => panic!("decoded to another event: {other:?}"),
        }
        assert_eq!(serde_json::to_string(&event).expect("serializes"), wire);
    }

    /// The join request exactly as an S1 build (dafb3433) sends it
    const JOIN_REQUESTED_S1: &str = r#"{"type":"MlsJoinRequested","group_id":"G","channel_id":"C","user_id":"U","device_id":"D","key_package_ref":"a3ByZWY","signature":"c2ln","rejoin":false}"#;

    /// S2 (design §3.13): `generation` and `issued_at` are absent when
    /// `None`, so an S1-shaped event is byte-identical on the wire and an
    /// S1 payload decodes with both `None`; set values travel under their
    /// exact keys
    #[test]
    fn mls_join_requested_text_fields_are_absent_when_empty() {
        let event = serde_json::from_str::<EventV1>(JOIN_REQUESTED_S1).expect("deserializes");
        match &event {
            EventV1::MlsJoinRequested {
                generation,
                issued_at,
                rejoin,
                ..
            } => {
                assert_eq!((*generation, *issued_at, *rejoin), (None, None, false));
            }
            other => panic!("decoded to another event: {other:?}"),
        }
        assert_eq!(
            serde_json::to_string(&event).expect("serializes"),
            JOIN_REQUESTED_S1
        );

        let text = EventV1::MlsJoinRequested {
            group_id: "G".to_string(),
            channel_id: "C".to_string(),
            user_id: "U".to_string(),
            device_id: "D".to_string(),
            key_package_ref: "a3ByZWY".to_string(),
            signature: "c2ln".to_string(),
            rejoin: true,
            generation: Some(3),
            issued_at: Some(1_790_812_800_000),
        };
        let wire = serde_json::to_value(&text).expect("serializes");
        assert_eq!(wire["generation"], 3);
        assert_eq!(wire["issued_at"], 1_790_812_800_000i64);
        match serde_json::from_value::<EventV1>(wire).expect("deserializes") {
            EventV1::MlsJoinRequested {
                generation,
                issued_at,
                ..
            } => assert_eq!((generation, issued_at), (Some(3), Some(1_790_812_800_000))),
            other => panic!("round-tripped to another event: {other:?}"),
        }
    }

    /// Multi-device D4: a claim result carries `reason` only when set. An
    /// accepted (or old-style refused) result keeps its earlier wire shape,
    /// and a result relayed without the key still deserializes
    #[test]
    fn the_claim_result_carries_reason_only_when_set() {
        let plain = EventV1::E2EEClaimResult {
            device_id: "a".repeat(32),
            accepted: true,
            reason: None,
        };
        let wire = serde_json::to_value(&plain).expect("serializes");
        assert!(wire.get("reason").is_none(), "an unset reason is absent: {wire}");
        assert_eq!(
            wire,
            serde_json::json!({
                "type": "E2EEClaimResult",
                "device_id": "a".repeat(32),
                "accepted": true,
            })
        );

        let refused = EventV1::E2EEClaimResult {
            device_id: "a".repeat(32),
            accepted: false,
            reason: Some("held_elsewhere".to_string()),
        };
        let wire = serde_json::to_value(&refused).expect("serializes");
        assert_eq!(
            wire.get("reason").and_then(|value| value.as_str()),
            Some("held_elsewhere"),
            "{wire}"
        );

        for (value, expected) in [
            (wire, Some("held_elsewhere")),
            (
                serde_json::json!({ "type": "E2EEClaimResult", "device_id": "d", "accepted": false }),
                None,
            ),
        ] {
            match serde_json::from_value::<EventV1>(value).expect("deserializes") {
                EventV1::E2EEClaimResult { reason, .. } => {
                    assert_eq!(reason.as_deref(), expected)
                }
                other => panic!("round-tripped to another event: {other:?}"),
            }
        }
    }

    /// Multi-device D5 (audit M3): a device-create event carries
    /// `split_from` only for a split, so an ordinary new device keeps its
    /// earlier wire shape, and an event without the key still deserializes
    #[test]
    fn the_device_create_event_carries_split_from_only_when_set() {
        let added = EventV1::E2EEDeviceCreate {
            user_id: "U".to_string(),
            device_id: "b".repeat(32),
            split_from: None,
        };
        let wire = serde_json::to_value(&added).expect("serializes");
        assert_eq!(
            wire,
            serde_json::json!({
                "type": "E2EEDeviceCreate",
                "user_id": "U",
                "device_id": "b".repeat(32),
            })
        );

        let split = EventV1::E2EEDeviceCreate {
            user_id: "U".to_string(),
            device_id: "b".repeat(32),
            split_from: Some("a".repeat(32)),
        };
        let wire = serde_json::to_value(&split).expect("serializes");
        assert_eq!(
            wire.get("split_from").and_then(|value| value.as_str()),
            Some("a".repeat(32).as_str()),
            "{wire}"
        );

        for (value, expected) in [
            (wire, Some("a".repeat(32))),
            (
                serde_json::json!({ "type": "E2EEDeviceCreate", "user_id": "U", "device_id": "d" }),
                None,
            ),
        ] {
            match serde_json::from_value::<EventV1>(value).expect("deserializes") {
                EventV1::E2EEDeviceCreate { split_from, .. } => {
                    assert_eq!(split_from, expected)
                }
                other => panic!("round-tripped to another event: {other:?}"),
            }
        }
    }

    /// Clients read exactly `{ type, user_id, root, seq }`, in that order
    /// on the wire, and the event carries nothing else: no statement. A
    /// rename still compiles here and silently stops clients hearing that a
    /// ledger grew.
    #[test]
    fn the_device_ledger_update_wire_shape_is_type_user_root_seq() {
        let root = "0123456789abcdef".repeat(4);
        let event = EventV1::E2EEDeviceLedgerUpdate {
            user_id: "U".to_string(),
            root: root.clone(),
            seq: 7,
        };
        let wire = serde_json::to_string(&event).expect("serializes");
        assert_eq!(
            wire,
            format!(r#"{{"type":"E2EEDeviceLedgerUpdate","user_id":"U","root":"{root}","seq":7}}"#)
        );

        match serde_json::from_str::<EventV1>(&wire).expect("deserializes") {
            EventV1::E2EEDeviceLedgerUpdate {
                user_id,
                root: read_root,
                seq,
            } => assert_eq!((user_id.as_str(), read_root, seq), ("U", root, 7)),
            other => panic!("deserialized to another event: {other:?}"),
        }
    }
}

#[cfg(test)]
mod prot_tests {
    use super::EventV1;

    /// The client reads exactly `{ type, balance, version }` (stoat.js
    /// `events/v1.ts`). A rename, or a variant moved under another tag,
    /// still compiles here and silently stops the wallet updating.
    #[test]
    fn the_prot_balance_update_wire_shape_is_type_balance_version() {
        let event = EventV1::ProtBalanceUpdate {
            balance: -250,
            version: 7,
        };
        assert_eq!(
            serde_json::to_value(&event).expect("serializes"),
            serde_json::json!({ "type": "ProtBalanceUpdate", "balance": -250, "version": 7 })
        );

        match serde_json::from_str::<EventV1>(
            r#"{"type":"ProtBalanceUpdate","balance":1200,"version":3}"#,
        )
        .expect("deserializes")
        {
            EventV1::ProtBalanceUpdate { balance, version } => {
                assert_eq!((balance, version), (1200, 3))
            }
            other => panic!("deserialized to another event: {other:?}"),
        }
    }

    /// The client reads `{ type, channel, tank? }` (stoat.js `events/v1.ts`);
    /// an abandoned launch sends no `tank` key at all (not `null`)
    #[test]
    fn the_prot_tank_update_wire_shape() {
        use revolt_models::v0::{ProtTankStage, ProtTankSummary};

        let summary = ProtTankSummary {
            tank_id: "01TANK".to_string(),
            channel_id: "01CHANNEL".to_string(),
            stage: ProtTankStage::Grace,
            slot_tier: 10,
            pending_slot_tier: None,
            daily_cost: 40,
            balance: -40,
            protected_until: None,
            grace_ends_at: Some(1_793_923_200_000),
            deletes_at: None,
            launched_at: Some(1_793_491_200_000),
            version: 5,
            balance_version: 8,
        };
        let event = EventV1::ProtTankUpdate {
            channel: "01CHANNEL".to_string(),
            tank: Some(summary.clone()),
        };
        assert_eq!(
            serde_json::to_value(&event).expect("serializes"),
            serde_json::json!({
                "type": "ProtTankUpdate",
                "channel": "01CHANNEL",
                "tank": {
                    "tank_id": "01TANK",
                    "channel_id": "01CHANNEL",
                    "stage": "Grace",
                    "slot_tier": 10,
                    "daily_cost": 40,
                    "balance": -40,
                    "grace_ends_at": 1_793_923_200_000i64,
                    "launched_at": 1_793_491_200_000i64,
                    "version": 5,
                    "balance_version": 8
                }
            })
        );

        let removed = EventV1::ProtTankUpdate {
            channel: "01CHANNEL".to_string(),
            tank: None,
        };
        assert_eq!(
            serde_json::to_value(&removed).expect("serializes"),
            serde_json::json!({ "type": "ProtTankUpdate", "channel": "01CHANNEL" })
        );

        match serde_json::from_str::<EventV1>(r#"{"type":"ProtTankUpdate","channel":"C1"}"#)
            .expect("deserializes")
        {
            EventV1::ProtTankUpdate { channel, tank } => {
                assert_eq!((channel.as_str(), tank), ("C1", None))
            }
            other => panic!("deserialized to another event: {other:?}"),
        }
        match serde_json::from_value::<EventV1>(serde_json::to_value(&event).unwrap())
            .expect("deserializes")
        {
            EventV1::ProtTankUpdate { channel, tank } => {
                assert_eq!((channel, tank), ("01CHANNEL".to_string(), Some(summary)))
            }
            other => panic!("deserialized to another event: {other:?}"),
        }
    }
}

#[cfg(test)]
mod call_tests {
    use super::EventV1;

    /// Clients read exactly `{ type, channel_id, call_id, user_id }`. A rename
    /// still compiles here and silently leaves the decliner's other apps, and
    /// in a DM the caller, ringing. Each field carries a different value so
    /// two ids swapped on the way through are caught as well.
    #[test]
    fn the_voice_call_declined_wire_shape_is_type_channel_call_user() {
        let event = EventV1::VoiceCallDeclined {
            channel_id: "channel".to_string(),
            call_id: "call".to_string(),
            user_id: "user".to_string(),
        };
        assert_eq!(
            serde_json::to_value(&event).expect("serializes"),
            serde_json::json!({
                "type": "VoiceCallDeclined",
                "channel_id": "channel",
                "call_id": "call",
                "user_id": "user"
            })
        );

        match serde_json::from_str::<EventV1>(
            r#"{"type":"VoiceCallDeclined","channel_id":"c1","call_id":"k1","user_id":"u1"}"#,
        )
        .expect("deserializes")
        {
            EventV1::VoiceCallDeclined {
                channel_id,
                call_id,
                user_id,
            } => {
                assert_eq!(
                    (channel_id.as_str(), call_id.as_str(), user_id.as_str()),
                    ("c1", "k1", "u1")
                )
            }
            other => panic!("deserialized to another event: {other:?}"),
        }
    }

    /// The names of the `EventV1` variants in the order this file declares
    /// them. Inside the enum a variant is the only line that starts with a
    /// capital letter one indent deep (fields sit deeper, comments and
    /// attributes start otherwise), and the enum ends at the first line that
    /// is neither blank nor indented.
    fn event_variants_in_source_order() -> Vec<&'static str> {
        const SOURCE: &str = include_str!("client.rs");

        let mut lines = SOURCE
            .lines()
            .skip_while(|line| !line.starts_with("pub enum EventV1 "));
        assert!(lines.next().is_some(), "the EventV1 enum was not found");

        lines
            .take_while(|line| line.is_empty() || line.starts_with(' '))
            .filter_map(|line| line.strip_prefix("    "))
            .filter(|line| line.starts_with(|ch: char| ch.is_ascii_uppercase()))
            .map(|line| {
                line.split(|ch: char| !ch.is_ascii_alphanumeric())
                    .next()
                    .unwrap_or_default()
            })
            .collect()
    }

    /// New events are appended to `EventV1`, never inserted. Bonfire chooses
    /// how to decode what it reads from Redis by `REDIS_PAYLOAD_TYPE`, and one
    /// of the choices, bincode, is a positional encoding. While the enum
    /// carries its `type` tag every encoding names the variant, so the order
    /// does not reach the wire; encoded by position, an insertion in the
    /// middle would renumber every later variant, and a daemon still on the
    /// older build would read each of them as a different event. Appending is
    /// the one change that is safe either way, so this event has to stay
    /// where it was added. Removing a variant renumbers the later ones just as
    /// an insertion does, so a removal is safe only while the tag is there.
    ///
    /// Appending a newer event after this one is fine: move this pin to it.
    /// (Moved from TvUpdate to ServerProtectionChanged and then to
    /// E2EEDeviceLedgerUpdate, as each was appended; VoiceCallDeclined,
    /// ChannelStatus, TvUpdate and ServerProtectionChanged must stay directly
    /// before it, in that order.)
    #[test]
    fn e2ee_device_ledger_update_is_the_last_event_variant() {
        let variants = event_variants_in_source_order();

        // The scan has to be reading the real enum, or "last" proves nothing.
        assert!(
            variants.len() >= 100,
            "suspiciously small scan of EventV1 ({} variants): {variants:?}",
            variants.len()
        );
        assert_eq!(variants.first(), Some(&"Bulk"), "{variants:?}");
        assert!(variants.contains(&"ProtBalanceUpdate"), "{variants:?}");
        assert_eq!(
            variants
                .iter()
                .filter(|name| **name == "VoiceCallDeclined")
                .count(),
            1,
            "{variants:?}"
        );

        assert_eq!(
            variants
                .iter()
                .filter(|name| **name == "ChannelStatus")
                .count(),
            1,
            "{variants:?}"
        );
        assert_eq!(
            variants.iter().filter(|name| **name == "TvUpdate").count(),
            1,
            "{variants:?}"
        );
        assert_eq!(
            variants
                .iter()
                .filter(|name| **name == "ServerProtectionChanged")
                .count(),
            1,
            "{variants:?}"
        );
        assert_eq!(
            variants
                .iter()
                .filter(|name| **name == "E2EEDeviceLedgerUpdate")
                .count(),
            1,
            "{variants:?}"
        );

        assert_eq!(
            variants.last(),
            Some(&"E2EEDeviceLedgerUpdate"),
            "an EventV1 variant is declared after E2EEDeviceLedgerUpdate, or it was \
             moved up: {variants:?}"
        );
        assert_eq!(
            &variants[variants.len() - 5..variants.len() - 1],
            [
                "VoiceCallDeclined",
                "ChannelStatus",
                "TvUpdate",
                "ServerProtectionChanged"
            ],
            "VoiceCallDeclined, ChannelStatus, TvUpdate and ServerProtectionChanged moved \
             from their place before E2EEDeviceLedgerUpdate: {variants:?}"
        );
    }

    /// The `ChannelStatus` wire shape pinned in the Slice 3 sheet: pointers
    /// left out when absent, and the toggle form (no pointers) reads back
    #[test]
    fn channel_status_wire_shape() {
        let event = EventV1::ChannelStatus {
            channel: "c".to_string(),
            user: "u".to_string(),
            enabled: true,
            delivered_to: Some("d".to_string()),
            opened_to: Some("o".to_string()),
        };
        assert_eq!(
            serde_json::to_value(&event).expect("serializes"),
            serde_json::json!({
                "type": "ChannelStatus",
                "channel": "c",
                "user": "u",
                "enabled": true,
                "delivered_to": "d",
                "opened_to": "o"
            })
        );

        let toggle = EventV1::ChannelStatus {
            channel: "c".to_string(),
            user: "u".to_string(),
            enabled: false,
            delivered_to: None,
            opened_to: None,
        };
        assert_eq!(
            serde_json::to_value(&toggle).expect("serializes"),
            serde_json::json!({
                "type": "ChannelStatus",
                "channel": "c",
                "user": "u",
                "enabled": false
            })
        );

        match serde_json::from_str::<EventV1>(
            r#"{"type":"ChannelStatus","channel":"c","user":"u","enabled":false}"#,
        )
        .expect("deserializes")
        {
            EventV1::ChannelStatus {
                enabled,
                delivered_to,
                opened_to,
                ..
            } => assert_eq!((enabled, delivered_to, opened_to), (false, None, None)),
            other => panic!("deserialized to another event: {other:?}"),
        }
    }

    /// The `TvUpdate` wire shape: a kind, the server when there is one, and
    /// nothing else
    #[test]
    fn tv_update_wire_shape() {
        use revolt_models::v0::TvUpdateKind;

        let event = |kind, server_id: Option<&str>| EventV1::TvUpdate {
            kind,
            server_id: server_id.map(str::to_string),
        };

        assert_eq!(
            serde_json::to_value(event(TvUpdateKind::Shares, Some("s"))).expect("serializes"),
            serde_json::json!({ "type": "TvUpdate", "kind": "shares", "server_id": "s" })
        );
        for (kind, name) in [
            (TvUpdateKind::Servers, "servers"),
            (TvUpdateKind::Devices, "devices"),
            (TvUpdateKind::Requests, "requests"),
        ] {
            assert_eq!(
                serde_json::to_value(event(kind, None)).expect("serializes"),
                serde_json::json!({ "type": "TvUpdate", "kind": name })
            );
        }

        match serde_json::from_str::<EventV1>(r#"{"type":"TvUpdate","kind":"devices"}"#)
            .expect("deserializes")
        {
            EventV1::TvUpdate { kind, server_id } => {
                assert_eq!((kind, server_id), (TvUpdateKind::Devices, None))
            }
            other => panic!("deserialized to another event: {other:?}"),
        }
    }

    /// The `ServerProtectionChanged` wire shape: the server and nothing else
    #[test]
    fn server_protection_changed_wire_shape() {
        let wire = serde_json::json!({ "type": "ServerProtectionChanged", "server_id": "s" });
        assert_eq!(
            serde_json::to_value(EventV1::ServerProtectionChanged {
                server_id: "s".to_string(),
            })
            .expect("serializes"),
            wire
        );

        match serde_json::from_value::<EventV1>(wire).expect("deserializes") {
            EventV1::ServerProtectionChanged { server_id } => assert_eq!(server_id, "s"),
            other => panic!("deserialized to another event: {other:?}"),
        }
    }
}
