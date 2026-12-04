use once_cell::sync::Lazy;
use std::{fmt, ops::Add};

/// Abstract channel type
pub enum ChannelType {
    SavedMessages,
    DirectMessage,
    Group,
    ServerChannel,
    Unknown,
}

/// Permission value on Revolt
///
/// This should be restricted to the lower 52 bits to prevent any
/// potential issues with Javascript. Also leave empty spaces for
/// future permission flags to be added.
#[derive(Debug, PartialEq, Eq, Copy, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "try-from-primitive", derive(num_enum::TryFromPrimitive))]
#[repr(u64)]
pub enum ChannelPermission {
    // * Generic permissions
    /// Manage the channel or channels on the server
    ManageChannel = 1 << 0,
    /// Manage the server
    ManageServer = 1 << 1,
    /// Manage permissions on servers or channels
    ManagePermissions = 1 << 2,
    /// Manage roles on server
    ManageRole = 1 << 3,
    /// Manage server customisation (includes emoji)
    ManageCustomisation = 1 << 4,

    // % 1 bit reserved

    // * Member permissions
    /// Kick other members below their ranking
    KickMembers = 1 << 6,
    /// Ban other members below their ranking
    BanMembers = 1 << 7,
    /// Timeout other members below their ranking
    TimeoutMembers = 1 << 8,
    /// Assign roles to members below their ranking
    AssignRoles = 1 << 9,
    /// Change own nickname
    ChangeNickname = 1 << 10,
    /// Change or remove other's nicknames below their ranking
    ManageNicknames = 1 << 11,
    /// Change own avatar
    ChangeAvatar = 1 << 12,
    /// Remove other's avatars below their ranking
    RemoveAvatars = 1 << 13,
    /// View the server's audit log
    ViewAuditLog = 1 << 14,

    // % 5 bits reserved (15 to 19)

    // * Channel permissions
    /// View a channel
    ViewChannel = 1 << 20,
    /// Read a channel's past message history
    ReadMessageHistory = 1 << 21,
    /// Send a message in a channel
    SendMessage = 1 << 22,
    /// Delete messages in a channel
    ManageMessages = 1 << 23,
    /// Manage webhook entries on a channel
    ManageWebhooks = 1 << 24,
    /// Create invites to this channel
    InviteOthers = 1 << 25,
    /// Send embedded content in this channel
    SendEmbeds = 1 << 26,
    /// Send attachments and media in this channel
    UploadFiles = 1 << 27,
    /// Masquerade messages using custom nickname and avatar
    Masquerade = 1 << 28,
    /// React to messages with emojis
    React = 1 << 29,
    /// Bypass slowmode
    BypassSlowmode = 1 << 39,

    // * Voice permissions
    /// Connect to a voice channel
    Connect = 1 << 30,
    /// Speak in a voice call
    Speak = 1 << 31,
    /// Share video in a voice call
    Video = 1 << 32,
    /// Mute other members with lower ranking in a voice call
    MuteMembers = 1 << 33,
    /// Deafen other members with lower ranking in a voice call
    DeafenMembers = 1 << 34,
    /// Move members between voice channels
    MoveMembers = 1 << 35,
    /// Listen to other users
    Listen = 1 << 36,
    /// Use the server soundboard in a voice call
    UseSoundboard = 1 << 40,
    /// Offer remote control of one's own machine while screen sharing
    /// (remote-control plan §1). Checked on the SHARER — it governs who may
    /// offer their own desktop, not who may control someone else's. Note the
    /// bit does not restrain server owners or privileged/staff accounts:
    /// `GrantAllSafe` covers bits 0-51 and privileged users short-circuit
    /// before any channel-type handling, so for them it is auto-granted —
    /// a self-risk decision under the sharer-initiated model, not
    /// third-party exposure. DMs and group DMs do not consult this bit at
    /// all (see the eligibility rule in delta's remote_control routes).
    UseRemoteControl = 1 << 41,
    /// Record a voice call to one's own machine (call-recording plan §1).
    ///
    /// Deliberately NOT in `DEFAULT_PERMISSION`: recording is the one voice
    /// action whose output OUTLIVES the call, so a server owner opts into it
    /// per-role rather than discovering it was on. DMs and group DMs do not
    /// consult this bit at all — same reason as `UseRemoteControl`: non-owners
    /// of existing groups hold only ViewChannel + ReadMessageHistory, so a bit
    /// check would pass for the group owner and fail for every other member.
    ///
    /// Honesty note: this bit governs who may press OUR button and light the
    /// in-call recording indicator. It cannot stop a participant recording by
    /// other means (OBS, a phone), and nothing in this codebase can. It is an
    /// attribution and consent signal, not an enforcement boundary.
    RecordCall = 1 << 42,
    /// Start and drive a watch-together session in a voice call (watch-
    /// together plan §1.3). Gates STARTING and CONTROLLING playback only;
    /// VIEWING is gated on `Connect` alone, like annotations — a listen-only
    /// participant is exactly who watches. In `DEFAULT_PERMISSION` (nothing
    /// outlives the call, unlike `RecordCall`) AND backfilled onto existing
    /// servers by migration revision 68 — the constant alone reaches only
    /// servers created after it. DMs and group DMs do not consult this bit
    /// (same reason as `UseRemoteControl`).
    UseWatchTogether = 1 << 43,

    // * Channel permissions two electric boogaloo
    /// Mention everyone and online members
    MentionEveryone = 1 << 37,
    /// Mention roles
    MentionRoles = 1 << 38,

    // * Misc. permissions
    // % Bits 44 to 52: free area
    // % (39 = BypassSlowmode, 40 = UseSoundboard, 41 = UseRemoteControl,
    // %  42 = RecordCall, 43 = UseWatchTogether)
    // % Bits 53 to 64: do not use

    // * Grant all permissions
    /// Safely grant all permissions
    GrantAllSafe = 0x000F_FFFF_FFFF_FFFF,

    /// Grant all permissions
    GrantAll = u64::MAX,
}

impl fmt::Display for ChannelPermission {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl_op_ex!(+ |a: &ChannelPermission, b: &ChannelPermission| -> u64 { *a as u64 | *b as u64 });
impl_op_ex_commutative!(+ |a: &u64, b: &ChannelPermission| -> u64 { *a | *b as u64 });

pub static ALLOW_IN_TIMEOUT: Lazy<u64> =
    Lazy::new(|| ChannelPermission::ViewChannel + ChannelPermission::ReadMessageHistory);

/// Everything a temporary guest may ever hold in a server channel. The
/// permission calculus restricts a guest to this as its last step, after
/// roles, overrides and the owner and staff grants, so no role or override
/// can hand a guest anything outside it: no files, embeds, video, invites,
/// mass mentions or moderation.
pub static GUEST_MASK: Lazy<u64> = Lazy::new(|| {
    ChannelPermission::ViewChannel
        + ChannelPermission::ReadMessageHistory
        + ChannelPermission::Connect
        + ChannelPermission::Speak
        + ChannelPermission::Listen
        + ChannelPermission::SendMessage
        + ChannelPermission::React
});

pub static DEFAULT_PERMISSION_VIEW_ONLY: Lazy<u64> =
    Lazy::new(|| ChannelPermission::ViewChannel + ChannelPermission::ReadMessageHistory);

pub static DEFAULT_PERMISSION: Lazy<u64> = Lazy::new(|| {
    DEFAULT_PERMISSION_VIEW_ONLY.add(
        ChannelPermission::SendMessage
            + ChannelPermission::InviteOthers
            + ChannelPermission::SendEmbeds
            + ChannelPermission::UploadFiles
            + ChannelPermission::Connect
            + ChannelPermission::Speak
            + ChannelPermission::Listen
            + ChannelPermission::Video
            + ChannelPermission::UseSoundboard
            + ChannelPermission::UseWatchTogether
    )
});

pub static DEFAULT_PERMISSION_SAVED_MESSAGES: u64 = ChannelPermission::GrantAllSafe as u64;

pub static DEFAULT_PERMISSION_DIRECT_MESSAGE: Lazy<u64> = Lazy::new(|| {
    DEFAULT_PERMISSION.add(ChannelPermission::ManageChannel + ChannelPermission::React + ChannelPermission::Masquerade)
});

pub static DEFAULT_PERMISSION_SERVER: Lazy<u64> = Lazy::new(|| {
    DEFAULT_PERMISSION.add(
        ChannelPermission::React
            + ChannelPermission::ChangeNickname
            + ChannelPermission::ChangeAvatar,
    )
});

pub static DEFAULT_WEBHOOK_PERMISSIONS: Lazy<u64> = Lazy::new(|| {
    ChannelPermission::SendMessage
        + ChannelPermission::SendEmbeds
        + ChannelPermission::Masquerade
        + ChannelPermission::React
});
