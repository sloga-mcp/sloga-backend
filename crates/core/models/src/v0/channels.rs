#![allow(deprecated)]
use super::{File, UserVoiceState};

use iso8601_timestamp::Timestamp;
use revolt_permissions::{Override, OverrideField};
use std::collections::{HashMap, HashSet};

#[cfg(feature = "rocket")]
use rocket::FromForm;

auto_derived!(
    /// Channel
    #[serde(tag = "channel_type")]
    pub enum Channel {
        /// Personal "Saved Notes" channel which allows users to save messages
        SavedMessages {
            /// Unique Id
            #[cfg_attr(feature = "serde", serde(rename = "_id"))]
            id: String,
            /// Id of the user this channel belongs to
            user: String,
        },
        /// Direct message channel between two users
        DirectMessage {
            /// Unique Id
            #[cfg_attr(feature = "serde", serde(rename = "_id"))]
            id: String,

            /// Whether this direct message channel is currently open on both sides
            active: bool,
            /// 2-tuple of user ids participating in direct message
            recipients: Vec<String>,
            /// Id of the last message sent in this channel
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            last_message_id: Option<String>,
        },
        /// Group channel between 1 or more participants
        Group {
            /// Unique Id
            #[cfg_attr(feature = "serde", serde(rename = "_id"))]
            id: String,

            /// Display name of the channel
            name: String,
            /// User id of the owner of the group
            owner: String,
            /// Channel description
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            description: Option<String>,
            /// Array of user ids participating in channel
            recipients: Vec<String>,

            /// Custom icon attachment
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            icon: Option<File>,
            /// Id of the last message sent in this channel
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            last_message_id: Option<String>,

            /// Permissions assigned to members of this group
            /// (does not apply to the owner of the group)
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            permissions: Option<i64>,

            /// Whether this group is marked as not safe for work
            #[cfg_attr(
                feature = "serde",
                serde(skip_serializing_if = "crate::if_false", default)
            )]
            nsfw: bool,
            /// Whether clients should hide this group behind a
            /// click-to-reveal spoiler gate
            #[cfg_attr(
                feature = "serde",
                serde(skip_serializing_if = "crate::if_false", default)
            )]
            spoiler: bool,

            /// Voice call configuration for this group (limits, on/off)
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            voice: Option<VoiceInformation>,

            /// Whether this group only takes end-to-end encrypted messages.
            /// Set when the group is created; no edit route can set or
            /// clear it.
            #[cfg_attr(
                feature = "serde",
                serde(skip_serializing_if = "crate::if_false", default)
            )]
            e2ee_only: bool,
        },
        /// Text channel belonging to a server
        TextChannel {
            /// Unique Id
            #[cfg_attr(feature = "serde", serde(rename = "_id"))]
            id: String,
            /// Id of the server this channel belongs to
            server: String,

            /// Display name of the channel
            name: String,
            /// Channel description
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            description: Option<String>,

            /// Custom icon attachment
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            icon: Option<File>,
            /// Id of the last message sent in this channel
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            last_message_id: Option<String>,

            /// Default permissions assigned to users in this channel
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            default_permissions: Option<OverrideField>,
            /// Permissions assigned based on role to this channel
            #[cfg_attr(
                feature = "serde",
                serde(
                    default = "HashMap::<String, OverrideField>::new",
                    skip_serializing_if = "HashMap::<String, OverrideField>::is_empty"
                )
            )]
            role_permissions: HashMap<String, OverrideField>,

            /// Whether this channel is marked as not safe for work
            #[cfg_attr(
                feature = "serde",
                serde(skip_serializing_if = "crate::if_false", default)
            )]
            nsfw: bool,
            /// Whether clients should hide this channel behind a
            /// click-to-reveal spoiler gate
            #[cfg_attr(
                feature = "serde",
                serde(skip_serializing_if = "crate::if_false", default)
            )]
            spoiler: bool,

            /// Voice Information for when this channel is also a voice channel
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            voice: Option<VoiceInformation>,

            /// The channel's slowmode delay in seconds
            #[serde(skip_serializing_if = "Option::is_none")]
            slowmode: Option<u64>,

            /// Whether this text channel is an announcement channel that
            /// other servers' channels can follow (Discord-style
            /// publish/crosspost fan-out). Absent / `None` means an
            /// ordinary text channel.
            #[serde(skip_serializing_if = "Option::is_none")]
            announcement: Option<bool>,

            /// Whether this channel is a protected (end-to-end encrypted)
            /// channel. One-way: once true it is never false. Only
            /// `PUT /channels/:id/protect` sets it; no edit route can.
            #[cfg_attr(
                feature = "serde",
                serde(skip_serializing_if = "crate::if_false", default)
            )]
            protected: bool,

            /// Protected channels only (design §2.1 "S4"): the history
            /// boundary and wipe state. Absent on a channel protected while
            /// empty. Informational: clients take both from the verified
            /// seat list, never from this field. Boxed so every `Channel` value
            /// stays small (debug-build futures hold many)
            #[cfg_attr(
                feature = "serde",
                serde(default, skip_serializing_if = "Option::is_none")
            )]
            protected_history: Option<Box<ProtectedHistory>>,

            /// Whether this is a voice channel without a text chat. Set when
            /// the channel is created; no edit route can change it.
            #[cfg_attr(
                feature = "serde",
                serde(skip_serializing_if = "crate::if_false", default)
            )]
            no_text: bool,
        },
        /// Thread belonging to a server text channel
        Thread {
            /// Unique Id
            #[cfg_attr(feature = "serde", serde(rename = "_id"))]
            id: String,
            /// Id of the server this thread belongs to
            server: String,
            /// Id of the parent text channel this thread hangs off
            parent_channel: String,

            /// Display name of the thread
            name: String,
            /// Id of the user that created this thread
            creator: String,
            /// Id of the message in the parent channel this thread was created from
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            origin_message_id: Option<String>,
            /// Id of the last message sent in this thread
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            last_message_id: Option<String>,

            /// Whether this thread is archived
            #[cfg_attr(
                feature = "serde",
                serde(skip_serializing_if = "crate::if_false", default)
            )]
            archived: bool,
            /// When the archive state of this thread last changed
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            archived_timestamp: Option<String>,
            /// Minutes of inactivity after which this thread auto-archives
            /// (0 = Never, otherwise 1 up to two years)
            #[cfg_attr(
                feature = "serde",
                serde(default = "default_auto_archive_minutes")
            )]
            auto_archive_minutes: u32,

            /// Whether this thread is locked
            #[cfg_attr(
                feature = "serde",
                serde(skip_serializing_if = "crate::if_false", default)
            )]
            locked: bool,

            /// Ids of this forum's tags applied to this thread
            /// (only ever set on threads whose parent is a forum channel)
            #[cfg_attr(
                feature = "serde",
                serde(default, skip_serializing_if = "Vec::is_empty")
            )]
            applied_tags: Vec<String>,
        },
        /// Forum channel belonging to a server; every post is a thread
        Forum {
            /// Unique Id
            #[cfg_attr(feature = "serde", serde(rename = "_id"))]
            id: String,
            /// Id of the server this channel belongs to
            server: String,

            /// Display name of the channel
            name: String,
            /// Channel description
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            description: Option<String>,

            /// Custom icon attachment
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            icon: Option<File>,
            /// Id of the last message sent in a post under this forum
            /// (drives the existing unread / ack machinery unchanged)
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            last_message_id: Option<String>,

            /// Default permissions assigned to users in this channel
            #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
            default_permissions: Option<OverrideField>,
            /// Permissions assigned based on role to this channel
            #[cfg_attr(
                feature = "serde",
                serde(
                    default = "HashMap::<String, OverrideField>::new",
                    skip_serializing_if = "HashMap::<String, OverrideField>::is_empty"
                )
            )]
            role_permissions: HashMap<String, OverrideField>,

            /// Whether this channel is marked as not safe for work
            #[cfg_attr(
                feature = "serde",
                serde(skip_serializing_if = "crate::if_false", default)
            )]
            nsfw: bool,
            /// Whether clients should hide this channel behind a
            /// click-to-reveal spoiler gate
            #[cfg_attr(
                feature = "serde",
                serde(skip_serializing_if = "crate::if_false", default)
            )]
            spoiler: bool,

            /// Tags that can be applied to posts in this forum
            #[cfg_attr(
                feature = "serde",
                serde(default, skip_serializing_if = "Vec::is_empty")
            )]
            tags: Vec<ForumTag>,
            /// Whether every post must carry at least one tag
            #[cfg_attr(
                feature = "serde",
                serde(skip_serializing_if = "crate::if_false", default)
            )]
            require_tag: bool,
            /// Default ordering of the post browse view
            #[cfg_attr(feature = "serde", serde(default))]
            default_sort: ForumSortOrder,
            /// Whether `default_sort` is imposed on every reader rather than
            /// being the order the browse view merely opens on
            #[cfg_attr(
                feature = "serde",
                serde(skip_serializing_if = "crate::if_false", default)
            )]
            force_sort: bool,
            /// How the forum lists its posts by default; readers can override
            /// it for themselves
            #[cfg_attr(feature = "serde", serde(default))]
            default_layout: ForumLayout,
            /// Default auto-archive duration for new posts in this forum, in
            /// minutes (0 = Never, otherwise 1 up to two years; see
            /// `Channel::is_valid_auto_archive_minutes`)
            #[cfg_attr(
                feature = "serde",
                serde(default = "default_forum_auto_archive_minutes")
            )]
            default_auto_archive_minutes: u32,
        },
    }

    /// Tag that can be applied to posts in a forum channel
    pub struct ForumTag {
        /// Unique Id of this tag (server-assigned ulid)
        pub id: String,
        /// Display name of the tag
        pub name: String,
        /// Emoji shown alongside the tag name
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub emoji: Option<String>,
        /// Whether only members with ManageChannel may apply this tag
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_false", default)
        )]
        pub moderated: bool,
    }

    /// Default ordering of a forum's post browse view
    #[derive(Default)]
    pub enum ForumSortOrder {
        /// Most recently active post first
        #[default]
        LatestActivity,
        /// Most recently created post first
        CreationDate,
        /// By post title, 0-9 then A-Z
        Alphabetical,
    }

    /// How a forum's post browse view lists its posts
    #[derive(Default)]
    pub enum ForumLayout {
        /// Preview cards (title, starter excerpt, tags)
        #[default]
        Modern,
        /// One row per post: author, title, tags, last reply, reply count
        Classic,
        /// Table with topic, replies and last post columns
        ClassicPlus,
    }

    /// How calls in a server voice channel are encrypted
    #[derive(Default, Copy, Hash)]
    pub enum VoiceE2eeMode {
        /// Encrypted while everyone can, otherwise downgraded
        #[default]
        Automatic,
        /// Never encrypted
        Open,
        /// Only apps with an encryption device may join
        EncryptedOnly,
        /// A mode this build does not know
        #[cfg_attr(feature = "serde", serde(other))]
        Unknown,
    }

    /// Voice information for a channel
    #[derive(Default)]
    #[cfg_attr(feature = "validator", derive(validator::Validate))]
    pub struct VoiceInformation {
        /// Maximium amount of users allowed in the voice channel at once
        #[cfg_attr(feature = "validator", validate(range(min = 1)))]
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub max_users: Option<usize>,
        /// Whether voice/video calling is turned off for this channel
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_false", default)
        )]
        pub disabled: bool,
        /// How calls in this channel are encrypted (server voice channels
        /// only). Absent means Automatic.
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub e2ee_mode: Option<VoiceE2eeMode>,
        /// Whether guests may join calls in this channel. Only ever set
        /// while the mode is Open; absent means no.
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub allow_guests: Option<bool>,
    }

    /// Voice settings as sent in a channel edit
    ///
    /// Every key is optional, so a key left out can be told apart from one
    /// set to its default.
    #[derive(Default)]
    #[cfg_attr(feature = "validator", derive(validator::Validate))]
    pub struct DataEditVoiceInformation {
        /// Maximium amount of users allowed in the voice channel at once
        #[cfg_attr(feature = "validator", validate(range(min = 1)))]
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub max_users: Option<usize>,
        /// Whether voice/video calling is turned off for this channel
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub disabled: Option<bool>,
        /// How calls in this channel are encrypted (server voice channels
        /// only)
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub e2ee_mode: Option<VoiceE2eeMode>,
        /// Whether guests may join calls in this channel (Open mode only)
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub allow_guests: Option<bool>,
    }

    /// A protected channel's pre-protect history (design §2.1 "S4")
    pub struct ProtectedHistory {
        /// The boundary message id B: plaintext at or below it predates the
        /// protect. Never changes once written
        pub boundary: String,
        /// Where the history wipe stands
        pub wipe: HistoryWipe,
    }

    /// State of a protected channel's history wipe. Only moves `none ->
    /// requested -> done` (design §2.1 "S4")
    #[cfg_attr(feature = "serde", serde(tag = "state", rename_all = "snake_case"))]
    pub enum HistoryWipe {
        /// The history is kept
        None,
        /// The owner asked for the wipe; the rows are unservable from now
        Requested {
            /// When the wipe was requested
            at: Timestamp,
            /// The user who requested it
            by: String,
        },
        /// Every plaintext row at or below the boundary is deleted
        Done {
            /// When the wipe finished
            at: Timestamp,
            /// Rows deleted
            count: u64,
        },
    }

    /// Partial representation of a channel
    #[derive(Default)]
    pub struct PartialChannel {
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub name: Option<String>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub owner: Option<String>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub description: Option<String>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub icon: Option<File>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub nsfw: Option<bool>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub spoiler: Option<bool>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub active: Option<bool>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub permissions: Option<i64>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub role_permissions: Option<HashMap<String, OverrideField>>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub default_permissions: Option<OverrideField>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub last_message_id: Option<String>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub voice: Option<VoiceInformation>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub slowmode: Option<u64>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub archived: Option<bool>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub archived_timestamp: Option<String>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub tags: Option<Vec<ForumTag>>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub require_tag: Option<bool>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub default_sort: Option<ForumSortOrder>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub force_sort: Option<bool>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub default_layout: Option<ForumLayout>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub auto_archive_minutes: Option<u32>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub default_auto_archive_minutes: Option<u32>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub applied_tags: Option<Vec<String>>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub announcement: Option<bool>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub protected: Option<bool>,
        /// Carried by the protect update and the wipe updates only
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub protected_history: Option<Box<ProtectedHistory>>,
    }

    /// Optional fields on channel object
    pub enum FieldsChannel {
        Description,
        Icon,
        DefaultPermissions,
        Voice,
        Tags,
        /// Clears the voice user limit. Never echoed back in an update's
        /// `clear`.
        VoiceMaxUsers,
    }

    /// New webhook information
    #[cfg_attr(feature = "validator", derive(validator::Validate))]
    pub struct DataEditChannel {
        /// Channel name
        ///
        /// The shared validator allows up to 100 characters (forum post
        /// titles); channel_edit enforces the 32-character limit for every
        /// channel type except forum-post threads.
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 100)))]
        pub name: Option<String>,

        /// Channel description
        #[cfg_attr(feature = "validator", validate(length(min = 0, max = 1024)))]
        pub description: Option<String>,

        /// Group owner
        pub owner: Option<String>,

        /// Icon
        ///
        /// Provide an Autumn attachment Id.
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 128)))]
        pub icon: Option<String>,

        /// Whether this channel is age-restricted
        pub nsfw: Option<bool>,

        /// Whether clients should hide this channel behind a
        /// click-to-reveal spoiler gate
        pub spoiler: Option<bool>,

        /// Whether this channel is archived
        pub archived: Option<bool>,

        /// Voice settings for voice channels
        ///
        /// Sent with neither `e2ee_mode` nor `allow_guests`, it replaces
        /// the user limit and the on/off switch as a whole and keeps the
        /// stored mode and guest setting. Sent with either, every key left
        /// out keeps its stored value.
        pub voice: Option<DataEditVoiceInformation>,

        /// Only meaningful together with a voice mode change: ends the live
        /// call so the change can apply
        #[cfg_attr(feature = "serde", serde(default))]
        pub end_call: Option<bool>,

        /// The channel's slow mode delay in seconds, up to 6 hours
        #[cfg_attr(feature = "validator", validate(range(min = 0, max = 21600)))]
        pub slowmode: Option<u64>,

        /// Tag definitions for a forum channel (replaces the whole set;
        /// tags without an id are new and get a server-assigned id)
        pub tags: Option<Vec<DataForumTag>>,

        /// Whether every post in a forum must carry at least one tag
        pub require_tag: Option<bool>,

        /// Default ordering of a forum's post browse view
        pub default_sort: Option<ForumSortOrder>,

        /// Whether to impose `default_sort` on every reader of this forum
        /// (forum channels only). An info board is the case this exists for:
        /// the operator wants one listing everybody sees, not a default each
        /// member can sort away from.
        pub force_sort: Option<bool>,

        /// Default layout of a forum's post browse view (forum channels
        /// only); readers can override it for themselves
        pub default_layout: Option<ForumLayout>,

        /// Minutes of inactivity after which this thread / forum post
        /// auto-archives (threads and forum posts only;
        /// 0 = Never, otherwise 1 up to two years)
        pub auto_archive_minutes: Option<u32>,

        /// Default auto-archive duration for new posts in a forum, in minutes
        /// (forum channels only; 0 = Never, otherwise 1 up to two years)
        pub default_auto_archive_minutes: Option<u32>,

        /// Ids of forum tags applied to this post (forum-post threads only;
        /// replaces the whole set)
        pub applied_tags: Option<Vec<String>>,

        /// Whether this text channel is an announcement channel
        /// (server text channels only; ManageChannel required)
        pub announcement: Option<bool>,

        /// Fields to remove from channel
        #[cfg_attr(feature = "serde", serde(default))]
        pub remove: Vec<FieldsChannel>,
    }

    /// Forum tag definition as submitted by a client
    pub struct DataForumTag {
        /// Id of an existing tag to keep/edit; omit for a new tag
        pub id: Option<String>,
        /// Display name of the tag
        pub name: String,
        /// Emoji shown alongside the tag name
        pub emoji: Option<String>,
        /// Whether only members with ManageChannel may apply this tag
        #[cfg_attr(feature = "serde", serde(default))]
        pub moderated: bool,
    }

    /// Create new group
    #[derive(Default)]
    #[cfg_attr(feature = "validator", derive(validator::Validate))]
    pub struct DataCreateGroup {
        /// Group name
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 32)))]
        pub name: String,
        /// Group description
        #[cfg_attr(feature = "validator", validate(length(min = 0, max = 1024)))]
        pub description: Option<String>,
        /// Group icon
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 128)))]
        pub icon: Option<String>,
        /// Array of user IDs to add to the group
        ///
        /// Must be friends with these users.
        #[cfg_attr(feature = "validator", validate(length(min = 0, max = 49)))]
        #[serde(default)]
        pub users: HashSet<String>,
        /// Whether this group is age-restricted
        #[serde(skip_serializing_if = "Option::is_none")]
        pub nsfw: Option<bool>,
        /// Whether clients should hide this group behind a
        /// click-to-reveal spoiler gate
        #[serde(skip_serializing_if = "Option::is_none")]
        pub spoiler: Option<bool>,
    }

    /// Create new thread
    #[derive(Default)]
    #[cfg_attr(feature = "validator", derive(validator::Validate))]
    pub struct DataCreateThread {
        /// Thread name
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 32)))]
        pub name: String,
        /// Minutes of inactivity after which the thread auto-archives
        /// (0 = Never, otherwise 1 up to two years; omitted = 1440)
        pub auto_archive_minutes: Option<u32>,
    }

    /// Server Channel Type
    #[derive(Default)]
    pub enum LegacyServerChannelType {
        /// Text Channel
        #[default]
        Text,
        /// Voice Channel
        Voice,
        /// Forum Channel
        Forum,
    }

    /// Create a new post in a forum channel
    #[cfg_attr(feature = "validator", derive(validator::Validate))]
    pub struct DataCreateForumPost {
        /// Post title (becomes the thread name)
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 100)))]
        pub title: String,
        /// Ids of forum tags applied to this post
        #[cfg_attr(feature = "serde", serde(default))]
        pub tags: Vec<String>,
        /// Minutes of inactivity after which the post auto-archives
        /// (0 = Never, otherwise 1 up to two years; omitted = the forum's
        /// default_auto_archive_minutes)
        pub auto_archive_minutes: Option<u32>,
        /// Starter message of the post
        pub message: super::DataMessageSend,
    }

    /// A newly created forum post with its starter message
    pub struct ForumPostResponse {
        /// The post (a thread under the forum)
        pub post: Channel,
        /// The starter message (its id equals the post's id)
        pub message: super::Message,
    }

    /// A page of forum posts
    pub struct ForumPostsResponse {
        /// Posts, ordered by the requested sort
        pub posts: Vec<Channel>,
        /// Starter messages for this page's posts (present when
        /// `include_starters` was set; each message's id equals its post's id)
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub starters: Option<Vec<super::Message>>,
        /// Reply count and latest message id for each of this page's posts
        /// (present only when requested with `include_stats` and the caller
        /// can read message history)
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub stats: Option<Vec<ForumPostStats>>,
        /// Latest message of each of this page's posts (present only when
        /// requested with `include_stats` and the caller can read message
        /// history)
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub last_messages: Option<Vec<super::Message>>,
        /// Users referenced by this page (present only when requested with
        /// `include_users`: the creators of every returned post, plus, with
        /// message history, the authors of the starters and last messages)
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub users: Option<Vec<super::User>>,
        /// Server members referenced by this page (present only when
        /// requested with `include_users`: the creators of every returned
        /// post, plus, with message history, the authors of the starters and
        /// last messages)
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub members: Option<Vec<super::Member>>,
    }

    /// Activity summary of a single forum post
    pub struct ForumPostStats {
        /// Id of the post
        #[cfg_attr(feature = "serde", serde(rename = "_id"))]
        pub id: String,
        /// Number of replies in the post; replies exclude the post's
        /// starter message (system messages count as replies)
        pub replies: u32,
        /// Id of the post's latest message (the starter when it has no
        /// replies; absent when the post has no messages at all)
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub last_message_id: Option<String>,
    }

    /// Create new server channel
    #[derive(Default)]
    #[cfg_attr(feature = "validator", derive(validator::Validate))]
    pub struct DataCreateServerChannel {
        /// Channel type
        #[serde(rename = "type", default = "LegacyServerChannelType::default")]
        pub channel_type: LegacyServerChannelType,
        /// Channel name
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 32)))]
        pub name: String,
        /// Channel description
        #[cfg_attr(feature = "validator", validate(length(min = 0, max = 1024)))]
        pub description: Option<String>,
        /// Whether this channel is age restricted
        #[serde(skip_serializing_if = "Option::is_none")]
        pub nsfw: Option<bool>,

        /// Whether clients should hide this channel behind a
        /// click-to-reveal spoiler gate
        #[serde(skip_serializing_if = "Option::is_none")]
        pub spoiler: Option<bool>,

        /// Voice Information for when this channel is also a voice channel
        #[serde(skip_serializing_if = "Option::is_none")]
        pub voice: Option<VoiceInformation>,

        /// Whether this text channel is created as an announcement channel
        #[serde(skip_serializing_if = "Option::is_none")]
        pub announcement: Option<bool>,

        /// Whether this channel is created as this server's AFK voice channel
        ///
        /// Voice channels only. A `true` here on a Text or Forum channel is
        /// rejected rather than silently dropped. Requires `ManageServer` on
        /// top of the create-channel route's `ManageChannel`, because the
        /// designation is stored on the SERVER (`Server.afk_channel_id`), not
        /// on the channel.
        ///
        /// This is a route-level field. The DB-layer
        /// `Channel::create_server_channel` never reads it, so every other
        /// caller of that function silently ignores it.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub afk: Option<bool>,

        /// Idle timeout in SECONDS before a member is moved to this channel
        ///
        /// Constrained to `Server::AFK_TIMEOUT_CHOICES`. Only read when
        /// `afk` is `true`; supplied on its own it is ignored, so a request
        /// that does not ask for the AFK designation behaves exactly as it did
        /// before this field existed.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub afk_timeout: Option<u32>,

        /// Designate with NO idle timeout ("Never"), clearing any timeout the
        /// server already has
        ///
        /// Only valid alongside `afk: true` and without `afk_timeout`; any
        /// other combination is rejected. Without this a creation could only
        /// set a timeout or keep the server's existing one, never remove it.
        #[cfg_attr(feature = "serde", serde(default))]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub afk_timeout_never: Option<bool>,
    }

    /// Create a protected text channel in a Protected server, under an id
    /// reserved for it, together with its first seat list.
    ///
    /// Sending the same request again after no answer came is safe: once the
    /// channel exists it answers the channel and sends its events again. It
    /// writes nothing else, so the audit log has the create only if the
    /// first request lived to write it: a second one can't know whether that
    /// is still under way, and would log one create twice.
    ///
    /// As soon as a newer seat list was published for the channel, the
    /// request is refused although the channel exists. An app that gets a
    /// refusal for a request it sent before reads
    /// `GET /servers/:id/protected_state`: a channel with that id was
    /// created. Only when it is neither there nor in `unreadable_channels`
    /// was it not, and a new id has to be reserved.
    #[cfg_attr(feature = "validator", derive(validator::Validate))]
    pub struct DataCreateProtectedChannel {
        /// The reserved channel id
        pub channel_id: String,
        /// Channel name
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 32)))]
        pub name: String,
        /// Channel description
        #[cfg_attr(feature = "validator", validate(length(min = 0, max = 1024)))]
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub description: Option<String>,
        /// Whether this channel is age restricted
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub nsfw: Option<bool>,
        /// The first seat list. It brings no older history
        pub protect: DataProtectChannel,
    }

    /// New default permissions
    #[serde(untagged)]
    pub enum DataDefaultChannelPermissions {
        Value {
            /// Permission values to set for members in a `Group`
            permissions: u64,
        },
        Field {
            /// Allow / deny values to set for members in this server channel
            permissions: Override,
        },
    }

    /// New role permissions
    pub struct DataSetRolePermissions {
        /// Allow / deny values to set for this role
        pub permissions: Override,
    }

    /// Options when deleting a channel
    #[cfg_attr(feature = "rocket", derive(FromForm))]
    pub struct OptionsChannelDelete {
        /// Whether to not send a leave message
        pub leave_silently: Option<bool>,
    }

    /// Voice server token response
    pub struct CreateVoiceUserResponse {
        /// Token for authenticating with the voice server
        pub token: String,
        /// Url of the livekit server to connect to
        pub url: String,
        /// The channel's call encryption mode for this call. Absent means
        /// Automatic.
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub e2ee_mode: Option<VoiceE2eeMode>,
    }

    /// Voice state for a channel
    pub struct ChannelVoiceState {
        pub id: String,
        /// The states of the users who are connected to the channel
        pub participants: Vec<UserVoiceState>,
    }

    /// Join a voice channel
    pub struct DataJoinCall {
        /// Name of the node to join
        pub node: Option<String>,
        /// Whether to force disconnect any other existing voice connections
        ///
        /// Useful for disconnecting on another device and joining on a new.
        pub force_disconnect: Option<bool>,
        /// Users which should be notified of the call starting
        ///
        /// Only used when the user is the first one connected.
        pub recipients: Option<Vec<String>>,
        /// E2EE device id joining the call (media E2EE).
        ///
        /// When present (requires media E2EE to be enabled) it must be a
        /// registered E2EE device of the calling user whose session is bound
        /// to it; the LiveKit participant identity then becomes
        /// `{user_id}:{device_id}` so per-device frame keys map injectively
        /// onto SFU participants.
        pub device_id: Option<String>,
        /// Whether this join is the client's own automatic rejoin after a
        /// dropped connection.
        ///
        /// A rejoin must never take the seat back from a connection that is
        /// live in ANOTHER channel (a sibling that was moved while this one
        /// was offline): when set, such a join is refused with
        /// `AlreadyConnected` before anything is disconnected. Absent means
        /// false, the deliberate join, which still force-disconnects as
        /// before.
        #[cfg_attr(feature = "serde", serde(default))]
        pub rejoin: Option<bool>,
        /// This join answers a ring. For a direct message or group whose call
        /// nobody is in any more it is refused with `CallEnded` instead of
        /// starting a new call.
        #[cfg_attr(feature = "serde", serde(default))]
        pub answer: Option<bool>,
        /// The caller pressed the video button. A hint for the ring only; it
        /// grants nothing.
        #[cfg_attr(feature = "serde", serde(default))]
        pub video: Option<bool>,
        /// The newest call encryption mode rules this app knows.
        ///
        /// CLIENT-CLAIMED: a self-report the server cannot verify. It is
        /// used only to keep apps that predate the Encrypted-only mode out
        /// of such calls; it grants nothing.
        #[cfg_attr(feature = "serde", serde(default))]
        pub voice_mode_level: Option<u32>,
    }

    /// Report that this client has been idle in a voice call
    ///
    /// CLIENT-CLAIMED: a self-report the server cannot verify. It grants
    /// nothing; it can only get its own author moved to the AFK channel.
    pub struct DataAfkIdle {
        /// Seconds since this client last saw activity from its user
        ///
        /// Relative, so no client clock travels on the wire: the server
        /// stamps the claim from its own clock and caps it at one hour.
        pub idle_for: u32,
    }

    /// Ask for a token for a native screen-share leg
    ///
    /// The leg is a SECOND, publish-only LiveKit participant owned by the
    /// device that is already in the call: no web runtime on Android exposes
    /// screen capture, and a native MediaProjection capture cannot be handed
    /// to the WebView's WebRTC stack as a track.
    pub struct DataScreenLeg {
        /// E2EE device id the leg is being minted for.
        ///
        /// Must be a registered E2EE device of the calling user whose session
        /// is bound to it, AND must be the device that currently holds the
        /// call's participant identity — the leg identity is derived from the
        /// live primary mapping, never from this field. Absent means the
        /// primary joined without a device id (a bare, non-E2EE identity).
        pub device_id: Option<String>,
    }

    pub struct ChannelSlowmode {
        pub channel_id: String,
        pub duration: u64,
        pub retry_after: u64,
    }

    /// Where a channel entitlement came from (protected channels design
    /// §2.2). S1 mints `AdminGrant` only; the others are reserved for S5.
    pub enum ChannelEntitlementSource {
        AdminGrant,
        Prot,
        Crowdfund,
    }

    /// Lifecycle state of a channel entitlement (design §2.2). S1 uses
    /// `Active` only; the others are reserved for S5.
    pub enum ChannelEntitlementState {
        Active,
        Grace,
        Frozen,
        Deleted,
    }

    /// The admin-granted right to protect one channel (design §2.2)
    pub struct ChannelEntitlement {
        /// Unique Id
        #[cfg_attr(feature = "serde", serde(rename = "_id"))]
        pub id: String,
        /// Channel this entitlement belongs to
        pub channel_id: String,
        /// Server the channel belongs to
        pub server_id: String,
        /// How the entitlement was obtained
        pub source: ChannelEntitlementSource,
        /// Most seats in use (active + cooling) at once, `1..=100`
        pub slot_cap: u32,
        /// Per-user device cap; absent = the configured default, `0` =
        /// unlimited (still bounded by the 100-leaf cap)
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub device_cap: Option<u32>,
        /// Lifecycle state
        pub state: ChannelEntitlementState,
        /// Privileged user that granted it
        pub granted_by: String,
        /// When it was first granted
        pub created_at: Timestamp,
    }

    /// Privileged: grant (or update) a channel entitlement
    /// (`PUT /channels/:channel_id/protected_entitlement`, design §7.2)
    #[cfg_attr(feature = "validator", derive(validator::Validate))]
    pub struct DataGrantChannelEntitlement {
        /// Most seats in use at once
        #[cfg_attr(feature = "validator", validate(range(min = 1, max = 100)))]
        pub slot_cap: u32,
        /// Per-user device cap; absent = the configured default, `0` =
        /// unlimited
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub device_cap: Option<u32>,
    }

    /// An owner handover statement and its signature (design §2.4, §4.6)
    pub struct SignedHandover {
        /// Exact canonical handover body (design §4.6)
        pub body: String,
        /// b64 Ed25519 signature by the `from` device
        pub signature: String,
    }

    /// A channel authority and its signature (design §2.4, §4.10)
    pub struct SignedAuthority {
        /// Exact canonical authority body (design §4.10)
        pub body: String,
        /// b64 Ed25519 signature over `body`
        pub signature: String,
    }

    /// An owner-signed seat list as submitted to protect (the genesis list)
    /// or `PUT /channels/:channel_id/seats` (design §4.1, §7.2)
    pub struct DataSeatList {
        /// Exact canonical body (design §4.1), byte-for-byte as signed
        pub body: String,
        /// b64 Ed25519 signature over `body`
        pub signature: String,
        /// The signing device; must equal the body's `signer_device_id`
        pub signer_device_id: String,
        /// Handover statement to append to the stored chain
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub handover: Option<SignedHandover>,
        /// v2 lists only: the channel authority the body's `authority:` line
        /// names (design §4.3 step 3b)
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub authority: Option<SignedAuthority>,
    }

    /// Protect a channel (`PUT /channels/:channel_id/protect`, design §7.2)
    pub struct DataProtectChannel {
        /// The genesis seat list (`version: 1`)
        pub seat_list: DataSeatList,
        /// S4: whether the genesis wipes the pre-protect history. Absent
        /// takes the signed `pre_history` line; present must agree with it
        /// (design §4.3 "S4", §7.2 "S4")
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub wipe_history: Option<bool>,
    }

    /// The channel's newest stored seat list (design §2.4, §7.2)
    pub struct ChannelSeatListInfo {
        /// The body's version
        pub version: i64,
        /// Exact canonical body, byte-for-byte as signed
        pub body: String,
        /// b64 Ed25519 signature over `body`
        pub signature: String,
        /// The body's `signer_user_id`
        pub signer_user_id: String,
        /// The body's `signer_device_id`
        pub signer_device_id: String,
        /// Append-only owner handover chain
        pub handovers: Vec<SignedHandover>,
        /// v2 lists only: the stored channel authority; absent when none
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub authority: Option<SignedAuthority>,
    }

    /// One active seat (design §7.2)
    pub struct ChannelSeatInfo {
        /// Seated user
        pub user_id: String,
        /// Last time the seat became active
        pub seated_at: Timestamp,
        /// Whether the seated user has lost ViewChannel. Serialized only
        /// when the caller is the server owner; absent otherwise
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub seated_without_access: Option<bool>,
    }

    /// Why a seat was released (design §2.3 `release_cause`)
    #[derive(Copy)]
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum SeatReleaseCauseInfo {
        /// The owner's seat list unseated the user
        OwnerUnseat,
        /// The server removed the user (kick, ban, leave, account deletion)
        ServerRemoval,
        /// The reconciler found the user lost access to the channel
        AccessLost,
        /// Released before any of the user's devices received the keys
        DeviceNeverJoined,
    }

    /// One released seat still counting against the slot cap (design §2.3,
    /// §7.2)
    pub struct ChannelSeatCoolingInfo {
        /// User whose seat was released
        pub user_id: String,
        /// When the seat was released
        pub released_at: Timestamp,
        /// When the seat stops counting against the slot cap
        pub cooldown_until: Timestamp,
        /// Why the seat was released. Serialized only when the caller is the
        /// server owner; absent otherwise
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub cause: Option<SeatReleaseCauseInfo>,
    }

    /// Seat state of a channel (`GET` and `PUT /channels/:channel_id/seats`,
    /// design §7.2). The list and the epoch come from one snapshot read.
    pub struct ResponseChannelSeats {
        /// Newest seat list; `null` only for a channel that is not protected
        pub list: Option<ChannelSeatListInfo>,
        /// The open Text group's `current_epoch`; `null` without one
        pub as_of_epoch: Option<i64>,
        /// The open Text group's id; `null` without one
        pub as_of_group_id: Option<String>,
        /// The open Text group's generation (S2-D33); absent without one
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub as_of_generation: Option<u32>,
        /// Ceiling a newly signed list may use (the effective entitlement
        /// cap); `null` without an entitlement
        pub entitlement_device_cap: Option<u32>,
        /// The entitlement's slot cap; `null` without an entitlement
        pub slot_cap: Option<u32>,
        /// The enforced per-user device cap; `null` without a list
        pub device_cap: Option<u32>,
        /// Seats in use (active + cooling)
        pub seats_used: u32,
        /// Active seats
        pub seats: Vec<ChannelSeatInfo>,
        /// Released seats still cooling down
        pub cooling: Vec<ChannelSeatCoolingInfo>,
        /// Owner caller only: device ids of the stored authority's
        /// `owner_devices` with no registered identity or a changed key
        /// (R27); absent = empty
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Vec::is_empty")
        )]
        pub revoked_owner_devices: Vec<String>,
        /// Owner caller only (S1 amendment 2026-11 "staff owner"): where the
        /// channel's entitlement came from, so the owner's client can tell a
        /// free (`AdminGrant`) channel from a paid one; absent for everyone
        /// else and without an entitlement
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub entitlement_source: Option<ChannelEntitlementSource>,
    }

    /// File storage of a protected channel, in bytes
    /// (`GET /channels/:channel_id/protected_storage`, design §7.7.16). Of
    /// the channel as a whole, never of one member.
    pub struct ResponseProtectedStorage {
        /// Stored files
        pub used: i64,
        /// Uploads under way; they count against the allowance too
        pub reserved: i64,
        /// Most bytes `used + reserved` may reach. May be below them when it
        /// shrank; nothing is deleted then
        pub allowance: i64,
        /// Most bytes one uploader may hold, uploads under way included
        pub share_limit: i64,
    }

    /// What one uploader holds in a protected channel
    pub struct ProtectedStorageMember {
        /// Uploader, seated or not
        pub user_id: String,
        /// Bytes of their files in sent messages; uploads under way are not
        /// counted
        pub bytes: i64,
    }

    /// Per-uploader storage of a protected channel, for the server owner
    /// (`GET /channels/:channel_id/protected_storage/members`, design
    /// §7.7.16)
    pub struct ResponseProtectedStorageMembers {
        /// Largest first, ties by user id; at most 100
        pub members: Vec<ProtectedStorageMember>,
        /// `true` when the server left out rows it could not trust, so the
        /// list is not complete; absent otherwise
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub partial: Option<bool>,
    }
);

/// Default auto-archive duration for threads, in minutes
pub(crate) fn default_auto_archive_minutes() -> u32 {
    1440
}

/// Default auto-archive duration for new posts in a forum, in minutes
pub(crate) fn default_forum_auto_archive_minutes() -> u32 {
    10080
}

impl Channel {
    /// Get a reference to this channel's id
    pub fn id(&self) -> &str {
        match self {
            Channel::DirectMessage { id, .. }
            | Channel::Group { id, .. }
            | Channel::SavedMessages { id, .. }
            | Channel::TextChannel { id, .. }
            | Channel::Thread { id, .. }
            | Channel::Forum { id, .. } => id,
        }
    }

    /// This returns a Result because the recipient name can't be determined here without a db call,
    /// which can't be done since this is models, which can't reference the database crate.
    ///
    /// If it returns None, you need to fetch the name from the db.
    pub fn name(&self) -> Option<&str> {
        match self {
            Channel::DirectMessage { .. } => None,
            Channel::SavedMessages { .. } => Some("Saved Messages"),
            Channel::TextChannel { name, .. }
            | Channel::Group { name, .. }
            | Channel::Thread { name, .. }
            | Channel::Forum { name, .. } => Some(name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DataAfkIdle, DataCreateServerChannel, DataJoinCall};

    /// AFK plan R1 A7: the create route's "Never" flag. It must travel under
    /// exactly this wire key (the client sends `afk_timeout_never: true`), and
    /// an older client that never sends it must still deserialize.
    #[test]
    fn create_channel_afk_timeout_never_is_optional_on_the_wire() {
        let data: DataCreateServerChannel =
            serde_json::from_str(r#"{"type":"Voice","name":"AFK","afk":true}"#).unwrap();
        assert_eq!(data.afk_timeout_never, None);

        let data: DataCreateServerChannel = serde_json::from_str(
            r#"{"type":"Voice","name":"AFK","afk":true,"afk_timeout_never":true}"#,
        )
        .unwrap();
        assert_eq!(data.afk_timeout_never, Some(true));

        // The field carries the file's serde-default attribute.
        let source = include_str!("channels.rs");
        let field = source
            .find("pub afk_timeout_never: Option<bool>,")
            .expect("the field exists");
        let attributes = &source[source[..field].rfind("///").expect("a doc comment")..field];
        assert!(
            attributes.contains("#[cfg_attr(feature = \"serde\", serde(default))]"),
            "afk_timeout_never lost its serde default: {attributes}"
        );
    }

    /// The idle beacon's body is exactly `idle_for` (AFK plan Wave 5b-2 wire
    /// contract). The destructure is exhaustive, so a second field does not
    /// compile; the round trip pins the wire key and the integer type.
    #[test]
    fn afk_idle_body_is_exactly_idle_for() {
        let DataAfkIdle { idle_for } =
            serde_json::from_str::<DataAfkIdle>(r#"{"idle_for":90}"#).unwrap();
        assert_eq!(idle_for, 90);
        assert_eq!(
            serde_json::to_value(DataAfkIdle { idle_for: 90 }).unwrap(),
            serde_json::json!({ "idle_for": 90 })
        );
        for invalid in [r#"{"idle_for":-1}"#, r#"{"idle_for":1.5}"#, r#"{}"#] {
            assert!(
                serde_json::from_str::<DataAfkIdle>(invalid).is_err(),
                "{invalid} must be refused"
            );
        }
    }

    /// Absent `rejoin` is the deliberate join; only an explicit `true` asks
    /// for the rejoin refusal.
    #[test]
    fn join_call_rejoin_defaults_to_absent() {
        let data: DataJoinCall = serde_json::from_str(r#"{"force_disconnect":true}"#).unwrap();
        assert_eq!(data.rejoin, None);
        let data: DataJoinCall =
            serde_json::from_str(r#"{"force_disconnect":true,"rejoin":true}"#).unwrap();
        assert_eq!(data.rejoin, Some(true));
    }

    /// An older client sends neither `answer` nor `video` and must still be
    /// understood as a plain join; both travel under exactly these wire keys.
    #[test]
    fn join_call_answer_and_video_default_to_absent() {
        let data: DataJoinCall = serde_json::from_str(r#"{"force_disconnect":true}"#).unwrap();
        assert_eq!(data.answer, None);
        assert_eq!(data.video, None);

        let data: DataJoinCall = serde_json::from_str(r#"{"answer":true,"video":true}"#).unwrap();
        assert_eq!(data.answer, Some(true));
        assert_eq!(data.video, Some(true));

        // Both fields carry the same serde-default attribute as `rejoin`.
        let source = include_str!("channels.rs");
        let start = source
            .find("pub struct DataJoinCall {")
            .expect("the struct exists");
        let body = &source[start..];
        for declaration in ["pub answer: Option<bool>,", "pub video: Option<bool>,"] {
            let field = body.find(declaration).expect("the field exists");
            let attributes = &body[body[..field].rfind("///").expect("a doc comment")..field];
            assert!(
                attributes.contains("#[cfg_attr(feature = \"serde\", serde(default))]"),
                "{declaration} lost its serde default: {attributes}"
            );
        }
    }
}

#[cfg(test)]
mod protected_dto_tests {
    use super::{
        ChannelEntitlement, ChannelEntitlementSource, ChannelEntitlementState,
        DataGrantChannelEntitlement, DataProtectChannel, DataSeatList, ResponseChannelSeats,
        ResponseProtectedStorage, ResponseProtectedStorageMembers, SeatReleaseCauseInfo,
        SignedAuthority,
    };

    /// The 7.2 `GET .../seats` example as the server owner sees it, with
    /// concrete values in its placeholders
    const SEATS_EXAMPLE_OWNER: &str = r#"{"list":{"version":3,"body":"sloga-seat-list-v1\nv:1\n...","signature":"c2ln","signer_user_id":"01JA00000000000000000USERA","signer_device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","handovers":[{"body":"sloga-owner-handover-v1\n...","signature":"aG8"}]},"as_of_epoch":7,"as_of_group_id":"0000000000000000000000000000000000000000000000000000000000000001","entitlement_device_cap":5,"slot_cap":10,"device_cap":5,"seats_used":4,"seats":[{"user_id":"01JA00000000000000000USERA","seated_at":"2026-10-04T12:00:00.000Z","seated_without_access":false}],"cooling":[{"user_id":"01JA00000000000000000USERB","released_at":"2026-10-01T12:00:00.000Z","cooldown_until":"2026-10-15T12:00:00.000Z"}]}"#;

    /// The same response as any other member sees it
    const SEATS_EXAMPLE_MEMBER: &str = r#"{"list":{"version":3,"body":"sloga-seat-list-v1\nv:1\n...","signature":"c2ln","signer_user_id":"01JA00000000000000000USERA","signer_device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","handovers":[{"body":"sloga-owner-handover-v1\n...","signature":"aG8"}]},"as_of_epoch":7,"as_of_group_id":"0000000000000000000000000000000000000000000000000000000000000001","entitlement_device_cap":5,"slot_cap":10,"device_cap":5,"seats_used":4,"seats":[{"user_id":"01JA00000000000000000USERA","seated_at":"2026-10-04T12:00:00.000Z"}],"cooling":[{"user_id":"01JA00000000000000000USERB","released_at":"2026-10-01T12:00:00.000Z","cooldown_until":"2026-10-15T12:00:00.000Z"}]}"#;

    /// A channel that is not protected and has no open Text group
    const SEATS_UNPROTECTED: &str = r#"{"list":null,"as_of_epoch":null,"as_of_group_id":null,"entitlement_device_cap":null,"slot_cap":null,"device_cap":null,"seats_used":0,"seats":[],"cooling":[]}"#;

    #[test]
    fn channel_seats_response_round_trips_the_example() {
        for example in [SEATS_EXAMPLE_OWNER, SEATS_EXAMPLE_MEMBER, SEATS_UNPROTECTED] {
            let parsed: ResponseChannelSeats = serde_json::from_str(example).unwrap();
            assert_eq!(serde_json::to_string(&parsed).unwrap(), example);
        }

        let owner: ResponseChannelSeats = serde_json::from_str(SEATS_EXAMPLE_OWNER).unwrap();
        assert_eq!(owner.seats[0].seated_without_access, Some(false));
        assert_eq!(owner.list.as_ref().unwrap().handovers.len(), 1);

        // Decision 6: the field is only on the wire when the route sets it
        let mut member = owner;
        member.seats[0].seated_without_access = None;
        assert_eq!(
            serde_json::to_string(&member).unwrap(),
            SEATS_EXAMPLE_MEMBER
        );
    }

    /// A create carries its first seat list; description and age
    /// restriction may be left out
    #[test]
    fn create_protected_channel_round_trips() {
        let wire = serde_json::json!({
            "channel_id": "01CHANNEL",
            "name": "general",
            "protect": {
                "seat_list": {
                    "body": "body",
                    "signature": "signature",
                    "signer_device_id": "device"
                }
            }
        });
        let parsed: super::DataCreateProtectedChannel =
            serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(parsed.description, None);
        assert_eq!(parsed.nsfw, None);
        assert_eq!(serde_json::to_value(&parsed).unwrap(), wire);

        for required in ["channel_id", "name", "protect"] {
            let mut missing = wire.clone();
            missing.as_object_mut().unwrap().remove(required);
            assert!(
                serde_json::from_value::<super::DataCreateProtectedChannel>(missing).is_err(),
                "{required}"
            );
        }
    }

    /// 7.7.16: exactly these four keys, all plain integers (the clients
    /// drop a body with anything else in one of them)
    #[test]
    fn protected_storage_round_trips_the_example() {
        let example =
            r#"{"used":1234,"reserved":56,"allowance":50000000000,"share_limit":25000000000}"#;
        let parsed: ResponseProtectedStorage = serde_json::from_str(example).unwrap();
        assert_eq!(
            parsed,
            ResponseProtectedStorage {
                used: 1234,
                reserved: 56,
                allowance: 50_000_000_000,
                share_limit: 25_000_000_000,
            }
        );
        assert_eq!(serde_json::to_string(&parsed).unwrap(), example);
    }

    /// 7.7.16: a user id and a number per entry, nothing about the files
    #[test]
    fn protected_storage_members_round_trips_the_example() {
        for example in [
            r#"{"members":[{"user_id":"01JA00000000000000000USERA","bytes":400},{"user_id":"01JA00000000000000000USERB","bytes":1}]}"#,
            r#"{"members":[]}"#,
            r#"{"members":[{"user_id":"01JA00000000000000000USERA","bytes":400}],"partial":true}"#,
        ] {
            let parsed: ResponseProtectedStorageMembers = serde_json::from_str(example).unwrap();
            assert_eq!(serde_json::to_string(&parsed).unwrap(), example);
        }
    }

    #[test]
    fn seat_list_bodies_round_trip() {
        let genesis = r#"{"seat_list":{"body":"sloga-seat-list-v1\nv:1\n...","signature":"c2ln","signer_device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#;
        let parsed: DataProtectChannel = serde_json::from_str(genesis).unwrap();
        assert_eq!(parsed.seat_list.handover, None);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), genesis);

        let with_handover = r#"{"body":"sloga-seat-list-v1\nv:1\n...","signature":"c2ln","signer_device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","handover":{"body":"sloga-owner-handover-v1\n...","signature":"aG8"}}"#;
        let parsed: DataSeatList = serde_json::from_str(with_handover).unwrap();
        assert_eq!(parsed.handover.as_ref().unwrap().signature, "aG8");
        assert_eq!(serde_json::to_string(&parsed).unwrap(), with_handover);

        // Unknown keys are ignored, like every neighboring request body
        let extra = with_handover.replacen('{', r#"{"future":1,"#, 1);
        assert_eq!(
            serde_json::from_str::<DataSeatList>(&extra).unwrap(),
            parsed
        );
    }

    /// The S2 `GET .../seats` response as the server owner sees it: a v2
    /// list with its authority, the generation, a revoked owner device and
    /// a cooling seat's cause (design §7.2 "S2 route changes")
    const SEATS_S2_OWNER: &str = r#"{"list":{"version":3,"body":"sloga-seat-list-v2\nv:2\n...","signature":"c2ln","signer_user_id":"01JA00000000000000000USERA","signer_device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","handovers":[],"authority":{"body":"sloga-channel-authority-v1\n...","signature":"YXV0"}},"as_of_epoch":7,"as_of_group_id":"0000000000000000000000000000000000000000000000000000000000000001","as_of_generation":2,"entitlement_device_cap":5,"slot_cap":10,"device_cap":5,"seats_used":2,"seats":[{"user_id":"01JA00000000000000000USERA","seated_at":"2026-10-04T12:00:00.000Z","seated_without_access":false}],"cooling":[{"user_id":"01JA00000000000000000USERB","released_at":"2026-10-01T12:00:00.000Z","cooldown_until":"2026-10-15T12:00:00.000Z","cause":"server_removal"}],"revoked_owner_devices":["ffffffffffffffffffffffffffffffff"]}"#;

    /// S2: every new field round-trips under its exact key; cleared, they
    /// are all absent, so a member caller (and every v1 channel) gets
    /// exactly the S1 shape (`channel_seats_response_round_trips_the_example`
    /// still pins those bytes)
    #[test]
    fn channel_seats_s2_fields_round_trip() {
        let parsed: ResponseChannelSeats = serde_json::from_str(SEATS_S2_OWNER).unwrap();
        let list = parsed.list.as_ref().unwrap();
        assert_eq!(
            list.authority,
            Some(SignedAuthority {
                body: "sloga-channel-authority-v1\n...".to_string(),
                signature: "YXV0".to_string(),
            })
        );
        assert_eq!(parsed.as_of_generation, Some(2));
        assert_eq!(
            parsed.cooling[0].cause,
            Some(SeatReleaseCauseInfo::ServerRemoval)
        );
        assert_eq!(parsed.revoked_owner_devices, vec!["f".repeat(32)]);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), SEATS_S2_OWNER);

        let mut cleared = parsed;
        cleared.list.as_mut().unwrap().authority = None;
        cleared.as_of_generation = None;
        cleared.cooling[0].cause = None;
        cleared.seats[0].seated_without_access = None;
        cleared.revoked_owner_devices.clear();
        let value = serde_json::to_value(&cleared).unwrap();
        assert!(value["list"].get("authority").is_none());
        assert!(value["cooling"][0].get("cause").is_none());
        for key in ["as_of_generation", "revoked_owner_devices"] {
            assert!(value.get(key).is_none(), "{key} must be absent when empty");
        }

        for (cause, wire) in [
            (SeatReleaseCauseInfo::OwnerUnseat, "owner_unseat"),
            (SeatReleaseCauseInfo::ServerRemoval, "server_removal"),
            (SeatReleaseCauseInfo::AccessLost, "access_lost"),
            (
                SeatReleaseCauseInfo::DeviceNeverJoined,
                "device_never_joined",
            ),
        ] {
            assert_eq!(serde_json::to_value(cause).unwrap(), wire);
            assert_eq!(
                serde_json::from_value::<SeatReleaseCauseInfo>(serde_json::json!(wire)).unwrap(),
                cause
            );
        }
    }

    /// S2 (design §4.3 step 3b): a seat PUT may carry the channel authority;
    /// an S1 body has none and serializes unchanged
    #[test]
    fn seat_list_body_carries_the_authority() {
        let s1 = r#"{"body":"sloga-seat-list-v1\nv:1\n...","signature":"c2ln","signer_device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
        let parsed: DataSeatList = serde_json::from_str(s1).unwrap();
        assert_eq!(parsed.authority, None);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), s1);

        let v2 = r#"{"body":"sloga-seat-list-v2\nv:2\n...","signature":"c2ln","signer_device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","authority":{"body":"sloga-channel-authority-v1\n...","signature":"YXV0"}}"#;
        let parsed: DataSeatList = serde_json::from_str(v2).unwrap();
        assert_eq!(parsed.authority.as_ref().unwrap().signature, "YXV0");
        assert_eq!(serde_json::to_string(&parsed).unwrap(), v2);
    }

    #[test]
    fn entitlement_bodies_round_trip() {
        let grant = r#"{"slot_cap":10}"#;
        let parsed: DataGrantChannelEntitlement = serde_json::from_str(grant).unwrap();
        assert_eq!(parsed.device_cap, None);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), grant);

        let grant = r#"{"slot_cap":10,"device_cap":0}"#;
        let parsed: DataGrantChannelEntitlement = serde_json::from_str(grant).unwrap();
        assert_eq!(parsed.device_cap, Some(0));
        assert_eq!(serde_json::to_string(&parsed).unwrap(), grant);

        let entitlement = r#"{"_id":"01JA00000000000000000000ENT","channel_id":"01JA0000000000000000CHANNEL","server_id":"01JA00000000000000000SERVER","source":"AdminGrant","slot_cap":10,"device_cap":3,"state":"Active","granted_by":"01JA00000000000000000ADMIN0","created_at":"2026-10-04T12:00:00.000Z"}"#;
        let parsed: ChannelEntitlement = serde_json::from_str(entitlement).unwrap();
        assert_eq!(parsed.source, ChannelEntitlementSource::AdminGrant);
        assert_eq!(parsed.state, ChannelEntitlementState::Active);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), entitlement);
    }
}

#[cfg(test)]
mod protected_history_dto_tests {
    use iso8601_timestamp::Timestamp;

    use super::{Channel, DataProtectChannel, HistoryWipe, PartialChannel, ProtectedHistory};

    /// A protected text channel exactly as an S2 build serializes it
    const TEXT_CHANNEL_S2: &str = r#"{"channel_type":"TextChannel","_id":"01JA0000000000000000CHANNEL","server":"01JA00000000000000000SERVER","name":"general","protected":true}"#;

    /// The 5.9 `boundary_message_id`
    const BOUNDARY: &str = "01J9Z3K4M5N6P7Q8R9S0T1V2W0";

    fn at() -> Timestamp {
        serde_json::from_str(r#""2026-10-04T12:00:00.000Z""#).unwrap()
    }

    /// Design §2.1 "S4": the wipe state is internally tagged under `state`,
    /// snake_case, with exactly these keys
    #[test]
    fn history_wipe_is_internally_tagged() {
        for (wipe, wire) in [
            (HistoryWipe::None, r#"{"state":"none"}"#),
            (
                HistoryWipe::Requested {
                    at: at(),
                    by: "01JA00000000000000000USERA".to_string(),
                },
                r#"{"state":"requested","at":"2026-10-04T12:00:00.000Z","by":"01JA00000000000000000USERA"}"#,
            ),
            (
                HistoryWipe::Done {
                    at: at(),
                    count: 1234,
                },
                r#"{"state":"done","at":"2026-10-04T12:00:00.000Z","count":1234}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&wipe).unwrap(), wire);
            assert_eq!(serde_json::from_str::<HistoryWipe>(wire).unwrap(), wipe);
        }

        for refused in [r#"{"state":"None"}"#, r#"{"state":"requested"}"#, r#"{}"#] {
            assert!(
                serde_json::from_str::<HistoryWipe>(refused).is_err(),
                "{refused} must be refused"
            );
        }
    }

    /// `protected_history` is additive: an S2 channel decodes with none and
    /// re-encodes byte-identical; when set it travels under its exact key
    #[test]
    fn protected_history_is_absent_when_none() {
        let parsed: Channel = serde_json::from_str(TEXT_CHANNEL_S2).unwrap();
        let Channel::TextChannel {
            protected_history, ..
        } = &parsed
        else {
            panic!("a text channel");
        };
        assert_eq!(protected_history, &None);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), TEXT_CHANNEL_S2);

        let history = ProtectedHistory {
            boundary: BOUNDARY.to_string(),
            wipe: HistoryWipe::None,
        };
        let with = match parsed {
            Channel::TextChannel {
                id,
                server,
                name,
                description,
                icon,
                last_message_id,
                default_permissions,
                role_permissions,
                nsfw,
                spoiler,
                voice,
                slowmode,
                announcement,
                protected,
                protected_history: _,
                no_text,
            } => Channel::TextChannel {
                id,
                server,
                name,
                description,
                icon,
                last_message_id,
                default_permissions,
                role_permissions,
                nsfw,
                spoiler,
                voice,
                slowmode,
                announcement,
                protected,
                protected_history: Some(Box::new(history.clone())),
                no_text,
            },
            _ => unreachable!(),
        };
        let wire = format!(
            r#"{},"protected_history":{{"boundary":"{BOUNDARY}","wipe":{{"state":"none"}}}}}}"#,
            TEXT_CHANNEL_S2.strip_suffix('}').unwrap()
        );
        assert_eq!(serde_json::to_string(&with).unwrap(), wire);
        assert_eq!(serde_json::from_str::<Channel>(&wire).unwrap(), with);

        // The partial: empty is `{}`, set carries only the key
        assert_eq!(
            serde_json::to_string(&PartialChannel::default()).unwrap(),
            "{}"
        );
        let partial = PartialChannel {
            protected_history: Some(Box::new(history)),
            ..Default::default()
        };
        let wire = format!(
            r#"{{"protected_history":{{"boundary":"{BOUNDARY}","wipe":{{"state":"none"}}}}}}"#
        );
        assert_eq!(serde_json::to_string(&partial).unwrap(), wire);
        assert_eq!(
            serde_json::from_str::<PartialChannel>(&wire).unwrap(),
            partial
        );
        assert_eq!(
            serde_json::from_str::<PartialChannel>("{}")
                .unwrap()
                .protected_history,
            None
        );
    }

    /// `no_text` is additive: a channel stored before it decodes with
    /// `false` and re-encodes byte-identical; set, it is the last key
    #[test]
    fn no_text_is_absent_unless_set() {
        let mut channel: Channel = serde_json::from_str(TEXT_CHANNEL_S2).unwrap();
        assert_eq!(serde_json::to_string(&channel).unwrap(), TEXT_CHANNEL_S2);

        let Channel::TextChannel { no_text, .. } = &mut channel else {
            panic!("a text channel");
        };
        assert!(!*no_text);
        *no_text = true;

        let wire = format!(
            r#"{},"no_text":true}}"#,
            TEXT_CHANNEL_S2.strip_suffix('}').unwrap()
        );
        assert_eq!(serde_json::to_string(&channel).unwrap(), wire);
        assert_eq!(serde_json::from_str::<Channel>(&wire).unwrap(), channel);
    }

    /// Design §7.2 "S4": `wipe_history` is optional and omitted when absent,
    /// so an S2 protect body is unchanged
    #[test]
    fn protect_body_wipe_history_is_optional() {
        let s2 = r#"{"seat_list":{"body":"sloga-seat-list-v2\nv:2\n...","signature":"c2ln","signer_device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#;
        let parsed: DataProtectChannel = serde_json::from_str(s2).unwrap();
        assert_eq!(parsed.wipe_history, None);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), s2);

        let wiped = DataProtectChannel {
            wipe_history: Some(true),
            ..parsed
        };
        let wire = format!(r#"{},"wipe_history":true}}"#, s2.strip_suffix('}').unwrap());
        assert_eq!(serde_json::to_string(&wiped).unwrap(), wire);
        assert_eq!(
            serde_json::from_str::<DataProtectChannel>(&wire).unwrap(),
            wiped
        );
    }
}

#[cfg(test)]
mod voice_mode_tests {
    use super::{
        Channel, CreateVoiceUserResponse, DataEditChannel, DataEditVoiceInformation, DataJoinCall,
        FieldsChannel, VoiceE2eeMode, VoiceInformation,
    };

    /// A voice channel nobody gave a mode serializes exactly as it did
    /// before the mode existed, and reads back the same
    #[test]
    fn untouched_voice_information_keeps_its_bytes() {
        for (value, wire) in [
            (VoiceInformation::default(), r#"{}"#),
            (
                VoiceInformation {
                    max_users: Some(5),
                    ..Default::default()
                },
                r#"{"max_users":5}"#,
            ),
            (
                VoiceInformation {
                    disabled: true,
                    ..Default::default()
                },
                r#"{"disabled":true}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&value).unwrap(), wire);
            assert_eq!(serde_json::from_str::<VoiceInformation>(wire).unwrap(), value);
            assert_eq!(value.e2ee_mode, None);
            assert_eq!(value.allow_guests, None);
        }

        // The same inside a whole channel object
        let channel = r#"{"channel_type":"TextChannel","_id":"01JA0000000000000000CHANNEL","server":"01JA00000000000000000SERVER","name":"lounge","voice":{"max_users":5}}"#;
        let parsed: Channel = serde_json::from_str(channel).unwrap();
        assert_eq!(serde_json::to_string(&parsed).unwrap(), channel);
    }

    /// The two new keys travel under exactly these names, after the old ones
    #[test]
    fn voice_mode_keys_round_trip() {
        let wire = r#"{"max_users":5,"disabled":true,"e2ee_mode":"Open","allow_guests":true}"#;
        let parsed: VoiceInformation = serde_json::from_str(wire).unwrap();
        assert_eq!(
            parsed,
            VoiceInformation {
                max_users: Some(5),
                disabled: true,
                e2ee_mode: Some(VoiceE2eeMode::Open),
                allow_guests: Some(true),
            }
        );
        assert_eq!(serde_json::to_string(&parsed).unwrap(), wire);

        for (mode, name) in [
            (VoiceE2eeMode::Automatic, "Automatic"),
            (VoiceE2eeMode::Open, "Open"),
            (VoiceE2eeMode::EncryptedOnly, "EncryptedOnly"),
        ] {
            assert_eq!(serde_json::to_value(mode).unwrap(), name);
            assert_eq!(
                serde_json::from_value::<VoiceE2eeMode>(serde_json::json!(name)).unwrap(),
                mode
            );
        }
        assert_eq!(VoiceE2eeMode::default(), VoiceE2eeMode::Automatic);

        // A mode that is spelled out is kept apart from an absent one
        let spelled: VoiceInformation =
            serde_json::from_str(r#"{"e2ee_mode":"Automatic"}"#).unwrap();
        assert_eq!(spelled.e2ee_mode, Some(VoiceE2eeMode::Automatic));
    }

    /// A mode name this build does not know must not fail the read
    #[test]
    fn unknown_mode_reads_as_unknown() {
        let parsed: VoiceInformation =
            serde_json::from_str(r#"{"e2ee_mode":"SomethingNew"}"#).unwrap();
        assert_eq!(parsed.e2ee_mode, Some(VoiceE2eeMode::Unknown));

        let channel = r#"{"channel_type":"TextChannel","_id":"01JA0000000000000000CHANNEL","server":"01JA00000000000000000SERVER","name":"lounge","voice":{"e2ee_mode":"SomethingNew"}}"#;
        let Channel::TextChannel { voice, .. } = serde_json::from_str::<Channel>(channel).unwrap()
        else {
            panic!("a text channel");
        };
        assert_eq!(voice.and_then(|voice| voice.e2ee_mode), Some(VoiceE2eeMode::Unknown));
    }

    /// The edit body tells a key that was left out from one sent as false
    #[test]
    fn edit_voice_tells_absent_from_false() {
        let empty: DataEditVoiceInformation = serde_json::from_str(r#"{}"#).unwrap();
        assert_eq!(empty, DataEditVoiceInformation::default());
        assert_eq!(empty.disabled, None);
        assert_eq!(empty.max_users, None);
        assert_eq!(empty.e2ee_mode, None);
        assert_eq!(empty.allow_guests, None);
        assert_eq!(serde_json::to_string(&empty).unwrap(), r#"{}"#);

        let off: DataEditVoiceInformation = serde_json::from_str(r#"{"disabled":false}"#).unwrap();
        assert_eq!(off.disabled, Some(false));
        assert_ne!(off, empty);
        assert_eq!(serde_json::to_string(&off).unwrap(), r#"{"disabled":false}"#);

        let wire =
            r#"{"max_users":5,"disabled":true,"e2ee_mode":"EncryptedOnly","allow_guests":false}"#;
        let full: DataEditVoiceInformation = serde_json::from_str(wire).unwrap();
        assert_eq!(
            full,
            DataEditVoiceInformation {
                max_users: Some(5),
                disabled: Some(true),
                e2ee_mode: Some(VoiceE2eeMode::EncryptedOnly),
                allow_guests: Some(false),
            }
        );
        assert_eq!(serde_json::to_string(&full).unwrap(), wire);
    }

    /// The edit request takes the mode and `end_call`; a body from an app
    /// that knows neither still parses
    #[test]
    fn edit_channel_takes_voice_mode_and_end_call() {
        let data: DataEditChannel =
            serde_json::from_str(r#"{"voice":{"e2ee_mode":"Open"},"end_call":true}"#).unwrap();
        assert_eq!(
            data.voice,
            Some(DataEditVoiceInformation {
                e2ee_mode: Some(VoiceE2eeMode::Open),
                ..Default::default()
            })
        );
        assert_eq!(data.end_call, Some(true));
        assert!(data.remove.is_empty());

        let data: DataEditChannel = serde_json::from_str(r#"{"voice":{"disabled":true}}"#).unwrap();
        assert_eq!(data.end_call, None);
        assert_eq!(
            data.voice,
            Some(DataEditVoiceInformation {
                disabled: Some(true),
                ..Default::default()
            })
        );

        let data: DataEditChannel = serde_json::from_str(r#"{"voice":{}}"#).unwrap();
        assert_eq!(data.voice, Some(DataEditVoiceInformation::default()));

        let data: DataEditChannel = serde_json::from_str(r#"{"name":"lounge"}"#).unwrap();
        assert_eq!(data.voice, None);
        assert_eq!(data.end_call, None);
    }

    /// The user limit is cleared through `remove`, under exactly this name
    #[test]
    fn edit_channel_remove_takes_voice_max_users() {
        let data: DataEditChannel =
            serde_json::from_str(r#"{"remove":["VoiceMaxUsers"]}"#).unwrap();
        assert_eq!(data.remove, vec![FieldsChannel::VoiceMaxUsers]);
        assert_eq!(data.voice, None);
        assert_eq!(serde_json::to_value(FieldsChannel::VoiceMaxUsers).unwrap(), "VoiceMaxUsers");
    }

    /// A join reply for an Automatic channel is exactly the two old keys
    #[test]
    fn join_reply_without_a_mode_keeps_its_two_keys() {
        let old = r#"{"token":"t","url":"u"}"#;
        let reply = CreateVoiceUserResponse {
            token: "t".to_string(),
            url: "u".to_string(),
            e2ee_mode: None,
        };
        assert_eq!(serde_json::to_string(&reply).unwrap(), old);
        assert_eq!(serde_json::from_str::<CreateVoiceUserResponse>(old).unwrap(), reply);

        let reply = CreateVoiceUserResponse {
            e2ee_mode: Some(VoiceE2eeMode::EncryptedOnly),
            ..reply
        };
        let wire = r#"{"token":"t","url":"u","e2ee_mode":"EncryptedOnly"}"#;
        assert_eq!(serde_json::to_string(&reply).unwrap(), wire);
        assert_eq!(serde_json::from_str::<CreateVoiceUserResponse>(wire).unwrap(), reply);
    }

    /// An app that predates the mode sends no level and still joins as before
    #[test]
    fn join_call_voice_mode_level_defaults_to_absent() {
        let data: DataJoinCall = serde_json::from_str(r#"{"force_disconnect":true}"#).unwrap();
        assert_eq!(data.voice_mode_level, None);
        let data: DataJoinCall = serde_json::from_str(r#"{"voice_mode_level":2}"#).unwrap();
        assert_eq!(data.voice_mode_level, Some(2));
    }
}
