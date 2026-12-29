use super::{
    Channel, File, MlsJoinRequestInfo, MlsPendingDeviceRemovalInfo, MlsPendingRemovalInfo,
    MlsSignerLostInfo, RE_COLOUR,
};

use iso8601_timestamp::Timestamp;
use revolt_permissions::{Override, OverrideField};
use std::collections::HashMap;

#[cfg(feature = "validator")]
use validator::Validate;

#[cfg(feature = "rocket")]
use rocket::FromForm;

auto_derived_partial!(
    /// Server
    pub struct Server {
        /// Unique Id
        #[cfg_attr(feature = "serde", serde(rename = "_id"))]
        pub id: String,
        /// User id of the owner
        pub owner: String,

        /// Name of the server
        pub name: String,
        /// Description for the server
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub description: Option<String>,

        /// Channels within this server
        // TODO: investigate if this is redundant and can be removed
        pub channels: Vec<String>,
        /// Categories for this server
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub categories: Option<Vec<Category>>,
        /// Configuration for sending system event messages
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub system_messages: Option<SystemMessageChannels>,

        /// Roles for this server
        #[cfg_attr(
            feature = "serde",
            serde(
                default = "HashMap::<String, Role>::new",
                skip_serializing_if = "HashMap::<String, Role>::is_empty"
            )
        )]
        pub roles: HashMap<String, Role>,
        /// Default set of server and channel permissions
        pub default_permissions: i64,

        /// Icon attachment
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub icon: Option<File>,
        /// Banner attachment
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub banner: Option<File>,

        /// Bitfield of server flags
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_zero_u32", default)
        )]
        pub flags: u32,

        /// Whether this server is flagged as not safe for work
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_false", default)
        )]
        pub nsfw: bool,
        /// Whether to enable analytics
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_false", default)
        )]
        pub analytics: bool,
        /// Whether this server should be publicly discoverable
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_false", default)
        )]
        pub discoverable: bool,
        /// Whether the owner has requested a public discovery listing
        /// (pending until a platform admin sets `discoverable`)
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_false", default)
        )]
        pub discovery_requested: bool,
        /// Whether people may join this server as temporary guests from an
        /// invite link, without an account (set by the owner only)
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_false", default)
        )]
        pub allow_guests: bool,

        /// Number of active boost slots applied to this server
        /// (server-computed; never client-writable)
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_zero_u32", default)
        )]
        pub boost_count: u32,
        /// Boost perk tier (0-3) derived from `boost_count` and the
        /// configured thresholds (server-computed; never client-writable)
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_zero_u32", default)
        )]
        pub boost_tier: u32,

        /// Preferred voice node for this server's voice channels (a node name
        /// advertised under `features.livekit.nodes`); absent = automatic
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub voice_region: Option<String>,

        /// Id of this server's AFK voice channel; absent = none designated
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub afk_channel_id: Option<String>,
        /// Idle timeout in SECONDS before a member is moved to the AFK
        /// channel; absent = no auto-move
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub afk_timeout: Option<u32>,

        /// Id of the voice channel a guest is taken to on arrival; absent =
        /// none chosen
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub guest_voice_channel: Option<String>,

        /// Whether this is a Protected server: every text channel is
        /// end-to-end encrypted, and every voice channel takes encrypted
        /// calls only and has no text chat. Set when the server is created
        /// and never changed afterwards
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_false", default)
        )]
        pub protected_mode: bool,
    },
    "PartialServer"
);

auto_derived_partial!(
    /// Role
    pub struct Role {
        /// Unique Id
        #[cfg_attr(feature = "serde", serde(rename = "_id"))]
        pub id: String,
        /// Role name
        pub name: String,
        /// Permissions available to this role
        pub permissions: OverrideField,
        /// Colour used for this role
        ///
        /// This can be any valid CSS colour
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub colour: Option<String>,
        /// Whether this role should be shown separately on the member sidebar
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_false", default)
        )]
        pub hoist: bool,
        /// Ranking of this role
        #[cfg_attr(feature = "serde", serde(default))]
        pub rank: i64,
        /// Role icon
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub icon: Option<File>,
    },
    "PartialRole"
);

auto_derived!(
    /// Optional fields on server object
    pub enum FieldsServer {
        Description,
        Categories,
        SystemMessages,
        Icon,
        Banner,
        VoiceRegion,
        AfkChannel,
        AfkTimeout,
        GuestVoiceChannel,
    }

    /// Optional fields on server object
    pub enum FieldsRole {
        Colour,
        Icon,
    }

    /// Channel category
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct Category {
        /// Unique ID for this category
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 32)))]
        pub id: String,
        /// Title for this category
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 32)))]
        pub title: String,
        /// Channels in this category
        pub channels: Vec<String>,
    }

    /// System message channel assignments
    pub struct SystemMessageChannels {
        /// ID of channel to send user join messages in
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub user_joined: Option<String>,
        /// ID of channel to send user left messages in
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub user_left: Option<String>,
        /// ID of channel to send user kicked messages in
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub user_kicked: Option<String>,
        /// ID of channel to send user banned messages in
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub user_banned: Option<String>,
    }

    /// Information about new server to create
    #[derive(Default)]
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct DataCreateServer {
        /// Server name
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 32)))]
        pub name: String,
        /// Server description
        #[cfg_attr(feature = "validator", validate(length(min = 0, max = 1024)))]
        pub description: Option<String>,
        /// Whether this server is age-restricted
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub nsfw: Option<bool>,
        /// Whether to create a Protected server
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub protected_mode: Option<bool>,
    }

    /// A channel id reserved for a protected channel in a Protected server
    pub struct ResponseChannelReservation {
        /// The id the channel must be created with
        pub channel_id: String,
        /// When the reservation lapses
        pub expires_at: Timestamp,
    }

    /// Privileged: grant (or resize) a Protected server
    pub struct DataGrantServerEntitlement {
        /// Most people seated at once across the whole server
        pub seats: u32,
    }

    /// One person's place in a Protected server, as its owner sees it
    pub struct ProtectedServerSlot {
        /// User id
        pub user_id: String,
        /// Ids of the channels the user is seated in
        pub channels: Vec<String>,
        /// Until when the slot stays taken after the last seat was released
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub cooldown_until: Option<Timestamp>,
    }

    /// Someone asking for a seat in a Protected server
    pub struct ProtectedServerSeatRequest {
        /// User id
        pub user_id: String,
        /// When they asked
        pub at: Timestamp,
    }

    /// Slots and seat requests of a Protected server, for its owner only
    pub struct ResponseProtectedServerMembers {
        /// Slots in use, cooling ones included
        pub slots: Vec<ProtectedServerSlot>,
        /// Open seat requests, the oldest first and at most 100 of them
        pub requests: Vec<ProtectedServerSeatRequest>,
        /// There are more requests: send this as `after` to get the next
        /// ones. Absent after the last
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub next_requests: Option<String>,
    }

    /// Kind of a server
    #[derive(Copy)]
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum ProtectedServerMode {
        /// Protection is up to each channel
        Ordinary,
        /// A Protected server
        Protected,
    }

    /// State of a Protected server's grant
    #[derive(Copy)]
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum ProtectedServerGrantState {
        /// Everything works
        Active,
        /// No new people and no new channels
        Grace,
        /// Messages can be read, nothing can be sent or downloaded
        Frozen,
        /// Over: messages are being deleted or are gone
        Expired,
        /// Ended for good by staff: no text, no files and no calls
        Terminated,
        /// The server is being deleted
        Ending,
    }

    /// What becomes of the messages of a Protected server that is over
    #[derive(Copy)]
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum ProtectedServerMessages {
        /// It is decided that they are deleted
        Deleting,
        /// They are deleted
        Deleted,
    }

    /// One protected text channel, as one member sees it
    pub struct ProtectedChannelState {
        /// Channel id
        pub channel_id: String,
        /// Id of the open Text group; absent without one
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub group_id: Option<String>,
        /// Generation of that group
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub generation: Option<u32>,
        /// Newest epoch of that group
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub epoch: Option<i64>,
        /// Version of the newest seat list; absent if none is stored
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub list_version: Option<i64>,
        /// Whether the caller is seated in this channel. Only then are the
        /// fields below present
        pub self_seated: bool,
        /// Users whose devices must be removed before any Add
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub pending_removals: Option<Vec<MlsPendingRemovalInfo>>,
        /// Single devices that must be removed
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub pending_device_removals: Option<Vec<MlsPendingDeviceRemovalInfo>>,
        /// The newest list's signer device is lost; absent when it is not
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub signer_lost: Option<MlsSignerLostInfo>,
        /// Devices of seated users asking to be let in
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub join_requests: Option<Vec<MlsJoinRequestInfo>>,
    }

    /// Protection of a server, as one of its members sees it. An ordinary
    /// server has only `server_id`, `mode`, `self_seated` and `channels`
    pub struct ResponseProtectedServerState {
        /// Server id
        pub server_id: String,
        /// Kind of server
        pub mode: ProtectedServerMode,
        /// State of the grant; absent while nothing was ever granted
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub state: Option<ProtectedServerGrantState>,
        /// Whether the messages are deleted, only while `state` is `expired`
        /// or `terminated`. Absent = nothing is known about that, not that
        /// they are kept
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub messages: Option<ProtectedServerMessages>,
        /// Most people seated at once, `0` while nothing was ever granted
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub slot_cap: Option<u32>,
        /// Seats in use, cooling ones included
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub slots_used: Option<u32>,
        /// Most devices per person; absent while nothing was ever granted
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub device_cap: Option<u32>,
        /// Whether the caller is seated in at least one of the channels
        pub self_seated: bool,
        /// Whether the owner has a Sloga staff account. Absent for an
        /// ordinary server, and for a Protected one whose owner's account is
        /// gone: an app then says that it can't tell
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub owner_staff: Option<bool>,
        /// The protected channels the caller can view. In a Protected server
        /// for a seated caller only. A channel that is not here is not one
        /// without a seat or without open work: see `unreadable_channels`
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Option::is_none")
        )]
        pub channels: Option<Vec<ProtectedChannelState>>,
        /// Ids of channels whose stored data can't be read; absent when there
        /// are none. Nothing is known about them, not even whether the caller
        /// is seated there: an app keeps what it knew and asks again
        #[cfg_attr(
            feature = "serde",
            serde(default, skip_serializing_if = "Vec::is_empty")
        )]
        pub unreadable_channels: Vec<String>,
    }

    /// Information about new role to create
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct DataCreateRole {
        /// Role name
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 32)))]
        pub name: String,
        /// Ranking position
        ///
        /// Smaller values take priority.
        ///
        /// **Removed** - no effect, use the edit server role positions route
        pub rank: Option<i64>,
    }

    /// Response after creating new role
    // TODO: remove this in favor of just Role
    pub struct NewRoleResponse {
        /// Id of the role
        pub id: String,
        /// New role
        pub role: Role,
    }

    /// Information returned when creating server
    pub struct CreateServerLegacyResponse {
        /// Server object
        pub server: Server,
        /// Default channels
        pub channels: Vec<Channel>,
    }

    /// Options when fetching server
    #[cfg_attr(feature = "rocket", derive(FromForm))]
    pub struct OptionsFetchServer {
        /// Whether to include channels
        pub include_channels: Option<bool>,
    }

    /// Fetch server information
    #[serde(untagged)]
    pub enum FetchServerResponse {
        JustServer(Server),
        ServerWithChannels {
            #[serde(flatten)]
            server: Server,
            channels: Vec<Channel>,
        },
    }

    /// New server information
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct DataEditServer {
        /// Server name
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 32)))]
        pub name: Option<String>,
        /// Server description
        #[cfg_attr(feature = "validator", validate(length(min = 0, max = 1024)))]
        pub description: Option<String>,

        /// Attachment Id for icon
        pub icon: Option<String>,
        /// Attachment Id for banner
        pub banner: Option<String>,

        /// Category structure for server
        #[cfg_attr(feature = "validator", validate)]
        pub categories: Option<Vec<Category>>,
        /// System message configuration
        pub system_messages: Option<SystemMessageChannels>,

        /// Bitfield of server flags
        #[cfg_attr(feature = "validator", serde(skip_serializing_if = "Option::is_none"))]
        pub flags: Option<i32>,

        // Whether this server is age-restricted
        // nsfw: Option<bool>,
        /// Whether this server is public and should show up on [Sloga Discover](https://sloga.gg/discover/)
        pub discoverable: Option<bool>,
        /// Whether the owner requests a public discovery listing (owner-only; admin approves via `discoverable`)
        pub discovery_requested: Option<bool>,
        /// Whether people may join this server as temporary guests from an invite link, without an account (owner-only)
        pub allow_guests: Option<bool>,
        /// Whether analytics should be collected for this server
        ///
        /// Must be enabled in order to show up on [Sloga Discover](https://sloga.gg/discover/).
        pub analytics: Option<bool>,

        /// Preferred voice node (a name advertised under `features.livekit.nodes`).
        /// Remove `VoiceRegion` to return to automatic selection.
        pub voice_region: Option<String>,

        /// Id of the voice channel to designate as this server's AFK channel.
        /// Remove `AfkChannel` to clear the designation.
        pub afk_channel_id: Option<String>,
        /// Idle timeout in SECONDS before a member is moved to the AFK
        /// channel. Remove `AfkTimeout` to disable the auto-move.
        pub afk_timeout: Option<u32>,

        /// Id of the voice channel to take guests to on arrival.
        /// Remove `GuestVoiceChannel` to clear it.
        pub guest_voice_channel: Option<String>,

        /// User id of the new owner
        pub owner: Option<String>,

        /// Fields to remove from server object
        #[cfg_attr(feature = "serde", serde(default))]
        pub remove: Vec<FieldsServer>,
    }

    /// New role information
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct DataEditRole {
        /// Role name
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 32)))]
        pub name: Option<String>,
        /// Role colour
        #[cfg_attr(
            feature = "validator",
            validate(length(min = 1, max = 128), regex = "RE_COLOUR")
        )]
        pub colour: Option<String>,
        /// Whether this role should be displayed separately
        pub hoist: Option<bool>,
        /// Ranking position
        ///
        /// **Removed** - no effect, use the edit server role positions route
        pub rank: Option<i64>,
        /// Role icon
        ///
        /// Provide an Autumn attachment Id.
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 128)))]
        pub icon: Option<String>,
        /// Fields to remove from role object
        #[cfg_attr(feature = "serde", serde(default))]
        pub remove: Vec<FieldsRole>,
    }

    /// New role permissions
    pub struct DataSetServerRolePermission {
        /// Allow / deny values for the role in this server.
        pub permissions: Override,
    }

    /// Options when leaving a server
    #[cfg_attr(feature = "rocket", derive(FromForm))]
    pub struct OptionsServerDelete {
        /// Whether to not send a leave message
        pub leave_silently: Option<bool>,
    }

    /// New role positions
    pub struct DataEditRoleRanks {
        pub ranks: Vec<String>,
    }
);

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn server_json() -> serde_json::Value {
        json!({
            "_id": "01GUESTSERVER",
            "owner": "01OWNER",
            "name": "Server",
            "channels": [],
            "default_permissions": 0
        })
    }

    #[test]
    fn server_without_a_guest_voice_channel_has_no_key() {
        let server: Server = serde_json::from_value(server_json()).expect("`Server`");
        assert_eq!(server.guest_voice_channel, None);

        let value = serde_json::to_value(&server).expect("`Value`");
        assert!(value.get("guest_voice_channel").is_none());

        let partial = serde_json::to_value(PartialServer::default()).expect("`Value`");
        assert!(partial.get("guest_voice_channel").is_none());
    }

    #[test]
    fn guest_voice_channel_round_trips() {
        let mut input = server_json();
        input["guest_voice_channel"] = json!("01VOICE");

        let server: Server = serde_json::from_value(input).expect("`Server`");
        assert_eq!(server.guest_voice_channel.as_deref(), Some("01VOICE"));

        let value = serde_json::to_value(&server).expect("`Value`");
        assert_eq!(value["guest_voice_channel"], "01VOICE");

        let partial = PartialServer {
            guest_voice_channel: Some("01VOICE".to_string()),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&partial).expect("`Value`"),
            json!({ "guest_voice_channel": "01VOICE" })
        );
    }

    /// Set by the field, cleared by name in `remove`
    #[test]
    fn edit_payload_sets_and_clears_the_guest_voice_channel() {
        let set: DataEditServer =
            serde_json::from_value(json!({ "guest_voice_channel": "01VOICE" }))
                .expect("`DataEditServer`");
        assert_eq!(set.guest_voice_channel.as_deref(), Some("01VOICE"));
        assert!(set.remove.is_empty());

        let clear: DataEditServer =
            serde_json::from_value(json!({ "remove": ["GuestVoiceChannel"] }))
                .expect("`DataEditServer`");
        assert_eq!(clear.guest_voice_channel, None);
        assert_eq!(clear.remove, vec![FieldsServer::GuestVoiceChannel]);

        assert_eq!(
            serde_json::to_value(FieldsServer::GuestVoiceChannel).expect("`Value`"),
            json!("GuestVoiceChannel")
        );
    }

    /// Absent on an ordinary server, in the object and in the partial
    #[test]
    fn protected_mode_is_absent_unless_set() {
        let server: Server = serde_json::from_value(server_json()).expect("`Server`");
        assert!(!server.protected_mode);
        assert_eq!(
            serde_json::to_value(&server).expect("`Value`"),
            server_json()
        );
        assert_eq!(
            serde_json::to_value(PartialServer::default()).expect("`Value`"),
            json!({})
        );

        let mut input = server_json();
        input["protected_mode"] = json!(true);
        let server: Server = serde_json::from_value(input.clone()).expect("`Server`");
        assert!(server.protected_mode);
        assert_eq!(serde_json::to_value(&server).expect("`Value`"), input);
    }

    #[test]
    fn create_payload_takes_protected_mode_and_does_without() {
        let old: DataCreateServer =
            serde_json::from_value(json!({ "name": "Server" })).expect("`DataCreateServer`");
        assert_eq!(old.protected_mode, None);
        assert!(serde_json::to_value(&old)
            .expect("`Value`")
            .get("protected_mode")
            .is_none());

        let new: DataCreateServer =
            serde_json::from_value(json!({ "name": "Server", "protected_mode": true }))
                .expect("`DataCreateServer`");
        assert_eq!(new.protected_mode, Some(true));
    }

    #[test]
    fn protected_server_shapes() {
        const AT: &str = "2026-10-01T00:00:00.000Z";

        let wire = json!({ "channel_id": "01CHANNEL", "expires_at": AT });
        let reservation: ResponseChannelReservation =
            serde_json::from_value(wire.clone()).expect("`ResponseChannelReservation`");
        assert_eq!(serde_json::to_value(&reservation).expect("`Value`"), wire);

        let grant: DataGrantServerEntitlement =
            serde_json::from_value(json!({ "seats": 10 })).expect("`DataGrantServerEntitlement`");
        assert_eq!(grant.seats, 10);

        let wire = json!({
            "slots": [
                { "user_id": "01A", "channels": ["01CHANNEL"] },
                { "user_id": "01B", "channels": [], "cooldown_until": AT }
            ],
            "requests": [{ "user_id": "01C", "at": AT }]
        });
        let members: ResponseProtectedServerMembers =
            serde_json::from_value(wire.clone()).expect("`ResponseProtectedServerMembers`");
        assert_eq!(members.next_requests, None);
        assert_eq!(serde_json::to_value(&members).expect("`Value`"), wire);

        let wire = json!({ "slots": [], "requests": [], "next_requests": "1-01C" });
        let members: ResponseProtectedServerMembers =
            serde_json::from_value(wire.clone()).expect("`ResponseProtectedServerMembers`");
        assert_eq!(members.next_requests.as_deref(), Some("1-01C"));
        assert_eq!(serde_json::to_value(&members).expect("`Value`"), wire);
    }

    /// The keys an app reads, and which of them may be missing
    #[test]
    fn protected_state_shapes() {
        const AT: &str = "2026-10-01T00:00:00.000Z";

        for wire in [
            json!({ "server_id": "01S", "mode": "ordinary", "self_seated": false, "channels": [] }),
            json!({
                "server_id": "01S", "mode": "protected", "slot_cap": 0, "slots_used": 0,
                "self_seated": false, "owner_staff": false
            }),
            json!({
                "server_id": "01S", "mode": "protected", "state": "active", "slot_cap": 10,
                "slots_used": 2, "device_cap": 4, "self_seated": true, "owner_staff": true,
                "channels": [
                    { "channel_id": "01A", "group_id": "aa", "generation": 0, "epoch": 3,
                      "list_version": 2, "self_seated": false },
                    { "channel_id": "01B", "list_version": 1, "self_seated": true,
                      "pending_removals": [{ "user_id": "01U", "created_at": AT }],
                      "pending_device_removals": [], "join_requests": [] }
                ]
            }),
            json!({
                "server_id": "01S", "mode": "ordinary", "self_seated": true, "channels": [],
                "unreadable_channels": ["01C"]
            }),
            json!({
                "server_id": "01S", "mode": "protected", "state": "terminated",
                "messages": "deleting", "slot_cap": 10, "slots_used": 0, "device_cap": 4,
                "self_seated": false, "owner_staff": true
            }),
        ] {
            let state: ResponseProtectedServerState =
                serde_json::from_value(wire.clone()).expect("`ResponseProtectedServerState`");
            assert_eq!(serde_json::to_value(&state).expect("`Value`"), wire);
        }

        for (state, wire) in [
            (ProtectedServerGrantState::Active, "active"),
            (ProtectedServerGrantState::Grace, "grace"),
            (ProtectedServerGrantState::Frozen, "frozen"),
            (ProtectedServerGrantState::Expired, "expired"),
            (ProtectedServerGrantState::Terminated, "terminated"),
            (ProtectedServerGrantState::Ending, "ending"),
        ] {
            assert_eq!(serde_json::to_value(state).expect("`Value`"), json!(wire));
        }

        for (messages, wire) in [
            (ProtectedServerMessages::Deleting, "deleting"),
            (ProtectedServerMessages::Deleted, "deleted"),
        ] {
            assert_eq!(
                serde_json::to_value(messages).expect("`Value`"),
                json!(wire)
            );
        }
    }
}
