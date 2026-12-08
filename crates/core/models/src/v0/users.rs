use iso8601_timestamp::Timestamp;
use once_cell::sync::Lazy;
use regex::Regex;

use super::{File, UserCipher, RE_COLOUR};

#[cfg(feature = "validator")]
use validator::Validate;

/// Regex for valid usernames
///
/// Block zero width space
/// Block lookalike characters
pub static RE_USERNAME: Lazy<Regex> = Lazy::new(|| Regex::new(r"^(\p{L}|[\d_.-])+$").unwrap());

/// Regex for valid display names
///
/// Block zero width space
/// Block newline and carriage return
pub static RE_DISPLAY_NAME: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[^\u200B\n\r]+$").unwrap());

auto_derived_partial!(
    /// User
    pub struct User {
        /// Unique Id
        #[cfg_attr(feature = "serde", serde(rename = "_id"))]
        pub id: String,
        /// Username
        pub username: String,
        /// Discriminator
        pub discriminator: String,
        /// Display name
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub display_name: Option<String>,
         /// User's pronouns
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub pronouns: Option<String>,
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        /// Avatar attachment
        pub avatar: Option<File>,
        /// Relationships with other users
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Vec::is_empty", default)
        )]
        pub relations: Vec<Relationship>,

        /// Bitfield of user badges
        ///
        /// https://docs.rs/revolt-models/latest/revolt_models/v0/enum.UserBadges.html
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_zero_u32", default)
        )]
        pub badges: u32,
        /// User's current status
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub status: Option<UserStatus>,

        /// Enum of user flags
        ///
        /// https://docs.rs/revolt-models/latest/revolt_models/v0/enum.UserFlags.html
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_zero_u32", default)
        )]
        pub flags: u32,
        /// Whether this user is privileged
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_false", default)
        )]
        pub privileged: bool,
        /// Bot information
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub bot: Option<BotInformation>,
        /// Guest information, present only on a temporary guest account
        ///
        /// Public. Set by the server when the guest is created; no user
        /// edit can set, change or clear it.
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub guest: Option<GuestInfo>,

        /// Whether this user has opted in to E2EE DMs
        ///
        /// UI hint ONLY — clients derive actual E2EE capability from a
        /// fetched, signature-verified key bundle, never from this flag
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_false", default)
        )]
        pub e2ee_enabled: bool,
        /// Whether this account only takes end-to-end encrypted direct
        /// and group messages
        ///
        /// Public. Only `PUT /e2ee/only` sets it; no user edit can.
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_false", default)
        )]
        pub e2ee_only: bool,

        /// Linked streaming channels (Twitch / YouTube), public by design
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Vec::is_empty", default)
        )]
        pub connections: Vec<UserConnection>,

        /// Name styling, already filtered down to what the user's current
        /// perks allow
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub name_style: Option<NameStyle>,
        /// Bitfield of perks the user currently has
        ///
        /// https://docs.rs/revolt-models/latest/revolt_models/v0/enum.UserPerks.html
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_zero_u32", default)
        )]
        pub perks: u32,
        /// Custom profile badge
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub custom_badge: Option<CustomBadge>,
        /// Cipher badge; absent unless the membership is active and has no
        /// open dispute
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub cipher: Option<UserCipher>,

        /// Who may fetch the user's profile page; only ever present on the
        /// session user's own object
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub profile_visibility: Option<ProfileVisibility>,
        /// Privacy settings; only ever present on the session user's own
        /// object (absent there means every setting at its default)
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub privacy: Option<UserPrivacy>,

        /// Current session user's relationship with this user
        pub relationship: RelationshipStatus,
        /// Note the user attached to their pending friend request, only
        /// ever present for the receiving session user
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub relationship_note: Option<String>,
        /// Whether this user is currently online
        pub online: bool,
    },
    "PartialUser"
);

auto_derived!(
    /// Optional fields on user object
    pub enum FieldsUser {
        Avatar,
        StatusText,
        StatusPresence,
        StatusActivity,
        ProfileContent,
        ProfileBackground,
        ProfileLinks,
        DisplayName,
        Pronouns,
        Connections,
        NameStyle,
        CustomBadge,

        /// Internal field, ignore this.
        Internal,
        Cipher,
        /// Only ever sent by the server, in the update that tells clients a
        /// guest account became a full account. Naming it in a request
        /// removes nothing
        Guest,
    }

    /// Platform of a linked streaming channel
    pub enum ConnectionPlatform {
        Twitch,
        YouTube,
        Kick,
    }

    /// A streaming channel the user linked via OAuth.
    ///
    /// Public/promotional by design; never carries tokens (those live in a
    /// private collection server-side).
    pub struct UserConnection {
        /// Which platform the channel is on
        pub platform: ConnectionPlatform,
        /// Channel handle (Twitch login / YouTube @handle / Kick slug) used to build the URL
        pub handle: String,
        /// Channel display name
        pub display_name: String,
        /// Whether the channel is currently live
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "crate::if_false", default)
        )]
        pub live: bool,
        /// Title of the current stream, if live
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub live_title: Option<String>,
        /// When the current stream started, if live
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub live_since: Option<Timestamp>,
    }

    /// User's relationship with another user (or themselves)
    #[derive(Default)]
    pub enum RelationshipStatus {
        /// No relationship with other user
        #[default]
        None,
        /// Other user is us
        User,
        /// Friends with the other user
        Friend,
        /// Pending friend request to user
        Outgoing,
        /// Incoming friend request from user
        Incoming,
        /// Blocked this user
        Blocked,
        /// Blocked by this user
        BlockedOther,
    }

    /// Who may fetch a user's profile page
    #[derive(Default)]
    pub enum ProfileVisibility {
        /// Anyone who can already see the user (default)
        #[default]
        Everyone,
        /// Friends only
        Friends,
    }

    /// The session user's privacy settings; only ever present on their own
    /// user object
    pub struct UserPrivacy {
        /// Whether message status (delivered / opened marks in 1:1 direct
        /// messages) is on. Mutual: marks show only while both people have
        /// it on. A user without stored settings has it on.
        pub message_status: bool,
    }

    /// Privacy settings to change; each field left out keeps its stored value
    #[derive(Default)]
    pub struct DataUserPrivacy {
        /// Whether message status is on
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub message_status: Option<bool>,
    }

    /// Relationship entry indicating current status with other user
    pub struct Relationship {
        /// Other user's Id
        #[cfg_attr(feature = "serde", serde(rename = "_id"))]
        pub user_id: String,
        /// Relationship status with them
        pub status: RelationshipStatus,
        /// Note they attached to their pending friend request
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub note: Option<String>,
    }

    /// Presence status
    pub enum Presence {
        /// User is online
        Online,
        /// User is not currently available
        Idle,
        /// User is focusing / will only receive mentions
        Focus,
        /// User is busy / will not receive any notifications
        Busy,
        /// User is looking for a group to play with
        LookingForGroup,
        /// User is in a group and looking for more players
        LookingForMore,
        /// User appears to be offline
        Invisible,
    }

    /// User's active status
    #[derive(Default)]
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct UserStatus {
        /// Custom status text
        #[validate(length(min = 0, max = 128))]
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub text: Option<String>,
        /// Current presence option
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub presence: Option<Presence>,
        /// Game or application the user is currently playing, shown to friends
        #[cfg_attr(feature = "validator", validate)]
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub activity: Option<UserActivity>,
    }

    /// Information about a game or application a user is playing
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct UserActivity {
        /// Name of the game or application being played
        #[validate(length(min = 1, max = 64))]
        pub name: String,
        /// When the user started playing, for "playing for 2h"-style displays.
        /// Set server-side; ignored on input.
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub started_at: Option<Timestamp>,
    }

    /// Platform of a self-declared game-account link
    pub enum LinkPlatform {
        /// Steam
        Steam,
        /// Epic Games
        EpicGames,
        /// Rockstar Games (Social Club)
        Rockstar,
        /// Ubisoft Connect
        UbisoftConnect,
        /// Activision Id
        Activision,
        /// Battle.net
        BattleNet,
        /// Xbox gamertag
        Xbox,
        /// PlayStation Network Id
        PlayStation,
        /// Nintendo friend code
        Nintendo,
        /// Riot Id
        RiotGames,
        /// EA App Id
        EaApp,
        /// GOG Galaxy
        Gog,
        /// Grinding Gear Games (Path of Exile / Path of Exile 2)
        GrindingGearGames,
    }

    /// A self-declared game-account handle shown on the profile.
    ///
    /// Display-only strings — no verification, no OAuth (unlike streaming
    /// connections). Clients render them copy-to-clipboard.
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct ProfileLink {
        /// Platform the handle belongs to
        pub platform: LinkPlatform,
        /// Account handle / player Id on that platform
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 64)))]
        pub handle: String,
    }

    /// User's profile
    #[derive(Default)]
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct UserProfile {
        /// Text content on user's profile
        #[validate(length(min = 0, max = 2000))]
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub content: Option<String>,
        /// Background visible on user's profile
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub background: Option<File>,
        /// Self-declared game-account links
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Vec::is_empty", default)
        )]
        pub links: Vec<ProfileLink>,
    }

    /// User badge bitfield
    #[repr(u32)]
    pub enum UserBadges {
        /// Revolt Developer
        Developer = 1,
        /// Helped translate Revolt
        Translator = 2,
        /// Monetarily supported Revolt
        Supporter = 4,
        /// Responsibly disclosed a security issue
        ResponsibleDisclosure = 8,
        /// Revolt Founder
        Founder = 16,
        /// Platform moderator
        PlatformModeration = 32,
        /// Active monetary supporter
        ActiveSupporter = 64,
        /// 🦊🦝
        Paw = 128,
        /// Joined as one of the first 1000 users in 2021
        EarlyAdopter = 256,
        /// Amogus
        ReservedRelevantJokeBadge1 = 512,
        /// Low resolution troll face
        ReservedRelevantJokeBadge2 = 1024,
        /// Streamer in Sloga's Founding Streamer program
        FoundingStreamer = 2048,
        /// Joined through a friend's referral
        Welcomed = 4096,
        /// Referred friends to Sloga
        Recruiter = 8192,
        /// Referred many friends to Sloga
        RecruiterElite = 16384,
        /// Made a major donation to support Sloga
        Patron = 32768,
    }

    /// User perk bitfield
    #[repr(u32)]
    pub enum UserPerks {
        /// May set a custom name color
        NameColour = 1,
        /// May set a custom name font
        NameFont = 2,
        /// May set an animated name effect
        NameEffect = 4,
        /// Raised file upload size limit
        UploadPerk = 8,
        /// May set a custom profile badge
        CustomBadge = 16,
    }

    /// Font used to render a user's name
    pub enum NameFont {
        Serif,
        Mono,
        Rounded,
        Script,
        Pixel,
    }

    /// Animated effect applied to a user's name
    pub enum NameEffect {
        Shimmer,
        Glow,
        Rainbow,
    }

    /// Custom styling for a user's name
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct NameStyle {
        /// Name color, in the same format as role colors
        #[cfg_attr(
            feature = "validator",
            validate(length(min = 1, max = 128), regex = "RE_COLOUR")
        )]
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub colour: Option<String>,
        /// Name font
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub font: Option<NameFont>,
        /// Animated name effect
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub effect: Option<NameEffect>,
    }

    /// Custom badge shown on a user's profile
    pub struct CustomBadge {
        /// Badge image
        pub image: File,
        /// Badge label
        pub label: String,
    }

    /// User flag enum
    #[repr(u32)]
    pub enum UserFlags {
        /// User has been suspended from the platform
        SuspendedUntil = 1,
        /// User has deleted their account
        Deleted = 2,
        /// User was banned off the platform
        Banned = 4,
        /// User was marked as spam and removed from platform
        Spam = 8,
    }

    /// New user profile data
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct DataUserProfile {
        /// Text to set as user profile description
        #[cfg_attr(feature = "validator", validate(length(min = 0, max = 2000)))]
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub content: Option<String>,
        /// Attachment Id for background
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 128)))]
        pub background: Option<String>,
        /// New game-account links.
        ///
        /// Replaces the whole list when present (unlike content/background's
        /// per-field merge); an empty list clears it. At most 12 entries
        /// (enforced at the route — the nested derive can't carry a length
        /// rule alongside it).
        #[cfg_attr(feature = "validator", validate)]
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub links: Option<Vec<ProfileLink>>,
    }

    /// New user information
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct DataEditUser {
        /// New display name
        #[cfg_attr(
            feature = "validator",
            validate(length(min = 2, max = 32), regex = "RE_DISPLAY_NAME")
        )]
        pub display_name: Option<String>,
        /// New pronouns
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 24)))]
        pub pronouns: Option<String>,
        /// Attachment Id for avatar
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 128)))]
        pub avatar: Option<String>,

        /// New user status
        #[cfg_attr(feature = "validator", validate)]
        pub status: Option<UserStatus>,
        /// New user profile data
        ///
        /// This is applied as a partial.
        #[cfg_attr(feature = "validator", validate)]
        pub profile: Option<DataUserProfile>,
        /// New name style
        ///
        /// Merged with the stored style part by part (color, font, effect):
        ///
        /// - A part the user holds the perk for is taken from the request, so
        ///   leaving it out clears it.
        /// - A part the user does not hold the perk for (never held, or
        ///   lapsed) keeps its stored value and can't be changed: leaving it
        ///   out or resending the stored value is accepted, anything else
        ///   fails with `PerkRequired`.
        /// - `{}` therefore clears only the parts the user holds the perk for.
        /// - A style left with no parts is removed.
        /// - `remove: ["NameStyle"]` clears everything, locked parts included.
        ///   Sent together with `name_style`, only the parts the user holds
        ///   the perk for are set from the request.
        #[cfg_attr(feature = "validator", validate)]
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub name_style: Option<NameStyle>,

        /// Bitfield of user badges
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub badges: Option<i32>,
        /// Enum of user flags
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub flags: Option<i32>,

        /// Whether this user has opted in to E2EE DMs (UI hint only)
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub e2ee_enabled: Option<bool>,

        /// Who may fetch the user's profile page
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub profile_visibility: Option<ProfileVisibility>,

        /// Privacy settings, merged with the stored ones; only for the
        /// session user's own account
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub privacy: Option<DataUserPrivacy>,

        /// Fields to remove from user object
        #[cfg_attr(feature = "serde", serde(default))]
        pub remove: Vec<FieldsUser>,
    }

    /// Response to beginning a streaming-channel link: the provider
    /// authorize URL the client should navigate to
    pub struct ResponseConnectionAuthorize {
        pub url: String,
    }

    /// Complete a streaming-channel link with the one-time handoff code
    /// issued by the OAuth callback
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct DataConnectionComplete {
        /// Platform key ("twitch" / "youtube")
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 16)))]
        pub platform: String,
        /// One-time handoff code from the callback redirect
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 64)))]
        pub code: String,
    }

    /// User flag reponse
    pub struct FlagResponse {
        /// Flags
        pub flags: i32,
    }

    /// Mutual friends, servers, groups and DMs response
    pub struct MutualResponse {
        /// Array of mutual user IDs that both users are friends with
        pub users: Vec<String>,
        /// Array of mutual server IDs that both users are in
        pub servers: Vec<String>,
        /// Array of mutual group and dm IDs that both users are in
        pub channels: Vec<String>,
    }

    /// Bot information for if the user is a bot
    pub struct BotInformation {
        /// Id of the owner of this bot
        #[cfg_attr(feature = "serde", serde(rename = "owner"))]
        pub owner_id: String,
    }

    /// Guest information for if the user is a temporary guest
    pub struct GuestInfo {
        /// When the guest account expires
        pub expires_at: Timestamp,
        /// Id of the only server this guest may be in
        pub server: String,
    }

    /// User lookup information
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct DataSendFriendRequest {
        /// Username and discriminator combo separated by #
        pub username: String,
        /// Note to attach to the friend request
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 200)))]
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        pub note: Option<String>,
    }
);

/// Badge bits derived from referral, welcome and donation state; these are
/// recomputed on read rather than trusted from the stored bitfield
///
/// Supporter | ActiveSupporter | EarlyAdopter | Welcomed | Recruiter | RecruiterElite | Patron
pub const USER_BADGES_DYNAMIC_MASK: u32 = 4 | 64 | 256 | 4096 | 8192 | 16384 | 32768;

auto_derived_partial!(
    /// Voice State information for a user
    pub struct UserVoiceState {
        pub id: String,
        pub joined_at: Timestamp,
        pub is_receiving: bool,
        pub is_publishing: bool,
        /// True while EITHER a screen-video (source 3) or screen-audio
        /// (source 4) track is live — the two are conflated, so this flag can
        /// read true with no video published at all. Kept as-is for wire
        /// back-compat; anything that needs "screen video is actually live"
        /// must gate on `screen_video` instead.
        pub screensharing: bool,
        pub camera: bool,
        /// True only while a screen VIDEO track (source 3) is live. Additive
        /// field (remote-control plan §1): absent in payloads from older
        /// servers, hence the default.
        #[serde(default)]
        pub screen_video: bool,
        /// True while this participant has a local call recording running
        /// (call-recording plan §1). Additive field, hence the default.
        ///
        /// Unlike every other flag here this one is CLIENT-CLAIMED — it is
        /// written by the recording routes, not by voice-ingress, because the
        /// recording happens in the participant's own client and the SFU
        /// cannot observe it. So it is a self-report: true means "this client
        /// said it is recording". A client that records without saying so
        /// leaves this false, and nothing server-side can tell. It rides on
        /// voice state rather than a one-shot event specifically so that a
        /// LATE JOINER learns of an in-progress recording from the same roster
        /// read that tells them who is in the call.
        #[serde(default)]
        pub recording: bool,
        /// True while this participant's client says it can RECEIVE remote
        /// control (pass-the-controller plan §2.3 option A). Additive field,
        /// hence the default.
        ///
        /// CLIENT-CLAIMED, like `recording`: written by the `rc_capable`
        /// route, not by voice-ingress, because only the client knows whether
        /// it is a desktop build with a working native injection layer.
        /// Nothing server-side can verify the claim, and nothing may treat it
        /// as one — it exists so a rotation queue can mark who a control
        /// offer could ever reach, instead of discovering it via a 90s offer
        /// timeout. A false claim buys nothing: the offer still dies at the
        /// TTL, and every real grant still passes the native arm dialog on
        /// the sharer's machine. Rides on voice state (not a one-shot event)
        /// so a LATE JOINER learns it from the same roster read that tells
        /// them who is in the call.
        #[serde(default)]
        pub rc_capable: bool,
        /// True while this participant has the channel's watch-together
        /// session attached (watch-together plan §7.3, 4b). Additive field,
        /// hence the default.
        ///
        /// CLIENT-CLAIMED, like `recording`/`rc_capable`: written by the
        /// `watching` route, not by voice-ingress — only the client knows
        /// whether its player is actually up. It is a bare roster boolean:
        /// WHAT is being watched stays on the private watch fan-out; this
        /// flag only says "in a watch party", which is the same visibility
        /// class as `screensharing`/`recording` and is what lets the channel
        /// list hint at a party without joining the call. The server refuses
        /// a true claim when the channel has no session, and session
        /// teardown clears the flag for every member, so it cannot outlive
        /// the party it advertises.
        #[serde(default)]
        pub watching: bool,
    },
    "PartialUserVoiceState"
);

pub trait CheckRelationship {
    fn with(&self, user: &str) -> RelationshipStatus;
}

impl CheckRelationship for Vec<Relationship> {
    fn with(&self, user: &str) -> RelationshipStatus {
        for entry in self {
            if entry.user_id == user {
                return entry.status.clone();
            }
        }

        RelationshipStatus::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn user_json() -> serde_json::Value {
        json!({
            "_id": "01GUESTUSER",
            "username": "guest",
            "discriminator": "0001",
            "relationship": "None",
            "online": false
        })
    }

    #[test]
    fn user_without_guest_has_no_guest_key() {
        let user: User = serde_json::from_value(user_json()).expect("`User`");
        assert_eq!(user.guest, None);

        let value = serde_json::to_value(&user).expect("`Value`");
        assert!(value.get("guest").is_none());
    }

    #[test]
    fn guest_info_round_trips_on_user() {
        let mut input = user_json();
        input["guest"] = json!({
            "expires_at": "2026-12-11T00:00:00.000Z",
            "server": "01GUESTSERVER"
        });

        let user: User = serde_json::from_value(input).expect("`User`");
        let guest = user.guest.clone().expect("`GuestInfo`");
        assert_eq!(guest.server, "01GUESTSERVER");

        let value = serde_json::to_value(&user).expect("`Value`");
        assert_eq!(value["guest"]["server"], "01GUESTSERVER");
        assert!(value["guest"]["expires_at"].is_string());

        let again: User = serde_json::from_value(value).expect("`User`");
        assert_eq!(again, user);
    }

    #[test]
    fn partial_user_carries_guest_and_skips_it_when_unset() {
        let partial = PartialUser::default();
        assert_eq!(partial.guest, None);

        let value = serde_json::to_value(&partial).expect("`Value`");
        assert!(value.get("guest").is_none());
    }

    /// The edit payload has no guest field, so a client that sends one
    /// changes nothing.
    #[test]
    fn edit_payload_ignores_guest() {
        let plain: DataEditUser = serde_json::from_value(json!({})).expect("`DataEditUser`");
        let with_guest: DataEditUser = serde_json::from_value(json!({
            "guest": {
                "expires_at": "2026-12-11T00:00:00.000Z",
                "server": "01GUESTSERVER"
            }
        }))
        .expect("`DataEditUser`");
        assert_eq!(plain, with_guest);

        // `remove: ["Guest"]` parses, because the server sends that name in
        // its own events. Nothing in this crate can make it harmless: the
        // conversion to the stored field list maps it to no field
        let removing: DataEditUser =
            serde_json::from_value(json!({ "remove": ["Guest"] })).expect("`DataEditUser`");
        assert_eq!(removing.remove, vec![FieldsUser::Guest]);
    }

    /// The name clients see in `UserUpdate.clear` when a guest is upgraded
    #[test]
    fn guest_field_goes_by_its_name() {
        assert_eq!(
            serde_json::to_value(FieldsUser::Guest).expect("`Value`"),
            json!("Guest")
        );
        assert_eq!(
            serde_json::from_value::<FieldsUser>(json!("Guest")).expect("`FieldsUser`"),
            FieldsUser::Guest
        );
    }
}
