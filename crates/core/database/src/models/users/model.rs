use std::{collections::HashSet, time::Duration};

use crate::{
    credential_lookup_error,
    events::client::EventV1,
    is_invalid_session,
    util::email::{email_templates, send_email},
    util::name_filter::contains_blocked_slur,
    Database, File, RatelimitEvent, AMQP,
};

use futures::future::join_all;
use iso8601_timestamp::Timestamp;
use once_cell::sync::Lazy;
use rand::seq::SliceRandom;
use regex::{Regex, RegexBuilder};
use revolt_config::{config, FeaturesLimits};
use revolt_models::v0::{self, UserBadges, UserFlags, UserPerks, USER_BADGES_DYNAMIC_MASK};
use revolt_presence::filter_online;
use revolt_result::{create_error, Result};
use serde_json::json;
use ulid::Ulid;

auto_derived_partial!(
    /// # User
    pub struct User {
        /// Unique Id
        #[serde(rename = "_id")]
        pub id: String,
        /// Username
        pub username: String,
        /// Discriminator
        pub discriminator: String,
        /// Display name
        #[serde(skip_serializing_if = "Option::is_none")]
        pub display_name: Option<String>,
        /// User's pronouns
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub pronouns: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        /// Avatar attachment
        pub avatar: Option<File>,
        /// Relationships with other users
        #[serde(skip_serializing_if = "Option::is_none")]
        pub relations: Option<Vec<Relationship>>,

        /// Bitfield of user badges
        #[serde(skip_serializing_if = "Option::is_none")]
        pub badges: Option<i32>,
        /// User's current status
        #[serde(skip_serializing_if = "Option::is_none")]
        pub status: Option<UserStatus>,
        /// User's profile page
        #[serde(skip_serializing_if = "Option::is_none")]
        pub profile: Option<UserProfile>,
        /// Who may fetch the user's profile page; absent means everyone
        /// who can already see the user
        #[serde(skip_serializing_if = "Option::is_none")]
        pub profile_visibility: Option<ProfileVisibility>,
        /// Privacy settings; absent means every setting at its default. Only
        /// ever sent to the user's own sessions
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub privacy: Option<UserPrivacy>,

        /// Enum of user flags
        #[serde(skip_serializing_if = "Option::is_none")]
        pub flags: Option<i32>,
        /// Whether this user is privileged
        #[serde(skip_serializing_if = "crate::if_false", default)]
        pub privileged: bool,
        /// Bot information
        #[serde(skip_serializing_if = "Option::is_none")]
        pub bot: Option<BotInformation>,
        /// Guest information, present only while this is a guest account
        ///
        /// Public, like `bot`. Only the server writes it: no request body
        /// maps onto it, and it has no `FieldsUser` entry, so no client can
        /// set or clear it.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub guest: Option<GuestInfo>,
        /// Set while this guest is being removed. The row is the removal's
        /// work queue, so it is the last thing deleted.
        ///
        /// Server-side only: not in the v0 user, and no request body or
        /// `FieldsUser` entry maps onto it.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub guest_purge: Option<GuestPurge>,
        /// When a former guest became a full account. The new-account rules
        /// count from here instead of from the id (`counted_from_ms`).
        ///
        /// Server-side only, as `guest_purge`.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub upgraded_at: Option<Timestamp>,
        /// Ids of the messages a guest has reacted to (at most
        /// `GUEST_REACTED_CAP`), so the reactions can be taken back when the
        /// guest is removed.
        ///
        /// Server-side only, as `guest_purge`.
        #[serde(skip_serializing_if = "Vec::is_empty", default)]
        pub guest_reacted: Vec<String>,

        /// Whether this user has opted in to E2EE DMs
        ///
        /// UI hint ONLY — clients derive actual E2EE capability from a
        /// fetched, signature-verified key bundle, never from this flag
        #[serde(skip_serializing_if = "crate::if_false", default)]
        pub e2ee_enabled: bool,
        /// Whether this account only takes end-to-end encrypted direct
        /// and group messages
        ///
        /// Public. Only `PUT /e2ee/only` and account deletion write it.
        #[serde(skip_serializing_if = "crate::if_false", default)]
        pub e2ee_only: bool,
        /// Whether the account has at least one published E2EE device
        ///
        /// Derived by the server (publish, removal, sweeps, backfill);
        /// never set by a client, separate from `e2ee_enabled`. Server-side
        /// only: not in the v0 user.
        #[serde(skip_serializing_if = "crate::if_false", default)]
        pub has_devices: bool,

        /// Linked streaming channels (public denormalized copy; tokens live
        /// ONLY in the private user_stream_connections collection)
        #[serde(skip_serializing_if = "Option::is_none")]
        pub connections: Option<Vec<UserConnection>>,

        /// Chosen name styling; only the parts the user's current perks
        /// allow are ever sent to clients
        #[serde(skip_serializing_if = "Option::is_none")]
        pub name_style: Option<v0::NameStyle>,
        /// Custom profile badge, set by privileged routes only
        #[serde(skip_serializing_if = "Option::is_none")]
        pub custom_badge: Option<CustomBadge>,
        /// Public Cipher badge, set by the payments fulfil path only and
        /// present only while the membership is active and undisputed
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub cipher: Option<v0::UserCipher>,

        /// Number of qualified referrals (recomputed, never incremented)
        #[serde(skip_serializing_if = "Option::is_none")]
        pub referral_count: Option<i32>,
        /// Whether this user is a pending invitee whose activity is tracked
        #[serde(skip_serializing_if = "Option::is_none")]
        pub referral_pending: Option<bool>,
        /// Epoch ms the user joined through a referral
        #[serde(skip_serializing_if = "Option::is_none")]
        pub welcomed_at: Option<i64>,
        /// Donation state (private, never on the v0 user)
        #[serde(skip_serializing_if = "Option::is_none")]
        pub supporter: Option<Supporter>,
        /// Anti-spam DM state (private, never on the v0 user)
        #[serde(skip_serializing_if = "Option::is_none")]
        pub dm_guard: Option<DmGuard>,

        /// Time until user is unsuspended
        #[serde(skip_serializing_if = "Option::is_none")]
        pub suspended_until: Option<Timestamp>,
        /// Last acknowledged policy change
        pub last_acknowledged_policy_change: Timestamp,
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

        // internal fields
        Suspension,
        Supporter,
        ReferralPending,
        WelcomedAt,
        ReferralCount,
        DmGuard,
        None,

        // public fields, server-set only
        Cipher,
    }

    /// Platform of a linked streaming channel
    pub enum ConnectionPlatform {
        Twitch,
        YouTube,
        Kick,
    }

    /// Public denormalized copy of a linked streaming channel; never
    /// carries tokens
    pub struct UserConnection {
        pub platform: ConnectionPlatform,
        pub handle: String,
        pub display_name: String,
        #[serde(skip_serializing_if = "crate::if_false", default)]
        pub live: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub live_title: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub live_since: Option<Timestamp>,
    }

    /// Donation state of a user
    pub struct Supporter {
        /// Sum of claimed USD donations, in cents
        #[serde(default)]
        pub lifetime_usd_cents: i64,
        /// Epoch ms until which the monthly subscription counts as active
        #[serde(skip_serializing_if = "Option::is_none")]
        pub monthly_until: Option<i64>,
        /// Keyed HMACs of the payer emails used to auto-attach renewals
        #[serde(skip_serializing_if = "Vec::is_empty", default)]
        pub payer_hmacs: Vec<String>,
        /// Whether supporter badges are shown (on unless opted out)
        #[serde(default = "show_badges_default")]
        pub show_badges: bool,
    }

    /// Private anti-spam state set by the copy-paste DM detector; never
    /// exposed through any API type
    pub struct DmGuard {
        /// Id of the system report filed when the guard was set
        pub report_id: String,
        /// When the detector flagged the user
        pub flagged_at: Timestamp,
        /// Whether new DMs are paused
        pub paused: bool,
        /// When staff cleared the pause
        #[serde(skip_serializing_if = "Option::is_none")]
        pub cleared_at: Option<Timestamp>,
        /// Distinct recipients that received the repeated content
        pub recipients: u32,
        /// Fingerprint of the repeated content
        pub fingerprint: String,
    }

    /// Custom profile badge
    pub struct CustomBadge {
        /// Badge image
        pub image: File,
        /// Badge label
        pub label: String,
    }

    /// User's relationship with another user (or themselves)
    pub enum RelationshipStatus {
        None,
        User,
        Friend,
        Outgoing,
        Incoming,
        Blocked,
        BlockedOther,
    }

    /// Who may fetch a user's profile page
    pub enum ProfileVisibility {
        /// Anyone who can already see the user (default)
        Everyone,
        /// Friends only
        Friends,
    }

    /// A user's privacy settings
    pub struct UserPrivacy {
        /// Whether message status (delivered / opened marks in 1:1 direct
        /// messages) is on; a stored document without the key reads on
        #[serde(default = "message_status_default")]
        pub message_status: bool,
    }

    /// Relationship entry indicating current status with other user
    pub struct Relationship {
        #[serde(rename = "_id")]
        pub id: String,
        pub status: RelationshipStatus,
        /// Note attached to the friend request, only ever present on the
        /// receiving side of a pending request
        #[serde(skip_serializing_if = "Option::is_none")]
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
    pub struct UserStatus {
        /// Custom status text
        #[serde(skip_serializing_if = "Option::is_none")]
        pub text: Option<String>,
        /// Current presence option
        #[serde(skip_serializing_if = "Option::is_none")]
        pub presence: Option<Presence>,
        /// Game or application the user is currently playing, shown to friends
        #[serde(skip_serializing_if = "Option::is_none")]
        pub activity: Option<UserActivity>,
    }

    /// Information about a game or application a user is playing
    pub struct UserActivity {
        /// Name of the game or application being played
        pub name: String,
        /// When the user started playing
        #[serde(skip_serializing_if = "Option::is_none")]
        pub started_at: Option<Timestamp>,
    }

    /// Platform of a self-declared game-account link
    pub enum LinkPlatform {
        Steam,
        EpicGames,
        Rockstar,
        UbisoftConnect,
        Activision,
        BattleNet,
        Xbox,
        PlayStation,
        Nintendo,
        RiotGames,
        EaApp,
        Gog,
        GrindingGearGames,
    }

    /// A self-declared game-account handle shown on the profile.
    ///
    /// Display-only strings — no verification, no OAuth (unlike streaming
    /// connections, which live in their own private collection).
    pub struct ProfileLink {
        /// Platform the handle belongs to
        pub platform: LinkPlatform,
        /// Account handle / player Id on that platform
        pub handle: String,
    }

    /// User's profile
    #[derive(Default)]
    pub struct UserProfile {
        /// Text content on user's profile
        #[serde(skip_serializing_if = "Option::is_none")]
        pub content: Option<String>,
        /// Background visible on user's profile
        #[serde(skip_serializing_if = "Option::is_none")]
        pub background: Option<File>,
        /// Self-declared game-account links
        #[serde(skip_serializing_if = "Vec::is_empty", default)]
        pub links: Vec<ProfileLink>,
    }

    /// Bot information for if the user is a bot
    pub struct BotInformation {
        /// Id of the owner of this bot
        pub owner: String,
    }

    /// Guest information for if the user is a guest
    pub struct GuestInfo {
        /// When the guest account stops being accepted
        pub expires_at: Timestamp,
        /// Id of the only server the guest may be a member of
        pub server: String,
        /// Set while the guest is being turned into a full account (still a
        /// guest everywhere). Server-side only: not in the v0 guest details.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub upgrading: Option<Timestamp>,
    }

    /// The removal of a guest that is under way
    pub struct GuestPurge {
        /// When the removal was claimed. A claim older than
        /// `GUEST_PURGE_LEASE` may be taken over.
        pub claimed_at: Timestamp,
        /// Why the guest is being removed
        pub cause: String,
        /// The moderator who removed the guest, if one did
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub actor: Option<String>,
        /// Messages deleted so far; kept when the claim is taken over
        #[serde(default)]
        pub deleted: u32,
    }

    /// Enumeration providing a hint to the type of user we are handling
    pub enum UserHint {
        /// Could be either a user or a bot
        Any,
        /// Only match bots
        Bot,
        /// Only match users
        User,
    }
);

/// How long a claim on a guest's removal holds before another worker may
/// take it over
pub const GUEST_PURGE_LEASE: Duration = Duration::from_secs(10 * 60);

/// The most messages a guest's reaction list (`User::guest_reacted`) holds
pub const GUEST_REACTED_CAP: usize = 200;

pub static DISCRIMINATOR_SEARCH_SPACE: Lazy<HashSet<String>> = Lazy::new(|| {
    let mut set = (2..9999)
        .map(|v| format!("{:0>4}", v))
        .collect::<HashSet<String>>();

    for discrim in [
        123, 1234, 1111, 2222, 3333, 4444, 5555, 6666, 7777, 8888, 9999, 1488,
    ] {
        set.remove(&format!("{:0>4}", discrim));
    }

    set.into_iter().collect()
});

static BLOCKED_USERNAME_PATTERNS: Lazy<Regex> = Lazy::new(|| {
    RegexBuilder::new("`{3}|(discord|rvlt|guilded|stt)\\.gg|(revolt|stoat|acutest)\\.chat|https?:\\/\\/")
        .case_insensitive(true)
        .build()
        .unwrap()
});

/// Supporter badges are shown unless the user opted out
fn show_badges_default() -> bool {
    true
}

/// Message status is on unless the user turned it off
fn message_status_default() -> bool {
    true
}

#[allow(clippy::derivable_impls)]
impl Default for User {
    fn default() -> Self {
        Self {
            id: Default::default(),
            username: Default::default(),
            discriminator: Default::default(),
            display_name: Default::default(),
            pronouns: Default::default(),
            avatar: Default::default(),
            relations: Default::default(),
            badges: Default::default(),
            status: Default::default(),
            profile: Default::default(),
            profile_visibility: Default::default(),
            privacy: Default::default(),
            flags: Default::default(),
            privileged: Default::default(),
            bot: Default::default(),
            guest: Default::default(),
            guest_purge: Default::default(),
            upgraded_at: Default::default(),
            guest_reacted: Default::default(),
            e2ee_enabled: Default::default(),
            e2ee_only: Default::default(),
            has_devices: Default::default(),
            connections: Default::default(),
            name_style: Default::default(),
            custom_badge: Default::default(),
            cipher: Default::default(),
            referral_count: Default::default(),
            referral_pending: Default::default(),
            welcomed_at: Default::default(),
            supporter: Default::default(),
            dm_guard: Default::default(),
            suspended_until: Default::default(),
            last_acknowledged_policy_change: Timestamp::UNIX_EPOCH,
        }
    }
}

#[allow(clippy::disallowed_methods)]
impl User {
    /// Create a new user
    pub async fn create<I, D>(
        db: &Database,
        username: String,
        account_id: I,
        data: D,
    ) -> Result<User>
    where
        I: Into<Option<String>>,
        D: Into<Option<PartialUser>>,
    {
        let new_username = User::sanitise_username(&username).await?;
        User::validate_username(&new_username)?;

        let mut user = User {
            id: account_id.into().unwrap_or_else(|| Ulid::new().to_string()),
            discriminator: User::find_discriminator(db, &new_username, None).await?,
            username: new_username.clone(),
            last_acknowledged_policy_change: Timestamp::now_utc(),
            ..Default::default()
        };

        if let Some(data) = data.into() {
            user.apply_options(data);
        }

        db.insert_user(&user).await?;
        Ok(user)
    }

    /// Whether this is a guest account
    pub fn is_guest(&self) -> bool {
        self.guest.is_some()
    }

    /// Whether this is a guest account whose time has run out
    ///
    /// Always false for an account that is not a guest.
    pub fn guest_expired(&self) -> bool {
        matches!(&self.guest, Some(guest) if guest.expires_at <= Timestamp::now_utc())
    }

    /// Whether this guest is being turned into a full account
    ///
    /// Such an account is still a guest in every check (`is_guest`,
    /// `guest_expired`) until the guest details are gone.
    pub fn guest_upgrading(&self) -> bool {
        matches!(&self.guest, Some(guest) if guest.upgrading.is_some())
    }

    /// When this account started to count as an account, in unix
    /// milliseconds: the upgrade for a former guest, else the time in its
    /// id. `None` when it has neither (the id is not a ULID).
    ///
    /// Every "how old is this account" rule reads this instead of the id,
    /// so a guest that becomes a full account starts out as a new one.
    pub fn counted_from_ms(&self) -> Option<i64> {
        if let Some(at) = self.upgraded_at {
            return Some(
                at.duration_since(Timestamp::UNIX_EPOCH)
                    .whole_milliseconds() as i64,
            );
        }

        Ulid::from_string(&self.id)
            .ok()
            .map(|id| id.timestamp_ms() as i64)
    }

    /// Get limits for this user
    pub async fn limits(&self) -> FeaturesLimits {
        let config = config().await;

        // A guest gets the guest limits whatever else is true of the
        // account: no perk and no account age lifts them.
        if self.is_guest() {
            return config.features.limits.guest.clone();
        }

        // The upload perk lays its sizes over `default`, so it also beats
        // `new_user`; it stays off until the config has a `perk` table.
        if let Some(perk) = &config.features.limits.perk {
            if self.perks(crate::now_ms()) & UserPerks::UploadPerk as u32 != 0 {
                let mut limits = config.features.limits.default.clone();
                for (tag, size) in &perk.file_upload_size_limit {
                    limits.file_upload_size_limit.insert(tag.clone(), *size);
                }

                return limits;
            }
        }

        // Account age counts from the upgrade for a former guest, so an
        // old guest id does not skip the new-account limits.
        let counted_from = self.counted_from_ms().expect("`ulid`");
        let new_user_ms =
            3_600_000i64.saturating_mul(config.features.limits.global.new_user_hours as i64);

        if crate::now_ms().saturating_sub(counted_from) <= new_user_ms {
            config.features.limits.new_user
        } else {
            config.features.limits.default
        }
    }

    /// Get the relationship with another user
    pub fn relationship_with(&self, user_b: &str) -> RelationshipStatus {
        if self.id == user_b {
            return RelationshipStatus::User;
        }

        if let Some(relations) = &self.relations {
            if let Some(relationship) = relations.iter().find(|x| x.id == user_b) {
                return relationship.status.clone();
            }
        }

        RelationshipStatus::None
    }

    pub fn is_friends_with(&self, user_b: &str) -> bool {
        matches!(
            self.relationship_with(user_b),
            RelationshipStatus::Friend | RelationshipStatus::User
        )
    }

    /// Whether this user has message status on (no stored setting = on).
    /// Their own setting only; whether marks show in a DM is the combined
    /// answer of both people
    pub fn message_status_on(&self) -> bool {
        self.privacy
            .as_ref()
            .map_or(true, |privacy| privacy.message_status)
    }

    /// Whether new DMs from this user are paused by the anti-spam guard
    pub fn is_dm_paused(&self) -> bool {
        matches!(&self.dm_guard, Some(g) if g.paused && g.cleared_at.is_none())
    }

    /// Check whether two users have a mutual connection
    ///
    /// This will check if user and user_b share a server or a group.
    pub async fn has_mutual_connection(&self, db: &Database, user_b: &str) -> Result<bool> {
        Ok(!db
            .fetch_mutual_server_ids(&self.id, user_b)
            .await?
            .is_empty()
            || !db
                .fetch_mutual_channel_ids(&self.id, user_b)
                .await?
                .is_empty())
    }

    /// Check if this user can acquire another server
    pub async fn can_acquire_server(&self, db: &Database) -> Result<()> {
        // Called BEFORE the join/create: a user already AT the limit must be
        // rejected (`<=` allowed limit+1 servers).
        if db.fetch_server_count(&self.id).await? < self.limits().await.servers {
            Ok(())
        } else {
            Err(create_error!(TooManyServers {
                max: self.limits().await.servers
            }))
        }
    }

    /// Validate a username
    ///
    /// This will check if the username is a blocked name, contains a blocked
    /// pattern, or contains a slur.
    fn validate_username(username: &str) -> Result<()> {
        let username_lowercase = username.to_lowercase();

        // Reserved so nobody can impersonate the platform or its staff.
        //
        // Matching is EXACT against the lowercased name, so near-misses have to
        // be listed individually — blocking "admin" does not block
        // "adminsloga". sanitise_username() runs before this at both call
        // sites, so homoglyph spellings are normalised before we compare.
        //
        // revolt/stoat/acutest are kept: they are the upstream projects and the
        // original working name, and impersonating those is just as confusing.
        const BLOCKED_USERNAMES: &[&str] = &[
            "admin",
            "administrator",
            "moderator",
            "sloga",
            "slogaadmin",
            "adminsloga",
            "slogaadministrator",
            "administratorsloga",
            "slogamod",
            "slogallc",
            "revolt",
            "stoat",
            "acutest",
        ];

        if BLOCKED_USERNAMES.contains(&username_lowercase.as_str())
            || BLOCKED_USERNAME_PATTERNS.is_match(username)
            || contains_blocked_slur(username)
        {
            return Err(create_error!(InvalidUsername));
        }

        Ok(())
    }

    /// Run the checks `User::create` runs on a new username (homoglyph
    /// clean-up, then the name filter) without creating anything, and give
    /// back the cleaned-up name. For flows that must refuse a bad name before
    /// their first write.
    pub async fn check_new_username(username: &str) -> Result<String> {
        let cleaned = User::sanitise_username(username).await?;
        User::validate_username(&cleaned)?;
        Ok(cleaned)
    }

    /// Sanitise a username
    ///
    /// This will clean up Unicode homoglyphs and pad to the min username length with underscores.
    async fn sanitise_username(username: &str) -> Result<String> {
        let options = decancer::Options::default().retain_capitalization();
        let mut username = decancer::cure(username, options)
            .map_err(|_| create_error!(InvalidUsername))?
            .to_string();

        let config = revolt_config::config().await;
        let username_length_diff = config
            .api
            .users
            .min_username_length
            .saturating_sub(username.len());
        if username_length_diff > 0 {
            username.push_str(&"_".repeat(username_length_diff))
        }

        Ok(username)
    }

    /// Find a user and session ID from a given token and hint
    #[async_recursion]
    pub async fn from_token(db: &Database, token: &str, hint: UserHint) -> Result<(User, String)> {
        match hint {
            UserHint::Bot => {
                let bot = db
                    .fetch_bot_by_token(token)
                    .await
                    .map_err(credential_lookup_error)?;
                let user = db
                    .fetch_user(&bot.id)
                    .await
                    .map_err(credential_lookup_error)?;
                // A bot is never a guest. Should the two ever meet on one
                // row, the guest rule wins.
                if user.is_guest() {
                    return Err(create_error!(GuestNotAllowed));
                }
                Ok((user, String::new()))
            }
            UserHint::User => {
                // The account behind the session has to admit it too. A
                // session it refuses is answered as an unknown token is.
                let (session, _) = crate::fetch_live_session_by_token(db, token)
                    .await
                    .map_err(credential_lookup_error)?;
                // No guest gets through here yet. The mark on the session
                // and the mark on the user are each enough to refuse, so a
                // guest account behind an unmarked session is refused too.
                if session.guest {
                    return Err(create_error!(GuestNotAllowed));
                }
                let user = db
                    .fetch_user(&session.user_id)
                    .await
                    .map_err(credential_lookup_error)?;
                if user.is_guest() {
                    return Err(create_error!(GuestNotAllowed));
                }
                Ok((user, session.id))
            }
            UserHint::Any => match User::from_token(db, token, UserHint::User).await {
                // The bot fallback is only for a token that is not a session.
                // A guest refusal is not `InvalidSession`, so it is returned
                // as it is and never retried as a bot token.
                Err(error) if is_invalid_session(&error) => {
                    User::from_token(db, token, UserHint::Bot).await
                }
                result => result,
            },
        }
    }

    /// Find a user and session ID from a given token and hint, for the
    /// events server only
    ///
    /// As `from_token`, except that a guest passes while guest access is
    /// switched on, both its session and its user row carry the guest mark,
    /// and it has not expired (`guest_token_verdict`). A refused guest gets
    /// `GuestsDisabled` while the switch is off, `GuestNotAllowed` for a
    /// half-marked pair, and `InvalidSession` once it has expired. Ordinary
    /// users and bots get exactly what `from_token` gives them, and a bot
    /// whose user is a guest is refused as it is there.
    ///
    /// Every other caller keeps using `from_token`, which refuses every
    /// guest.
    pub async fn from_token_for_events(
        db: &Database,
        token: &str,
        hint: UserHint,
    ) -> Result<(User, String)> {
        User::from_token_for_events_with(db, token, hint, None).await
    }

    /// `from_token_for_events` with the guest switch handed in. `None`
    /// reads it from the config, and only for a token that carries a guest
    /// mark.
    async fn from_token_for_events_with(
        db: &Database,
        token: &str,
        hint: UserHint,
        guests_enabled: Option<bool>,
    ) -> Result<(User, String)> {
        match hint {
            UserHint::Bot => User::from_token(db, token, UserHint::Bot).await,
            UserHint::User => User::session_user_for_events(db, token, guests_enabled).await?,
            UserHint::Any => {
                match User::session_user_for_events(db, token, guests_enabled).await {
                    // The token is a session: its account and the guest
                    // rule have the last word. The `InvalidSession` of an
                    // expired guest, or of a session its account refuses,
                    // is never retried as a bot token.
                    Ok(verdict) => verdict,
                    // The bot fallback is only for a token that is not a
                    // session
                    Err(error) if is_invalid_session(&error) => {
                        User::from_token(db, token, UserHint::Bot).await
                    }
                    Err(error) => Err(error),
                }
            }
        }
    }

    /// Look a session token up for the events server. The outer error is a
    /// failed lookup; the inner one is the guest rule or the account
    /// refusing a session that was found.
    async fn session_user_for_events(
        db: &Database,
        token: &str,
        guests_enabled: Option<bool>,
    ) -> Result<Result<(User, String)>> {
        let session = match crate::fetch_session_gate(db, token)
            .await
            .map_err(credential_lookup_error)?
        {
            crate::SessionGate::Live(session, _) => session,
            // The token is a session, so this answer is final: it goes back
            // as the inner verdict and the caller does not try the token as
            // a bot token
            crate::SessionGate::Refused(_) => return Ok(Err(create_error!(InvalidSession))),
        };
        let user = db
            .fetch_user(&session.user_id)
            .await
            .map_err(credential_lookup_error)?;

        // The switch is only read for a token that carries a guest mark, so
        // an ordinary user takes the same path whatever it is set to.
        let marked = session.guest || user.is_guest();
        let guests_enabled = marked
            && match guests_enabled {
                Some(enabled) => enabled,
                None => config().await.features.guests.enabled,
            };

        let verdict = guest_token_verdict(
            session.guest,
            user.is_guest(),
            user.guest_expired(),
            guests_enabled,
        );

        Ok(verdict.map(|_| (user, session.id)))
    }

    /// Helper function to fetch many users as a mutually connected user
    /// (while optimising the online ID query)
    pub async fn fetch_many_ids_as_mutuals(
        db: &Database,
        perspective: &User,
        ids: &[String],
    ) -> Result<Vec<v0::User>> {
        let online_ids = filter_online(ids).await;

        Ok(
            join_all(db.fetch_users(ids).await?.into_iter().map(|user| async {
                let is_online = online_ids.contains(&user.id);
                user.into_known(perspective, is_online).await
            }))
            .await,
        )
    }

    /// Find a free discriminator for a given username
    pub async fn find_discriminator(
        db: &Database,
        username: &str,
        preferred: Option<(String, String)>,
    ) -> Result<String> {
        let search_space: &HashSet<String> = &DISCRIMINATOR_SEARCH_SPACE;
        let used_discriminators: HashSet<String> = db
            .fetch_discriminators_in_use(username)
            .await?
            .into_iter()
            .collect();

        let available_discriminators: Vec<&String> =
            search_space.difference(&used_discriminators).collect();

        if available_discriminators.is_empty() {
            return Err(create_error!(UsernameTaken));
        }

        if let Some((preferred, target_id)) = preferred {
            if available_discriminators.contains(&&preferred) {
                return Ok(preferred);
            } else {
                if db
                    .has_ratelimited(
                        &target_id,
                        crate::RatelimitEventType::DiscriminatorChange,
                        Duration::from_secs(60 * 60 * 24),
                        1,
                    )
                    .await?
                {
                    return Err(create_error!(DiscriminatorChangeRatelimited));
                }

                RatelimitEvent::create(
                    db,
                    target_id,
                    crate::RatelimitEventType::DiscriminatorChange,
                )
                .await?;
            }
        }

        let mut rng = rand::thread_rng();
        Ok(available_discriminators
            .choose(&mut rng)
            .expect("we can assert this has an element")
            .to_string())
    }

    /// Update a user's username
    pub async fn update_username(&mut self, db: &Database, username: String) -> Result<()> {
        let new_username = User::sanitise_username(&username).await?;
        User::validate_username(&new_username)?;

        if self.username.to_lowercase() == new_username.to_lowercase() {
            self.update(
                db,
                PartialUser {
                    username: Some(new_username),
                    ..Default::default()
                },
                vec![],
            )
            .await
        } else {
            self.update(
                db,
                PartialUser {
                    discriminator: Some(
                        User::find_discriminator(
                            db,
                            &new_username,
                            Some((self.discriminator.to_string(), self.id.clone())),
                        )
                        .await?,
                    ),
                    username: Some(new_username),
                    ..Default::default()
                },
                vec![],
            )
            .await
        }
    }

    /// Set a relationship to another user
    pub async fn set_relationship(
        &mut self,
        db: &Database,
        user_b: &User,
        status: RelationshipStatus,
        note: Option<String>,
    ) -> Result<()> {
        db.set_relationship(&self.id, &user_b.id, &status, note.as_deref())
            .await?;

        if let RelationshipStatus::None | RelationshipStatus::User = status {
            if let Some(relations) = &mut self.relations {
                relations.retain(|relation| relation.id != user_b.id);
            }
        } else {
            let relation = Relationship {
                id: user_b.id.to_string(),
                status,
                note,
            };

            if let Some(relations) = &mut self.relations {
                relations.retain(|relation| relation.id != user_b.id);
                relations.push(relation);
            } else {
                self.relations = Some(vec![relation]);
            }
        }

        Ok(())
    }

    /// Apply a certain relationship between two users
    ///
    /// The note, if any, lands on the target's side of the relationship.
    pub async fn apply_relationship(
        &mut self,
        db: &Database,
        target: &mut User,
        local: RelationshipStatus,
        remote: RelationshipStatus,
        note: Option<String>,
    ) -> Result<()> {
        target.set_relationship(db, self, remote, note).await?;
        self.set_relationship(db, target, local, None).await?;

        EventV1::UserRelationship {
            id: target.id.clone(),
            user: self.clone().into(db, Some(&*target)).await,
        }
        .private(target.id.clone())
        .await;

        EventV1::UserRelationship {
            id: self.id.clone(),
            user: target.clone().into(db, Some(&*self)).await,
        }
        .private(self.id.clone())
        .await;

        Ok(())
    }

    /// Add another user as a friend
    ///
    /// The note, if any, is attached to the target's incoming request and
    /// is discarded again once the request leaves the pending state.
    pub async fn add_friend(
        &mut self,
        db: &Database,
        amqp: &AMQP,
        target: &mut User,
        note: Option<String>,
    ) -> Result<()> {
        // A guest has no friends, as either side. Said before the existing
        // relationship is looked at, so it holds for accepting a request too
        if self.is_guest() || target.is_guest() {
            return Err(create_error!(GuestNotAllowed));
        }

        match self.relationship_with(&target.id) {
            RelationshipStatus::User => Err(create_error!(NoEffect)),
            RelationshipStatus::Friend => Err(create_error!(AlreadyFriends)),
            RelationshipStatus::Outgoing => Err(create_error!(AlreadySentRequest)),
            RelationshipStatus::Blocked => Err(create_error!(Blocked)),
            RelationshipStatus::BlockedOther => Err(create_error!(BlockedByOther)),
            RelationshipStatus::Incoming => {
                // Accept incoming friend request
                _ = amqp.friend_request_accepted(self, target).await;

                self.apply_relationship(
                    db,
                    target,
                    RelationshipStatus::Friend,
                    RelationshipStatus::Friend,
                    None,
                )
                .await
            }
            RelationshipStatus::None => {
                // Get this user's current count of outgoing friend requests
                let count = self
                    .relations
                    .as_ref()
                    .map(|relations| {
                        relations
                            .iter()
                            .filter(|r| matches!(r.status, RelationshipStatus::Outgoing))
                            .count()
                    })
                    .unwrap_or_default();

                // If we're over the limit, don't allow creating more requests
                if count >= self.limits().await.outgoing_friend_requests {
                    return Err(create_error!(TooManyPendingFriendRequests {
                        max: self.limits().await.outgoing_friend_requests
                    }));
                }

                _ = amqp.friend_request_received(target, self).await;

                // Send the friend request
                self.apply_relationship(
                    db,
                    target,
                    RelationshipStatus::Outgoing,
                    RelationshipStatus::Incoming,
                    note,
                )
                .await
            }
        }
    }

    /// Remove another user as a friend
    pub async fn remove_friend(&mut self, db: &Database, target: &mut User) -> Result<()> {
        match self.relationship_with(&target.id) {
            RelationshipStatus::Friend
            | RelationshipStatus::Outgoing
            | RelationshipStatus::Incoming => {
                self.apply_relationship(
                    db,
                    target,
                    RelationshipStatus::None,
                    RelationshipStatus::None,
                    None,
                )
                .await
            }
            _ => Err(create_error!(NoEffect)),
        }
    }

    /// Block another user
    pub async fn block_user(&mut self, db: &Database, target: &mut User) -> Result<()> {
        // A guest has no relationships: it blocks nobody and is blocked by
        // nobody
        if self.is_guest() || target.is_guest() {
            return Err(create_error!(GuestNotAllowed));
        }

        match self.relationship_with(&target.id) {
            RelationshipStatus::User | RelationshipStatus::Blocked => Err(create_error!(NoEffect)),
            RelationshipStatus::BlockedOther => {
                self.apply_relationship(
                    db,
                    target,
                    RelationshipStatus::Blocked,
                    RelationshipStatus::Blocked,
                    None,
                )
                .await?;

                crate::tv_cascade("a block", crate::tv_on_block(db, &self.id, &target.id))
                    .await
                    .ok();
                db.delete_respect_between(&self.id, &target.id).await
            }
            RelationshipStatus::None
            | RelationshipStatus::Friend
            | RelationshipStatus::Incoming
            | RelationshipStatus::Outgoing => {
                self.apply_relationship(
                    db,
                    target,
                    RelationshipStatus::Blocked,
                    RelationshipStatus::BlockedOther,
                    None,
                )
                .await?;

                crate::tv_cascade("a block", crate::tv_on_block(db, &self.id, &target.id))
                    .await
                    .ok();

                // A block is hostile: neither party's respect stays on the
                // other's wall. (A plain unfriend keeps entries — friendly
                // drift — and either party can still delete their side.)
                db.delete_respect_between(&self.id, &target.id).await
            }
        }
    }

    /// Unblock another user
    pub async fn unblock_user(&mut self, db: &Database, target: &mut User) -> Result<()> {
        match self.relationship_with(&target.id) {
            RelationshipStatus::Blocked => match target.relationship_with(&self.id) {
                RelationshipStatus::Blocked => {
                    self.apply_relationship(
                        db,
                        target,
                        RelationshipStatus::BlockedOther,
                        RelationshipStatus::Blocked,
                        None,
                    )
                    .await
                }
                RelationshipStatus::BlockedOther => {
                    self.apply_relationship(
                        db,
                        target,
                        RelationshipStatus::None,
                        RelationshipStatus::None,
                        None,
                    )
                    .await
                }
                _ => Err(create_error!(InternalError)),
            },
            _ => Err(create_error!(NoEffect)),
        }
    }

    /// Whether an update touches the inputs of the computed badges and perks,
    /// and of the name style, as `(perk_inputs, style_inputs)`
    ///
    /// Badges, perks and name style are computed, so any change to their
    /// inputs has to go out as the computed values, never the stored ones.
    /// Flags count because a deleted account earns none of them.
    fn perk_event_inputs(partial: &PartialUser, remove: &[FieldsUser]) -> (bool, bool) {
        let style_inputs = partial.name_style.is_some()
            || partial.referral_count.is_some()
            || partial.welcomed_at.is_some()
            || partial.supporter.is_some()
            || partial.flags.is_some()
            || remove.iter().any(|field| {
                matches!(
                    field,
                    FieldsUser::Supporter | FieldsUser::WelcomedAt | FieldsUser::ReferralCount
                )
            });
        let perk_inputs =
            style_inputs || partial.badges.is_some() || partial.custom_badge.is_some();

        (perk_inputs, style_inputs)
    }

    /// Update user data
    pub async fn update(
        &mut self,
        db: &Database,
        partial: PartialUser,
        remove: Vec<FieldsUser>,
    ) -> Result<()> {
        for field in &remove {
            self.remove_field(field);
        }

        self.apply_options(partial.clone());
        db.update_user(&self.id, &partial, remove.clone()).await?;

        let (perk_inputs, style_inputs) = Self::perk_event_inputs(&partial, &remove);

        let now = crate::now_ms();
        let privacy = partial.privacy.clone();
        let mut clear: Vec<v0::FieldsUser> = remove.into_iter().map(|v| v.into()).collect();
        let mut data: v0::PartialUser = partial.into();

        // The stored badge mirrors the membership, but what goes out is the
        // public one (as on every read): while it is hidden (supporter
        // badges opted out, or a deleted account) the event clears it
        // instead of carrying it
        if data.cipher.is_some() && self.public_cipher().is_none() {
            data.cipher = None;
            if !clear.contains(&v0::FieldsUser::Cipher) {
                clear.push(v0::FieldsUser::Cipher);
            }
        }

        if perk_inputs {
            data.badges = Some(self.badges_at(now).await);
            if style_inputs {
                Self::put_name_style(&mut data, &mut clear, self.filtered_name_style(now));
            }
        }

        // Perks are private to the owner, so they never ride the event that
        // fans out to everyone who can see this user. Privacy settings are
        // private the same way (the conversion above already leaves them
        // out; cleared again here so no later change to it can leak them)
        data.perks = None;
        data.privacy = None;

        // A change to the privacy settings alone has nothing for anyone
        // else, so it sends no public event at all (an empty one would still
        // tell every friend the moment the setting was flipped)
        let privacy_only =
            privacy.is_some() && clear.is_empty() && data == v0::PartialUser::default();

        if !privacy_only {
            EventV1::UserUpdate {
                id: self.id.clone(),
                data,
                clear,
                event_id: Some(Ulid::new().to_string()),
            }
            .p_user(self.id.clone(), db)
            .await;
        }

        if perk_inputs {
            self.publish_private_perks(self.perks(now)).await;
        }

        if let Some(privacy) = privacy {
            self.publish_private_privacy(privacy).await;
        }

        Ok(())
    }

    /// Emit the privacy settings to the owner's sessions only
    async fn publish_private_privacy(&self, privacy: UserPrivacy) {
        EventV1::UserUpdate {
            id: self.id.clone(),
            data: v0::PartialUser {
                privacy: Some(privacy.into()),
                ..Default::default()
            },
            clear: vec![],
            event_id: Some(Ulid::new().to_string()),
        }
        .private(self.id.clone())
        .await;
    }

    /// Emit the computed badges, name style and perks without writing
    /// anything, for when a trial or subscription lapses on its own
    pub async fn publish_perks_update(&self, db: &Database) {
        let now = crate::now_ms();
        self.publish_public_perks(db, self.badges_at(now).await, self.filtered_name_style(now))
            .await;
        self.publish_private_perks(self.perks(now)).await;
    }

    /// Like `publish_perks_update`, but each event only goes out if what it
    /// carries differs from the snapshot taken before the change
    pub async fn publish_perks_update_if_changed(
        &self,
        db: &Database,
        before_badges: u32,
        before_style: Option<v0::NameStyle>,
        before_perks: u32,
    ) {
        let now = crate::now_ms();
        let badges = self.badges_at(now).await;
        let name_style = self.filtered_name_style(now);
        if badges != before_badges || name_style != before_style {
            self.publish_public_perks(db, badges, name_style).await;
        }

        let perks = self.perks(now);
        if perks != before_perks {
            self.publish_private_perks(perks).await;
        }
    }

    /// Emit the public Cipher badge to everyone who can see this user if it
    /// differs from `before` (what they saw): the badge when it shows, a
    /// clear when it no longer does. For changes that move the public badge
    /// without touching the stored one (the supporter `show_badges` toggle).
    pub async fn publish_public_cipher_if_changed(
        &self,
        db: &Database,
        before: Option<v0::UserCipher>,
    ) {
        let cipher = self.public_cipher();
        if cipher == before {
            return;
        }

        let clear = if cipher.is_none() {
            vec![v0::FieldsUser::Cipher]
        } else {
            vec![]
        };

        EventV1::UserUpdate {
            id: self.id.clone(),
            data: v0::PartialUser {
                cipher,
                ..Default::default()
            },
            clear,
            event_id: Some(Ulid::new().to_string()),
        }
        .p_user(self.id.clone(), db)
        .await;
    }

    /// Emit the computed badges and filtered name style to everyone who
    /// can see this user
    async fn publish_public_perks(
        &self,
        db: &Database,
        badges: u32,
        name_style: Option<v0::NameStyle>,
    ) {
        let mut data = v0::PartialUser {
            badges: Some(badges),
            ..Default::default()
        };
        let mut clear = Vec::new();
        Self::put_name_style(&mut data, &mut clear, name_style);

        EventV1::UserUpdate {
            id: self.id.clone(),
            data,
            clear,
            event_id: Some(Ulid::new().to_string()),
        }
        .p_user(self.id.clone(), db)
        .await;
    }

    /// Emit the perks to the owner's sessions only
    async fn publish_private_perks(&self, perks: u32) {
        EventV1::UserUpdate {
            id: self.id.clone(),
            data: v0::PartialUser {
                perks: Some(perks),
                ..Default::default()
            },
            clear: vec![],
            event_id: Some(Ulid::new().to_string()),
        }
        .private(self.id.clone())
        .await;
    }

    /// Put the filtered name style on an outgoing user update, clearing it
    /// when nothing is left
    fn put_name_style(
        data: &mut v0::PartialUser,
        clear: &mut Vec<v0::FieldsUser>,
        name_style: Option<v0::NameStyle>,
    ) {
        if name_style.is_none() && !clear.contains(&v0::FieldsUser::NameStyle) {
            clear.push(v0::FieldsUser::NameStyle);
        }
        data.name_style = name_style;
    }

    /// Whether the account has been deleted
    fn is_deleted(&self) -> bool {
        self.flags.unwrap_or_default() & UserFlags::Deleted as i32 != 0
    }

    /// The public Cipher badge: None for a deleted account even if a stale
    /// stored copy outlived `mark_deleted`, and None while the user hides
    /// their supporter badges (`supporter.show_badges`, as for the donation
    /// badges in `compute_badges`). The stored `cipher` keeps mirroring the
    /// membership either way, so turning badges back on shows it again.
    pub fn public_cipher(&self) -> Option<v0::UserCipher> {
        if self.is_deleted() {
            return None;
        }

        if self
            .supporter
            .as_ref()
            .is_some_and(|supporter| !supporter.show_badges)
        {
            return None;
        }

        self.cipher.clone()
    }

    /// Bitfield of perks the user holds at `now_ms`
    ///
    /// The OR of the referral tiers, the donation tiers and the welcome
    /// trial's name color. A deleted account holds none.
    pub fn perks(&self, now_ms: i64) -> u32 {
        if self.is_deleted() {
            return 0;
        }

        let mut perks =
            crate::perks_for_referrals(self.referral_count.unwrap_or_default().max(0) as u32);

        if let Some(supporter) = &self.supporter {
            perks |= crate::perks_for_donations(
                supporter.lifetime_usd_cents,
                supporter.monthly_until.is_some_and(|until| until > now_ms),
            );
        }

        if let Some(welcomed_at) = self.welcomed_at {
            if welcomed_at.saturating_add(crate::WELCOME_TRIAL_DAYS * crate::DAY_MS) > now_ms {
                perks |= UserPerks::NameColour as u32;
            }
        }

        perks
    }

    /// The parts of the stored name style the user's perks allow at
    /// `now_ms`, or None if nothing is left
    ///
    /// The stored choice is kept, so it comes back if the perk returns.
    pub fn filtered_name_style(&self, now_ms: i64) -> Option<v0::NameStyle> {
        let style = self.name_style.as_ref()?;
        let perks = self.perks(now_ms);
        let allowed = |perk: UserPerks| perks & perk as u32 != 0;

        let filtered = v0::NameStyle {
            colour: style
                .colour
                .clone()
                .filter(|_| allowed(UserPerks::NameColour)),
            font: style.font.clone().filter(|_| allowed(UserPerks::NameFont)),
            effect: style
                .effect
                .clone()
                .filter(|_| allowed(UserPerks::NameEffect)),
        };

        if filtered.colour.is_none() && filtered.font.is_none() && filtered.effect.is_none() {
            None
        } else {
            Some(filtered)
        }
    }

    /// Remove a field from User object
    pub fn remove_field(&mut self, field: &FieldsUser) {
        match field {
            FieldsUser::Avatar => self.avatar = None,
            FieldsUser::StatusText => {
                if let Some(x) = self.status.as_mut() {
                    x.text = None;
                }
            }
            FieldsUser::StatusPresence => {
                if let Some(x) = self.status.as_mut() {
                    x.presence = None;
                }
            }
            FieldsUser::StatusActivity => {
                if let Some(x) = self.status.as_mut() {
                    x.activity = None;
                }
            }
            FieldsUser::ProfileContent => {
                if let Some(x) = self.profile.as_mut() {
                    x.content = None;
                }
            }
            FieldsUser::ProfileBackground => {
                if let Some(x) = self.profile.as_mut() {
                    x.background = None;
                }
            }
            FieldsUser::ProfileLinks => {
                if let Some(x) = self.profile.as_mut() {
                    x.links = Vec::new();
                }
            }
            FieldsUser::DisplayName => self.display_name = None,
            FieldsUser::Pronouns => self.pronouns = None,
            FieldsUser::Connections => self.connections = None,
            FieldsUser::NameStyle => self.name_style = None,
            FieldsUser::CustomBadge => self.custom_badge = None,
            FieldsUser::Suspension => self.suspended_until = None,
            FieldsUser::Supporter => self.supporter = None,
            FieldsUser::ReferralPending => self.referral_pending = None,
            FieldsUser::WelcomedAt => self.welcomed_at = None,
            FieldsUser::ReferralCount => self.referral_count = None,
            FieldsUser::DmGuard => self.dm_guard = None,
            FieldsUser::None => {}
            FieldsUser::Cipher => self.cipher = None,
        }
    }

    /// Suspend the user
    ///
    /// - If a duration is specified, the user will be automatically unsuspended after the given time.
    /// - If a reason is specified, an email will be sent.
    pub async fn suspend(
        &mut self,
        db: &Database,
        duration_days: Option<usize>,
        reason: Option<Vec<String>>,
    ) -> Result<()> {
        let mut account = db.fetch_account(&self.id).await?;

        // The suspension is persisted before any device is revoked: a failed
        // revocation below then fails the call with the user already
        // suspended, never plain-disabled without `suspended_until`
        self.update(
            db,
            PartialUser {
                flags: Some(UserFlags::SuspendedUntil as i32),
                suspended_until: duration_days.and_then(|dur| {
                    Timestamp::now_utc().checked_add(iso8601_timestamp::Duration::days(dur as i64))
                }),
                ..Default::default()
            },
            vec![],
        )
        .await?;

        account.disable(db).await?;

        account.delete_all_sessions(db, None).await?;

        // An account with no email gets no mail: the suspension above is
        // already applied and stands
        if let (Some(reason), Some(email)) = (reason, suspension_mail_address(&account)) {
            let config = config().await;

            if !config.api.smtp.host.is_empty() {
                let templates = email_templates().await;

                send_email(
                    &config.api.smtp,
                    email.clone(),
                    &templates.suspension,
                    json!({
                        "email": email,
                        "list": reason.join(", "),
                        "duration": duration_days,
                        "duration_display": if duration_days.is_some() {
                            "block"
                        } else {
                            "none"
                        }
                    }),
                )
                .map_err(|_| create_error!(InternalError))?;
            }
        }

        Ok(())
    }

    /// Unsuspend the user
    ///
    /// `InvalidOperation`, with nothing changed, if the account is gone or
    /// its deletion is confirmed or finished: such an account stays disabled.
    pub async fn unsuspend(&mut self, db: &Database) -> Result<()> {
        // Re-enable the account so the user can log in again. Only
        // `disabled` is written, and before the user is touched: a refusal
        // leaves the suspension exactly as it was
        let enabled = db.set_account_disabled(&self.id, false).await?;
        if !enabled {
            return Err(create_error!(InvalidOperation));
        }

        self.update(
            db,
            PartialUser {
                flags: Some(0),
                suspended_until: None,
                ..Default::default()
            },
            vec![FieldsUser::Suspension],
        )
        .await
    }

    /// Permanently ban the user
    ///
    /// - If a reason is specified, an email will be sent.
    pub async fn ban(&mut self, _db: &Database, _reason: Option<String>) -> Result<()> {
        // Send ban email (if reason provided)
        unimplemented!()
    }

    /// Mark as deleted
    pub async fn mark_deleted(&mut self, db: &Database) -> Result<()> {
        self.update(
            db,
            PartialUser {
                username: Some(format!("Deleted User {}", self.id)),
                discriminator: Some("0000".to_string()),
                flags: Some(2),
                relations: Some(Vec::new()),
                // A deleted account is never encrypted-only
                e2ee_only: Some(false),
                ..Default::default()
            },
            vec![
                FieldsUser::Avatar,
                FieldsUser::StatusText,
                FieldsUser::StatusPresence,
                FieldsUser::ProfileContent,
                FieldsUser::ProfileBackground,
                // Links, display name and pronouns are PII the same way the
                // bio is — a deleted account must not keep advertising its
                // Steam handle or name.
                FieldsUser::ProfileLinks,
                FieldsUser::DisplayName,
                FieldsUser::Pronouns,
                FieldsUser::Connections,
                FieldsUser::Suspension,
                FieldsUser::NameStyle,
                FieldsUser::CustomBadge,
                FieldsUser::Supporter,
                FieldsUser::ReferralPending,
                FieldsUser::WelcomedAt,
                FieldsUser::ReferralCount,
                // A deleted account never keeps a public Cipher badge
                FieldsUser::Cipher,
            ],
        )
        .await
    }

    /// Gets the user's badges along with calculating any dynamic badges
    pub async fn get_badges(&self) -> u32 {
        self.badges_at(crate::now_ms()).await
    }

    /// The user's badges at `now_ms`
    async fn badges_at(&self, now_ms: i64) -> u32 {
        let config = config().await;
        self.compute_badges(config.api.users.early_adopter_cutoff, now_ms)
    }

    /// Stored badges with every dynamic bit stripped, then the dynamic
    /// badges recomputed from scratch, so a stale stored copy of one can
    /// never outlive what it was earned by
    ///
    /// A deleted account earns no dynamic badges.
    fn compute_badges(&self, early_adopter_cutoff: Option<u64>, now_ms: i64) -> u32 {
        let mut badges = (self.badges.unwrap_or_default() as u32) & !USER_BADGES_DYNAMIC_MASK;

        if self.is_deleted() {
            return badges;
        }

        if let Some(cutoff) = early_adopter_cutoff {
            // A former guest counts from its upgrade, not from its guest id
            if self
                .counted_from_ms()
                .and_then(|ms| u64::try_from(ms).ok())
                .is_some_and(|ms| ms < cutoff)
            {
                badges |= UserBadges::EarlyAdopter as u32;
            }
        }

        badges |=
            crate::badges_for_referrals(self.referral_count.unwrap_or_default().max(0) as u32);

        if self.welcomed_at.is_some() {
            badges |= UserBadges::Welcomed as u32;
        }

        if let Some(supporter) = &self.supporter {
            if supporter.show_badges {
                badges |= crate::badges_for_donations(
                    supporter.lifetime_usd_cents,
                    supporter.monthly_until.is_some_and(|until| until > now_ms),
                );
            }
        }

        badges
    }

    /// Removes all relationships which include the user
    pub async fn clear_relationships(&self, db: &Database) -> Result<()> {
        let user_ids = self
            .relations
            .iter()
            .flatten()
            .map(|relation| relation.id.clone())
            .collect();

        db.clear_user_relationships(&self.id, user_ids).await
    }

    /// Removes user from all joined groups
    pub async fn remove_from_all_groups(&self, db: &Database) -> Result<()> {
        let mut generator = db.find_group_message_channels(&self.id).await?;

        while let Some(groups) = generator.next_n(100).await? {
            let ids = groups
                .into_iter()
                .map(|channel| channel.id().to_string())
                .collect();

            db.remove_user_from_groups(ids, &self.id).await?;
        }

        Ok(())
    }

    /// Refused, with nothing deleted, while an owned server cannot be deleted
    /// (`prot_check_server_delete`). Deletes the user along with:
    /// - deletes owned bots, servers and messages
    /// - removes user from all groups
    /// - releases the user's seat in every protected channel (and queues
    ///   their removal from each open Text group) BEFORE clearing their
    ///   server memberships; a failed release aborts the deletion with the
    ///   memberships intact. A second release after the memberships are
    ///   cleared catches a seat granted in between; its failure aborts the
    ///   deletion too. Each release that succeeded announces its channels
    ///   (`ProtectedChannelChanged`, 7.5)
    /// - clears relationships
    pub async fn delete(&mut self, db: &Database) -> Result<()> {
        // Asked for every server first: one that cannot be deleted yet stops
        // the deletion before anything is gone
        for server in db.fetch_owned_servers(&self.id).await? {
            crate::prot_check_server_delete(db, &server.id).await?;
        }

        for bot in db.fetch_bots_by_user(&self.id).await? {
            bot.delete(db).await?;
        }

        for server in db.fetch_owned_servers(&self.id).await? {
            server.delete(db).await?;
        }

        self.remove_from_all_groups(db).await?;

        // Protected channels (design 6.3): `clear_memberships` bypasses
        // `Member::remove`, so release here, across every server (`None`),
        // and before the memberships go, so a failure never leaves a
        // non-member holding a seat. Servers this account owns, and their
        // protected channels, were deleted above. The released seat rows
        // are kept. Each release announces what it released at once (7.5),
        // as a later step may still fail and a retry would announce nothing.
        let released = db
            .release_channel_seats_for_user(&self.id, None, Timestamp::now_utc())
            .await?;
        crate::Member::publish_seat_release(&released).await;
        db.clear_memberships(&self.id).await?;
        // Second release, as `Member::remove` runs one (decision 11 (W2),
        // audit C6): a seat PUT that landed between the first release and
        // `clear_memberships` could have seated the user again. It fails
        // closed: the deletion stops with the memberships gone, the account
        // is not marked deleted, and the retry (crond's next run) releases
        // first again. Unlike `Member::remove`'s, its error is not kept:
        // `clear_memberships` sends no leave event that has to go out first.
        let released = db
            .release_channel_seats_for_user(&self.id, None, Timestamp::now_utc())
            .await?;
        crate::Member::publish_seat_release(&released).await;
        db.delete_server_seat_requests(&self.id, None).await?;
        // Calendar cascade (slice F): `clear_memberships` bypasses `Member::remove`,
        // so the per-server RSVP cascade never runs — drop every RSVP row the account
        // holds, or attendee lists would keep a ghost user id forever.
        db.delete_rsvps_for_user(&self.id).await?;

        // Boost cascade: `clear_memberships` bypasses `Member::remove` too,
        // so delete every slot this account owns here and recount the
        // servers that held allocations — otherwise phantom boosts from a
        // nonexistent user keep propping up perk tiers forever.
        for server_id in db.delete_server_boosts_by_user(&self.id).await? {
            crate::ServerBoost::recount_for_server(db, &server_id)
                .await
                .ok();
        }

        // Referral and donation cascade: the account's code goes, a referral
        // it is still pending on as the invitee goes (settled ones stay, the
        // referrer earned them), donations are unlinked with their payer
        // HMACs wiped, and unused claim codes and the badge image go.
        db.delete_referral_codes_by_user(&self.id).await?;
        if let Some(referral) = db.fetch_referral(&self.id).await? {
            if referral.status == crate::ReferralStatus::Pending {
                db.delete_referral(&self.id).await?;
            }
        }
        db.unlink_donations_by_user(&self.id).await?;
        db.delete_claim_codes_by_user(&self.id).await?;
        if let Some(badge) = &self.custom_badge {
            // Best-effort: a vanished file row must not block the deletion
            db.mark_attachment_as_deleted(&badge.image.id).await.ok();
        }

        self.clear_relationships(db).await?;

        // Respect cascade: drop every wall entry the account appears in, on
        // either side — rows on a deleted target's wall would be
        // undeletable, and rows authored by the account would ghost-attribute
        // "Deleted User" forever.
        db.delete_respect_involving(&self.id).await?;

        db.delete_messages_by_user(&self.id).await?;

        // E2EE cascade: remove all device identities, prekeys and queued
        // envelopes, notifying peers of each removed device
        for device_id in db.delete_all_e2ee_devices(&self.id).await? {
            crate::E2EEIdentity::broadcast_device_change(
                db,
                &self.id,
                crate::events::client::EventV1::E2EEDeviceDelete {
                    user_id: self.id.to_string(),
                    device_id,
                },
            )
            .await;
        }

        // Key backups are NOT removed by device revocation (a lost device
        // must keep its recovery path), so the account-deletion cascade is
        // where they die — the ONLY implicit deletion of a backup (design §5).
        db.delete_all_e2ee_backups(&self.id).await?;

        // Removal tombstones (multi-device D8) outlive device revocation by
        // design; they die with the account.
        db.delete_all_e2ee_removed_devices(&self.id).await?;

        // The account's device ledger document dies with it. Most accounts
        // have none, which is not an error.
        db.delete_e2ee_device_ledger(&self.id).await?;

        // Encrypted marks on the account's direct messages die with it.
        db.delete_e2ee_dm_marks_for_user(&self.id).await?;

        // Passkeys die with the account: a deleted account keeps no
        // credential, and a discoverable login must not resolve to it.
        db.delete_passkeys_for_user(&self.id).await?;

        // The encrypted DM fan-out signal's own Redis keys (who this account
        // wrote to, who wrote to it) die with the account. Best-effort: they
        // expire on their own anyway.
        crate::util::antispam::forget_e2ee_fanout(&config().await.features.antispam, &self.id)
            .await;

        // Streaming connections hold YouTube refresh tokens — revoke
        // (best-effort) and delete here or they outlive the account and the
        // live poller keeps touching a deleted user.
        crate::StreamConnection::delete_all_for_user(db, &self.id, true).await?;

        // Sloga TV: servers unlinked, shares ended, devices signed out. An
        // error ends the deletion here, so that the next run does the rest.
        crate::tv_cascade("a deletion", crate::tv_on_user_deleted(db, &self.id)).await?;

        self.mark_deleted(db).await?;

        Ok(())
    }
}

/// Decide whether a session token may pass, from the guest marks
///
/// The same table as the `GuestOrUser` request guard, without the HTTP
/// status. `session_guest` is the mark on the session and `user_guest` the
/// mark on the user row. In order:
/// 1. neither mark: an ordinary user, nothing here applies;
/// 2. guest access switched off: `GuestsDisabled`, even for a well-formed
///    guest;
/// 3. only one of the two marks: `GuestNotAllowed`, because a guest is only
///    ever created with both;
/// 4. the guest has run out of time: `InvalidSession`, so the client signs
///    out.
pub fn guest_token_verdict(
    session_guest: bool,
    user_guest: bool,
    guest_expired: bool,
    guests_enabled: bool,
) -> Result<()> {
    if !session_guest && !user_guest {
        return Ok(());
    }

    if !guests_enabled {
        return Err(create_error!(GuestsDisabled));
    }

    if !(session_guest && user_guest) {
        return Err(create_error!(GuestNotAllowed));
    }

    if guest_expired {
        return Err(create_error!(InvalidSession));
    }

    Ok(())
}

/// Where the suspension notice goes: the account's own address, or `None`
/// for an account that has no email (never its stand-in address)
fn suspension_mail_address(account: &crate::Account) -> Option<String> {
    account.real_email().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use revolt_models::v0::{self, UserBadges, UserFlags, UserPerks, USER_BADGES_DYNAMIC_MASK};

    use crate::{FieldsUser, PartialUser, Supporter, User};

    /// Fails if: the suspension notice is addressed to the stand-in address
    /// of an account with no email, or an ordinary account stops getting it
    /// at its own address.
    #[test]
    fn suspension_mail_goes_only_to_a_real_address() {
        let absent = crate::Account::new_passkey_signup(None).expect("an account");
        assert!(
            absent.email.ends_with("@noemail.invalid"),
            "the control: the account holds a stand-in address"
        );
        assert_eq!(super::suspension_mail_address(&absent), None);

        let ordinary =
            crate::Account::new_passkey_signup(Some("Some.One@example.test".to_string()))
                .expect("an account");
        assert_eq!(
            super::suspension_mail_address(&ordinary).as_deref(),
            Some("Some.One@example.test")
        );
    }

    /// Fails if: suspending an account with no email, with a reason given,
    /// returns an error or leaves the suspension unapplied. With SMTP
    /// configured and unreachable, mailing the stand-in address answers
    /// `InternalError` here.
    #[tokio::test]
    async fn suspend_with_a_reason_succeeds_for_an_account_with_no_email() {
        database_test!(|db| async move {
            let mut user = User {
                id: "01JA0000000000000000000NE1".to_string(),
                username: "NoEmail".to_string(),
                discriminator: "1005".to_string(),
                ..Default::default()
            };
            db.insert_user(&user).await.unwrap();

            let mut account = crate::Account::new_passkey_signup(None).expect("an account");
            account.id = user.id.clone();
            db.save_account(&account).await.unwrap();
            assert_eq!(
                db.fetch_account(&user.id).await.unwrap().real_email(),
                None,
                "the control: the stored account has no email"
            );

            user.suspend(&db, Some(7), Some(vec!["spam".to_string()]))
                .await
                .expect("the suspension goes ahead without a mail");

            let stored = db.fetch_user(&user.id).await.unwrap();
            assert_eq!(stored.flags, Some(UserFlags::SuspendedUntil as i32));
            assert!(stored.suspended_until.is_some());
            assert!(db.fetch_account(&user.id).await.unwrap().disabled);
        });
    }

    /// `User::unsuspend`: the account is re-enabled by a write of `disabled`
    /// alone, and a refused write leaves the suspension as it was
    mod unsuspend {
        use iso8601_timestamp::{Duration, Timestamp};
        use revolt_models::v0::UserFlags;
        use revolt_result::ErrorType;

        use crate::{Account, Database, DeletionInfo, EmailVerification, User};

        const HASH_AT_SUSPENSION: &str = "hash-at-suspension";

        fn in_a_week() -> Timestamp {
            Timestamp::now_utc()
                .checked_add(Duration::days(7))
                .expect("a timestamp")
        }

        fn suspended_user(id: &str) -> User {
            User {
                id: id.to_string(),
                username: format!("Suspended{}", &id[id.len() - 3..]),
                discriminator: "1006".to_string(),
                flags: Some(UserFlags::SuspendedUntil as i32),
                suspended_until: Some(in_a_week()),
                ..Default::default()
            }
        }

        fn disabled_account(id: &str) -> Account {
            Account {
                id: id.to_string(),
                email: format!("{id}@example.test"),
                email_normalised: format!("{id}@example.test"),
                password: HASH_AT_SUSPENSION.to_string(),
                disabled: true,
                verification: EmailVerification::Verified,
                password_reset: None,
                deletion: None,
                lockout: None,
                mfa: Default::default(),
                google_id: None,
                apple_id: None,
                password_absent: false,
                email_absent: false,
            }
        }

        /// Store a suspended user and its disabled account in the given
        /// deletion state, and return the user as it is stored
        async fn plant(db: &Database, id: &str, deletion: Option<DeletionInfo>) -> User {
            db.insert_user(&suspended_user(id)).await.unwrap();
            db.save_account(&disabled_account(id)).await.unwrap();
            // A save never writes the deletion state
            if let Some(deletion) = deletion {
                db.set_account_deletion(id, Some(deletion)).await.unwrap();
            }

            db.fetch_user(id).await.unwrap()
        }

        /// Fails if: unsuspending re-enables an account whose deletion is
        /// confirmed or finished, answers anything but `InvalidOperation`
        /// for it, or clears the suspension on the stored user or on the
        /// caller's copy before the account write is known to have applied.
        #[tokio::test]
        async fn unsuspend_is_refused_once_deletion_is_confirmed_or_finished() {
            database_test!(|db| async move {
                for (id, deletion) in [
                    (
                        "01JA0000000000000000000US1",
                        DeletionInfo::Scheduled { after: in_a_week() },
                    ),
                    ("01JA0000000000000000000US2", DeletionInfo::Deleted),
                ] {
                    let mut user = plant(&db, id, Some(deletion)).await;
                    let user_before = user.clone();
                    let account_before = db.fetch_account(id).await.unwrap();
                    assert!(account_before.disabled, "{id}: the control: disabled");
                    assert!(
                        matches!(
                            account_before.deletion,
                            Some(DeletionInfo::Scheduled { .. } | DeletionInfo::Deleted)
                        ),
                        "{id}: the control: the deletion is stored"
                    );
                    assert_eq!(
                        user_before.flags,
                        Some(UserFlags::SuspendedUntil as i32),
                        "{id}: the control: suspended"
                    );
                    assert!(
                        user_before.suspended_until.is_some(),
                        "{id}: the control: with an end date"
                    );

                    let error = user
                        .unsuspend(&db)
                        .await
                        .expect_err("the account must stay disabled");
                    assert!(
                        matches!(error.error_type, ErrorType::InvalidOperation),
                        "{id}: {:?}",
                        error.error_type
                    );

                    assert_eq!(
                        db.fetch_account(id).await.unwrap(),
                        account_before,
                        "{id}: the account changed"
                    );
                    assert_eq!(user, user_before, "{id}: the caller's copy of the user changed");
                    assert_eq!(
                        db.fetch_user(id).await.unwrap(),
                        user_before,
                        "{id}: the stored user changed"
                    );
                }
            });
        }

        /// Fails if: a user with no account row is unsuspended (there is no
        /// account to re-enable), the refusal changes the user, or the
        /// write makes an account row.
        #[tokio::test]
        async fn unsuspend_without_an_account_is_refused_and_changes_nothing() {
            database_test!(|db| async move {
                let id = "01JA0000000000000000000US3";
                db.insert_user(&suspended_user(id)).await.unwrap();
                let mut user = db.fetch_user(id).await.unwrap();
                let user_before = user.clone();

                let error = user
                    .unsuspend(&db)
                    .await
                    .expect_err("there is no account to enable");
                assert!(
                    matches!(error.error_type, ErrorType::InvalidOperation),
                    "{:?}",
                    error.error_type
                );

                assert_eq!(user, user_before, "the caller's copy of the user changed");
                assert_eq!(
                    db.fetch_user(id).await.unwrap(),
                    user_before,
                    "the stored user changed"
                );
                assert!(db.fetch_account(id).await.is_err(), "an account row was made");
            });
        }

        /// Fails if: unsuspending an ordinary suspended user, or one with a
        /// deletion request it has not confirmed, no longer re-enables the
        /// account, writes anything else on it, or leaves the flag or the
        /// end date on the user.
        #[tokio::test]
        async fn unsuspend_enables_the_account_and_clears_the_suspension() {
            database_test!(|db| async move {
                for (id, deletion) in [
                    ("01JA0000000000000000000US4", None),
                    (
                        "01JA0000000000000000000US5",
                        Some(DeletionInfo::WaitingForVerification {
                            token: "unconfirmed".to_string(),
                            expiry: in_a_week(),
                        }),
                    ),
                ] {
                    let requested = deletion.is_some();
                    let mut user = plant(&db, id, deletion).await;
                    let account_before = db.fetch_account(id).await.unwrap();
                    assert!(account_before.disabled, "{id}: the control: disabled");
                    assert_eq!(
                        account_before.deletion.is_some(),
                        requested,
                        "{id}: the control: the deletion request is stored"
                    );

                    user.unsuspend(&db)
                        .await
                        .unwrap_or_else(|error| panic!("{id}: {:?}", error.error_type));

                    assert_eq!(
                        db.fetch_account(id).await.unwrap(),
                        Account {
                            disabled: false,
                            ..account_before
                        },
                        "{id}: only `disabled` may change on the account"
                    );
                    assert_eq!(user.flags, Some(0), "{id}");
                    assert_eq!(user.suspended_until, None, "{id}");
                    let stored = db.fetch_user(id).await.unwrap();
                    assert_eq!(stored.flags, Some(0), "{id}");
                    assert_eq!(stored.suspended_until, None, "{id}");
                }
            });
        }

        /// A password changed while the user was suspended is still the
        /// stored one afterwards. This holds by construction: `unsuspend`
        /// holds no copy of the account that it could write back. The test
        /// keeps it that way.
        #[tokio::test]
        async fn unsuspend_keeps_a_password_changed_during_the_suspension() {
            database_test!(|db| async move {
                let id = "01JA0000000000000000000US6";
                let mut user = plant(&db, id, None).await;

                assert!(
                    db.replace_account_password(id, HASH_AT_SUSPENSION, "hash-newer")
                        .await
                        .unwrap(),
                    "the control: the password was changed"
                );

                user.unsuspend(&db).await.expect("the suspension is lifted");

                let account = db.fetch_account(id).await.unwrap();
                assert_eq!(account.password, "hash-newer");
                assert!(!account.disabled);
            });
        }
    }

    #[test]
    fn username_validation_blocked_names() {
        // Mixed case on purpose: matching is done on the lowercased name.
        for blocked in [
            "Admin",
            "Administrator",
            "Moderator",
            "Sloga",
            "SlogaAdmin",
            "adminsloga",
            "slogaadministrator",
            "AdministratorSloga",
            "slogamod",
            "SlogaLLC",
            "Revolt",
            "Stoat",
            "Acutest",
        ] {
            assert!(
                User::validate_username(blocked).is_err(),
                "expected {blocked:?} to be reserved"
            );
        }

        // Names that merely contain a reserved word are still allowed; the
        // match is exact, and over-blocking would catch innocent usernames.
        for allowed in ["Allowed", "Slogan", "SlogaFan", "modest"] {
            assert!(
                User::validate_username(allowed).is_ok(),
                "expected {allowed:?} to be allowed"
            );
        }
    }

    #[test]
    fn username_validation_blocked_patterns() {
        let username_grave = "```_test";
        let username_discord = "discord.gg_test";
        let username_rvlt = "rvlt.gg_test";
        let username_guilded = "guilded.gg_test";
        let username_stt = "stt.gg_test";
        let username_revolt = "revolt.chat_test";
        let username_stoat = "stoat.chat_test";
        let username_http = "http://_test";
        let username_https = "https://_test";

        assert!(User::validate_username(username_grave).is_err());
        assert!(User::validate_username(username_discord).is_err());
        assert!(User::validate_username(username_rvlt).is_err());
        assert!(User::validate_username(username_guilded).is_err());
        assert!(User::validate_username(username_stt).is_err());
        assert!(User::validate_username(username_revolt).is_err());
        assert!(User::validate_username(username_stoat).is_err());
        assert!(User::validate_username(username_http).is_err());
        assert!(User::validate_username(username_https).is_err());
    }

    #[tokio::test]
    async fn username_sanitisation_clean() {
        let username_clean = "Test";

        let username_clean_sanitised = User::sanitise_username(username_clean).await;

        assert!(username_clean_sanitised.is_ok());
        assert_eq!(username_clean, username_clean_sanitised.unwrap());
    }

    #[tokio::test]
    async fn username_sanitisation_homoglyphs() {
        let username_homoglyphs = "𝔽𝕌Ňℕｙ";

        let username_homoglyphs_sanitised =
            User::sanitise_username(username_homoglyphs).await.unwrap();

        assert_ne!(username_homoglyphs, username_homoglyphs_sanitised);
        assert_eq!("funny", username_homoglyphs_sanitised);
    }

    #[test]
    fn username_validation_slurs() {
        // The filter itself is covered in `util::name_filter`; this pins the
        // fact that usernames actually go through it.
        assert!(User::validate_username("N1gg3r").is_err());
        assert!(User::validate_username("Spicy").is_ok());
    }

    #[tokio::test]
    async fn username_sanitisation_padding() {
        let username_padding = "a";

        let username = User::sanitise_username(username_padding).await.unwrap();

        assert_eq!("a_", username);
    }

    const NOW: i64 = 1_800_000_000_000;

    fn supporter(
        lifetime_usd_cents: i64,
        monthly_until: Option<i64>,
        show_badges: bool,
    ) -> Supporter {
        Supporter {
            lifetime_usd_cents,
            monthly_until,
            payer_hmacs: vec![],
            show_badges,
        }
    }

    fn full_style() -> v0::NameStyle {
        v0::NameStyle {
            colour: Some("#ff0000".to_string()),
            font: Some(v0::NameFont::Mono),
            effect: Some(v0::NameEffect::Glow),
        }
    }

    #[test]
    fn perks_none_by_default() {
        assert_eq!(User::default().perks(NOW), 0);

        // A corrupt negative count must not wrap into a huge tier
        let user = User {
            referral_count: Some(-5),
            ..Default::default()
        };
        assert_eq!(user.perks(NOW), 0);
    }

    #[test]
    fn perks_from_referrals() {
        let user = User {
            referral_count: Some(crate::TIER_NAME_COLOUR as i32),
            ..Default::default()
        };
        assert_eq!(user.perks(NOW), UserPerks::NameColour as u32);

        let user = User {
            referral_count: Some(crate::TIER_NAME_COLOUR as i32 - 1),
            ..Default::default()
        };
        assert_eq!(user.perks(NOW) & UserPerks::NameColour as u32, 0);
    }

    #[test]
    fn perks_welcome_trial_expires() {
        let trial = crate::WELCOME_TRIAL_DAYS * crate::DAY_MS;

        let fresh = User {
            welcomed_at: Some(NOW - trial + 1),
            ..Default::default()
        };
        assert_eq!(fresh.perks(NOW), UserPerks::NameColour as u32);

        let lapsed = User {
            welcomed_at: Some(NOW - trial),
            ..Default::default()
        };
        assert_eq!(lapsed.perks(NOW), 0);
    }

    #[test]
    fn perks_from_monthly_support_lapse() {
        let active = User {
            supporter: Some(supporter(0, Some(NOW + 1), true)),
            ..Default::default()
        };
        assert_ne!(active.perks(NOW) & UserPerks::NameColour as u32, 0);

        let lapsed = User {
            supporter: Some(supporter(0, Some(NOW), true)),
            ..Default::default()
        };
        assert_eq!(lapsed.perks(NOW), 0);

        // Hiding badges never takes perks away
        let hidden = User {
            supporter: Some(supporter(0, Some(NOW + 1), false)),
            ..Default::default()
        };
        assert_eq!(hidden.perks(NOW), active.perks(NOW));
    }

    #[test]
    fn name_style_filtered_by_perks() {
        let no_perks = User {
            name_style: Some(full_style()),
            ..Default::default()
        };
        assert_eq!(no_perks.filtered_name_style(NOW), None);

        let colour_only = User {
            name_style: Some(full_style()),
            referral_count: Some(crate::TIER_NAME_COLOUR as i32),
            ..Default::default()
        };
        assert_eq!(
            colour_only.filtered_name_style(NOW),
            Some(v0::NameStyle {
                colour: Some("#ff0000".to_string()),
                font: None,
                effect: None,
            })
        );

        let everything = User {
            name_style: Some(full_style()),
            referral_count: Some(crate::TIER_NAME_EFFECT as i32),
            ..Default::default()
        };
        assert_eq!(everything.filtered_name_style(NOW), Some(full_style()));

        // A font alone, without the font perk, leaves nothing
        let font_only = User {
            name_style: Some(v0::NameStyle {
                colour: None,
                font: Some(v0::NameFont::Serif),
                effect: None,
            }),
            referral_count: Some(crate::TIER_NAME_COLOUR as i32),
            ..Default::default()
        };
        assert_eq!(font_only.filtered_name_style(NOW), None);

        let unset = User {
            referral_count: Some(crate::TIER_NAME_EFFECT as i32),
            ..Default::default()
        };
        assert_eq!(unset.filtered_name_style(NOW), None);
    }

    #[test]
    fn badges_strip_stored_dynamic_bits() {
        let dynamic = UserBadges::Supporter as u32
            | UserBadges::ActiveSupporter as u32
            | UserBadges::EarlyAdopter as u32
            | UserBadges::Welcomed as u32
            | UserBadges::Recruiter as u32
            | UserBadges::RecruiterElite as u32
            | UserBadges::Patron as u32;
        assert_eq!(dynamic, USER_BADGES_DYNAMIC_MASK);

        let user = User {
            id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_string(),
            badges: Some((dynamic | UserBadges::Developer as u32) as i32),
            ..Default::default()
        };
        assert_eq!(user.compute_badges(None, NOW), UserBadges::Developer as u32);
    }

    #[test]
    fn badges_early_adopter_is_ored_not_added() {
        // 01ARZ3NDEKTSV4RRFFQ69G5FAV was minted at 1469922850259 ms
        let user = User {
            id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_string(),
            badges: Some(UserBadges::EarlyAdopter as i32),
            ..Default::default()
        };
        assert_eq!(
            user.compute_badges(Some(1_500_000_000_000), NOW),
            UserBadges::EarlyAdopter as u32
        );
        assert_eq!(user.compute_badges(Some(1_400_000_000_000), NOW), 0);
    }

    #[test]
    fn badges_malformed_id_fails_closed() {
        // `I`, `L`, `O` and `U` are not Crockford base32, so this id does not
        // decode; it must fall through to the stored badges, never panic
        let user = User {
            id: "01USER0000000000000000BIT1".to_string(),
            badges: Some(UserBadges::Developer as i32),
            ..Default::default()
        };
        assert!(ulid::Ulid::from_string(&user.id).is_err());
        assert_eq!(
            user.compute_badges(Some(u64::MAX), NOW),
            UserBadges::Developer as u32
        );
    }

    #[test]
    fn badges_computed_from_referrals_and_support() {
        let user = User {
            id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_string(),
            referral_count: Some(crate::TIER_BADGE as i32),
            welcomed_at: Some(0),
            supporter: Some(supporter(crate::DONATION_PATRON_CENTS, Some(NOW + 1), true)),
            ..Default::default()
        };
        let badges = user.compute_badges(None, NOW);
        for bit in [
            UserBadges::Recruiter,
            UserBadges::Welcomed,
            UserBadges::Supporter,
            UserBadges::Patron,
            UserBadges::ActiveSupporter,
        ] {
            assert_ne!(badges & bit as u32, 0);
        }

        // Opting out hides every donation badge but keeps the rest
        let hidden = User {
            supporter: Some(supporter(
                crate::DONATION_PATRON_CENTS,
                Some(NOW + 1),
                false,
            )),
            ..user
        };
        assert_eq!(
            hidden.compute_badges(None, NOW),
            UserBadges::Recruiter as u32 | UserBadges::Welcomed as u32
        );
    }

    #[test]
    fn deleted_user_has_no_perks_or_computed_badges() {
        let user = User {
            id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_string(),
            badges: Some((USER_BADGES_DYNAMIC_MASK | UserBadges::Developer as u32) as i32),
            flags: Some(UserFlags::Deleted as i32),
            name_style: Some(full_style()),
            referral_count: Some(crate::TIER_CUSTOM_BADGE as i32),
            welcomed_at: Some(NOW),
            supporter: Some(supporter(crate::DONATION_PATRON_CENTS, Some(NOW + 1), true)),
            ..Default::default()
        };

        assert_eq!(user.perks(NOW), 0);
        assert_eq!(user.filtered_name_style(NOW), None);
        // Stored non-dynamic badges still pass through the mask
        assert_eq!(
            user.compute_badges(Some(1_500_000_000_000), NOW),
            UserBadges::Developer as u32
        );

        // Other flags leave everything alone
        let suspended = User {
            flags: Some(UserFlags::SuspendedUntil as i32),
            ..user
        };
        assert_ne!(suspended.perks(NOW), 0);
        assert_ne!(
            suspended.compute_badges(None, NOW) & UserBadges::Recruiter as u32,
            0
        );
    }

    #[test]
    fn cipher_hidden_for_deleted_user_and_cleared_on_remove() {
        let badge = v0::UserCipher {
            number: 42,
            tier: v0::CipherTier::T299,
        };

        let mut user = User {
            cipher: Some(badge.clone()),
            ..Default::default()
        };
        assert_eq!(user.public_cipher(), Some(badge.clone()));

        // A stale stored copy never shows on a deleted account
        let deleted = User {
            flags: Some(UserFlags::Deleted as i32),
            ..user.clone()
        };
        assert_eq!(deleted.public_cipher(), None);

        // Other flags leave it alone
        let suspended = User {
            flags: Some(UserFlags::SuspendedUntil as i32),
            ..user.clone()
        };
        assert_eq!(suspended.public_cipher(), Some(badge));

        user.remove_field(&FieldsUser::Cipher);
        assert_eq!(user.cipher, None);
        assert_eq!(user.public_cipher(), None);
    }

    #[test]
    fn cipher_follows_the_show_badges_preference() {
        let badge = v0::UserCipher {
            number: 7,
            tier: v0::CipherTier::T99,
        };
        let supporter = |show_badges| Supporter {
            lifetime_usd_cents: 0,
            monthly_until: None,
            payer_hmacs: vec![],
            show_badges,
        };

        // Never a supporter: shown
        let user = User {
            cipher: Some(badge.clone()),
            ..Default::default()
        };
        assert_eq!(user.public_cipher(), Some(badge.clone()));

        // Opted out: hidden from the public projection, still stored
        let hidden = User {
            supporter: Some(supporter(false)),
            ..user.clone()
        };
        assert_eq!(hidden.public_cipher(), None);
        assert_eq!(hidden.cipher, Some(badge.clone()));

        // Opted back in: shown again
        let shown = User {
            supporter: Some(supporter(true)),
            ..user
        };
        assert_eq!(shown.public_cipher(), Some(badge));
    }

    #[test]
    fn perk_event_inputs_include_flags() {
        let inputs =
            |partial: PartialUser, remove: &[FieldsUser]| User::perk_event_inputs(&partial, remove);

        // Deleting an account zeroes its perks and dynamic badges
        assert_eq!(
            inputs(
                PartialUser {
                    flags: Some(UserFlags::Deleted as i32),
                    ..Default::default()
                },
                &[]
            ),
            (true, true)
        );

        // Unrelated fields emit nothing extra
        assert_eq!(
            inputs(
                PartialUser {
                    display_name: Some("Name".to_string()),
                    ..Default::default()
                },
                &[FieldsUser::DisplayName]
            ),
            (false, false)
        );

        // Existing triggers are unchanged
        assert_eq!(
            inputs(
                PartialUser {
                    referral_count: Some(1),
                    ..Default::default()
                },
                &[]
            ),
            (true, true)
        );
        assert_eq!(
            inputs(Default::default(), &[FieldsUser::Supporter]),
            (true, true)
        );
        assert_eq!(
            inputs(
                PartialUser {
                    badges: Some(1),
                    ..Default::default()
                },
                &[]
            ),
            (true, false)
        );
    }

    #[test]
    fn supporter_show_badges_defaults_on() {
        let parsed: Supporter = serde_json::from_str(r#"{"lifetime_usd_cents":1000}"#).unwrap();
        assert!(parsed.show_badges);
        assert!(parsed.payer_hmacs.is_empty());
        assert_eq!(parsed.monthly_until, None);

        // A record created by an HMAC claim before any total was written
        let parsed: Supporter =
            serde_json::from_str(r#"{"payer_hmacs":["abc"],"show_badges":false}"#).unwrap();
        assert_eq!(parsed.lifetime_usd_cents, 0);
        assert_eq!(parsed.payer_hmacs, vec!["abc".to_string()]);
        assert!(!parsed.show_badges);
        assert_eq!(parsed.monthly_until, None);
    }

    #[tokio::test]
    async fn create_user() {
        use revolt_result::Result;

        database_test!(|db| async move {
            let mut created_clean = User::create(&db, "Test".to_string(), None, None)
                .await
                .unwrap();

            assert_eq!("Test", created_clean.username);

            created_clean
                .update_username(&db, "Test2".to_string())
                .await
                .unwrap();

            assert_eq!("Test2", created_clean.username);

            let created_invalid_result: Result<_> =
                User::create(&db, "stoat.chat".to_string(), None, None).await;

            assert!(created_invalid_result.is_err());

            let mut updated_invalid = User::create(&db, "Test".to_string(), None, None)
                .await
                .unwrap();

            let updated_invalid_update_result = updated_invalid
                .update_username(&db, "http://test".to_string())
                .await;

            assert!(updated_invalid_update_result.is_err());
        });
    }

    fn from_token_session(id: &str, user_id: &str, token: &str) -> crate::Session {
        crate::Session {
            id: id.to_string(),
            user_id: user_id.to_string(),
            token: token.to_string(),
            name: "test".to_string(),
            last_seen: iso8601_timestamp::Timestamp::now_utc(),
            origin: None,
            subscription: None,
            guest: false,
        }
    }

    /// An account that lets its sessions through
    fn from_token_account(id: &str) -> crate::Account {
        crate::Account {
            id: id.to_string(),
            email: format!("{id}@example.test"),
            email_normalised: format!("{id}@example.test"),
            password: "hash".to_string(),
            disabled: false,
            verification: crate::EmailVerification::Verified,
            password_reset: None,
            deletion: None,
            lockout: None,
            mfa: Default::default(),
            google_id: None,
            apple_id: None,
            password_absent: false,
            email_absent: false,
        }
    }

    /// Store the account row a session of `id` needs to be let through
    async fn from_token_plant_account(db: &crate::Database, id: &str) {
        db.insert_account(&from_token_account(id)).await.unwrap();
    }

    /// The name of a deletion state
    fn from_token_deletion_name(deletion: &Option<crate::DeletionInfo>) -> &'static str {
        match deletion {
            None => "None",
            Some(crate::DeletionInfo::WaitingForVerification { .. }) => "WaitingForVerification",
            Some(crate::DeletionInfo::Scheduled { .. }) => "Scheduled",
            Some(crate::DeletionInfo::Deleted) => "Deleted",
        }
    }

    /// Put the stored account of `id` into the given state, and check that
    /// it reads back that way
    async fn from_token_set_account_state(
        db: &crate::Database,
        id: &str,
        disabled: bool,
        deletion: Option<crate::DeletionInfo>,
    ) {
        if disabled {
            assert!(
                db.set_account_disabled(id, true).await.unwrap(),
                "{id}: the control: there is an account to disable"
            );
        }
        if deletion.is_some() {
            db.set_account_deletion(id, deletion.clone()).await.unwrap();
        }

        let stored = db.fetch_account(id).await.unwrap();
        assert_eq!(stored.disabled, disabled, "{id}: the control: `disabled`");
        assert_eq!(
            from_token_deletion_name(&stored.deletion),
            from_token_deletion_name(&deletion),
            "{id}: the control: the deletion state"
        );
    }

    /// An ordinary user with an account row, behind a session that
    /// `from_token` is checked to accept
    async fn from_token_holder(db: &crate::Database, tag: &str) -> (User, crate::Session) {
        let user = User::create(db, "Holder".to_string(), None, None)
            .await
            .unwrap();
        from_token_plant_account(db, &user.id).await;
        let session = from_token_session(
            &format!("01SESSIONFROMTOKEN{tag}"),
            &user.id,
            &format!("token-from-token-{tag}"),
        );
        db.save_session(&session).await.unwrap();

        for hint in [crate::UserHint::User, crate::UserHint::Any] {
            let case = format!("{tag} {hint:?}");
            let (found, session_id) = User::from_token(db, &session.token, hint)
                .await
                .unwrap_or_else(|error| {
                    panic!("{case}: the control: refused: {:?}", error.error_type)
                });
            assert_eq!(found.id, user.id, "{case}");
            assert_eq!(session_id, session.id, "{case}");
        }

        (user, session)
    }

    fn from_token_assert_invalid_session(
        result: revolt_result::Result<(User, String)>,
        case: &str,
    ) {
        match result {
            Err(error) => assert!(
                matches!(error.error_type, revolt_result::ErrorType::InvalidSession),
                "{case}: expected InvalidSession, got {:?}",
                error.error_type
            ),
            Ok((user, session_id)) => panic!(
                "{case}: expected InvalidSession, got user {} session {session_id:?}",
                user.id
            ),
        }
    }

    #[tokio::test]
    async fn from_token_unknown_token_is_invalid_session() {
        use crate::UserHint;

        database_test!(|db| async move {
            for hint in [UserHint::Any, UserHint::User, UserHint::Bot] {
                let case = format!("{hint:?}");
                from_token_assert_invalid_session(
                    User::from_token(&db, "token-that-does-not-exist", hint).await,
                    &case,
                );
            }
        });
    }

    #[tokio::test]
    async fn from_token_any_accepts_a_session() {
        use crate::UserHint;

        database_test!(|db| async move {
            let user = User::create(&db, "Session".to_string(), None, None)
                .await
                .unwrap();
            from_token_plant_account(&db, &user.id).await;
            let session = from_token_session(
                "01SESSIONFROMTOKENVALID0000",
                &user.id,
                "token-from-token-valid-session",
            );
            db.save_session(&session).await.unwrap();

            let (found, session_id) = User::from_token(&db, &session.token, UserHint::Any)
                .await
                .unwrap();
            assert_eq!(found.id, user.id);
            assert_eq!(session_id, session.id);
        });
    }

    #[tokio::test]
    async fn from_token_any_accepts_a_bot() {
        use crate::{Bot, PartialBot, UserHint};

        database_test!(|db| async move {
            let owner = User::create(&db, "Owner".to_string(), None, None)
                .await
                .unwrap();
            let (bot, _) = Bot::create(&db, "Bot".to_string(), &owner, None::<PartialBot>)
                .await
                .unwrap();

            let (found, session_id) = User::from_token(&db, &bot.token, UserHint::Any)
                .await
                .unwrap();
            assert_eq!(found.id, bot.id);
            assert!(session_id.is_empty());
        });
    }

    #[tokio::test]
    async fn from_token_orphaned_session_user_hint_is_invalid_session() {
        use crate::UserHint;

        database_test!(|db| async move {
            // The session's user doc never existed. Its account does, so
            // the lookup gets as far as the user.
            let session = from_token_session(
                "01SESSIONFROMTOKENORPHANU00",
                "01USERFROMTOKENMISSING00000",
                "token-from-token-orphaned-session-user",
            );
            db.save_session(&session).await.unwrap();
            from_token_plant_account(&db, &session.user_id).await;

            from_token_assert_invalid_session(
                User::from_token(&db, &session.token, UserHint::User).await,
                "User",
            );
        });
    }

    #[tokio::test]
    async fn from_token_orphaned_session_any_hint_is_invalid_session() {
        use crate::UserHint;

        database_test!(|db| async move {
            // The session's user doc never existed. Its account does, so
            // the lookup gets as far as the user.
            let session = from_token_session(
                "01SESSIONFROMTOKENORPHANA00",
                "01USERFROMTOKENMISSING00000",
                "token-from-token-orphaned-session-any",
            );
            db.save_session(&session).await.unwrap();
            from_token_plant_account(&db, &session.user_id).await;

            from_token_assert_invalid_session(
                User::from_token(&db, &session.token, UserHint::Any).await,
                "Any",
            );
        });
    }

    #[tokio::test]
    async fn from_token_orphaned_bot_is_invalid_session() {
        use crate::{Bot, PartialBot, UserHint};

        database_test!(|db| async move {
            let owner = User::create(&db, "Owner".to_string(), None, None)
                .await
                .unwrap();
            let (bot, _) = Bot::create(&db, "Bot".to_string(), &owner, None::<PartialBot>)
                .await
                .unwrap();
            db.delete_user(&bot.id).await.unwrap();

            from_token_assert_invalid_session(
                User::from_token(&db, &bot.token, UserHint::Bot).await,
                "Bot",
            );
            from_token_assert_invalid_session(
                User::from_token(&db, &bot.token, UserHint::Any).await,
                "Any",
            );
        });
    }

    /// Fails if: `from_token` lets a session through after its account is
    /// disabled, or answers it with anything but `InvalidSession`.
    #[tokio::test]
    async fn from_token_refuses_a_session_of_a_disabled_account() {
        use crate::UserHint;

        database_test!(|db| async move {
            let (user, session) = from_token_holder(&db, "DISABLED").await;

            from_token_set_account_state(&db, &user.id, true, None).await;

            for hint in [UserHint::User, UserHint::Any] {
                let case = format!("{hint:?}");
                from_token_assert_invalid_session(
                    User::from_token(&db, &session.token, hint).await,
                    &case,
                );
            }
        });
    }

    /// Fails if: `from_token` lets a session through once the deletion of
    /// its account is confirmed or finished, or answers it with anything
    /// but `InvalidSession`.
    #[tokio::test]
    async fn from_token_refuses_a_session_once_deletion_is_confirmed_or_finished() {
        use crate::{DeletionInfo, UserHint};

        database_test!(|db| async move {
            for (tag, deletion) in [
                (
                    "SCHEDULED",
                    DeletionInfo::Scheduled {
                        after: guest_far_future(),
                    },
                ),
                ("DELETED", DeletionInfo::Deleted),
            ] {
                let (user, session) = from_token_holder(&db, tag).await;

                from_token_set_account_state(&db, &user.id, false, Some(deletion)).await;

                for hint in [UserHint::User, UserHint::Any] {
                    let case = format!("{tag} {hint:?}");
                    from_token_assert_invalid_session(
                        User::from_token(&db, &session.token, hint).await,
                        &case,
                    );
                }
            }
        });
    }

    /// Fails if: asking for an account's deletion, without confirming it,
    /// signs its sessions out.
    #[tokio::test]
    async fn from_token_accepts_a_session_while_deletion_is_unconfirmed() {
        use crate::{DeletionInfo, UserHint};

        database_test!(|db| async move {
            let (user, session) = from_token_holder(&db, "UNCONFIRMED").await;

            from_token_set_account_state(
                &db,
                &user.id,
                false,
                Some(DeletionInfo::WaitingForVerification {
                    token: "unconfirmed".to_string(),
                    expiry: guest_far_future(),
                }),
            )
            .await;

            for hint in [UserHint::User, UserHint::Any] {
                let case = format!("{hint:?}");
                let (found, session_id) = User::from_token(&db, &session.token, hint)
                    .await
                    .unwrap_or_else(|error| panic!("{case}: {:?}", error.error_type));
                assert_eq!(found.id, user.id, "{case}");
                assert_eq!(session_id, session.id, "{case}");
            }
        });
    }

    /// Fails if: `from_token` lets a session through that has no account
    /// row, or answers it with anything but `InvalidSession` (the account
    /// read's own `UnknownUser` would reach the client as a server error).
    #[tokio::test]
    async fn from_token_refuses_a_session_with_no_account_row() {
        use crate::UserHint;

        database_test!(|db| async move {
            let user = User::create(&db, "Holder".to_string(), None, None)
                .await
                .unwrap();
            let session = from_token_session(
                "01SESSIONFROMTOKENNOACCOUNT",
                &user.id,
                "token-from-token-no-account",
            );
            db.save_session(&session).await.unwrap();
            assert_eq!(
                db.fetch_session_by_token(&session.token).await.unwrap().id,
                session.id,
                "the control: the session is stored"
            );
            assert_eq!(
                db.fetch_user(&user.id).await.unwrap().id,
                user.id,
                "the control: the user is stored"
            );
            match db.fetch_account(&user.id).await {
                Err(error) => assert!(
                    matches!(error.error_type, revolt_result::ErrorType::UnknownUser),
                    "the control: expected UnknownUser, got {:?}",
                    error.error_type
                ),
                Ok(_) => panic!("the control: there is an account row"),
            }

            for hint in [UserHint::User, UserHint::Any] {
                let case = format!("{hint:?}");
                from_token_assert_invalid_session(
                    User::from_token(&db, &session.token, hint).await,
                    &case,
                );
            }
        });
    }

    const GUEST_SERVER: &str = "01JA0000000000000000000GSV";

    /// 2100-01-01, in whole milliseconds so it reads back unchanged from
    /// either database
    fn guest_far_future() -> iso8601_timestamp::Timestamp {
        iso8601_timestamp::Timestamp::UNIX_EPOCH
            .checked_add(iso8601_timestamp::Duration::milliseconds(4_102_444_800_000))
            .unwrap()
    }

    fn guest_info(expires_at: iso8601_timestamp::Timestamp) -> crate::GuestInfo {
        crate::GuestInfo {
            expires_at,
            server: GUEST_SERVER.to_string(),
            upgrading: None,
        }
    }

    /// A fixed time in whole milliseconds, so it reads back unchanged from
    /// either database
    fn guest_whole_ms(ms: i64) -> iso8601_timestamp::Timestamp {
        iso8601_timestamp::Timestamp::UNIX_EPOCH
            .checked_add(iso8601_timestamp::Duration::milliseconds(ms))
            .unwrap()
    }

    /// The details of a guest that is part-way to a full account
    fn guest_mid_upgrade(expires_at: iso8601_timestamp::Timestamp) -> crate::GuestInfo {
        crate::GuestInfo {
            upgrading: Some(guest_whole_ms(NOW)),
            ..guest_info(expires_at)
        }
    }

    fn guest_purge() -> crate::GuestPurge {
        crate::GuestPurge {
            claimed_at: guest_whole_ms(NOW + 1),
            cause: "kicked".to_string(),
            actor: Some("01JA0000000000000000000MOD".to_string()),
            deleted: 7,
        }
    }

    fn from_token_assert_guest_refused(result: revolt_result::Result<(User, String)>, case: &str) {
        match result {
            Err(error) => assert!(
                matches!(error.error_type, revolt_result::ErrorType::GuestNotAllowed),
                "{case}: expected GuestNotAllowed, got {:?}",
                error.error_type
            ),
            Ok((user, session_id)) => panic!(
                "{case}: expected GuestNotAllowed, got user {} session {session_id:?}",
                user.id
            ),
        }
    }

    #[test]
    fn guest_marker_and_expiry() {
        let ordinary = User::default();
        assert!(!ordinary.is_guest());
        assert!(
            !ordinary.guest_expired(),
            "an account that is not a guest never counts as an expired one"
        );

        let live = User {
            guest: Some(guest_info(guest_far_future())),
            ..Default::default()
        };
        assert!(live.is_guest());
        assert!(!live.guest_expired());

        let lapsed = User {
            guest: Some(guest_info(iso8601_timestamp::Timestamp::UNIX_EPOCH)),
            ..Default::default()
        };
        assert!(lapsed.is_guest(), "an expired guest is still a guest");
        assert!(lapsed.guest_expired());
    }

    /// Fails if: an ordinary user starts carrying a `guest` key, a stored
    /// user without the key stops loading, or the guest details do not
    /// survive a round trip.
    #[test]
    fn guest_key_is_stored_only_for_a_guest() {
        let ordinary = User {
            id: "01JA0000000000000000000GS0".to_string(),
            username: "Ordinary".to_string(),
            discriminator: "1004".to_string(),
            ..Default::default()
        };
        let document = serde_json::to_value(&ordinary).unwrap();
        assert!(document.get("guest").is_none(), "an ordinary user wrote a guest key: {document}");
        let parsed: User = serde_json::from_value(document).unwrap();
        assert_eq!(parsed.guest, None);
        assert!(!parsed.is_guest());

        let guest = User {
            guest: Some(guest_info(guest_far_future())),
            ..ordinary
        };
        let document = serde_json::to_value(&guest).unwrap();
        assert_eq!(document["guest"]["server"], GUEST_SERVER);
        assert!(
            document["guest"].get("expires_at").is_some(),
            "the control: the guest details are written: {document}"
        );
        let parsed: User = serde_json::from_value(document).unwrap();
        assert_eq!(parsed.guest, guest.guest);

        // An update that does not name the field does not touch it
        let partial = serde_json::to_value(PartialUser::default()).unwrap();
        assert!(partial.get("guest").is_none(), "an empty update wrote a guest key: {partial}");
    }

    /// Fails if: the guest test stops being the first one in `limits`. The
    /// id here is not a ULID, which the account-age test that follows
    /// refuses to read, and the referral count would earn the upload perk.
    #[tokio::test]
    async fn limits_for_a_guest_are_the_guest_limits() {
        let guest = User {
            guest: Some(guest_info(guest_far_future())),
            referral_count: Some(i32::MAX),
            ..Default::default()
        };

        let limits = guest.limits().await;
        let configured = revolt_config::config().await.features.limits.guest;
        assert_eq!(limits.servers, configured.servers);
        assert_eq!(limits.bots, configured.bots);
        assert_eq!(limits.outgoing_friend_requests, configured.outgoing_friend_requests);
        assert_eq!(limits.message_length, configured.message_length);
        assert_eq!(limits.message_attachments, configured.message_attachments);
        assert_eq!(limits.video, configured.video);
        assert_eq!(limits.file_upload_size_limit, configured.file_upload_size_limit);
    }

    /// Fails if: removing a field, or an update that does not name the
    /// guest details, clears them, the mark of an upgrade under way, or any
    /// of the server-side guest state.
    #[test]
    fn no_field_removal_clears_the_guest_marker() {
        let mut user = User {
            guest: Some(guest_mid_upgrade(guest_far_future())),
            guest_purge: Some(guest_purge()),
            upgraded_at: Some(guest_whole_ms(NOW)),
            guest_reacted: vec!["01JA0000000000000000000MS1".to_string()],
            ..Default::default()
        };

        for field in [
            FieldsUser::Avatar,
            FieldsUser::StatusText,
            FieldsUser::StatusPresence,
            FieldsUser::StatusActivity,
            FieldsUser::ProfileContent,
            FieldsUser::ProfileBackground,
            FieldsUser::ProfileLinks,
            FieldsUser::DisplayName,
            FieldsUser::Pronouns,
            FieldsUser::Connections,
            FieldsUser::NameStyle,
            FieldsUser::CustomBadge,
            FieldsUser::Suspension,
            FieldsUser::Supporter,
            FieldsUser::ReferralPending,
            FieldsUser::WelcomedAt,
            FieldsUser::ReferralCount,
            FieldsUser::DmGuard,
            FieldsUser::None,
            FieldsUser::Cipher,
        ] {
            user.remove_field(&field);
        }
        user.apply_options(PartialUser::default());

        assert_eq!(user.guest, Some(guest_mid_upgrade(guest_far_future())));
        assert!(user.guest_upgrading());
        assert_eq!(user.guest_purge, Some(guest_purge()));
        assert_eq!(user.upgraded_at, Some(guest_whole_ms(NOW)));
        assert_eq!(
            user.guest_reacted,
            vec!["01JA0000000000000000000MS1".to_string()]
        );
    }

    #[tokio::test]
    async fn from_token_refuses_a_guest_session() {
        use crate::UserHint;

        database_test!(|db| async move {
            // An ordinary user behind a session that carries the guest mark
            let user = User::create(&db, "Marked".to_string(), None, None)
                .await
                .unwrap();
            assert!(!user.is_guest(), "the control: the user is not a guest");
            from_token_plant_account(&db, &user.id).await;
            let session = crate::Session {
                guest: true,
                ..from_token_session(
                    "01SESSIONFROMTOKENGUESTS000",
                    &user.id,
                    "token-from-token-guest-session",
                )
            };
            db.save_session(&session).await.unwrap();

            for hint in [UserHint::User, UserHint::Any] {
                let case = format!("{hint:?}");
                from_token_assert_guest_refused(
                    User::from_token(&db, &session.token, hint).await,
                    &case,
                );
            }
        });
    }

    #[tokio::test]
    async fn from_token_refuses_a_guest_user() {
        use crate::UserHint;

        database_test!(|db| async move {
            // A guest account behind a session that lost its guest mark
            let user = User::create(
                &db,
                "Visitor".to_string(),
                None,
                PartialUser {
                    guest: Some(guest_info(guest_far_future())),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            assert_eq!(
                db.fetch_user(&user.id).await.unwrap().guest,
                Some(guest_info(guest_far_future())),
                "the control: the guest details are stored"
            );
            from_token_plant_account(&db, &user.id).await;
            let session = from_token_session(
                "01SESSIONFROMTOKENGUESTU000",
                &user.id,
                "token-from-token-guest-user",
            );
            assert!(!session.guest, "the control: the session is not marked");
            db.save_session(&session).await.unwrap();

            for hint in [UserHint::User, UserHint::Any] {
                let case = format!("{hint:?}");
                from_token_assert_guest_refused(
                    User::from_token(&db, &session.token, hint).await,
                    &case,
                );
            }
        });
    }

    #[tokio::test]
    async fn from_token_refuses_a_bot_whose_user_is_a_guest() {
        use crate::{Bot, PartialBot, UserHint};

        database_test!(|db| async move {
            let owner = User::create(&db, "Owner".to_string(), None, None)
                .await
                .unwrap();
            let (bot, _) = Bot::create(&db, "Bot".to_string(), &owner, None::<PartialBot>)
                .await
                .unwrap();
            User::from_token(&db, &bot.token, UserHint::Bot)
                .await
                .expect("the control: the bot token works before the mark");

            // Nothing writes this today; the row is forced into the state
            db.update_user(
                &bot.id,
                &PartialUser {
                    guest: Some(guest_info(guest_far_future())),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .unwrap();

            for hint in [UserHint::Bot, UserHint::Any] {
                let case = format!("{hint:?}");
                from_token_assert_guest_refused(
                    User::from_token(&db, &bot.token, hint).await,
                    &case,
                );
            }
        });
    }

    /// A deleted guest is still a guest, in memory and stored
    #[tokio::test]
    async fn mark_deleted_keeps_the_guest_marker() {
        database_test!(|db| async move {
            let mut user = User {
                id: "01JA0000000000000000000GS1".to_string(),
                username: "DeletedGuest".to_string(),
                discriminator: "1005".to_string(),
                guest: Some(guest_info(guest_far_future())),
                ..Default::default()
            };
            db.insert_user(&user).await.unwrap();

            user.mark_deleted(&db).await.unwrap();

            assert!(user.is_guest(), "the in-memory user lost the marker");
            assert_eq!(
                db.fetch_user(&user.id).await.unwrap().guest,
                Some(guest_info(guest_far_future())),
                "the stored user lost the marker"
            );
        });
    }

    /// Fails if: a guest part-way to a full account stops counting as a
    /// guest, its time stops running, or an account that finished the
    /// upgrade still reads as a guest.
    #[test]
    fn a_guest_mid_upgrade_is_still_a_guest() {
        let ordinary = User::default();
        assert!(!ordinary.guest_upgrading());

        let plain = User {
            guest: Some(guest_info(guest_far_future())),
            ..Default::default()
        };
        assert!(plain.is_guest());
        assert!(
            !plain.guest_upgrading(),
            "the control: a plain guest is not mid-upgrade"
        );

        let upgrading = User {
            guest: Some(guest_mid_upgrade(guest_far_future())),
            ..Default::default()
        };
        assert!(upgrading.guest_upgrading());
        assert!(upgrading.is_guest(), "a guest mid-upgrade is still a guest");
        assert!(!upgrading.guest_expired());

        let lapsed = User {
            guest: Some(guest_mid_upgrade(iso8601_timestamp::Timestamp::UNIX_EPOCH)),
            ..Default::default()
        };
        assert!(lapsed.is_guest());
        assert!(lapsed.guest_upgrading());
        assert!(
            lapsed.guest_expired(),
            "an upgrade under way does not stop the clock"
        );

        let upgraded = User {
            upgraded_at: Some(guest_whole_ms(NOW)),
            ..Default::default()
        };
        assert!(!upgraded.is_guest(), "an upgraded account is not a guest");
        assert!(!upgraded.guest_upgrading());
        assert!(!upgraded.guest_expired());
    }

    /// The server-side guest state (`guest.upgrading`, `guest_purge`,
    /// `upgraded_at`, `guest_reacted`) round-trips through the stored user,
    /// is left out of the stored document while unset, and never reaches
    /// the v0 user (own view or anyone else's) or a v0 update.
    #[tokio::test]
    async fn guest_state_is_stored_but_never_in_the_v0_user() {
        const SERVER_ONLY: [&str; 3] = ["guest_purge", "upgraded_at", "guest_reacted"];

        let ordinary = User {
            id: "01JA0000000000000000000GS2".to_string(),
            username: "Ordinary".to_string(),
            discriminator: "1007".to_string(),
            ..Default::default()
        };
        let stored = serde_json::to_value(&ordinary).unwrap();
        for key in SERVER_ONLY {
            assert_eq!(
                stored.get(key),
                None,
                "an ordinary user wrote `{key}`: {stored}"
            );
        }
        let back: User = serde_json::from_value(stored).unwrap();
        assert_eq!(back.guest_purge, None);
        assert_eq!(back.upgraded_at, None);
        assert!(back.guest_reacted.is_empty());

        // A plain guest writes no `upgrading` key, and reads back without one
        let plain = User {
            guest: Some(guest_info(guest_far_future())),
            ..ordinary.clone()
        };
        let stored = serde_json::to_value(&plain).unwrap();
        assert_eq!(
            stored["guest"]["server"], GUEST_SERVER,
            "the control: the guest details are written: {stored}"
        );
        assert_eq!(stored["guest"].get("upgrading"), None, "{stored}");
        let back: User = serde_json::from_value(stored).unwrap();
        assert_eq!(back.guest, plain.guest);
        assert!(!back.guest_upgrading());

        // Everything set: all of it is stored and read back
        let reacted = vec![
            "01JA0000000000000000000MS1".to_string(),
            "01JA0000000000000000000MS2".to_string(),
        ];
        let full = User {
            guest: Some(guest_mid_upgrade(guest_far_future())),
            guest_purge: Some(guest_purge()),
            upgraded_at: Some(guest_whole_ms(NOW + 2)),
            guest_reacted: reacted.clone(),
            ..ordinary.clone()
        };
        let stored = serde_json::to_value(&full).unwrap();
        assert!(stored["guest"].get("upgrading").is_some(), "{stored}");
        for key in SERVER_ONLY {
            assert!(stored.get(key).is_some(), "`{key}` was not written: {stored}");
        }
        assert_eq!(stored["guest_purge"]["cause"], "kicked");
        assert_eq!(stored["guest_purge"]["actor"], "01JA0000000000000000000MOD");
        assert_eq!(stored["guest_purge"]["deleted"], 7);
        assert_eq!(stored["guest_reacted"], serde_json::json!(reacted));
        let back: User = serde_json::from_value(stored).unwrap();
        assert_eq!(back, full);
        assert!(back.guest_upgrading());

        // A claim stored with neither a moderator nor a count
        let purge: crate::GuestPurge = serde_json::from_value(serde_json::json!({
            "claimed_at": "2027-01-15T08:00:00.000Z",
            "cause": "expired",
        }))
        .unwrap();
        assert_eq!(purge.actor, None);
        assert_eq!(purge.deleted, 0);
        let written = serde_json::to_value(&purge).unwrap();
        assert_eq!(written.get("actor"), None, "{written}");

        // An update that names none of it writes none of it
        let untouched = serde_json::to_value(PartialUser::default()).unwrap();
        for key in SERVER_ONLY {
            assert_eq!(untouched.get(key), None, "an empty update wrote `{key}`");
        }

        // Each v0 view keeps the public guest marker and leaves the rest out
        let views = [
            (
                serde_json::to_value(full.clone().into_self(true).await).unwrap(),
                "own view",
            ),
            (
                serde_json::to_value(full.clone().into_known(None::<&User>, false).await).unwrap(),
                "another view",
            ),
            (
                serde_json::to_value(full.clone().into_known_static(false).await).unwrap(),
                "static view",
            ),
        ];
        for (view, case) in &views {
            assert_eq!(
                view["guest"]["server"], GUEST_SERVER,
                "{case}: the control: the guest marker is public: {view}"
            );
            assert_eq!(view["guest"].get("upgrading"), None, "{case}: {view}");
            for key in SERVER_ONLY {
                assert_eq!(view.get(key), None, "{case}: `{key}`: {view}");
            }
        }

        let partial: v0::PartialUser = PartialUser {
            guest: Some(guest_mid_upgrade(guest_far_future())),
            guest_purge: Some(guest_purge()),
            upgraded_at: Some(guest_whole_ms(NOW + 2)),
            guest_reacted: Some(reacted),
            ..Default::default()
        }
        .into();
        let partial = serde_json::to_value(partial).unwrap();
        assert_eq!(
            partial["guest"]["server"], GUEST_SERVER,
            "v0 partial: the control: the guest marker goes out: {partial}"
        );
        assert_eq!(partial["guest"].get("upgrading"), None, "v0 partial: {partial}");
        for key in SERVER_ONLY {
            assert_eq!(partial.get(key), None, "v0 partial: `{key}`: {partial}");
        }
    }

    /// The server-side guest state reads back from either database as it
    /// was inserted
    #[tokio::test]
    async fn guest_state_survives_the_database() {
        database_test!(|db| async move {
            let user = User {
                id: "01JA0000000000000000000GS3".to_string(),
                username: "Stored".to_string(),
                discriminator: "1008".to_string(),
                guest: Some(guest_mid_upgrade(guest_far_future())),
                guest_purge: Some(guest_purge()),
                upgraded_at: Some(guest_whole_ms(NOW + 2)),
                guest_reacted: vec!["01JA0000000000000000000MS1".to_string()],
                ..Default::default()
            };
            db.insert_user(&user).await.unwrap();

            let stored = db.fetch_user(&user.id).await.unwrap();
            assert_eq!(stored.guest, user.guest);
            assert!(stored.guest_upgrading());
            assert_eq!(stored.guest_purge, user.guest_purge);
            assert_eq!(stored.upgraded_at, user.upgraded_at);
            assert_eq!(stored.guest_reacted, user.guest_reacted);

            // An ordinary user reads back with none of it
            let ordinary = User::create(&db, "Session".to_string(), None, None)
                .await
                .unwrap();
            let stored = db.fetch_user(&ordinary.id).await.unwrap();
            assert_eq!(stored.guest, None);
            assert_eq!(stored.guest_purge, None);
            assert_eq!(stored.upgraded_at, None);
            assert!(stored.guest_reacted.is_empty());
        });
    }

    /// 01ARZ3NDEKTSV4RRFFQ69G5FAV was minted at 1469922850259 ms (2016)
    const OLD_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

    /// Fails if: the age of a former guest is read from its id, or the age
    /// of any other account stops being read from its id.
    #[test]
    fn account_age_counts_from_the_upgrade_when_there_is_one() {
        let by_id = User {
            id: OLD_ID.to_string(),
            ..Default::default()
        };
        assert_eq!(by_id.counted_from_ms(), Some(1_469_922_850_259));

        let upgraded = User {
            upgraded_at: Some(guest_whole_ms(NOW)),
            ..by_id
        };
        assert_eq!(upgraded.counted_from_ms(), Some(NOW));

        // `I`, `L`, `O` and `U` are not Crockford base32
        let malformed = User {
            id: "01USER0000000000000000BIT1".to_string(),
            ..Default::default()
        };
        assert_eq!(malformed.counted_from_ms(), None);

        let malformed_upgraded = User {
            upgraded_at: Some(guest_whole_ms(NOW)),
            ..malformed
        };
        assert_eq!(malformed_upgraded.counted_from_ms(), Some(NOW));
    }

    /// Fails if: a guest id from before the cutoff earns the badge for an
    /// account that only became one after it.
    #[test]
    fn badges_early_adopter_counts_from_the_upgrade() {
        let by_id = User {
            id: OLD_ID.to_string(),
            ..Default::default()
        };
        assert_eq!(
            by_id.compute_badges(Some(1_500_000_000_000), NOW),
            UserBadges::EarlyAdopter as u32,
            "the control: the id alone is before the cutoff"
        );

        let upgraded = User {
            upgraded_at: Some(guest_whole_ms(1_600_000_000_000)),
            ..by_id
        };
        assert_eq!(upgraded.compute_badges(Some(1_500_000_000_000), NOW), 0);
        assert_eq!(
            upgraded.compute_badges(Some(1_700_000_000_000), NOW),
            UserBadges::EarlyAdopter as u32
        );
    }

    fn limits_assert_same(
        actual: &revolt_config::FeaturesLimits,
        expected: &revolt_config::FeaturesLimits,
        case: &str,
    ) {
        assert_eq!(actual.servers, expected.servers, "{case}");
        assert_eq!(actual.bots, expected.bots, "{case}");
        assert_eq!(
            actual.outgoing_friend_requests, expected.outgoing_friend_requests,
            "{case}"
        );
        assert_eq!(actual.message_length, expected.message_length, "{case}");
        assert_eq!(
            actual.message_attachments, expected.message_attachments,
            "{case}"
        );
        assert_eq!(actual.video, expected.video, "{case}");
        assert_eq!(
            actual.file_upload_size_limit, expected.file_upload_size_limit,
            "{case}"
        );
    }

    /// Fails if: a guest part-way to a full account gets any limits but the
    /// guest ones. As in `limits_for_a_guest_are_the_guest_limits`, the id
    /// is not a ULID and the referral count would earn the upload perk; the
    /// upgrade stamp would count as a new account.
    #[tokio::test]
    async fn limits_for_a_guest_mid_upgrade_are_the_guest_limits() {
        let guest = User {
            guest: Some(guest_mid_upgrade(guest_far_future())),
            upgraded_at: Some(iso8601_timestamp::Timestamp::now_utc()),
            referral_count: Some(i32::MAX),
            ..Default::default()
        };

        let configured = revolt_config::config().await.features.limits.guest;
        limits_assert_same(&guest.limits().await, &configured, "mid-upgrade");
    }

    /// Fails if: an account that was a guest until a moment ago skips the
    /// new-account limits because its guest id is old, an account upgraded
    /// long ago is held to them forever, or an account that never was a
    /// guest stops being judged by its id.
    #[tokio::test]
    async fn limits_count_account_age_from_the_upgrade() {
        let limits = revolt_config::config().await.features.limits;
        assert!(
            limits.new_user.servers != limits.default.servers
                || limits.new_user.bots != limits.default.bots,
            "the control: the two blocks differ, so the asserts below can tell them apart"
        );
        let window = iso8601_timestamp::Duration::hours(limits.global.new_user_hours as i64);
        let now = iso8601_timestamp::Timestamp::now_utc();

        let old = User {
            id: OLD_ID.to_string(),
            ..Default::default()
        };
        limits_assert_same(
            &old.limits().await,
            &limits.default,
            "the control: an old id with no upgrade is past the new-account limits",
        );

        let fresh = User {
            id: ulid::Ulid::new().to_string(),
            ..Default::default()
        };
        limits_assert_same(&fresh.limits().await, &limits.new_user, "a new id");

        let just_upgraded = User {
            upgraded_at: Some(now),
            ..old.clone()
        };
        limits_assert_same(
            &just_upgraded.limits().await,
            &limits.new_user,
            "an old id upgraded just now",
        );

        let long_upgraded = User {
            upgraded_at: now.checked_sub(window + iso8601_timestamp::Duration::hours(1)),
            ..old.clone()
        };
        assert!(long_upgraded.upgraded_at.is_some());
        limits_assert_same(
            &long_upgraded.limits().await,
            &limits.default,
            "an old id upgraded longer ago than the new-account window",
        );
    }

    /// What a token lookup answered: "Ok", or the name of its error
    fn events_outcome(result: &revolt_result::Result<(User, String)>) -> String {
        match result {
            Ok(_) => "Ok".to_string(),
            Err(error) => format!("{:?}", error.error_type),
        }
    }

    /// A stored user named "Visitor" behind a stored session, each with the
    /// guest mark it is given, and the account row that lets the session
    /// through
    async fn events_pair(
        db: &crate::Database,
        tag: &str,
        guest: Option<crate::GuestInfo>,
        session_guest: bool,
    ) -> (User, crate::Session) {
        let user = User::create(
            db,
            "Visitor".to_string(),
            None,
            PartialUser {
                guest,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        from_token_plant_account(db, &user.id).await;
        let session = crate::Session {
            guest: session_guest,
            ..from_token_session(
                &format!("01SESSIONEVENTS{tag}"),
                &user.id,
                &format!("token-events-{tag}"),
            )
        };
        db.save_session(&session).await.unwrap();

        (user, session)
    }

    /// All 16 inputs. Fails if: any of the four checks moves, is dropped,
    /// or answers with another error.
    #[test]
    fn guest_token_verdict_truth_table() {
        // (session mark, user mark, expired, guests switched on) -> answer
        const TABLE: [(bool, bool, bool, bool, &str); 16] = [
            // Neither mark: an ordinary user, whatever else is said
            (false, false, false, false, "Ok"),
            (false, false, false, true, "Ok"),
            (false, false, true, false, "Ok"),
            (false, false, true, true, "Ok"),
            // A mark while guests are off: refused before anything else
            (true, false, false, false, "GuestsDisabled"),
            (true, false, true, false, "GuestsDisabled"),
            (false, true, false, false, "GuestsDisabled"),
            (false, true, true, false, "GuestsDisabled"),
            (true, true, false, false, "GuestsDisabled"),
            (true, true, true, false, "GuestsDisabled"),
            // One mark of the two: refused before the expiry is looked at
            (true, false, false, true, "GuestNotAllowed"),
            (true, false, true, true, "GuestNotAllowed"),
            (false, true, false, true, "GuestNotAllowed"),
            (false, true, true, true, "GuestNotAllowed"),
            // Both marks, guests on: live passes, expired is a dead session
            (true, true, false, true, "Ok"),
            (true, true, true, true, "InvalidSession"),
        ];

        let mut seen = std::collections::HashSet::new();
        for (session_guest, user_guest, guest_expired, guests_enabled, expected) in TABLE {
            assert!(
                seen.insert((session_guest, user_guest, guest_expired, guests_enabled)),
                "the table lists an input twice"
            );
            let answer = match super::guest_token_verdict(
                session_guest,
                user_guest,
                guest_expired,
                guests_enabled,
            ) {
                Ok(()) => "Ok".to_string(),
                Err(error) => format!("{:?}", error.error_type),
            };
            assert_eq!(
                answer, expected,
                "session {session_guest}, user {user_guest}, expired {guest_expired}, \
                 on {guests_enabled}"
            );
        }
        assert_eq!(seen.len(), 16);
    }

    /// Fails if: the events entry treats an ordinary user, a bot, an
    /// unknown token or an orphaned session differently from `from_token`,
    /// or the guest switch changes anything for a token with no guest mark.
    #[tokio::test]
    async fn events_token_treats_ordinary_users_and_bots_as_from_token() {
        use crate::{Bot, PartialBot, UserHint};

        database_test!(|db| async move {
            let (user, session) = events_pair(&db, "ORDINARY", None, false).await;
            assert!(!user.is_guest(), "the control: the user is not a guest");
            let owner = User::create(&db, "Owner".to_string(), None, None)
                .await
                .unwrap();
            let (bot, _) = Bot::create(&db, "Bot".to_string(), &owner, None::<PartialBot>)
                .await
                .unwrap();
            // The session's user doc never existed. Its account does, so
            // the lookup gets as far as the user.
            let orphan = from_token_session(
                "01SESSIONEVENTSORPHAN",
                "01USEREVENTSMISSING0000000",
                "token-events-orphan",
            );
            db.save_session(&orphan).await.unwrap();
            from_token_plant_account(&db, &orphan.user_id).await;

            for guests_enabled in [None, Some(true), Some(false)] {
                for hint in [UserHint::User, UserHint::Any] {
                    let case = format!("{hint:?} {guests_enabled:?}");
                    let (found, session_id) = User::from_token_for_events_with(
                        &db,
                        &session.token,
                        hint,
                        guests_enabled,
                    )
                    .await
                    .unwrap_or_else(|error| panic!("{case}: {:?}", error.error_type));
                    assert_eq!(found.id, user.id, "{case}");
                    assert_eq!(session_id, session.id, "{case}");
                }

                for hint in [UserHint::Bot, UserHint::Any] {
                    let case = format!("{hint:?} {guests_enabled:?}");
                    let (found, session_id) =
                        User::from_token_for_events_with(&db, &bot.token, hint, guests_enabled)
                            .await
                            .unwrap_or_else(|error| panic!("{case}: {:?}", error.error_type));
                    assert_eq!(found.id, bot.id, "{case}");
                    assert!(session_id.is_empty(), "{case}");
                }

                for (token, hints) in [
                    (
                        "token-that-does-not-exist",
                        vec![UserHint::Any, UserHint::User, UserHint::Bot],
                    ),
                    (orphan.token.as_str(), vec![UserHint::Any, UserHint::User]),
                    // A session token is not a bot token, nor the reverse
                    (session.token.as_str(), vec![UserHint::Bot]),
                    (bot.token.as_str(), vec![UserHint::User]),
                ] {
                    for hint in hints {
                        let case = format!("{token} {hint:?} {guests_enabled:?}");
                        assert_eq!(
                            events_outcome(
                                &User::from_token_for_events_with(
                                    &db,
                                    token,
                                    hint,
                                    guests_enabled
                                )
                                .await
                            ),
                            "InvalidSession",
                            "{case}"
                        );
                    }
                }
            }

            // The entry the events server calls
            let (found, session_id) =
                User::from_token_for_events(&db, &session.token, UserHint::Any)
                    .await
                    .unwrap();
            assert_eq!(found.id, user.id);
            assert_eq!(session_id, session.id);
        });
    }

    /// Fails if: a live guest with both marks is refused while guests are
    /// on (plain or part-way to a full account), gets through while they
    /// are off, or `from_token` starts letting it in.
    #[tokio::test]
    async fn events_token_accepts_a_live_guest_only_while_guests_are_on() {
        use crate::UserHint;

        database_test!(|db| async move {
            for (tag, guest) in [
                ("PLAIN", guest_info(guest_far_future())),
                ("UPGRADING", guest_mid_upgrade(guest_far_future())),
            ] {
                let (user, session) = events_pair(&db, tag, Some(guest), true).await;
                assert!(
                    user.is_guest() && session.guest,
                    "{tag}: the control: both marks are set"
                );
                assert!(!user.guest_expired(), "{tag}: the control: not expired");

                for hint in [UserHint::User, UserHint::Any] {
                    let case = format!("{tag} {hint:?}");

                    let (found, session_id) = User::from_token_for_events_with(
                        &db,
                        &session.token,
                        hint.clone(),
                        Some(true),
                    )
                    .await
                    .unwrap_or_else(|error| {
                        panic!("{case}: a live guest was refused: {:?}", error.error_type)
                    });
                    assert_eq!(found.id, user.id, "{case}");
                    assert!(found.is_guest(), "{case}");
                    assert_eq!(session_id, session.id, "{case}");

                    assert_eq!(
                        events_outcome(
                            &User::from_token_for_events_with(
                                &db,
                                &session.token,
                                hint.clone(),
                                Some(false)
                            )
                            .await
                        ),
                        "GuestsDisabled",
                        "{case}"
                    );

                    // The entry the events server calls reads the switch
                    // from the config (off unless this machine turned it on)
                    let expected = if revolt_config::config().await.features.guests.enabled {
                        "Ok"
                    } else {
                        "GuestsDisabled"
                    };
                    assert_eq!(
                        events_outcome(
                            &User::from_token_for_events(&db, &session.token, hint.clone()).await
                        ),
                        expected,
                        "{case}"
                    );

                    // The other entry stays closed to the same token
                    from_token_assert_guest_refused(
                        User::from_token(&db, &session.token, hint).await,
                        &case,
                    );
                }
            }
        });
    }

    /// Fails if: a pair with only one of the two marks gets through, or is
    /// answered with anything but `GuestNotAllowed` while guests are on.
    #[tokio::test]
    async fn events_token_refuses_a_half_marked_pair() {
        use crate::UserHint;

        database_test!(|db| async move {
            let (ordinary, marked_session) = events_pair(&db, "SESSIONONLY", None, true).await;
            assert!(!ordinary.is_guest() && marked_session.guest);
            let (guest, plain_session) =
                events_pair(&db, "USERONLY", Some(guest_info(guest_far_future())), false).await;
            assert!(guest.is_guest() && !plain_session.guest);

            for (pair, token) in [
                ("session mark only", marked_session.token.as_str()),
                ("user mark only", plain_session.token.as_str()),
            ] {
                for hint in [UserHint::User, UserHint::Any] {
                    let case = format!("{pair} {hint:?}");
                    assert_eq!(
                        events_outcome(
                            &User::from_token_for_events_with(
                                &db,
                                token,
                                hint.clone(),
                                Some(true)
                            )
                            .await
                        ),
                        "GuestNotAllowed",
                        "{case}"
                    );
                    assert_eq!(
                        events_outcome(
                            &User::from_token_for_events_with(&db, token, hint, Some(false)).await
                        ),
                        "GuestsDisabled",
                        "{case}"
                    );
                }
            }
        });
    }

    /// Fails if: an expired guest gets through, is answered with anything
    /// but `InvalidSession` while guests are on, or has its token retried
    /// as a bot token. The session here shares its token with a live bot,
    /// so a retry would answer with the bot.
    #[tokio::test]
    async fn events_token_expired_guest_is_not_retried_as_a_bot() {
        use crate::{Bot, PartialBot, UserHint};

        database_test!(|db| async move {
            let owner = User::create(&db, "Owner".to_string(), None, None)
                .await
                .unwrap();
            let (bot, _) = Bot::create(&db, "Bot".to_string(), &owner, None::<PartialBot>)
                .await
                .unwrap();
            User::from_token(&db, &bot.token, UserHint::Bot)
                .await
                .expect("the control: the token is a live bot token");

            let user = User::create(
                &db,
                "Visitor".to_string(),
                None,
                PartialUser {
                    guest: Some(guest_info(iso8601_timestamp::Timestamp::UNIX_EPOCH)),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            assert!(user.guest_expired(), "the control: the guest has expired");
            // The account lets the session through, so the refusal below is
            // the guest rule's
            from_token_plant_account(&db, &user.id).await;
            let session = crate::Session {
                guest: true,
                ..from_token_session("01SESSIONEVENTSEXPIRED", &user.id, &bot.token)
            };
            db.save_session(&session).await.unwrap();

            for hint in [UserHint::User, UserHint::Any] {
                let case = format!("{hint:?}");
                assert_eq!(
                    events_outcome(
                        &User::from_token_for_events_with(
                            &db,
                            &session.token,
                            hint.clone(),
                            Some(true)
                        )
                        .await
                    ),
                    "InvalidSession",
                    "{case}"
                );
                // Switched off comes first, as in the request guard
                assert_eq!(
                    events_outcome(
                        &User::from_token_for_events_with(&db, &session.token, hint, Some(false))
                            .await
                    ),
                    "GuestsDisabled",
                    "{case}"
                );
            }
        });
    }

    /// A live bot, and an ordinary user behind a session that carries the
    /// bot's token. The user gets an account row only when asked for. A
    /// lookup that gave up on the session and tried the token as a bot
    /// token would answer with the bot.
    async fn events_session_sharing_a_bot_token(
        db: &crate::Database,
        tag: &str,
        with_account: bool,
    ) -> (User, crate::Session, crate::Bot) {
        let owner = User::create(db, "Owner".to_string(), None, None)
            .await
            .unwrap();
        let (bot, _) = crate::Bot::create(db, "Bot".to_string(), &owner, None::<crate::PartialBot>)
            .await
            .unwrap();
        let (found, session_id) = User::from_token_for_events(db, &bot.token, crate::UserHint::Bot)
            .await
            .expect("the control: the token is a live bot token");
        assert_eq!(found.id, bot.id, "{tag}");
        assert!(session_id.is_empty(), "{tag}");

        let user = User::create(db, "Holder".to_string(), None, None)
            .await
            .unwrap();
        if with_account {
            from_token_plant_account(db, &user.id).await;
        }
        let session = from_token_session(&format!("01SESSIONEVENTS{tag}"), &user.id, &bot.token);
        db.save_session(&session).await.unwrap();

        (user, session, bot)
    }

    /// The token is answered with `InvalidSession` on both hints, whatever
    /// the guest switch says, and the session lookup gives that answer as
    /// its inner verdict (an outer error is what gets a token tried as a
    /// bot token)
    async fn events_assert_refused_as_a_session(db: &crate::Database, token: &str, case: &str) {
        for guests_enabled in [None, Some(true), Some(false)] {
            for hint in [crate::UserHint::User, crate::UserHint::Any] {
                let case = format!("{case} {hint:?} {guests_enabled:?}");
                assert_eq!(
                    events_outcome(
                        &User::from_token_for_events_with(db, token, hint, guests_enabled).await
                    ),
                    "InvalidSession",
                    "{case}"
                );
            }

            let case = format!("{case} {guests_enabled:?}");
            match User::session_user_for_events(db, token, guests_enabled).await {
                Ok(Err(error)) => assert!(
                    matches!(error.error_type, revolt_result::ErrorType::InvalidSession),
                    "{case}: expected InvalidSession, got {:?}",
                    error.error_type
                ),
                Ok(Ok((user, _))) => panic!("{case}: user {} was let through", user.id),
                Err(error) => panic!(
                    "{case}: the refusal came back as a failed lookup: {:?}",
                    error.error_type
                ),
            }
        }

        // The entry the events server calls
        assert_eq!(
            events_outcome(&User::from_token_for_events(db, token, crate::UserHint::Any).await),
            "InvalidSession",
            "{case}"
        );
    }

    /// Fails if: the events entry lets a session through whose account is
    /// disabled or has a confirmed or finished deletion, answers it with
    /// anything but `InvalidSession`, or has its token retried as a bot
    /// token. Each session here shares its token with a live bot, so a
    /// retry would answer with the bot.
    #[tokio::test]
    async fn events_token_session_refused_by_its_account_is_not_retried_as_a_bot() {
        use crate::{DeletionInfo, UserHint};

        database_test!(|db| async move {
            for (tag, disabled, deletion) in [
                ("DISABLED", true, None),
                (
                    "SCHEDULED",
                    false,
                    Some(DeletionInfo::Scheduled {
                        after: guest_far_future(),
                    }),
                ),
                ("DELETED", false, Some(DeletionInfo::Deleted)),
            ] {
                let (user, session, bot) =
                    events_session_sharing_a_bot_token(&db, tag, true).await;

                // The control: while the account lets the session through,
                // the token answers as the session, not as the bot
                for hint in [UserHint::User, UserHint::Any] {
                    let case = format!("{tag} {hint:?}");
                    let (found, session_id) =
                        User::from_token_for_events_with(&db, &session.token, hint, Some(true))
                            .await
                            .unwrap_or_else(|error| {
                                panic!("{case}: the control: refused: {:?}", error.error_type)
                            });
                    assert_eq!(found.id, user.id, "{case}");
                    assert_eq!(session_id, session.id, "{case}");
                }

                from_token_set_account_state(&db, &user.id, disabled, deletion).await;

                events_assert_refused_as_a_session(&db, &session.token, tag).await;

                // The bot behind the same token is left alone
                let (found, session_id) =
                    User::from_token_for_events(&db, &bot.token, UserHint::Bot)
                        .await
                        .unwrap_or_else(|error| {
                            panic!("{tag}: the bot was refused: {:?}", error.error_type)
                        });
                assert_eq!(found.id, bot.id, "{tag}");
                assert!(session_id.is_empty(), "{tag}");
            }
        });
    }

    /// Fails if: the events entry lets a session through that has no
    /// account row, answers it with anything but `InvalidSession`, or has
    /// its token retried as a bot token. The session shares its token with
    /// a live bot, so a retry would answer with the bot.
    #[tokio::test]
    async fn events_token_session_with_no_account_row_is_not_retried_as_a_bot() {
        database_test!(|db| async move {
            let (user, session, _) =
                events_session_sharing_a_bot_token(&db, "NOACCOUNT", false).await;
            assert_eq!(
                db.fetch_user(&user.id).await.unwrap().id,
                user.id,
                "the control: the user is stored"
            );
            match db.fetch_account(&user.id).await {
                Err(error) => assert!(
                    matches!(error.error_type, revolt_result::ErrorType::UnknownUser),
                    "the control: expected UnknownUser, got {:?}",
                    error.error_type
                ),
                Ok(_) => panic!("the control: there is an account row"),
            }

            events_assert_refused_as_a_session(&db, &session.token, "no account row").await;
        });
    }

    /// Fails if: asking for an account's deletion, without confirming it,
    /// closes the events entry to its sessions.
    #[tokio::test]
    async fn events_token_accepts_a_session_while_deletion_is_unconfirmed() {
        use crate::{DeletionInfo, UserHint};

        database_test!(|db| async move {
            let (user, session) = events_pair(&db, "UNCONFIRMED", None, false).await;

            from_token_set_account_state(
                &db,
                &user.id,
                false,
                Some(DeletionInfo::WaitingForVerification {
                    token: "unconfirmed".to_string(),
                    expiry: guest_far_future(),
                }),
            )
            .await;

            for guests_enabled in [None, Some(true), Some(false)] {
                for hint in [UserHint::User, UserHint::Any] {
                    let case = format!("{hint:?} {guests_enabled:?}");
                    let (found, session_id) = User::from_token_for_events_with(
                        &db,
                        &session.token,
                        hint,
                        guests_enabled,
                    )
                    .await
                    .unwrap_or_else(|error| panic!("{case}: {:?}", error.error_type));
                    assert_eq!(found.id, user.id, "{case}");
                    assert_eq!(session_id, session.id, "{case}");
                }
            }
        });
    }

    /// Fails if: the events entry lets a bot through whose user row is a
    /// guest, whatever the guest switch says.
    #[tokio::test]
    async fn events_token_refuses_a_bot_whose_user_is_a_guest() {
        use crate::{Bot, PartialBot, UserHint};

        database_test!(|db| async move {
            let owner = User::create(&db, "Owner".to_string(), None, None)
                .await
                .unwrap();
            let (bot, _) = Bot::create(&db, "Bot".to_string(), &owner, None::<PartialBot>)
                .await
                .unwrap();
            User::from_token_for_events(&db, &bot.token, UserHint::Bot)
                .await
                .expect("the control: the bot token works before the mark");

            // Nothing writes this today; the row is forced into the state
            db.update_user(
                &bot.id,
                &PartialUser {
                    guest: Some(guest_info(guest_far_future())),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .unwrap();

            for guests_enabled in [None, Some(true), Some(false)] {
                for hint in [UserHint::Bot, UserHint::Any] {
                    let case = format!("{hint:?} {guests_enabled:?}");
                    assert_eq!(
                        events_outcome(
                            &User::from_token_for_events_with(
                                &db,
                                &bot.token,
                                hint,
                                guests_enabled
                            )
                            .await
                        ),
                        "GuestNotAllowed",
                        "{case}"
                    );
                }
            }
        });
    }

    /// Fixtures for the protected-channel cascade of `User::delete`
    /// (design 6.3)
    mod protected {
        use std::collections::HashMap;

        use iso8601_timestamp::{Duration, Timestamp};

        use crate::{
            Channel, ChannelEntitlement, ChannelEntitlementSource, ChannelEntitlementState,
            ChannelSeat, Database, Member, MemberCompositeKey, SeatListBody, SeatListSubmission,
            Server, User,
        };

        pub const CHANNEL: &str = "01J9Z3K4M5N6P7Q8R9S0T1V2W3";
        pub const SERVER: &str = "01HZXSERVERSERVERSERVERSER";
        /// Owns `SERVER` and signs its seat list
        pub const OWNER: &str = "01HZXAAAAAAAAAAAAAAAAAAAAA";
        /// A seated member of `SERVER` who owns nothing: the deleted account
        pub const SEATED: &str = "01HZXBBBBBBBBBBBBBBBBBBBBB";
        const OWNER_DEVICE: &str = "00112233445566778899aabbccddeeff";

        /// Fixed, whole-millisecond time: Mongo stores Int64 milliseconds
        fn at_base() -> Timestamp {
            Timestamp::UNIX_EPOCH
                .checked_add(Duration::milliseconds(1_790_812_800_000))
                .unwrap()
        }

        /// `SERVER` (owned by `OWNER`, members `OWNER` and `SEATED`) with
        /// `CHANNEL` protected and both users seated. Returns the stored
        /// `SEATED` user.
        pub async fn seated_user(db: &Database) -> User {
            let server: Server = serde_json::from_value(serde_json::json!({
                "_id": SERVER,
                "owner": OWNER,
                "name": "protected",
                "channels": [CHANNEL],
                "default_permissions": 0,
            }))
            .unwrap();
            db.insert_server(&server).await.unwrap();

            for user in [OWNER, SEATED] {
                db.insert_or_merge_member(&Member {
                    id: MemberCompositeKey {
                        server: SERVER.to_string(),
                        user: user.to_string(),
                    },
                    ..Default::default()
                })
                .await
                .unwrap();
            }

            db.insert_channel(&Channel::TextChannel {
                id: CHANNEL.to_string(),
                server: SERVER.to_string(),
                name: "protected".to_string(),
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
            })
            .await
            .unwrap();

            db.upsert_channel_entitlement(
                &ChannelEntitlement {
                    id: ulid::Ulid::new().to_string(),
                    channel_id: CHANNEL.to_string(),
                    server_id: SERVER.to_string(),
                    source: ChannelEntitlementSource::AdminGrant,
                    slot_cap: 10,
                    device_cap: None,
                    state: ChannelEntitlementState::Active,
                    granted_by: "admin".to_string(),
                    created_at: at_base(),
                    server_scope: false,
                },
                at_base(),
            )
            .await
            .unwrap();

            let submission = SeatListSubmission {
                body: SeatListBody {
                    channel_id: CHANNEL.to_string(),
                    version: 1,
                    device_cap: 5,
                    issued_at: 1_790_812_800_000,
                    signer_user_id: OWNER.to_string(),
                    signer_device_id: OWNER_DEVICE.to_string(),
                    seats: vec![OWNER.to_string(), SEATED.to_string()],
                    v2: None,
                }
                .build()
                .unwrap(),
                // The DB layer checks only the encoding: canonical unpadded
                // b64 of 64 bytes
                signature: format!("B{}", "A".repeat(85)),
                signer_device_id: OWNER_DEVICE.to_string(),
                handover: None,
                authority: None,
            };
            db.protect_channel(CHANNEL, &submission, at_base())
                .await
                .unwrap();

            let user = User {
                id: SEATED.to_string(),
                username: "Seated".to_string(),
                discriminator: "1001".to_string(),
                last_acknowledged_policy_change: at_base(),
                ..Default::default()
            };
            db.insert_user(&user).await.unwrap();

            let seats = db.fetch_channel_seats(CHANNEL).await.unwrap();
            assert_eq!(seats.len(), 2);
            assert!(seats.iter().all(|seat| seat.is_active()));

            user
        }

        /// Stamp `SEATED`'s `keys_received_at` in the store, as the Text
        /// commit adding the user's first device does (2.3): a forced
        /// release of the seat then cools 14 days instead of freeing it
        /// (S2-D21)
        pub async fn mark_keys_received(db: &Database) {
            let id = ChannelSeat::composite_id(CHANNEL, SEATED);
            match db {
                Database::Reference(reference) => {
                    reference
                        .channel_seats
                        .lock()
                        .await
                        .get_mut(&id)
                        .expect("a seat row")
                        .keys_received_at = Some(at_base());
                }
                #[cfg(feature = "mongodb")]
                Database::MongoDb(mongo) => {
                    let collection = mongo.col::<ChannelSeat>("channel_seats");
                    let mut seat = collection
                        .find_one(bson::doc! { "_id": &id })
                        .await
                        .unwrap()
                        .expect("a seat row");
                    seat.keys_received_at = Some(at_base());
                    let result = collection
                        .replace_one(bson::doc! { "_id": &id }, &seat)
                        .await
                        .unwrap();
                    assert_eq!(result.matched_count, 1);
                }
            }
        }
    }

    #[tokio::test]
    async fn delete_releases_protected_seats_and_clears_memberships() {
        use protected::{CHANNEL, OWNER, SEATED, SERVER};

        database_test!(|db| async move {
            let mut user = protected::seated_user(&db).await;
            protected::mark_keys_received(&db).await;

            user.delete(&db).await.unwrap();

            let seats = db.fetch_channel_seats(CHANNEL).await.unwrap();
            let seat = |user_id: &str| {
                seats
                    .iter()
                    .find(|seat| seat.user_id == user_id)
                    .expect("seat rows are kept")
            };
            assert!(
                !seat(SEATED).is_active(),
                "a deleted account still holds an active seat"
            );
            assert!(seat(SEATED).cooldown_until.is_some());
            assert!(seat(OWNER).is_active(), "another user's seat was released");

            assert!(db.fetch_all_memberships(SEATED).await.unwrap().is_empty());
            assert!(db.fetch_member(SERVER, OWNER).await.is_ok());
        });
    }

    /// 7.5 / S2-D18 (W2 audit MAJOR-1): deleting a seated account announces
    /// the channel once, on the CHANNEL topic (viewers only), naming both
    /// scopes and no user. Control: the first release's announcement
    /// dropped.
    #[tokio::test]
    async fn delete_announces_the_released_channel() {
        use protected::{CHANNEL, SEATED};

        database_test!(|db| async move {
            let mut user = protected::seated_user(&db).await;

            let (deleted, sent) =
                crate::Member::capture_seat_release_events(user.delete(&db)).await;
            deleted.unwrap();

            assert!(
                db.fetch_channel_seats(CHANNEL)
                    .await
                    .unwrap()
                    .iter()
                    .any(|seat| seat.user_id == SEATED && !seat.is_active()),
                "precondition: the deletion released the seat"
            );
            assert_eq!(
                sent,
                vec![(
                    CHANNEL.to_string(),
                    format!(
                        r#"{{"type":"ProtectedChannelChanged","id":"{CHANNEL}","scope":["seats","text_group"]}}"#
                    ),
                )],
                "a deletion that released a seat announces its channel once (7.5)"
            );
        });
    }

    /// 2.3 (S2-D21): deleting an account whose seat never received the keys
    /// releases it with `DeviceNeverJoined` and no cooldown
    #[tokio::test]
    async fn delete_frees_a_never_joined_seat_at_once() {
        use protected::{CHANNEL, OWNER, SEATED};

        database_test!(|db| async move {
            let mut user = protected::seated_user(&db).await;

            user.delete(&db).await.unwrap();

            let seats = db.fetch_channel_seats(CHANNEL).await.unwrap();
            let seat = |user_id: &str| {
                seats
                    .iter()
                    .find(|seat| seat.user_id == user_id)
                    .expect("seat rows are kept")
            };
            assert!(!seat(SEATED).is_active(), "{:?}", seat(SEATED));
            assert_eq!(
                seat(SEATED).release_cause,
                Some(crate::SeatReleaseCause::DeviceNeverJoined),
                "{:?}",
                seat(SEATED)
            );
            assert_eq!(seat(SEATED).cooldown_until, None, "{:?}", seat(SEATED));
            assert!(seat(OWNER).is_active(), "another user's seat was released");
        });
    }

    /// A release that fails aborts the deletion before the memberships are
    /// cleared. Mongo only: the Reference driver cannot hold an undecodable
    /// row, so there the test returns early.
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn delete_keeps_memberships_when_the_seat_release_fails() {
        use protected::{CHANNEL, SEATED};

        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };
            use bson::{doc, Document};
            use revolt_result::ErrorType;

            let mut user = protected::seated_user(&db).await;

            // An Int32 `channel_id` cannot decode into `ChannelSeat`, and the
            // row matches the unscoped release's `{user_id, released_at: null}`
            // filter. Its channel id is not `CHANNEL`, so `fetch_channel_seats`
            // below never reads it.
            mongo
                .col::<Document>("channel_seats")
                .insert_one(doc! {
                    "_id": "corrupt",
                    "channel_id": 5_i32,
                    "user_id": SEATED,
                    "seated_at": 0_i64,
                })
                .await
                .expect("insert the undecodable seat row");

            let (deleted, sent) =
                crate::Member::capture_seat_release_events(user.delete(&db)).await;
            let err = deleted.expect_err("an undecodable seat row must fail the deletion");
            assert!(
                sent.is_empty(),
                "a failed release must announce nothing (7.5): {sent:?}"
            );
            assert!(
                matches!(
                    &err.error_type,
                    ErrorType::DatabaseError { operation, collection }
                        if operation == "find" && collection == "channel_seats"
                ),
                "{err:?}"
            );

            assert_eq!(
                db.fetch_all_memberships(SEATED).await.unwrap().len(),
                1,
                "memberships were cleared although the seat release failed"
            );
            let seats = db.fetch_channel_seats(CHANNEL).await.unwrap();
            assert!(seats
                .iter()
                .any(|seat| seat.user_id == SEATED && seat.is_active()));
        });
    }

    /// The SECOND release, after `clear_memberships` (decision 11 (W2)
    /// symmetry, audit C6), fails closed: with the first release's group
    /// claim let through and the next one refused, the deletion answers the
    /// release's error with the memberships already cleared (so the failing
    /// release is the one AFTER them) and the seat released by the first.
    /// Once the claim goes through again, a retried deletion succeeds.
    /// Mongo only: the reference store cannot fail a write. Mutations: the
    /// second release dropped or its error dropped (the first deletion
    /// succeeds); both releases before `clear_memberships` (the memberships
    /// survive the error).
    #[cfg(feature = "mongodb")]
    #[tokio::test]
    async fn delete_fails_closed_when_the_second_seat_release_fails() {
        use protected::{CHANNEL, SEATED};

        database_test!(|db| async move {
            let crate::Database::MongoDb(mongo) = &db else {
                return;
            };
            use bson::{doc, Document};
            use revolt_result::ErrorType;

            const GROUP: &str = "01C6DELETEGROUP";

            let mut user = protected::seated_user(&db).await;

            let device = crate::MlsMemberDevice {
                user_id: SEATED.to_string(),
                device_id: "01C6DEVICE".to_string(),
            };
            mongo
                .col::<crate::MlsGroup>("mls_groups")
                .insert_one(&crate::MlsGroup {
                    id: GROUP.to_string(),
                    channel_id: CHANNEL.to_string(),
                    open: true,
                    created_by: device.clone(),
                    created_at: iso8601_timestamp::Timestamp::now_utc(),
                    current_epoch: 0,
                    members: vec![device],
                    closed_at: None,
                    superseded_by: None,
                    kind: crate::MlsGroupKind::Text,
                    generation: Some(0),
                    seat_list_ad_sha256: None,
                    pending_removals: vec![],
                    member_added: vec![],
                    pending_device_removals: vec![],
                    signer_lost: None,
                    rejoin_readd: vec![],
                    history_visible_at_create: None,
                })
                .await
                .unwrap();

            // Every release opens by claiming the open Text groups the user
            // is in (`$inc` of `txn_serial`); this validator lets the first
            // claim through and refuses the second
            let validator = |validator: Document| {
                doc! {
                    "collMod": "mls_groups",
                    "validator": validator,
                    "validationLevel": "strict",
                    "validationAction": "error",
                }
            };
            mongo
                .db()
                .run_command(validator(doc! { "$or": [
                    { "txn_serial": { "$exists": false } },
                    { "txn_serial": { "$lte": 1_i64 } },
                ] }))
                .await
                .unwrap();

            let (deleted, sent) =
                crate::Member::capture_seat_release_events(user.delete(&db)).await;
            let err = deleted.expect_err("a failed second release must fail the deletion");
            assert_eq!(
                sent,
                vec![(
                    CHANNEL.to_string(),
                    format!(
                        r#"{{"type":"ProtectedChannelChanged","id":"{CHANNEL}","scope":["seats","text_group"]}}"#
                    ),
                )],
                "the first release is announced, the failed second one is not (7.5)"
            );
            assert!(
                matches!(
                    &err.error_type,
                    ErrorType::DatabaseError { collection, .. } if collection == "mls_groups"
                ),
                "{err:?}"
            );
            assert!(
                db.fetch_all_memberships(SEATED).await.unwrap().is_empty(),
                "the failing release must be the one after `clear_memberships`"
            );
            let seats = db.fetch_channel_seats(CHANNEL).await.unwrap();
            assert!(
                seats
                    .iter()
                    .any(|seat| seat.user_id == SEATED && !seat.is_active()),
                "the first release reached the seat: {seats:?}"
            );

            mongo.db().run_command(validator(doc! {})).await.unwrap();
            user.delete(&db)
                .await
                .expect("the retried deletion succeeds");
        });
    }

    /// Multi-device D8: deleting the account removes its E2EE removal
    /// tombstones, and no other account's
    #[tokio::test]
    async fn delete_removes_the_accounts_e2ee_removal_tombstones() {
        database_test!(|db| async move {
            const OTHER: &str = "01JA00000000000000000OTHER";
            let mut user = User {
                id: "01JA0000000000000000000TMB".to_string(),
                username: "Tombstoned".to_string(),
                discriminator: "1002".to_string(),
                ..Default::default()
            };
            db.insert_user(&user).await.unwrap();

            let removed_at = iso8601_timestamp::Timestamp::now_utc();
            for (user_id, fill) in [(user.id.as_str(), "a"), (user.id.as_str(), "b"), (OTHER, "a")] {
                db.upsert_e2ee_removed_device(&crate::E2EERemovedDevice::new(
                    user_id,
                    &fill.repeat(32),
                    removed_at,
                ))
                .await
                .unwrap();
            }
            assert!(db
                .is_e2ee_device_removed(&user.id, &"a".repeat(32))
                .await
                .unwrap());

            user.delete(&db).await.unwrap();

            for fill in ["a", "b"] {
                assert!(
                    !db.is_e2ee_device_removed(&user.id, &fill.repeat(32))
                        .await
                        .unwrap(),
                    "the deleted account's tombstone for {fill} survived"
                );
            }
            assert!(
                db.is_e2ee_device_removed(OTHER, &"a".repeat(32))
                    .await
                    .unwrap(),
                "another account's tombstone was removed"
            );
        });
    }

    /// Deleting the account removes its passkeys, and no other account's
    #[tokio::test]
    async fn delete_removes_the_accounts_passkeys() {
        database_test!(|db| async move {
            const OTHER: &str = "01JA00000000000000000OTHPK";
            let mut user = User {
                id: "01JA0000000000000000000PKD".to_string(),
                username: "Passkeyed".to_string(),
                discriminator: "1004".to_string(),
                ..Default::default()
            };
            db.insert_user(&user).await.unwrap();

            for (user_id, n) in [(user.id.as_str(), 1), (user.id.as_str(), 2), (OTHER, 1)] {
                db.insert_passkey(&crate::Passkey::new(
                    user_id.to_string(),
                    format!("credential-{user_id}-{n}"),
                    format!("handle-{user_id}"),
                    "{}".to_string(),
                    format!("Passkey {n}"),
                ))
                .await
                .unwrap();
            }
            assert_eq!(
                db.count_passkeys(&user.id).await.unwrap(),
                2,
                "the control: the passkeys are stored"
            );

            user.delete(&db).await.unwrap();

            assert_eq!(
                db.count_passkeys(&user.id).await.unwrap(),
                0,
                "the deleted account kept a passkey"
            );
            assert!(
                db.fetch_passkey_by_credential_id(&format!("credential-{}-1", user.id))
                    .await
                    .unwrap()
                    .is_none(),
                "a passkey login must not resolve to the deleted account"
            );
            assert_eq!(
                db.count_passkeys(OTHER).await.unwrap(),
                1,
                "another account's passkey was removed"
            );
        });
    }

    /// Deleting the account removes the encrypted marks of its direct
    /// messages, and no mark between two other accounts
    #[tokio::test]
    async fn delete_removes_the_accounts_dm_marks() {
        database_test!(|db| async move {
            const PEER: &str = "01JA00000000000000000PEERM";
            const OTHER: &str = "01JA00000000000000000OTHMK";
            const THIRD: &str = "01JA00000000000000000THRMK";
            let mut user = User {
                id: "01JA0000000000000000000MKD".to_string(),
                username: "Marked".to_string(),
                discriminator: "1005".to_string(),
                ..Default::default()
            };
            db.insert_user(&user).await.unwrap();

            for (channel_id, recipients) in [
                ("01JA0000000000000000000DM1", [user.id.as_str(), PEER]),
                ("01JA0000000000000000000DM2", [OTHER, user.id.as_str()]),
                ("01JA0000000000000000000DM3", [OTHER, THIRD]),
            ] {
                db.set_e2ee_dm_mark(&crate::E2EEDmMark {
                    id: channel_id.to_string(),
                    recipients: recipients.iter().map(|id| id.to_string()).collect(),
                    marked_at: iso8601_timestamp::Timestamp::from_unix_timestamp_ms(
                        iso8601_timestamp::Timestamp::now_utc().to_unix_timestamp_ms(),
                    ),
                })
                .await
                .unwrap();
            }
            assert!(
                db.fetch_e2ee_dm_mark("01JA0000000000000000000DM1")
                    .await
                    .unwrap()
                    .is_some(),
                "the control: the marks are stored"
            );

            user.delete(&db).await.unwrap();

            for channel_id in ["01JA0000000000000000000DM1", "01JA0000000000000000000DM2"] {
                assert!(
                    db.fetch_e2ee_dm_mark(channel_id).await.unwrap().is_none(),
                    "the deleted account's mark on {channel_id} survived"
                );
            }
            assert!(
                db.fetch_e2ee_dm_mark("01JA0000000000000000000DM3")
                    .await
                    .unwrap()
                    .is_some(),
                "a mark between two other accounts was removed"
            );
        });
    }

    /// Deleting the account removes its device ledger document, and no other
    /// account's. An account that has no document is deleted all the same
    #[tokio::test]
    async fn delete_removes_the_accounts_device_ledger() {
        database_test!(|db| async move {
            const OTHER: &str = "01JA00000000000000000OTHLG";
            let mut user = User {
                id: "01JA0000000000000000000LDG".to_string(),
                username: "Ledgered".to_string(),
                discriminator: "1009".to_string(),
                ..Default::default()
            };
            db.insert_user(&user).await.unwrap();
            let mut without = User {
                id: "01JA0000000000000000000NLG".to_string(),
                username: "Unledgered".to_string(),
                discriminator: "1010".to_string(),
                ..Default::default()
            };
            db.insert_user(&without).await.unwrap();

            // Made-up text: the store does not read a statement
            let statement_of = |user_id: &str, fill: &str| crate::E2EEDeviceLedgerStatement {
                seq: 1,
                body: format!("body of {user_id}"),
                signature: format!("signature of {user_id}"),
                hash: fill.repeat(64),
            };
            for (user_id, fill) in [(user.id.as_str(), "a"), (OTHER, "b")] {
                assert!(
                    db.insert_e2ee_device_ledger(&crate::E2EEDeviceLedger::first(
                        user_id.to_string(),
                        statement_of(user_id, fill),
                    ))
                    .await
                    .unwrap(),
                    "the control: a first document is stored for {user_id}"
                );
            }
            assert!(
                db.fetch_e2ee_device_ledger_head(&user.id)
                    .await
                    .unwrap()
                    .is_some(),
                "the control: the account's document is stored"
            );
            assert!(
                db.fetch_e2ee_device_ledger_head(&without.id)
                    .await
                    .unwrap()
                    .is_none(),
                "the control: the third account has no document"
            );
            let other_before = db
                .fetch_e2ee_device_ledger_range(OTHER, 1, crate::MAX_LEDGER_RANGE)
                .await
                .unwrap()
                .expect("the control: the other account's document is stored");
            assert_eq!(
                other_before.statements,
                [statement_of(OTHER, "b")],
                "the control: the range read gives the whole document"
            );

            user.delete(&db).await.unwrap();

            assert!(
                db.fetch_e2ee_device_ledger_head(&user.id)
                    .await
                    .unwrap()
                    .is_none(),
                "the deleted account's device ledger survived"
            );

            without
                .delete(&db)
                .await
                .expect("an account without a device ledger is deleted");

            assert!(
                db.fetch_e2ee_device_ledger_head(&without.id)
                    .await
                    .unwrap()
                    .is_none(),
                "a deletion stored a document for an account that had none"
            );
            assert_eq!(
                db.fetch_e2ee_device_ledger_range(OTHER, 1, crate::MAX_LEDGER_RANGE)
                    .await
                    .unwrap(),
                Some(other_before),
                "another account's device ledger was changed"
            );
        });
    }

    /// The stored device flag is server-side only: it round-trips through
    /// the stored user, is left out of the stored document while false, and
    /// never reaches the v0 user (own view or anyone else's)
    #[tokio::test]
    async fn has_devices_is_stored_but_never_in_the_v0_user() {
        let user = User {
            id: "01JA0000000000000000000HD1".to_string(),
            username: "Enrolled".to_string(),
            discriminator: "1006".to_string(),
            has_devices: true,
            ..Default::default()
        };

        let stored = serde_json::to_value(&user).unwrap();
        assert_eq!(
            stored.get("has_devices"),
            Some(&serde_json::Value::Bool(true))
        );
        let back: User = serde_json::from_value(stored).unwrap();
        assert!(back.has_devices);

        let off = User {
            has_devices: false,
            ..user.clone()
        };
        let stored = serde_json::to_value(&off).unwrap();
        assert_eq!(stored.get("has_devices"), None);
        let back: User = serde_json::from_value(stored).unwrap();
        assert!(!back.has_devices, "a missing key reads as false");

        // Each v0 view of an account that has devices leaves the flag out
        let own = user.clone().into_self(true).await;
        let own = serde_json::to_value(own).unwrap();
        assert_eq!(own.get("has_devices"), None, "own view");
        let seen = user.clone().into_known(None::<&User>, false).await;
        let seen = serde_json::to_value(seen).unwrap();
        assert_eq!(seen.get("has_devices"), None, "another view");
        let known = user.clone().into_known_static(false).await;
        let known = serde_json::to_value(known).unwrap();
        assert_eq!(known.get("has_devices"), None, "static view");
        let partial: v0::PartialUser = PartialUser {
            has_devices: Some(true),
            ..Default::default()
        }
        .into();
        let partial = serde_json::to_value(partial).unwrap();
        assert_eq!(partial.get("has_devices"), None, "v0 partial");
    }

    /// A deleted account does not stay encrypted-only, in memory or stored
    #[tokio::test]
    async fn mark_deleted_clears_e2ee_only() {
        database_test!(|db| async move {
            let mut user = User {
                id: "01JA0000000000000000000EO1".to_string(),
                username: "EncryptedOnly".to_string(),
                discriminator: "1003".to_string(),
                e2ee_only: true,
                ..Default::default()
            };
            db.insert_user(&user).await.unwrap();
            assert!(db.fetch_user(&user.id).await.unwrap().e2ee_only);

            user.mark_deleted(&db).await.unwrap();

            assert!(!user.e2ee_only, "the in-memory user kept the flag");
            assert!(
                !db.fetch_user(&user.id).await.unwrap().e2ee_only,
                "the stored user kept the flag"
            );
        });
    }
}
