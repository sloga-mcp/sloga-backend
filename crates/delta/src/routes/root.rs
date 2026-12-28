use revolt_config::{config, ProtectionFeatures, Settings};
use revolt_database::{ProtTankRules, MAX_FILES_PER_PROTECTED_MESSAGE, PROT_SLOT_TIERS};
use revolt_models::v0;
use revolt_payments::settings::ProtStoreSettings;
use revolt_payments::settings::{PaymentsSettings, ProtSalesSettings};
use revolt_result::Result;
use rocket::serde::json::Json;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

use super::import::{api_url_is_https, ImportSource};

/// # hCaptcha Configuration
#[derive(Serialize, JsonSchema, Debug)]
pub struct CaptchaFeature {
    /// Whether captcha is enabled
    pub enabled: bool,
    /// Client key used for solving captcha
    pub key: String,
}

/// # Generic Service Configuration
#[derive(Serialize, JsonSchema, Debug)]
pub struct Feature {
    /// Whether the service is enabled
    pub enabled: bool,
    /// URL pointing to the service
    pub url: String,
}

/// # Information about a livekit node
#[derive(Serialize, JsonSchema, Debug)]
pub struct VoiceNode {
    pub name: String,
    pub lat: f64,
    pub lon: f64,
    pub public_url: String,
}

/// # Voice Server Configuration
#[derive(Serialize, JsonSchema, Debug)]
pub struct VoiceFeature {
    /// Whether voice is enabled
    pub enabled: bool,
    /// All livekit nodes
    pub nodes: Vec<VoiceNode>,
    /// How long a call rings before it gives up, in seconds. This is the
    /// length the server itself applies, so a client that rings for it
    /// stops at the moment the server stops letting the ring live
    pub call_ring_duration: usize,
}

/// # Server Boost Configuration
#[derive(Serialize, JsonSchema, Debug)]
pub struct BoostsFeature {
    /// Whether server boosts are enabled
    pub enabled: bool,
    /// Whether boosts can be purchased (future billing; advertisement only)
    pub purchases_enabled: bool,
    /// Boosts required for tiers 1/2/3
    pub tier_thresholds: [u32; 3],
}

/// # Prot Configuration
#[derive(Serialize, JsonSchema, Debug, Clone)]
pub struct ProtFeature {
    /// features.boosts.protection.enabled
    pub enabled: bool,
    /// features.boosts.protection.self_serve_enabled
    pub self_serve_enabled: bool,
    /// ProtSalesSettings::checkout_open (false when either config fails to validate)
    pub sales_open: bool,
    /// ProtSalesSettings::grants_active
    pub cipher_grants_enabled: bool,
    pub packs: Vec<v0::ProtPackView>,
    pub exact_min_cents: i64,
    pub exact_max_cents: i64,
    pub wallet_cap: i64,
    /// Tank rules the client previews prices with (the server computes every price)
    pub tank: ProtTankFeature,
    /// In-app Prot packs (S6). Per-user preview access is NOT here (GET /payments/prot/@me store_preview)
    pub store: ProtStoreFeature,
}

/// # In-App Prot Packs
///
/// `[features.payments] prot_store_*` as validated by `ProtStoreSettings`. A
/// config the engine would refuse is advertised closed with no products.
#[derive(Serialize, JsonSchema, Debug, Clone)]
pub struct ProtStoreFeature {
    /// prot_store_apple_open AND App Store credentials configured
    pub apple_open: bool,
    /// prot_store_play_open AND Play credentials configured
    pub play_open: bool,
    pub products: Vec<v0::ProtStoreProductView>,
    pub us_web_link: bool,
}

/// # Prot Tank Rules
///
/// `[features.boosts.protection]` as validated by `ProtTankRules`. A config
/// the engine would refuse is advertised as zeros and false with no tier
/// costs, so `min_contribution: 0` makes the client hide contribute.
#[derive(Serialize, JsonSchema, Debug, Clone)]
pub struct ProtTankFeature {
    /// Prot per day for a protected channel, keyed by slot tier ("10".."100")
    pub channel_daily_cost: BTreeMap<String, i64>,
    /// Smallest contribution or pledge, in Prot
    pub min_contribution: i64,
    pub min_launch_goal_days: u32,
    pub max_launch_goal_days: u32,
    pub launch_goal_deadline_days: u32,
    /// Days after a launch until contributors who were never let in get their
    /// Prot back
    pub launch_seat_window_days: u32,
    pub withdraw_cutoff_hours: u32,
    /// Prot bought in the last this many hours can't go into a tank or a pledge
    pub contribute_hold_hours: u32,
    pub grace_days: u32,
    pub freeze_days: u32,
    /// Whether a channel whose tank stays empty past its freeze is deleted
    pub deletion_enabled: bool,
}

/// The tank rules to advertise, from the same `ProtTankRules::from_config`
/// the engine validates with
pub fn prot_tank_feature_from(protection: &ProtectionFeatures) -> ProtTankFeature {
    let Ok(rules) = ProtTankRules::from_config(protection) else {
        return ProtTankFeature {
            channel_daily_cost: BTreeMap::new(),
            min_contribution: 0,
            min_launch_goal_days: 0,
            max_launch_goal_days: 0,
            launch_goal_deadline_days: 0,
            launch_seat_window_days: 0,
            withdraw_cutoff_hours: 0,
            contribute_hold_hours: 0,
            grace_days: 0,
            freeze_days: 0,
            deletion_enabled: false,
        };
    };

    ProtTankFeature {
        channel_daily_cost: PROT_SLOT_TIERS
            .iter()
            .filter_map(|&slots| Some((slots.to_string(), rules.daily_cost(slots)?)))
            .collect(),
        min_contribution: rules.min_contribution,
        min_launch_goal_days: rules.min_launch_goal_days,
        max_launch_goal_days: rules.max_launch_goal_days,
        launch_goal_deadline_days: rules.launch_goal_deadline_days,
        launch_seat_window_days: rules.launch_seat_window_days,
        withdraw_cutoff_hours: rules.withdraw_cutoff_hours,
        contribute_hold_hours: rules.contribute_hold_hours,
        grace_days: rules.grace_days,
        freeze_days: rules.freeze_days,
        deletion_enabled: rules.deletion_enabled,
    }
}

/// The in-app Prot packs to advertise, from the same
/// `ProtStoreSettings::from_config` the engine validates with. A store is
/// open only while payments and Prot are both enabled (R54; the intent
/// route refuses otherwise), with its flag on AND its credentials in the
/// config (Play also needs the Pub/Sub subscription its intents require):
/// the advert can't see the managed store clients, and in production those
/// are built from the same credentials. Every configured product is listed
/// even while both stores are closed, since preview accounts buy them.
pub fn prot_store_feature_from(config: &Settings) -> ProtStoreFeature {
    let Ok(st) = ProtStoreSettings::from_config(config) else {
        return ProtStoreFeature {
            apple_open: false,
            play_open: false,
            products: Vec::new(),
            us_web_link: false,
        };
    };

    // The intent route's first gates, from the same validated settings: a
    // config that fails either is a 500 there, so it is closed here too
    let selling = PaymentsSettings::from_config(config).is_ok_and(|s| s.enabled)
        && ProtSalesSettings::from_config(config).is_ok_and(|ps| ps.enabled);

    ProtStoreFeature {
        apple_open: selling && st.apple_open && st.apple.is_some(),
        play_open: selling
            && st.play_open
            && st
                .play
                .as_ref()
                .is_some_and(|play| !play.pubsub_subscription.is_empty()),
        products: st
            .products
            .iter()
            .map(|product| v0::ProtStoreProductView {
                store: product.store,
                product_id: product.product_id.clone(),
                prot: product.prot,
            })
            .collect(),
        us_web_link: st.us_web_link,
    }
}

/// # Bot-Based Import Source
#[derive(Serialize, JsonSchema, Debug, PartialEq)]
pub struct ImportBotSourceFeature {
    /// Link on the source platform that adds the operator's import bot to
    /// a server
    pub add_bot_url: String,
}

/// # Import Sources Configuration
///
/// One key per import source that is ready on this node; a source that is
/// not ready is left out entirely.
#[derive(Serialize, JsonSchema, Debug, PartialEq)]
pub struct ImportSourcesFeature {
    /// Importing a server from Stoat
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stoat: Option<ImportBotSourceFeature>,
    /// Importing a server from Fluxer
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fluxer: Option<ImportBotSourceFeature>,
}

/// Fluxer's add-bot link: the OAuth2 authorize route on its API (which
/// redirects to whichever web app Fluxer currently serves), asking for
/// Administrator (`permissions=8`) so the bot can see private channels and
/// the audit log. The route is appended to `api_url`'s own path, so a base
/// with a path prefix keeps it.
///
/// `None` unless `bot_id` is a non-empty run of ASCII digits (a snowflake)
/// and `api_url` is an absolute `https://` URL with a host and no
/// credentials, query or fragment (the link is public).
pub fn fluxer_add_bot_url(api_url: &str, bot_id: &str) -> Option<String> {
    if bot_id.is_empty() || !bot_id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    if !api_url_is_https(api_url) {
        return None;
    }
    let mut url = url::Url::parse(api_url.trim_end_matches('/')).ok()?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }

    url.path_segments_mut()
        .ok()?
        .pop_if_empty()
        .extend(["v1", "oauth2", "authorize"]);
    url.query_pairs_mut()
        .append_pair("client_id", bot_id)
        .append_pair("scope", "bot")
        .append_pair("permissions", "8");
    Some(url.into())
}

/// Which import sources to advertise. A source is advertised only when its
/// import can actually run (the same `ready()` the import routes check,
/// which includes an `https://` API URL) AND the client has everything it
/// needs to build the add-bot link; otherwise its key is left out.
pub fn import_sources_feature(config: &Settings) -> ImportSourcesFeature {
    let import = &config.api.import;
    let stoat = &import.stoat;
    let stoat_advertised =
        ImportSource::Stoat.ready(import) && !stoat.app_url.is_empty() && !stoat.bot_id.is_empty();

    let fluxer = &import.fluxer;
    let fluxer_url = if ImportSource::Fluxer.ready(import) {
        let url = fluxer_add_bot_url(&fluxer.api_url, &fluxer.bot_id);
        // Once per process: this runs on every `GET /`
        static WARNED: AtomicBool = AtomicBool::new(false);
        if url.is_none() && !WARNED.swap(true, Ordering::Relaxed) {
            log::warn!(
                "Fluxer import is ready but not advertised: bot_id must be digits only and \
                 api_url an https URL without credentials, query or fragment"
            );
        }
        url
    } else {
        None
    };

    ImportSourcesFeature {
        stoat: stoat_advertised.then(|| ImportBotSourceFeature {
            add_bot_url: format!(
                "{}/bot/{}",
                stoat.app_url.trim_end_matches('/'),
                stoat.bot_id
            ),
        }),
        fluxer: fluxer_url.map(|add_bot_url| ImportBotSourceFeature { add_bot_url }),
    }
}

/// What to advertise for Prot. The sale and grant flags come from the same
/// validated settings the engine uses, so a config the engine would refuse
/// is advertised closed: no packs, sales and grants off.
pub fn prot_feature_from(config: &Settings) -> ProtFeature {
    let protection = &config.features.boosts.protection;
    // Independent of the sale config: a broken pack list still advertises
    // the tank rules, and a broken tank config the sale
    let tank = prot_tank_feature_from(protection);
    // Independent of both: the store packs validate on their own
    let store = prot_store_feature_from(config);
    let Ok(prot) = ProtSalesSettings::from_config(config) else {
        return ProtFeature {
            enabled: protection.enabled,
            self_serve_enabled: protection.self_serve_enabled,
            sales_open: false,
            cipher_grants_enabled: false,
            packs: Vec::new(),
            exact_min_cents: config.features.payments.prot_exact_min_cents,
            exact_max_cents: config.features.payments.prot_exact_max_cents,
            wallet_cap: protection.wallet_cap,
            tank,
            store,
        };
    };

    // Checkout also needs `[features.payments]` to validate and be enabled
    let sales_open = PaymentsSettings::from_config(config).is_ok_and(|s| prot.checkout_open(&s));

    ProtFeature {
        enabled: protection.enabled,
        self_serve_enabled: protection.self_serve_enabled,
        sales_open,
        cipher_grants_enabled: prot.grants_active(),
        packs: prot
            .packs
            .iter()
            .map(|pack| v0::ProtPackView {
                id: pack.id.clone(),
                cents: pack.cents,
                prot: pack.prot,
            })
            .collect(),
        exact_min_cents: prot.exact_min_cents,
        exact_max_cents: prot.exact_max_cents,
        wallet_cap: prot.wallet_cap,
        tank,
        store,
    }
}

/// The Prot advert of this process: [`prot_feature_from`] once, on the first
/// `GET /`. The config is frozen into the process at first load, so the
/// answer cannot change, and validating both payment configs on every
/// request would log a bad key at error level each time.
pub fn prot_feature(config: &Settings) -> ProtFeature {
    static PROT_FEATURE: OnceLock<ProtFeature> = OnceLock::new();
    PROT_FEATURE
        .get_or_init(|| prot_feature_from(config))
        .clone()
}

/// Largest plaintext of a channel file, in bytes (20 MiB). Must equal
/// autumn's `MAX_PROTECTED_BLOB_PLAINTEXT`
/// (`crates/services/autumn/src/protected_blobs.rs`): delta cannot depend on
/// the autumn crate, so the two move together by hand and a test compares
/// them
const PROTECTED_ATTACHMENT_MAX_SIZE: u64 = 20 * 1024 * 1024;

/// # Protected Channels Configuration
#[derive(Serialize, JsonSchema, Debug)]
pub struct ProtectedChannelsFeature {
    /// Whether protected channels can grow (grants, protect, seating, adds).
    /// The effective value: true only when E2EE is enabled as well, since
    /// the text plane needs the E2EE identity directory
    pub enabled: bool,
    /// Device cap used when a channel's entitlement sets none (0 = unlimited)
    pub default_device_cap: u32,
    /// Whether channels may enter the S2 (v2) formats (design 7.2 "Root
    /// advert"); the bridge passes it to native when signing a list
    pub formats_v2: bool,
    /// Whether the server accepts the S4 history setting (design 7.1 "S4"
    /// root advert): history-link writes, a boundary or `wiped` at protect,
    /// and the wipe. The bridge offers them only while this is true
    pub history_setting: bool,
    /// iPhone-only server off switch for protected channels (S8-O5): while
    /// false, iPhone clients keep protected channels closed
    pub ios: bool,
    /// Whether the server accepts channel files (S3). The effective value:
    /// true only when E2EE is enabled as well. It does not depend on
    /// `enabled`: a channel that is already protected keeps its files with
    /// growth off. Clients offer files only while this is true
    pub attachments: bool,
    /// Largest plaintext file a client may attach, in bytes. Absent while
    /// `attachments` is false
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachment_max_size: Option<u64>,
    /// Most files one message may carry. Absent while `attachments` is
    /// false
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachments_per_message: Option<usize>,
    /// Whether clients may offer the owner recovery flow. As configured;
    /// a client reads an absent value (an older server) as false
    pub owner_recovery: bool,
    /// Whether Protected servers can be created and grow. The effective
    /// value: false while anything they need is off
    pub servers: bool,
    /// Most protected text channels in one Protected server
    pub server_max_text_channels: u32,
    /// Sizes a Protected server can be given
    pub server_sizes: Vec<ProtectedServerSizeFeature>,
}

/// # Protected Server Size
#[derive(Serialize, JsonSchema, Debug)]
pub struct ProtectedServerSizeFeature {
    /// Most people seated at once across the whole server
    pub seats: u32,
    /// Devices each of them may use
    pub devices: u32,
}

/// # E2EE Capabilities
#[derive(Serialize, JsonSchema, Debug)]
pub struct E2EEFeature {
    /// Whether a first key publication accepts `split_from` (an install
    /// that shares a device with another install becomes a separate
    /// device). Clients offer the split only when this is true: an older
    /// server would revoke the shared device instead
    pub split_from: bool,
    /// Encrypted-only chats. Always sent by a server that has the setting
    pub only: E2EEOnlyFeature,
    /// Whether this server stores and serves device ledgers (an account's
    /// signed statements about its own devices). The effective value: true
    /// only when E2EE is enabled as well, which is when the ledger routes
    /// answer. A reader that finds it missing must treat it as false and
    /// send no ledger request
    pub device_ledger: bool,
}

/// # Encrypted-only Chats
#[derive(Serialize, JsonSchema, Debug)]
pub struct E2EEOnlyFeature {
    /// Whether accounts can turn the setting on (needs E2EE on this node as
    /// well). Turning it off works either way
    pub available: bool,
    /// Whether the server refuses unencrypted messages for accounts and
    /// groups that have it
    pub enforced: bool,
}

/// # Passkeys
///
/// What this node offers, not what its config asks for: every field is
/// false while passkeys are off or their configuration is refused.
#[derive(Serialize, JsonSchema, Debug, PartialEq)]
pub struct PasskeysFeature {
    /// Whether passkey sign-in, adding and removing passkeys, and confirming
    /// with a passkey are on
    pub available: bool,
    /// Whether an account can be created with a passkey
    pub signup: bool,
    /// Whether such an account can be created without an email address
    pub signup_without_email: bool,
    /// Whether a passkey can unlock the encrypted backup
    pub backup_unlock: bool,
}

/// The passkey advert for `[features.passkeys]`.
///
/// `usable` is the verifier's own answer for this config
/// (`util::passkey::assert_available`), so the advert never offers what
/// every passkey route would refuse. Nothing is advertised without it,
/// whatever the config asks for. The relying party id, the origin list and
/// the hourly and daily caps stay on the server.
pub fn passkeys_feature(
    passkeys: &revolt_config::PasskeyFeatures,
    usable: bool,
) -> PasskeysFeature {
    let available = usable && passkeys.available;
    let signup = available && passkeys.signup;

    PasskeysFeature {
        available,
        signup,
        // A sign-up without an email is still a sign-up, and a cap of 0
        // (per hour or per day) allows none
        signup_without_email: signup
            && passkeys.signup_without_email
            && passkeys.signup_without_email_per_hour > 0
            && passkeys.signup_without_email_per_day > 0,
        backup_unlock: available && passkeys.backup_unlock,
    }
}

/// # Guest Access
#[derive(Serialize, JsonSchema, Debug)]
pub struct GuestsFeature {
    /// Whether guest access is on for this node. Its limits and counters
    /// stay on the server
    pub enabled: bool,
}

/// # Voice Channel Encryption Modes
#[derive(Serialize, JsonSchema, Debug)]
pub struct VoiceE2eeModeFeature {
    /// Whether a voice channel's encryption mode and its guest toggle can
    /// be set on this node. A mode that is already stored is enforced
    /// either way
    pub enabled: bool,
    /// Lowest app level that may show the controls. Never below 2
    pub client_level: u32,
}

/// Lowest `client_level` this server ever advertises
const MIN_ADVERTISED_VOICE_MODE_LEVEL: u32 = 2;

/// The `client_level` to advertise for the configured one. The level 1 app
/// build shows the settings only and has none of the in-call half, so it
/// must never be lit in production: anything below 2 is advertised as 2.
pub fn advertised_voice_mode_level(configured: u32) -> u32 {
    configured.max(MIN_ADVERTISED_VOICE_MODE_LEVEL)
}

/// # Feature Configuration
#[derive(Serialize, JsonSchema, Debug)]
pub struct RevoltFeatures {
    /// hCaptcha configuration
    pub captcha: CaptchaFeature,
    /// Whether email verification is enabled
    pub email: bool,
    /// Whether Google OAuth login is enabled
    pub oauth_google: bool,
    /// Whether Sign in with Apple login is enabled
    pub oauth_apple: bool,
    /// Whether Twitch channel linking is enabled
    pub oauth_twitch: bool,
    /// Whether YouTube channel linking is enabled
    pub oauth_youtube: bool,
    /// Whether Kick channel linking is enabled
    pub oauth_kick: bool,
    /// Whether importing a server from Discord is enabled
    pub import_discord: bool,
    /// When the optional sticker-import step is available, the Discord
    /// application id of the importer bot (the client builds the bot-invite
    /// URL from it). Absent when the bot upgrade is not configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import_discord_stickers: Option<String>,
    /// Import sources other than Discord that are ready on this node
    pub import_sources: ImportSourcesFeature,
    /// Whether remote desktop control during screen share is enabled
    pub remote_control: bool,
    /// Whether encrypted calls are allowed on iOS (kill switch). Always
    /// sent; a reader that finds it missing must treat it as true
    #[serde(default = "revolt_config::default_ios_call_e2ee")]
    pub ios_call_e2ee: bool,
    /// Whether this server keeps message status (delivered / opened marks)
    /// in 1:1 direct messages: the `features.message_status` kill switch,
    /// off by default. A reader that finds it missing must treat it as
    /// false and offer nothing
    pub message_status: bool,
    /// Whether this server is invite only
    pub invite_only: bool,
    /// File server service configuration
    pub autumn: Feature,
    /// Proxy service configuration
    pub january: Feature,
    /// Voice server configuration
    pub livekit: VoiceFeature,
    /// Limits
    pub limits: LimitsConfig,
    /// Legal links
    pub legal_links: LegalLinks,
    /// Server boost configuration
    pub boosts: BoostsFeature,
    /// Protected channels configuration
    pub protected_channels: ProtectedChannelsFeature,
    /// E2EE server capabilities
    pub e2ee: E2EEFeature,
    /// Prot configuration
    pub prot: ProtFeature,
    /// Passkeys. Always sent by a server that has them; a reader that finds
    /// it missing must treat every field as false
    pub passkeys: PasskeysFeature,
    /// Guest access. Always sent by a server that has it; a reader that
    /// finds it missing must treat it as off
    pub guests: GuestsFeature,
    /// Voice channel encryption modes. Always sent by a server that has
    /// them; a reader that finds it missing must treat it as off
    pub voice_e2ee_mode: VoiceE2eeModeFeature,
    /// Whether this server stores and enforces timed (disappearing) messages
    /// in 1:1 direct messages (`ephemeral` on send): the
    /// `features.ephemeral_dm` kill switch, off by default. A reader that
    /// finds it missing must treat it as false (an older server would ignore
    /// the field and keep the message)
    pub ephemeral_dm: bool,
}

/// # Limits For Users
#[derive(Serialize, JsonSchema, Debug)]
pub struct LimitsConfig {
    /// Global Limits
    pub global: GlobalLimits,
    /// New User Limits
    pub new_user: UserLimits,
    /// Default User Limits
    pub default: UserLimits,
    /// Limits for accounts with the upload perk (the default limits with the perk's upload sizes laid over them)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub perk: Option<UserLimits>,
}

/// # Legal links
#[derive(Serialize, JsonSchema, Debug)]
pub struct LegalLinks {
    /// Terms of Service URL
    pub terms_of_service: String,
    /// Privacy Policy URL
    pub privacy_policy: String,
    /// Guidelines URL
    pub guidelines: String,
    /// Take It Down page URL; left out when the node has none
    #[serde(skip_serializing_if = "String::is_empty")]
    pub take_it_down: String,
}

/// # Global limits
#[derive(Serialize, JsonSchema, Debug)]
pub struct GlobalLimits {
    /// max group size
    group_size: i64,
    /// max message embeds
    message_embeds: i64,
    /// max replies
    message_replies: i64,
    /// max reactions per message
    message_reactions: i64,
    /// max server emoji
    server_emoji: i64,
    /// max server roles
    server_roles: i64,
    /// max server channels
    server_channels: i64,
    body_limit_size: i64,

    /// restrict server creation to these users.
    /// if blank, all users can create servers
    pub restrict_server_creation: Vec<String>,
    /// New user hours
    new_user_hours: i64,
}

/// # User Limits
#[derive(Serialize, JsonSchema, Debug)]
pub struct UserLimits {
    /// Max Outgoing Friend Requests
    pub outgoing_friend_requests: i64,
    /// Max Owned Bots
    pub bots: i64,
    /// Max message content length
    pub message_length: i64,
    /// max message attachments
    pub message_attachments: i64,
    /// max servers
    pub servers: i64,
    /// max audio quality
    pub voice_quality: i64,
    /// video streaming enabled
    pub video: bool,
    /// max video resolution (vertical, horizontal)
    pub video_resolution: [i64; 2],
    /// min/max aspect ratios
    pub video_aspect_ratio: [f64; 2],
    pub file_upload_size_limits: HashMap<String, usize>,
}

impl UserLimits {
    fn from_feature_limits(fl: revolt_config::FeaturesLimits) -> UserLimits {
        UserLimits {
            outgoing_friend_requests: fl.outgoing_friend_requests as i64,
            bots: fl.bots as i64,
            message_length: fl.message_length as i64,
            message_attachments: fl.message_attachments as i64,
            servers: fl.servers as i64,
            voice_quality: fl.voice_quality as i64,
            video: fl.video,
            video_resolution: [fl.video_resolution[0] as i64, fl.video_resolution[1] as i64],
            video_aspect_ratio: [
                fl.video_aspect_ratio[0] as f64,
                fl.video_aspect_ratio[1] as f64,
            ],
            file_upload_size_limits: fl.file_upload_size_limit,
        }
    }
}

/// # Build Information
#[derive(Serialize, JsonSchema, Debug)]
pub struct BuildInformation {
    /// Commit Hash
    pub commit_sha: String,
    /// Commit Timestamp
    pub commit_timestamp: String,
    /// Git Semver
    pub semver: String,
    /// Git Origin URL
    pub origin_url: String,
    /// Build Timestamp
    pub timestamp: String,
}

/// # Server Configuration
#[derive(Serialize, JsonSchema, Debug)]
pub struct RevoltConfig {
    /// Sloga API Version
    pub revolt: String,
    /// Features enabled on this Sloga node
    pub features: RevoltFeatures,
    /// WebSocket URL
    pub ws: String,
    /// URL pointing to the client serving this node
    pub app: String,
    /// Web Push VAPID public key
    pub vapid: String,
    /// Build information
    pub build: BuildInformation,
}

/// # Query Node
///
/// Fetch the server configuration for this Sloga instance.
#[openapi(tag = "Core")]
#[get("/")]
pub async fn root() -> Result<Json<RevoltConfig>> {
    // Asked of the verifier and not read from the config: with a refused
    // rp_id or origin list every passkey route answers FeatureDisabled, and
    // the advert has to say the same
    let passkeys_usable = crate::util::passkey::assert_available().await.is_ok();

    Ok(Json(root_config(config().await, passkeys_usable)))
}

/// The body of `GET /` for a config. Kept apart from the route so tests can
/// check the wire shape without a database.
///
/// `passkeys_usable`: see [`passkeys_feature`].
pub fn root_config(config: Settings, passkeys_usable: bool) -> RevoltConfig {
    // Same overlay as `User::limits()`, so the advertised perk limits always
    // match the enforced ones.
    let perk = config.features.limits.perk.as_ref().map(|p| {
        let mut fl = config.features.limits.default.clone();
        for (tag, size) in &p.file_upload_size_limit {
            fl.file_upload_size_limit.insert(tag.clone(), *size);
        }

        UserLimits::from_feature_limits(fl)
    });

    // Built before the literal below, which moves fields out of `config`
    let prot = prot_feature(&config);
    let passkeys = passkeys_feature(&config.features.passkeys, passkeys_usable);

    // Autumn's own gate (`flag_gate`, design 7.1): E2EE and the files flag,
    // never the growth flag. The limits ride with it
    let protected_attachments =
        config.features.e2ee_enabled && config.features.protected_channels.attachments;

    // The one gate the routes ask
    let protected_servers = config.features.can_create_protected_servers();
    let protected_server_sizes = config
        .features
        .protected_channels
        .server_sizes
        .iter()
        .map(|size| ProtectedServerSizeFeature {
            seats: size.seats,
            devices: size.devices,
        })
        .collect();

    RevoltConfig {
        revolt: env!("CARGO_PKG_VERSION").to_string(),
        features: RevoltFeatures {
            captcha: CaptchaFeature {
                enabled: !config.api.security.captcha.hcaptcha_key.is_empty(),
                key: config.api.security.captcha.hcaptcha_sitekey.clone(),
            },
            email: !config.api.smtp.host.is_empty(),
            oauth_google: config.api.oauth.google.enabled,
            oauth_apple: config.api.oauth.apple.enabled,
            oauth_twitch: config.api.oauth.twitch.enabled,
            oauth_youtube: config.api.oauth.youtube.enabled,
            oauth_kick: config.api.oauth.kick.enabled,
            import_discord: config.api.import.discord.enabled,
            // The client_id is public by nature (it appears verbatim in the
            // bot-invite URL); the bot token never leaves the server.
            import_discord_stickers: config
                .api
                .import
                .discord
                .stickers_enabled()
                .then(|| config.api.import.discord.client_id.clone()),
            import_sources: import_sources_feature(&config),
            // Unlike the flags above (per-service config), this comes from
            // `features` — the real Features flags are otherwise not
            // surfaced in RevoltFeatures at all, so this is net-new
            // plumbing, not a mirror of an existing pattern.
            remote_control: config.features.remote_control,
            ios_call_e2ee: config.features.ios_call_e2ee,
            message_status: config.features.message_status,
            invite_only: config.api.registration.invite_only,
            autumn: Feature {
                enabled: !config.hosts.autumn.is_empty(),
                url: config.hosts.autumn.clone(),
            },
            january: Feature {
                enabled: !config.hosts.january.is_empty(),
                url: config.hosts.january.clone(),
            },
            livekit: VoiceFeature {
                enabled: !config.hosts.livekit.is_empty(),
                nodes: config
                    .api
                    .livekit
                    .nodes
                    .iter()
                    .filter(|(_, node)| !node.private)
                    .map(|(name, value)| VoiceNode {
                        name: name.clone(),
                        lat: value.lat,
                        lon: value.lon,
                        public_url: config
                            .hosts
                            .livekit
                            .get(name)
                            .expect("Missing corresponding host for voice node")
                            .clone(),
                    })
                    .collect(),
                // The length after the shared rule, never the raw setting: a
                // zero there would tell every client to stop ringing at once
                call_ring_duration: revolt_config::effective_call_ring_secs(
                    config.api.livekit.call_ring_duration,
                ),
            },
            limits: LimitsConfig {
                global: GlobalLimits {
                    group_size: config.features.limits.global.group_size as i64,
                    message_embeds: config.features.limits.global.message_embeds as i64,
                    message_replies: config.features.limits.global.message_replies as i64,
                    message_reactions: config.features.limits.global.message_reactions as i64,
                    server_emoji: config.features.limits.global.server_emoji as i64,
                    server_roles: config.features.limits.global.server_roles as i64,
                    server_channels: config.features.limits.global.server_channels as i64,
                    body_limit_size: config.features.limits.global.body_limit_size as i64,
                    restrict_server_creation: config
                        .features
                        .limits
                        .global
                        .restrict_server_creation,
                    new_user_hours: config.features.limits.global.new_user_hours as i64,
                },
                new_user: UserLimits::from_feature_limits(config.features.limits.new_user),
                default: UserLimits::from_feature_limits(config.features.limits.default),
                perk,
            },
            legal_links: LegalLinks {
                terms_of_service: config.features.legal_links.terms_of_service,
                privacy_policy: config.features.legal_links.privacy_policy,
                guidelines: config.features.legal_links.guidelines,
                take_it_down: config.features.legal_links.take_it_down,
            },
            boosts: BoostsFeature {
                enabled: config.features.boosts.enabled,
                purchases_enabled: config.features.boosts.purchases_enabled,
                tier_thresholds: config.features.boosts.tier_thresholds,
            },
            // The effective flag (design 7.1): growth also needs E2EE, so the
            // advert never offers protecting a channel the gates would refuse
            protected_channels: ProtectedChannelsFeature {
                enabled: config.features.e2ee_enabled && config.features.protected_channels.enabled,
                default_device_cap: config.features.protected_channels.default_device_cap,
                // As configured: protect and the seat PUT read the same key
                formats_v2: config.features.protected_channels.formats_v2,
                // As configured: the history-link PUT, protect and the wipe
                // read the same key
                history_setting: config.features.protected_channels.history_setting,
                // As configured: the iPhone client gate combines it with
                // `enabled` itself
                ios: config.features.protected_channels.ios,
                attachments: protected_attachments,
                attachment_max_size: protected_attachments.then_some(PROTECTED_ATTACHMENT_MAX_SIZE),
                attachments_per_message: protected_attachments
                    .then_some(MAX_FILES_PER_PROTECTED_MESSAGE),
                // As configured: the remote off switch of the client's
                // recovery flow; no route reads it
                owner_recovery: config.features.protected_channels.owner_recovery,
                servers: protected_servers,
                server_max_text_channels: config
                    .features
                    .protected_channels
                    .server_max_text_channels,
                server_sizes: protected_server_sizes,
            },
            e2ee: E2EEFeature {
                // A capability of this build, not a setting
                split_from: true,
                // The effective switch, like protected channels above: the
                // route refuses turning it on while E2EE is off
                only: E2EEOnlyFeature {
                    available: config.features.e2ee_enabled && config.features.e2ee.only_available,
                    enforced: config.features.e2ee.only_enforced,
                },
                // The effective switch as well: the ledger routes answer
                // FeatureDisabled unless E2EE and the ledger are both on
                device_ledger: config.features.e2ee_enabled && config.features.e2ee.device_ledger,
            },
            prot,
            passkeys,
            // As configured, and only the switch: the lifetime, the captcha
            // requirement and the caps are never advertised
            guests: GuestsFeature {
                enabled: config.features.guests.enabled,
            },
            // The switch as configured; the level after the floor, never
            // the raw setting
            voice_e2ee_mode: VoiceE2eeModeFeature {
                enabled: config.features.voice_e2ee_mode.enabled,
                client_level: advertised_voice_mode_level(
                    config.features.voice_e2ee_mode.client_level,
                ),
            },
            // The kill switch as configured: off, the send refuses every
            // timer, and a client that reads false never offers one
            ephemeral_dm: config.features.ephemeral_dm,
        },
        ws: config.hosts.events,
        app: config.hosts.app,
        vapid: config.pushd.vapid.public_key,
        build: BuildInformation {
            commit_sha: option_env!("VERGEN_GIT_SHA")
                .unwrap_or_else(|| "<failed to generate>")
                .to_string(),
            commit_timestamp: option_env!("VERGEN_GIT_COMMIT_TIMESTAMP")
                .unwrap_or_else(|| "<failed to generate>")
                .to_string(),
            semver: option_env!("VERGEN_GIT_SEMVER")
                .unwrap_or_else(|| "<failed to generate>")
                .to_string(),
            origin_url: option_env!("GIT_ORIGIN_URL")
                .unwrap_or_else(|| "<failed to generate>")
                .to_string(),
            timestamp: option_env!("VERGEN_BUILD_TIMESTAMP")
                .unwrap_or_else(|| "<failed to generate>")
                .to_string(),
        },
    }
}

#[cfg(test)]
mod test {
    use crate::rocket;
    use rocket::http::Status;

    #[test]
    fn hello_world() {
        crate::util::test::rt().block_on(hello_world_case())
    }

    async fn hello_world_case() {
        let harness = crate::util::test::TestHarness::new().await;
        let response = harness.client.get("/").dispatch().await;
        assert_eq!(response.status(), Status::Ok);
    }

    #[test]
    fn hello_world_concurrent() {
        crate::util::test::rt().block_on(hello_world_concurrent_case())
    }

    async fn hello_world_concurrent_case() {
        let harness = crate::util::test::TestHarness::new().await;
        let response = harness.client.get("/").dispatch().await;
        assert_eq!(response.status(), Status::Ok);
    }

    /// The node's own config with Stoat fully ready
    fn ready_settings() -> revolt_config::Settings {
        let mut config = crate::util::test::rt().block_on(revolt_config::config());
        let import = &mut config.api.import;
        import.challenge_secret = "secret".to_string();
        import.stoat.enabled = true;
        import.stoat.api_url = "https://api.stoat.chat".to_string();
        import.stoat.app_url = "https://stoat.chat".to_string();
        import.stoat.cdn_url = "https://cdn.stoatusercontent.com".to_string();
        import.stoat.bot_id = "01BOT".to_string();
        import.stoat.bot_token = "token".to_string();
        import.fluxer = import.stoat.clone();
        config
    }

    fn import_sources_json(config: &revolt_config::Settings) -> serde_json::Value {
        serde_json::to_value(super::import_sources_feature(config)).unwrap()
    }

    #[test]
    fn import_sources_advertises_stoat_when_ready() {
        let config = ready_settings();
        assert!(config.api.import.stoat_ready());
        // Fluxer is fully configured but stays out: `01BOT` is not a Fluxer
        // bot id, so no add-bot link can be built
        assert!(config.api.import.fluxer_ready());
        assert_eq!(
            import_sources_json(&config),
            serde_json::json!({ "stoat": { "add_bot_url": "https://stoat.chat/bot/01BOT" } })
        );

        let mut config = ready_settings();
        config.api.import.stoat.app_url = "https://stoat.chat//".to_string();
        assert_eq!(
            import_sources_json(&config),
            serde_json::json!({ "stoat": { "add_bot_url": "https://stoat.chat/bot/01BOT" } }),
            "trailing slashes on app_url are trimmed"
        );
    }

    #[test]
    fn import_sources_is_an_empty_object_when_dark() {
        type Darken = fn(&mut revolt_config::Settings);
        let cases: [(&str, Darken); 8] = [
            ("disabled", |c| c.api.import.stoat.enabled = false),
            ("no challenge secret", |c| {
                c.api.import.challenge_secret.clear()
            }),
            ("no bot token", |c| c.api.import.stoat.bot_token.clear()),
            ("no bot id", |c| c.api.import.stoat.bot_id.clear()),
            // Ready for the read path, but the client cannot build the link
            ("no app url", |c| c.api.import.stoat.app_url.clear()),
            // The client refuses plain HTTP, so the import could never run
            ("http api url", |c| {
                c.api.import.stoat.api_url = "http://api.stoat.chat".to_string()
            }),
            ("no api url", |c| c.api.import.stoat.api_url.clear()),
            ("api url without a scheme", |c| {
                c.api.import.stoat.api_url = "api.stoat.chat".to_string()
            }),
        ];
        for (name, darken) in cases {
            let mut config = ready_settings();
            darken(&mut config);
            assert_eq!(
                import_sources_json(&config),
                serde_json::json!({}),
                "stoat advertised with {name}"
            );
        }
    }

    /// `GET /` carries exactly what the builder produces for the node's
    /// config, under `features`
    #[test]
    fn root_serves_import_sources() {
        crate::util::test::rt().block_on(root_serves_import_sources_case())
    }

    async fn root_serves_import_sources_case() {
        let harness = crate::util::test::TestHarness::new().await;
        let response = harness.client.get("/").dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let body: serde_json::Value =
            serde_json::from_str(&response.into_string().await.unwrap()).unwrap();
        let config = revolt_config::config().await;
        let expected = import_sources_json(&config);
        assert!(expected.is_object());
        assert_eq!(body["features"]["import_sources"], expected);

        // The test node's Fluxer source is not ready, so `GET /` leaves it out
        assert!(!super::ImportSource::Fluxer.ready(&config.api.import));
        assert!(body["features"]["import_sources"].get("fluxer").is_none());
    }

    const FLUXER_BOT_ID: &str = "1560481642991071233";

    #[test]
    fn fluxer_add_bot_url_appends_the_authorize_route() {
        let expected = format!(
            "https://api.fluxer.app/v1/oauth2/authorize?client_id={FLUXER_BOT_ID}&scope=bot&permissions=8"
        );
        for api_url in [
            "https://api.fluxer.app",
            "https://api.fluxer.app/",
            "https://api.fluxer.app//",
        ] {
            assert_eq!(
                super::fluxer_add_bot_url(api_url, FLUXER_BOT_ID).as_deref(),
                Some(expected.as_str()),
                "{api_url}"
            );
        }

        // A path prefix on the base is kept, not replaced
        for api_url in ["https://x.test/api", "https://x.test/api/"] {
            assert_eq!(
                super::fluxer_add_bot_url(api_url, "42").as_deref(),
                Some("https://x.test/api/v1/oauth2/authorize?client_id=42&scope=bot&permissions=8"),
                "{api_url}"
            );
        }
    }

    #[test]
    fn fluxer_add_bot_url_rejects_bad_input() {
        for bot_id in [
            "",
            "01BOT",
            "123&scope=admin",
            "123#x",
            "123/../x",
            " 123",
            "123 ",
            "+123",
            "-123",
        ] {
            assert_eq!(
                super::fluxer_add_bot_url("https://api.fluxer.app", bot_id),
                None,
                "bot_id {bot_id:?}"
            );
        }

        for api_url in [
            "http://api.fluxer.app",
            "",
            "api.fluxer.app",
            "ftp://api.fluxer.app",
            "https://",
            "https://user:pw@api.fluxer.app",
            "https://user@api.fluxer.app",
            "https://api.fluxer.app/?x=1",
            "https://api.fluxer.app/#x",
        ] {
            assert_eq!(
                super::fluxer_add_bot_url(api_url, FLUXER_BOT_ID),
                None,
                "api_url {api_url:?}"
            );
        }
    }

    /// The node's own config with Fluxer configured the way the operator
    /// would: digit bot id, default `https://` API URL
    fn fluxer_ready_settings() -> revolt_config::Settings {
        let mut config = crate::util::test::rt().block_on(revolt_config::config());
        let import = &mut config.api.import;
        import.challenge_secret = "secret".to_string();
        import.fluxer.enabled = true;
        import.fluxer.api_url = "https://api.fluxer.app".to_string();
        import.fluxer.bot_id = FLUXER_BOT_ID.to_string();
        import.fluxer.bot_token = "token".to_string();
        config
    }

    #[test]
    fn import_sources_leaves_fluxer_out_when_not_ready() {
        type Darken = fn(&mut revolt_config::Settings);
        let cases: [(&str, Darken); 6] = [
            ("disabled", |c| c.api.import.fluxer.enabled = false),
            ("no bot token", |c| c.api.import.fluxer.bot_token.clear()),
            ("no challenge secret", |c| {
                c.api.import.challenge_secret.clear()
            }),
            ("http api url", |c| {
                c.api.import.fluxer.api_url = "http://api.fluxer.app".to_string()
            }),
            // Ready for the read path, but the link cannot be built
            ("non-digit bot id", |c| {
                c.api.import.fluxer.bot_id = "01BOT".to_string()
            }),
            ("credentials in api url", |c| {
                c.api.import.fluxer.api_url = "https://u:p@api.fluxer.app".to_string()
            }),
        ];
        for (name, darken) in cases {
            let mut config = fluxer_ready_settings();
            darken(&mut config);
            assert!(
                import_sources_json(&config).get("fluxer").is_none(),
                "fluxer advertised with {name}"
            );
        }
    }

    #[test]
    fn fluxer_advertised_when_ready() {
        let config = fluxer_ready_settings();
        assert!(config.api.import.fluxer_ready());
        assert!(super::ImportSource::Fluxer.ready(&config.api.import));

        assert_eq!(
            import_sources_json(&config)["fluxer"],
            serde_json::json!({
                "add_bot_url": "https://api.fluxer.app/v1/oauth2/authorize?client_id=1560481642991071233&scope=bot&permissions=8"
            })
        );
    }

    /// Device cap set by every advert case, distinct from the default (5) so
    /// the test proves the configured value is the one advertised
    const ADVERT_DEVICE_CAP: u32 = 7;

    /// The protected channels advert of `GET /` as raw JSON, so the
    /// assertions cover the wire shape, not the typed struct
    async fn fetch_protected_channels_advert() -> serde_json::Map<String, serde_json::Value> {
        let harness = crate::util::test::TestHarness::new().await;
        let response = harness.client.get("/").dispatch().await;
        assert_eq!(response.status(), Status::Ok);

        let body: serde_json::Value =
            serde_json::from_str(&response.into_string().await.expect("body")).expect("json");
        body["features"]["protected_channels"]
            .as_object()
            .expect("protected_channels object")
            .clone()
    }

    /// Sets both flags, `formats_v2`, `history_setting`, `ios` (and the
    /// device cap) explicitly, then fetches the root and checks the
    /// protected channels advert. Every case is its own `#[test]`:
    /// `overwrite_config` runs once per process (nextest)
    async fn protected_channels_advert_case(
        e2ee: bool,
        enabled: bool,
        advertised: bool,
        formats_v2: bool,
        history_setting: bool,
        ios: bool,
    ) {
        revolt_config::overwrite_config(|settings| {
            settings.features.e2ee_enabled = e2ee;
            settings.features.protected_channels.enabled = enabled;
            settings.features.protected_channels.default_device_cap = ADVERT_DEVICE_CAP;
            settings.features.protected_channels.formats_v2 = formats_v2;
            settings.features.protected_channels.history_setting = history_setting;
            settings.features.protected_channels.ios = ios;
            settings.features.protected_channels.attachments = false;
        })
        .await;

        let advert = fetch_protected_channels_advert().await;

        // `attachments` is always sent; its two limits only while it is true
        assert_eq!(advert.len(), 10, "advert fields: {advert:?}");
        assert_eq!(
            advert["attachments"].as_bool(),
            Some(false),
            "advert: {advert:?}"
        );
        assert_eq!(
            advert["formats_v2"].as_bool(),
            Some(formats_v2),
            "advert: {:?}",
            advert
        );
        assert_eq!(advert["enabled"].as_bool(), Some(advertised));
        assert_eq!(
            advert["default_device_cap"].as_u64(),
            Some(ADVERT_DEVICE_CAP as u64)
        );
        assert_eq!(
            advert["history_setting"].as_bool(),
            Some(history_setting),
            "advert: {advert:?}"
        );
        assert_eq!(advert["ios"].as_bool(), Some(ios), "advert: {advert:?}");
    }

    /// The message status advert is the kill switch's value: on in the test
    /// config, off when the setting is off.
    ///
    /// Control: the advert hard-coded to true.
    #[test]
    fn root_advertises_message_status() {
        crate::util::test::rt().block_on(async {
            let config = revolt_config::config().await;
            assert!(config.features.message_status, "on in Revolt.test.toml");
            let body = serde_json::to_value(super::root_config(config.clone(), false)).unwrap();
            assert_eq!(body["features"]["message_status"], serde_json::json!(true));

            let mut off = config;
            off.features.message_status = false;
            let body = serde_json::to_value(super::root_config(off, false)).unwrap();
            assert_eq!(body["features"]["message_status"], serde_json::json!(false));
        })
    }

    /// Protected servers are advertised only while every switch they need is
    /// on; the limit and the sizes are always sent, as configured.
    ///
    /// Control: `servers` read from its own key alone.
    #[test]
    fn root_advertises_protected_servers_only_with_every_switch_on() {
        crate::util::test::rt().block_on(async {
            let mut on = revolt_config::config().await;
            on.features.e2ee_enabled = true;
            on.features.media_e2ee_enabled = true;
            let protected = &mut on.features.protected_channels;
            protected.enabled = true;
            protected.formats_v2 = true;
            protected.history_setting = true;
            protected.servers = true;
            protected.server_max_text_channels = 7;
            protected.server_sizes = vec![
                revolt_config::ProtectedServerSize {
                    seats: 10,
                    devices: 3,
                },
                revolt_config::ProtectedServerSize {
                    seats: 25,
                    devices: 4,
                },
            ];

            let advert = |config: revolt_config::Settings| {
                let body = serde_json::to_value(super::root_config(config, false)).unwrap();
                body["features"]["protected_channels"].clone()
            };
            let answer = advert(on.clone());
            assert_eq!(answer["servers"], serde_json::json!(true));

            type Darken = fn(&mut revolt_config::Settings);
            let cases: [(&str, Darken); 6] = [
                ("servers", |c| c.features.protected_channels.servers = false),
                ("enabled", |c| c.features.protected_channels.enabled = false),
                ("formats_v2", |c| {
                    c.features.protected_channels.formats_v2 = false
                }),
                ("history_setting", |c| {
                    c.features.protected_channels.history_setting = false
                }),
                ("e2ee_enabled", |c| c.features.e2ee_enabled = false),
                ("media_e2ee_enabled", |c| {
                    c.features.media_e2ee_enabled = false
                }),
            ];
            for (name, darken) in cases {
                let mut config = on.clone();
                darken(&mut config);
                let answer = advert(config);
                assert_eq!(answer["servers"], serde_json::json!(false), "{}", name);
                assert_eq!(answer["server_max_text_channels"], 7, "{}", name);
                assert_eq!(
                    answer["server_sizes"],
                    serde_json::json!([
                        { "seats": 10, "devices": 3 },
                        { "seats": 25, "devices": 4 },
                    ]),
                    "{}",
                    name
                );
            }
        })
    }

    /// The test config sets neither S4 key on (and names no `ios` at all),
    /// so both advertise false: the advert defaults to off
    #[test]
    fn protected_channels_advert_defaults_history_setting_and_ios_off() {
        crate::util::test::rt().block_on(async {
            let advert = fetch_protected_channels_advert().await;
            assert_eq!(advert.len(), 10, "advert fields: {advert:?}");
            assert_eq!(
                advert["history_setting"].as_bool(),
                Some(false),
                "advert: {advert:?}"
            );
            assert_eq!(advert["ios"].as_bool(), Some(false), "advert: {advert:?}");
        })
    }

    /// The test config names no `owner_recovery`, so the advert carries the
    /// default: on
    #[test]
    fn protected_channels_advert_defaults_owner_recovery_on() {
        crate::util::test::rt().block_on(async {
            let advert = fetch_protected_channels_advert().await;
            assert_eq!(
                advert["owner_recovery"].as_bool(),
                Some(true),
                "advert: {advert:?}"
            );
        })
    }

    /// `owner_recovery` is the configured flag: off is advertised as off,
    /// and it moves nothing else in the advert
    #[test]
    fn protected_channels_advert_carries_owner_recovery_off() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.protected_channels.owner_recovery = false;
            })
            .await;

            let advert = fetch_protected_channels_advert().await;
            assert_eq!(advert.len(), 10, "advert fields: {advert:?}");
            assert_eq!(
                advert["owner_recovery"].as_bool(),
                Some(false),
                "advert: {advert:?}"
            );
            assert_eq!(advert["enabled"].as_bool(), Some(true), "advert: {advert:?}");
        })
    }

    /// `owner_recovery` is advertised as configured, not ANDed with growth
    /// or E2EE: a recovery never grows a channel
    #[test]
    fn protected_channels_advert_carries_owner_recovery_with_growth_off() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.e2ee_enabled = false;
                settings.features.protected_channels.enabled = false;
            })
            .await;

            let advert = fetch_protected_channels_advert().await;
            assert_eq!(advert["enabled"].as_bool(), Some(false), "advert: {advert:?}");
            assert_eq!(
                advert["owner_recovery"].as_bool(),
                Some(true),
                "advert: {advert:?}"
            );
        })
    }

    /// 7.1 "S4" root advert: `history_setting` is the configured flag, and
    /// it does not move `ios`
    #[test]
    fn protected_channels_advert_carries_history_setting() {
        crate::util::test::rt().block_on(protected_channels_advert_case(
            true, true, true, false, true, false,
        ))
    }

    /// S8-O5: `ios` is the configured flag, and it does not move
    /// `history_setting`
    #[test]
    fn protected_channels_advert_carries_ios() {
        crate::util::test::rt().block_on(protected_channels_advert_case(
            true, true, true, false, false, true,
        ))
    }

    /// Both are advertised as configured, not ANDed with growth or E2EE:
    /// the clients combine them with `enabled` themselves
    #[test]
    fn protected_channels_advert_carries_history_setting_and_ios_with_growth_off() {
        crate::util::test::rt().block_on(protected_channels_advert_case(
            false, false, false, false, true, true,
        ))
    }

    #[test]
    fn protected_channels_advert_with_e2ee_on_and_enabled_on() {
        crate::util::test::rt().block_on(protected_channels_advert_case(
            true, true, true, false, false, false,
        ))
    }

    #[test]
    fn protected_channels_advert_with_e2ee_on_and_enabled_off() {
        crate::util::test::rt().block_on(protected_channels_advert_case(
            true, false, false, false, false, false,
        ))
    }

    #[test]
    fn protected_channels_advert_with_e2ee_off_and_enabled_on() {
        crate::util::test::rt().block_on(protected_channels_advert_case(
            false, true, false, false, false, false,
        ))
    }

    #[test]
    fn protected_channels_advert_with_e2ee_off_and_enabled_off() {
        crate::util::test::rt().block_on(protected_channels_advert_case(
            false, false, false, false, false, false,
        ))
    }

    /// 7.2 "Root advert" (#206): `formats_v2` is the configured flag
    #[test]
    fn protected_channels_advert_carries_formats_v2() {
        crate::util::test::rt().block_on(protected_channels_advert_case(
            true, true, true, true, false, false,
        ))
    }

    /// `formats_v2` is advertised as configured even with growth off: it
    /// also governs the revocation hook, which runs with growth off (#219)
    #[test]
    fn protected_channels_advert_carries_formats_v2_with_growth_off() {
        crate::util::test::rt().block_on(protected_channels_advert_case(
            false, false, false, true, false, false,
        ))
    }

    /// Sets E2EE, growth and `attachments` explicitly, then fetches the
    /// protected channels advert. Every case is its own `#[test]`:
    /// `overwrite_config` runs once per process (nextest)
    async fn protected_channels_attachments_advert(
        e2ee: bool,
        enabled: bool,
        attachments: bool,
    ) -> serde_json::Map<String, serde_json::Value> {
        revolt_config::overwrite_config(|settings| {
            settings.features.e2ee_enabled = e2ee;
            settings.features.protected_channels.enabled = enabled;
            settings.features.protected_channels.attachments = attachments;
        })
        .await;

        fetch_protected_channels_advert().await
    }

    /// `attachments` false, and neither limit on the wire
    fn assert_no_attachments_advertised(advert: &serde_json::Map<String, serde_json::Value>) {
        assert_eq!(
            advert["attachments"].as_bool(),
            Some(false),
            "advert: {advert:?}"
        );
        assert!(
            !advert.contains_key("attachment_max_size"),
            "advert: {advert:?}"
        );
        assert!(
            !advert.contains_key("attachments_per_message"),
            "advert: {advert:?}"
        );
        assert_eq!(advert.len(), 10, "advert fields: {advert:?}");
    }

    /// `attachments` true, and both limits on the wire
    fn assert_attachments_advertised(advert: &serde_json::Map<String, serde_json::Value>) {
        assert_eq!(
            advert["attachments"].as_bool(),
            Some(true),
            "advert: {advert:?}"
        );
        assert_eq!(
            advert["attachment_max_size"].as_u64(),
            Some(20_971_520),
            "advert: {advert:?}"
        );
        assert_eq!(
            advert["attachments_per_message"].as_u64(),
            Some(5),
            "advert: {advert:?}"
        );
        assert_eq!(advert.len(), 12, "advert fields: {advert:?}");
    }

    /// S3-B0: with the flag off the advert says so and names no limits
    #[test]
    fn protected_channels_advert_attachments_off() {
        crate::util::test::rt().block_on(async {
            let advert = protected_channels_attachments_advert(true, true, false).await;
            assert_eq!(advert["enabled"].as_bool(), Some(true));
            assert_no_attachments_advertised(&advert);
        })
    }

    /// S3-B0: with the flag on the advert carries it and both limits
    #[test]
    fn protected_channels_advert_attachments_on() {
        crate::util::test::rt().block_on(async {
            let advert = protected_channels_attachments_advert(true, true, true).await;
            assert_eq!(advert["enabled"].as_bool(), Some(true));
            assert_attachments_advertised(&advert);
        })
    }

    /// 7.1: never the growth gate. With growth off a protected channel still
    /// takes sends and uploads, so the files are still offered
    #[test]
    fn protected_channels_advert_attachments_on_with_growth_off() {
        crate::util::test::rt().block_on(async {
            let advert = protected_channels_attachments_advert(true, false, true).await;
            assert_eq!(advert["enabled"].as_bool(), Some(false));
            assert_attachments_advertised(&advert);
        })
    }

    /// Growth off changes nothing about the files flag itself: off is off
    #[test]
    fn protected_channels_advert_attachments_off_with_growth_off() {
        crate::util::test::rt().block_on(async {
            let advert = protected_channels_attachments_advert(true, false, false).await;
            assert_eq!(advert["enabled"].as_bool(), Some(false));
            assert_no_attachments_advertised(&advert);
        })
    }

    /// The files flag alone is not enough: with E2EE off no files are offered
    #[test]
    fn protected_channels_advert_attachments_on_with_e2ee_off() {
        crate::util::test::rt().block_on(async {
            let advert = protected_channels_attachments_advert(false, true, true).await;
            assert_eq!(advert["enabled"].as_bool(), Some(false));
            assert_no_attachments_advertised(&advert);
        })
    }

    /// The advertised file size is autumn's own cap. Delta cannot depend on
    /// the autumn crate, so the definition is read from its source; if that
    /// line moves or is rewritten this fails and must be pointed at it again
    #[test]
    fn protected_attachment_max_size_equals_autumns_cap() {
        const AUTUMN: &str = include_str!("../../../services/autumn/src/protected_blobs.rs");
        const DEFINITION: &str = "pub const MAX_PROTECTED_BLOB_PLAINTEXT: u64 = ";

        let found: Vec<&str> = AUTUMN
            .lines()
            .filter_map(|line| line.strip_prefix(DEFINITION))
            .collect();
        assert_eq!(
            found.len(),
            1,
            "autumn's protected_blobs.rs has no single line starting with {DEFINITION:?}"
        );

        let cap: u64 = found[0]
            .strip_suffix(';')
            .expect("autumn's cap is defined on one line")
            .split('*')
            .map(|factor| {
                factor
                    .trim()
                    .replace('_', "")
                    .parse::<u64>()
                    .unwrap_or_else(|error| panic!("autumn's cap {:?}: {error}", found[0]))
            })
            .product();

        assert_eq!(super::PROTECTED_ATTACHMENT_MAX_SIZE, cap);
    }

    /// The node's own config with every Prot switch on and a valid sale
    /// config set explicitly, so a local override file can't change it
    fn prot_settings() -> revolt_config::Settings {
        let mut config = crate::util::test::rt().block_on(revolt_config::config());
        let payments = &mut config.features.payments;
        payments.enabled = true;
        payments.cipher_cap = 1000;
        payments.cipher_sales_close_at = String::new();
        payments.prot_sales_open = true;
        payments.prot_packs = vec![
            revolt_config::ProtPackConfig {
                id: "p5".to_string(),
                cents: 500,
                prot: 500,
            },
            revolt_config::ProtPackConfig {
                id: "p25".to_string(),
                cents: 2500,
                prot: 2600,
            },
        ];
        payments.prot_exact_min_cents = 50;
        payments.prot_exact_max_cents = 50000;
        payments.prot_blocked_countries = vec!["GB".to_string()];
        payments.prot_success_url = "https://app.sloga.gg/settings?prot=success".to_string();
        payments.prot_cancel_url = "https://app.sloga.gg/settings?prot=cancel".to_string();
        payments.prot_shell_return_url = "https://sloga.gg/prot/thanks/".to_string();

        let protection = &mut config.features.boosts.protection;
        protection.enabled = true;
        protection.self_serve_enabled = false;
        protection.cipher_grants_enabled = true;
        protection.wallet_cap = 100000;
        config
    }

    fn prot_json(config: &revolt_config::Settings) -> serde_json::Value {
        serde_json::to_value(super::prot_feature_from(config)).unwrap()
    }

    #[test]
    fn prot_feature_advertises_the_validated_config() {
        assert_eq!(
            prot_json(&prot_settings()),
            serde_json::json!({
                "enabled": true,
                "self_serve_enabled": false,
                "sales_open": true,
                "cipher_grants_enabled": true,
                "packs": [
                    { "id": "p5", "cents": 500, "prot": 500 },
                    { "id": "p25", "cents": 2500, "prot": 2600 },
                ],
                "exact_min_cents": 50,
                "exact_max_cents": 50000,
                "wallet_cap": 100000,
                "tank": {
                    "channel_daily_cost": { "10": 40, "25": 90, "50": 160, "100": 280 },
                    "min_contribution": 50,
                    "min_launch_goal_days": 30,
                    "max_launch_goal_days": 365,
                    "launch_goal_deadline_days": 30,
                    "launch_seat_window_days": 7,
                    "withdraw_cutoff_hours": 48,
                    "contribute_hold_hours": 72,
                    "grace_days": 5,
                    "freeze_days": 25,
                    "deletion_enabled": false,
                },
                "store": {
                    "apple_open": false,
                    "play_open": false,
                    "products": [
                        { "store": "apple", "product_id": "gg.sloga.prot.p5", "prot": 500 },
                        { "store": "apple", "product_id": "gg.sloga.prot.p10", "prot": 1000 },
                        { "store": "apple", "product_id": "gg.sloga.prot.p25", "prot": 2600 },
                        { "store": "apple", "product_id": "gg.sloga.prot.p50", "prot": 5300 },
                        { "store": "apple", "product_id": "gg.sloga.prot.p100", "prot": 11000 },
                        { "store": "play", "product_id": "gg.sloga.prot.p5", "prot": 500 },
                        { "store": "play", "product_id": "gg.sloga.prot.p10", "prot": 1000 },
                        { "store": "play", "product_id": "gg.sloga.prot.p25", "prot": 2600 },
                        { "store": "play", "product_id": "gg.sloga.prot.p50", "prot": 5300 },
                        { "store": "play", "product_id": "gg.sloga.prot.p100", "prot": 11000 },
                    ],
                    "us_web_link": false,
                },
            })
        );

        let mut config = prot_settings();
        config.features.boosts.protection.self_serve_enabled = true;
        assert_eq!(prot_json(&config)["self_serve_enabled"], true);
    }

    #[test]
    fn prot_feature_sales_open_needs_every_switch() {
        type Darken = fn(&mut revolt_config::Settings);
        let cases: [(&str, Darken); 3] = [
            ("payments disabled", |c| c.features.payments.enabled = false),
            ("prot disabled", |c| {
                c.features.boosts.protection.enabled = false
            }),
            ("prot sales closed", |c| {
                c.features.payments.prot_sales_open = false
            }),
        ];
        for (name, darken) in cases {
            let mut config = prot_settings();
            darken(&mut config);
            assert_eq!(prot_json(&config)["sales_open"], false, "{name}");
        }

        // Grants need the master switch too, but not the sale
        let mut config = prot_settings();
        config.features.boosts.protection.enabled = false;
        assert_eq!(prot_json(&config)["cipher_grants_enabled"], false);
        let mut config = prot_settings();
        config.features.payments.enabled = false;
        config.features.payments.prot_sales_open = false;
        assert_eq!(prot_json(&config)["cipher_grants_enabled"], true);
        let mut config = prot_settings();
        config.features.boosts.protection.cipher_grants_enabled = false;
        assert_eq!(prot_json(&config)["cipher_grants_enabled"], false);
    }

    #[test]
    fn prot_feature_is_closed_when_the_prot_config_is_invalid() {
        type Break = fn(&mut revolt_config::Settings);
        let cases: [(&str, Break); 5] = [
            ("pack id without the p prefix", |c| {
                c.features.payments.prot_packs[0].id = "x5".to_string()
            }),
            ("duplicate pack id", |c| {
                c.features.payments.prot_packs[1].id = "p5".to_string()
            }),
            ("exact minimum below 50", |c| {
                c.features.payments.prot_exact_min_cents = 10
            }),
            ("zero wallet cap", |c| {
                c.features.boosts.protection.wallet_cap = 0
            }),
            ("plain http return url", |c| {
                c.features.payments.prot_success_url = "http://app.sloga.gg/".to_string()
            }),
        ];
        for (name, break_config) in cases {
            let mut config = prot_settings();
            break_config(&mut config);
            let json = prot_json(&config);
            assert_eq!(json["sales_open"], false, "{name}");
            assert_eq!(json["cipher_grants_enabled"], false, "{name}");
            assert_eq!(json["packs"], serde_json::json!([]), "{name}");
            // The master switch is advertised as configured, so the wallet
            // page still shows the balance
            assert_eq!(json["enabled"], true, "{name}");
        }
    }

    #[test]
    fn prot_feature_sales_closed_when_the_payments_config_is_invalid() {
        let mut config = prot_settings();
        config.features.payments.cipher_cap = 0;
        let json = prot_json(&config);
        assert_eq!(json["sales_open"], false);
        // Grants and the pack list don't depend on `[features.payments]`
        // validating
        assert_eq!(json["cipher_grants_enabled"], true);
        assert_eq!(json["packs"].as_array().map(Vec::len), Some(2));
    }

    /// The route's advert is built once per process: a later call with a
    /// config that no longer validates still answers the first advert (and
    /// so validates and logs nothing again)
    #[test]
    fn prot_feature_is_built_once_per_process() {
        let config = crate::util::test::rt().block_on(revolt_config::config());
        let first = serde_json::to_value(super::prot_feature(&config)).unwrap();
        assert_eq!(first, prot_json(&config));
        assert_eq!(first["sales_open"], true);

        let mut invalid = config.clone();
        invalid.features.payments.prot_exact_min_cents = 10;
        assert_eq!(prot_json(&invalid)["sales_open"], false);
        assert_eq!(
            serde_json::to_value(super::prot_feature(&invalid)).unwrap(),
            first
        );
    }

    /// `GET /` carries exactly what the builder produces for the node's
    /// config, under `features.prot`, and leaves the boosts advert alone
    #[test]
    fn root_serves_prot_feature() {
        crate::util::test::rt().block_on(root_serves_prot_feature_case())
    }

    async fn root_serves_prot_feature_case() {
        let harness = crate::util::test::TestHarness::new().await;
        let response = harness.client.get("/").dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let body: serde_json::Value =
            serde_json::from_str(&response.into_string().await.unwrap()).unwrap();
        let config = revolt_config::config().await;
        assert_eq!(body["features"]["prot"], prot_json(&config));

        // Revolt.test.toml turns Prot and its sale on, grants stay off
        assert_eq!(body["features"]["prot"]["enabled"], true);
        assert_eq!(body["features"]["prot"]["sales_open"], true);
        assert_eq!(body["features"]["prot"]["cipher_grants_enabled"], false);

        assert_eq!(
            body["features"]["boosts"]["purchases_enabled"],
            config.features.boosts.purchases_enabled
        );
    }

    /// `prot_settings()` with every advertised tank key set explicitly, each
    /// different from its default, so the advert is proved to carry the
    /// configured values
    fn prot_tank_settings() -> revolt_config::Settings {
        let mut config = prot_settings();
        let protection = &mut config.features.boosts.protection;
        protection.channel_daily_cost = revolt_config::ProtTierCosts {
            t10: 41,
            t25: 91,
            t50: 161,
            t100: 281,
        };
        protection.grace_days = 4;
        protection.freeze_days = 20;
        protection.final_warning_day = 15;
        protection.warn_days = vec![5, 2];
        protection.min_reactivation_days = 2;
        protection.launch_goal_deadline_days = 21;
        protection.launch_window_days = 5;
        protection.launch_seat_window_days = 5;
        protection.min_contribution = 75;
        protection.min_launch_goal_days = 14;
        protection.max_launch_goal_days = 180;
        protection.withdraw_cutoff_hours = 36;
        protection.contribute_hold_hours = 48;
        protection.deletion_enabled = true;
        config
    }

    fn prot_tank_json() -> serde_json::Value {
        serde_json::json!({
            "channel_daily_cost": { "10": 41, "25": 91, "50": 161, "100": 281 },
            "min_contribution": 75,
            "min_launch_goal_days": 14,
            "max_launch_goal_days": 180,
            "launch_goal_deadline_days": 21,
            "launch_seat_window_days": 5,
            "withdraw_cutoff_hours": 36,
            "contribute_hold_hours": 48,
            "grace_days": 4,
            "freeze_days": 20,
            "deletion_enabled": true,
        })
    }

    /// The tank rules ride in both of the builder's literals: beside a valid
    /// sale and beside a sale config that fails to validate
    #[test]
    fn prot_feature_advertises_the_tank_rules() {
        assert_eq!(prot_json(&prot_tank_settings())["tank"], prot_tank_json());

        let mut config = prot_tank_settings();
        config.features.payments.prot_exact_min_cents = 10;
        let json = prot_json(&config);
        assert_eq!(json["packs"], serde_json::json!([]));
        assert_eq!(json["tank"], prot_tank_json());
    }

    /// A tank config the engine would refuse is advertised as zeros and false
    /// with no tier costs, and leaves the sale advert alone
    #[test]
    fn prot_feature_tank_is_zeroed_when_the_tank_config_is_invalid() {
        type Break = fn(&mut revolt_config::Settings);
        let cases: [(&str, Break); 6] = [
            ("tier costs not increasing", |c| {
                c.features.boosts.protection.channel_daily_cost.t25 = 41
            }),
            ("zero grace days", |c| {
                c.features.boosts.protection.grace_days = 0
            }),
            ("final warning after the freeze", |c| {
                c.features.boosts.protection.final_warning_day = 24
            }),
            ("zero minimum contribution", |c| {
                c.features.boosts.protection.min_contribution = 0
            }),
            ("launch goal over ten years", |c| {
                c.features.boosts.protection.max_launch_goal_days = 3651
            }),
            ("withdraw cutoff past the goal deadline", |c| {
                c.features.boosts.protection.withdraw_cutoff_hours = 21 * 24
            }),
        ];
        for (name, break_config) in cases {
            let mut config = prot_tank_settings();
            break_config(&mut config);
            let json = prot_json(&config);
            assert_eq!(
                json["tank"],
                serde_json::json!({
                    "channel_daily_cost": {},
                    "min_contribution": 0,
                    "min_launch_goal_days": 0,
                    "max_launch_goal_days": 0,
                    "launch_goal_deadline_days": 0,
                    "launch_seat_window_days": 0,
                    "withdraw_cutoff_hours": 0,
                    "contribute_hold_hours": 0,
                    "grace_days": 0,
                    "freeze_days": 0,
                    "deletion_enabled": false,
                }),
                "{name}"
            );
            assert_eq!(json["sales_open"], true, "{name}");
            assert_eq!(json["packs"].as_array().map(Vec::len), Some(2), "{name}");
        }
    }

    /// `GET /` carries the tank rules of the node's config, and the test
    /// node's tank config validates (the S5b tests rely on it)
    #[test]
    fn root_serves_the_prot_tank_rules() {
        crate::util::test::rt().block_on(root_serves_the_prot_tank_rules_case())
    }

    async fn root_serves_the_prot_tank_rules_case() {
        let harness = crate::util::test::TestHarness::new().await;
        let response = harness.client.get("/").dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let body: serde_json::Value =
            serde_json::from_str(&response.into_string().await.unwrap()).unwrap();
        let config = revolt_config::config().await;
        let tank = &body["features"]["prot"]["tank"];
        assert_eq!(
            *tank,
            serde_json::to_value(super::prot_tank_feature_from(
                &config.features.boosts.protection
            ))
            .unwrap()
        );
        assert!(tank["min_contribution"].as_i64() >= Some(1), "{}", tank);
        assert_eq!(
            tank["channel_daily_cost"]
                .as_object()
                .map(serde_json::Map::len),
            Some(4)
        );
    }

    /// `prot_settings()` with both stores open, the US web link on, the
    /// default product table, and App Store and Play credentials plus the
    /// Pub/Sub subscription, all set explicitly so a local override file
    /// can't change them. The keys are placeholders: the advert only checks
    /// that they are present
    fn prot_store_settings() -> revolt_config::Settings {
        let mut config = prot_settings();
        let defaults = revolt_config::FeaturePayments::default();
        let payments = &mut config.features.payments;
        payments.prot_store_apple_open = true;
        payments.prot_store_play_open = true;
        payments.prot_store_products = defaults.prot_store_products;
        payments.prot_store_preview_user_ids = Vec::new();
        payments.prot_store_test_user_ids = Vec::new();
        payments.prot_store_test_max_prot = defaults.prot_store_test_max_prot;
        payments.prot_store_us_web_link = true;
        payments.ops_alert_email = String::new();
        config.api.appstore = revolt_config::ApiAppStore {
            issuer_id: "issuer".to_string(),
            key_id: "KEYID".to_string(),
            private_key: "placeholder".to_string(),
            ..Default::default()
        };
        config.api.googleplay = revolt_config::ApiGooglePlay {
            client_email: "rtdn@sloga-test.iam.gserviceaccount.com".to_string(),
            private_key: "placeholder".to_string(),
            pubsub_subscription: "projects/sloga-test/subscriptions/play-rtdn".to_string(),
            ..Default::default()
        };
        config
    }

    fn store_product(
        store: &str,
        product_id: &str,
        prot: i64,
    ) -> revolt_config::ProtStoreProductConfig {
        revolt_config::ProtStoreProductConfig {
            store: store.to_string(),
            product_id: product_id.to_string(),
            prot,
        }
    }

    /// The default product table (prot-s6-contracts section 4): 5 Apple
    /// rows, then the same 5 on Play
    fn default_store_products_json() -> serde_json::Value {
        serde_json::json!([
            { "store": "apple", "product_id": "gg.sloga.prot.p5", "prot": 500 },
            { "store": "apple", "product_id": "gg.sloga.prot.p10", "prot": 1000 },
            { "store": "apple", "product_id": "gg.sloga.prot.p25", "prot": 2600 },
            { "store": "apple", "product_id": "gg.sloga.prot.p50", "prot": 5300 },
            { "store": "apple", "product_id": "gg.sloga.prot.p100", "prot": 11000 },
            { "store": "play", "product_id": "gg.sloga.prot.p5", "prot": 500 },
            { "store": "play", "product_id": "gg.sloga.prot.p10", "prot": 1000 },
            { "store": "play", "product_id": "gg.sloga.prot.p25", "prot": 2600 },
            { "store": "play", "product_id": "gg.sloga.prot.p50", "prot": 5300 },
            { "store": "play", "product_id": "gg.sloga.prot.p100", "prot": 11000 },
        ])
    }

    /// A store is advertised open only with its flag on AND its credentials
    /// in the config, and Play only with the Pub/Sub subscription as well
    /// (its intents refuse without one). Closing one store leaves the other
    /// and the product list alone
    #[test]
    fn store_advert_is_closed_without_credentials() {
        assert_eq!(
            prot_json(&prot_store_settings())["store"],
            serde_json::json!({
                "apple_open": true,
                "play_open": true,
                "products": default_store_products_json(),
                "us_web_link": true,
            })
        );

        type Darken = fn(&mut revolt_config::Settings);
        let apple: [(&str, Darken); 4] = [
            ("no issuer id", |c| c.api.appstore.issuer_id.clear()),
            ("no key id", |c| c.api.appstore.key_id.clear()),
            ("no private key", |c| c.api.appstore.private_key.clear()),
            ("apple closed", |c| {
                c.features.payments.prot_store_apple_open = false
            }),
        ];
        for (name, darken) in apple {
            let mut config = prot_store_settings();
            darken(&mut config);
            let json = prot_json(&config);
            assert_eq!(json["store"]["apple_open"], false, "{name}");
            assert_eq!(json["store"]["play_open"], true, "{name}");
            assert_eq!(
                json["store"]["products"],
                default_store_products_json(),
                "{name}"
            );
        }

        let play: [(&str, Darken); 4] = [
            ("no client email", |c| c.api.googleplay.client_email.clear()),
            ("no private key", |c| c.api.googleplay.private_key.clear()),
            ("no Pub/Sub subscription", |c| {
                c.api.googleplay.pubsub_subscription.clear()
            }),
            ("play closed", |c| {
                c.features.payments.prot_store_play_open = false
            }),
        ];
        for (name, darken) in play {
            let mut config = prot_store_settings();
            darken(&mut config);
            let json = prot_json(&config);
            assert_eq!(json["store"]["play_open"], false, "{name}");
            assert_eq!(json["store"]["apple_open"], true, "{name}");
            assert_eq!(
                json["store"]["products"],
                default_store_products_json(),
                "{name}"
            );
        }

        // Both flags on (as Revolt.test.toml has them) and no credentials
        // at all: both closed, the products still listed
        let mut config = prot_store_settings();
        config.api.appstore = revolt_config::ApiAppStore::default();
        config.api.googleplay = revolt_config::ApiGooglePlay::default();
        assert_eq!(
            prot_json(&config)["store"],
            serde_json::json!({
                "apple_open": false,
                "play_open": false,
                "products": default_store_products_json(),
                "us_web_link": true,
            })
        );
    }

    /// The products are the configured rows in config order, listed whether
    /// or not a store is open (preview accounts buy them), and the US web
    /// link flag is carried as configured
    #[test]
    fn store_advert_lists_the_products() {
        let mut config = prot_store_settings();
        config.features.payments.prot_store_products = vec![
            store_product("play", "gg.sloga.prot.p10", 1000),
            store_product("apple", "gg.sloga.prot.x_1", 7),
            store_product("play", "gg.sloga.prot.x_1", 9),
        ];
        let products = serde_json::json!([
            { "store": "play", "product_id": "gg.sloga.prot.p10", "prot": 1000 },
            { "store": "apple", "product_id": "gg.sloga.prot.x_1", "prot": 7 },
            { "store": "play", "product_id": "gg.sloga.prot.x_1", "prot": 9 },
        ]);
        assert_eq!(
            prot_json(&config)["store"],
            serde_json::json!({
                "apple_open": true,
                "play_open": true,
                "products": products,
                "us_web_link": true,
            })
        );

        let payments = &mut config.features.payments;
        payments.prot_store_apple_open = false;
        payments.prot_store_play_open = false;
        payments.prot_store_us_web_link = false;
        assert_eq!(
            prot_json(&config)["store"],
            serde_json::json!({
                "apple_open": false,
                "play_open": false,
                "products": products,
                "us_web_link": false,
            })
        );

        // An empty table is valid: nothing listed, the stores as configured
        let mut config = prot_store_settings();
        config.features.payments.prot_store_products = Vec::new();
        assert_eq!(
            prot_json(&config)["store"],
            serde_json::json!({
                "apple_open": true,
                "play_open": true,
                "products": [],
                "us_web_link": true,
            })
        );
    }

    /// A store config the engine would refuse is advertised closed with no
    /// products and no web link, however the flags and credentials are set,
    /// and leaves the rest of the Prot advert alone
    #[test]
    fn store_advert_is_closed_when_the_store_config_is_invalid() {
        type Break = fn(&mut revolt_config::Settings);
        let cases: [(&str, Break); 9] = [
            ("zero-Prot product", |c| {
                c.features.payments.prot_store_products[0].prot = 0
            }),
            ("duplicate product", |c| {
                c.features.payments.prot_store_products[1].product_id =
                    "gg.sloga.prot.p5".to_string()
            }),
            ("unknown store", |c| {
                c.features.payments.prot_store_products[0].store = "steam".to_string()
            }),
            ("product id with a dash", |c| {
                c.features.payments.prot_store_products[0].product_id =
                    "gg-sloga-prot-p5".to_string()
            }),
            ("preview id that is not a user id", |c| {
                c.features.payments.prot_store_preview_user_ids = vec!["01ABC-".to_string()]
            }),
            ("negative tester cap", |c| {
                c.features.payments.prot_store_test_max_prot = -1
            }),
            ("alert mailbox without an @", |c| {
                c.features.payments.ops_alert_email = "ops".to_string()
            }),
            ("unknown App Store environment", |c| {
                c.api.appstore.environment = "Xcode".to_string()
            }),
            ("root pin that is not a SHA-256", |c| {
                c.api.appstore.root_ca_g3_sha256 = "abc".to_string()
            }),
        ];
        let valid = prot_json(&prot_store_settings());
        for (name, break_config) in cases {
            let mut config = prot_store_settings();
            break_config(&mut config);
            let json = prot_json(&config);
            assert_eq!(
                json["store"],
                serde_json::json!({
                    "apple_open": false,
                    "play_open": false,
                    "products": [],
                    "us_web_link": false,
                }),
                "{name}"
            );
            assert_eq!(json["sales_open"], true, "{name}");
            assert_eq!(json["packs"], valid["packs"], "{name}");
            assert_eq!(json["tank"], valid["tank"], "{name}");
        }
    }

    /// Both stores are advertised closed unless payments and Prot are both
    /// enabled and their configs validate, the intent route's first gates
    /// (R54); the products and the web link stay as configured, in both of
    /// the builder's literals
    #[test]
    fn store_advert_is_closed_while_payments_or_prot_are_off() {
        type Darken = fn(&mut revolt_config::Settings);
        let cases: [(&str, Darken); 4] = [
            ("payments off", |c| c.features.payments.enabled = false),
            ("Prot off", |c| c.features.boosts.protection.enabled = false),
            ("payments config invalid", |c| {
                c.features.payments.cipher_cap = 0
            }),
            ("Prot sale config invalid", |c| {
                c.features.payments.prot_exact_min_cents = 10
            }),
        ];
        for (name, darken) in cases {
            let mut config = prot_store_settings();
            darken(&mut config);
            assert_eq!(
                prot_json(&config)["store"],
                serde_json::json!({
                    "apple_open": false,
                    "play_open": false,
                    "products": default_store_products_json(),
                    "us_web_link": true,
                }),
                "{name}"
            );
        }

        // Prot's own sale switch is not a store gate: both stay open
        let mut config = prot_store_settings();
        config.features.payments.prot_sales_open = false;
        let store = &prot_json(&config)["store"];
        assert_eq!(store["apple_open"], true);
        assert_eq!(store["play_open"], true);
    }

    /// `GET /` carries the store advert of the node's config. The test node
    /// turns both store flags on but has no store credentials, so both
    /// stores are advertised closed with the default products listed
    #[test]
    fn root_serves_the_store_advert() {
        crate::util::test::rt().block_on(root_serves_the_store_advert_case())
    }

    async fn root_serves_the_store_advert_case() {
        let harness = crate::util::test::TestHarness::new().await;
        let response = harness.client.get("/").dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let body: serde_json::Value =
            serde_json::from_str(&response.into_string().await.unwrap()).unwrap();
        let config = revolt_config::config().await;
        let store = &body["features"]["prot"]["store"];
        assert_eq!(
            *store,
            serde_json::to_value(super::prot_store_feature_from(&config)).unwrap()
        );
        assert!(config.features.payments.prot_store_apple_open);
        assert!(config.features.payments.prot_store_play_open);
        assert_eq!(store["apple_open"], false, "{}", store);
        assert_eq!(store["play_open"], false, "{}", store);
        assert_eq!(store["products"].as_array().map(Vec::len), Some(10));
        assert_eq!(store["us_web_link"], false);
    }

    fn ios_call_e2ee_json(config: revolt_config::Settings) -> serde_json::Value {
        serde_json::to_value(super::root_config(config, false)).unwrap()["features"]["ios_call_e2ee"]
            .clone()
    }

    /// The iOS call switch (D14) is always on the wire as a bool under
    /// `features.ios_call_e2ee`, carries the configured value, and the
    /// node's own config leaves it ON
    #[test]
    fn root_advertises_ios_call_e2ee() {
        let config = crate::util::test::rt().block_on(revolt_config::config());
        assert!(config.features.ios_call_e2ee, "the node's default is ON");
        assert_eq!(ios_call_e2ee_json(config.clone()), serde_json::json!(true));

        let mut off = config;
        off.features.ios_call_e2ee = false;
        assert_eq!(ios_call_e2ee_json(off), serde_json::json!(false));
    }

    /// The published schema tells a generated client that a missing value
    /// means ON
    #[test]
    fn schema_reads_a_missing_ios_call_e2ee_as_on() {
        let schema = serde_json::to_value(schemars::schema_for!(super::RevoltFeatures)).unwrap();
        let field = &schema["properties"]["ios_call_e2ee"];
        assert_eq!(field["type"], "boolean");
        assert_eq!(field["default"], true);
        let required = schema["required"].as_array().expect("required list");
        assert!(required.contains(&serde_json::json!("remote_control")));
        assert!(!required.contains(&serde_json::json!("ios_call_e2ee")));
    }

    fn livekit_json(config: revolt_config::Settings) -> serde_json::Value {
        serde_json::to_value(super::root_config(config, false)).unwrap()["features"]["livekit"]
            .clone()
    }

    /// The ring length is on the wire under
    /// `features.livekit.call_ring_duration`, in seconds, as the length the
    /// server itself applies: a zero reads as 45 and anything else is
    /// brought into 5 to 120. A client that rang for the raw setting would
    /// keep ringing after the server had given the ring up, or never ring
    #[test]
    fn root_advertises_the_effective_call_ring_duration() {
        let config = crate::util::test::rt().block_on(revolt_config::config());

        // (configured, advertised)
        let table: [(usize, u64); 7] = [
            (0, 45),
            (1, 5),
            (5, 5),
            (30, 30),
            (45, 45),
            (120, 120),
            (usize::MAX, 120),
        ];
        for (configured, advertised) in table {
            let mut config = config.clone();
            config.api.livekit.call_ring_duration = configured;
            assert_eq!(
                livekit_json(config)["call_ring_duration"],
                serde_json::json!(advertised),
                "configured {configured}"
            );
        }
    }

    /// `GET /` carries the ring length of the node's own config, and the
    /// voice advert holds nothing besides it and the two older fields
    #[test]
    fn root_serves_call_ring_duration() {
        crate::util::test::rt().block_on(root_serves_call_ring_duration_case())
    }

    async fn root_serves_call_ring_duration_case() {
        let harness = crate::util::test::TestHarness::new().await;
        let response = harness.client.get("/").dispatch().await;
        assert_eq!(response.status(), Status::Ok);

        // Raw JSON so the assertions cover the wire shape, not the typed struct
        let body: serde_json::Value =
            serde_json::from_str(&response.into_string().await.expect("body")).expect("json");
        let advert = body["features"]["livekit"]
            .as_object()
            .expect("livekit object");

        let mut keys: Vec<&str> = advert.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["call_ring_duration", "enabled", "nodes"]);

        let config = revolt_config::config().await;
        let advertised = advert["call_ring_duration"]
            .as_u64()
            .expect("call_ring_duration is a number");
        assert_eq!(
            advertised,
            revolt_config::effective_call_ring_secs(config.api.livekit.call_ring_duration) as u64
        );
        assert!(
            (5..=120).contains(&advertised),
            "a ring of {advertised} seconds is outside what any service honors"
        );
    }

    /// The legal links object of `GET /`
    async fn legal_links() -> serde_json::Value {
        let harness = crate::util::test::TestHarness::new().await;
        let response = harness.client.get("/").dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        let body: serde_json::Value =
            serde_json::from_str(&response.into_string().await.unwrap()).unwrap();
        body["features"]["legal_links"].clone()
    }

    #[test]
    fn root_serves_the_take_it_down_link_when_set() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.legal_links.take_it_down =
                    "https://sloga.gg/legal/take-it-down.html".to_string();
            })
            .await;

            assert_eq!(
                legal_links().await["take_it_down"],
                "https://sloga.gg/legal/take-it-down.html"
            );
        })
    }

    #[test]
    fn root_leaves_out_an_unset_take_it_down_link() {
        crate::util::test::rt().block_on(async {
            revolt_config::overwrite_config(|settings| {
                settings.features.legal_links.take_it_down = String::new();
            })
            .await;

            let links = legal_links().await;
            assert!(links.get("take_it_down").is_none(), "{links}");
            assert!(links.get("terms_of_service").is_some(), "{links}");
        })
    }

    fn e2ee_only_json(config: revolt_config::Settings) -> serde_json::Value {
        serde_json::to_value(super::root_config(config, false)).unwrap()["features"]["e2ee"]["only"]
            .clone()
    }

    /// `features.e2ee.only` carries the effective availability (the setting
    /// and E2EE both on) and the enforcement switch as configured
    #[test]
    fn root_advertises_e2ee_only() {
        let config = crate::util::test::rt().block_on(revolt_config::config());

        // (e2ee_enabled, only_available, only_enforced, advertised available)
        let table: [(bool, bool, bool, bool); 8] = [
            (true, true, true, true),
            (true, true, false, true),
            (true, false, true, false),
            (true, false, false, false),
            (false, true, true, false),
            (false, true, false, false),
            (false, false, true, false),
            (false, false, false, false),
        ];
        for (e2ee, available, enforced, advertised) in table {
            let mut config = config.clone();
            config.features.e2ee_enabled = e2ee;
            config.features.e2ee.only_available = available;
            config.features.e2ee.only_enforced = enforced;
            assert_eq!(
                e2ee_only_json(config),
                serde_json::json!({ "available": advertised, "enforced": enforced }),
                "e2ee {e2ee}, available {available}, enforced {enforced}"
            );
        }
    }

    /// `features.e2ee.device_ledger` is the effective switch: true only with
    /// E2EE and the ledger setting both on. It moves neither `split_from`
    /// nor `only`, and nothing else sits under `features.e2ee`.
    ///
    /// An advert that carried the ledger setting alone would fail the row
    /// with E2EE off.
    #[test]
    fn root_advertises_e2ee_device_ledger() {
        let config = crate::util::test::rt().block_on(revolt_config::config());

        // (e2ee_enabled, device_ledger, advertised)
        let table: [(bool, bool, bool); 4] = [
            (true, true, true),
            (true, false, false),
            (false, true, false),
            (false, false, false),
        ];
        for (e2ee, ledger, advertised) in table {
            let mut config = config.clone();
            config.features.e2ee_enabled = e2ee;
            config.features.e2ee.device_ledger = ledger;
            let only_available = e2ee && config.features.e2ee.only_available;
            let only_enforced = config.features.e2ee.only_enforced;

            let body = serde_json::to_value(super::root_config(config, false)).unwrap();
            assert_eq!(
                body["features"]["e2ee"],
                serde_json::json!({
                    "split_from": true,
                    "only": { "available": only_available, "enforced": only_enforced },
                    "device_ledger": advertised,
                }),
                "e2ee {e2ee}, device_ledger {ledger}"
            );
        }
    }

    /// `GET /` carries the advert for the node's own config, next to
    /// `split_from` and `device_ledger`, and nothing else under
    /// `features.e2ee`
    #[test]
    fn root_serves_e2ee_only() {
        crate::util::test::rt().block_on(root_serves_e2ee_only_case())
    }

    async fn root_serves_e2ee_only_case() {
        let harness = crate::util::test::TestHarness::new().await;
        let response = harness.client.get("/").dispatch().await;
        assert_eq!(response.status(), Status::Ok);

        // Raw JSON so the assertions cover the wire shape, not the typed struct
        let body: serde_json::Value =
            serde_json::from_str(&response.into_string().await.expect("body")).expect("json");
        let e2ee = body["features"]["e2ee"].as_object().expect("e2ee object");
        let mut keys: Vec<&str> = e2ee.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["device_ledger", "only", "split_from"]);

        let config = revolt_config::config().await;
        assert_eq!(
            body["features"]["e2ee"]["only"],
            serde_json::json!({
                "available": config.features.e2ee_enabled && config.features.e2ee.only_available,
                "enforced": config.features.e2ee.only_enforced,
            })
        );
        assert_eq!(
            body["features"]["e2ee"]["device_ledger"],
            serde_json::json!(config.features.e2ee_enabled && config.features.e2ee.device_ledger)
        );

        // The shipped defaults: nobody can turn it on, and marks are enforced
        assert_eq!(body["features"]["e2ee"]["only"]["available"], false);
        assert_eq!(body["features"]["e2ee"]["only"]["enforced"], true);
    }

    fn guests_json(config: revolt_config::Settings) -> serde_json::Value {
        serde_json::to_value(super::root_config(config, false)).unwrap()["features"]["guests"]
            .clone()
    }

    /// `features.guests` is always on the wire, carries the switch as
    /// configured, and the node's own config leaves guest access OFF
    #[test]
    fn root_advertises_guests() {
        let config = crate::util::test::rt().block_on(revolt_config::config());
        assert!(!config.features.guests.enabled, "guest access ships switched off");
        assert_eq!(guests_json(config.clone()), serde_json::json!({ "enabled": false }));

        let mut on = config;
        on.features.guests.enabled = true;
        assert_eq!(guests_json(on), serde_json::json!({ "enabled": true }));
    }

    /// The wire shape: the switch and nothing else. The lifetime, the
    /// captcha requirement and the caps stay on the server, whether guest
    /// access is on or off
    #[test]
    fn guests_advert_carries_the_switch_and_nothing_else() {
        let mut config = crate::util::test::rt().block_on(revolt_config::config());
        let guests = &mut config.features.guests;
        guests.lifetime_days = 3_999_999_979;
        guests.require_captcha = true;
        guests.per_ip_hour = 3_999_999_937;
        guests.site_hour = 3_999_999_893;
        guests.site_day = 3_999_999_871;
        guests.per_server_alive = 3_999_999_853;

        for enabled in [false, true] {
            let mut config = config.clone();
            config.features.guests.enabled = enabled;
            let body = serde_json::to_value(super::root_config(config, false)).unwrap();
            assert_eq!(body["features"]["guests"], serde_json::json!({ "enabled": enabled }));

            // Nothing else about the guest config is on the wire
            let text = body.to_string();
            for kept in [
                "3999999979",
                "3999999937",
                "3999999893",
                "3999999871",
                "3999999853",
                "lifetime_days",
                "require_captcha",
                "per_ip_hour",
                "site_hour",
                "site_day",
                "per_server_alive",
            ] {
                assert!(!text.contains(kept), "GET / carries `{kept}`");
            }
        }
    }

    /// The published schema lists `guests` as always present, with the one
    /// boolean
    #[test]
    fn schema_lists_guests_as_required() {
        let schema = serde_json::to_value(schemars::schema_for!(super::RevoltFeatures)).unwrap();
        let required = schema["required"].as_array().expect("required list");
        assert!(required.contains(&serde_json::json!("guests")));

        let guests = serde_json::to_value(schemars::schema_for!(super::GuestsFeature)).unwrap();
        assert_eq!(guests["properties"]["enabled"]["type"], "boolean");
        assert_eq!(guests["properties"].as_object().map(serde_json::Map::len), Some(1));
    }

    /// `GET /` carries the advert for the node's own config: guest access
    /// off, and nothing else under `features.guests`
    #[test]
    fn root_serves_guests() {
        crate::util::test::rt().block_on(root_serves_guests_case())
    }

    async fn root_serves_guests_case() {
        let harness = crate::util::test::TestHarness::new().await;
        let response = harness.client.get("/").dispatch().await;
        assert_eq!(response.status(), Status::Ok);

        // Raw JSON so the assertions cover the wire shape, not the typed struct
        let body: serde_json::Value =
            serde_json::from_str(&response.into_string().await.expect("body")).expect("json");
        assert_eq!(body["features"]["guests"], serde_json::json!({ "enabled": false }));
    }

    fn voice_e2ee_mode_json(config: revolt_config::Settings) -> serde_json::Value {
        let body = serde_json::to_value(super::root_config(config, false)).unwrap();
        body["features"]["voice_e2ee_mode"].clone()
    }

    /// The advertised level is the configured one, but never below 2: the
    /// level 1 app build must not be lit by a low setting.
    ///
    /// Control: the function returning its argument.
    #[test]
    fn advertised_voice_mode_level_is_never_below_two() {
        // (configured, advertised)
        let table: [(u32, u32); 6] = [
            (0, 2),
            (1, 2),
            (2, 2),
            (3, 3),
            (7, 7),
            (u32::MAX, u32::MAX),
        ];
        for (configured, advertised) in table {
            assert_eq!(
                super::advertised_voice_mode_level(configured),
                advertised,
                "configured {configured}"
            );
        }
    }

    /// `features.voice_e2ee_mode` is always on the wire with both keys, and
    /// the node's own config leaves it OFF at level 2
    #[test]
    fn root_advertises_voice_e2ee_mode() {
        let config = crate::util::test::rt().block_on(revolt_config::config());
        assert!(
            !config.features.voice_e2ee_mode.enabled,
            "voice channel modes ship switched off"
        );
        assert_eq!(config.features.voice_e2ee_mode.client_level, 2);
        assert_eq!(
            voice_e2ee_mode_json(config.clone()),
            serde_json::json!({ "enabled": false, "client_level": 2 })
        );

        // The switch is carried as configured and does not move the level
        let mut on = config;
        on.features.voice_e2ee_mode.enabled = true;
        assert_eq!(
            voice_e2ee_mode_json(on),
            serde_json::json!({ "enabled": true, "client_level": 2 })
        );
    }

    /// The level on the wire is the floored one, with the switch on or off:
    /// a configured 0 or 1 reads 2, and a higher level is carried as it is.
    ///
    /// Control: the advert carrying the raw setting.
    #[test]
    fn root_never_advertises_a_voice_mode_level_below_two() {
        let config = crate::util::test::rt().block_on(revolt_config::config());

        // (configured, advertised)
        let table: [(u32, u64); 4] = [(0, 2), (1, 2), (2, 2), (3, 3)];
        for enabled in [false, true] {
            for (configured, advertised) in table {
                let mut config = config.clone();
                config.features.voice_e2ee_mode.enabled = enabled;
                config.features.voice_e2ee_mode.client_level = configured;
                assert_eq!(
                    voice_e2ee_mode_json(config),
                    serde_json::json!({ "enabled": enabled, "client_level": advertised }),
                    "enabled {enabled}, configured {configured}"
                );
            }
        }
    }

    /// The published schema lists `voice_e2ee_mode` as always present, with
    /// the switch and the level and nothing else
    #[test]
    fn schema_lists_voice_e2ee_mode_as_required() {
        let schema = serde_json::to_value(schemars::schema_for!(super::RevoltFeatures)).unwrap();
        let required = schema["required"].as_array().expect("required list");
        assert!(required.contains(&serde_json::json!("voice_e2ee_mode")));

        let mode =
            serde_json::to_value(schemars::schema_for!(super::VoiceE2eeModeFeature)).unwrap();
        assert_eq!(mode["properties"]["enabled"]["type"], "boolean");
        assert_eq!(mode["properties"]["client_level"]["type"], "integer");
        assert_eq!(mode["properties"].as_object().map(serde_json::Map::len), Some(2));
        let required = mode["required"].as_array().expect("required list");
        assert!(required.contains(&serde_json::json!("enabled")));
        assert!(required.contains(&serde_json::json!("client_level")));
    }

    /// `GET /` carries the advert for the node's own config: modes off at
    /// level 2, and nothing else under `features.voice_e2ee_mode`
    #[test]
    fn root_serves_voice_e2ee_mode() {
        crate::util::test::rt().block_on(root_serves_voice_e2ee_mode_case())
    }

    async fn root_serves_voice_e2ee_mode_case() {
        let harness = crate::util::test::TestHarness::new().await;
        let response = harness.client.get("/").dispatch().await;
        assert_eq!(response.status(), Status::Ok);

        // Raw JSON so the assertions cover the wire shape, not the typed struct
        let body: serde_json::Value =
            serde_json::from_str(&response.into_string().await.expect("body")).expect("json");
        assert_eq!(
            body["features"]["voice_e2ee_mode"],
            serde_json::json!({ "enabled": false, "client_level": 2 })
        );
    }

    /// The passkey advert for every combination of the four switches, the
    /// hourly cap, the daily cap and the verifier's answer.
    ///
    /// Fails if: a sub-flag stops depending on `available`, `available`
    /// stops depending on the verifier's answer, `signup` stops depending
    /// on its own flag, or `signup_without_email` stops depending on its
    /// flag, on either cap or on `signup`.
    #[test]
    fn passkeys_advert_table() {
        let base = crate::util::test::rt()
            .block_on(revolt_config::config())
            .features
            .passkeys;

        let mut rows = 0;
        let mut advertised_without_email = 0;
        for usable in [false, true] {
            for available in [false, true] {
                for signup in [false, true] {
                    for without_email in [false, true] {
                        for backup_unlock in [false, true] {
                            for per_hour in [0u32, 1, 25] {
                                for per_day in [0u32, 1, 40] {
                                    let mut passkeys = base.clone();
                                    passkeys.available = available;
                                    passkeys.signup = signup;
                                    passkeys.signup_without_email = without_email;
                                    passkeys.backup_unlock = backup_unlock;
                                    passkeys.signup_without_email_per_hour = per_hour;
                                    passkeys.signup_without_email_per_day = per_day;

                                    let on = usable && available;
                                    let expected = super::PasskeysFeature {
                                        available: on,
                                        signup: on && signup,
                                        signup_without_email: on
                                            && signup
                                            && without_email
                                            && per_hour > 0
                                            && per_day > 0,
                                        backup_unlock: on && backup_unlock,
                                    };

                                    let advert = super::passkeys_feature(&passkeys, usable);
                                    assert_eq!(
                                        advert,
                                        expected,
                                        "usable {usable}, available {available}, signup {signup}, \
                                         without email {without_email}, backup {backup_unlock}, \
                                         per hour {per_hour}, per day {per_day}"
                                    );

                                    // Stated outright as well, not only
                                    // through the expression above
                                    if !advert.available {
                                        assert!(
                                            !advert.signup
                                                && !advert.signup_without_email
                                                && !advert.backup_unlock
                                        );
                                    }
                                    if !signup {
                                        assert!(!advert.signup && !advert.signup_without_email);
                                    }
                                    if !without_email || per_hour == 0 || per_day == 0 {
                                        assert!(!advert.signup_without_email);
                                    }

                                    rows += 1;
                                    if advert.signup_without_email {
                                        advertised_without_email += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        assert_eq!(rows, 288);
        // usable, available, signup and the switch all on, either backup
        // state, an hourly cap of 1 or 25 and a daily cap of 1 or 40
        assert_eq!(advertised_without_email, 8);
    }

    /// The wire shape: exactly the four switches, as booleans
    #[test]
    fn passkeys_advert_carries_four_booleans_and_nothing_else() {
        let mut config = crate::util::test::rt().block_on(revolt_config::config());
        let passkeys = &mut config.features.passkeys;
        passkeys.available = true;
        passkeys.signup = true;
        passkeys.signup_without_email = true;
        passkeys.backup_unlock = true;
        passkeys.signup_without_email_per_hour = 3_999_999_979;
        passkeys.signup_without_email_per_day = 3_999_999_937;
        passkeys.rp_id = "rp-id-marker.example".to_string();
        passkeys.origins = vec!["https://origin-marker.example".to_string()];

        for usable in [false, true] {
            let body = serde_json::to_value(super::root_config(config.clone(), usable)).unwrap();
            assert_eq!(
                body["features"]["passkeys"],
                serde_json::json!({
                    "available": usable,
                    "signup": usable,
                    "signup_without_email": usable,
                    "backup_unlock": usable,
                })
            );

            // Nothing else about the passkey config is on the wire
            let text = body.to_string();
            for kept in [
                "rp-id-marker",
                "origin-marker",
                "3999999979",
                "3999999937",
                "per_hour",
                "per_day",
            ] {
                assert!(!text.contains(kept), "GET / carries `{kept}`");
            }
        }
    }

    /// 43 base64url characters that decode to 32 bytes: a well-formed
    /// Android app origin
    const ANDROID_ORIGIN: &str = "android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    /// `GET /` with every passkey switch on, caps of `per_hour` and
    /// `per_day`, and the given origins. Every case is its own `#[test]`: `overwrite_config`
    /// runs once per process (nextest)
    async fn passkeys_advert(
        available: bool,
        origins: &[&str],
        per_hour: u32,
        per_day: u32,
    ) -> serde_json::Value {
        let origins: Vec<String> = origins.iter().map(|origin| origin.to_string()).collect();
        revolt_config::overwrite_config(move |settings| {
            let passkeys = &mut settings.features.passkeys;
            passkeys.available = available;
            passkeys.signup = true;
            passkeys.signup_without_email = true;
            passkeys.backup_unlock = true;
            passkeys.signup_without_email_per_hour = per_hour;
            passkeys.signup_without_email_per_day = per_day;
            passkeys.rp_id = "app.sloga.gg".to_string();
            passkeys.origins = origins;
        })
        .await;

        let harness = crate::util::test::TestHarness::new().await;
        let response = harness.client.get("/").dispatch().await;
        assert_eq!(response.status(), Status::Ok);

        // Raw JSON so the assertions cover the wire shape, not the typed struct
        let body: serde_json::Value =
            serde_json::from_str(&response.into_string().await.expect("body")).expect("json");
        let advert = body["features"]["passkeys"].clone();

        // The advert and the routes' own gate agree, whatever the config
        assert_eq!(
            advert["available"].as_bool(),
            Some(crate::util::passkey::assert_available().await.is_ok()),
            "the advert disagrees with `assert_available`"
        );

        advert
    }

    fn passkeys_json(
        available: bool,
        signup: bool,
        signup_without_email: bool,
        backup_unlock: bool,
    ) -> serde_json::Value {
        serde_json::json!({
            "available": available,
            "signup": signup,
            "signup_without_email": signup_without_email,
            "backup_unlock": backup_unlock,
        })
    }

    /// Fails if: the advert reads a sub-flag without `available`.
    #[test]
    fn passkeys_advert_is_all_false_while_switched_off() {
        crate::util::test::rt().block_on(async {
            assert_eq!(
                passkeys_advert(false, &["https://app.sloga.gg"], 25, 40).await,
                passkeys_json(false, false, false, false)
            );
        })
    }

    /// The control for the refusals below: a good config is advertised.
    #[test]
    fn passkeys_advert_follows_a_valid_config() {
        crate::util::test::rt().block_on(async {
            assert_eq!(
                passkeys_advert(true, &["https://app.sloga.gg", ANDROID_ORIGIN], 25, 40).await,
                passkeys_json(true, true, true, true)
            );
        })
    }

    /// Fails if: the advert offers sign-up without an email under a cap of 0.
    #[test]
    fn passkeys_advert_without_an_hourly_cap_offers_no_emailless_signup() {
        crate::util::test::rt().block_on(async {
            assert_eq!(
                passkeys_advert(true, &["https://app.sloga.gg"], 0, 40).await,
                passkeys_json(true, true, false, true)
            );
        })
    }

    /// Fails if: the advert offers sign-up without an email under a daily
    /// cap of 0, or stops offering sign-up with an email there.
    #[test]
    fn passkeys_advert_without_a_daily_cap_offers_no_emailless_signup() {
        crate::util::test::rt().block_on(async {
            assert_eq!(
                passkeys_advert(true, &["https://app.sloga.gg"], 25, 0).await,
                passkeys_json(true, true, false, true)
            );
        })
    }

    /// Fails if: `root` reads `available` from the config instead of asking
    /// the verifier (one bad origin switches passkeys off for the process).
    #[test]
    fn passkeys_advert_is_all_false_with_an_origin_off_the_relying_party() {
        crate::util::test::rt().block_on(async {
            assert_eq!(
                passkeys_advert(
                    true,
                    &["https://app.sloga.gg", "https://evil.example"],
                    25,
                    40
                )
                .await,
                passkeys_json(false, false, false, false)
            );
        })
    }

    #[test]
    fn passkeys_advert_is_all_false_with_an_empty_origin_list() {
        crate::util::test::rt().block_on(async {
            assert_eq!(
                passkeys_advert(true, &[], 25, 40).await,
                passkeys_json(false, false, false, false)
            );
        })
    }

    /// An app origin alone is not enough: at least one https origin is needed
    #[test]
    fn passkeys_advert_is_all_false_without_an_https_origin() {
        crate::util::test::rt().block_on(async {
            assert_eq!(
                passkeys_advert(true, &[ANDROID_ORIGIN], 25, 40).await,
                passkeys_json(false, false, false, false)
            );
        })
    }

    /// The advert is the kill switch's value: on in the test config, off
    /// when the setting is off (an older server lacks the key, which a client
    /// reads as unavailable)
    #[test]
    fn root_advertises_ephemeral_dm() {
        crate::util::test::rt().block_on(async {
            let config = revolt_config::config().await;
            assert!(config.features.ephemeral_dm, "on in Revolt.test.toml");
            let body = serde_json::to_value(super::root_config(config.clone(), false)).unwrap();
            assert_eq!(body["features"]["ephemeral_dm"], serde_json::json!(true));

            let mut off = config;
            off.features.ephemeral_dm = false;
            let body = serde_json::to_value(super::root_config(off, false)).unwrap();
            assert_eq!(body["features"]["ephemeral_dm"], serde_json::json!(false));
        })
    }
}
