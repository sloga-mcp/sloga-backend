#[cfg(feature = "test")]
use std::sync::OnceLock;
use std::{collections::HashMap, path::Path, sync::LazyLock};

use cached::proc_macro::cached;
use config::{Config, Environment, File, FileFormat};
use futures_locks::RwLock;
use serde::Deserialize;

#[cfg(feature = "sentry")]
pub use sentry::{capture_error, capture_message, Level};
#[cfg(feature = "anyhow")]
pub use sentry::integrations::anyhow::capture_anyhow;

#[cfg(all(feature = "report-macros", feature = "sentry"))]
#[macro_export]
macro_rules! report_error {
    ( $expr: expr, $error: ident $( $tt:tt )? ) => {
        $expr
            .inspect_err(|err| {
                $crate::capture_message(
                    &format!("{err:?} ({}:{}:{})", file!(), line!(), column!()),
                    $crate::Level::Error,
                );
            })
            .map_err(|_| ::revolt_result::create_error!($error))
    };
}

#[cfg(all(feature = "report-macros", feature = "sentry"))]
#[macro_export]
macro_rules! capture_internal_error {
    ( $expr: expr ) => {
        $crate::capture_message(
            &format!("{:?} ({}:{}:{})", $expr, file!(), line!(), column!()),
            $crate::Level::Error,
        );
    };
}

#[cfg(all(feature = "report-macros", feature = "sentry"))]
#[macro_export]
macro_rules! report_internal_error {
    ( $expr: expr ) => {
        $expr
            .inspect_err(|err| {
                $crate::capture_message(
                    &format!("{err:?} ({}:{}:{})", file!(), line!(), column!()),
                    $crate::Level::Error,
                );
            })
            .map_err(|_| ::revolt_result::create_error!(InternalError))
    };
}

/// Paths to search for configuration
static CONFIG_SEARCH_PATHS: [&str; 3] = [
    // current working directory
    "Revolt.toml",
    // current working directory - overrides file
    "Revolt.overrides.toml",
    // root directory, for Docker containers
    "/Revolt.toml",
];

/// Path to search for test overrides
static TEST_OVERRIDE_PATH: &str = "Revolt.test-overrides.toml";

/// Configuration builder
static CONFIG_BUILDER: LazyLock<RwLock<Config>> = LazyLock::new(|| {
    RwLock::new({
        let mut builder = Config::builder().add_source(File::from_str(
            include_str!("../Revolt.toml"),
            FileFormat::Toml,
        ));

        let cwd = std::env::current_dir().unwrap();
        let mut cwd: Option<&Path> = Some(&cwd);

        while let Some(path) = cwd {
            for config_path in CONFIG_SEARCH_PATHS {
                let config_path = path.join(config_path);
                if config_path.exists() {
                    builder = builder
                        .add_source(File::new(config_path.to_str().unwrap(), FileFormat::Toml));
                }
            }

            cwd = path.parent();
        }

        if std::env::var("TEST_DB").is_ok() {
            builder = builder.add_source(File::from_str(
                include_str!("../Revolt.test.toml"),
                FileFormat::Toml,
            ));

            // recursively search upwards for an overrides file (if there is one)
            if let Ok(cwd) = std::env::current_dir() {
                let mut path = Some(cwd.as_path());
                while let Some(current_path) = path {
                    let target_path = current_path.join(TEST_OVERRIDE_PATH);
                    if target_path.exists() {
                        builder = builder
                            .add_source(File::new(target_path.to_str().unwrap(), FileFormat::Toml));
                    }

                    path = current_path.parent();
                }
            }
        }

        builder = builder.add_source(Environment::with_prefix("REVOLT").separator("__"));

        builder.build().unwrap()
    })
});

#[derive(Deserialize, Debug, Clone)]
pub struct Database {
    pub mongodb: String,
    pub redis: String,
    pub redis_pubsub: Option<String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct RabbitQueues {
    pub acks: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Rabbit {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub default_exchange: String,
    pub queues: RabbitQueues,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Hosts {
    pub app: String,
    pub api: String,
    pub events: String,
    pub autumn: String,
    pub january: String,
    pub livekit: HashMap<String, String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ApiRegistration {
    pub invite_only: bool,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ApiSmtp {
    pub host: String,
    pub username: String,
    pub password: String,
    pub from_address: String,
    pub reply_to: Option<String>,
    pub port: Option<i32>,
    pub use_tls: Option<bool>,
    pub use_starttls: Option<bool>,
    pub expiry: EmailExpiry,
}

/// Email expiration config
#[derive(Deserialize, Debug, Clone)]
pub struct EmailExpiry {
    /// How long email verification codes should last for (in seconds)
    pub expire_verification: i64,
    /// How long password reset codes should last for (in seconds)
    pub expire_password_reset: i64,
    /// How long account deletion codes should last for (in seconds)
    pub expire_account_deletion: i64,
}

#[derive(Deserialize, Debug, Clone)]
pub struct PushVapid {
    pub queue: String,
    pub private_key: String,
    pub public_key: String,
    /// Previous private key, tried once when a push service rejects the
    /// primary (401/403) so dormant subscriptions survive a rotation.
    /// Empty = fallback disabled. Defaulted so a config without it still boots.
    #[serde(default)]
    pub legacy_private_key: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct PushUnifiedPush {
    pub queue: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct PushFcm {
    pub queue: String,
    pub key_type: String,
    pub project_id: String,
    pub private_key_id: String,
    pub private_key: String,
    pub client_email: String,
    pub client_id: String,
    pub auth_uri: String,
    pub token_uri: String,
    pub auth_provider_x509_cert_url: String,
    pub client_x509_cert_url: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct PushApn {
    pub queue: String,
    pub sandbox: bool,
    pub pkcs8: String,
    pub key_id: String,
    pub team_id: String,
    /// APNs topic — must equal the iOS app's bundle identifier, or Apple
    /// rejects every push with `TopicDisallowed` and nothing is delivered.
    pub topic: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ApiSecurityCaptcha {
    pub hcaptcha_key: String,
    pub hcaptcha_sitekey: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ApiSecurityShield {
    pub host: String,
    pub key: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ApiSecurity {
    pub shield: ApiSecurityShield,
    pub voso_legacy_token: String,
    pub captcha: ApiSecurityCaptcha,
    pub trust_cloudflare: bool,
    pub easypwned: String,
    pub tenor_key: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ApiWorkers {
    pub max_concurrent_connections: usize,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ApiLiveKit {
    pub call_ring_duration: usize,
    pub nodes: HashMap<String, LiveKitNode>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct LiveKitNode {
    pub url: String,
    pub lat: f64,
    pub lon: f64,
    pub key: String,
    pub secret: String,

    // whether to hide the node in the nodes list
    #[serde(default)]
    pub private: bool,

    // The node runs against its own Redis (a different region), so this
    // deployment's LiveKit `nodes` / `room_node_map` hashes never describe
    // it. The voice-ingress ghost sweep must not judge channels pinned to
    // such a node: to the local Redis they always look unrouted.
    #[serde(default)]
    pub remote: bool,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ApiUsers {
    pub early_adopter_cutoff: Option<u64>,
    pub min_username_length: usize,
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct ApiOauthGoogle {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub redirect_uri: String,
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct ApiOauthApple {
    #[serde(default)]
    pub enabled: bool,
    /// Services ID acting as the OAuth client id (e.g. "gg.sloga.signin")
    #[serde(default)]
    pub client_id: String,
    /// Apple Developer Team ID
    #[serde(default)]
    pub team_id: String,
    /// Key ID of the Sign in with Apple private key
    #[serde(default)]
    pub key_id: String,
    /// Contents of the .p8 private key (PKCS#8 PEM)
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub redirect_uri: String,
}

/// Twitch OAuth app used for CHANNEL LINKING (not login). No user tokens
/// are stored; live checks use a client-credentials app token.
#[derive(Deserialize, Debug, Clone, Default)]
pub struct ApiOauthTwitch {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub redirect_uri: String,
}

/// YouTube channel linking. May reuse the Google login OAuth client
/// (same client_id/secret) with an extra redirect URI; youtube.readonly is
/// a Google "sensitive" scope — consent-screen verification required or
/// grants cap at 100 users.
#[derive(Deserialize, Debug, Clone, Default)]
pub struct ApiOauthYoutube {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub redirect_uri: String,
}

/// Kick channel linking (not login). Same posture as Twitch: no user
/// tokens are stored — the one-shot token is revoked after the identity
/// fetch and live checks use a client-credentials app token. Kick's OAuth
/// 2.1 endpoints require PKCE even for confidential clients.
#[derive(Deserialize, Debug, Clone, Default)]
pub struct ApiOauthKick {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub redirect_uri: String,
}

/// Import an existing community into Sloga.
///
/// The primary path (server templates) hits a PUBLIC, unauthenticated
/// Discord endpoint (`GET /guilds/templates/{code}`), so it needs no
/// credentials at all — `enabled` gates it alone. The sticker step is the
/// bot upgrade: it needs a Discord application whose bot the importing
/// user adds to their guild. Both keys belong in Revolt.overrides.toml,
/// never in the baked config.
#[derive(Deserialize, Clone, Default)]
pub struct ApiImportDiscord {
    #[serde(default)]
    pub enabled: bool,
    /// Discord application id of the importer bot. Public by nature — it
    /// appears verbatim in the bot-invite URL shown to users. Empty =
    /// sticker import off.
    #[serde(default)]
    pub client_id: String,
    /// Bot token. SECRET: read only where the outbound Discord API call is
    /// made, never logged, never surfaced in any response body.
    #[serde(default)]
    pub bot_token: String,
}

impl ApiImportDiscord {
    /// Whether the optional sticker-import step is available. The template
    /// import can be on while this is off; never the reverse.
    pub fn stickers_enabled(&self) -> bool {
        self.enabled && !self.client_id.is_empty() && !self.bot_token.is_empty()
    }
}

impl std::fmt::Debug for ApiImportDiscord {
    /// Same output as the derive, except `bot_token` is never printed
    /// (`init()` prints the whole config at boot)
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Exhaustive destructure: a new field fails to compile until it is
        // either printed or deliberately redacted here
        let ApiImportDiscord {
            enabled,
            client_id,
            bot_token: _,
        } = self;

        f.debug_struct("ApiImportDiscord")
            .field("enabled", enabled)
            .field("client_id", client_id)
            .field("bot_token", &"<redacted>")
            .finish()
    }
}

/// An import source read through an operator-run bot account on a
/// Revolt-style platform (`stoat`, `fluxer`). The user adds the bot to the
/// server they want to import. Base URLs are operator config only, never
/// user input or job data. `bot_token` belongs in Revolt.overrides.toml,
/// never in the baked config.
///
/// Fields left out of a table come out empty, and an empty URL keeps the
/// source not `ready()`; the baked Revolt.toml supplies the public URLs.
#[derive(Deserialize, Clone, Default)]
pub struct ApiImportBotSource {
    #[serde(default)]
    pub enabled: bool,
    /// API base, e.g. `https://api.stoat.chat`
    #[serde(default)]
    pub api_url: String,
    /// Web app base, used to build the add-bot link shown to users
    #[serde(default)]
    pub app_url: String,
    /// CDN base for icons, banners and emoji
    #[serde(default)]
    pub cdn_url: String,
    /// Bot / application id. Public by nature: it appears in the add-bot link
    #[serde(default)]
    pub bot_id: String,
    /// Bot token. SECRET: read only where the outbound API call is made,
    /// never logged, never surfaced in any response body.
    #[serde(default)]
    pub bot_token: String,
    /// crond makes the bot leave any server it joined more than this many
    /// hours ago that no import job is using (a user who added the bot and
    /// never finished verifying). `0`, the default, turns that reconcile off.
    /// Stoat and Fluxer read it; Matrix does not yet.
    ///
    /// Opt-in, and on exactly ONE deployment: each crond judges "no job is
    /// using it" by its own database, so a second deployment holding the
    /// same bot token would evict the bot from servers the first one is
    /// importing.
    #[serde(default)]
    pub reconcile_after_hours: u32,
}

impl ApiImportBotSource {
    fn with_urls(api_url: &str, app_url: &str, cdn_url: &str) -> Self {
        Self {
            enabled: false,
            api_url: api_url.to_string(),
            app_url: app_url.to_string(),
            cdn_url: cdn_url.to_string(),
            bot_id: String::new(),
            bot_token: String::new(),
            reconcile_after_hours: 0,
        }
    }

    fn stoat_default() -> Self {
        Self::with_urls(
            "https://api.stoat.chat",
            "https://stoat.chat",
            "https://cdn.stoatusercontent.com",
        )
    }

    fn fluxer_default() -> Self {
        Self::with_urls(
            "https://api.fluxer.app",
            "https://fluxer.app",
            "https://fluxerusercontent.com",
        )
    }

    /// Whether imports from this source may run. Fails closed: switched on,
    /// every key the read path needs set, and the shared challenge secret
    /// set (there is no fallback key).
    pub fn ready(&self, challenge_secret: &str) -> bool {
        self.enabled
            && !self.bot_id.is_empty()
            && !self.bot_token.is_empty()
            && !self.api_url.is_empty()
            && !self.cdn_url.is_empty()
            && !challenge_secret.is_empty()
    }
}

impl std::fmt::Debug for ApiImportBotSource {
    /// Same output as a derive, except `bot_token` is never printed
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Exhaustive destructure: a new field fails to compile until it is
        // either printed or deliberately redacted here
        let ApiImportBotSource {
            enabled,
            api_url,
            app_url,
            cdn_url,
            bot_id,
            bot_token: _,
            reconcile_after_hours,
        } = self;

        f.debug_struct("ApiImportBotSource")
            .field("enabled", enabled)
            .field("api_url", api_url)
            .field("app_url", app_url)
            .field("cdn_url", cdn_url)
            .field("bot_id", bot_id)
            .field("bot_token", &"<redacted>")
            .field("reconcile_after_hours", reconcile_after_hours)
            .finish()
    }
}

fn default_matrix_max_joins() -> u32 {
    8
}

/// Import a Matrix space through an operator-run bot account the user
/// invites to the space. `access_token` belongs in Revolt.overrides.toml,
/// never in the baked config.
#[derive(Deserialize, Clone)]
pub struct ApiImportMatrix {
    #[serde(default)]
    pub enabled: bool,
    /// Client-server API base of the bot's homeserver
    #[serde(default)]
    pub homeserver_url: String,
    /// Full user id of the bot, e.g. `@sloga-import:<homeserver>`
    #[serde(default)]
    pub bot_user_id: String,
    /// Bot access token. SECRET: read only where the outbound call is made,
    /// never logged, never surfaced in any response body.
    #[serde(default)]
    pub access_token: String,
    /// Child-room join budget per import
    #[serde(default = "default_matrix_max_joins")]
    pub max_joins: u32,
}

impl Default for ApiImportMatrix {
    fn default() -> Self {
        Self {
            enabled: false,
            homeserver_url: String::new(),
            bot_user_id: String::new(),
            access_token: String::new(),
            max_joins: default_matrix_max_joins(),
        }
    }
}

impl ApiImportMatrix {
    /// Whether Matrix imports may run. Same fail-closed rule as
    /// [`ApiImportBotSource::ready`].
    pub fn ready(&self, challenge_secret: &str) -> bool {
        self.enabled
            && !self.homeserver_url.is_empty()
            && !self.bot_user_id.is_empty()
            && !self.access_token.is_empty()
            && !challenge_secret.is_empty()
    }
}

impl std::fmt::Debug for ApiImportMatrix {
    /// Same output as a derive, except `access_token` is never printed
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Exhaustive destructure: a new field fails to compile until it is
        // either printed or deliberately redacted here
        let ApiImportMatrix {
            enabled,
            homeserver_url,
            bot_user_id,
            access_token: _,
            max_joins,
        } = self;

        f.debug_struct("ApiImportMatrix")
            .field("enabled", enabled)
            .field("homeserver_url", homeserver_url)
            .field("bot_user_id", bot_user_id)
            .field("access_token", &"<redacted>")
            .field("max_joins", max_joins)
            .finish()
    }
}

#[derive(Deserialize, Clone)]
pub struct ApiImport {
    /// Key for the ownership-challenge codes of every bot source. SECRET,
    /// overrides only. Empty = no bot source is ready.
    #[serde(default)]
    pub challenge_secret: String,
    #[serde(default)]
    pub discord: ApiImportDiscord,
    #[serde(default = "ApiImportBotSource::stoat_default")]
    pub stoat: ApiImportBotSource,
    #[serde(default = "ApiImportBotSource::fluxer_default")]
    pub fluxer: ApiImportBotSource,
    #[serde(default)]
    pub matrix: ApiImportMatrix,
}

impl Default for ApiImport {
    fn default() -> Self {
        Self {
            challenge_secret: String::new(),
            discord: ApiImportDiscord::default(),
            stoat: ApiImportBotSource::stoat_default(),
            fluxer: ApiImportBotSource::fluxer_default(),
            matrix: ApiImportMatrix::default(),
        }
    }
}

impl ApiImport {
    pub fn stoat_ready(&self) -> bool {
        self.stoat.ready(&self.challenge_secret)
    }

    pub fn fluxer_ready(&self) -> bool {
        self.fluxer.ready(&self.challenge_secret)
    }

    pub fn matrix_ready(&self) -> bool {
        self.matrix.ready(&self.challenge_secret)
    }

    /// Whether any import source is switched on (enabled flags only). Gates
    /// the import job claim loop; each job's own source is re-checked when
    /// it runs.
    pub fn any_enabled(&self) -> bool {
        self.discord.enabled || self.stoat.enabled || self.fluxer.enabled || self.matrix.enabled
    }
}

impl std::fmt::Debug for ApiImport {
    /// Same output as a derive, except `challenge_secret` is never printed
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Exhaustive destructure: a new field fails to compile until it is
        // either printed or deliberately redacted here
        let ApiImport {
            challenge_secret: _,
            discord,
            stoat,
            fluxer,
            matrix,
        } = self;

        f.debug_struct("ApiImport")
            .field("challenge_secret", &"<redacted>")
            .field("discord", discord)
            .field("stoat", stoat)
            .field("fluxer", fluxer)
            .field("matrix", matrix)
            .finish()
    }
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct ApiOauth {
    #[serde(default)]
    pub google: ApiOauthGoogle,
    #[serde(default)]
    pub apple: ApiOauthApple,
    #[serde(default)]
    pub twitch: ApiOauthTwitch,
    #[serde(default)]
    pub youtube: ApiOauthYoutube,
    #[serde(default)]
    pub kick: ApiOauthKick,
}

/// A preconfigured global soundboard sound ("Sloga Sounds"), playable in any
/// server voice channel. `id` is an Autumn file id in the `soundboard` bucket;
/// the file must be uploaded and marked used out-of-band.
#[derive(Deserialize, Debug, Clone)]
pub struct ApiSoundboardDefaultSound {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub emoji: Option<String>,
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct ApiSoundboard {
    #[serde(default)]
    pub default_sounds: Vec<ApiSoundboardDefaultSound>,
}

/// A curated first-party app-catalog entry ("Add apps" panel). `bot_id`
/// must reference an existing PUBLIC bot; entries that fail to resolve or
/// are not public are skipped fail-soft at serve time (a misconfigured id
/// must never 500 the whole catalog).
#[derive(Deserialize, Debug, Clone)]
pub struct ApiAppCatalogEntry {
    pub bot_id: String,
    #[serde(default)]
    pub tagline: Option<String>,
}

// `Default` + `serde(default)` are load-bearing here (as on every optional
// config table): a non-defaulted key panics EVERY service at boot when
// parsing configs that lack it.
#[derive(Deserialize, Debug, Clone, Default)]
pub struct ApiApps {
    #[serde(default)]
    pub catalog: Vec<ApiAppCatalogEntry>,
}

/// Server-side GIF search proxy (fills the client's GIF picker). The client
/// only ever talks to delta; delta queries the provider with this key, so
/// user session tokens and IPs never reach the third party. Empty key =
/// picker returns no results (feature off).
#[derive(Deserialize, Debug, Clone, Default)]
pub struct ApiGifs {
    #[serde(default)]
    pub giphy_key: String,
}

/// Ko-fi donation webhook. Both secrets belong in Revolt.overrides.toml,
/// never in the baked config. An empty `verification_token` means every
/// webhook call is refused.
#[derive(Deserialize, Debug, Clone)]
#[serde(default)]
pub struct ApiKofi {
    /// Shared token Ko-fi sends with each webhook, compared in constant time
    pub verification_token: String,
    /// Server secret keying the HMAC of payer emails (never a plain hash)
    pub email_hmac_key: String,
    /// Public Ko-fi page linked from the client
    pub page_url: String,
}

impl Default for ApiKofi {
    fn default() -> Self {
        Self {
            verification_token: String::new(),
            email_hmac_key: String::new(),
            page_url: "https://ko-fi.com/slogatech".to_string(),
        }
    }
}

/// Game data sources (Steam, Blizzard, Riot) used for game cards and
/// lookups. The Blizzard client secret and `internal_key` belong in
/// Revolt.overrides.toml or the environment, never in the baked config.
/// Empty Blizzard credentials turn WoW cards off.
#[derive(Deserialize, Clone)]
#[serde(default)]
pub struct ApiGamedata {
    /// Battle.net OAuth client id
    pub blizzard_client_id: String,
    /// Battle.net OAuth client secret
    pub blizzard_client_secret: String,
    /// Shared key that lets an internal caller ask January for game cards
    pub internal_key: String,
    /// January base URL the embed worker uses when it sends `internal_key`.
    /// Must be http(s) on localhost, a loopback or an RFC 1918 address (e.g.
    /// `http://127.0.0.1:14705`); otherwise the key is never sent. Not a
    /// secret.
    pub internal_january: String,
    /// Length of the Steam store budget window, in seconds
    pub steam_store_window_secs: u64,
    /// Steam store calls per window for embeds
    pub steam_store_embed_budget: u32,
    /// Steam store calls per window for interactive lookups
    pub steam_store_interactive_budget: u32,
    /// Steam news calls per Steam store window
    pub steam_news_per_window: u32,
    /// Blizzard API calls per second, shared by every pool
    pub blizzard_per_second: u32,
}

impl Default for ApiGamedata {
    fn default() -> Self {
        Self {
            blizzard_client_id: String::new(),
            blizzard_client_secret: String::new(),
            internal_key: String::new(),
            internal_january: String::new(),
            steam_store_window_secs: 300,
            steam_store_embed_budget: 100,
            steam_store_interactive_budget: 50,
            steam_news_per_window: 60,
            blizzard_per_second: 20,
        }
    }
}

/// Stripe Checkout (the Cipher sale). Both secrets belong in
/// Revolt.overrides.toml under an explicit `[api.stripe]` header (env form
/// `REVOLT__API__STRIPE__...`, double underscores), never in the baked
/// config. An empty `webhook_secret` means every webhook call is refused.
///
/// `Default` is hand-written for the URLs and the tolerance, and `Debug` is
/// hand-written so `init()`'s config dump never prints a secret.
#[derive(Deserialize, Clone)]
#[serde(default)]
pub struct ApiStripe {
    /// Stripe API secret key (`sk_live_...` / `sk_test_...`)
    pub secret_key: String,
    /// Signing secret of the webhook endpoint (`whsec_...`)
    pub webhook_secret: String,
    /// Events and sessions whose `livemode` differs are ignored
    pub expect_livemode: bool,
    /// Where Checkout sends the buyer back, per `return_to`
    pub success_url_web: String,
    pub cancel_url_web: String,
    pub success_url_shell: String,
    pub cancel_url_shell: String,
    /// Maximum age, in seconds, of a webhook signature timestamp
    pub tolerance_secs: u64,
    /// Stripe Tax on Checkout, with tax-inclusive prices: the buyer pays the
    /// list price and Stripe carves out the tax where we are registered.
    /// Stripe refuses every checkout while Stripe Tax is not active in the
    /// account, so turn this on only once it is
    pub automatic_tax: bool,
}

impl Default for ApiStripe {
    fn default() -> Self {
        Self {
            secret_key: String::new(),
            webhook_secret: String::new(),
            expect_livemode: false,
            success_url_web: "https://app.sloga.gg/settings?cipher=success".to_string(),
            cancel_url_web: "https://app.sloga.gg/settings?cipher=cancel".to_string(),
            success_url_shell: "https://sloga.gg/cipher/thanks/".to_string(),
            cancel_url_shell: "https://sloga.gg/cipher/".to_string(),
            tolerance_secs: 300,
            automatic_tax: false,
        }
    }
}

impl std::fmt::Debug for ApiGamedata {
    /// Same output as the derive, except `blizzard_client_secret` and
    /// `internal_key` are never printed
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Exhaustive destructure: a new field fails to compile until it is
        // either printed or deliberately redacted here
        let ApiGamedata {
            blizzard_client_id,
            blizzard_client_secret: _,
            internal_key: _,
            internal_january,
            steam_store_window_secs,
            steam_store_embed_budget,
            steam_store_interactive_budget,
            steam_news_per_window,
            blizzard_per_second,
        } = self;

        f.debug_struct("ApiGamedata")
            .field("blizzard_client_id", blizzard_client_id)
            .field("blizzard_client_secret", &"<redacted>")
            .field("internal_key", &"<redacted>")
            .field("internal_january", internal_january)
            .field("steam_store_window_secs", steam_store_window_secs)
            .field("steam_store_embed_budget", steam_store_embed_budget)
            .field("steam_store_interactive_budget", steam_store_interactive_budget)
            .field("steam_news_per_window", steam_news_per_window)
            .field("blizzard_per_second", blizzard_per_second)
            .finish()
    }
}

impl std::fmt::Debug for ApiStripe {
    /// Same output as the derive, except the two secrets print as
    /// `"<redacted>"` (or `"<unset>"` when empty)
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn redact(secret: &str) -> &'static str {
            if secret.is_empty() {
                "<unset>"
            } else {
                "<redacted>"
            }
        }

        // Exhaustive destructure: a new field fails to compile until it is
        // either printed or deliberately redacted here
        let ApiStripe {
            secret_key,
            webhook_secret,
            expect_livemode,
            success_url_web,
            cancel_url_web,
            success_url_shell,
            cancel_url_shell,
            tolerance_secs,
            automatic_tax,
        } = self;

        f.debug_struct("ApiStripe")
            .field("secret_key", &redact(secret_key))
            .field("webhook_secret", &redact(webhook_secret))
            .field("expect_livemode", expect_livemode)
            .field("success_url_web", success_url_web)
            .field("cancel_url_web", cancel_url_web)
            .field("success_url_shell", success_url_shell)
            .field("cancel_url_shell", cancel_url_shell)
            .field("tolerance_secs", tolerance_secs)
            .field("automatic_tax", automatic_tax)
            .finish()
    }
}

/// App Store Server API + notification verification (S6). Secrets only in Revolt.overrides.toml / env
/// (REVOLT__API__APPSTORE__PRIVATE_KEY). Debug is hand-written: private_key never printed.
#[derive(Deserialize, Clone)]
#[serde(default)]
pub struct ApiAppStore {
    pub issuer_id: String,
    pub key_id: String,
    /// In-App Purchase key, PEM (PKCS#8 EC P-256)
    pub private_key: String,
    /// Default "gg.sloga.app"
    pub bundle_id: String,
    /// Default 6809989506
    pub app_apple_id: u64,
    /// "Production" | "Sandbox": the deployment's own environment
    pub environment: String,
    /// SHA-256 hex of Apple Root CA - G3 (DER). A literal here (config does
    /// not depend on payments); the payments crate pins it equal to
    /// `APPLE_ROOT_G3_SHA256_HEX`
    pub root_ca_g3_sha256: String,
}

impl Default for ApiAppStore {
    fn default() -> Self {
        Self {
            issuer_id: String::new(),
            key_id: String::new(),
            private_key: String::new(),
            bundle_id: "gg.sloga.app".to_string(),
            app_apple_id: 6809989506,
            environment: "Production".to_string(),
            root_ca_g3_sha256: "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179"
                .to_string(),
        }
    }
}

impl std::fmt::Debug for ApiAppStore {
    /// Same output as the derive, except `private_key` prints as
    /// `"<redacted>"` (or `"<unset>"` when empty)
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Exhaustive destructure: a new field fails to compile until it is
        // either printed or deliberately redacted here
        let ApiAppStore {
            issuer_id,
            key_id,
            private_key,
            bundle_id,
            app_apple_id,
            environment,
            root_ca_g3_sha256,
        } = self;

        f.debug_struct("ApiAppStore")
            .field("issuer_id", issuer_id)
            .field("key_id", key_id)
            .field("private_key", &redact_store_key(private_key))
            .field("bundle_id", bundle_id)
            .field("app_apple_id", app_apple_id)
            .field("environment", environment)
            .field("root_ca_g3_sha256", root_ca_g3_sha256)
            .finish()
    }
}

/// Google Play Developer API + RTDN (S6). Secrets only in Revolt.overrides.toml / env
/// (REVOLT__API__GOOGLEPLAY__PRIVATE_KEY). Debug is hand-written: private_key never printed.
#[derive(Deserialize, Clone)]
#[serde(default)]
pub struct ApiGooglePlay {
    /// Default "gg.sloga.app"
    pub package_name: String,
    pub client_email: String,
    /// Service-account key, PEM (PKCS#8 RSA)
    pub private_key: String,
    /// Default "https://oauth2.googleapis.com/token"
    pub token_uri: String,
    /// "projects/{p}/subscriptions/{s}"; empty = RTDN not pulled
    pub pubsub_subscription: String,
}

impl Default for ApiGooglePlay {
    fn default() -> Self {
        Self {
            package_name: "gg.sloga.app".to_string(),
            client_email: String::new(),
            private_key: String::new(),
            token_uri: "https://oauth2.googleapis.com/token".to_string(),
            pubsub_subscription: String::new(),
        }
    }
}

impl std::fmt::Debug for ApiGooglePlay {
    /// Same output as the derive, except `private_key` prints as
    /// `"<redacted>"` (or `"<unset>"` when empty)
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Exhaustive destructure: a new field fails to compile until it is
        // either printed or deliberately redacted here
        let ApiGooglePlay {
            package_name,
            client_email,
            private_key,
            token_uri,
            pubsub_subscription,
        } = self;

        f.debug_struct("ApiGooglePlay")
            .field("package_name", package_name)
            .field("client_email", client_email)
            .field("private_key", &redact_store_key(private_key))
            .field("token_uri", token_uri)
            .field("pubsub_subscription", pubsub_subscription)
            .finish()
    }
}

/// What the store Debug impls print for a private key
fn redact_store_key(secret: &str) -> &'static str {
    if secret.is_empty() {
        "<unset>"
    } else {
        "<redacted>"
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct Api {
    pub registration: ApiRegistration,
    pub smtp: ApiSmtp,
    pub security: ApiSecurity,
    pub workers: ApiWorkers,
    pub livekit: ApiLiveKit,
    pub users: ApiUsers,
    #[serde(default)]
    pub oauth: ApiOauth,
    #[serde(default)]
    pub soundboard: ApiSoundboard,
    #[serde(default)]
    pub gifs: ApiGifs,
    #[serde(default)]
    pub apps: ApiApps,
    #[serde(default)]
    pub import: ApiImport,
    #[serde(default)]
    pub kofi: ApiKofi,
    #[serde(default)]
    pub gamedata: ApiGamedata,
    #[serde(default)]
    pub stripe: ApiStripe,
    #[serde(default)]
    pub appstore: ApiAppStore,
    #[serde(default)]
    pub googleplay: ApiGooglePlay,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Pushd {
    pub production: bool,
    pub exchange: String,
    pub mass_mention_chunk_size: usize,
    pub render_cache_time: usize,

    // Queues
    pub message_queue: String,
    pub mass_mention_queue: String,
    pub dm_call_queue: String,
    pub fr_accepted_queue: String,
    pub fr_received_queue: String,
    pub generic_queue: String,
    pub calendar_event_queue: String,
    pub protected_seat_request_queue: String,
    pub ack_queue: String,

    pub vapid: PushVapid,
    pub unifiedpush: PushUnifiedPush,
    pub fcm: PushFcm,
    pub apn: PushApn,
}

impl Pushd {
    fn get_routing_key(&self, key: String) -> String {
        match self.production {
            true => key + "-prd",
            false => key + "-tst",
        }
    }

    pub fn get_ack_routing_key(&self) -> String {
        self.get_routing_key(self.ack_queue.clone())
    }

    pub fn get_message_routing_key(&self) -> String {
        self.get_routing_key(self.message_queue.clone())
    }

    pub fn get_mass_mention_routing_key(&self) -> String {
        self.get_routing_key(self.mass_mention_queue.clone())
    }

    pub fn get_dm_call_routing_key(&self) -> String {
        self.get_routing_key(self.dm_call_queue.clone())
    }

    pub fn get_fr_accepted_routing_key(&self) -> String {
        self.get_routing_key(self.fr_accepted_queue.clone())
    }

    pub fn get_fr_received_routing_key(&self) -> String {
        self.get_routing_key(self.fr_received_queue.clone())
    }

    pub fn get_generic_routing_key(&self) -> String {
        self.get_routing_key(self.generic_queue.clone())
    }

    pub fn get_calendar_event_routing_key(&self) -> String {
        self.get_routing_key(self.calendar_event_queue.clone())
    }

    pub fn get_protected_seat_request_routing_key(&self) -> String {
        self.get_routing_key(self.protected_seat_request_queue.clone())
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct January {
    pub blocked_domains: Vec<String>,
    /// Emit Audio embeds for direct audio links and serve `GET /audio`
    pub audio_embeds: bool,
    /// Largest audio file (in bytes) that is embedded or relayed
    pub max_audio_bytes: usize,
    /// Maximum number of concurrent `/audio` streams
    pub max_audio_streams: usize,
    /// Wall-clock limit (in seconds) for a single `/audio` stream
    pub max_audio_stream_secs: u64,
}

#[derive(Deserialize, Debug, Clone)]
pub struct FilesLimit {
    pub min_file_size: usize,
    pub min_resolution: [usize; 2],
    pub max_mega_pixels: usize,
    pub max_pixel_side: usize,
}

#[derive(Deserialize, Clone)]
pub struct FilesS3 {
    pub endpoint: String,
    pub path_style_buckets: bool,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub default_bucket: String,
}

impl std::fmt::Debug for FilesS3 {
    /// Same output as the derive, except `secret_access_key` is never printed
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Exhaustive destructure: a new field fails to compile until it is
        // either printed or deliberately redacted here
        let FilesS3 {
            endpoint,
            path_style_buckets,
            region,
            access_key_id,
            secret_access_key: _,
            default_bucket,
        } = self;

        f.debug_struct("FilesS3")
            .field("endpoint", endpoint)
            .field("path_style_buckets", path_style_buckets)
            .field("region", region)
            .field("access_key_id", access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field("default_bucket", default_bucket)
            .finish()
    }
}

/// Secret map whose Debug never prints values.
#[derive(Clone, Default)]
pub struct RedactedKeys(pub HashMap<String, String>);

impl std::fmt::Debug for RedactedKeys {
    /// Prints the ids only, sorted, e.g. `RedactedKeys(["legacy"])`
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut ids: Vec<&String> = self.0.keys().collect();
        ids.sort();
        f.debug_tuple("RedactedKeys").field(&ids).finish()
    }
}

/// Hand-written instead of derived: serde's stock type errors quote the value
/// they were given (`invalid type: string "<key>"`), and a config error ends
/// up in a boot panic. Accepts a table of strings only; no error built here
/// contains any part of the value.
impl<'de> Deserialize<'de> for RedactedKeys {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // `deserialize_any` hands the value's real kind to the visitor, so no
        // format-level conversion error (which may quote it) fires first
        deserializer.deserialize_any(RedactedKeysVisitor)
    }
}

struct RedactedKeysVisitor;

impl RedactedKeysVisitor {
    fn reject<E: serde::de::Error>(found: &str) -> E {
        E::custom(format!(
            "files.decrypt_keys must be a table of `id = \"base64 key\"`, not {found}"
        ))
    }
}

impl<'de> serde::de::Visitor<'de> for RedactedKeysVisitor {
    type Value = RedactedKeys;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a table of `id = \"base64 key\"`")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut keys = HashMap::new();
        while let Some((id, value)) = map.next_entry::<String, RedactedKeyValue>()? {
            keys.insert(id, value.0);
        }
        Ok(RedactedKeys(keys))
    }

    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
        Err(Self::reject("a string"))
    }

    fn visit_borrowed_str<E: serde::de::Error>(self, _: &'de str) -> Result<Self::Value, E> {
        Err(Self::reject("a string"))
    }

    fn visit_string<E: serde::de::Error>(self, _: String) -> Result<Self::Value, E> {
        Err(Self::reject("a string"))
    }

    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Err(Self::reject("a boolean"))
    }

    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Err(Self::reject("a number"))
    }

    fn visit_i128<E: serde::de::Error>(self, _: i128) -> Result<Self::Value, E> {
        Err(Self::reject("a number"))
    }

    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Err(Self::reject("a number"))
    }

    fn visit_u128<E: serde::de::Error>(self, _: u128) -> Result<Self::Value, E> {
        Err(Self::reject("a number"))
    }

    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Err(Self::reject("a number"))
    }

    fn visit_bytes<E: serde::de::Error>(self, _: &[u8]) -> Result<Self::Value, E> {
        Err(Self::reject("bytes"))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Err(Self::reject("an empty value"))
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, _: A) -> Result<Self::Value, A::Error> {
        Err(Self::reject("an array"))
    }
}

/// One `decrypt_keys` value: a string, taken as is. Any other kind is rejected
/// without echoing it.
struct RedactedKeyValue(String);

impl<'de> Deserialize<'de> for RedactedKeyValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Not `deserialize_string`: config-rs would quietly turn `k1 = 5` into "5"
        deserializer.deserialize_any(RedactedKeyValueVisitor)
    }
}

struct RedactedKeyValueVisitor;

impl RedactedKeyValueVisitor {
    fn reject<E: serde::de::Error>(found: &str) -> E {
        E::custom(format!(
            "each files.decrypt_keys value must be a base64 key string, not {found}"
        ))
    }
}

impl<'de> serde::de::Visitor<'de> for RedactedKeyValueVisitor {
    type Value = RedactedKeyValue;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a base64 key string")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(RedactedKeyValue(value.to_owned()))
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(RedactedKeyValue(value))
    }

    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Err(Self::reject("a boolean"))
    }

    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Err(Self::reject("a number"))
    }

    fn visit_i128<E: serde::de::Error>(self, _: i128) -> Result<Self::Value, E> {
        Err(Self::reject("a number"))
    }

    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Err(Self::reject("a number"))
    }

    fn visit_u128<E: serde::de::Error>(self, _: u128) -> Result<Self::Value, E> {
        Err(Self::reject("a number"))
    }

    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Err(Self::reject("a number"))
    }

    fn visit_bytes<E: serde::de::Error>(self, _: &[u8]) -> Result<Self::Value, E> {
        Err(Self::reject("bytes"))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Err(Self::reject("an empty value"))
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, _: A) -> Result<Self::Value, A::Error> {
        Err(Self::reject("an array"))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, _: A) -> Result<Self::Value, A::Error> {
        Err(Self::reject("a table"))
    }
}

#[derive(Deserialize, Clone)]
pub struct Files {
    /// Primary (write) key, base64
    pub encryption_key: String,
    /// Id the primary key is registered under; "legacy" means rows with no `key_id`
    #[serde(default = "default_encryption_key_id")]
    pub encryption_key_id: String,
    /// Extra keys (id = base64 key) kept for reads and in-flight sessions
    #[serde(default)]
    pub decrypt_keys: RedactedKeys,
    /// Refuse to boot on the "legacy" id or the committed default key
    #[serde(default)]
    pub require_rotated_key: bool,
    pub webp_quality: f32,
    pub blocked_mime_types: Vec<String>,
    pub clamd_host: String,
    pub scan_mime_types: Vec<String>,

    pub limit: FilesLimit,
    pub preview: HashMap<String, [usize; 2]>,
    pub s3: FilesS3,
}

fn default_encryption_key_id() -> String {
    "legacy".to_string()
}

impl std::fmt::Debug for Files {
    /// Same output as the derive, except `encryption_key` is never printed and
    /// `decrypt_keys` shows ids only
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Exhaustive destructure: a new field fails to compile until it is
        // either printed or deliberately redacted here
        let Files {
            encryption_key: _,
            encryption_key_id,
            decrypt_keys,
            require_rotated_key,
            webp_quality,
            blocked_mime_types,
            clamd_host,
            scan_mime_types,
            limit,
            preview,
            s3,
        } = self;

        f.debug_struct("Files")
            .field("encryption_key", &"<redacted>")
            .field("encryption_key_id", encryption_key_id)
            .field("decrypt_keys", decrypt_keys)
            .field("require_rotated_key", require_rotated_key)
            .field("webp_quality", webp_quality)
            .field("blocked_mime_types", blocked_mime_types)
            .field("clamd_host", clamd_host)
            .field("scan_mime_types", scan_mime_types)
            .field("limit", limit)
            .field("preview", preview)
            .field("s3", s3)
            .finish()
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct GlobalLimits {
    pub group_size: usize,
    pub message_embeds: usize,
    pub message_replies: usize,
    pub message_reactions: usize,
    pub server_emoji: usize,
    pub server_stickers: usize,
    pub server_sounds: usize,
    pub server_roles: usize,
    pub server_channels: usize,
    pub threads_per_channel: usize,
    pub scheduled_messages_per_channel: usize,
    pub scheduled_messages_per_user: usize,
    pub followers_per_channel: usize,
    pub crossposts_per_hour: usize,

    pub new_user_hours: usize,

    pub body_limit_size: usize,

    pub restrict_server_creation: Vec<String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct FeaturesLimits {
    pub outgoing_friend_requests: usize,

    pub bots: usize,
    pub message_length: usize,
    pub message_attachments: usize,
    pub servers: usize,
    pub voice_quality: u32,
    pub video: bool,
    pub video_resolution: [u32; 2],
    pub video_aspect_ratio: [f32; 2],

    pub file_upload_size_limit: HashMap<String, usize>,
}

/// Upload-perk overlay. Not a full limits block: only these upload sizes
/// are laid over `default` for a user holding the upload perk.
#[derive(Deserialize, Debug, Clone, Default)]
pub struct PerkLimits {
    #[serde(default)]
    pub file_upload_size_limit: HashMap<String, usize>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct FeaturesLimitsCollection {
    pub global: GlobalLimits,

    pub new_user: FeaturesLimits,
    pub default: FeaturesLimits,

    // Limits for a guest account (`[features.guests]`). A named field, so
    // serde matches the `guest` key here before `roles` collects the rest.
    // Required, like `new_user` and `default`: the values live in the
    // embedded `Revolt.toml`, and a config that lost the table fails to load
    // rather than handing a guest some other block.
    pub guest: FeaturesLimits,

    // Must stay a named field: serde matches named keys before `roles`
    // collects the rest, and a partial `perk` table would not parse as a
    // full `FeaturesLimits` role. Absent = the perk is off.
    #[serde(default)]
    pub perk: Option<PerkLimits>,

    #[serde(flatten)]
    pub roles: HashMap<String, FeaturesLimits>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct LegalLinks {
    /// Terms of Service URL
    pub terms_of_service: String,
    /// Privacy Policy URL
    pub privacy_policy: String,
    /// Guidelines URL
    pub guidelines: String,
    /// Take It Down page URL; empty = not linked
    #[serde(default)]
    pub take_it_down: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct FeaturesAdvanced {
    #[serde(default)]
    pub process_message_delay_limit: u16,
}

impl Default for FeaturesAdvanced {
    fn default() -> Self {
        Self {
            process_message_delay_limit: 5,
        }
    }
}

/// Per-tier boost perk overrides. Every field is optional — `None` means
/// "no change from the global limit". Effective limits are
/// `max(global, override)` so an operator-raised global limit is never
/// LOWERED by boosting.
#[derive(Deserialize, Debug, Clone, Default)]
pub struct BoostTierPerks {
    #[serde(default)]
    pub server_emoji: Option<usize>,
    #[serde(default)]
    pub server_sounds: Option<usize>,
}

/// Server-boost feature configuration.
///
/// Ships fully OFF (`enabled = false` compiled into the defaults; absent
/// config keys cannot turn it on). NOTE: the config file sources are frozen
/// into the process at first access — flipping `[features.boosts] enabled`
/// in Revolt.overrides.toml requires RESTARTING delta AND crond (no rebuild,
/// no migration). Do not stage the edit ahead of time: it will silently
/// activate on the next incidental restart.
#[derive(Deserialize, Debug, Clone)]
pub struct BoostFeatures {
    /// Master switch for the whole feature (routes, perks, crond pruning)
    #[serde(default)]
    pub enabled: bool,
    /// Future billing seam: advertised to clients via the root route so
    /// they know whether a purchase flow exists. NO server code path
    /// consumes this in v1.
    #[serde(default)]
    pub purchases_enabled: bool,
    /// Boosts required for tiers 1/2/3 (Discord parity defaults: 2/7/14)
    #[serde(default = "BoostFeatures::default_tier_thresholds")]
    pub tier_thresholds: [u32; 3],
    /// Sanity cap on how many boosts one user may apply to one server
    #[serde(default = "BoostFeatures::default_max_per_user_per_server")]
    pub max_per_user_per_server: u32,
    #[serde(default = "BoostFeatures::default_tier1")]
    pub tier1: BoostTierPerks,
    #[serde(default = "BoostFeatures::default_tier2")]
    pub tier2: BoostTierPerks,
    #[serde(default = "BoostFeatures::default_tier3")]
    pub tier3: BoostTierPerks,
    /// Protected servers and channels (S5): its OWN flags, so turning Boosts on never turns Prot on.
    /// Boxed, like `Features::payments`: `Settings` is copied into many async frames, and
    /// inline it would cost every one of them its size
    #[serde(default)]
    pub protection: Box<ProtectionFeatures>,
}

impl Default for BoostFeatures {
    fn default() -> Self {
        Self {
            enabled: false,
            purchases_enabled: false,
            tier_thresholds: Self::default_tier_thresholds(),
            max_per_user_per_server: Self::default_max_per_user_per_server(),
            tier1: Self::default_tier1(),
            tier2: Self::default_tier2(),
            tier3: Self::default_tier3(),
            protection: Box::default(),
        }
    }
}

/// `[features.boosts.protection]`. Ships dark; flips need a delta AND crond
/// restart (config is frozen per process).
///
/// Every key is optional and takes the default below. A cost table that is
/// set must name all four tiers: a partial one fails the whole config at
/// startup rather than pricing a tier at zero.
#[derive(Deserialize, Debug, Clone)]
#[serde(default)]
pub struct ProtectionFeatures {
    /// Master switch for ledger reads and writes and the tank routes
    pub enabled: bool,
    /// Non-admin tank creation and goals
    pub self_serve_enabled: bool,
    /// The daily burn clock
    pub burn_enabled: bool,
    /// The day-30 purge (dry-run logging while off)
    pub deletion_enabled: bool,
    /// Founding Prot for Cipher members
    pub cipher_grants_enabled: bool,
    /// Prot per day for a protected channel, per slot tier
    pub channel_daily_cost: ProtTierCosts,
    /// Prot per day for a protected server, per slot tier
    pub server_daily_cost: ProtTierCosts,
    pub grace_days: u32,
    pub freeze_days: u32,
    pub final_warning_day: u32,
    /// Days before the tank runs dry that the owner is warned
    pub warn_days: Vec<u32>,
    pub min_reactivation_days: u32,
    pub launch_goal_deadline_days: u32,
    pub launch_window_days: u32,
    pub launch_seat_window_days: u32,
    /// Smallest contribution, in Prot
    pub min_contribution: i64,
    pub min_launch_goal_days: u32,
    pub withdraw_cutoff_hours: u32,
    /// Prot bought in the last this many hours can't go into a tank or a
    /// pledge (0 disables the hold)
    pub contribute_hold_hours: u32,
    /// Most Prot one wallet may hold
    pub wallet_cap: i64,
    /// Longest launch goal, in days (S5b; at most 3650)
    pub max_launch_goal_days: u32,
}

impl Default for ProtectionFeatures {
    fn default() -> Self {
        Self {
            enabled: false,
            self_serve_enabled: false,
            burn_enabled: false,
            deletion_enabled: false,
            cipher_grants_enabled: false,
            channel_daily_cost: ProtTierCosts {
                t10: 40,
                t25: 90,
                t50: 160,
                t100: 280,
            },
            server_daily_cost: ProtTierCosts {
                t10: 60,
                t25: 135,
                t50: 240,
                t100: 420,
            },
            grace_days: 5,
            freeze_days: 25,
            final_warning_day: 20,
            warn_days: vec![7, 3, 1],
            min_reactivation_days: 1,
            launch_goal_deadline_days: 30,
            launch_window_days: 7,
            launch_seat_window_days: 7,
            min_contribution: 50,
            min_launch_goal_days: 30,
            withdraw_cutoff_hours: 48,
            contribute_hold_hours: 72,
            wallet_cap: 100000,
            max_launch_goal_days: 365,
        }
    }
}

/// TOML `channel_daily_cost = { 10 = 40, 25 = 90, 50 = 160, 100 = 280 }`
#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtTierCosts {
    #[serde(rename = "10")]
    pub t10: i64,
    #[serde(rename = "25")]
    pub t25: i64,
    #[serde(rename = "50")]
    pub t50: i64,
    #[serde(rename = "100")]
    pub t100: i64,
}

impl BoostFeatures {
    fn default_tier_thresholds() -> [u32; 3] {
        [2, 7, 14]
    }

    fn default_max_per_user_per_server() -> u32 {
        100
    }

    fn default_tier1() -> BoostTierPerks {
        BoostTierPerks {
            server_emoji: Some(200),
            server_sounds: Some(48),
        }
    }

    fn default_tier2() -> BoostTierPerks {
        BoostTierPerks {
            server_emoji: Some(300),
            server_sounds: Some(72),
        }
    }

    fn default_tier3() -> BoostTierPerks {
        BoostTierPerks {
            server_emoji: Some(500),
            server_sounds: Some(96),
        }
    }

    /// Tier (0-3) for a given active boost count. Thresholds are read in
    /// ascending order; a misconfigured non-ascending array is clamped by
    /// taking the highest tier whose threshold is met.
    pub fn tier_for(&self, count: u32) -> u32 {
        let mut tier = 0;
        for (index, threshold) in self.tier_thresholds.iter().enumerate() {
            if count >= *threshold {
                tier = index as u32 + 1;
            }
        }
        tier
    }

    /// Boosts required for the tier after `tier`, if any
    pub fn next_tier_at(&self, tier: u32) -> Option<u32> {
        self.tier_thresholds.get(tier as usize).copied()
    }

    fn perks_up_to(&self, tier: u32) -> impl Iterator<Item = &BoostTierPerks> {
        [&self.tier1, &self.tier2, &self.tier3]
            .into_iter()
            .take(tier.min(3) as usize)
    }

    /// Effective per-server emoji cap for a tier: max(global, cumulative
    /// tier overrides). Returns the global limit unchanged when the feature
    /// is disabled.
    pub fn effective_server_emoji(&self, global: usize, tier: u32) -> usize {
        if !self.enabled {
            return global;
        }
        self.perks_up_to(tier)
            .filter_map(|perks| perks.server_emoji)
            .fold(global, usize::max)
    }

    /// Effective per-server soundboard cap for a tier (same semantics)
    pub fn effective_server_sounds(&self, global: usize, tier: u32) -> usize {
        if !self.enabled {
            return global;
        }
        self.perks_up_to(tier)
            .filter_map(|perks| perks.server_sounds)
            .fold(global, usize::max)
    }
}

/// Anti-spam: the copy-paste DM detector (with its pause on DMs to
/// strangers), the fan-out signal for end-to-end encrypted DMs and the daily
/// staff alert.
///
/// Ships OFF. Prod turns it on in Revolt.overrides.toml under an explicit
/// `[features.antispam]` header (env form `REVOLT__FEATURES__ANTISPAM__...`,
/// double underscores), then RESTARTS delta AND crond: config sources are
/// frozen into each process at first access. The fan-out signal has its own
/// switch, `e2ee_fanout_enabled`, and also needs `dm_dupe_enabled` (the kill
/// switch for every pause); read both through `e2ee_fanout_active()`.
///
/// `Default` is hand-written on purpose: a derived one would give
/// `dm_dupe_pause = false` and `dm_dupe_threshold = 0`. Read the threshold
/// and minimum length through `threshold()` / `min_chars()`, which clamp.
#[derive(Deserialize, Debug, Clone)]
#[serde(default)]
pub struct AntispamFeatures {
    /// Master switch for the copy-paste DM detector
    pub dm_dupe_enabled: bool,
    /// Pause the flagged account's DMs to strangers until staff review the
    /// report (false = report only)
    pub dm_dupe_pause: bool,
    /// Distinct non-friend DMs with the same text that trigger a flag
    pub dm_dupe_threshold: usize,
    /// The same for accounts younger than `[features.passkeys]
    /// noemail_guard_days` with no confirmed email (2 to `dm_dupe_threshold`;
    /// read through `noemail_threshold()`)
    pub dm_dupe_noemail_threshold: usize,
    /// How long a fingerprint is remembered per author
    pub dm_dupe_window_hours: u64,
    /// Normalized texts shorter than this are exempt (invite / link only)
    pub dm_dupe_min_chars: usize,
    /// Days after staff clear a flag before the detector may flag again
    pub dm_dupe_rearm_days: u64,
    /// Switch for the encrypted DM fan-out signal (also needs
    /// `dm_dupe_enabled`)
    pub e2ee_fanout_enabled: bool,
    /// Pause the account flagged by the fan-out signal until staff review the
    /// report (false = report only, the default: no DM guard is taken)
    pub e2ee_fanout_pause: bool,
    /// Distinct strangers written to without a reply, within the window,
    /// that flag an account (2 to 50)
    pub e2ee_fanout_threshold: usize,
    /// The same for accounts younger than 14 days (never above the other)
    pub e2ee_fanout_new_account_threshold: usize,
    /// How long a stranger stays counted per author (1 to 48)
    pub e2ee_fanout_window_hours: u64,
    /// How long the signal remembers who wrote to whom, a reply (1 to 90)
    pub e2ee_fanout_reply_memory_days: u64,
    /// Master switch for the daily staff alert (crond)
    pub daily_enabled: bool,
    /// UTC hour at or after which the daily scan runs
    pub daily_run_hour_utc: u64,
    /// Only accounts created within this many days are scanned
    pub daily_account_age_days: u64,
    /// Minimum non-friend DMs before an account is considered
    pub daily_min_nonfriend_dms: usize,
    /// Flag only when at most this share of those DMs got a reply
    pub daily_max_reply_ratio: f64,
    /// Flag only when the account sent at most this many non-DM messages
    pub daily_max_public_messages: u64,
    /// Days before the same account may be reported by the scan again
    pub daily_report_cooldown_days: u64,
    /// Cap on reports filed per daily run
    pub daily_max_reports_per_run: usize,
}

impl Default for AntispamFeatures {
    fn default() -> Self {
        Self {
            dm_dupe_enabled: false,
            dm_dupe_pause: true,
            dm_dupe_threshold: 3,
            dm_dupe_noemail_threshold: 2,
            dm_dupe_window_hours: 24,
            dm_dupe_min_chars: 30,
            dm_dupe_rearm_days: 30,
            e2ee_fanout_enabled: false,
            e2ee_fanout_pause: false,
            e2ee_fanout_threshold: 10,
            e2ee_fanout_new_account_threshold: 5,
            e2ee_fanout_window_hours: 24,
            e2ee_fanout_reply_memory_days: 30,
            daily_enabled: false,
            daily_run_hour_utc: 14,
            daily_account_age_days: 14,
            daily_min_nonfriend_dms: 5,
            daily_max_reply_ratio: 0.25,
            daily_max_public_messages: 3,
            daily_report_cooldown_days: 30,
            daily_max_reports_per_run: 10,
        }
    }
}

impl AntispamFeatures {
    /// Flag threshold, never below 2 (1 would flag every stranger DM)
    pub fn threshold(&self) -> usize {
        self.dm_dupe_threshold.max(2)
    }

    /// Flag threshold for an account younger than `[features.passkeys]
    /// noemail_guard_days` with no confirmed email: never below 2 and never
    /// above `threshold()`, so it is never looser than the normal threshold.
    /// `threshold()` is at least 2, so the clamp cannot panic.
    pub fn noemail_threshold(&self) -> usize {
        self.dm_dupe_noemail_threshold.clamp(2, self.threshold())
    }

    /// Minimum normalized length, never below 10
    pub fn min_chars(&self) -> usize {
        self.dm_dupe_min_chars.max(10)
    }

    /// Whether the encrypted DM fan-out signal runs: its own switch and the
    /// detector's kill switch
    pub fn e2ee_fanout_active(&self) -> bool {
        self.dm_dupe_enabled && self.e2ee_fanout_enabled
    }

    /// Fan-out threshold, from 2 to 50 (the cap bounds the re-check at the
    /// threshold). A new account is never held to a higher bar than an older
    /// one.
    pub fn e2ee_fanout_threshold_for(&self, new_account: bool) -> usize {
        let threshold = self.e2ee_fanout_threshold.clamp(2, 50);
        if new_account {
            self.e2ee_fanout_new_account_threshold.max(2).min(threshold)
        } else {
            threshold
        }
    }
}

/// Payments: the Cipher sale and the Stripe Checkout it runs on (provider
/// keys live in `[api.stripe]`).
///
/// Ships OFF. Prod turns it on in Revolt.overrides.toml under an explicit
/// `[features.payments]` header (env form `REVOLT__FEATURES__PAYMENTS__...`,
/// double underscores), then RESTARTS delta AND crond: config sources are
/// frozen into each process at first access.
///
/// `Default` is hand-written on purpose: a derived one would give
/// `cipher_cap = 0`, which reads as "sold out".
#[derive(Deserialize, Debug, Clone)]
#[serde(default)]
pub struct FeaturePayments {
    /// Switch for new checkouts only: while off, `POST
    /// /payments/cipher/checkout` answers `PaymentsDisabled` and `GET
    /// /payments/cipher/stats` reports `open: false`. It does NOT gate the
    /// Stripe webhook, `GET /payments/cipher/@me`, the stats route itself or
    /// the crond reconcile sweep: those only read, or settle money already
    /// taken (fulfil a paid order, refund, apply a dispute). The sweep runs
    /// whenever `[api.stripe] secret_key` is set.
    pub enabled: bool,
    /// Whether new Cipher checkouts (and upgrades) may start
    pub cipher_sales_open: bool,
    /// Size of the pre-seeded Cipher number table
    pub cipher_cap: u32,
    /// RFC 3339 instant after which the sale is closed; empty = no close date
    pub cipher_sales_close_at: String,
    /// Countries (ISO 3166-1 alpha-2, uppercase) Cipher is not sold to:
    /// checkout refuses a request Cloudflare places there
    /// (`CipherRegionUnavailable`, only with `[api.security]
    /// trust_cloudflare`), and fulfilment voids and refunds a payment whose
    /// billing address, or the issuing country of the card that paid it, is
    /// there. Defaults to the 27 EU member states and the UK (no VAT
    /// registrations yet). A TOML list, or one comma-separated string (the
    /// environment form, `REVOLT__FEATURES__PAYMENTS__CIPHER_BLOCKED_COUNTRIES=DE,FR`;
    /// see `country_list`). An entry that is not two uppercase letters
    /// fails the payments config (checkouts refused).
    #[serde(deserialize_with = "country_list")]
    pub cipher_blocked_countries: Vec<String>,
    /// Kill switch for NEW Prot checkouts only (fulfilling a paid one never reads it)
    pub prot_sales_open: bool,
    /// Packs on sale; ids are unique "p" + digits
    pub prot_packs: Vec<ProtPackConfig>,
    /// Smallest pay-exact purchase, in cents (Stripe's USD minimum)
    pub prot_exact_min_cents: i64,
    /// Largest pay-exact purchase, in cents
    pub prot_exact_max_cents: i64,
    /// Same format and env form as cipher_blocked_countries. The default is
    /// wider than Cipher's: Norway, Iceland and Liechtenstein are added
    /// (`PROT_BLOCKED_COUNTRIES_DEFAULT`), because Prot is sold
    /// non-refundable and buyers there keep a statutory right of withdrawal
    /// that the Prot checkout terms do not waive
    #[serde(deserialize_with = "country_list")]
    pub prot_blocked_countries: Vec<String>,
    /// Where Checkout returns a web buyer of Prot
    pub prot_success_url: String,
    pub prot_cancel_url: String,
    /// Where Checkout returns a shell buyer of Prot, on success AND cancel
    pub prot_shell_return_url: String,
    /// In-app Prot (S6). Each store's sales switch: new intents only (verify and refunds never read it)
    pub prot_store_apple_open: bool,
    pub prot_store_play_open: bool,
    /// Emergency switch (E9): verified purchases are recorded Held and credited by crond when turned off
    pub prot_store_credit_paused: bool,
    /// Store product id -> Prot per unit (S6 design section 4); a Prot change is a NEW product id
    pub prot_store_products: Vec<ProtStoreProductConfig>,
    /// Accounts that see packs and are credited while a store is closed (E3)
    pub prot_store_preview_user_ids: Vec<String>,
    /// Accounts whose sandbox / test purchases are credited on this server (E4)
    pub prot_store_test_user_ids: Vec<String>,
    pub prot_store_test_max_prot: i64,
    /// E8: the US iPhone app may link to web checkout (off at launch). S6 ships the flag and the advert field
    /// ONLY; no client button or link code exists in S6 (owner Q5)
    pub prot_store_us_web_link: bool,
    /// Staff alert mailbox for store work items; empty = log only
    pub ops_alert_email: String,
}

/// One Prot pack in `[features.payments] prot_packs`: `cents` is the price,
/// `prot` what it credits (bonus included)
#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ProtPackConfig {
    pub id: String,
    pub cents: i64,
    pub prot: i64,
}

impl ProtPackConfig {
    fn new(id: &str, cents: i64, prot: i64) -> Self {
        Self {
            id: id.to_string(),
            cents,
            prot,
        }
    }
}

/// One in-app product in `[features.payments] prot_store_products`: `store`
/// is "apple" or "play", `prot` what one unit credits. Prices live in the
/// store consoles only; the payments config validates the table
#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ProtStoreProductConfig {
    pub store: String,
    pub product_id: String,
    pub prot: i64,
}

impl ProtStoreProductConfig {
    fn new(store: &str, product_id: &str, prot: i64) -> Self {
        Self {
            store: store.to_string(),
            product_id: product_id.to_string(),
            prot,
        }
    }
}

/// `cipher_blocked_countries` and `prot_blocked_countries` from a list, or
/// from one comma-separated string (an environment variable cannot carry a
/// list). Each entry of the string is trimmed; an empty one (`""`, `"DE,"`)
/// is kept, so the payments config refuses it instead of blocking nothing.
/// To block nothing, set the key to `[]` in Revolt.overrides.toml.
fn country_list<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum CountryList {
        List(Vec<String>),
        Joined(String),
    }

    Ok(match CountryList::deserialize(deserializer)? {
        CountryList::List(codes) => codes,
        CountryList::Joined(joined) => joined
            .split(',')
            .map(|code| code.trim().to_string())
            .collect(),
    })
}

/// The 27 EU member states and the United Kingdom: the default of
/// `[features.payments] cipher_blocked_countries`
pub const CIPHER_BLOCKED_COUNTRIES_DEFAULT: [&str; 28] = [
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV",
    "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE", "GB",
];

/// The Cipher list plus Norway, Iceland and Liechtenstein (the rest of the
/// EEA): the default of `[features.payments] prot_blocked_countries`
pub const PROT_BLOCKED_COUNTRIES_DEFAULT: [&str; 31] = [
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV",
    "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE", "GB", "NO", "IS", "LI",
];

impl Default for FeaturePayments {
    fn default() -> Self {
        Self {
            enabled: false,
            cipher_sales_open: false,
            cipher_cap: 1000,
            cipher_sales_close_at: String::new(),
            cipher_blocked_countries: CIPHER_BLOCKED_COUNTRIES_DEFAULT
                .map(str::to_string)
                .to_vec(),
            prot_sales_open: false,
            prot_packs: vec![
                ProtPackConfig::new("p5", 500, 500),
                ProtPackConfig::new("p10", 1000, 1000),
                ProtPackConfig::new("p25", 2500, 2600),
                ProtPackConfig::new("p50", 5000, 5300),
                ProtPackConfig::new("p100", 10000, 11000),
            ],
            prot_exact_min_cents: 50,
            prot_exact_max_cents: 50000,
            prot_blocked_countries: PROT_BLOCKED_COUNTRIES_DEFAULT.map(str::to_string).to_vec(),
            prot_success_url: "https://app.sloga.gg/settings?prot=success".to_string(),
            prot_cancel_url: "https://app.sloga.gg/settings?prot=cancel".to_string(),
            prot_shell_return_url: "https://sloga.gg/prot/thanks/".to_string(),
            prot_store_apple_open: false,
            prot_store_play_open: false,
            prot_store_credit_paused: false,
            prot_store_products: vec![
                ProtStoreProductConfig::new("apple", "gg.sloga.prot.p5", 500),
                ProtStoreProductConfig::new("apple", "gg.sloga.prot.p10", 1000),
                ProtStoreProductConfig::new("apple", "gg.sloga.prot.p25", 2600),
                ProtStoreProductConfig::new("apple", "gg.sloga.prot.p50", 5300),
                ProtStoreProductConfig::new("apple", "gg.sloga.prot.p100", 11000),
                ProtStoreProductConfig::new("play", "gg.sloga.prot.p5", 500),
                ProtStoreProductConfig::new("play", "gg.sloga.prot.p10", 1000),
                ProtStoreProductConfig::new("play", "gg.sloga.prot.p25", 2600),
                ProtStoreProductConfig::new("play", "gg.sloga.prot.p50", 5300),
                ProtStoreProductConfig::new("play", "gg.sloga.prot.p100", 11000),
            ],
            prot_store_preview_user_ids: Vec::new(),
            prot_store_test_user_ids: Vec::new(),
            prot_store_test_max_prot: 25000,
            prot_store_us_web_link: false,
            ops_alert_email: String::new(),
        }
    }
}

/// Protected channels feature configuration (protected-channels design
/// §7.1).
///
/// Ships fully OFF (`enabled = false` compiled into the defaults; absent
/// config keys cannot turn it on). `enabled` gates GROWTH only (admin
/// grants, protect, seating, adds); turning it off never unprotects an
/// existing channel, and encrypted send, history and receive keep working
/// there. The text plane's kill switch is `e2ee_enabled`, not this flag.
/// NOTE: the config file sources are frozen into the process at first
/// access — flipping `[features.protected_channels] enabled` in
/// Revolt.overrides.toml requires RESTARTING delta AND crond (no rebuild,
/// no migration). Do not stage the edit ahead of time: it will silently
/// activate on the next incidental restart.
#[derive(Deserialize, Debug, Clone)]
#[serde(remote = "Self")]
pub struct ProtectedChannelFeatures {
    /// Master switch for growth: admin grants, protect, seating, adds
    #[serde(default)]
    pub enabled: bool,
    /// Device cap used when an entitlement's `device_cap` is `None`.
    /// `0` = unlimited (still bounded by the 100-leaf group cap)
    #[serde(default = "ProtectedChannelFeatures::default_device_cap")]
    pub default_device_cap: u32,
    /// crond prunes Text MLS commits older than this many days. A device
    /// offline longer than this cannot catch up and must rejoin.
    /// `0` = never prune: crond skips the prune entirely (a cutoff of
    /// `now - 0` would delete every commit). Pruning is unaffected by both
    /// `enabled` and `e2ee_enabled`: it keeps running with either one off
    #[serde(default = "ProtectedChannelFeatures::default_commit_retention_days")]
    pub commit_retention_days: u32,
    /// Rollout gate for the S2 formats (#218): a channel ENTERS v2 (a v2
    /// genesis, or a v1-to-v2 upgrade list) only while this is on, because
    /// an S1 build parses a v2 list in a commit AD as malformed. It governs
    /// nothing else about formats: a channel already on v2 keeps v2 bodies,
    /// v2 ids, the AD v2, the Text join payload, seat PUTs and commits and
    /// successors whatever this says, so turning it off never strands a v2
    /// channel. On, protect accepts a v2 genesis only; off, a v1 genesis
    /// only. It also gates the S2 device-revocation hook (#219). Flip it
    /// once every protected device runs S2. Carried in the root advert
    #[serde(default)]
    pub formats_v2: bool,
    /// Period, in seconds, of the crond protected-access sweep that runs
    /// `reconcile_channel` over every channel with active seats (S2-D14).
    /// The sweep runs with either feature flag in any state
    #[serde(default = "ProtectedChannelFeatures::default_reconcile_sweep_secs")]
    pub reconcile_sweep_secs: u64,
    /// How long, in seconds, a Text join or rejoin intent stays
    /// outstanding (S2-D28): the route's window and the driver's rule-6
    /// window. The Call window stays 30 s
    #[serde(default = "ProtectedChannelFeatures::default_text_rejoin_window_secs")]
    pub text_rejoin_window_secs: u64,
    /// Successor Text group creates allowed per channel per 24 h (S2-D33);
    /// one more is refused with `InSlowmode`
    #[serde(default = "ProtectedChannelFeatures::default_successor_rate_per_day")]
    pub successor_rate_per_day: u32,
    /// Rollout gate for the S4 history setting (7.1 "S4", S4-PA-9): the
    /// history-link PUT, a non-empty boundary at protect, a `wiped` list
    /// and the wipe route all need it on. The history-link GET does not.
    /// Flip it once every protected device runs S4. Carried in the root
    /// advert
    #[serde(default)]
    pub history_setting: bool,
    /// The signer continuity rule of the seat-list write, the history wipe
    /// and the replacement Text group create: while the channel's stored
    /// list was signed by the caller, the next list (or the replacement
    /// group) must come from the stored signer device, a device the stored
    /// authority lists, the device the last stored handover names, or,
    /// with the signer lost, another registered device of the account. On
    /// by default; off, the three routes accept what they accepted before
    /// the rule. The handover floor on the seat-list row is written either
    /// way
    #[serde(default = "ProtectedChannelFeatures::default_recovery_signer_rule")]
    pub recovery_signer_rule: bool,
    /// Whether clients may offer the owner recovery flow. Enforced by the
    /// client, not the server: it is only carried in the root advert, where
    /// an absent value means off. On by default
    #[serde(default = "ProtectedChannelFeatures::default_owner_recovery")]
    pub owner_recovery: bool,
    /// Per holder group cap on stored history links, in decoded ciphertext
    /// bytes summed over the group's rows (S4-D6; 64 MiB)
    #[serde(default = "ProtectedChannelFeatures::default_history_link_group_cap_bytes")]
    pub history_link_group_cap_bytes: u64,
    /// Per writer user cap within one holder group, in decoded ciphertext
    /// bytes (S4-RR-1): the group cap over the five candidate slots
    #[serde(default = "ProtectedChannelFeatures::default_history_link_user_cap_bytes")]
    pub history_link_user_cap_bytes: u64,
    /// Plaintext rows deleted per batch of the history wipe job (S4-D22).
    /// Read it through `history_wipe_batch_size()`, which treats 0 as 1 so
    /// a misconfigured batch still makes progress
    #[serde(default = "ProtectedChannelFeatures::default_history_wipe_batch")]
    pub history_wipe_batch: u32,
    /// iPhone-only server off switch for protected channels (S8-O5). Off,
    /// iPhone clients keep protected channels closed whatever `enabled`
    /// says; the global flags still stop every platform. Enforced by the
    /// client gate, not the server. Carried in the root advert
    #[serde(default)]
    pub ios: bool,
    /// Rollout gate for S3 channel files: the blob upload route answers
    /// `FeatureDisabled` while this is off. Stays off until every protected
    /// device carries the envelope v2 decoder, and under the protected
    /// channels HOLD
    #[serde(default)]
    pub attachments: bool,
    /// Whether crond deletes the messages of Protected servers that are over
    /// (closed by staff, or expired), one day after it first sees one. It
    /// can't be undone, and it is one switch for all of them. While this is
    /// off nothing is deleted: crond only logs how many there are. Needs a
    /// restart of crond. A legal hold on a server stops it there
    #[serde(default)]
    pub delete_closed_server_messages: bool,
    /// Channel file allowance per paid slot, in ciphertext bytes (S3 2.5,
    /// D-3): the pool is this times the paid slot cap, plus extra storage.
    /// Must be above 0; anything else fails the config at load
    #[serde(
        default = "ProtectedChannelFeatures::default_storage_per_slot_bytes",
        deserialize_with = "protected_storage_per_slot_bytes"
    )]
    pub storage_per_slot_bytes: i64,
    /// Largest share of the pool one uploader's live files may hold, in
    /// percent (D-5). Must be 1 to 100; anything else fails the config at
    /// load
    #[serde(
        default = "ProtectedChannelFeatures::default_storage_max_share_pct",
        deserialize_with = "protected_storage_max_share_pct"
    )]
    pub storage_max_share_pct: u8,
    /// crond marks a blob still `Reserved` or `Uploaded` this many hours
    /// after its last update as an orphan. Must be at least 1 (0 would reap
    /// an upload in flight); anything else fails the config at load
    #[serde(
        default = "ProtectedChannelFeatures::default_blob_orphan_hours",
        deserialize_with = "protected_blob_orphan_hours"
    )]
    pub blob_orphan_hours: u32,
    /// crond marks an `Attached` blob whose message is gone only once the
    /// row is this many minutes old (S3 2.2 arm (b)). The claim commits in
    /// the message insert's own transaction, so there is no window between
    /// the two: the grace covers a stale read in an election and clock skew.
    /// Must be at least 1 (0 leaves a fresh claim no margin for either);
    /// anything else fails the config at load
    #[serde(
        default = "ProtectedChannelFeatures::default_blob_reconcile_grace_minutes",
        deserialize_with = "protected_blob_reconcile_grace_minutes"
    )]
    pub blob_reconcile_grace_minutes: u32,
    /// Served channel file bytes per protected channel per UTC day. Above
    /// it, fetches for that channel answer 429 until the next UTC day;
    /// nothing is ever deleted. Must be above 0; anything else fails the
    /// config at load
    #[serde(
        default = "ProtectedChannelFeatures::default_channel_egress_bytes_per_day",
        deserialize_with = "protected_channel_egress_bytes_per_day"
    )]
    pub channel_egress_bytes_per_day: i64,
    /// Largest share of a channel's daily download budget
    /// (`channel_egress_bytes_per_day`) one member may use per UTC day, in
    /// percent. Must be 1 to 100; anything else fails the config at load
    #[serde(
        default = "ProtectedChannelFeatures::default_channel_egress_user_share_pct",
        deserialize_with = "protected_channel_egress_user_share_pct"
    )]
    pub channel_egress_user_share_pct: u8,
    /// Whether Protected servers may be created. Needs a restart of delta
    /// and crond, like `enabled`. Read it through
    /// `Features::can_create_protected_servers`, which also checks the
    /// other switches it depends on. Off never stops a server that exists
    #[serde(skip)]
    pub servers: bool,
    /// Text channels one Protected server may have, 1 to
    /// `PROTECTED_SERVER_MAX_TEXT_CHANNELS`
    #[serde(
        skip,
        default = "ProtectedChannelFeatures::default_server_max_text_channels"
    )]
    pub server_max_text_channels: u32,
    /// The sizes a new Protected server can be created with
    #[serde(skip, default = "ProtectedChannelFeatures::default_server_sizes")]
    pub server_sizes: Vec<ProtectedServerSize>,
    /// What was wrong with the three keys above at load. Not a setting: one
    /// written in a config file is ignored
    #[serde(skip)]
    pub server_faults: Vec<String>,
}

/// One size a Protected server can have
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectedServerSize {
    /// Seats of the server
    pub seats: u32,
    /// Devices each seated person may use
    pub devices: u32,
}

/// Most seats a Protected server can be offered with
pub const PROTECTED_SERVER_MAX_SEATS: u32 = 25;

/// Most devices per person a Protected server can be offered with
pub const PROTECTED_SERVER_MAX_DEVICES: u32 = 4;

/// Fewest devices per person: with one, the owner could never add a second
const PROTECTED_SERVER_MIN_DEVICES: u32 = 2;

/// Most text channels one Protected server may have
pub const PROTECTED_SERVER_MAX_TEXT_CHANNELS: u32 = 10;

/// The seat counts that have a price (`PROT_SLOT_TIERS`)
pub const PROTECTED_SERVER_SEAT_TIERS: [u32; 4] = [10, 25, 50, 100];

/// Most devices one channel's encryption group holds
/// (`MAX_MLS_TEXT_GROUP_MEMBERS`)
pub const PROTECTED_SERVER_GROUP_DEVICES: u32 = 100;

/// The table that holds the Protected server keys
const PROTECTED_CHANNELS_BLOCK: &str = "features.protected_channels";

/// Reads every key but the Protected server ones as derived: a bad value
/// there still fails the load. A bad Protected server key never does: it
/// keeps its default, is recorded in `server_faults` and turns `servers` off
impl<'de> Deserialize<'de> for ProtectedChannelFeatures {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut raw = config::Value::deserialize(deserializer)?;
        let (mut servers, mut channels, mut sizes) = (None, None, None);
        if let config::ValueKind::Table(table) = &mut raw.kind {
            servers = table.remove("servers");
            channels = table.remove("server_max_text_channels");
            sizes = table.remove("server_sizes");
        }

        // The derived reader (`remote = "Self"`), not this one
        let mut block = Self::deserialize(raw).map_err(serde::de::Error::custom)?;
        block.read_server_settings(servers, channels, sizes);
        Ok(block)
    }
}

/// A whole number, or a string of digits (the environment form)
fn protected_server_number(value: config::Value) -> Option<u32> {
    match value.kind {
        config::ValueKind::I64(read) => u32::try_from(read).ok(),
        config::ValueKind::I128(read) => u32::try_from(read).ok(),
        config::ValueKind::U64(read) => u32::try_from(read).ok(),
        config::ValueKind::U128(read) => u32::try_from(read).ok(),
        config::ValueKind::String(read) => read.trim().parse().ok(),
        _ => None,
    }
}

/// A list of `{ seats, devices }` tables with exactly those two keys
fn protected_server_sizes(value: config::Value) -> Option<Vec<ProtectedServerSize>> {
    let config::ValueKind::Array(items) = value.kind else {
        return None;
    };
    items
        .into_iter()
        .map(|item| {
            let config::ValueKind::Table(mut size) = item.kind else {
                return None;
            };
            let seats = protected_server_number(size.remove("seats")?)?;
            let devices = protected_server_number(size.remove("devices")?)?;
            size.is_empty()
                .then_some(ProtectedServerSize { seats, devices })
        })
        .collect()
}

/// Why `count` can't be the text channel limit, if it can't
fn protected_server_channel_fault(count: u32) -> Option<String> {
    (!(1..=PROTECTED_SERVER_MAX_TEXT_CHANNELS).contains(&count)).then(|| {
        format!(
            "{PROTECTED_CHANNELS_BLOCK}.server_max_text_channels must be 1 to \
             {PROTECTED_SERVER_MAX_TEXT_CHANNELS}, not {count}"
        )
    })
}

/// Everything wrong with `sizes` as the sizes on offer
fn protected_server_size_faults(sizes: &[ProtectedServerSize]) -> Vec<String> {
    let key = format!("{PROTECTED_CHANNELS_BLOCK}.server_sizes");
    if sizes.is_empty() {
        return vec![format!("{key} must name at least one size")];
    }

    let mut faults = Vec::new();
    for (at, size) in sizes.iter().enumerate() {
        let ProtectedServerSize { seats, devices } = *size;
        if !PROTECTED_SERVER_SEAT_TIERS.contains(&seats) {
            faults.push(format!(
                "{key}[{at}].seats must be one of {PROTECTED_SERVER_SEAT_TIERS:?}, not {seats}"
            ));
        } else if seats > PROTECTED_SERVER_MAX_SEATS {
            faults.push(format!(
                "{key}[{at}].seats must be at most {PROTECTED_SERVER_MAX_SEATS}, not {seats}"
            ));
        }
        if !(PROTECTED_SERVER_MIN_DEVICES..=PROTECTED_SERVER_MAX_DEVICES).contains(&devices) {
            faults.push(format!(
                "{key}[{at}].devices must be {PROTECTED_SERVER_MIN_DEVICES} to \
                 {PROTECTED_SERVER_MAX_DEVICES}, not {devices}"
            ));
        }
        if seats.saturating_mul(devices) > PROTECTED_SERVER_GROUP_DEVICES {
            faults.push(format!(
                "{key}[{at}] allows more than {PROTECTED_SERVER_GROUP_DEVICES} devices"
            ));
        }
        if sizes[..at].iter().any(|earlier| earlier.seats == seats) {
            faults.push(format!("{key}[{at}] repeats {seats} seats"));
        }
    }
    faults
}

/// `blob_reconcile_grace_minutes` at least 1: 0 would leave a freshly
/// attached blob no margin against a stale read in an election, or a clock
/// that is off, so the reconciler could take its message for gone
fn protected_blob_reconcile_grace_minutes<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<u32, D::Error> {
    let minutes = u32::deserialize(deserializer)?;
    if minutes < 1 {
        return Err(serde::de::Error::custom(
            "features.protected_channels.blob_reconcile_grace_minutes must be at least 1, not 0",
        ));
    }
    Ok(minutes)
}

/// `channel_egress_bytes_per_day` above 0: a zero or negative budget would
/// refuse every fetch while reading as configured
fn protected_channel_egress_bytes_per_day<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<i64, D::Error> {
    let bytes = i64::deserialize(deserializer)?;
    if bytes <= 0 {
        return Err(serde::de::Error::custom(format!(
            "features.protected_channels.channel_egress_bytes_per_day must be above 0, not {bytes}"
        )));
    }
    Ok(bytes)
}

/// `channel_egress_user_share_pct` in 1..=100: 0 would refuse every fetch,
/// and above 100 the per-member cap no longer caps anything
fn protected_channel_egress_user_share_pct<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<u8, D::Error> {
    let pct = u8::deserialize(deserializer)?;
    if !(1..=100).contains(&pct) {
        return Err(serde::de::Error::custom(format!(
            "features.protected_channels.channel_egress_user_share_pct must be 1 to 100, not {pct}"
        )));
    }
    Ok(pct)
}

/// `storage_per_slot_bytes` above 0: a zero or negative allowance would
/// refuse every upload while reading as configured
fn protected_storage_per_slot_bytes<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<i64, D::Error> {
    let bytes = i64::deserialize(deserializer)?;
    if bytes <= 0 {
        return Err(serde::de::Error::custom(format!(
            "features.protected_channels.storage_per_slot_bytes must be above 0, not {bytes}"
        )));
    }
    Ok(bytes)
}

/// `storage_max_share_pct` in 1..=100: 0 would refuse every upload, and
/// above 100 the share cap no longer caps anything
fn protected_storage_max_share_pct<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<u8, D::Error> {
    let pct = u8::deserialize(deserializer)?;
    if !(1..=100).contains(&pct) {
        return Err(serde::de::Error::custom(format!(
            "features.protected_channels.storage_max_share_pct must be 1 to 100, not {pct}"
        )));
    }
    Ok(pct)
}

/// `blob_orphan_hours` at least 1: 0 would mark an upload still streaming
/// as an orphan and sweep its object
fn protected_blob_orphan_hours<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<u32, D::Error> {
    let hours = u32::deserialize(deserializer)?;
    if hours < 1 {
        return Err(serde::de::Error::custom(
            "features.protected_channels.blob_orphan_hours must be at least 1, not 0",
        ));
    }
    Ok(hours)
}

impl Default for ProtectedChannelFeatures {
    fn default() -> Self {
        Self {
            enabled: false,
            default_device_cap: Self::default_device_cap(),
            commit_retention_days: Self::default_commit_retention_days(),
            formats_v2: false,
            reconcile_sweep_secs: Self::default_reconcile_sweep_secs(),
            text_rejoin_window_secs: Self::default_text_rejoin_window_secs(),
            successor_rate_per_day: Self::default_successor_rate_per_day(),
            history_setting: false,
            recovery_signer_rule: Self::default_recovery_signer_rule(),
            owner_recovery: Self::default_owner_recovery(),
            history_link_group_cap_bytes: Self::default_history_link_group_cap_bytes(),
            history_link_user_cap_bytes: Self::default_history_link_user_cap_bytes(),
            history_wipe_batch: Self::default_history_wipe_batch(),
            ios: false,
            attachments: false,
            delete_closed_server_messages: false,
            storage_per_slot_bytes: Self::default_storage_per_slot_bytes(),
            storage_max_share_pct: Self::default_storage_max_share_pct(),
            blob_orphan_hours: Self::default_blob_orphan_hours(),
            blob_reconcile_grace_minutes: Self::default_blob_reconcile_grace_minutes(),
            channel_egress_bytes_per_day: Self::default_channel_egress_bytes_per_day(),
            channel_egress_user_share_pct: Self::default_channel_egress_user_share_pct(),
            servers: false,
            server_max_text_channels: Self::default_server_max_text_channels(),
            server_sizes: Self::default_server_sizes(),
            server_faults: Vec::new(),
        }
    }
}

impl ProtectedChannelFeatures {
    /// Rows per history wipe batch, never below 1 (a batch of 0 would let
    /// the job run forever deleting nothing)
    pub fn history_wipe_batch_size(&self) -> u32 {
        self.history_wipe_batch.max(1)
    }

    fn default_recovery_signer_rule() -> bool {
        true
    }

    fn default_owner_recovery() -> bool {
        true
    }

    fn default_history_link_group_cap_bytes() -> u64 {
        67108864
    }

    fn default_history_link_user_cap_bytes() -> u64 {
        13421772
    }

    fn default_history_wipe_batch() -> u32 {
        1000
    }

    fn default_device_cap() -> u32 {
        5
    }

    fn default_commit_retention_days() -> u32 {
        30
    }

    fn default_reconcile_sweep_secs() -> u64 {
        300
    }

    fn default_text_rejoin_window_secs() -> u64 {
        86400
    }

    fn default_successor_rate_per_day() -> u32 {
        10
    }

    fn default_storage_per_slot_bytes() -> i64 {
        5_000_000_000
    }

    fn default_storage_max_share_pct() -> u8 {
        50
    }

    fn default_blob_orphan_hours() -> u32 {
        6
    }

    fn default_blob_reconcile_grace_minutes() -> u32 {
        10
    }

    fn default_channel_egress_bytes_per_day() -> i64 {
        50_000_000_000
    }

    fn default_channel_egress_user_share_pct() -> u8 {
        25
    }

    fn default_server_max_text_channels() -> u32 {
        10
    }

    fn default_server_sizes() -> Vec<ProtectedServerSize> {
        vec![
            ProtectedServerSize {
                seats: 10,
                devices: 4,
            },
            ProtectedServerSize {
                seats: 25,
                devices: 4,
            },
        ]
    }

    /// Reads the Protected server keys into the block. A key that is wrong
    /// keeps its default and is recorded; one fault turns `servers` off
    fn read_server_settings(
        &mut self,
        servers: Option<config::Value>,
        channels: Option<config::Value>,
        sizes: Option<config::Value>,
    ) {
        if let Some(value) = servers {
            match value.into_bool() {
                Ok(read) => self.servers = read,
                Err(_) => self.server_faults.push(format!(
                    "{PROTECTED_CHANNELS_BLOCK}.servers must be true or false"
                )),
            }
        }

        if let Some(value) = channels {
            match protected_server_number(value) {
                Some(read) => match protected_server_channel_fault(read) {
                    None => self.server_max_text_channels = read,
                    Some(fault) => self.server_faults.push(fault),
                },
                None => self.server_faults.push(format!(
                    "{PROTECTED_CHANNELS_BLOCK}.server_max_text_channels must be a whole number"
                )),
            }
        }

        if let Some(value) = sizes {
            match protected_server_sizes(value) {
                Some(read) => {
                    let faults = protected_server_size_faults(&read);
                    if faults.is_empty() {
                        self.server_sizes = read;
                    }
                    self.server_faults.extend(faults);
                }
                None => self.server_faults.push(format!(
                    "{PROTECTED_CHANNELS_BLOCK}.server_sizes must be a list of \
                     {{ seats = <number>, devices = <number> }}"
                )),
            }
        }

        if !self.server_faults.is_empty() {
            self.servers = false;
        }
    }

    /// Everything wrong with the Protected server settings: what the load
    /// recorded, and the values as they are now
    pub fn server_setting_faults(&self) -> Vec<String> {
        let mut faults = self.server_faults.clone();
        faults.extend(protected_server_channel_fault(
            self.server_max_text_channels,
        ));
        faults.extend(protected_server_size_faults(&self.server_sizes));
        faults
    }

    /// Most KeyPackages one person may claim from one other person a minute,
    /// over all groups: each of their devices once in every text channel of
    /// the largest server on offer, and 20 to spare. Never below 60
    pub fn key_package_claims_per_minute(&self) -> u32 {
        let devices = self
            .server_sizes
            .iter()
            .map(|size| size.devices)
            .max()
            .unwrap_or_default()
            .min(PROTECTED_SERVER_MAX_DEVICES);
        let channels = self
            .server_max_text_channels
            .min(PROTECTED_SERVER_MAX_TEXT_CHANNELS);
        (devices * channels + 20).max(60)
    }
}

/// Largest plaintext a chunked E2EE file may claim (phase 4 §4.1 item 1).
/// It bounds what a tier may be set to; it is not a send limit. Going
/// higher is a release of every shell, never a config edit
pub const E2EE_STREAMED_PLAINTEXT_CEILING: u64 = 256_000_000_000;

/// Largest plaintext of a one-shot E2EE file (`MAX_RENDER_PLAINTEXT`).
/// Every tier allows at least this much, and a chunked upload must declare
/// more than its ciphertext, `ae2a_ciphertext_len` of this = 90_001_388
/// (the m1 floor)
pub const E2EE_ONE_SHOT_PLAINTEXT_BOUNDARY: u64 = 90_000_000;

/// Largest value of any hour setting in `[features.e2ee_attachments]`
/// (one year): the store expiry, both session TTLs and both retentions.
/// Keeps every derived deadline far inside the timestamp range
pub const E2EE_ATTACHMENTS_MAX_HOURS: u32 = 8760;

/// The config path every `E2eeAttachmentFeatures` fault starts with
const E2EE_ATTACHMENTS_BLOCK: &str = "features.e2ee_attachments";

const E2EE_AE2A_HEADER_SIZE: u64 = 12;
const E2EE_AE2A_CHUNK_SIZE: u64 = 1024 * 1024;
const E2EE_AE2A_TAG_SIZE: u64 = 16;

/// Ciphertext length of an AE2A stream over `plaintext_len` bytes: a 12-byte
/// header, then 1 MiB chunks, each followed by a 16-byte tag; an empty
/// plaintext is one empty chunk. The formula of autumn's
/// `protected_blobs::ae2a_ciphertext_len` and the native
/// `expected_ciphertext_len`, except that it saturates at `u64::MAX` instead
/// of overflowing, so the validator can feed it any configured value
pub const fn ae2a_ciphertext_len(plaintext_len: u64) -> u64 {
    let chunks = plaintext_len.div_ceil(E2EE_AE2A_CHUNK_SIZE);
    let chunks = if chunks == 0 { 1 } else { chunks };
    E2EE_AE2A_HEADER_SIZE
        .saturating_add(plaintext_len)
        .saturating_add(chunks.saturating_mul(E2EE_AE2A_TAG_SIZE))
}

/// Chunked E2EE attachments: DM sessions and Protected channel sessions
/// (phase 4 §4.1, §4.1.1 m1, slice 2).
///
/// Ships OFF: the serde default leaves `enabled = false`, and the embedded
/// `Revolt.toml` carries the block only as a commented example.
///
/// A bad block never stops a service. `config_no_cache()` unwraps the whole
/// `Settings`, so a type error here would panic delta, autumn, crond and
/// every other service at once. This block therefore has a hand-written
/// `Deserialize`: it captures the raw `config::Value` and reads each key with
/// config-rs's own coercions (`into_bool`, `into_uint`, the ones a derived
/// field gets), so `REVOLT__FEATURES__E2EE_ATTACHMENTS__ENABLED=true` still
/// works although it arrives as a string. A key that cannot be read, a key
/// the block does not know, or a block that is not a table is recorded as a
/// load fault; the block then reads `is_enabled() == false`, and
/// `startup_report()` names the fault. `developer_user_ids` and
/// `direct_user_ids` also take one comma-separated string, the only form an
/// environment variable can carry.
///
/// Callers read the tier through `tier_for` only after `is_enabled()`; crond
/// reads `effective_complete_grace_secs()` and no tier field (§4.1.1 M4).
/// Config sources are frozen into each process at first access. autumn AND
/// crond read this block (delta does not),
/// so a change needs a restart of both.
#[derive(Clone)]
pub struct E2eeAttachmentFeatures {
    /// Master switch. Off (or invalid), every new upload route answers
    /// 404 and the limits route answers 20_000_000 (contract OQ-3)
    pub enabled: bool,
    /// Largest plaintext of one file, default tier
    pub default_max_bytes: u64,
    /// Largest plaintext of one file, developer tier
    pub developer_max_bytes: u64,
    /// User ids (26-character ULIDs, never names) on the developer tier.
    /// Never logged: `Debug` and `startup_report` print the count only
    pub developer_user_ids: Vec<String>,
    /// Upload session lifetime in hours, default tier
    pub default_session_ttl_hours: u32,
    /// Upload session lifetime in hours, developer tier
    pub developer_session_ttl_hours: u32,
    /// Chunked DM blob retention in hours, default tier
    pub default_retention_hours: u32,
    /// Chunked DM blob retention in hours, developer tier
    pub developer_retention_hours: u32,
    /// Cap on recipient devices times declared size, refused at create
    /// (M5), default tier
    pub default_fanout_bytes: u64,
    /// Fan-out cap, developer tier
    pub developer_fanout_bytes: u64,
    /// Per-user byte budget, open sessions plus unacked chunked blobs
    /// (OD4; enforced in slice 3), default tier
    pub default_budget_bytes: u64,
    /// Per-user byte budget, developer tier
    pub developer_budget_bytes: u64,
    /// Served bytes per sender per UTC day, default tier
    pub default_sender_egress_bytes_per_day: u64,
    /// Served bytes per sender per UTC day, developer tier
    pub developer_sender_egress_bytes_per_day: u64,
    /// Served bytes per recipient per UTC day (slice 3)
    pub recipient_egress_bytes_per_day: u64,
    /// Total chunked E2EE bytes served per UTC day (OD-R5-13; enforced in
    /// slice 3; the number is owed by the owner)
    pub e2ee_egress_bytes_per_day: u64,
    /// Longest a `complete` may take; part and complete are refused within
    /// this many seconds of the session's expiry (M4)
    pub complete_budget_secs: u32,
    /// Grace after a session's expiry before the reaper may take a
    /// `Completing` session
    pub complete_grace_secs: u32,
    /// A chunked Protected reservation with no part for this long is idle
    /// and released (N2)
    pub idle_window_secs: u32,
    /// Slowest upload a session TTL must still fit, in bytes per second
    pub min_upload_rate_bps: u64,
    /// The object store's incomplete-multipart expiry: R2's whole-bucket
    /// rule is 7 days (168); the dev MinIO aborts at 72 h, so a dev
    /// override sets 72 and keeps every session TTL at 70 h or less
    pub store_multipart_expiry_hours: u32,
    /// How chunked E2EE bytes reach a recipient (slice 3b). `Proxied`:
    /// through autumn only. `Direct`: autumn also hands out signed links to
    /// the object store. This is what the switch says; the mode of one
    /// caller is `transfer_for`
    pub download_transfer: TransferMode,
    /// The same for uploaded parts. A caller's mode is `transfer_for`
    pub upload_transfer: TransferMode,
    /// Who gets signed links while a switch is at `Direct`
    pub direct_audience: DirectAudience,
    /// User ids (26-character ULIDs, never names) let in by
    /// `DirectAudience::Listed`; empty means nobody. Not the developer list:
    /// that one also raises limits. Never logged: `Debug` prints the count
    /// only
    pub direct_user_ids: Vec<String>,
    /// Lifetime of one signed link in seconds
    pub link_ttl_secs: u32,
    /// Bytes of signed download links per UTC day above which an alert is
    /// raised. It never refuses a link
    pub direct_alert_bytes_per_day: u64,
    /// Bucket for new chunked E2EE objects; empty means
    /// `files.s3.default_bucket`. Read it through `chunked_bucket()`
    pub chunked_bucket: String,
    /// Access key id that signs download links. Never logged
    pub download_signing_key_id: String,
    /// Its secret. Never logged
    pub download_signing_secret: String,
    /// Access key id that signs part upload links. Never logged
    pub upload_signing_key_id: String,
    /// Its secret. Never logged
    pub upload_signing_secret: String,
    /// Keys that could not be read. Never holds a configured value
    load_faults: Vec<String>,
}

/// How the bytes of a chunked E2EE transfer travel: through autumn, or
/// straight to and from the object store over signed links. In config, the
/// words `proxied` and `direct`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransferMode {
    #[default]
    Proxied,
    Direct,
}

impl TransferMode {
    /// The config word
    pub const fn as_str(self) -> &'static str {
        match self {
            TransferMode::Proxied => "proxied",
            TransferMode::Direct => "direct",
        }
    }

    /// Exactly `proxied` or `direct`; any other word is `None`
    fn parse(word: &str) -> Option<Self> {
        match word {
            "proxied" => Some(TransferMode::Proxied),
            "direct" => Some(TransferMode::Direct),
            _ => None,
        }
    }
}

/// Who may be handed direct links while a transfer switch says `direct`. In
/// config, the words `listed` and `everyone`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DirectAudience {
    #[default]
    Listed,
    Everyone,
}

impl DirectAudience {
    /// The config word
    pub const fn as_str(self) -> &'static str {
        match self {
            DirectAudience::Listed => "listed",
            DirectAudience::Everyone => "everyone",
        }
    }

    /// Exactly `listed` or `everyone`; any other word is `None`
    fn parse(word: &str) -> Option<Self> {
        match word {
            "listed" => Some(DirectAudience::Listed),
            "everyone" => Some(DirectAudience::Everyone),
            _ => None,
        }
    }
}

/// The transfer modes of one caller, resolved by
/// `E2eeAttachmentFeatures::transfer_for`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transfer {
    pub download: TransferMode,
    pub upload: TransferMode,
}

/// Smallest and largest `link_ttl_secs`
const E2EE_LINK_TTL_MIN_SECS: u32 = 15;
const E2EE_LINK_TTL_MAX_SECS: u32 = 300;

/// The limits one user gets, resolved by `E2eeAttachmentFeatures::tier_for`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct E2eeAttachmentTier {
    pub developer: bool,
    /// Largest plaintext of one file
    pub max_bytes: u64,
    /// `ae2a_ciphertext_len(max_bytes)`: the largest declared upload
    pub max_ciphertext: u64,
    pub session_ttl_hours: u32,
    pub retention_hours: u32,
    pub fanout_bytes: u64,
    pub budget_bytes: u64,
    pub sender_egress_bytes_per_day: u64,
}

/// Self-aborts of a chunked upload session that are not charged, per UTC
/// day. Every later one is charged as released bytes. This one is for the
/// Protected channel kind, per (channel, member)
pub const E2EE_FREE_SELF_ABORTS_PER_DAY: i64 = 1;

/// The same for the DM kind, per user: a DM reservation only fills the
/// sender's own budget
pub const E2EE_FREE_DM_SELF_ABORTS_PER_DAY: i64 = 3;

/// Largest value of any byte setting the counters hold: they are stored and
/// compared as signed 64-bit integers
const E2EE_ATTACHMENTS_MAX_COUNTER_BYTES: u64 = 9_223_372_036_854_775_807;

/// Age in hours at which the sweep removes a chunked blob whatever its
/// `expires_at` says (30 days). It ages the blob id, which is the session id
/// minted at create, so a session TTL plus the grace plus the retention
/// must fit inside it
const E2EE_ATTACHMENTS_BACKSTOP_HOURS: u64 = 720;

/// The day egress budgets of one chunked fetch, resolved by
/// `E2eeAttachmentFeatures::egress_limits_for`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct E2eeEgressLimits {
    /// Bytes served per UTC day of the sender's files, at the sender's tier
    pub sender_bytes_per_day: i64,
    /// Bytes one recipient may re-download per UTC day
    pub recipient_bytes_per_day: i64,
    /// Chunked E2EE bytes served per UTC day by the whole fleet (OD-R5-13)
    pub fleet_bytes_per_day: i64,
}

impl Default for E2eeAttachmentFeatures {
    fn default() -> Self {
        Self {
            enabled: false,
            default_max_bytes: 5_000_000_000,
            developer_max_bytes: 100_000_000_000,
            developer_user_ids: Vec::new(),
            default_session_ttl_hours: 48,
            developer_session_ttl_hours: 144,
            default_retention_hours: 48,
            developer_retention_hours: 144,
            default_fanout_bytes: 200_000_000_000,
            developer_fanout_bytes: 2_000_000_000_000,
            // Exactly 2 x ciphertext(max) per tier (contract §7, OQ-1)
            default_budget_bytes: 10_000_152_632,
            developer_budget_bytes: 200_003_051_800,
            default_sender_egress_bytes_per_day: 200_000_000_000,
            developer_sender_egress_bytes_per_day: 2_000_000_000_000,
            recipient_egress_bytes_per_day: 50_000_000_000,
            e2ee_egress_bytes_per_day: 1_000_000_000_000,
            complete_budget_secs: 900,
            complete_grace_secs: 3600,
            idle_window_secs: 7200,
            min_upload_rate_bps: 1_000_000,
            store_multipart_expiry_hours: 168,
            download_transfer: TransferMode::Proxied,
            upload_transfer: TransferMode::Proxied,
            direct_audience: DirectAudience::Listed,
            direct_user_ids: Vec::new(),
            link_ttl_secs: 60,
            direct_alert_bytes_per_day: 1_000_000_000_000,
            chunked_bucket: String::new(),
            download_signing_key_id: String::new(),
            download_signing_secret: String::new(),
            upload_signing_key_id: String::new(),
            upload_signing_secret: String::new(),
            load_faults: Vec::new(),
        }
    }
}

/// Prints the COUNT of each id list, never the ids: `init()` prints the whole
/// `Settings` with `{:?}`. A signing secret prints as `<redacted>` and a
/// signing key id as `<set>` or `<empty>`
impl std::fmt::Debug for E2eeAttachmentFeatures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("E2eeAttachmentFeatures")
            .field("enabled", &self.enabled)
            .field("default_max_bytes", &self.default_max_bytes)
            .field("developer_max_bytes", &self.developer_max_bytes)
            .field(
                "developer_user_ids",
                &format_args!("<{} ids>", self.developer_user_ids.len()),
            )
            .field("default_session_ttl_hours", &self.default_session_ttl_hours)
            .field(
                "developer_session_ttl_hours",
                &self.developer_session_ttl_hours,
            )
            .field("default_retention_hours", &self.default_retention_hours)
            .field("developer_retention_hours", &self.developer_retention_hours)
            .field("default_fanout_bytes", &self.default_fanout_bytes)
            .field("developer_fanout_bytes", &self.developer_fanout_bytes)
            .field("default_budget_bytes", &self.default_budget_bytes)
            .field("developer_budget_bytes", &self.developer_budget_bytes)
            .field(
                "default_sender_egress_bytes_per_day",
                &self.default_sender_egress_bytes_per_day,
            )
            .field(
                "developer_sender_egress_bytes_per_day",
                &self.developer_sender_egress_bytes_per_day,
            )
            .field(
                "recipient_egress_bytes_per_day",
                &self.recipient_egress_bytes_per_day,
            )
            .field("e2ee_egress_bytes_per_day", &self.e2ee_egress_bytes_per_day)
            .field("complete_budget_secs", &self.complete_budget_secs)
            .field("complete_grace_secs", &self.complete_grace_secs)
            .field("idle_window_secs", &self.idle_window_secs)
            .field("min_upload_rate_bps", &self.min_upload_rate_bps)
            .field(
                "store_multipart_expiry_hours",
                &self.store_multipart_expiry_hours,
            )
            .field("download_transfer", &self.download_transfer)
            .field("upload_transfer", &self.upload_transfer)
            .field("direct_audience", &self.direct_audience)
            .field(
                "direct_user_ids",
                &format_args!("<{} ids>", self.direct_user_ids.len()),
            )
            .field("link_ttl_secs", &self.link_ttl_secs)
            .field("direct_alert_bytes_per_day", &self.direct_alert_bytes_per_day)
            .field("chunked_bucket", &self.chunked_bucket)
            .field(
                "download_signing_key_id",
                &format_args!("{}", e2ee_attachments_presence(&self.download_signing_key_id)),
            )
            .field("download_signing_secret", &format_args!("<redacted>"))
            .field(
                "upload_signing_key_id",
                &format_args!("{}", e2ee_attachments_presence(&self.upload_signing_key_id)),
            )
            .field("upload_signing_secret", &format_args!("<redacted>"))
            .field("load_faults", &self.load_faults)
            .finish()
    }
}

/// Never fails: whatever the block holds, it loads, and a bad block loads
/// as invalid (see the type docs)
impl<'de> Deserialize<'de> for E2eeAttachmentFeatures {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match config::Value::deserialize(deserializer) {
            Ok(raw) => Self::from_raw(raw),
            // The error text is dropped: it may quote a configured value
            Err(_) => Self::unreadable("features.e2ee_attachments could not be read"),
        })
    }
}

fn e2ee_attachments_read_bool(value: config::Value, out: &mut bool) -> bool {
    match value.into_bool() {
        Ok(read) => {
            *out = read;
            true
        }
        Err(_) => false,
    }
}

fn e2ee_attachments_read_u64(value: config::Value, out: &mut u64) -> bool {
    match value.into_uint() {
        Ok(read) => {
            *out = read;
            true
        }
        Err(_) => false,
    }
}

fn e2ee_attachments_read_u32(value: config::Value, out: &mut u32) -> bool {
    match value
        .into_uint()
        .ok()
        .and_then(|read| u32::try_from(read).ok())
    {
        Some(read) => {
            *out = read;
            true
        }
        None => false,
    }
}

fn e2ee_attachments_read_string(value: config::Value, out: &mut String) -> bool {
    match value.into_string() {
        Ok(read) => {
            *out = read;
            true
        }
        Err(_) => false,
    }
}

/// A string as it was written. `into_string` also turns a bare `false` or
/// `123` into text, and those would pass for a bucket name. Environment
/// values always arrive as strings
fn e2ee_attachments_read_written_string(value: config::Value, out: &mut String) -> bool {
    match value.kind {
        config::ValueKind::String(read) => {
            *out = read;
            true
        }
        _ => false,
    }
}

/// The word `proxied` or `direct`, as a string. Anything else is a fault
fn e2ee_attachments_read_transfer(value: config::Value, out: &mut TransferMode) -> bool {
    let word = match value.kind {
        config::ValueKind::String(word) => word,
        _ => return false,
    };
    match TransferMode::parse(&word) {
        Some(read) => {
            *out = read;
            true
        }
        None => false,
    }
}

/// The word `listed` or `everyone`, as a string. Anything else is a fault
fn e2ee_attachments_read_audience(value: config::Value, out: &mut DirectAudience) -> bool {
    let word = match value.kind {
        config::ValueKind::String(word) => word,
        _ => return false,
    };
    match DirectAudience::parse(&word) {
        Some(read) => {
            *out = read;
            true
        }
        None => false,
    }
}

/// What `Debug` prints for a signing key id: whether one is set, never it
fn e2ee_attachments_presence(value: &str) -> &'static str {
    if value.is_empty() {
        "<empty>"
    } else {
        "<set>"
    }
}

/// An array of strings, or one comma-separated string (the environment
/// form). Anything else is a fault; a non-string element is never coerced
fn e2ee_attachments_read_ids(value: config::Value, out: &mut Vec<String>) -> bool {
    let ids = match value.kind {
        config::ValueKind::Array(items) => {
            let mut ids = Vec::with_capacity(items.len());
            for item in items {
                match item.kind {
                    config::ValueKind::String(id) => ids.push(id),
                    _ => return false,
                }
            }
            ids
        }
        config::ValueKind::String(list) => list
            .split(',')
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => return false,
    };
    *out = ids;
    true
}

/// A 26-character Crockford base32 ULID in upper case, as user ids are
/// stored (the first character is at most `7`: 128 bits)
fn e2ee_attachments_is_ulid(id: &str) -> bool {
    id.len() == 26
        && id.bytes().enumerate().all(|(at, byte)| {
            let crockford = matches!(
                byte,
                b'0'..=b'9' | b'A'..=b'H' | b'J' | b'K' | b'M' | b'N' | b'P'..=b'T' | b'V'..=b'Z'
            );
            crockford && (at != 0 || byte <= b'7')
        })
}

/// Whether an unknown key is safe to name in a fault: lowercase letters and
/// underscores only. No ULID is, since its first character is a digit
fn e2ee_attachments_is_plain_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
}

/// The faults of the user id list at `ids_key`: every entry a ULID, none
/// twice. A fault names the position, never the id
fn e2ee_attachments_id_faults(ids_key: &str, ids: &[String]) -> Vec<String> {
    let mut faults = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (at, id) in ids.iter().enumerate() {
        if !e2ee_attachments_is_ulid(id) {
            faults.push(format!(
                "{ids_key}[{at}] is not a 26-character upper-case ULID"
            ));
        } else if !seen.insert(id.as_str()) {
            faults.push(format!("{ids_key}[{at}] repeats an earlier entry"));
        }
    }
    faults
}

/// A bucket name as Cloudflare R2 takes it. Dots, which other S3 stores
/// allow, are out: the apps refuse a link to a bucket with one
fn e2ee_attachments_is_bucket_name(name: &str) -> bool {
    let letter_or_digit = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let bytes = name.as_bytes();
    (3..=63).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| letter_or_digit(byte) || *byte == b'-')
        && bytes.first().is_some_and(letter_or_digit)
        && bytes.last().is_some_and(letter_or_digit)
}

impl E2eeAttachmentFeatures {
    /// The defaults plus one load fault: `is_enabled()` is false
    fn unreadable(fault: &str) -> Self {
        let mut block = Self::default();
        block.load_faults.push(fault.to_owned());
        block
    }

    /// Reads each key on its own, so one bad key never hides another, and
    /// records a fault instead of failing. A key that fails keeps its
    /// default
    fn from_raw(raw: config::Value) -> Self {
        let table = match raw.kind {
            config::ValueKind::Table(table) => table,
            _ => return Self::unreadable("features.e2ee_attachments must be a table"),
        };

        let mut block = Self::default();
        let mut entries: Vec<(String, config::Value)> = table.into_iter().collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (key, value) in entries {
            let read = match key.as_str() {
                "enabled" => e2ee_attachments_read_bool(value, &mut block.enabled),
                "default_max_bytes" => {
                    e2ee_attachments_read_u64(value, &mut block.default_max_bytes)
                }
                "developer_max_bytes" => {
                    e2ee_attachments_read_u64(value, &mut block.developer_max_bytes)
                }
                "developer_user_ids" => {
                    e2ee_attachments_read_ids(value, &mut block.developer_user_ids)
                }
                "default_session_ttl_hours" => {
                    e2ee_attachments_read_u32(value, &mut block.default_session_ttl_hours)
                }
                "developer_session_ttl_hours" => {
                    e2ee_attachments_read_u32(value, &mut block.developer_session_ttl_hours)
                }
                "default_retention_hours" => {
                    e2ee_attachments_read_u32(value, &mut block.default_retention_hours)
                }
                "developer_retention_hours" => {
                    e2ee_attachments_read_u32(value, &mut block.developer_retention_hours)
                }
                "default_fanout_bytes" => {
                    e2ee_attachments_read_u64(value, &mut block.default_fanout_bytes)
                }
                "developer_fanout_bytes" => {
                    e2ee_attachments_read_u64(value, &mut block.developer_fanout_bytes)
                }
                "default_budget_bytes" => {
                    e2ee_attachments_read_u64(value, &mut block.default_budget_bytes)
                }
                "developer_budget_bytes" => {
                    e2ee_attachments_read_u64(value, &mut block.developer_budget_bytes)
                }
                "default_sender_egress_bytes_per_day" => {
                    e2ee_attachments_read_u64(value, &mut block.default_sender_egress_bytes_per_day)
                }
                "developer_sender_egress_bytes_per_day" => e2ee_attachments_read_u64(
                    value,
                    &mut block.developer_sender_egress_bytes_per_day,
                ),
                "recipient_egress_bytes_per_day" => {
                    e2ee_attachments_read_u64(value, &mut block.recipient_egress_bytes_per_day)
                }
                "e2ee_egress_bytes_per_day" => {
                    e2ee_attachments_read_u64(value, &mut block.e2ee_egress_bytes_per_day)
                }
                "complete_budget_secs" => {
                    e2ee_attachments_read_u32(value, &mut block.complete_budget_secs)
                }
                "complete_grace_secs" => {
                    e2ee_attachments_read_u32(value, &mut block.complete_grace_secs)
                }
                "idle_window_secs" => e2ee_attachments_read_u32(value, &mut block.idle_window_secs),
                "min_upload_rate_bps" => {
                    e2ee_attachments_read_u64(value, &mut block.min_upload_rate_bps)
                }
                "store_multipart_expiry_hours" => {
                    e2ee_attachments_read_u32(value, &mut block.store_multipart_expiry_hours)
                }
                "download_transfer" => {
                    e2ee_attachments_read_transfer(value, &mut block.download_transfer)
                }
                "upload_transfer" => {
                    e2ee_attachments_read_transfer(value, &mut block.upload_transfer)
                }
                "direct_audience" => {
                    e2ee_attachments_read_audience(value, &mut block.direct_audience)
                }
                "direct_user_ids" => e2ee_attachments_read_ids(value, &mut block.direct_user_ids),
                "link_ttl_secs" => e2ee_attachments_read_u32(value, &mut block.link_ttl_secs),
                "direct_alert_bytes_per_day" => {
                    e2ee_attachments_read_u64(value, &mut block.direct_alert_bytes_per_day)
                }
                "chunked_bucket" => {
                    e2ee_attachments_read_written_string(value, &mut block.chunked_bucket)
                }
                "download_signing_key_id" => {
                    e2ee_attachments_read_string(value, &mut block.download_signing_key_id)
                }
                "download_signing_secret" => {
                    e2ee_attachments_read_string(value, &mut block.download_signing_secret)
                }
                "upload_signing_key_id" => {
                    e2ee_attachments_read_string(value, &mut block.upload_signing_key_id)
                }
                "upload_signing_secret" => {
                    e2ee_attachments_read_string(value, &mut block.upload_signing_secret)
                }
                _ => {
                    // A user id or a secret may stand where a key belongs
                    let shown = if e2ee_attachments_is_plain_key(&key) {
                        key.as_str()
                    } else {
                        "<key not shown>"
                    };
                    block.load_faults.push(format!(
                        "features.e2ee_attachments.{shown} is not a known setting"
                    ));
                    continue;
                }
            };

            if !read {
                // Never the value: it may be a secret
                let fault = match key.as_str() {
                    "download_transfer" | "upload_transfer" => "must be proxied or direct",
                    "direct_audience" => "must be listed or everyone",
                    _ => "has the wrong type or is out of range",
                };
                block
                    .load_faults
                    .push(format!("features.e2ee_attachments.{key} {fault}"));
            }
        }

        block
    }

    /// The bucket for new chunked E2EE objects, the one place that names
    /// it: `chunked_bucket`, or `files.default_bucket` while that is empty.
    /// A stored row keeps the bucket it was written with
    pub fn chunked_bucket<'a>(&'a self, files: &'a FilesS3) -> &'a str {
        if self.chunked_bucket.is_empty() {
            &files.default_bucket
        } else {
            &self.chunked_bucket
        }
    }

    /// The autumn-only rule: a switch at `direct` needs that direction's
    /// signing key id and secret. Not part of `validate()`: crond reads the
    /// same block and holds no signing secrets. A fault names the key and
    /// never a value
    pub fn signing_faults(&self) -> Vec<String> {
        let key = |name: &str| format!("{E2EE_ATTACHMENTS_BLOCK}.{name}");
        let mut faults = Vec::new();

        for (switch, mode, key_id, secret) in [
            (
                "download",
                self.download_transfer,
                &self.download_signing_key_id,
                &self.download_signing_secret,
            ),
            (
                "upload",
                self.upload_transfer,
                &self.upload_signing_key_id,
                &self.upload_signing_secret,
            ),
        ] {
            if mode != TransferMode::Direct {
                continue;
            }
            for (setting, value) in [("signing_key_id", key_id), ("signing_secret", secret)] {
                if value.is_empty() {
                    faults.push(format!(
                        "{} must be set while {} is direct",
                        key(&format!("{switch}_{setting}")),
                        key(&format!("{switch}_transfer"))
                    ));
                }
            }
        }

        faults
    }

    /// The block as autumn reads it: every `signing_faults()` entry becomes
    /// a load fault, so `is_enabled()` is false and `startup_report()` names
    /// it. Every read of the block in autumn goes through this; crond never
    /// calls it
    pub fn for_autumn(mut self) -> Self {
        for fault in self.signing_faults() {
            if !self.load_faults.contains(&fault) {
                self.load_faults.push(fault);
            }
        }
        self
    }

    fn tier(&self, developer: bool) -> E2eeAttachmentTier {
        let (max_bytes, session_ttl_hours, retention_hours) = if developer {
            (
                self.developer_max_bytes,
                self.developer_session_ttl_hours,
                self.developer_retention_hours,
            )
        } else {
            (
                self.default_max_bytes,
                self.default_session_ttl_hours,
                self.default_retention_hours,
            )
        };
        let (fanout_bytes, budget_bytes, sender_egress_bytes_per_day) = if developer {
            (
                self.developer_fanout_bytes,
                self.developer_budget_bytes,
                self.developer_sender_egress_bytes_per_day,
            )
        } else {
            (
                self.default_fanout_bytes,
                self.default_budget_bytes,
                self.default_sender_egress_bytes_per_day,
            )
        };

        E2eeAttachmentTier {
            developer,
            max_bytes,
            max_ciphertext: ae2a_ciphertext_len(max_bytes),
            session_ttl_hours,
            retention_hours,
            fanout_bytes,
            budget_bytes,
            sender_egress_bytes_per_day,
        }
    }

    /// The tier of `user_id`: developer iff the id is listed (exact match).
    /// Read it only after `is_enabled()`
    pub fn tier_for(&self, user_id: &str) -> E2eeAttachmentTier {
        self.tier(self.developer_user_ids.iter().any(|id| id == user_id))
    }

    /// How the bytes of `user_id` travel. The two switches as they stand for
    /// a caller in the audience, `Proxied` both ways for everybody else and
    /// for everybody while the block is off or invalid. `Listed` is an exact
    /// match in `direct_user_ids` and never looks at the developer list. A
    /// missing signing credential reads as off only on a block that came
    /// through `for_autumn()`
    pub fn transfer_for(&self, user_id: &str) -> Transfer {
        let admitted = match self.direct_audience {
            DirectAudience::Everyone => true,
            DirectAudience::Listed => self.direct_user_ids.iter().any(|id| id == user_id),
        };
        if admitted && self.is_enabled() {
            Transfer {
                download: self.download_transfer,
                upload: self.upload_transfer,
            }
        } else {
            Transfer {
                download: TransferMode::Proxied,
                upload: TransferMode::Proxied,
            }
        }
    }

    /// The day egress budgets for a fetch of a file sent by
    /// `sender_user_id`. From a valid block, whatever `enabled` says: a
    /// chunked blob outlives a flag flip. From an invalid block, the
    /// defaults at the default tier, never a number the block holds
    pub fn egress_limits_for(&self, sender_user_id: &str) -> E2eeEgressLimits {
        let fallback;
        let (block, tier) = if self.validate().is_ok() {
            (self, self.tier_for(sender_user_id))
        } else {
            fallback = Self::default();
            let tier = fallback.tier(false);
            (&fallback, tier)
        };
        // A valid block holds nothing above i64::MAX
        let bytes = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);

        E2eeEgressLimits {
            sender_bytes_per_day: bytes(tier.sender_egress_bytes_per_day),
            recipient_bytes_per_day: bytes(block.recipient_egress_bytes_per_day),
            fleet_bytes_per_day: bytes(block.e2ee_egress_bytes_per_day),
        }
    }

    /// Every fault in the block: the load faults first, then each m1 rule
    /// that fails. Each fault starts with `features.e2ee_attachments.<key>`
    /// and names, in the same full form, every key it compares against (a
    /// load fault about the whole block names the block). A fault never
    /// quotes a user id, only its position. Never panics, whatever the
    /// values
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let key = |name: &str| format!("{E2EE_ATTACHMENTS_BLOCK}.{name}");
        let mut faults = self.load_faults.clone();
        let store_expiry_secs = u64::from(self.store_multipart_expiry_hours) * 3600;
        let grace_secs = u64::from(self.complete_grace_secs);

        if self.store_multipart_expiry_hours > E2EE_ATTACHMENTS_MAX_HOURS {
            faults.push(format!(
                "{} {} is above {E2EE_ATTACHMENTS_MAX_HOURS} hours",
                key("store_multipart_expiry_hours"),
                self.store_multipart_expiry_hours
            ));
        }

        for tier in [self.tier(false), self.tier(true)] {
            let name = if tier.developer {
                "developer"
            } else {
                "default"
            };
            let max_key = key(&format!("{name}_max_bytes"));
            let ttl_key = key(&format!("{name}_session_ttl_hours"));
            let fanout_key = key(&format!("{name}_fanout_bytes"));
            let retention_key = key(&format!("{name}_retention_hours"));
            let ttl_secs = u64::from(tier.session_ttl_hours) * 3600;

            if tier.max_bytes > E2EE_STREAMED_PLAINTEXT_CEILING {
                faults.push(format!(
                    "{max_key} {} is above the ceiling {E2EE_STREAMED_PLAINTEXT_CEILING}",
                    tier.max_bytes
                ));
            }
            // Strictly above: at the boundary itself the tier's ciphertext
            // equals the m1 floor, so no chunked upload could be declared
            if tier.max_bytes <= E2EE_ONE_SHOT_PLAINTEXT_BOUNDARY {
                faults.push(format!(
                    "{max_key} {} must be above the one-shot boundary {E2EE_ONE_SHOT_PLAINTEXT_BOUNDARY}",
                    tier.max_bytes
                ));
            }
            let budget_floor = tier.max_ciphertext.saturating_mul(2);
            if tier.budget_bytes < budget_floor {
                faults.push(format!(
                    "{} {} is below 2 x ciphertext({max_key}) = {budget_floor}",
                    key(&format!("{name}_budget_bytes")),
                    tier.budget_bytes
                ));
            }
            // A max above the counter range is already above the ceiling
            for (setting, value) in [
                ("fanout_bytes", tier.fanout_bytes),
                ("budget_bytes", tier.budget_bytes),
                ("sender_egress_bytes_per_day", tier.sender_egress_bytes_per_day),
            ] {
                if value > E2EE_ATTACHMENTS_MAX_COUNTER_BYTES {
                    faults.push(format!(
                        "{} {value} is above {E2EE_ATTACHMENTS_MAX_COUNTER_BYTES}",
                        key(&format!("{name}_{setting}"))
                    ));
                }
            }
            if tier.session_ttl_hours < 1 {
                faults.push(format!("{ttl_key} must be at least 1"));
            }
            // An over-cap TTL is one fault and is not compared further
            if tier.session_ttl_hours > E2EE_ATTACHMENTS_MAX_HOURS {
                faults.push(format!(
                    "{ttl_key} {} is above {E2EE_ATTACHMENTS_MAX_HOURS} hours",
                    tier.session_ttl_hours
                ));
            } else if ttl_secs.saturating_add(grace_secs) >= store_expiry_secs {
                faults.push(format!(
                    "{ttl_key} {} plus {} {grace_secs} must end before {} {}",
                    tier.session_ttl_hours,
                    key("complete_grace_secs"),
                    key("store_multipart_expiry_hours"),
                    self.store_multipart_expiry_hours
                ));
            }
            if self.min_upload_rate_bps > 0 && ttl_secs < tier.max_bytes / self.min_upload_rate_bps
            {
                faults.push(format!(
                    "{ttl_key} {} cannot fit {max_key} at {} {}",
                    tier.session_ttl_hours,
                    key("min_upload_rate_bps"),
                    self.min_upload_rate_bps
                ));
            }
            if tier.fanout_bytes < tier.max_ciphertext {
                faults.push(format!(
                    "{fanout_key} {} is below one file at {max_key} ({})",
                    tier.fanout_bytes, tier.max_ciphertext
                ));
            }
            // An over-range fan-out is one fault and is not compared further
            if tier.fanout_bytes <= E2EE_ATTACHMENTS_MAX_COUNTER_BYTES
                && tier.sender_egress_bytes_per_day < tier.fanout_bytes
            {
                faults.push(format!(
                    "{} {} is below {fanout_key} {}",
                    key(&format!("{name}_sender_egress_bytes_per_day")),
                    tier.sender_egress_bytes_per_day,
                    tier.fanout_bytes
                ));
            }
            if tier.retention_hours < 1 {
                faults.push(format!("{retention_key} must be at least 1"));
            }
            // An over-cap retention or TTL is one fault and is not summed
            let held_hours = u64::from(tier.session_ttl_hours)
                + u64::from(tier.retention_hours)
                + grace_secs.div_ceil(3600);
            if tier.retention_hours > E2EE_ATTACHMENTS_MAX_HOURS {
                faults.push(format!(
                    "{retention_key} {} is above {E2EE_ATTACHMENTS_MAX_HOURS} hours",
                    tier.retention_hours
                ));
            } else if tier.session_ttl_hours <= E2EE_ATTACHMENTS_MAX_HOURS
                && held_hours > E2EE_ATTACHMENTS_BACKSTOP_HOURS
            {
                faults.push(format!(
                    "{retention_key} {} plus {ttl_key} {} plus {} {grace_secs} must end within the {E2EE_ATTACHMENTS_BACKSTOP_HOURS} hour backstop",
                    tier.retention_hours,
                    tier.session_ttl_hours,
                    key("complete_grace_secs")
                ));
            }
        }

        for (setting, value) in [
            ("recipient_egress_bytes_per_day", self.recipient_egress_bytes_per_day),
            ("e2ee_egress_bytes_per_day", self.e2ee_egress_bytes_per_day),
        ] {
            if value < 1 {
                faults.push(format!("{} must be at least 1", key(setting)));
            }
            if value > E2EE_ATTACHMENTS_MAX_COUNTER_BYTES {
                faults.push(format!(
                    "{} {value} is above {E2EE_ATTACHMENTS_MAX_COUNTER_BYTES}",
                    key(setting)
                ));
            }
        }

        if !(E2EE_LINK_TTL_MIN_SECS..=E2EE_LINK_TTL_MAX_SECS).contains(&self.link_ttl_secs) {
            faults.push(format!(
                "{} {} must be between {E2EE_LINK_TTL_MIN_SECS} and {E2EE_LINK_TTL_MAX_SECS}",
                key("link_ttl_secs"),
                self.link_ttl_secs
            ));
        }
        if self.direct_alert_bytes_per_day < 1 {
            faults.push(format!("{} must be at least 1", key("direct_alert_bytes_per_day")));
        }
        if self.direct_alert_bytes_per_day > E2EE_ATTACHMENTS_MAX_COUNTER_BYTES {
            faults.push(format!(
                "{} {} is above {E2EE_ATTACHMENTS_MAX_COUNTER_BYTES}",
                key("direct_alert_bytes_per_day"),
                self.direct_alert_bytes_per_day
            ));
        }
        // The signing credentials are not checked here: see `signing_faults`
        let direct = self.download_transfer == TransferMode::Direct
            || self.upload_transfer == TransferMode::Direct;
        if direct && self.chunked_bucket.is_empty() {
            faults.push(format!(
                "{} must be set while {} or {} is direct",
                key("chunked_bucket"),
                key("download_transfer"),
                key("upload_transfer")
            ));
        }
        // Checked with the switches at `proxied` too: new objects go to this
        // bucket as soon as it is named
        if !self.chunked_bucket.is_empty() && !e2ee_attachments_is_bucket_name(&self.chunked_bucket)
        {
            faults.push(format!(
                "{} must be 3 to 63 lowercase letters, digits or hyphens, starting and ending with a letter or digit",
                key("chunked_bucket")
            ));
        }

        if self.default_max_bytes > self.developer_max_bytes {
            faults.push(format!(
                "{} {} is above {} {}",
                key("default_max_bytes"),
                self.default_max_bytes,
                key("developer_max_bytes"),
                self.developer_max_bytes
            ));
        }
        if self.min_upload_rate_bps < 1 {
            faults.push(format!("{} must be at least 1", key("min_upload_rate_bps")));
        }
        if self.complete_budget_secs < 1 {
            faults.push(format!("{} must be above 0", key("complete_budget_secs")));
        }
        if self.complete_grace_secs < self.complete_budget_secs {
            faults.push(format!(
                "{} {} is below {} {}",
                key("complete_grace_secs"),
                self.complete_grace_secs,
                key("complete_budget_secs"),
                self.complete_budget_secs
            ));
        }
        if self.idle_window_secs <= self.complete_budget_secs {
            faults.push(format!(
                "{} {} must be above {} {}",
                key("idle_window_secs"),
                self.idle_window_secs,
                key("complete_budget_secs"),
                self.complete_budget_secs
            ));
        }

        for (name, ids) in [
            ("developer_user_ids", &self.developer_user_ids),
            ("direct_user_ids", &self.direct_user_ids),
        ] {
            faults.extend(e2ee_attachments_id_faults(&key(name), ids));
        }

        if faults.is_empty() {
            Ok(())
        } else {
            Err(faults)
        }
    }

    /// On only when switched on, loaded without a fault, and valid
    pub fn is_enabled(&self) -> bool {
        self.enabled && self.load_faults.is_empty() && self.validate().is_ok()
    }

    /// `complete_grace_secs` from a valid block, else the default (3600).
    /// crond's only read of this block, whatever `enabled` says: sessions
    /// can outlive a flag flip
    pub fn effective_complete_grace_secs(&self) -> u32 {
        if self.validate().is_ok() {
            self.complete_grace_secs
        } else {
            Self::default().complete_grace_secs
        }
    }

    /// One line for the service log at startup:
    /// `e2ee_attachments: enabled=<effective>, developers=<COUNT>, faults=[...]`.
    /// Never names a user id
    pub fn startup_report(&self) -> String {
        let faults = self.validate().err().unwrap_or_default();
        if faults.is_empty() {
            return format!(
                "e2ee_attachments: enabled={}, developers={}, faults=[]",
                self.is_enabled(),
                self.developer_user_ids.len()
            );
        }
        format!(
            "e2ee_attachments: FEATURE OFF because the config block is invalid \
             (enabled setting={}, developers={}), faults=[{}]",
            self.enabled,
            self.developer_user_ids.len(),
            faults.join("; ")
        )
    }

    /// True when the block has any load or validation fault. Services log
    /// `startup_report()` at ERROR (and capture it) when this is true, so a typo
    /// can never switch the feature off silently
    pub fn has_faults(&self) -> bool {
        !self.load_faults.is_empty() || self.validate().is_err()
    }
}

/// Serde default for `Features::ios_call_e2ee` and its advert on `GET /`: a
/// missing value reads ON
pub fn default_ios_call_e2ee() -> bool {
    true
}

/// Serde default for `Features::call_signals`: a missing value reads ON
pub fn default_call_signals() -> bool {
    true
}

/// Serde default for `Features::push_session_scope`: a missing value reads ON
pub fn default_push_session_scope() -> bool {
    true
}

/// Ring length used when none is configured
const CALL_RING_DEFAULT_SECS: usize = 45;

/// Shortest ring a configuration can ask for: anything less is over before a
/// phone has had the time to show it
const CALL_RING_MIN_SECS: usize = 5;

/// Longest ring a configuration can ask for
const CALL_RING_MAX_SECS: usize = 120;

/// How long a call rings, in seconds, given the configured
/// `api.livekit.call_ring_duration`. Every service and every app must agree
/// on how long a call rings, so each of them reads the setting through this
/// one rule: a missing or zero setting means 45 seconds, and any other value
/// is brought into the range of 5 to 120 seconds.
pub fn effective_call_ring_secs(configured: usize) -> usize {
    if configured == 0 {
        CALL_RING_DEFAULT_SECS
    } else {
        configured.clamp(CALL_RING_MIN_SECS, CALL_RING_MAX_SECS)
    }
}

/// `[features.e2ee]`: E2EE switches read at process start. Flipping one
/// needs a RESTART of delta AND bonfire (config is frozen into each process
/// at first access).
#[derive(Deserialize, Debug, Clone)]
pub struct E2EEFeatures {
    /// The live-claim lock per device (multi-device plan D4). ON unless set
    /// false: a config without the key, or without the table, keeps the
    /// lock. Off, bonfire neither writes nor reads locks (acks and drains
    /// follow the device row's binding alone) and delta's device removal
    /// decides from the database alone
    #[serde(default = "E2EEFeatures::default_claim_lock")]
    pub claim_lock: bool,

    /// Whether accounts and groups may turn on "encrypted only". OFF unless
    /// set true: a config without the key, or without the table, keeps it
    /// off. Off, nobody can turn the setting on; turning it off still works
    /// and marks that already exist are still enforced (see `only_enforced`)
    #[serde(default = "E2EEFeatures::default_only_available")]
    pub only_available: bool,

    /// Whether "encrypted only" marks refuse unencrypted writes. ON unless
    /// set false: a config without the key, or without the table, keeps
    /// enforcing. Emergency switch only (restart delta AND crond): off,
    /// every mark stays stored but refuses nothing
    #[serde(default = "E2EEFeatures::default_only_enforced")]
    pub only_enforced: bool,

    /// Whether direct messages carry the encrypted mark: new apps set it with
    /// `mark_dm`, and while it is on, plain writes into a marked direct
    /// message need a session bound to one of the author's devices. OFF
    /// unless set true: a config without the key, or without the table,
    /// keeps it off. Off: `mark_dm` is ignored, stored marks refuse nothing,
    /// the mark routes answer FeatureDisabled, E2EE pushes use presence as
    /// before. Restart delta AND crond
    #[serde(default = "E2EEFeatures::default_dm_mark")]
    pub dm_mark: bool,

    /// Device ledgers: whether a client may store and fetch its signed
    /// device statements. OFF unless set true: a config without the key, or
    /// without the table, keeps it off. Only read while `e2ee_enabled` is
    /// on. Before it is set true, bonfire, delta AND crond must all run a
    /// build that knows device ledgers: an older bonfire closes the
    /// connections of apps that would get the event, and an older crond
    /// leaves the ledger behind when it deletes an account. Then restart
    /// delta
    #[serde(default = "E2EEFeatures::default_device_ledger")]
    pub device_ledger: bool,
}

impl Default for E2EEFeatures {
    fn default() -> Self {
        Self {
            claim_lock: Self::default_claim_lock(),
            only_available: Self::default_only_available(),
            only_enforced: Self::default_only_enforced(),
            dm_mark: Self::default_dm_mark(),
            device_ledger: Self::default_device_ledger(),
        }
    }
}

impl E2EEFeatures {
    fn default_claim_lock() -> bool {
        true
    }

    fn default_only_available() -> bool {
        false
    }

    fn default_only_enforced() -> bool {
        true
    }

    fn default_dm_mark() -> bool {
        false
    }

    fn default_device_ledger() -> bool {
        false
    }
}

/// `[features.passkeys]`: passkey switches and the WebAuthn relying party,
/// read at process start. Ships OFF: a config without the table, or without
/// a key, keeps that part off. Prod sets it in Revolt.overrides.toml under
/// an explicit `[features.passkeys]` header (env form
/// `REVOLT__FEATURES__PASSKEYS__...`, double underscores), then RESTARTS
/// delta AND crond (crond's scheduled DMs run the copy-paste detector, which
/// reads `noemail_guard_days`).
#[derive(Deserialize, Debug, Clone)]
pub struct PasskeyFeatures {
    /// Passkey sign-in, add/remove, and the passkey ticket factor
    #[serde(default = "PasskeyFeatures::default_available")]
    pub available: bool,

    /// Passkey sign-up
    #[serde(default = "PasskeyFeatures::default_signup")]
    pub signup: bool,

    /// Sign-up with no email. Also needs `signup_without_email_per_hour`
    /// and `signup_without_email_per_day` above 0
    #[serde(default = "PasskeyFeatures::default_signup_without_email")]
    pub signup_without_email: bool,

    /// Passkey-unlocked E2EE backup (step 3)
    #[serde(default = "PasskeyFeatures::default_backup_unlock")]
    pub backup_unlock: bool,

    /// WebAuthn relying party ID for sign-in passkeys. Final once the first
    /// passkey exists: changing it orphans every stored credential
    #[serde(default = "PasskeyFeatures::default_rp_id")]
    pub rp_id: String,

    /// Every accepted WebAuthn origin, `android:apk-key-hash:...` entries
    /// included; an origin not listed is refused. A TOML list, or one
    /// comma-separated string (the environment form; see `takedown_list`).
    /// Setting the key replaces the whole list
    #[serde(
        default = "PasskeyFeatures::default_origins",
        deserialize_with = "takedown_list"
    )]
    pub origins: Vec<String>,

    /// Site-wide cap on sign-ups with no email, per hour. 0 = none allowed,
    /// whatever `signup_without_email` says
    #[serde(default = "PasskeyFeatures::default_signup_without_email_per_hour")]
    pub signup_without_email_per_hour: u32,

    /// Site-wide cap on sign-ups with no email, per day. 0 = none allowed,
    /// whatever `signup_without_email` and the hourly cap say
    #[serde(default = "PasskeyFeatures::default_signup_without_email_per_day")]
    pub signup_without_email_per_day: u32,

    /// How many days an account without a confirmed email counts as new for
    /// the no-email rules. Read through `noemail_guard_days()`, which caps it
    #[serde(default = "PasskeyFeatures::default_noemail_guard_days")]
    pub noemail_guard_days: u32,
}

impl Default for PasskeyFeatures {
    fn default() -> Self {
        Self {
            available: Self::default_available(),
            signup: Self::default_signup(),
            signup_without_email: Self::default_signup_without_email(),
            backup_unlock: Self::default_backup_unlock(),
            rp_id: Self::default_rp_id(),
            origins: Self::default_origins(),
            signup_without_email_per_hour: Self::default_signup_without_email_per_hour(),
            signup_without_email_per_day: Self::default_signup_without_email_per_day(),
            noemail_guard_days: Self::default_noemail_guard_days(),
        }
    }
}

impl PasskeyFeatures {
    fn default_available() -> bool {
        false
    }

    fn default_signup() -> bool {
        false
    }

    fn default_signup_without_email() -> bool {
        false
    }

    fn default_backup_unlock() -> bool {
        false
    }

    fn default_rp_id() -> String {
        "app.sloga.gg".to_string()
    }

    fn default_origins() -> Vec<String> {
        vec!["https://app.sloga.gg".to_string()]
    }

    fn default_signup_without_email_per_hour() -> u32 {
        0
    }

    fn default_signup_without_email_per_day() -> u32 {
        0
    }

    fn default_noemail_guard_days() -> u32 {
        7
    }

    /// Days an account without a confirmed email counts as new, at most 365.
    /// 0 switches off the new-account rules for such accounts (the lower
    /// copy-paste DM threshold, `[features.antispam]
    /// dm_dupe_noemail_threshold`, and the block on friend-request notes to
    /// strangers). The welcome-server rule does not depend on it.
    pub fn noemail_guard_days(&self) -> u32 {
        self.noemail_guard_days.min(365)
    }

    /// Why `rp_id` / `origins` cannot be used, whatever `available` says;
    /// None when they can. A fixed sentence that names no configured value.
    pub fn config_fault(&self) -> Option<&'static str> {
        if !is_passkey_domain(&self.rp_id) {
            return Some("the relying party id is not a bare lower-case domain name");
        }

        if self.origins.is_empty() {
            return Some("the origin list is empty");
        }

        for origin in &self.origins {
            if let Err(fault) = validate_passkey_origin(&self.rp_id, origin) {
                return Some(fault);
            }
        }

        // An android origin alone cannot be the relying party's primary origin
        if !self
            .origins
            .iter()
            .any(|origin| origin.starts_with(PASSKEY_HTTPS_PREFIX))
        {
            return Some("the origin list has no https origin");
        }

        None
    }

    /// Passkeys are switched on AND the relying party config is valid. The
    /// one answer every surface uses (routes, ticket methods, MFA status,
    /// the advert). Pure: no I/O, no logging.
    pub fn usable(&self) -> bool {
        self.available && self.config_fault().is_none()
    }
}

const PASSKEY_HTTPS_PREFIX: &str = "https://";

/// Origin form Android's Credential Manager reports
const PASSKEY_ANDROID_ORIGIN_PREFIX: &str = "android:apk-key-hash:";

/// Ok for exactly `https://<rp_id or a subdomain of it>` (no port, path,
/// query, fragment, credentials, trailing slash or upper case), or for
/// exactly `android:apk-key-hash:` followed by the 43 base64url characters
/// of a 32-byte certificate hash.
///
/// Checked by hand: this crate has no URL or base64 dependency. It is
/// stricter than a URL parser on purpose (no IP address, no IDN label).
pub fn validate_passkey_origin(rp_id: &str, origin: &str) -> std::result::Result<(), &'static str> {
    if let Some(hash) = origin.strip_prefix(PASSKEY_ANDROID_ORIGIN_PREFIX) {
        return if is_passkey_certificate_hash(hash) {
            Ok(())
        } else {
            Err("an android origin is not android:apk-key-hash: plus the 43 base64url characters of a 32-byte certificate hash")
        };
    }

    if !is_passkey_domain(rp_id) {
        return Err("the relying party id is not a bare lower-case domain name");
    }

    let host = origin
        .strip_prefix(PASSKEY_HTTPS_PREFIX)
        .ok_or("an origin is neither https nor an android app origin")?;

    // Only a domain name may follow the scheme. A port, a path, a query, a
    // fragment and credentials all need a character no label can hold.
    if !is_passkey_domain(host) {
        return Err("an origin is not written exactly as https://host (no port, path, query, fragment or credentials)");
    }

    if host != rp_id && !host.ends_with(&format!(".{rp_id}")) {
        return Err("an origin is not on the relying party id or a subdomain of it");
    }

    Ok(())
}

/// A bare lower-case domain name: dot-separated labels of `a-z`, `0-9` and
/// `-`. Refused as well: a label with `--` in third place (IDN, which a URL
/// parser may rewrite or reject) and a last label that starts with a digit
/// (a URL parser reads that host as an IP address).
fn is_passkey_domain(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }

    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.get(2..4) != Some("--")
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    if !name.split('.').all(label_ok) {
        return false;
    }

    name.rsplit('.')
        .next()
        .and_then(|last| last.bytes().next())
        .map_or(false, |first| !first.is_ascii_digit())
}

/// 43 base64url characters that decode to exactly 32 bytes
fn is_passkey_certificate_hash(hash: &str) -> bool {
    fn sextet(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }

    let bytes = hash.as_bytes();
    if bytes.len() != 43 || bytes.iter().any(|byte| sextet(*byte).is_none()) {
        return false;
    }

    // 43 characters carry 258 bits: 32 bytes and two spare bits. A hash with
    // a spare bit set can never equal what a phone reports.
    bytes
        .last()
        .and_then(|byte| sextet(*byte))
        .map_or(false, |last| last & 0b11 == 0)
}

/// `[features.takedown]`: Take It Down Act requests (public form, reviewer
/// queue, crond alerts and clean-up).
///
/// Ships OFF. Prod sets it in Revolt.overrides.toml under an explicit
/// `[features.takedown]` header (env form `REVOLT__FEATURES__TAKEDOWN__...`,
/// double underscores; `data_key` belongs there or in the environment, never
/// in a committed file), then RESTARTS delta AND crond: config sources are
/// frozen into each process at first access. Without a valid `data_key` the
/// feature stays off (`active()`), and the site falls back to email.
///
/// `Default` is hand-written for the numbers and the status URL, and `Debug`
/// is hand-written so `init()`'s config dump never prints the key, the
/// webhook URL or the staff addresses.
#[derive(Deserialize, Clone)]
#[serde(default)]
pub struct FeaturesTakedown {
    /// Master switch; also needs a valid `data_key`
    pub enabled: bool,
    /// AES-256 key sealing requester details: 64 hex characters. Empty = off
    pub data_key: String,
    /// User ids allowed to review requests (each also needs `privileged`
    /// and active MFA). A TOML list, or one comma-separated string (the
    /// environment form)
    #[serde(deserialize_with = "takedown_list")]
    pub reviewers: Vec<String>,
    /// Addresses that get staff alert emails; same forms as `reviewers`
    #[serde(deserialize_with = "takedown_list")]
    pub staff_alert_emails: Vec<String>,
    /// Webhook that gets each staff alert as a plain-text POST body (ntfy
    /// style); empty = none
    pub alert_webhook_url: String,
    /// Status page the received email links to (`#<reference>.<token>` is
    /// appended)
    pub status_url_base: String,
    /// Hour after receipt at which an unreviewed request auto-hides the
    /// attachment it linked directly (restorable); 0 = never
    pub auto_hide_hour: u64,
    /// Most auto-hides per requester address per day
    pub auto_hide_daily_cap: u64,
    /// Copy count above which a removal needs `confirm_copies`
    pub copy_confirm_threshold: u64,
    /// Requests per contact address per day before new ones are throttled
    /// (queued slower, never refused)
    pub per_address_daily_soft_limit: u64,
    /// Days after closing that removed adult images are held before deletion
    pub retention_adult_days: u64,
    /// Days after closing before requester details are purged (only the
    /// contact fingerprint stays)
    pub retention_requester_days: u64,
    /// Whether reviewers may restore removed content
    pub restore_enabled: bool,
}

impl Default for FeaturesTakedown {
    fn default() -> Self {
        Self {
            enabled: false,
            data_key: String::new(),
            reviewers: Vec::new(),
            staff_alert_emails: Vec::new(),
            alert_webhook_url: String::new(),
            status_url_base: "https://sloga.gg/legal/take-it-down-status.html".to_string(),
            auto_hide_hour: 44,
            auto_hide_daily_cap: 3,
            copy_confirm_threshold: 25,
            per_address_daily_soft_limit: 5,
            retention_adult_days: 30,
            retention_requester_days: 365,
            restore_enabled: false,
        }
    }
}

impl FeaturesTakedown {
    /// On, with a key that is 64 hex characters
    pub fn active(&self) -> bool {
        self.enabled
            && self.data_key.len() == 64
            && self.data_key.bytes().all(|b| b.is_ascii_hexdigit())
    }
}

impl std::fmt::Debug for FeaturesTakedown {
    /// Same output as the derive, except `data_key` and `alert_webhook_url`
    /// print as `"<redacted>"` (or `"<unset>"` when empty) and
    /// `staff_alert_emails` as a count
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn redact(secret: &str) -> &'static str {
            if secret.is_empty() {
                "<unset>"
            } else {
                "<redacted>"
            }
        }

        // Exhaustive destructure: a new field fails to compile until it is
        // either printed or deliberately redacted here
        let FeaturesTakedown {
            enabled,
            data_key,
            reviewers,
            staff_alert_emails,
            alert_webhook_url,
            status_url_base,
            auto_hide_hour,
            auto_hide_daily_cap,
            copy_confirm_threshold,
            per_address_daily_soft_limit,
            retention_adult_days,
            retention_requester_days,
            restore_enabled,
        } = self;

        f.debug_struct("FeaturesTakedown")
            .field("enabled", enabled)
            .field("data_key", &redact(data_key))
            .field("reviewers", reviewers)
            .field("staff_alert_emails", &staff_alert_emails.len())
            .field("alert_webhook_url", &redact(alert_webhook_url))
            .field("status_url_base", status_url_base)
            .field("auto_hide_hour", auto_hide_hour)
            .field("auto_hide_daily_cap", auto_hide_daily_cap)
            .field("copy_confirm_threshold", copy_confirm_threshold)
            .field("per_address_daily_soft_limit", per_address_daily_soft_limit)
            .field("retention_adult_days", retention_adult_days)
            .field("retention_requester_days", retention_requester_days)
            .field("restore_enabled", restore_enabled)
            .finish()
    }
}

/// `[features.tv]`: Sloga TV (home media servers linked to an account, their
/// addresses and certificates, and who may watch).
///
/// Ships OFF. Prod sets it in Revolt.overrides.toml under an explicit
/// `[features.tv]` header (env form `REVOLT__FEATURES__TV__...`, double
/// underscores; `code_key`, `dns_api_token` and `acme_credentials` belong
/// there or in the environment, never in a committed file), then RESTARTS
/// delta AND crond: config sources are frozen into each process at first
/// access. Without a valid `code_key` the feature stays off (`active()`).
///
/// `Default` is hand-written for the numbers and addresses, and `Debug` is
/// hand-written so `init()`'s config dump never prints the three secrets.
#[derive(Deserialize, Clone, PartialEq)]
#[serde(default)]
pub struct FeaturesTv {
    /// Master switch; also needs a valid `code_key`
    pub enabled: bool,
    /// User ids that may use Sloga TV; empty = nobody, `"*"` = everyone. A
    /// TOML list, or one comma-separated string (the environment form)
    #[serde(deserialize_with = "takedown_list")]
    pub allowed_users: Vec<String>,
    /// Key for hashing pairing codes and network addresses: 64 hex
    /// characters. Empty = off
    pub code_key: String,
    /// Domain the home servers get their host names under
    pub domain: String,
    /// Most home servers this instance links
    pub max_servers: u64,
    /// Oldest home-server software accepted; empty = any
    pub min_helper_version: String,
    /// Days without a check-in after which an address is withdrawn
    pub stale_after_days: u64,
    /// Withdrawals for missing check-ins stop when more than this many
    /// servers AND more than `sweep_hold_pct` percent are due at once
    pub sweep_hold_min: u64,
    /// See `sweep_hold_min`
    pub sweep_hold_pct: u64,
    /// Address of the DNS provider's API
    pub dns_api_url: String,
    /// Token for that API; empty = no addresses are published
    pub dns_api_token: String,
    /// Zone holding `domain`; empty = no addresses are published
    pub dns_zone_id: String,
    /// Seconds to wait after a DNS change before relying on it
    pub dns_settle_secs: u64,
    /// ACME directory certificates are requested from; empty = none
    pub acme_directory: String,
    /// ACME account credentials (JSON); empty = no certificates
    pub acme_credentials: String,
    /// Most first certificates requested in seven days
    pub certs_per_week: u64,
}

impl Default for FeaturesTv {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_users: Vec::new(),
            code_key: String::new(),
            domain: "sloga.tv".to_string(),
            max_servers: 150,
            min_helper_version: String::new(),
            stale_after_days: 7,
            sweep_hold_min: 3,
            sweep_hold_pct: 20,
            dns_api_url: "https://api.cloudflare.com/client/v4".to_string(),
            dns_api_token: String::new(),
            dns_zone_id: String::new(),
            dns_settle_secs: 15,
            acme_directory: String::new(),
            acme_credentials: String::new(),
            certs_per_week: 45,
        }
    }
}

impl FeaturesTv {
    /// On, with a key that is 64 hex characters
    pub fn active(&self) -> bool {
        self.enabled
            && self.code_key.len() == 64
            && self.code_key.bytes().all(|b| b.is_ascii_hexdigit())
    }

    /// Whether this user is on the allow-list. Says nothing about `active()`
    pub fn allows(&self, user_id: &str) -> bool {
        self.allowed_users
            .iter()
            .any(|entry| entry == "*" || entry == user_id)
    }

    /// Whether addresses can be published
    pub fn dns_configured(&self) -> bool {
        !self.dns_api_token.is_empty() && !self.dns_zone_id.is_empty()
    }

    /// Whether certificates can be requested
    pub fn acme_configured(&self) -> bool {
        !self.acme_directory.is_empty() && !self.acme_credentials.is_empty()
    }
}

impl std::fmt::Debug for FeaturesTv {
    /// Same output as the derive, except `code_key`, `dns_api_token` and
    /// `acme_credentials` print as `"<redacted>"` (or `"<unset>"` when empty)
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn redact(secret: &str) -> &'static str {
            if secret.is_empty() {
                "<unset>"
            } else {
                "<redacted>"
            }
        }

        // Exhaustive destructure: a new field fails to compile until it is
        // either printed or deliberately redacted here
        let FeaturesTv {
            enabled,
            allowed_users,
            code_key,
            domain,
            max_servers,
            min_helper_version,
            stale_after_days,
            sweep_hold_min,
            sweep_hold_pct,
            dns_api_url,
            dns_api_token,
            dns_zone_id,
            dns_settle_secs,
            acme_directory,
            acme_credentials,
            certs_per_week,
        } = self;

        f.debug_struct("FeaturesTv")
            .field("enabled", enabled)
            .field("allowed_users", allowed_users)
            .field("code_key", &redact(code_key))
            .field("domain", domain)
            .field("max_servers", max_servers)
            .field("min_helper_version", min_helper_version)
            .field("stale_after_days", stale_after_days)
            .field("sweep_hold_min", sweep_hold_min)
            .field("sweep_hold_pct", sweep_hold_pct)
            .field("dns_api_url", dns_api_url)
            .field("dns_api_token", &redact(dns_api_token))
            .field("dns_zone_id", dns_zone_id)
            .field("dns_settle_secs", dns_settle_secs)
            .field("acme_directory", acme_directory)
            .field("acme_credentials", &redact(acme_credentials))
            .field("certs_per_week", certs_per_week)
            .finish()
    }
}

/// `reviewers`, `staff_alert_emails`, the passkey `origins` and the Sloga TV
/// `allowed_users` from a list, or from one comma-separated string (an
/// environment variable cannot carry a list).
/// Entries are trimmed and empty ones dropped, so an empty string is an empty
/// list.
fn takedown_list<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum List {
        List(Vec<String>),
        Joined(String),
    }

    let entries = match List::deserialize(deserializer)? {
        List::List(entries) => entries,
        List::Joined(joined) => joined.split(',').map(str::to_string).collect(),
    };

    Ok(entries
        .into_iter()
        .map(|entry| entry.trim().to_string())
        .filter(|entry| !entry.is_empty())
        .collect())
}

/// `[features.guests]`: guest access (a visitor joins one server from an
/// invite, with no account of their own), read at process start.
///
/// Ships OFF: with `enabled` false no guest can be created, and any guest
/// account or guest session is refused everywhere. Prod sets it in
/// Revolt.overrides.toml under an explicit `[features.guests]` header (env
/// form `REVOLT__FEATURES__GUESTS__...`, double underscores), then RESTARTS
/// delta, bonfire, autumn, gifbox, crond, pushd AND voice-ingress: config
/// sources are frozen into each process at first access, so a process that
/// was not restarted keeps the value it started with.
///
/// The defaults are written twice and must agree: in the embedded
/// `Revolt.toml`, and in the hand-written `Default` below, which is what a
/// config without the table, or without a key, reads. A derived default
/// would read `require_captcha` as `false` and every number as 0.
///
/// The limits a guest account gets are `[features.limits.guest]`.
#[derive(Deserialize, Debug, Clone)]
#[serde(default)]
pub struct FeaturesGuests {
    /// Master switch
    pub enabled: bool,
    /// Days a guest account lives before it is removed
    pub lifetime_days: u32,
    /// Creating a guest needs a solved captcha
    pub require_captcha: bool,
    /// Guests one network address may create per hour
    pub per_ip_hour: u32,
    /// Guests created site-wide per hour
    pub site_hour: u32,
    /// Guests created site-wide per day
    pub site_day: u32,
    /// Guests alive in one server at a time
    pub per_server_alive: u32,
    /// Rollback switch, read by crond's guest purge: while true every guest
    /// account is removed, expired or not. It stays false except to empty
    /// an instance of guests before rolling back to a build without guest
    /// access, and goes back to false afterwards. It does not depend on
    /// `enabled`
    pub purge_all: bool,
}

impl Default for FeaturesGuests {
    fn default() -> Self {
        Self {
            enabled: false,
            lifetime_days: 7,
            require_captcha: true,
            per_ip_hour: 3,
            site_hour: 200,
            site_day: 1000,
            per_server_alive: 50,
            purge_all: false,
        }
    }
}

/// `[features.voice_e2ee_mode]`: the call encryption mode of a server voice
/// channel (Automatic, Open, Encrypted only) and the channel's "Guests can
/// join" setting, read at process start.
///
/// Ships OFF. Off, nobody can set a voice channel to Open or Encrypted only,
/// and nobody can turn on "Guests can join" for a channel; putting a channel
/// back to Automatic and turning guests off still work. A mode that is
/// already stored is ALWAYS enforced, whatever this switch says: the switch
/// decides who may set a mode, never whether one is obeyed.
///
/// Turn it on only after the apps that understand the mode are released.
/// Prod sets it in Revolt.overrides.toml under an explicit
/// `[features.voice_e2ee_mode]` header (env form
/// `REVOLT__FEATURES__VOICE_E2EE_MODE__...`, double underscores), then
/// RESTARTS delta, the only process that reads this switch: config sources
/// are frozen into the process at first access.
///
/// Setting a channel up for guest voice needs this switch on. Turning it
/// off later does not stop guest voice in channels already set up;
/// `[features.guests]` is the switch for that.
///
/// The defaults are written twice and must agree: in the embedded
/// `Revolt.toml`, and in the hand-written `Default` below, which is what a
/// config without the table, or without a key, reads. A derived default
/// would read `client_level` as 0.
#[derive(Deserialize, Debug, Clone)]
#[serde(default)]
pub struct FeaturesVoiceE2eeMode {
    /// Master switch
    pub enabled: bool,
    /// Lowest app level allowed to show the controls, advertised on `GET /`.
    /// Production must never advertise below 2: the API reports at least 2
    /// whatever is set here
    pub client_level: u32,
}

impl Default for FeaturesVoiceE2eeMode {
    fn default() -> Self {
        Self {
            enabled: false,
            client_level: 2,
        }
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct Features {
    pub limits: FeaturesLimitsCollection,
    pub legal_links: LegalLinks,
    pub webhooks_enabled: bool,
    pub mass_mentions_send_notifications: bool,
    pub mass_mentions_enabled: bool,

    /// Operator flag for the E2EE key directory + envelope relay routes
    #[serde(default)]
    pub e2ee_enabled: bool,

    /// Operator flag for the MLS delivery service + KeyPackage directory
    /// backing media E2EE (calls). Requires `e2ee_enabled`.
    #[serde(default)]
    pub media_e2ee_enabled: bool,

    /// Kill switch for the media-E2EE call path (mls-call-sibling-device-wedge
    /// plan). When a user's other device is the ONLY member of a call's MLS
    /// group and is no longer in the call, delta closes the group so the
    /// joining device re-creates it; false restores the plain 400. ON by
    /// default, and the default lives in the embedded `Revolt.toml`:
    /// `#[serde(default)]` alone would make it `false`. Read once per
    /// process, so flipping it needs a delta restart.
    #[serde(default)]
    pub mls_sibling_close: bool,

    /// Operator flag for the server calendar/events routes
    #[serde(default)]
    pub events_enabled: bool,

    /// Operator flag for remote desktop control during screen share
    /// (remote-control plan §1). Ships dark: defaults false. NOT a kill
    /// switch — `config()` is cached per process, so flipping it false
    /// makes the routes refuse (`FeatureDisabled`, 400) on restart but
    /// revokes nothing by itself; the crond reaper
    /// (`prune_remote_control_grants`) additionally mass-revokes every
    /// live grant when it observes the flag off.
    #[serde(default)]
    pub remote_control: bool,

    /// Operator flag for the native Android screen-share leg
    /// (`POST /channels/{id}/screen_leg`, android-screen-share plan §0.8).
    /// Ships DARK: an un-updated viewer has no frame key for the leg's
    /// `{user}:{device}:screen` identity and latches NOT-ENCRYPTED for the
    /// rest of the call, so the flag stays false until the viewer-side
    /// changes are live on every surface (plan §0.1). `config()` is cached
    /// per process, so flipping it requires a delta restart. voice-ingress
    /// is deliberately NOT gated on it — a hand-minted probe leg still
    /// needs its webhook branches.
    #[serde(default)]
    pub screen_leg: bool,

    /// Kill switch for timed (disappearing) messages in plain 1:1 direct
    /// messages (`ephemeral` on a send, Slice 2). Ships OFF: `#[serde(default)]`
    /// and the embedded `Revolt.toml` both say false. Advertised on `GET /`
    /// as `features.ephemeral_dm`. Off, delta refuses every send that asks
    /// for a timer (`FailedValidation` "ephemeral messages are not enabled")
    /// and clients that read false never offer one; messages already sent
    /// with a timer keep their deadline. Turn it on with
    /// `REVOLT__FEATURES__EPHEMERAL_DM=true` (double underscores) or under
    /// `[features]` in `Revolt.overrides.toml`, then RESTART delta: config
    /// sources are frozen into the process at first access.
    #[serde(default)]
    pub ephemeral_dm: bool,

    /// Kill switch for AFK auto-move (AFK-channel plan, D-5b2-3). ON by
    /// default, and the default lives in the embedded `Revolt.toml`:
    /// `#[serde(default)]` alone would make it `false`. Turn it off with
    /// `REVOLT__FEATURES__AFK_AUTO_MOVE=false` (double underscores) or under
    /// `[features]` in `Revolt.overrides.toml`, then RESTART delta AND crond:
    /// config sources are frozen into each process at first access, so
    /// neither the route nor the sweep's per-tick read ever sees a value
    /// other than the one it started with. Off stops both halves: delta
    /// refuses new idle claims (`PUT /channels/<id>/afk_idle` answers
    /// `InvalidOperation`; withdrawing one still works), and the crond sweep
    /// reads, claims and moves nothing. Claims already stored expire with
    /// their TTL; the index entries they leave are dropped once the sweep is
    /// back on.
    #[serde(default)]
    pub afk_auto_move: bool,

    /// Kill switch for message status (Sent / Delivered / Opened marks) in
    /// 1:1 direct messages (Slice 3). Ships OFF: `#[serde(default)]` and the
    /// embedded `Revolt.toml` both say false. Advertised on `GET /` as
    /// `features.message_status`. Off, `PUT /channels/{id}/delivered/{id}`
    /// and `GET /channels/{id}/status` refuse (`FeatureDisabled`, 400), the
    /// ack route writes no status pointer and no `ChannelStatus` event is
    /// sent. Turn it on with `REVOLT__FEATURES__MESSAGE_STATUS=true` (double
    /// underscores) or under `[features]` in `Revolt.overrides.toml`, then
    /// RESTART delta: config sources are frozen into the process at first
    /// access.
    #[serde(default)]
    pub message_status: bool,

    /// Kill switch for encrypted calls on iOS (ios-call-e2ee phase 2, D14),
    /// advertised on `GET /` as `features.ios_call_e2ee`. ON by default, and
    /// the default holds twice: the embedded `Revolt.toml` sets it, and the
    /// serde default is `true`, so a config that never mentions the key
    /// still reads ON (an unreadable switch must never turn encryption off).
    /// Global for iOS, never per user or per channel. Turn it off with
    /// `REVOLT__FEATURES__IOS_CALL_E2EE=false` (double underscores) or under
    /// `[features]` in `Revolt.overrides.toml`, then RESTART delta: config
    /// sources are frozen into the process at first access.
    #[serde(default = "default_ios_call_e2ee")]
    pub ios_call_e2ee: bool,

    /// Kill switch for call ring signals: the call id each ring carries and
    /// the signals that stop the other devices ringing. ON by default, and
    /// the default holds twice: the embedded `Revolt.toml` sets it, and the
    /// serde default is `true`, so a config that never mentions the key
    /// still reads ON. Off, calls ring the way they did before: a ring
    /// carries no call id, nothing tells a device that the call was answered
    /// on another one, the decline route does nothing, and the `answer` flag
    /// on a join is ignored. Turn it off with
    /// `REVOLT__FEATURES__CALL_SIGNALS=false` (double underscores) or under
    /// `[features]` in `Revolt.overrides.toml`, then RESTART voice-ingress
    /// AND delta: config sources are frozen into each process at first
    /// access.
    #[serde(default = "default_call_signals")]
    pub call_signals: bool,

    /// Kill switch for the per-session push preferences ("chats only" and
    /// "do not ring"). ON by default, and the default holds twice: the
    /// embedded `Revolt.toml` sets it, and the serde default is `true`, so a
    /// config that never mentions the key still reads ON. Off, the push
    /// daemon ignores both preferences on every session and delivers
    /// everything as before. Turn it off with
    /// `REVOLT__FEATURES__PUSH_SESSION_SCOPE=false` (double underscores) or
    /// under `[features]` in `Revolt.overrides.toml`, then RESTART pushd:
    /// config sources are frozen into the process at first access.
    #[serde(default = "default_push_session_scope")]
    pub push_session_scope: bool,

    /// Push follows each user's synced notification setting: "All messages"
    /// on a server or channel pushes every message, a mute or "none"
    /// suppresses every push there, mentions included. OFF by default (the
    /// embedded `Revolt.toml` and the serde default both say so): off, push
    /// recipients are exactly what they were before the setting was read.
    /// Turn it on with `REVOLT__FEATURES__PUSH_FOLLOWS_NOTIFY_SETTINGS=true`
    /// or under `[features]` in `Revolt.overrides.toml`, then RESTART delta,
    /// crond (both run the ack worker) and pushd (the @everyone and role
    /// mention fan-out).
    #[serde(default)]
    pub push_follows_notify_settings: bool,

    /// Optional server id that every newly-onboarded user is automatically
    /// added to (a "Welcome" / landing-spot server). Empty/unset disables the
    /// behaviour. Existing users are unaffected (backfill separately).
    #[serde(default)]
    pub welcome_server: Option<String>,

    /// Server-boost feature (ships dark; see BoostFeatures docs for the
    /// flip-requires-restart caveat)
    #[serde(default)]
    pub boosts: BoostFeatures,

    /// Anti-spam (ships off; see AntispamFeatures docs)
    #[serde(default)]
    pub antispam: AntispamFeatures,

    /// Payments and the Cipher sale (ships off; see FeaturePayments docs).
    /// Boxed: `Settings` is copied into many async frames (every
    /// `config().await`), and in debug builds the Prot fields made it deep
    /// enough to overflow a test thread's 2 MiB stack on the protected
    /// channels MLS routes
    #[serde(default)]
    pub payments: Box<FeaturePayments>,

    /// Protected channels (ships dark; see ProtectedChannelFeatures docs for
    /// the flip-requires-restart caveat and flag-off semantics)
    #[serde(default)]
    pub protected_channels: ProtectedChannelFeatures,

    /// Chunked E2EE attachments (ships off; see E2eeAttachmentFeatures
    /// docs). A missing table keeps every default; a bad table loads as
    /// invalid and turns the feature off, and never stops a service
    #[serde(default)]
    pub e2ee_attachments: E2eeAttachmentFeatures,

    /// E2EE switches (see E2EEFeatures docs); a missing table keeps every
    /// default
    #[serde(default)]
    pub e2ee: E2EEFeatures,

    /// Passkeys (ships off; see PasskeyFeatures docs); a missing table
    /// keeps every default
    #[serde(default)]
    pub passkeys: PasskeyFeatures,

    /// Take It Down requests (ships off; see FeaturesTakedown docs); a
    /// missing table keeps every default. Boxed for the same stack reason
    /// as `payments`
    #[serde(default)]
    pub takedown: Box<FeaturesTakedown>,

    /// Sloga TV (ships off; see FeaturesTv docs); a missing table keeps every
    /// default. Boxed for the same stack reason as `payments`
    #[serde(default)]
    pub tv: Box<FeaturesTv>,

    /// Guest access (ships off; see FeaturesGuests docs); a missing table
    /// keeps every default
    #[serde(default)]
    pub guests: FeaturesGuests,

    /// Voice channel encryption mode (ships off; see FeaturesVoiceE2eeMode
    /// docs); a missing table keeps every default
    #[serde(default)]
    pub voice_e2ee_mode: FeaturesVoiceE2eeMode,

    #[serde(default)]
    pub advanced: FeaturesAdvanced,
}

impl Features {
    /// Whether Protected servers may be created: `servers` is on, its
    /// settings are good, and so is every switch such a server depends on
    pub fn can_create_protected_servers(&self) -> bool {
        let protected = &self.protected_channels;
        protected.servers
            && protected.server_setting_faults().is_empty()
            && protected.enabled
            && protected.formats_v2
            && protected.history_setting
            && self.e2ee_enabled
            && self.media_e2ee_enabled
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct Sentry {
    pub api: String,
    pub events: String,
    pub voice_ingress: String,
    pub files: String,
    pub proxy: String,
    pub pushd: String,
    pub crond: String,
    pub gifbox: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Settings {
    pub database: Database,
    pub rabbit: Rabbit,
    pub hosts: Hosts,
    pub api: Api,
    pub pushd: Pushd,
    pub january: January,
    pub files: Files,
    pub features: Features,
    pub sentry: Sentry,
    pub production: bool,
    pub environment: String,
    pub disable_events_dont_use: bool,
}

impl Settings {
    /// Settings that were wrong at load and turned their feature off instead
    /// of stopping the program
    pub fn startup_faults(&self) -> Vec<String> {
        self.features.protected_channels.server_setting_faults()
    }

    pub fn preflight_checks(&self) {
        if self.api.smtp.host.is_empty() {
            log::warn!("No SMTP settings specified! Remember to configure email.");
        }

        if self.api.security.captcha.hcaptcha_key.is_empty() {
            log::warn!("No Captcha key specified! Remember to add hCaptcha key.");
        }
    }
}

pub async fn init() {
    println!(
        ":: Revolt Configuration ::\n\x1b[32m{:?}\x1b[0m",
        config().await
    );
}

pub async fn read() -> Config {
    CONFIG_BUILDER.read().await.clone()
}

pub async fn config_no_cache() -> Settings {
    let mut config = read().await.try_deserialize::<Settings>().unwrap();

    // inject REDIS_URI for redis-kiss library
    if std::env::var("REDIS_URI").is_err() {
        std::env::set_var("REDIS_URI", config.database.redis.clone());
    }

    // auto-detect production nodes
    if config.hosts.api.contains("https")
        && (config.hosts.api.contains("revolt.chat") || config.hosts.api.contains("stoat.chat"))
    {
        config.production = true;
    }

    config
}

#[cached(time = 30)]
pub async fn config() -> Settings {
    #[cfg(feature = "test")]
    if let Some(overwrites) = CONFIG_OVERWRITES.get() {
        return overwrites.clone();
    }

    config_no_cache().await
}

#[cfg(feature = "test")]
static CONFIG_OVERWRITES: OnceLock<Settings> = OnceLock::new();

/// Modify the config values for a test, this can only be called once
///
/// This will also fail if two or more tests are running in the same process and both try to modify the config,
/// This could happen if tests where run under `cargo test` instead of `nextest`.
#[cfg(feature = "test")]
pub async fn overwrite_config(f: impl FnOnce(&mut Settings)) {
    let mut config = config_no_cache().await;

    f(&mut config);

    CONFIG_OVERWRITES.set(config).expect(
        "Cannot overwrite config multiple times, make sure you are running tests through nextest.",
    );
}

/// Configure logging and common Rust variables
#[cfg(feature = "sentry")]
pub async fn setup_logging(release: &'static str, dsn: String) -> Option<sentry::ClientInitGuard> {
    if std::env::var("RUST_LOG").is_err() {
        std::env::set_var("RUST_LOG", "info");
    }

    if std::env::var("ROCKET_ADDRESS").is_err() {
        std::env::set_var("ROCKET_ADDRESS", "0.0.0.0");
    }

    pretty_env_logger::init();
    log::info!("Starting {release}");

    if dsn.is_empty() {
        None
    } else {
        Some(sentry::init((
            dsn,
            sentry::ClientOptions {
                release: Some(release.into()),
                ..Default::default()
            },
        )))
    }
}

/// Reports each fault of `Settings::startup_faults` as an error. Call it
/// once logging is set up
#[cfg(feature = "sentry")]
pub fn log_startup_faults(faults: &[String]) {
    for fault in faults {
        let message = format!("Startup fault, the feature stays off: {fault}");
        log::error!("{message}");
        capture_message(&message, Level::Error);
    }
}

#[cfg(feature = "sentry")]
#[macro_export]
macro_rules! configure {
    ($application: ident) => {
        let config = $crate::config().await;
        let startup_faults = config.startup_faults();
        let _sentry = $crate::setup_logging(
            concat!(env!("CARGO_PKG_NAME"), "@", env!("CARGO_PKG_VERSION")),
            config.sentry.$application,
        )
        .await;
        $crate::log_startup_faults(&startup_faults);
    };
}

#[cfg(feature = "test")]
#[cfg(test)]
mod tests {
    use crate::init;

    #[tokio::test]
    async fn it_works() {
        init().await;
    }
}

#[cfg(test)]
mod boost_tests {
    use super::{BoostFeatures, BoostTierPerks};

    #[test]
    fn tier_thresholds() {
        let boosts = BoostFeatures::default();
        assert_eq!(boosts.tier_for(0), 0);
        assert_eq!(boosts.tier_for(1), 0);
        assert_eq!(boosts.tier_for(2), 1);
        assert_eq!(boosts.tier_for(6), 1);
        assert_eq!(boosts.tier_for(7), 2);
        assert_eq!(boosts.tier_for(13), 2);
        assert_eq!(boosts.tier_for(14), 3);
        assert_eq!(boosts.tier_for(500), 3);

        assert_eq!(boosts.next_tier_at(0), Some(2));
        assert_eq!(boosts.next_tier_at(1), Some(7));
        assert_eq!(boosts.next_tier_at(2), Some(14));
        assert_eq!(boosts.next_tier_at(3), None);
    }

    #[test]
    fn effective_limits_max_semantics() {
        let mut boosts = BoostFeatures {
            enabled: true,
            ..Default::default()
        };

        // Tier override raises a low global cap...
        assert_eq!(boosts.effective_server_emoji(100, 1), 200);
        assert_eq!(boosts.effective_server_emoji(100, 3), 500);
        // ...but never LOWERS an operator-raised one (max, not replace)
        assert_eq!(boosts.effective_server_emoji(10_000, 3), 10_000);
        // Tier 0 = global
        assert_eq!(boosts.effective_server_emoji(100, 0), 100);

        // A higher tier with no override inherits lower tiers' overrides
        boosts.tier3 = BoostTierPerks::default();
        assert_eq!(boosts.effective_server_emoji(100, 3), 300);

        // Disabled => always global, stored tiers notwithstanding
        boosts.enabled = false;
        assert_eq!(boosts.effective_server_emoji(100, 3), 100);
    }
}

// Built from in-process sources only, never the cached `config()`, so no
// local Revolt.overrides.toml or environment variable can skew the result.
#[cfg(test)]
mod antispam_config_tests {
    use std::collections::HashMap;

    use config::{Config, Environment, File, FileFormat};

    use super::{AntispamFeatures, Settings};

    /// The embedded Revolt.toml with its `[features.antispam]` table removed,
    /// standing in for a config that never mentions the feature
    fn embedded_without_antispam() -> String {
        include_str!("../Revolt.toml")
            .lines()
            .filter(|line| {
                let line = line.trim_start();
                line != "[features.antispam]"
                    && !line.starts_with("dm_dupe_")
                    && !line.starts_with("e2ee_fanout_")
                    && !line.starts_with("daily_")
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Every field except `dm_dupe_enabled` at the planned default
    fn assert_defaults_except_enabled(antispam: &AntispamFeatures) {
        assert!(antispam.dm_dupe_pause);
        assert_eq!(antispam.dm_dupe_threshold, 3);
        assert_eq!(antispam.dm_dupe_noemail_threshold, 2);
        assert_eq!(antispam.dm_dupe_window_hours, 24);
        assert_eq!(antispam.dm_dupe_min_chars, 30);
        assert_eq!(antispam.dm_dupe_rearm_days, 30);
        assert!(!antispam.e2ee_fanout_enabled);
        assert!(!antispam.e2ee_fanout_pause);
        assert_eq!(antispam.e2ee_fanout_threshold, 10);
        assert_eq!(antispam.e2ee_fanout_new_account_threshold, 5);
        assert_eq!(antispam.e2ee_fanout_window_hours, 24);
        assert_eq!(antispam.e2ee_fanout_reply_memory_days, 30);
        assert!(!antispam.daily_enabled);
        assert_eq!(antispam.daily_run_hour_utc, 14);
        assert_eq!(antispam.daily_account_age_days, 14);
        assert_eq!(antispam.daily_min_nonfriend_dms, 5);
        assert_eq!(antispam.daily_max_reply_ratio, 0.25);
        assert_eq!(antispam.daily_max_public_messages, 3);
        assert_eq!(antispam.daily_report_cooldown_days, 30);
        assert_eq!(antispam.daily_max_reports_per_run, 10);
    }

    fn assert_defaults(antispam: &AntispamFeatures) {
        assert!(!antispam.dm_dupe_enabled);
        assert_defaults_except_enabled(antispam);
    }

    #[test]
    fn hand_written_default_has_the_planned_values() {
        assert_defaults(&AntispamFeatures::default());
    }

    /// The embedded table must not drift from the code default
    #[test]
    fn embedded_table_matches_the_code_default() {
        let settings: Settings = Config::builder()
            .add_source(File::from_str(
                include_str!("../Revolt.toml"),
                FileFormat::Toml,
            ))
            .build()
            .expect("the embedded Revolt.toml builds")
            .try_deserialize()
            .expect("the embedded Revolt.toml deserializes");

        assert_defaults(&settings.features.antispam);
    }

    #[test]
    fn missing_table_takes_the_defaults() {
        let config = Config::builder()
            .add_source(File::from_str(
                &embedded_without_antispam(),
                FileFormat::Toml,
            ))
            .build()
            .expect("the stripped config builds");

        // The table must really be gone, or this test proves nothing
        assert!(config.get_table("features.antispam").is_err());

        let settings: Settings = config
            .try_deserialize()
            .expect("a config without [features.antispam] must deserialize");

        assert_defaults(&settings.features.antispam);
    }

    /// A partial table (what an overrides file holds) keeps every other default
    #[test]
    fn partial_table_keeps_the_other_defaults() {
        let config = Config::builder()
            .add_source(File::from_str(
                &embedded_without_antispam(),
                FileFormat::Toml,
            ))
            .add_source(File::from_str(
                "[features.antispam]\ndm_dupe_enabled = true\n",
                FileFormat::Toml,
            ))
            .build()
            .expect("the partial config builds");

        // Only the one key is present, so every other value is serde's default
        assert!(config
            .get_string("features.antispam.dm_dupe_threshold")
            .is_err());

        let settings: Settings = config
            .try_deserialize()
            .expect("a partial [features.antispam] table must deserialize");

        assert!(settings.features.antispam.dm_dupe_enabled);
        assert_defaults_except_enabled(&settings.features.antispam);
    }

    /// The documented env form (double underscores) reaches the nested keys,
    /// including the float. Supplied in-process, as CONFIG_BUILDER reads it.
    #[test]
    fn environment_override_reaches_the_table() {
        let vars = HashMap::from([
            (
                "REVOLT__FEATURES__ANTISPAM__DM_DUPE_ENABLED".to_owned(),
                "true".to_owned(),
            ),
            (
                "REVOLT__FEATURES__ANTISPAM__DM_DUPE_THRESHOLD".to_owned(),
                "4".to_owned(),
            ),
            (
                "REVOLT__FEATURES__ANTISPAM__DAILY_MAX_REPLY_RATIO".to_owned(),
                "0.5".to_owned(),
            ),
        ]);

        let settings: Settings = Config::builder()
            .add_source(File::from_str(
                include_str!("../Revolt.toml"),
                FileFormat::Toml,
            ))
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(vars)),
            )
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes");

        let antispam = &settings.features.antispam;
        assert!(antispam.dm_dupe_enabled);
        assert_eq!(antispam.dm_dupe_threshold, 4);
        assert_eq!(antispam.daily_max_reply_ratio, 0.5);
        assert!(antispam.dm_dupe_pause);
        assert_eq!(antispam.dm_dupe_min_chars, 30);
    }

    #[test]
    fn helpers_clamp_misconfigured_values() {
        let mut antispam = AntispamFeatures {
            dm_dupe_threshold: 0,
            dm_dupe_min_chars: 1,
            ..Default::default()
        };
        assert_eq!(antispam.threshold(), 2);
        assert_eq!(antispam.min_chars(), 10);

        antispam.dm_dupe_threshold = 1;
        antispam.dm_dupe_min_chars = 0;
        assert_eq!(antispam.threshold(), 2);
        assert_eq!(antispam.min_chars(), 10);

        // Sane values pass through untouched
        let antispam = AntispamFeatures::default();
        assert_eq!(antispam.threshold(), 3);
        assert_eq!(antispam.min_chars(), 30);
    }

    /// The no-email threshold stays within 2..=threshold(): 1 would flag
    /// every stranger DM, and a new account is never held to a looser
    /// threshold than an older one
    #[test]
    fn noemail_threshold_clamps_to_two_and_the_normal_threshold() {
        assert_eq!(AntispamFeatures::default().noemail_threshold(), 2);

        for (configured, expected) in [(0, 2), (1, 2), (2, 2), (3, 3), (9, 3)] {
            let antispam = AntispamFeatures {
                dm_dupe_threshold: 3,
                dm_dupe_noemail_threshold: configured,
                ..Default::default()
            };
            assert_eq!(
                antispam.noemail_threshold(),
                expected,
                "dm_dupe_noemail_threshold={configured}"
            );
        }

        // A misconfigured normal threshold (clamped up to 2) still bounds it
        let antispam = AntispamFeatures {
            dm_dupe_threshold: 0,
            dm_dupe_noemail_threshold: 9,
            ..Default::default()
        };
        assert_eq!(antispam.noemail_threshold(), 2);

        // A raised normal threshold lets the no-email one rise with it
        let antispam = AntispamFeatures {
            dm_dupe_threshold: 6,
            dm_dupe_noemail_threshold: 4,
            ..Default::default()
        };
        assert_eq!(antispam.noemail_threshold(), 4);
    }

    /// The env form reaches the no-email threshold, and leaves the normal
    /// one alone
    #[test]
    fn environment_override_reaches_the_noemail_threshold() {
        let vars = HashMap::from([(
            "REVOLT__FEATURES__ANTISPAM__DM_DUPE_NOEMAIL_THRESHOLD".to_owned(),
            "3".to_owned(),
        )]);

        let settings: Settings = Config::builder()
            .add_source(File::from_str(
                include_str!("../Revolt.toml"),
                FileFormat::Toml,
            ))
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(vars)),
            )
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes");

        let antispam = &settings.features.antispam;
        assert_eq!(antispam.dm_dupe_noemail_threshold, 3);
        assert_eq!(antispam.noemail_threshold(), 3);
        assert_eq!(antispam.dm_dupe_threshold, 3);
        assert!(!antispam.dm_dupe_enabled);
    }

    #[test]
    fn e2ee_fanout_thresholds_follow_account_age_and_clamp() {
        let antispam = AntispamFeatures::default();
        assert_eq!(antispam.e2ee_fanout_threshold_for(false), 10);
        assert_eq!(antispam.e2ee_fanout_threshold_for(true), 5);

        let antispam = AntispamFeatures {
            e2ee_fanout_threshold: 0,
            e2ee_fanout_new_account_threshold: 1,
            ..Default::default()
        };
        assert_eq!(antispam.e2ee_fanout_threshold_for(false), 2);
        assert_eq!(antispam.e2ee_fanout_threshold_for(true), 2);

        // A new account is never held to a higher bar than an older one
        let antispam = AntispamFeatures {
            e2ee_fanout_threshold: 4,
            e2ee_fanout_new_account_threshold: 8,
            ..Default::default()
        };
        assert_eq!(antispam.e2ee_fanout_threshold_for(true), 4);

        // The cap bounds the re-check at the threshold
        let antispam = AntispamFeatures {
            e2ee_fanout_threshold: 1000,
            e2ee_fanout_new_account_threshold: 1000,
            ..Default::default()
        };
        assert_eq!(antispam.e2ee_fanout_threshold_for(false), 50);
        assert_eq!(antispam.e2ee_fanout_threshold_for(true), 50);
    }

    /// The signal runs only with its own switch AND the detector's kill
    /// switch on
    #[test]
    fn e2ee_fanout_needs_both_switches() {
        for (dm_dupe_enabled, e2ee_fanout_enabled, active) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (true, true, true),
        ] {
            let antispam = AntispamFeatures {
                dm_dupe_enabled,
                e2ee_fanout_enabled,
                ..Default::default()
            };
            assert_eq!(
                antispam.e2ee_fanout_active(),
                active,
                "dm_dupe_enabled={dm_dupe_enabled} e2ee_fanout_enabled={e2ee_fanout_enabled}"
            );
        }
    }

    /// The env form reaches the fan-out keys too
    #[test]
    fn environment_override_reaches_the_fanout_keys() {
        let vars = HashMap::from([
            (
                "REVOLT__FEATURES__ANTISPAM__E2EE_FANOUT_ENABLED".to_owned(),
                "true".to_owned(),
            ),
            (
                "REVOLT__FEATURES__ANTISPAM__E2EE_FANOUT_PAUSE".to_owned(),
                "true".to_owned(),
            ),
        ]);

        let settings: Settings = Config::builder()
            .add_source(File::from_str(
                include_str!("../Revolt.toml"),
                FileFormat::Toml,
            ))
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(vars)),
            )
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes");

        let antispam = &settings.features.antispam;
        assert!(antispam.e2ee_fanout_enabled);
        assert!(antispam.e2ee_fanout_pause);
        assert_eq!(antispam.e2ee_fanout_threshold, 10);
        assert!(
            !antispam.e2ee_fanout_active(),
            "dm_dupe_enabled is still off"
        );
    }
}

#[cfg(test)]
mod afk_auto_move_tests {
    use config::{Config, Environment, File, FileFormat};

    use super::Settings;

    fn embedded() -> File<config::FileSourceString, FileFormat> {
        File::from_str(include_str!("../Revolt.toml"), FileFormat::Toml)
    }

    /// The AFK sweep's kill switch is ON unless an operator turns it off.
    /// `#[serde(default)]` on a `bool` is `false`, so the `true` has to come
    /// from the embedded `Revolt.toml`, the first source every process loads.
    #[test]
    fn the_embedded_default_turns_the_sweep_on() {
        let settings: Settings = Config::builder()
            .add_source(embedded())
            .build()
            .expect("the embedded Revolt.toml builds")
            .try_deserialize()
            .expect("the embedded Revolt.toml deserializes");

        assert!(settings.features.afk_auto_move);
    }

    /// And the documented override turns it off (double underscores). The
    /// environment source is configured exactly as `CONFIG_BUILDER` does,
    /// with the variable supplied in-process rather than set on the test
    /// process.
    #[test]
    fn the_environment_override_turns_the_sweep_off() {
        let settings: Settings = Config::builder()
            .add_source(embedded())
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(
                        [(
                            "REVOLT__FEATURES__AFK_AUTO_MOVE".to_string(),
                            "false".to_string(),
                        )]
                        .into(),
                    )),
            )
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes");

        assert!(!settings.features.afk_auto_move);
    }
}

// The iOS call switch (D14). Built from in-process sources only, the way
// CONFIG_BUILDER layers them, so no local override file or environment
// variable can skew the result.
#[cfg(test)]
mod ios_call_e2ee_tests {
    use config::{Config, ConfigBuilder, Environment, File, FileFormat};

    use super::Settings;

    fn embedded() -> File<config::FileSourceString, FileFormat> {
        File::from_str(include_str!("../Revolt.toml"), FileFormat::Toml)
    }

    fn settings(builder: ConfigBuilder<config::builder::DefaultState>) -> Settings {
        builder
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes")
    }

    fn with_env(name: &str, value: &str) -> Settings {
        settings(
            Config::builder().add_source(embedded()).add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some([(name.to_string(), value.to_string())].into())),
            ),
        )
    }

    #[test]
    fn the_embedded_default_is_on() {
        assert!(
            settings(Config::builder().add_source(embedded()))
                .features
                .ios_call_e2ee
        );
    }

    /// A config that never mentions the key reads ON (the serde default),
    /// so losing the line can never turn encryption off
    #[test]
    fn a_missing_key_reads_on() {
        let stripped = include_str!("../Revolt.toml")
            .lines()
            .filter(|line| !line.trim_start().starts_with("ios_call_e2ee"))
            .collect::<Vec<_>>()
            .join("\n");
        let config = Config::builder()
            .add_source(File::from_str(&stripped, FileFormat::Toml))
            .build()
            .expect("the stripped config builds");

        // The key must really be gone, or this test proves nothing
        assert!(config.get_bool("features.ios_call_e2ee").is_err());

        let settings: Settings = config
            .try_deserialize()
            .expect("a config without ios_call_e2ee deserializes");
        assert!(settings.features.ios_call_e2ee);
    }

    #[test]
    fn the_overrides_file_turns_it_off() {
        let settings = settings(Config::builder().add_source(embedded()).add_source(
            File::from_str("[features]\nios_call_e2ee = false\n", FileFormat::Toml),
        ));
        assert!(!settings.features.ios_call_e2ee);
    }

    #[test]
    fn the_environment_override_turns_it_off() {
        assert!(
            !with_env("REVOLT__FEATURES__IOS_CALL_E2EE", "false")
                .features
                .ios_call_e2ee
        );
    }

    /// The single-underscore form is dropped without a warning, so it
    /// leaves the switch ON
    #[test]
    fn a_single_underscore_prefix_is_ignored() {
        assert!(
            with_env("REVOLT_FEATURES__IOS_CALL_E2EE", "false")
                .features
                .ios_call_e2ee
        );
    }
}

// The timed-DM kill switch, built from in-process sources only like the
// tests above.
#[cfg(test)]
mod ephemeral_dm_tests {
    use config::{Config, ConfigBuilder, Environment, File, FileFormat};

    use super::Settings;

    fn embedded() -> File<config::FileSourceString, FileFormat> {
        File::from_str(include_str!("../Revolt.toml"), FileFormat::Toml)
    }

    fn settings(builder: ConfigBuilder<config::builder::DefaultState>) -> Settings {
        builder
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes")
    }

    fn with_env(name: &str, value: &str) -> Settings {
        settings(
            Config::builder().add_source(embedded()).add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some([(name.to_string(), value.to_string())].into())),
            ),
        )
    }

    /// Ships off, in the embedded file and when the key is missing
    #[test]
    fn it_ships_off() {
        assert!(!settings(Config::builder().add_source(embedded())).features.ephemeral_dm);

        let stripped = include_str!("../Revolt.toml")
            .lines()
            .filter(|line| !line.trim_start().starts_with("ephemeral_dm"))
            .collect::<Vec<_>>()
            .join("
");
        let config = Config::builder()
            .add_source(File::from_str(&stripped, FileFormat::Toml))
            .build()
            .expect("the stripped config builds");
        assert!(config.get_bool("features.ephemeral_dm").is_err());
        let settings: Settings = config.try_deserialize().expect("deserializes");
        assert!(!settings.features.ephemeral_dm);
    }

    #[test]
    fn the_overrides_file_and_the_environment_turn_it_on() {
        let settings = settings(Config::builder().add_source(embedded()).add_source(
            File::from_str("[features]
ephemeral_dm = true
", FileFormat::Toml),
        ));
        assert!(settings.features.ephemeral_dm);
        assert!(with_env("REVOLT__FEATURES__EPHEMERAL_DM", "true").features.ephemeral_dm);
        assert!(
            !with_env("REVOLT_FEATURES__EPHEMERAL_DM", "true").features.ephemeral_dm,
            "the single-underscore form is ignored"
        );
    }
}

// The two call switches (ring signals, per-session push preferences) and the
// ring length. Built from in-process sources only, the way CONFIG_BUILDER
// layers them, so no local override file or environment variable can skew
// the result.
#[cfg(test)]
mod call_ring_switch_tests {
    use config::{Config, ConfigBuilder, Environment, File, FileFormat};

    use super::{effective_call_ring_secs, Settings};

    fn embedded() -> File<config::FileSourceString, FileFormat> {
        File::from_str(include_str!("../Revolt.toml"), FileFormat::Toml)
    }

    fn settings(builder: ConfigBuilder<config::builder::DefaultState>) -> Settings {
        builder
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes")
    }

    fn with_env(name: &str, value: &str) -> Settings {
        settings(
            Config::builder().add_source(embedded()).add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some([(name.to_string(), value.to_string())].into())),
            ),
        )
    }

    /// The embedded Revolt.toml with the line that sets `key` under
    /// `[features]` removed: the table is still there, the key is not
    fn without_feature_key(key: &str) -> Settings {
        let stripped = include_str!("../Revolt.toml")
            .lines()
            .filter(|line| !line.trim_start().starts_with(key))
            .collect::<Vec<_>>()
            .join("\n");
        let config = Config::builder()
            .add_source(File::from_str(&stripped, FileFormat::Toml))
            .build()
            .expect("the stripped config builds");

        // The key must really be gone, or the caller proves nothing
        assert!(config.get_bool(&format!("features.{key}")).is_err());
        // And the table it sat in must still be there
        assert!(config.get_bool("features.webhooks_enabled").is_ok());

        config
            .try_deserialize()
            .expect("a config without the key deserializes")
    }

    #[test]
    fn call_signals_is_on_in_the_embedded_default() {
        assert!(
            settings(Config::builder().add_source(embedded()))
                .features
                .call_signals
        );
    }

    /// A config that never mentions the key reads ON (the serde default), so
    /// losing the line can never quietly take the stop-ringing signals away
    #[test]
    fn a_missing_call_signals_key_reads_on() {
        assert!(without_feature_key("call_signals").features.call_signals);
    }

    #[test]
    fn the_overrides_file_turns_call_signals_off() {
        let settings = settings(Config::builder().add_source(embedded()).add_source(
            File::from_str("[features]\ncall_signals = false\n", FileFormat::Toml),
        ));
        assert!(!settings.features.call_signals);
    }

    #[test]
    fn the_environment_override_turns_call_signals_off() {
        assert!(
            !with_env("REVOLT__FEATURES__CALL_SIGNALS", "false")
                .features
                .call_signals
        );
    }

    /// The single-underscore form is dropped without a warning, so it
    /// leaves the switch ON
    #[test]
    fn a_single_underscore_prefix_leaves_call_signals_on() {
        assert!(
            with_env("REVOLT_FEATURES__CALL_SIGNALS", "false")
                .features
                .call_signals
        );
    }

    #[test]
    fn push_session_scope_is_on_in_the_embedded_default() {
        assert!(
            settings(Config::builder().add_source(embedded()))
                .features
                .push_session_scope
        );
    }

    /// A config that never mentions the key reads ON (the serde default), so
    /// losing the line can never quietly drop what a session asked for
    #[test]
    fn a_missing_push_session_scope_key_reads_on() {
        assert!(
            without_feature_key("push_session_scope")
                .features
                .push_session_scope
        );
    }

    #[test]
    fn push_follows_notify_settings_ships_off() {
        assert!(
            !settings(Config::builder().add_source(embedded()))
                .features
                .push_follows_notify_settings
        );
        assert!(
            !without_feature_key("push_follows_notify_settings")
                .features
                .push_follows_notify_settings
        );
    }

    #[test]
    fn the_overrides_file_and_environment_turn_push_follows_notify_settings_on() {
        let settings = settings(Config::builder().add_source(embedded()).add_source(
            File::from_str(
                "[features]\npush_follows_notify_settings = true\n",
                FileFormat::Toml,
            ),
        ));
        assert!(settings.features.push_follows_notify_settings);
        assert!(
            with_env("REVOLT__FEATURES__PUSH_FOLLOWS_NOTIFY_SETTINGS", "true")
                .features
                .push_follows_notify_settings
        );
    }

    #[test]
    fn the_overrides_file_turns_push_session_scope_off() {
        let settings = settings(Config::builder().add_source(embedded()).add_source(
            File::from_str("[features]\npush_session_scope = false\n", FileFormat::Toml),
        ));
        assert!(!settings.features.push_session_scope);
    }

    #[test]
    fn the_environment_override_turns_push_session_scope_off() {
        assert!(
            !with_env("REVOLT__FEATURES__PUSH_SESSION_SCOPE", "false")
                .features
                .push_session_scope
        );
    }

    /// The single-underscore form is dropped without a warning, so it
    /// leaves the switch ON
    #[test]
    fn a_single_underscore_prefix_leaves_push_session_scope_on() {
        assert!(
            with_env("REVOLT_FEATURES__PUSH_SESSION_SCOPE", "false")
                .features
                .push_session_scope
        );
    }

    /// Every client rings for this long, and the push that rings a phone
    /// expires after it
    #[test]
    fn the_embedded_ring_lasts_45_seconds() {
        assert_eq!(
            settings(Config::builder().add_source(embedded()))
                .api
                .livekit
                .call_ring_duration,
            45
        );
    }

    /// The one rule every service applies to the configured ring length. A
    /// zero would end every ring the moment it starts, so it reads as the
    /// default; a value outside the range is brought to its nearest end.
    #[test]
    fn the_effective_ring_length_defaults_a_zero_and_clamps_the_rest() {
        // (configured, effective)
        let table = [
            (0, 45),
            (1, 5),
            (5, 5),
            (45, 45),
            (120, 120),
            (121, 120),
            (usize::MAX, 120),
        ];
        for (configured, effective) in table {
            assert_eq!(
                effective_call_ring_secs(configured),
                effective,
                "configured {configured}"
            );
        }
    }

    /// The length the embedded default asks for is one the rule leaves alone
    #[test]
    fn the_embedded_ring_length_is_already_effective() {
        let configured = settings(Config::builder().add_source(embedded()))
            .api
            .livekit
            .call_ring_duration;
        assert_eq!(effective_call_ring_secs(configured), configured);
    }
}

#[cfg(test)]
mod e2ee_claim_lock_switch_tests {
    use config::{Config, Environment, File, FileFormat};

    use super::Settings;

    const EMBEDDED: &str = include_str!("../Revolt.toml");
    const TABLE: &str = "[features.e2ee]\n";

    fn build(toml: &str, env: Option<(&str, &str)>) -> Settings {
        let mut builder = Config::builder().add_source(File::from_str(toml, FileFormat::Toml));
        if let Some((key, value)) = env {
            builder = builder.add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some([(key.to_string(), value.to_string())].into())),
            );
        }
        builder
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes")
    }

    /// The embedded Revolt.toml with its `[features.e2ee]` table cut out
    /// (up to the next table header)
    fn embedded_without_the_table() -> String {
        let start = EMBEDDED.find(TABLE).expect("the embedded table");
        let end = EMBEDDED[start + TABLE.len()..]
            .find("\n[")
            .map_or(EMBEDDED.len(), |at| start + TABLE.len() + at + 1);
        let cut = format!("{}{}", &EMBEDDED[..start], &EMBEDDED[end..]);
        assert!(!cut.contains("claim_lock"), "the cut left the key behind");
        cut
    }

    #[test]
    fn the_embedded_config_keeps_the_lock_on() {
        assert!(build(EMBEDDED, None).features.e2ee.claim_lock);
    }

    /// A prod override file (or any config) without the key keeps the lock:
    /// the serde default is true, not bool's false
    #[test]
    fn a_config_without_the_key_keeps_the_lock_on() {
        let without_table = embedded_without_the_table();
        assert!(build(&without_table, None).features.e2ee.claim_lock);

        let empty_table = format!("{without_table}\n{TABLE}");
        assert!(build(&empty_table, None).features.e2ee.claim_lock);
    }

    /// The documented emergency switch (double underscores)
    #[test]
    fn the_environment_override_turns_the_lock_off() {
        let settings = build(
            EMBEDDED,
            Some(("REVOLT__FEATURES__E2EE__CLAIM_LOCK", "false")),
        );
        assert!(!settings.features.e2ee.claim_lock);
        assert!(settings.features.e2ee_enabled, "the E2EE flag itself is untouched");

        let settings = build(
            &embedded_without_the_table(),
            Some(("REVOLT__FEATURES__E2EE__CLAIM_LOCK", "false")),
        );
        assert!(!settings.features.e2ee.claim_lock);
    }
}

#[cfg(test)]
mod e2ee_only_switch_tests {
    use config::{Config, Environment, File, FileFormat};

    use super::{E2EEFeatures, Settings};

    const EMBEDDED: &str = include_str!("../Revolt.toml");
    const TABLE: &str = "[features.e2ee]\n";

    fn build(toml: &str, env: Option<(&str, &str)>) -> Settings {
        let mut builder = Config::builder().add_source(File::from_str(toml, FileFormat::Toml));
        if let Some((key, value)) = env {
            builder = builder.add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some([(key.to_string(), value.to_string())].into())),
            );
        }
        builder
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes")
    }

    /// The embedded Revolt.toml with its `[features.e2ee]` table cut out
    /// (up to the next table header)
    fn embedded_without_the_table() -> String {
        let start = EMBEDDED.find(TABLE).expect("the embedded table");
        let end = EMBEDDED[start + TABLE.len()..]
            .find("\n[")
            .map_or(EMBEDDED.len(), |at| start + TABLE.len() + at + 1);
        let cut = format!("{}{}", &EMBEDDED[..start], &EMBEDDED[end..]);
        assert!(!cut.contains("only_available"), "the cut left a key behind");
        assert!(!cut.contains("only_enforced"), "the cut left a key behind");
        cut
    }

    /// The embedded Revolt.toml without the line that sets `key`
    fn embedded_without_the_key(key: &str) -> String {
        let kept = EMBEDDED
            .lines()
            .filter(|line| !line.trim_start().starts_with(key))
            .collect::<Vec<_>>();
        assert_eq!(
            kept.len() + 1,
            EMBEDDED.lines().count(),
            "the embedded config sets {key} once"
        );
        kept.join("\n")
    }

    #[test]
    fn the_code_default_is_unavailable_and_enforced() {
        let features = E2EEFeatures::default();
        assert!(!features.only_available);
        assert!(features.only_enforced);
    }

    #[test]
    fn the_embedded_config_is_unavailable_and_enforced() {
        let settings = build(EMBEDDED, None);
        assert!(!settings.features.e2ee.only_available);
        assert!(settings.features.e2ee.only_enforced);
    }

    /// A prod override file (or any config) without the table, or with an
    /// empty one, reads the serde defaults: unavailable, and enforced (true,
    /// not bool's false)
    #[test]
    fn a_config_without_the_table_is_unavailable_and_enforced() {
        let without_table = embedded_without_the_table();
        let settings = build(&without_table, None);
        assert!(!settings.features.e2ee.only_available);
        assert!(settings.features.e2ee.only_enforced);

        let empty_table = format!("{without_table}\n{TABLE}");
        let settings = build(&empty_table, None);
        assert!(!settings.features.e2ee.only_available);
        assert!(settings.features.e2ee.only_enforced);
    }

    #[test]
    fn a_config_without_only_available_keeps_it_off() {
        let settings = build(&embedded_without_the_key("only_available"), None);
        assert!(!settings.features.e2ee.only_available);
        assert!(settings.features.e2ee.only_enforced);
        assert!(settings.features.e2ee.claim_lock, "the lock is untouched");
    }

    #[test]
    fn a_config_without_only_enforced_keeps_enforcing() {
        let settings = build(&embedded_without_the_key("only_enforced"), None);
        assert!(settings.features.e2ee.only_enforced);
        assert!(!settings.features.e2ee.only_available);
        assert!(settings.features.e2ee.claim_lock, "the lock is untouched");
    }

    #[test]
    fn explicit_values_in_the_table_are_read() {
        let toml = format!(
            "{}\n{TABLE}only_available = true\nonly_enforced = false\n",
            embedded_without_the_table()
        );
        let settings = build(&toml, None);
        assert!(settings.features.e2ee.only_available);
        assert!(!settings.features.e2ee.only_enforced);
        assert!(settings.features.e2ee.claim_lock, "the lock keeps its default");

        // Each key on its own leaves the other at its default
        let toml = format!(
            "{}\n{TABLE}only_available = true\n",
            embedded_without_the_table()
        );
        let settings = build(&toml, None);
        assert!(settings.features.e2ee.only_available);
        assert!(settings.features.e2ee.only_enforced);

        let toml = format!(
            "{}\n{TABLE}only_enforced = false\n",
            embedded_without_the_table()
        );
        let settings = build(&toml, None);
        assert!(!settings.features.e2ee.only_available);
        assert!(!settings.features.e2ee.only_enforced);
    }

    /// The documented switches (double underscores)
    #[test]
    fn the_environment_overrides_are_read() {
        let settings = build(
            EMBEDDED,
            Some(("REVOLT__FEATURES__E2EE__ONLY_AVAILABLE", "true")),
        );
        assert!(settings.features.e2ee.only_available);
        assert!(settings.features.e2ee.only_enforced);

        let settings = build(
            EMBEDDED,
            Some(("REVOLT__FEATURES__E2EE__ONLY_ENFORCED", "false")),
        );
        assert!(!settings.features.e2ee.only_enforced);
        assert!(!settings.features.e2ee.only_available);
        assert!(settings.features.e2ee_enabled, "the E2EE flag itself is untouched");

        let settings = build(
            &embedded_without_the_table(),
            Some(("REVOLT__FEATURES__E2EE__ONLY_ENFORCED", "false")),
        );
        assert!(!settings.features.e2ee.only_enforced);
    }
}

#[cfg(test)]
mod e2ee_dm_mark_switch_tests {
    use config::{Config, Environment, File, FileFormat};

    use super::{E2EEFeatures, Settings};

    const EMBEDDED: &str = include_str!("../Revolt.toml");
    const TABLE: &str = "[features.e2ee]\n";

    fn build(toml: &str, env: Option<(&str, &str)>) -> Settings {
        let mut builder = Config::builder().add_source(File::from_str(toml, FileFormat::Toml));
        if let Some((key, value)) = env {
            builder = builder.add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some([(key.to_string(), value.to_string())].into())),
            );
        }
        builder
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes")
    }

    /// The embedded Revolt.toml with its `[features.e2ee]` table cut out
    /// (up to the next table header)
    fn embedded_without_the_table() -> String {
        let start = EMBEDDED.find(TABLE).expect("the embedded table");
        let end = EMBEDDED[start + TABLE.len()..]
            .find("\n[")
            .map_or(EMBEDDED.len(), |at| start + TABLE.len() + at + 1);
        let cut = format!("{}{}", &EMBEDDED[..start], &EMBEDDED[end..]);
        assert!(!cut.contains("dm_mark"), "the cut left the key behind");
        cut
    }

    /// The embedded Revolt.toml without the line that sets `key`
    fn embedded_without_the_key(key: &str) -> String {
        let kept = EMBEDDED
            .lines()
            .filter(|line| !line.trim_start().starts_with(key))
            .collect::<Vec<_>>();
        assert_eq!(
            kept.len() + 1,
            EMBEDDED.lines().count(),
            "the embedded config sets {key} once"
        );
        kept.join("\n")
    }

    /// The other E2EE switches keep their own defaults
    fn assert_other_defaults(features: &E2EEFeatures) {
        assert!(features.claim_lock, "the lock keeps its default");
        assert!(!features.only_available, "only_available keeps its default");
        assert!(features.only_enforced, "only_enforced keeps its default");
    }

    #[test]
    fn the_code_default_is_off() {
        let features = E2EEFeatures::default();
        assert!(!features.dm_mark);
        assert_other_defaults(&features);
    }

    #[test]
    fn the_embedded_config_is_off() {
        let settings = build(EMBEDDED, None);
        assert!(!settings.features.e2ee.dm_mark);
        assert_other_defaults(&settings.features.e2ee);
    }

    /// A prod override file (or any config) without the table, or with an
    /// empty one, keeps the mark off
    #[test]
    fn a_config_without_the_table_is_off() {
        let without_table = embedded_without_the_table();
        let settings = build(&without_table, None);
        assert!(!settings.features.e2ee.dm_mark);
        assert_other_defaults(&settings.features.e2ee);

        let empty_table = format!("{without_table}\n{TABLE}");
        let settings = build(&empty_table, None);
        assert!(!settings.features.e2ee.dm_mark);
        assert_other_defaults(&settings.features.e2ee);
    }

    #[test]
    fn a_config_without_the_key_is_off() {
        let settings = build(&embedded_without_the_key("dm_mark"), None);
        assert!(!settings.features.e2ee.dm_mark);
        assert_other_defaults(&settings.features.e2ee);
    }

    #[test]
    fn an_explicit_true_is_read() {
        let toml = format!("{}\n{TABLE}dm_mark = true\n", embedded_without_the_table());
        let settings = build(&toml, None);
        assert!(settings.features.e2ee.dm_mark);
        assert_other_defaults(&settings.features.e2ee);
    }

    /// The documented switch (double underscores)
    #[test]
    fn the_environment_override_is_read() {
        let settings = build(EMBEDDED, Some(("REVOLT__FEATURES__E2EE__DM_MARK", "true")));
        assert!(settings.features.e2ee.dm_mark);
        assert_other_defaults(&settings.features.e2ee);
        assert!(settings.features.e2ee_enabled, "E2EE itself is untouched");

        let settings = build(
            &embedded_without_the_table(),
            Some(("REVOLT__FEATURES__E2EE__DM_MARK", "true")),
        );
        assert!(settings.features.e2ee.dm_mark);
    }
}

#[cfg(test)]
mod e2ee_device_ledger_switch_tests {
    use config::{Config, Environment, File, FileFormat};

    use super::{E2EEFeatures, Settings};

    const EMBEDDED: &str = include_str!("../Revolt.toml");
    const TABLE: &str = "[features.e2ee]\n";

    fn build(toml: &str, env: Option<(&str, &str)>) -> Settings {
        let mut builder = Config::builder().add_source(File::from_str(toml, FileFormat::Toml));
        if let Some((key, value)) = env {
            builder = builder.add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some([(key.to_string(), value.to_string())].into())),
            );
        }
        builder
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes")
    }

    /// The embedded Revolt.toml with its `[features.e2ee]` table cut out
    /// (up to the next table header)
    fn embedded_without_the_table() -> String {
        let start = EMBEDDED.find(TABLE).expect("the embedded table");
        let end = EMBEDDED[start + TABLE.len()..]
            .find("\n[")
            .map_or(EMBEDDED.len(), |at| start + TABLE.len() + at + 1);
        let cut = format!("{}{}", &EMBEDDED[..start], &EMBEDDED[end..]);
        assert!(!cut.contains("device_ledger"), "the cut left the key behind");
        cut
    }

    /// The embedded Revolt.toml without the line that sets `key`
    fn embedded_without_the_key(key: &str) -> String {
        let kept = EMBEDDED
            .lines()
            .filter(|line| !line.trim_start().starts_with(key))
            .collect::<Vec<_>>();
        assert_eq!(
            kept.len() + 1,
            EMBEDDED.lines().count(),
            "the embedded config sets {key} once"
        );
        kept.join("\n")
    }

    /// The other E2EE switches keep their own defaults
    fn assert_other_defaults(features: &E2EEFeatures) {
        assert!(features.claim_lock, "the lock keeps its default");
        assert!(!features.only_available, "only_available keeps its default");
        assert!(features.only_enforced, "only_enforced keeps its default");
        assert!(!features.dm_mark, "dm_mark keeps its default");
    }

    #[test]
    fn the_code_default_is_off() {
        let features = E2EEFeatures::default();
        assert!(!features.device_ledger);
        assert_other_defaults(&features);
    }

    #[test]
    fn the_embedded_config_is_off() {
        let settings = build(EMBEDDED, None);
        assert!(!settings.features.e2ee.device_ledger);
        assert_other_defaults(&settings.features.e2ee);
    }

    /// A prod override file (or any config) without the table, or with an
    /// empty one, keeps the ledger off
    #[test]
    fn a_config_without_the_table_is_off() {
        let without_table = embedded_without_the_table();
        let settings = build(&without_table, None);
        assert!(!settings.features.e2ee.device_ledger);
        assert_other_defaults(&settings.features.e2ee);

        let empty_table = format!("{without_table}\n{TABLE}");
        let settings = build(&empty_table, None);
        assert!(!settings.features.e2ee.device_ledger);
        assert_other_defaults(&settings.features.e2ee);
    }

    #[test]
    fn a_config_without_the_key_is_off() {
        let settings = build(&embedded_without_the_key("device_ledger"), None);
        assert!(!settings.features.e2ee.device_ledger);
        assert_other_defaults(&settings.features.e2ee);
    }

    #[test]
    fn an_explicit_true_is_read() {
        let toml = format!("{}\n{TABLE}device_ledger = true\n", embedded_without_the_table());
        let settings = build(&toml, None);
        assert!(settings.features.e2ee.device_ledger);
        assert_other_defaults(&settings.features.e2ee);
    }

    /// The documented switch (double underscores)
    #[test]
    fn the_environment_override_is_read() {
        let settings = build(EMBEDDED, Some(("REVOLT__FEATURES__E2EE__DEVICE_LEDGER", "true")));
        assert!(settings.features.e2ee.device_ledger);
        assert_other_defaults(&settings.features.e2ee);
        assert!(settings.features.e2ee_enabled, "E2EE itself is untouched");

        let settings = build(
            &embedded_without_the_table(),
            Some(("REVOLT__FEATURES__E2EE__DEVICE_LEDGER", "true")),
        );
        assert!(settings.features.e2ee.device_ledger);
    }

    /// The test config, layered over the embedded one, turns the ledger on
    /// and leaves the rest of the table alone
    #[test]
    fn the_test_config_turns_it_on() {
        let settings: Settings = Config::builder()
            .add_source(File::from_str(EMBEDDED, FileFormat::Toml))
            .add_source(File::from_str(
                include_str!("../Revolt.test.toml"),
                FileFormat::Toml,
            ))
            .build()
            .expect("the embedded test config builds")
            .try_deserialize()
            .expect("the embedded test config deserializes");
        assert!(settings.features.e2ee.device_ledger);
        assert_other_defaults(&settings.features.e2ee);
        assert!(settings.features.e2ee_enabled);
    }
}

#[cfg(test)]
mod passkey_features_tests {
    use config::{Config, Environment, File, FileFormat};

    use super::{PasskeyFeatures, Settings};

    const EMBEDDED: &str = include_str!("../Revolt.toml");
    const TABLE: &str = "[features.passkeys]\n";

    fn build(toml: &str, env: &[(&str, &str)]) -> Settings {
        let mut builder = Config::builder().add_source(File::from_str(toml, FileFormat::Toml));
        if !env.is_empty() {
            builder = builder.add_source(
                Environment::with_prefix("REVOLT").separator("__").source(Some(
                    env.iter()
                        .map(|(key, value)| (key.to_string(), value.to_string()))
                        .collect(),
                )),
            );
        }
        builder
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes")
    }

    /// The embedded Revolt.toml with its `[features.passkeys]` table cut out
    /// (up to the next table header)
    fn embedded_without_the_table() -> String {
        let start = EMBEDDED.find(TABLE).expect("the embedded table");
        let end = EMBEDDED[start + TABLE.len()..]
            .find("\n[")
            .map_or(EMBEDDED.len(), |at| start + TABLE.len() + at + 1);
        let cut = format!("{}{}", &EMBEDDED[..start], &EMBEDDED[end..]);
        assert!(!cut.contains("rp_id"), "the cut left a key behind");
        assert!(!cut.contains("backup_unlock"), "the cut left a key behind");
        cut
    }

    /// Everything off, the sloga relying party, and no sign-up without an
    /// email
    fn assert_defaults(passkeys: &PasskeyFeatures) {
        assert!(!passkeys.available);
        assert!(!passkeys.signup);
        assert!(!passkeys.signup_without_email);
        assert!(!passkeys.backup_unlock);
        assert_eq!(passkeys.rp_id, "app.sloga.gg");
        assert_eq!(passkeys.origins, ["https://app.sloga.gg"]);
        assert_eq!(passkeys.signup_without_email_per_hour, 0);
        assert_eq!(passkeys.signup_without_email_per_day, 0);
        assert_eq!(passkeys.noemail_guard_days, 7);
        assert_eq!(passkeys.noemail_guard_days(), 7);
    }

    #[test]
    fn the_code_default_is_all_off() {
        assert_defaults(&PasskeyFeatures::default());
    }

    /// The embedded table must not drift from the code default
    #[test]
    fn the_embedded_config_is_all_off() {
        assert_defaults(&build(EMBEDDED, &[]).features.passkeys);
    }

    /// A prod override file (or any config) without the table, or with an
    /// empty one, reads the serde defaults
    #[test]
    fn a_config_without_the_table_takes_the_defaults() {
        let without_table = embedded_without_the_table();
        assert_defaults(&build(&without_table, &[]).features.passkeys);

        let empty_table = format!("{without_table}\n{TABLE}");
        assert_defaults(&build(&empty_table, &[]).features.passkeys);
    }

    #[test]
    fn explicit_values_in_the_table_are_read() {
        let toml = format!(
            "{}\n{TABLE}{}",
            embedded_without_the_table(),
            concat!(
                "available = true\n",
                "signup = true\n",
                "signup_without_email = true\n",
                "backup_unlock = true\n",
                "rp_id = \"sloga.gg\"\n",
                "origins = [\"https://sloga.gg\", \"android:apk-key-hash:AbC_dEf-123\"]\n",
                "signup_without_email_per_hour = 25\n",
                "signup_without_email_per_day = 200\n",
            )
        );
        let passkeys = build(&toml, &[]).features.passkeys;
        assert!(passkeys.available);
        assert!(passkeys.signup);
        assert!(passkeys.signup_without_email);
        assert!(passkeys.backup_unlock);
        assert_eq!(passkeys.rp_id, "sloga.gg");
        assert_eq!(
            passkeys.origins,
            ["https://sloga.gg", "android:apk-key-hash:AbC_dEf-123"]
        );
        assert_eq!(passkeys.signup_without_email_per_hour, 25);
        assert_eq!(passkeys.signup_without_email_per_day, 200);
    }

    /// Each key on its own is read and leaves the others at their defaults
    #[test]
    fn one_key_leaves_the_others_at_their_defaults() {
        let only = |line: &str| {
            let toml = format!("{}\n{TABLE}{line}\n", embedded_without_the_table());
            build(&toml, &[]).features.passkeys
        };
        let on = |passkeys: &PasskeyFeatures| {
            [
                passkeys.available,
                passkeys.signup,
                passkeys.signup_without_email,
                passkeys.backup_unlock,
            ]
        };

        for (line, expected) in [
            ("available = true", [true, false, false, false]),
            ("signup = true", [false, true, false, false]),
            ("signup_without_email = true", [false, false, true, false]),
            ("backup_unlock = true", [false, false, false, true]),
        ] {
            let passkeys = only(line);
            assert_eq!(on(&passkeys), expected, "{line}");
            assert_eq!(passkeys.rp_id, "app.sloga.gg", "{line}");
            assert_eq!(passkeys.origins, ["https://app.sloga.gg"], "{line}");
            assert_eq!(passkeys.signup_without_email_per_hour, 0, "{line}");
            assert_eq!(passkeys.signup_without_email_per_day, 0, "{line}");
        }

        let passkeys = only("rp_id = \"sloga.gg\"");
        assert_eq!(passkeys.rp_id, "sloga.gg");
        assert_eq!(on(&passkeys), [false; 4]);
        assert_eq!(passkeys.origins, ["https://app.sloga.gg"]);

        // The list is replaced, not appended to
        let passkeys = only("origins = [\"https://sloga.gg\"]");
        assert_eq!(passkeys.origins, ["https://sloga.gg"]);
        assert_eq!(passkeys.rp_id, "app.sloga.gg");
        assert_eq!(on(&passkeys), [false; 4]);

        // The cap alone turns nothing on
        let passkeys = only("signup_without_email_per_hour = 3");
        assert_eq!(passkeys.signup_without_email_per_hour, 3);
        assert_eq!(passkeys.signup_without_email_per_day, 0);
        assert_eq!(on(&passkeys), [false; 4]);

        // The daily cap is its own key: it neither sets the hourly one nor
        // turns anything on
        let passkeys = only("signup_without_email_per_day = 40");
        assert_eq!(passkeys.signup_without_email_per_day, 40);
        assert_eq!(passkeys.signup_without_email_per_hour, 0);
        assert_eq!(on(&passkeys), [false; 4]);
    }

    /// The documented environment form (double underscores); origins come
    /// as one comma-separated string
    #[test]
    fn the_environment_overrides_are_read() {
        let passkeys = build(
            EMBEDDED,
            &[
                ("REVOLT__FEATURES__PASSKEYS__AVAILABLE", "true"),
                ("REVOLT__FEATURES__PASSKEYS__SIGNUP", "true"),
                ("REVOLT__FEATURES__PASSKEYS__SIGNUP_WITHOUT_EMAIL", "true"),
                ("REVOLT__FEATURES__PASSKEYS__BACKUP_UNLOCK", "true"),
                ("REVOLT__FEATURES__PASSKEYS__RP_ID", "sloga.gg"),
                (
                    "REVOLT__FEATURES__PASSKEYS__ORIGINS",
                    "https://sloga.gg, android:apk-key-hash:AbC_dEf-123,",
                ),
                ("REVOLT__FEATURES__PASSKEYS__SIGNUP_WITHOUT_EMAIL_PER_HOUR", "25"),
                ("REVOLT__FEATURES__PASSKEYS__SIGNUP_WITHOUT_EMAIL_PER_DAY", "200"),
            ],
        )
        .features
        .passkeys;
        assert!(passkeys.available);
        assert!(passkeys.signup);
        assert!(passkeys.signup_without_email);
        assert!(passkeys.backup_unlock);
        assert_eq!(passkeys.rp_id, "sloga.gg");
        assert_eq!(
            passkeys.origins,
            ["https://sloga.gg", "android:apk-key-hash:AbC_dEf-123"]
        );
        assert_eq!(passkeys.signup_without_email_per_hour, 25);
        assert_eq!(passkeys.signup_without_email_per_day, 200);

        // One variable on a config without the table
        let passkeys = build(
            &embedded_without_the_table(),
            &[("REVOLT__FEATURES__PASSKEYS__AVAILABLE", "true")],
        )
        .features
        .passkeys;
        assert!(passkeys.available);
        assert!(!passkeys.signup);
        assert_eq!(passkeys.origins, ["https://app.sloga.gg"]);
    }

    /// An empty origins list accepts nothing; it does not fall back to the
    /// default origin
    #[test]
    fn an_empty_origins_list_stays_empty() {
        let toml = format!("{}\n{TABLE}origins = []\n", embedded_without_the_table());
        assert!(build(&toml, &[]).features.passkeys.origins.is_empty());

        let passkeys = build(EMBEDDED, &[("REVOLT__FEATURES__PASSKEYS__ORIGINS", "")])
            .features
            .passkeys;
        assert!(passkeys.origins.is_empty());
    }

    /// The key alone is read, turns nothing on, and 0 (rules off) is kept
    /// as 0
    #[test]
    fn noemail_guard_days_is_read_from_the_table() {
        for (line, expected) in [
            ("noemail_guard_days = 14", 14),
            ("noemail_guard_days = 0", 0),
        ] {
            let toml = format!("{}\n{TABLE}{line}\n", embedded_without_the_table());
            let passkeys = build(&toml, &[]).features.passkeys;
            assert_eq!(passkeys.noemail_guard_days, expected, "{line}");
            assert_eq!(passkeys.noemail_guard_days(), expected, "{line}");
            assert!(!passkeys.available, "{line}");
            assert!(!passkeys.signup_without_email, "{line}");
            assert_eq!(passkeys.signup_without_email_per_hour, 0, "{line}");
        }
    }

    /// The getter caps the days at 365 and passes the rest through
    #[test]
    fn noemail_guard_days_is_capped_at_a_year() {
        for (configured, expected) in [
            (0, 0),
            (1, 1),
            (7, 7),
            (365, 365),
            (366, 365),
            (1000, 365),
            (u32::MAX, 365),
        ] {
            let passkeys = PasskeyFeatures {
                noemail_guard_days: configured,
                ..Default::default()
            };
            assert_eq!(
                passkeys.noemail_guard_days(),
                expected,
                "noemail_guard_days={configured}"
            );
        }
    }

    /// The documented environment form (double underscores), on the
    /// embedded config and on one without the table
    #[test]
    fn the_noemail_guard_days_environment_override_is_read() {
        let passkeys = build(
            EMBEDDED,
            &[("REVOLT__FEATURES__PASSKEYS__NOEMAIL_GUARD_DAYS", "1000")],
        )
        .features
        .passkeys;
        assert_eq!(passkeys.noemail_guard_days, 1000);
        assert_eq!(passkeys.noemail_guard_days(), 365);
        assert!(!passkeys.available);

        let passkeys = build(
            &embedded_without_the_table(),
            &[("REVOLT__FEATURES__PASSKEYS__NOEMAIL_GUARD_DAYS", "0")],
        )
        .features
        .passkeys;
        assert_eq!(passkeys.noemail_guard_days(), 0);
        assert_eq!(passkeys.rp_id, "app.sloga.gg");
    }
}

#[cfg(test)]
mod passkey_usable_tests {
    use super::{validate_passkey_origin, PasskeyFeatures};

    const RP_ID: &str = "app.sloga.gg";
    const WEB: &str = "https://app.sloga.gg";

    /// base64url of the 32 bytes 0x00..=0x1f
    const HASH: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    fn android() -> String {
        format!("android:apk-key-hash:{HASH}")
    }

    fn features(available: bool, rp_id: &str, origins: &[&str]) -> PasskeyFeatures {
        PasskeyFeatures {
            available,
            rp_id: rp_id.to_string(),
            origins: origins.iter().map(|origin| origin.to_string()).collect(),
            ..Default::default()
        }
    }

    /// Fails if: `usable` drops the switch, the RP ID check, the empty-list
    /// check, the per-origin check or the need for one https origin.
    #[test]
    fn usable_table() {
        let android = android();
        let android = android.as_str();

        let rows: [(&str, bool, &str, &[&str], bool); 14] = [
            ("good, web only", true, RP_ID, &[WEB], true),
            ("good, web and android", true, RP_ID, &[WEB, android], true),
            ("good, android listed first", true, RP_ID, &[android, WEB], true),
            ("good, a subdomain", true, RP_ID, &["https://sub.app.sloga.gg"], true),
            ("switched off", false, RP_ID, &[WEB, android], false),
            ("empty list", true, RP_ID, &[], false),
            ("android only: no https origin", true, RP_ID, &[android], false),
            ("a foreign origin", true, RP_ID, &[WEB, "https://evil.example"], false),
            ("plain http", true, RP_ID, &[WEB, "http://app.sloga.gg"], false),
            ("an explicit port", true, RP_ID, &[WEB, "https://app.sloga.gg:8443"], false),
            ("a bad android hash", true, RP_ID, &[WEB, "android:apk-key-hash:AAAA"], false),
            ("empty rp id", true, "", &[WEB], false),
            ("upper-case rp id", true, "APP.sloga.gg", &["https://APP.sloga.gg"], false),
            ("rp id with a port", true, "app.sloga.gg:443", &[WEB], false),
        ];

        for (what, available, rp_id, origins, expected) in rows {
            let features = features(available, rp_id, origins);
            assert_eq!(features.usable(), expected, "{what}");
        }

        // The shipped default is valid and off: the switch alone turns it on
        let mut shipped = PasskeyFeatures::default();
        assert!(!shipped.usable());
        assert_eq!(shipped.config_fault(), None);
        shipped.available = true;
        assert!(shipped.usable());

        // The fault is reported whatever the switch says
        assert!(features(false, RP_ID, &[]).config_fault().is_some());
        assert!(features(true, RP_ID, &[]).config_fault().is_some());
    }

    /// Fails if: `validate_passkey_origin` drops any one of its checks
    /// (scheme, host shape, host suffix with the dot, hash length, alphabet,
    /// the spare bits of the last hash character).
    #[test]
    fn origin_table() {
        let android = android();

        for origin in [WEB, "https://sub.app.sloga.gg", "https://a.b.app.sloga.gg", android.as_str()] {
            assert_eq!(validate_passkey_origin(RP_ID, origin), Ok(()), "{origin}");
        }

        // 43 characters whose last one sets a spare bit
        let spare_bit = format!("android:apk-key-hash:{}B", &HASH[..42]);
        let bad = [
            String::new(),
            "app.sloga.gg".to_string(),
            "https://".to_string(),
            "http://app.sloga.gg".to_string(),
            "https://app.sloga.gg:8443".to_string(),
            "https://app.sloga.gg:443".to_string(),
            "https://app.sloga.gg:".to_string(),
            "https://app.sloga.gg/".to_string(),
            "https://app.sloga.gg/path".to_string(),
            "https://app.sloga.gg?x=1".to_string(),
            "https://app.sloga.gg#frag".to_string(),
            "https://user@app.sloga.gg".to_string(),
            "https://user:pass@app.sloga.gg".to_string(),
            "https://APP.sloga.gg".to_string(),
            "HTTPS://app.sloga.gg".to_string(),
            "https://app.sloga.gg.".to_string(),
            "https://.app.sloga.gg".to_string(),
            "https://a..app.sloga.gg".to_string(),
            "https://-a.app.sloga.gg".to_string(),
            "https://xn--80ak6aa92e.app.sloga.gg".to_string(),
            "https://sloga.gg".to_string(),
            "https://evilapp.sloga.gg".to_string(),
            "https://app.sloga.gg.evil.example".to_string(),
            "https://evil.example".to_string(),
            "https://127.0.0.1".to_string(),
            " https://app.sloga.gg".to_string(),
            "https://app.sloga.gg ".to_string(),
            "wss://app.sloga.gg".to_string(),
            "capacitor://localhost".to_string(),
            "ios:bundle-id:gg.sloga.app".to_string(),
            "android:apk-key-hash:".to_string(),
            format!("android:apk-key-hash:{}", &HASH[..42]),
            format!("{android}A"),
            format!("{android}="),
            format!("android:apk-key-hash:{}+", &HASH[..42]),
            format!("android:apk-key-hash:{}/", &HASH[..42]),
            spare_bit,
            format!("android:apk-key-hash-sha256:{HASH}"),
            format!("Android:apk-key-hash:{HASH}"),
            format!(" {android}"),
        ];
        for origin in &bad {
            assert!(
                validate_passkey_origin(RP_ID, origin).is_err(),
                "accepted {origin:?}"
            );
        }

        // A relying party id that is not a domain name accepts no https origin
        for rp_id in ["", "127.0.0.1", "APP.sloga.gg", "app.sloga.gg:443", "a b"] {
            let origin = format!("https://{rp_id}");
            assert!(
                validate_passkey_origin(rp_id, &origin).is_err(),
                "rp id {rp_id:?}"
            );
        }

        // An android origin does not depend on the relying party id
        assert_eq!(validate_passkey_origin("", &android), Ok(()));
    }
}

#[cfg(test)]
mod mls_sibling_close_tests {
    use config::{Config, Environment, File, FileFormat};

    use super::Settings;

    fn embedded() -> File<config::FileSourceString, FileFormat> {
        File::from_str(include_str!("../Revolt.toml"), FileFormat::Toml)
    }

    /// The sole-stale-sibling close is ON unless an operator turns it off.
    /// `#[serde(default)]` on a `bool` is `false`, so the `true` has to come
    /// from the embedded `Revolt.toml`, the first source every process loads.
    #[test]
    fn the_embedded_default_turns_the_close_on() {
        let settings: Settings = Config::builder()
            .add_source(embedded())
            .build()
            .expect("the embedded Revolt.toml builds")
            .try_deserialize()
            .expect("the embedded Revolt.toml deserializes");

        assert!(settings.features.mls_sibling_close);
    }

    /// And the override turns it off (double underscores). The environment
    /// source is configured exactly as `CONFIG_BUILDER` does, with the
    /// variable supplied in-process rather than set on the test process.
    #[test]
    fn the_environment_override_turns_the_close_off() {
        let settings: Settings = Config::builder()
            .add_source(embedded())
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(
                        [(
                            "REVOLT__FEATURES__MLS_SIBLING_CLOSE".to_string(),
                            "false".to_string(),
                        )]
                        .into(),
                    )),
            )
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes");

        assert!(!settings.features.mls_sibling_close);
    }
}

// Built the way CONFIG_BUILDER builds it: the embedded Revolt.toml first, then
// a later TOML source standing in for Revolt.overrides.toml. Key fields are
// compared with `assert!`, never `assert_eq!`, so a failure prints no values.
#[cfg(test)]
mod vapid_config_tests {
    use super::Settings;
    use config::{Config, File, FileFormat};

    const DEFAULT_VAPID_QUEUE: &str = "notifications.outbound.vapid";

    // Obviously fake placeholders; the merge does not care what they hold.
    const OVERRIDES: &str = r#"
[pushd.vapid]
private_key = "fake-primary-private-key-placeholder"
public_key = "fake-primary-public-key-placeholder"
legacy_private_key = "fake-legacy-private-key-placeholder"
"#;

    #[test]
    fn overrides_vapid_table_keeps_default_queue() {
        let settings = Config::builder()
            .add_source(File::from_str(
                include_str!("../Revolt.toml"),
                FileFormat::Toml,
            ))
            .add_source(File::from_str(OVERRIDES, FileFormat::Toml))
            .build()
            .expect("embedded defaults plus overrides must build")
            .try_deserialize::<Settings>()
            .expect("merged config must deserialize");

        let vapid = &settings.pushd.vapid;
        assert_eq!(vapid.queue, DEFAULT_VAPID_QUEUE);
        assert!(
            vapid.private_key == "fake-primary-private-key-placeholder",
            "private_key did not take the override"
        );
        assert!(
            vapid.public_key == "fake-primary-public-key-placeholder",
            "public_key did not take the override"
        );
        assert!(
            vapid.legacy_private_key == "fake-legacy-private-key-placeholder",
            "legacy_private_key did not take the override"
        );
    }

    #[test]
    fn missing_legacy_private_key_defaults_to_empty() {
        let without_legacy = include_str!("../Revolt.toml")
            .lines()
            .filter(|line| !line.trim_start().starts_with("legacy_private_key"))
            .collect::<Vec<_>>()
            .join("\n");

        let config = Config::builder()
            .add_source(File::from_str(&without_legacy, FileFormat::Toml))
            .build()
            .expect("embedded defaults must build");

        // The key must really be gone, or this test proves nothing.
        assert!(config.get_string("pushd.vapid.legacy_private_key").is_err());

        let settings = config
            .try_deserialize::<Settings>()
            .expect("a config without pushd.vapid.legacy_private_key must deserialize");

        assert!(
            settings.pushd.vapid.legacy_private_key.is_empty(),
            "legacy_private_key must default to empty"
        );
        assert_eq!(settings.pushd.vapid.queue, DEFAULT_VAPID_QUEUE);
    }
}

// Built from the two embedded sources CONFIG_BUILDER loads under TEST_DB, in
// its order: Revolt.toml, then Revolt.test.toml. No override file or
// environment source, so a developer machine cannot skew the result.
#[cfg(test)]
mod protected_channels_config_tests {
    use std::collections::HashMap;

    use config::{Config, ConfigError, Environment, File, FileFormat};

    use super::{Features, ProtectedChannelFeatures, ProtectedServerSize, Settings};

    fn embedded() -> File<config::FileSourceString, FileFormat> {
        File::from_str(include_str!("../Revolt.toml"), FileFormat::Toml)
    }

    /// The embedded Revolt.toml with an overrides file on top
    fn layered(overrides: &str) -> ProtectedChannelFeatures {
        let settings: Settings = Config::builder()
            .add_source(embedded())
            .add_source(File::from_str(overrides, FileFormat::Toml))
            .build()
            .expect("the layered config builds")
            .try_deserialize()
            .expect("the layered config deserializes");
        settings.features.protected_channels
    }

    /// The S2 keys at their design 7.1 values
    fn assert_s2_defaults(protected: &ProtectedChannelFeatures) {
        assert!(!protected.formats_v2);
        assert_eq!(protected.reconcile_sweep_secs, 300);
        assert_eq!(protected.text_rejoin_window_secs, 86400);
        assert_eq!(protected.successor_rate_per_day, 10);
    }

    /// The S4 keys (and the S8-O5 switch) at their design 7.1 values
    fn assert_s4_defaults(protected: &ProtectedChannelFeatures) {
        assert!(!protected.history_setting);
        assert_eq!(protected.history_link_group_cap_bytes, 67108864);
        assert_eq!(protected.history_link_user_cap_bytes, 13421772);
        assert_eq!(protected.history_wipe_batch, 1000);
        assert_eq!(protected.history_wipe_batch_size(), 1000);
        assert!(!protected.ios);
    }

    /// The S3 keys at their plan values: channel files stay off
    fn assert_s3_defaults(protected: &ProtectedChannelFeatures) {
        assert!(!protected.attachments);
        assert_eq!(protected.storage_per_slot_bytes, 5_000_000_000);
        assert_eq!(protected.storage_max_share_pct, 50);
        assert_eq!(protected.blob_orphan_hours, 6);
        assert_eq!(protected.blob_reconcile_grace_minutes, 10);
        assert_eq!(protected.channel_egress_bytes_per_day, 50_000_000_000);
        assert_eq!(protected.channel_egress_user_share_pct, 25);
    }

    /// The embedded Revolt.toml with an overrides file on top, without
    /// unwrapping, for the refusal tests
    fn try_layered(overrides: &str) -> Result<Settings, ConfigError> {
        Config::builder()
            .add_source(embedded())
            .add_source(File::from_str(overrides, FileFormat::Toml))
            .build()?
            .try_deserialize()
    }

    /// Asserts the overrides fail the config, naming `key`
    fn assert_refused(overrides: &str, key: &str) {
        match try_layered(overrides) {
            Ok(settings) => panic!(
                "{overrides:?} loaded: {:?}",
                settings.features.protected_channels
            ),
            Err(error) => {
                let error = error.to_string();
                assert!(error.contains(key), "{overrides:?} refused as {error}");
            }
        }
    }

    #[test]
    fn hand_written_defaults_have_the_documented_values() {
        let protected = ProtectedChannelFeatures::default();
        assert!(!protected.enabled);
        assert_eq!(protected.default_device_cap, 5);
        assert_eq!(protected.commit_retention_days, 30);
        assert_s2_defaults(&protected);
        assert_s4_defaults(&protected);
        assert_s3_defaults(&protected);
    }

    /// An S4 overrides block names none of the S3 keys: each takes its own
    /// default, so channel files stay off
    #[test]
    fn an_s4_block_takes_the_s3_defaults() {
        let protected = layered(
            "[features.protected_channels]\nenabled = true\nformats_v2 = true\nhistory_setting = true\nios = true\n",
        );
        assert!(protected.enabled);
        assert!(protected.history_setting);
        assert_s3_defaults(&protected);
    }

    #[test]
    fn a_toml_override_sets_each_s3_key() {
        let protected = layered(
            "[features.protected_channels]\nattachments = true\nstorage_per_slot_bytes = 1048576\nstorage_max_share_pct = 100\nblob_orphan_hours = 1\nblob_reconcile_grace_minutes = 1\nchannel_egress_bytes_per_day = 4096\nchannel_egress_user_share_pct = 100\n",
        );
        assert!(protected.attachments);
        assert_eq!(protected.storage_per_slot_bytes, 1048576);
        assert_eq!(protected.storage_max_share_pct, 100);
        assert_eq!(protected.blob_orphan_hours, 1);
        assert_eq!(protected.blob_reconcile_grace_minutes, 1);
        assert_eq!(protected.channel_egress_bytes_per_day, 4096);
        assert_eq!(protected.channel_egress_user_share_pct, 100);
        // The keys it does not name keep theirs
        assert!(!protected.enabled);
        assert_s2_defaults(&protected);
        assert_s4_defaults(&protected);

        // Each key alone moves only that key
        let protected = layered("[features.protected_channels]\nattachments = true\n");
        assert!(protected.attachments);
        assert_eq!(protected.storage_per_slot_bytes, 5_000_000_000);
        assert_eq!(protected.storage_max_share_pct, 50);
        assert_eq!(protected.blob_orphan_hours, 6);
        assert_eq!(protected.blob_reconcile_grace_minutes, 10);
        assert_eq!(protected.channel_egress_bytes_per_day, 50_000_000_000);
        assert_eq!(protected.channel_egress_user_share_pct, 25);
        let protected = layered("[features.protected_channels]\nstorage_max_share_pct = 1\n");
        assert_eq!(protected.storage_max_share_pct, 1);
        assert!(!protected.attachments);
        assert_eq!(protected.storage_per_slot_bytes, 5_000_000_000);
        assert_eq!(protected.channel_egress_user_share_pct, 25);
        let protected =
            layered("[features.protected_channels]\nchannel_egress_user_share_pct = 1\n");
        assert_eq!(protected.channel_egress_user_share_pct, 1);
        assert_eq!(protected.storage_max_share_pct, 50);
        assert_eq!(protected.channel_egress_bytes_per_day, 50_000_000_000);
    }

    /// The validated keys accept their boundary values
    #[test]
    fn the_s3_bounds_accept_their_edges() {
        let protected = layered(
            "[features.protected_channels]\nstorage_per_slot_bytes = 1\nstorage_max_share_pct = 1\nblob_orphan_hours = 1\nblob_reconcile_grace_minutes = 1\nchannel_egress_bytes_per_day = 1\nchannel_egress_user_share_pct = 1\n",
        );
        assert_eq!(protected.storage_per_slot_bytes, 1);
        assert_eq!(protected.storage_max_share_pct, 1);
        assert_eq!(protected.blob_orphan_hours, 1);
        assert_eq!(protected.blob_reconcile_grace_minutes, 1);
        assert_eq!(protected.channel_egress_bytes_per_day, 1);
        assert_eq!(protected.channel_egress_user_share_pct, 1);

        let protected = layered(
            "[features.protected_channels]\nstorage_per_slot_bytes = 9223372036854775807\nstorage_max_share_pct = 100\nblob_orphan_hours = 4294967295\nblob_reconcile_grace_minutes = 4294967295\nchannel_egress_bytes_per_day = 9223372036854775807\nchannel_egress_user_share_pct = 100\n",
        );
        assert_eq!(protected.storage_per_slot_bytes, i64::MAX);
        assert_eq!(protected.storage_max_share_pct, 100);
        assert_eq!(protected.blob_orphan_hours, u32::MAX);
        assert_eq!(protected.blob_reconcile_grace_minutes, u32::MAX);
        assert_eq!(protected.channel_egress_bytes_per_day, i64::MAX);
        assert_eq!(protected.channel_egress_user_share_pct, 100);
    }

    #[test]
    fn a_slot_allowance_of_zero_or_less_is_refused() {
        for value in ["0", "-1", "-9223372036854775808"] {
            assert_refused(
                &format!("[features.protected_channels]\nstorage_per_slot_bytes = {value}\n"),
                "storage_per_slot_bytes",
            );
        }
    }

    #[test]
    fn a_share_outside_1_to_100_is_refused() {
        for value in ["0", "101", "255"] {
            assert_refused(
                &format!("[features.protected_channels]\nstorage_max_share_pct = {value}\n"),
                "storage_max_share_pct",
            );
        }
    }

    #[test]
    fn an_orphan_age_of_zero_is_refused() {
        assert_refused(
            "[features.protected_channels]\nblob_orphan_hours = 0\n",
            "blob_orphan_hours",
        );
    }

    #[test]
    fn a_reconcile_grace_of_zero_is_refused() {
        assert_refused(
            "[features.protected_channels]\nblob_reconcile_grace_minutes = 0\n",
            "blob_reconcile_grace_minutes",
        );
    }

    #[test]
    fn an_egress_budget_of_zero_or_less_is_refused() {
        for value in ["0", "-1", "-9223372036854775808"] {
            assert_refused(
                &format!("[features.protected_channels]\nchannel_egress_bytes_per_day = {value}\n"),
                "channel_egress_bytes_per_day",
            );
        }
    }

    /// One member may use a quarter of the channel's daily budget unless
    /// the operator says otherwise
    #[test]
    fn the_user_egress_share_defaults_to_25() {
        assert_eq!(
            ProtectedChannelFeatures::default().channel_egress_user_share_pct,
            25
        );
        // The embedded Revolt.toml does not move it
        let protected = layered("[features.protected_channels]\nattachments = true\n");
        assert_eq!(protected.channel_egress_user_share_pct, 25);
    }

    #[test]
    fn the_user_egress_share_accepts_1_and_100() {
        for value in [1u8, 100] {
            let protected = layered(&format!(
                "[features.protected_channels]\nchannel_egress_user_share_pct = {value}\n"
            ));
            assert_eq!(protected.channel_egress_user_share_pct, value);
            // The uploader share cap is a separate key
            assert_eq!(protected.storage_max_share_pct, 50);
        }
    }

    #[test]
    fn a_user_egress_share_outside_1_to_100_is_refused() {
        for value in ["0", "101", "255"] {
            assert_refused(
                &format!(
                    "[features.protected_channels]\nchannel_egress_user_share_pct = {value}\n"
                ),
                "channel_egress_user_share_pct",
            );
        }
    }

    /// The documented env form (double underscores) reaches the S3 keys, and
    /// the bounds hold for it too
    #[test]
    fn environment_override_reaches_the_s3_keys() {
        let build = |vars: &[(&str, &str)]| -> Result<Settings, ConfigError> {
            let vars: HashMap<String, String> = vars
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            Config::builder()
                .add_source(embedded())
                .add_source(
                    Environment::with_prefix("REVOLT")
                        .separator("__")
                        .source(Some(vars)),
                )
                .build()?
                .try_deserialize()
        };

        let settings = build(&[
            ("REVOLT__FEATURES__PROTECTED_CHANNELS__ATTACHMENTS", "true"),
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__STORAGE_PER_SLOT_BYTES",
                "2000000000",
            ),
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__STORAGE_MAX_SHARE_PCT",
                "25",
            ),
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__BLOB_ORPHAN_HOURS",
                "12",
            ),
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__BLOB_RECONCILE_GRACE_MINUTES",
                "30",
            ),
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__CHANNEL_EGRESS_BYTES_PER_DAY",
                "7000000000",
            ),
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__CHANNEL_EGRESS_USER_SHARE_PCT",
                "40",
            ),
        ])
        .expect("the config deserializes");
        let protected = &settings.features.protected_channels;
        assert!(protected.attachments);
        assert_eq!(protected.storage_per_slot_bytes, 2_000_000_000);
        assert_eq!(protected.storage_max_share_pct, 25);
        assert_eq!(protected.blob_orphan_hours, 12);
        assert_eq!(protected.blob_reconcile_grace_minutes, 30);
        assert_eq!(protected.channel_egress_bytes_per_day, 7_000_000_000);
        assert_eq!(protected.channel_egress_user_share_pct, 40);
        assert!(!protected.enabled);

        for (name, value, key) in [
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__STORAGE_PER_SLOT_BYTES",
                "0",
                "storage_per_slot_bytes",
            ),
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__STORAGE_MAX_SHARE_PCT",
                "0",
                "storage_max_share_pct",
            ),
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__STORAGE_MAX_SHARE_PCT",
                "101",
                "storage_max_share_pct",
            ),
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__BLOB_ORPHAN_HOURS",
                "0",
                "blob_orphan_hours",
            ),
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__BLOB_RECONCILE_GRACE_MINUTES",
                "0",
                "blob_reconcile_grace_minutes",
            ),
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__CHANNEL_EGRESS_BYTES_PER_DAY",
                "0",
                "channel_egress_bytes_per_day",
            ),
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__CHANNEL_EGRESS_USER_SHARE_PCT",
                "0",
                "channel_egress_user_share_pct",
            ),
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__CHANNEL_EGRESS_USER_SHARE_PCT",
                "101",
                "channel_egress_user_share_pct",
            ),
        ] {
            match build(&[(name, value)]) {
                Ok(_) => panic!("{name}={value} loaded"),
                Err(error) => {
                    let error = error.to_string();
                    assert!(error.contains(key), "{name}={value} refused as {error}");
                }
            }
        }
    }

    /// The per-user cap is the group cap over the five candidate slots
    /// (7.1 "S4", #283 (d))
    #[test]
    fn the_history_link_user_cap_is_a_fifth_of_the_group_cap() {
        let protected = ProtectedChannelFeatures::default();
        assert_eq!(protected.history_link_user_cap_bytes, 67108864 / 5);
        assert_eq!(
            protected.history_link_user_cap_bytes,
            protected.history_link_group_cap_bytes / 5
        );
    }

    /// An S1 overrides block names none of the S2 keys: it still loads, and
    /// each S2 key takes its own default
    #[test]
    fn an_s1_block_takes_the_s2_defaults() {
        let protected = layered(
            "[features.protected_channels]\nenabled = true\ndefault_device_cap = 7\ncommit_retention_days = 14\n",
        );
        assert!(protected.enabled);
        assert_eq!(protected.default_device_cap, 7);
        assert_eq!(protected.commit_retention_days, 14);
        assert_s2_defaults(&protected);
        assert_s4_defaults(&protected);
    }

    /// An S2 overrides block names none of the S4 keys: each takes its own
    /// default, so the history setting and the iPhone switch stay off
    #[test]
    fn an_s2_block_takes_the_s4_defaults() {
        let protected = layered(
            "[features.protected_channels]\nenabled = true\nformats_v2 = true\nsuccessor_rate_per_day = 3\n",
        );
        assert!(protected.enabled);
        assert!(protected.formats_v2);
        assert_eq!(protected.successor_rate_per_day, 3);
        assert_s4_defaults(&protected);
    }

    #[test]
    fn a_toml_override_sets_each_s4_key() {
        let protected = layered(
            "[features.protected_channels]\nhistory_setting = true\nhistory_link_group_cap_bytes = 1048576\nhistory_link_user_cap_bytes = 4096\nhistory_wipe_batch = 25\nios = true\n",
        );
        assert!(protected.history_setting);
        assert_eq!(protected.history_link_group_cap_bytes, 1048576);
        assert_eq!(protected.history_link_user_cap_bytes, 4096);
        assert_eq!(protected.history_wipe_batch, 25);
        assert_eq!(protected.history_wipe_batch_size(), 25);
        assert!(protected.ios);
        // The keys it does not name keep theirs
        assert!(!protected.enabled);
        assert_eq!(protected.default_device_cap, 5);
        assert_eq!(protected.commit_retention_days, 30);
        assert_s2_defaults(&protected);

        // Each key alone moves only that key
        type Moved = fn(&ProtectedChannelFeatures) -> bool;
        let cases: [(&str, Moved); 5] = [
            ("history_setting = true", |p| p.history_setting),
            ("history_link_group_cap_bytes = 7", |p| {
                p.history_link_group_cap_bytes == 7
            }),
            ("history_link_user_cap_bytes = 7", |p| {
                p.history_link_user_cap_bytes == 7
            }),
            ("history_wipe_batch = 7", |p| p.history_wipe_batch == 7),
            ("ios = true", |p| p.ios),
        ];
        for (line, moved) in cases {
            let protected = layered(&format!("[features.protected_channels]\n{line}\n"));
            assert!(moved(&protected), "{line} did not take");
            let defaults = ProtectedChannelFeatures::default();
            let unchanged = [
                (
                    "history_setting",
                    protected.history_setting == defaults.history_setting,
                ),
                (
                    "history_link_group_cap_bytes",
                    protected.history_link_group_cap_bytes == defaults.history_link_group_cap_bytes,
                ),
                (
                    "history_link_user_cap_bytes",
                    protected.history_link_user_cap_bytes == defaults.history_link_user_cap_bytes,
                ),
                (
                    "history_wipe_batch",
                    protected.history_wipe_batch == defaults.history_wipe_batch,
                ),
                ("ios", protected.ios == defaults.ios),
            ];
            for (key, same) in unchanged {
                assert!(same || line.starts_with(key), "{line} moved {key}");
            }
            assert!(!protected.enabled, "{line}");
            assert_s2_defaults(&protected);
        }
    }

    /// The wipe batch is read through `history_wipe_batch_size()`: 0 is
    /// treated as 1 so the job still makes progress; any other value passes
    /// through untouched
    #[test]
    fn the_wipe_batch_size_is_never_zero() {
        let protected = layered("[features.protected_channels]\nhistory_wipe_batch = 0\n");
        assert_eq!(protected.history_wipe_batch, 0);
        assert_eq!(protected.history_wipe_batch_size(), 1);

        for batch in [1, 2, 1000, u32::MAX] {
            let protected = ProtectedChannelFeatures {
                history_wipe_batch: batch,
                ..Default::default()
            };
            assert_eq!(protected.history_wipe_batch_size(), batch);
        }
    }

    /// The documented env form (double underscores) reaches the S4 keys
    #[test]
    fn environment_override_reaches_the_s4_keys() {
        let vars: HashMap<String, String> = [
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__HISTORY_SETTING",
                "true",
            ),
            ("REVOLT__FEATURES__PROTECTED_CHANNELS__IOS", "true"),
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__HISTORY_WIPE_BATCH",
                "50",
            ),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .into();

        let settings: Settings = Config::builder()
            .add_source(embedded())
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(vars)),
            )
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes");

        let protected = &settings.features.protected_channels;
        assert!(protected.history_setting);
        assert!(protected.ios);
        assert_eq!(protected.history_wipe_batch, 50);
        assert_eq!(protected.history_link_group_cap_bytes, 67108864);
        assert_eq!(protected.history_link_user_cap_bytes, 13421772);
        assert!(!protected.enabled);
    }

    #[test]
    fn a_toml_override_sets_each_s2_key() {
        let protected = layered(
            "[features.protected_channels]\nformats_v2 = true\nreconcile_sweep_secs = 60\ntext_rejoin_window_secs = 3600\nsuccessor_rate_per_day = 3\n",
        );
        assert!(protected.formats_v2);
        assert_eq!(protected.reconcile_sweep_secs, 60);
        assert_eq!(protected.text_rejoin_window_secs, 3600);
        assert_eq!(protected.successor_rate_per_day, 3);
        // The keys it does not name keep theirs: growth stays off
        assert!(!protected.enabled);
        assert_eq!(protected.default_device_cap, 5);
        assert_eq!(protected.commit_retention_days, 30);
        assert_s4_defaults(&protected);

        // One key alone moves only that key
        let protected = layered("[features.protected_channels]\nformats_v2 = true\n");
        assert!(protected.formats_v2);
        assert!(!protected.enabled);
        assert_eq!(protected.reconcile_sweep_secs, 300);
        assert_eq!(protected.text_rejoin_window_secs, 86400);
        assert_eq!(protected.successor_rate_per_day, 10);
    }

    /// The documented env form (double underscores) reaches the S2 keys
    #[test]
    fn environment_override_reaches_the_s2_keys() {
        let vars: HashMap<String, String> = [
            ("REVOLT__FEATURES__PROTECTED_CHANNELS__FORMATS_V2", "true"),
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__SUCCESSOR_RATE_PER_DAY",
                "4",
            ),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .into();

        let settings: Settings = Config::builder()
            .add_source(embedded())
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(vars)),
            )
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes");

        let protected = &settings.features.protected_channels;
        assert!(protected.formats_v2);
        assert_eq!(protected.successor_rate_per_day, 4);
        assert!(!protected.enabled);
        assert_eq!(protected.reconcile_sweep_secs, 300);
        assert_eq!(protected.text_rejoin_window_secs, 86400);
    }

    /// The feature ships dark: the defaults alone leave growth off and keep
    /// the documented retention.
    #[test]
    fn the_embedded_default_ships_dark() {
        let settings: Settings = Config::builder()
            .add_source(embedded())
            .build()
            .expect("the embedded Revolt.toml builds")
            .try_deserialize()
            .expect("the embedded Revolt.toml deserializes");

        assert!(!settings.features.protected_channels.enabled);
        assert_eq!(settings.features.protected_channels.default_device_cap, 5);
        assert_eq!(
            settings.features.protected_channels.commit_retention_days,
            30
        );
        assert_s2_defaults(&settings.features.protected_channels);
        assert_s4_defaults(&settings.features.protected_channels);
        assert_s3_defaults(&settings.features.protected_channels);
    }

    /// The test config turns growth on, on top of the E2EE plane it needs,
    /// so the W2 route tests run with the feature live. `formats_v2` stays
    /// off there: the existing route tests protect with a v1 genesis.
    /// `history_setting` stays off too: an S4 test turns it on for itself
    /// with `overwrite_config`.
    #[test]
    fn the_test_config_turns_growth_on() {
        let settings: Settings = Config::builder()
            .add_source(embedded())
            .add_source(File::from_str(
                include_str!("../Revolt.test.toml"),
                FileFormat::Toml,
            ))
            .build()
            .expect("the embedded test config builds")
            .try_deserialize()
            .expect("the embedded test config deserializes");

        assert!(settings.features.e2ee_enabled);
        assert!(settings.features.protected_channels.enabled);
        assert_eq!(settings.features.protected_channels.default_device_cap, 5);
        assert_eq!(
            settings.features.protected_channels.commit_retention_days,
            30
        );
        assert_s2_defaults(&settings.features.protected_channels);
        assert_s4_defaults(&settings.features.protected_channels);
        assert_s3_defaults(&settings.features.protected_channels);
    }

    /// Both recovery flags default ON, by both default paths: the
    /// hand-written `impl Default` and the per-field serde defaults a
    /// config that names neither key takes (the embedded Revolt.toml alone,
    /// a block that names other keys, and the test config)
    #[test]
    fn the_recovery_flags_default_on_in_both_default_paths() {
        let hand_written = ProtectedChannelFeatures::default();
        assert!(hand_written.recovery_signer_rule);
        assert!(hand_written.owner_recovery);

        let embedded_only: Settings = Config::builder()
            .add_source(embedded())
            .build()
            .expect("the embedded Revolt.toml builds")
            .try_deserialize()
            .expect("the embedded Revolt.toml deserializes");
        assert!(embedded_only.features.protected_channels.recovery_signer_rule);
        assert!(embedded_only.features.protected_channels.owner_recovery);

        let other_keys = layered("[features.protected_channels]\nenabled = true\n");
        assert!(other_keys.recovery_signer_rule);
        assert!(other_keys.owner_recovery);

        let test_config = layered(include_str!("../Revolt.test.toml"));
        assert!(test_config.recovery_signer_rule);
        assert!(test_config.owner_recovery);
    }

    /// Each recovery flag is turned off by its own key and moves nothing
    /// else, the other one included
    #[test]
    fn a_toml_override_turns_each_recovery_flag_off() {
        let protected = layered("[features.protected_channels]\nrecovery_signer_rule = false\n");
        assert!(!protected.recovery_signer_rule);
        assert!(protected.owner_recovery);
        assert!(!protected.enabled);
        assert_s2_defaults(&protected);
        assert_s4_defaults(&protected);
        assert_s3_defaults(&protected);

        let protected = layered("[features.protected_channels]\nowner_recovery = false\n");
        assert!(protected.recovery_signer_rule);
        assert!(!protected.owner_recovery);
        assert!(!protected.enabled);
        assert_s2_defaults(&protected);
        assert_s4_defaults(&protected);
        assert_s3_defaults(&protected);
    }

    /// The documented env form (double underscores) reaches both recovery
    /// flags
    #[test]
    fn environment_override_reaches_the_recovery_flags() {
        let vars: HashMap<String, String> = [
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__RECOVERY_SIGNER_RULE",
                "false",
            ),
            (
                "REVOLT__FEATURES__PROTECTED_CHANNELS__OWNER_RECOVERY",
                "false",
            ),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .into();

        let settings: Settings = Config::builder()
            .add_source(embedded())
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(vars)),
            )
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes");

        let protected = &settings.features.protected_channels;
        assert!(!protected.recovery_signer_rule);
        assert!(!protected.owner_recovery);
        assert!(!protected.enabled);
    }

    /// The switches a Protected server needs, all on
    const SERVERS_ON: &str = "[features]\ne2ee_enabled = true\nmedia_e2ee_enabled = true\n\
         [features.protected_channels]\nenabled = true\nformats_v2 = true\n\
         history_setting = true\nservers = true\n";

    fn sizes(pairs: &[(u32, u32)]) -> Vec<ProtectedServerSize> {
        pairs
            .iter()
            .map(|(seats, devices)| ProtectedServerSize {
                seats: *seats,
                devices: *devices,
            })
            .collect()
    }

    /// The Protected server keys at their defaults, `servers` off and
    /// nothing recorded as wrong
    fn assert_server_defaults(protected: &ProtectedChannelFeatures) {
        assert!(!protected.servers);
        assert!(!protected.delete_closed_server_messages);
        assert_eq!(protected.server_max_text_channels, 10);
        assert_eq!(protected.server_sizes, sizes(&[(10, 4), (25, 4)]));
        assert_eq!(protected.server_setting_faults(), Vec::<String>::new());
    }

    /// Protected servers are off unless a config says otherwise, whether the
    /// block is absent, present without the keys, or the test one.
    ///
    /// Control: `servers` defaulting to `true` in `Default` or in the
    /// reader; a default size list of one entry.
    #[test]
    fn protected_servers_are_off_by_default() {
        assert_server_defaults(&ProtectedChannelFeatures::default());
        assert_server_defaults(&layered(""));
        assert_server_defaults(&layered(
            "[features.protected_channels]\nenabled = true\nformats_v2 = true\n",
        ));
        assert_server_defaults(&layered(include_str!("../Revolt.test.toml")));

        let settings = try_layered("").expect("the embedded config");
        assert!(!settings.features.can_create_protected_servers());
        assert_eq!(settings.startup_faults(), Vec::<String>::new());
    }

    /// The deletion for closed servers is on only when a config says so, and
    /// turns nothing else on.
    ///
    /// Control: `delete_closed_server_messages` defaulting to `true`, or
    /// `serde(skip)` on it.
    #[test]
    fn closed_server_messages_are_deleted_only_when_told_to() {
        assert!(!ProtectedChannelFeatures::default().delete_closed_server_messages);
        assert!(!layered("").delete_closed_server_messages);
        assert!(!layered(SERVERS_ON).delete_closed_server_messages);

        let protected =
            layered("[features.protected_channels]\ndelete_closed_server_messages = true\n");
        assert!(protected.delete_closed_server_messages);
        assert!(!protected.enabled);
        assert!(!protected.servers);
        assert!(!protected.attachments);
    }

    /// Each key is read, and moves nothing else in the block.
    ///
    /// Control: dropping the `read_server_settings` call leaves every
    /// default.
    #[test]
    fn a_toml_override_sets_each_server_key() {
        let protected = layered(
            "[features.protected_channels]\nservers = true\nserver_max_text_channels = 3\n\
             server_sizes = [{ seats = 25, devices = 2 }]\n",
        );
        assert!(protected.servers);
        assert_eq!(protected.server_max_text_channels, 3);
        assert_eq!(protected.server_sizes, sizes(&[(25, 2)]));
        assert_eq!(protected.server_setting_faults(), Vec::<String>::new());
        assert!(!protected.enabled);
        assert_s2_defaults(&protected);
        assert_s4_defaults(&protected);
        assert_s3_defaults(&protected);
    }

    /// The environment form reaches the two keys it can express, and a size
    /// list written there is a fault, not a stop.
    ///
    /// Control: taking only `ValueKind::I64` for a number refuses the
    /// string the environment carries.
    #[test]
    fn environment_override_reaches_the_server_keys() {
        let build = |vars: &[(&str, &str)]| -> Settings {
            let vars: HashMap<String, String> = vars
                .iter()
                .map(|(key, value)| {
                    (
                        format!("REVOLT__FEATURES__PROTECTED_CHANNELS__{key}"),
                        value.to_string(),
                    )
                })
                .collect();
            Config::builder()
                .add_source(embedded())
                .add_source(
                    Environment::with_prefix("REVOLT")
                        .separator("__")
                        .source(Some(vars)),
                )
                .build()
                .expect("the config builds")
                .try_deserialize()
                .expect("the config deserializes")
        };

        let settings = build(&[("SERVERS", "true"), ("SERVER_MAX_TEXT_CHANNELS", "7")]);
        let protected = &settings.features.protected_channels;
        assert!(protected.servers);
        assert_eq!(protected.server_max_text_channels, 7);
        assert_eq!(settings.startup_faults(), Vec::<String>::new());

        let settings = build(&[("SERVERS", "true"), ("SERVER_SIZES", "10x4")]);
        assert!(!settings.features.protected_channels.servers);
        assert_eq!(settings.startup_faults().len(), 1);
    }

    /// A wrong value never fails the load: the key keeps its default,
    /// `servers` reads false although the file turns it on, and the fault
    /// names the key.
    ///
    /// Controls: returning an error for a fault fails the load; not turning
    /// `servers` off, or dropping one check of
    /// `protected_server_size_faults`, fails its own case.
    #[test]
    fn a_bad_server_value_turns_servers_off_and_loads() {
        let cases: &[(&str, &str)] = &[
            ("servers", "servers = \"perhaps\""),
            ("server_max_text_channels", "server_max_text_channels = 0"),
            ("server_max_text_channels", "server_max_text_channels = 11"),
            ("server_max_text_channels", "server_max_text_channels = -1"),
            (
                "server_max_text_channels",
                "server_max_text_channels = \"many\"",
            ),
            ("server_max_text_channels", "server_max_text_channels = 2.5"),
            ("server_sizes", "server_sizes = []"),
            ("server_sizes", "server_sizes = 10"),
            ("server_sizes", "server_sizes = [10, 25]"),
            ("server_sizes", "server_sizes = [{ seats = 10 }]"),
            (
                "server_sizes",
                "server_sizes = [{ seats = 10, devises = 4 }]",
            ),
            (
                "server_sizes",
                "server_sizes = [{ seats = 10, devices = 4, price = 1 }]",
            ),
            // Not a size with a price
            (
                "server_sizes",
                "server_sizes = [{ seats = 12, devices = 4 }]",
            ),
            // Above the seats and the devices the code allows
            (
                "server_sizes",
                "server_sizes = [{ seats = 50, devices = 2 }]",
            ),
            (
                "server_sizes",
                "server_sizes = [{ seats = 10, devices = 5 }]",
            ),
            // One device leaves no room for a second owner device
            (
                "server_sizes",
                "server_sizes = [{ seats = 10, devices = 1 }]",
            ),
            (
                "server_sizes",
                "server_sizes = [{ seats = 10, devices = 4 }, { seats = 10, devices = 2 }]",
            ),
        ];

        for (key, line) in cases {
            // `servers` is in `SERVERS_ON`, and TOML takes a key once
            let base = if *key == "servers" {
                SERVERS_ON.replace("servers = true\n", "")
            } else {
                SERVERS_ON.to_string()
            };
            let settings = try_layered(&format!("{base}{line}\n"))
                .unwrap_or_else(|error| panic!("{line}: stopped the load: {error}"));
            let protected = &settings.features.protected_channels;

            assert!(!protected.servers, "{line}: servers");
            assert!(!settings.features.can_create_protected_servers(), "{line}");
            assert_eq!(protected.server_max_text_channels, 10, "{line}");
            assert_eq!(protected.server_sizes, sizes(&[(10, 4), (25, 4)]), "{line}");
            // The rest of the block is read as written
            assert!(protected.enabled, "{line}");
            assert!(protected.formats_v2, "{line}");

            let faults = settings.startup_faults();
            assert_eq!(faults.len(), 1, "{line}: {faults:?}");
            assert!(
                faults[0].starts_with(&format!("features.protected_channels.{key}")),
                "{line}: {faults:?}"
            );
        }
    }

    /// A wrong Protected server key doesn't soften the checks of the others:
    /// a value that failed the load before still does.
    ///
    /// Control: answering the default block when the derived reader fails.
    #[test]
    fn the_other_keys_still_fail_the_load() {
        assert_refused(
            "[features.protected_channels]\nserver_sizes = []\nstorage_max_share_pct = 0\n",
            "storage_max_share_pct",
        );
    }

    /// Protected servers can be created only with every switch they need on
    /// and good settings.
    ///
    /// Control: dropping any one condition of `can_create_protected_servers`
    /// fails that switch's case; dropping the settings check fails the last
    /// three.
    #[test]
    fn protected_servers_need_every_switch() {
        let on = try_layered(SERVERS_ON).expect("the config").features;
        assert!(on.can_create_protected_servers());

        let switches: &[(&str, fn(&mut Features))] = &[
            ("servers", |features| {
                features.protected_channels.servers = false
            }),
            ("enabled", |features| {
                features.protected_channels.enabled = false
            }),
            ("formats_v2", |features| {
                features.protected_channels.formats_v2 = false
            }),
            ("history_setting", |features| {
                features.protected_channels.history_setting = false
            }),
            ("e2ee_enabled", |features| features.e2ee_enabled = false),
            ("media_e2ee_enabled", |features| {
                features.media_e2ee_enabled = false
            }),
            // Values set in code, past the reader
            ("server_sizes", |features| {
                features.protected_channels.server_sizes.clear()
            }),
            ("server_max_text_channels", |features| {
                features.protected_channels.server_max_text_channels = 11
            }),
            ("server_faults", |features| {
                features
                    .protected_channels
                    .server_faults
                    .push("a fault".to_string())
            }),
        ];
        for (name, turn_off) in switches {
            let mut features = on.clone();
            turn_off(&mut features);
            assert!(!features.can_create_protected_servers(), "{name}");
        }
    }

    /// The claim total follows the largest devices-per-person on offer and
    /// the channel limit, never above the code limits and never below 60.
    ///
    /// Control: without the floor the small offer reads 24; without the caps
    /// the last case reads 520.
    #[test]
    fn the_claim_total_follows_the_offer() {
        let mut protected = ProtectedChannelFeatures::default();
        assert_eq!(protected.key_package_claims_per_minute(), 60);

        protected.server_sizes = sizes(&[(10, 2)]);
        protected.server_max_text_channels = 2;
        assert_eq!(protected.key_package_claims_per_minute(), 60);

        protected.server_sizes = sizes(&[(25, 20)]);
        protected.server_max_text_channels = 25;
        assert_eq!(protected.key_package_claims_per_minute(), 60);
    }
}

#[cfg(test)]
mod january_tests {
    use std::collections::HashMap;

    use config::{builder::DefaultState, Config, ConfigBuilder, Environment, File, FileFormat};

    use super::{January, Settings};

    /// Only the bundled defaults, so no local override file can skew the result
    fn bundled() -> ConfigBuilder<DefaultState> {
        Config::builder().add_source(File::from_str(
            include_str!("../Revolt.toml"),
            FileFormat::Toml,
        ))
    }

    #[test]
    fn audio_embed_defaults() {
        let settings: Settings = bundled().build().unwrap().try_deserialize().unwrap();

        assert!(!settings.january.audio_embeds);
        assert_eq!(settings.january.max_audio_bytes, 52_428_800);
        assert_eq!(settings.january.max_audio_streams, 32);
        assert_eq!(settings.january.max_audio_stream_secs, 600);
    }

    #[test]
    fn audio_embeds_env_override() {
        // Same environment source as CONFIG_BUILDER, fed from a map instead of
        // the process environment so tests cannot race on global state
        let vars = HashMap::from([(
            "REVOLT__JANUARY__AUDIO_EMBEDS".to_owned(),
            "true".to_owned(),
        )]);

        let january: January = bundled()
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(vars)),
            )
            .build()
            .unwrap()
            .get("january")
            .unwrap();

        assert!(january.audio_embeds);
        assert_eq!(january.max_audio_bytes, 52_428_800);
    }
}

// Key material must never reach a Debug string (logs, panics, Sentry). The keys
// here are fake, but failures still print no formatted output, by convention.
#[cfg(test)]
mod files_debug_tests {
    use config::{Config, ConfigError, Environment, File, FileFormat};

    use super::{Files, FilesS3, RedactedKeys, Settings};

    const PRIMARY: &str = "w1aFakePrimaryKeyNotARealKeyAAAAAAAAAAAAAAA=";
    const EXTRA: &str = "w1aFakeDecryptKeyNotARealKeyBBBBBBBBBBBBBBB=";
    const MISPLACED: &str = "w1fixFakeStringKeyNotARealKeyCCCCCCCCCCCCCC=";
    const S3_SECRET: &str = "w1fixFakeS3SecretNotARealSecretDDDDDDDDDDDD";

    /// A self-contained `[files]` table, so the test does not depend on the
    /// bundled Revolt.toml
    fn files_toml(extra: &str) -> String {
        format!(
            r#"
[files]
encryption_key = "{PRIMARY}"
webp_quality = 80.0
blocked_mime_types = []
clamd_host = ""
scan_mime_types = []

[files.limit]
min_file_size = 1
min_resolution = [1, 1]
max_mega_pixels = 40
max_pixel_side = 10000

[files.preview]
attachments = [1280, 1280]

[files.s3]
endpoint = "http://minio:9000"
path_style_buckets = false
region = "minio"
access_key_id = "minioautumn"
secret_access_key = "minioautumn"
default_bucket = "revolt-uploads"
{extra}"#
        )
    }

    fn parse(toml: &str) -> Files {
        Config::builder()
            .add_source(File::from_str(toml, FileFormat::Toml))
            .build()
            .expect("the test config builds")
            .get::<Files>("files")
            .expect("the test config deserializes")
    }

    #[test]
    fn new_fields_default_when_absent() {
        let files = parse(&files_toml(""));

        assert_eq!(files.encryption_key_id, "legacy");
        assert!(files.decrypt_keys.0.is_empty());
        assert!(!files.require_rotated_key);
    }

    #[test]
    fn files_debug_never_prints_a_key() {
        let files = parse(&files_toml(&format!(
            r#"
[files.decrypt_keys]
k2025 = "{EXTRA}"
"#
        )));

        // The keys really did deserialize, or the assertions below prove nothing
        assert!(files.encryption_key == PRIMARY, "primary key not loaded");
        assert!(
            files.decrypt_keys.0.get("k2025").map(String::as_str) == Some(EXTRA),
            "decrypt key not loaded"
        );

        let debug = format!("{files:?}");
        assert!(!debug.contains(PRIMARY), "Files Debug leaks encryption_key");
        assert!(!debug.contains(EXTRA), "Files Debug leaks a decrypt key");
        assert!(debug.contains(r#"encryption_key: "<redacted>""#));
        assert!(debug.contains(r#"decrypt_keys: RedactedKeys(["k2025"])"#));
        assert!(debug.contains(r#"encryption_key_id: "legacy""#));
        assert!(debug.contains("require_rotated_key: false"));
        assert!(debug.contains(r#"clamd_host: """#));
    }

    #[test]
    fn redacted_keys_debug_prints_sorted_ids_only() {
        let keys = RedactedKeys(
            [
                ("legacy".to_string(), PRIMARY.to_string()),
                ("k2025".to_string(), EXTRA.to_string()),
            ]
            .into(),
        );

        let debug = format!("{keys:?}");
        assert!(!debug.contains(PRIMARY), "RedactedKeys Debug leaks a value");
        assert!(!debug.contains(EXTRA), "RedactedKeys Debug leaks a value");
        assert_eq!(debug, r#"RedactedKeys(["k2025", "legacy"])"#);
        assert_eq!(format!("{:?}", RedactedKeys::default()), "RedactedKeys([])");
    }

    /// `files_toml("")` with a second TOML source layered on top, the way
    /// Revolt.overrides.toml is; returns the error instead of panicking
    fn try_parse_with(overlay: &str) -> Result<Files, ConfigError> {
        Config::builder()
            .add_source(File::from_str(&files_toml(""), FileFormat::Toml))
            .add_source(File::from_str(overlay, FileFormat::Toml))
            .build()?
            .get::<Files>("files")
    }

    /// The whole Settings, built as CONFIG_BUILDER builds it: the embedded
    /// Revolt.toml, then the environment (supplied in-process)
    fn try_settings_with_env(name: &str, value: &str) -> Result<Settings, ConfigError> {
        Config::builder()
            .add_source(File::from_str(
                include_str!("../Revolt.toml"),
                FileFormat::Toml,
            ))
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some([(name.to_string(), value.to_string())].into())),
            )
            .build()?
            .try_deserialize::<Settings>()
    }

    /// Both renderings of a config error: Display reaches logs, and Debug
    /// (which config-rs forwards to Display) reaches the boot `unwrap` panic
    fn rendered(error: &ConfigError) -> String {
        format!("{error} {error:?}")
    }

    const NOT_A_TABLE: &str =
        "files.decrypt_keys must be a table of `id = \"base64 key\"`, not a string";

    /// A key written where the table belongs fails with an error that names
    /// the mistake, never the key. The leak check runs first, so the wording
    /// check may print the error.
    #[test]
    fn decrypt_keys_as_a_string_fails_without_echoing_it() {
        let Err(error) = try_parse_with(&format!("[files]\ndecrypt_keys = \"{MISPLACED}\"\n"))
        else {
            panic!("a string decrypt_keys deserialized");
        };
        assert!(
            !rendered(&error).contains(MISPLACED),
            "the TOML error echoes the key"
        );
        assert_eq!(format!("{error}"), NOT_A_TABLE);

        let Err(error) = try_settings_with_env("REVOLT__FILES__DECRYPT_KEYS", MISPLACED) else {
            panic!("a string REVOLT__FILES__DECRYPT_KEYS deserialized");
        };
        assert!(
            !rendered(&error).contains(MISPLACED),
            "the env error echoes the key"
        );
        assert_eq!(format!("{error}"), NOT_A_TABLE);
    }

    /// A table value of any other kind fails cleanly, and a nested table that
    /// holds a key does not echo it either
    #[test]
    fn decrypt_keys_with_a_non_string_value_fails_cleanly() {
        let cases = [
            ("legacy = 987654321".to_string(), "a number"),
            ("legacy = 1.5".to_string(), "a number"),
            ("legacy = true".to_string(), "a boolean"),
            ("legacy = []".to_string(), "an array"),
            (format!("legacy = {{ key = \"{MISPLACED}\" }}"), "a table"),
        ];

        for (entry, found) in cases {
            let Err(error) = try_parse_with(&format!("[files.decrypt_keys]\n{entry}\n")) else {
                panic!("a non-string decrypt key deserialized ({found})");
            };
            let text = rendered(&error);
            assert!(
                !text.contains(MISPLACED),
                "the error echoes a key ({found})"
            );
            assert!(
                !text.contains("987654321"),
                "the error echoes the value ({found})"
            );
            assert_eq!(
                format!("{error}"),
                format!("each files.decrypt_keys value must be a base64 key string, not {found}")
            );
        }
    }

    /// The normal shapes still load: a TOML table, and per-id environment
    /// variables (config-rs lowercases the id)
    #[test]
    fn decrypt_keys_table_parses_from_toml_and_environment() {
        let Ok(files) = try_parse_with(&format!(
            "[files.decrypt_keys]\nk2025 = \"{EXTRA}\"\nlegacy = \"{PRIMARY}\"\n"
        )) else {
            panic!("a valid decrypt_keys table failed to deserialize");
        };
        let keys = &files.decrypt_keys.0;
        assert!(keys.len() == 2, "wrong number of decrypt keys");
        assert!(
            keys.get("k2025").map(String::as_str) == Some(EXTRA),
            "k2025 not loaded"
        );
        assert!(
            keys.get("legacy").map(String::as_str) == Some(PRIMARY),
            "legacy not loaded"
        );

        let Ok(settings) = try_settings_with_env("REVOLT__FILES__DECRYPT_KEYS__K1", EXTRA) else {
            panic!("REVOLT__FILES__DECRYPT_KEYS__K1 failed to deserialize");
        };
        let keys = &settings.files.decrypt_keys.0;
        assert!(
            keys.len() == 1,
            "wrong number of decrypt keys from the environment"
        );
        assert!(
            keys.get("k1").map(String::as_str) == Some(EXTRA),
            "k1 not loaded"
        );
    }

    #[test]
    fn files_s3_debug_redacts_the_secret_only() {
        let s3 = FilesS3 {
            endpoint: "http://minio:9000".to_string(),
            path_style_buckets: false,
            region: "minio".to_string(),
            access_key_id: "w1fixAccessKeyId".to_string(),
            secret_access_key: S3_SECRET.to_string(),
            default_bucket: "revolt-uploads".to_string(),
        };

        let debug = format!("{s3:?}");
        assert!(
            !debug.contains(S3_SECRET),
            "FilesS3 Debug leaks secret_access_key"
        );
        assert_eq!(
            debug,
            r#"FilesS3 { endpoint: "http://minio:9000", path_style_buckets: false, region: "minio", access_key_id: "w1fixAccessKeyId", secret_access_key: "<redacted>", default_bucket: "revolt-uploads" }"#
        );

        // And nested in Files, the way a Settings dump prints it
        let Ok(files) = try_parse_with(&format!(
            "[files.s3]\nsecret_access_key = \"{S3_SECRET}\"\n"
        )) else {
            panic!("the s3 overlay failed to deserialize");
        };
        assert!(
            files.s3.secret_access_key == S3_SECRET,
            "s3 secret not loaded"
        );

        let debug = format!("{files:?}");
        assert!(
            !debug.contains(S3_SECRET),
            "Files Debug leaks secret_access_key"
        );
        assert!(debug.contains(r#"secret_access_key: "<redacted>""#));
        assert!(debug.contains(r#"access_key_id: "minioautumn""#));
    }
}

// Built from in-process sources only, never the cached `config()`, so no
// local Revolt.overrides.toml or environment variable can skew the result.
// Secrets are compared with `assert!`, never `assert_eq!`, so a failure
// prints no values.
#[cfg(test)]
mod import_config_tests {
    use std::collections::HashMap;

    use config::{builder::DefaultState, Config, ConfigBuilder, Environment, File, FileFormat};

    use super::{ApiImport, ApiImportBotSource, ApiImportMatrix, Settings};

    const SECRET: &str = "fake-challenge-secret-placeholder";
    const DISCORD_TOKEN: &str = "fake-discord-bot-token-placeholder";
    const STOAT_TOKEN: &str = "fake-stoat-bot-token-placeholder";
    const FLUXER_TOKEN: &str = "fake-fluxer-bot-token-placeholder";
    const MATRIX_TOKEN: &str = "fake-matrix-access-token-placeholder";

    /// Only the bundled defaults, so no local override file can skew the result
    fn bundled() -> ConfigBuilder<DefaultState> {
        Config::builder().add_source(File::from_str(
            include_str!("../Revolt.toml"),
            FileFormat::Toml,
        ))
    }

    fn settings(builder: ConfigBuilder<DefaultState>) -> Settings {
        builder
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes")
    }

    fn full_bot_source() -> ApiImportBotSource {
        ApiImportBotSource {
            enabled: true,
            api_url: "https://api.example.test".to_string(),
            app_url: "https://example.test".to_string(),
            cdn_url: "https://cdn.example.test".to_string(),
            bot_id: "01BOTID".to_string(),
            bot_token: STOAT_TOKEN.to_string(),
            reconcile_after_hours: 24,
        }
    }

    fn full_matrix() -> ApiImportMatrix {
        ApiImportMatrix {
            enabled: true,
            homeserver_url: "https://matrix.example.test".to_string(),
            bot_user_id: "@sloga-import:example.test".to_string(),
            access_token: MATRIX_TOKEN.to_string(),
            max_joins: 8,
        }
    }

    fn assert_stoat_defaults(stoat: &ApiImportBotSource) {
        assert!(!stoat.enabled);
        assert_eq!(stoat.api_url, "https://api.stoat.chat");
        assert_eq!(stoat.app_url, "https://stoat.chat");
        assert_eq!(stoat.cdn_url, "https://cdn.stoatusercontent.com");
        assert!(stoat.bot_id.is_empty());
        assert!(stoat.bot_token.is_empty());
        assert_eq!(stoat.reconcile_after_hours, 0);
    }

    fn assert_fluxer_defaults(fluxer: &ApiImportBotSource) {
        assert!(!fluxer.enabled);
        assert_eq!(fluxer.api_url, "https://api.fluxer.app");
        assert_eq!(fluxer.app_url, "https://fluxer.app");
        assert_eq!(fluxer.cdn_url, "https://fluxerusercontent.com");
        assert!(fluxer.bot_id.is_empty());
        assert!(fluxer.bot_token.is_empty());
    }

    fn assert_matrix_defaults(matrix: &ApiImportMatrix) {
        assert!(!matrix.enabled);
        assert!(matrix.homeserver_url.is_empty());
        assert!(matrix.bot_user_id.is_empty());
        assert!(matrix.access_token.is_empty());
        assert_eq!(matrix.max_joins, 8);
    }

    fn assert_import_defaults(import: &ApiImport) {
        assert!(import.challenge_secret.is_empty());
        assert!(!import.discord.enabled);
        assert_stoat_defaults(&import.stoat);
        assert_fluxer_defaults(&import.fluxer);
        assert_matrix_defaults(&import.matrix);
        assert!(!import.stoat_ready());
        assert!(!import.fluxer_ready());
        assert!(!import.matrix_ready());
        assert!(!import.any_enabled());
    }

    #[test]
    fn bot_source_ready_truth_table() {
        assert!(full_bot_source().ready(SECRET));

        // An empty challenge secret alone keeps a fully configured source off
        assert!(!full_bot_source().ready(""));

        type Clear = fn(&mut ApiImportBotSource);
        let required: [(&str, Clear); 5] = [
            ("enabled", |s| s.enabled = false),
            ("bot_id", |s| s.bot_id.clear()),
            ("bot_token", |s| s.bot_token.clear()),
            ("api_url", |s| s.api_url.clear()),
            ("cdn_url", |s| s.cdn_url.clear()),
        ];
        for (name, clear) in required {
            let mut source = full_bot_source();
            clear(&mut source);
            assert!(!source.ready(SECRET), "ready() without {name}");
        }

        // app_url only builds the add-bot link; the read path never uses it
        let mut source = full_bot_source();
        source.app_url.clear();
        assert!(source.ready(SECRET));

        assert!(!ApiImportBotSource::default().ready(SECRET));
    }

    #[test]
    fn matrix_ready_truth_table() {
        assert!(full_matrix().ready(SECRET));
        assert!(!full_matrix().ready(""));

        type Clear = fn(&mut ApiImportMatrix);
        let required: [(&str, Clear); 4] = [
            ("enabled", |m| m.enabled = false),
            ("homeserver_url", |m| m.homeserver_url.clear()),
            ("bot_user_id", |m| m.bot_user_id.clear()),
            ("access_token", |m| m.access_token.clear()),
        ];
        for (name, clear) in required {
            let mut matrix = full_matrix();
            clear(&mut matrix);
            assert!(!matrix.ready(SECRET), "ready() without {name}");
        }

        // The join budget is not a readiness key
        let mut matrix = full_matrix();
        matrix.max_joins = 0;
        assert!(matrix.ready(SECRET));

        assert!(!ApiImportMatrix::default().ready(SECRET));
    }

    /// The per-source helpers pass the shared secret, and only their own source
    #[test]
    fn source_helpers_use_the_shared_secret() {
        let mut import = ApiImport {
            stoat: full_bot_source(),
            fluxer: full_bot_source(),
            matrix: full_matrix(),
            ..Default::default()
        };
        assert!(!import.stoat_ready());
        assert!(!import.fluxer_ready());
        assert!(!import.matrix_ready());

        import.challenge_secret = SECRET.to_string();
        assert!(import.stoat_ready());
        assert!(import.fluxer_ready());
        assert!(import.matrix_ready());

        import.stoat.enabled = false;
        assert!(!import.stoat_ready());
        assert!(import.fluxer_ready());
        assert!(import.matrix_ready());

        import.fluxer.bot_token.clear();
        assert!(!import.fluxer_ready());
        assert!(import.matrix_ready());

        import.matrix.access_token.clear();
        assert!(!import.matrix_ready());
    }

    /// Enabled flags only: readiness is re-checked per job kind in crond
    #[test]
    fn any_enabled_reads_the_flags_only() {
        assert!(!ApiImport::default().any_enabled());

        type Enable = fn(&mut ApiImport);
        let flags: [(&str, Enable); 4] = [
            ("discord", |i| i.discord.enabled = true),
            ("stoat", |i| i.stoat.enabled = true),
            ("fluxer", |i| i.fluxer.enabled = true),
            ("matrix", |i| i.matrix.enabled = true),
        ];
        for (name, enable) in flags {
            let mut import = ApiImport::default();
            enable(&mut import);
            assert!(import.any_enabled(), "any_enabled() missed {name}");
            // No keys and no secret: on, but not ready
            assert!(!import.stoat_ready());
            assert!(!import.fluxer_ready());
            assert!(!import.matrix_ready());
        }
    }

    #[test]
    fn hand_written_default_has_the_planned_values() {
        assert_import_defaults(&ApiImport::default());
    }

    /// The embedded tables must not drift from the code defaults
    #[test]
    fn embedded_tables_match_the_code_defaults() {
        let settings = settings(bundled());
        assert_import_defaults(&settings.api.import);
    }

    /// A config with no import tables at all, and partial tables (what an
    /// overrides file holds), still deserialize with the planned defaults
    #[test]
    fn missing_and_partial_tables_take_the_defaults() {
        let empty: ApiImport = Config::builder()
            .build()
            .expect("an empty config builds")
            .try_deserialize()
            .expect("an empty table must deserialize");
        assert_import_defaults(&empty);

        let partial: ApiImport = Config::builder()
            .add_source(File::from_str(
                "[matrix]\nenabled = true\n[stoat]\nbot_id = \"x\"\n",
                FileFormat::Toml,
            ))
            .build()
            .expect("a partial config builds")
            .try_deserialize()
            .expect("partial tables must deserialize");
        assert!(partial.matrix.enabled);
        assert_eq!(partial.matrix.max_joins, 8);
        // A partial table without the baked file has no URLs, so the source
        // can never be ready from it alone
        assert_eq!(partial.stoat.bot_id, "x");
        assert!(partial.stoat.api_url.is_empty());
        // A table that leaves the reconcile out (heart1's today) gets it off
        assert_eq!(partial.stoat.reconcile_after_hours, 0);
        assert_fluxer_defaults(&partial.fluxer);
    }

    /// The operator turns the bot reconcile on (and picks its grace) in the
    /// overrides of the one deployment that owns the bot
    #[test]
    fn overrides_set_the_reconcile_grace() {
        for (value, expected) in [(0, 0), (24, 24), (6, 6)] {
            let overrides = format!("[api.import.stoat]\nreconcile_after_hours = {value}\n");
            let settings =
                settings(bundled().add_source(File::from_str(&overrides, FileFormat::Toml)));
            assert_eq!(settings.api.import.stoat.reconcile_after_hours, expected);
            assert_eq!(settings.api.import.fluxer.reconcile_after_hours, 0);
        }
    }

    /// Overrides on top of the baked file: the operator sets only the secrets
    /// and ids, and the baked public URLs survive the merge
    #[test]
    fn overrides_make_a_source_ready_and_keep_the_baked_urls() {
        let overrides = format!(
            "[api.import]\nchallenge_secret = \"{SECRET}\"\n\
             [api.import.stoat]\nenabled = true\nbot_id = \"01BOTID\"\nbot_token = \"{STOAT_TOKEN}\"\n"
        );
        let settings = settings(bundled().add_source(File::from_str(&overrides, FileFormat::Toml)));
        let import = &settings.api.import;

        assert!(import.stoat_ready());
        assert_eq!(import.stoat.api_url, "https://api.stoat.chat");
        assert_eq!(import.stoat.cdn_url, "https://cdn.stoatusercontent.com");
        assert_eq!(import.stoat.reconcile_after_hours, 0);
        assert!(!import.fluxer_ready());
        assert!(!import.matrix_ready());
        assert!(import.any_enabled());
    }

    /// The documented env form (double underscores) reaches the nested keys.
    /// Supplied in-process, as CONFIG_BUILDER reads it.
    #[test]
    fn environment_override_reaches_the_tables() {
        let vars = HashMap::from([
            (
                "REVOLT__API__IMPORT__CHALLENGE_SECRET".to_owned(),
                SECRET.to_owned(),
            ),
            (
                "REVOLT__API__IMPORT__MATRIX__ENABLED".to_owned(),
                "true".to_owned(),
            ),
            (
                "REVOLT__API__IMPORT__MATRIX__MAX_JOINS".to_owned(),
                "3".to_owned(),
            ),
        ]);

        let settings = settings(
            bundled().add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(vars)),
            ),
        );
        let import = &settings.api.import;

        assert!(
            import.challenge_secret == SECRET,
            "challenge_secret not loaded"
        );
        assert!(import.matrix.enabled);
        assert_eq!(import.matrix.max_joins, 3);
        // Enabled with no bot keys is still not ready
        assert!(!import.matrix_ready());
    }

    #[test]
    fn debug_never_prints_the_import_secrets() {
        let overrides = format!(
            "[api.import]\nchallenge_secret = \"{SECRET}\"\n\
             [api.import.discord]\nbot_token = \"{DISCORD_TOKEN}\"\n\
             [api.import.stoat]\nbot_token = \"{STOAT_TOKEN}\"\n\
             [api.import.fluxer]\nbot_token = \"{FLUXER_TOKEN}\"\n\
             [api.import.matrix]\naccess_token = \"{MATRIX_TOKEN}\"\n"
        );
        let settings = settings(bundled().add_source(File::from_str(&overrides, FileFormat::Toml)));

        // The values really loaded, or the absence below proves nothing
        let import = &settings.api.import;
        assert!(
            import.challenge_secret == SECRET,
            "challenge_secret not loaded"
        );
        assert!(
            import.discord.bot_token == DISCORD_TOKEN,
            "discord token not loaded"
        );
        assert!(
            import.stoat.bot_token == STOAT_TOKEN,
            "stoat token not loaded"
        );
        assert!(
            import.fluxer.bot_token == FLUXER_TOKEN,
            "fluxer token not loaded"
        );
        assert!(
            import.matrix.access_token == MATRIX_TOKEN,
            "matrix token not loaded"
        );

        // `init()` prints the whole Settings at boot
        let debug = format!("{settings:?}");
        for (name, secret) in [
            ("challenge_secret", SECRET),
            ("discord bot_token", DISCORD_TOKEN),
            ("stoat bot_token", STOAT_TOKEN),
            ("fluxer bot_token", FLUXER_TOKEN),
            ("matrix access_token", MATRIX_TOKEN),
        ] {
            assert!(!debug.contains(secret), "Settings Debug leaks {name}");
        }

        let debug = format!("{import:?}");
        assert!(debug.contains(r#"challenge_secret: "<redacted>""#));
        assert_eq!(debug.matches(r#"bot_token: "<redacted>""#).count(), 3);
        assert!(debug.contains(r#"access_token: "<redacted>""#));
        // Non-secret fields still print
        assert!(debug.contains(r#"api_url: "https://api.stoat.chat""#));
        assert!(debug.contains("max_joins: 8"));
    }
}

// The Blizzard secret and the internal key must never reach a Debug string.
// Failures print no formatted output, by convention.
#[cfg(test)]
mod gamedata_debug_tests {
    use config::{Config, File, FileFormat};

    use super::{ApiGamedata, Settings};

    const SECRET: &str = "la1FakeBlizzardSecretNotARealOne";
    const INTERNAL: &str = "la1FakeInternalKeyNotARealOne";

    #[test]
    fn debug_redacts_secret_and_internal_key() {
        let gamedata = ApiGamedata {
            blizzard_client_id: "la1-client-id".into(),
            blizzard_client_secret: SECRET.into(),
            internal_key: INTERNAL.into(),
            internal_january: "http://127.0.0.1:14705".into(),
            ..ApiGamedata::default()
        };
        let printed = format!("{gamedata:?}");
        let pretty = format!("{gamedata:#?}");
        assert!(!printed.contains(SECRET), "blizzard_client_secret printed");
        assert!(!printed.contains(INTERNAL), "internal_key printed");
        assert!(!pretty.contains(SECRET), "blizzard_client_secret printed (pretty)");
        assert!(!pretty.contains(INTERNAL), "internal_key printed (pretty)");
        assert!(printed.contains("la1-client-id"), "non-secret field missing");
        assert!(
            printed.contains(r#"internal_january: "http://127.0.0.1:14705""#),
            "internal_january missing"
        );
        assert_eq!(printed.matches("<redacted>").count(), 2);
    }

    #[test]
    fn bundled_defaults_match_default_impl() {
        let settings: Settings = Config::builder()
            .add_source(File::from_str(include_str!("../Revolt.toml"), FileFormat::Toml))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        let bundled = settings.api.gamedata;
        let default = ApiGamedata::default();
        assert!(bundled.blizzard_client_id.is_empty());
        assert!(bundled.blizzard_client_secret.is_empty());
        assert!(bundled.internal_key.is_empty());
        assert!(bundled.internal_january.is_empty());
        assert_eq!(bundled.steam_store_window_secs, default.steam_store_window_secs);
        assert_eq!(bundled.steam_store_embed_budget, default.steam_store_embed_budget);
        assert_eq!(
            bundled.steam_store_interactive_budget,
            default.steam_store_interactive_budget
        );
        assert_eq!(bundled.steam_news_per_window, default.steam_news_per_window);
        assert_eq!(bundled.blizzard_per_second, default.blizzard_per_second);
    }
}

// Built from in-process sources only, never the cached `config()`. Secrets are
// fake, and leak checks use `assert!` so a failure prints no values.
#[cfg(test)]
mod payments_config_tests {
    use std::collections::HashMap;

    use config::{Config, Environment, File, FileFormat};

    use super::{ApiStripe, FeaturePayments, Settings, CIPHER_BLOCKED_COUNTRIES_DEFAULT};

    const SECRET_KEY: &str = "sk_test_w1cfgFakeSecretKeyNotARealKey";
    const WEBHOOK_SECRET: &str = "whsec_w1cfgFakeWebhookSecretNotReal";

    /// The embedded Revolt.toml with `[features.payments]` and `[api.stripe]`
    /// removed, standing in for a config that never mentions either
    fn embedded_without_payments() -> String {
        let mut skipping = false;
        include_str!("../Revolt.toml")
            .lines()
            .filter(|line| {
                let line = line.trim_start();
                if line.starts_with('[') {
                    skipping = line == "[features.payments]" || line == "[api.stripe]";
                }
                !skipping
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn assert_payments_defaults(payments: &FeaturePayments) {
        assert!(!payments.enabled);
        assert!(!payments.cipher_sales_open);
        assert_eq!(payments.cipher_cap, 1000);
        assert_eq!(payments.cipher_sales_close_at, "");
        assert_eq!(
            payments.cipher_blocked_countries,
            CIPHER_BLOCKED_COUNTRIES_DEFAULT
                .map(str::to_string)
                .to_vec()
        );
    }

    /// The default list is the 27 EU member states plus the UK, each once
    #[test]
    fn blocked_countries_default_is_the_eu_and_the_uk() {
        let mut codes = CIPHER_BLOCKED_COUNTRIES_DEFAULT.to_vec();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), 28);
        assert!(codes
            .iter()
            .all(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase())));
        for code in ["DE", "FR", "IE", "NL", "GB"] {
            assert!(codes.contains(&code), "{code} is missing");
        }
        // Not EU members, or not ISO 3166-1 alpha-2 (UK, EL)
        for code in ["US", "CH", "NO", "IS", "UK", "EL"] {
            assert!(!codes.contains(&code), "{code} must not be listed");
        }
    }

    fn assert_stripe_defaults(stripe: &ApiStripe) {
        assert!(stripe.secret_key.is_empty());
        assert!(stripe.webhook_secret.is_empty());
        assert!(!stripe.expect_livemode);
        assert_eq!(
            stripe.success_url_web,
            "https://app.sloga.gg/settings?cipher=success"
        );
        assert_eq!(
            stripe.cancel_url_web,
            "https://app.sloga.gg/settings?cipher=cancel"
        );
        assert_eq!(stripe.success_url_shell, "https://sloga.gg/cipher/thanks/");
        assert_eq!(stripe.cancel_url_shell, "https://sloga.gg/cipher/");
        assert_eq!(stripe.tolerance_secs, 300);
    }

    #[test]
    fn hand_written_defaults_have_the_planned_values() {
        assert_payments_defaults(&FeaturePayments::default());
        assert_stripe_defaults(&ApiStripe::default());
    }

    /// The embedded tables must not drift from the code defaults
    #[test]
    fn embedded_tables_match_the_code_defaults() {
        let settings: Settings = Config::builder()
            .add_source(File::from_str(
                include_str!("../Revolt.toml"),
                FileFormat::Toml,
            ))
            .build()
            .expect("the embedded Revolt.toml builds")
            .try_deserialize()
            .expect("the embedded Revolt.toml deserializes");

        assert_payments_defaults(&settings.features.payments);
        assert_stripe_defaults(&settings.api.stripe);
    }

    #[test]
    fn missing_tables_take_the_defaults() {
        let config = Config::builder()
            .add_source(File::from_str(
                &embedded_without_payments(),
                FileFormat::Toml,
            ))
            .build()
            .expect("the stripped config builds");

        // The tables must really be gone, or this test proves nothing
        assert!(config.get_table("features.payments").is_err());
        assert!(config.get_table("api.stripe").is_err());
        // ...and nothing else went with them
        assert!(config.get_table("features.antispam").is_ok());
        assert!(config.get_table("api.kofi").is_ok());

        let settings: Settings = config
            .try_deserialize()
            .expect("a config without the payments tables must deserialize");

        assert_payments_defaults(&settings.features.payments);
        assert_stripe_defaults(&settings.api.stripe);
    }

    /// An overrides-less install whose Revolt.toml predates `[api.stripe]`:
    /// the section is optional (`#[serde(default)]` on `Api.stripe`), so the
    /// whole config still loads, with the Stripe defaults. Without the
    /// attribute every process fails to start on "missing field `stripe`".
    #[test]
    fn missing_stripe_table_alone_takes_the_defaults() {
        let mut skipping = false;
        let stripped = include_str!("../Revolt.toml")
            .lines()
            .filter(|line| {
                let line = line.trim_start();
                if line.starts_with('[') {
                    skipping = line == "[api.stripe]";
                }
                !skipping
            })
            .collect::<Vec<_>>()
            .join("\n");

        let config = Config::builder()
            .add_source(File::from_str(&stripped, FileFormat::Toml))
            .build()
            .expect("the stripped config builds");

        // Only [api.stripe] is gone, or this test proves nothing
        assert!(config.get_table("api.stripe").is_err());
        assert!(config.get_table("features.payments").is_ok());
        assert!(config.get_table("api.gamedata").is_ok());

        let settings: Settings = config
            .try_deserialize()
            .expect("a config without [api.stripe] must deserialize");

        let stripe = &settings.api.stripe;
        assert_stripe_defaults(stripe);
        let defaults = ApiStripe::default();
        assert_eq!(stripe.secret_key, defaults.secret_key);
        assert_eq!(stripe.webhook_secret, defaults.webhook_secret);
        assert_eq!(stripe.expect_livemode, defaults.expect_livemode);
        assert_eq!(stripe.tolerance_secs, defaults.tolerance_secs);
    }

    /// `Features.payments` is optional the same way
    #[test]
    fn missing_payments_table_alone_takes_the_defaults() {
        let mut skipping = false;
        let stripped = include_str!("../Revolt.toml")
            .lines()
            .filter(|line| {
                let line = line.trim_start();
                if line.starts_with('[') {
                    skipping = line == "[features.payments]";
                }
                !skipping
            })
            .collect::<Vec<_>>()
            .join("\n");

        let config = Config::builder()
            .add_source(File::from_str(&stripped, FileFormat::Toml))
            .build()
            .expect("the stripped config builds");
        assert!(config.get_table("features.payments").is_err());
        assert!(config.get_table("api.stripe").is_ok());

        let settings: Settings = config
            .try_deserialize()
            .expect("a config without [features.payments] must deserialize");
        assert_payments_defaults(&settings.features.payments);
    }

    /// An overrides file replaces the whole blocked list (an empty one
    /// blocks nothing); one that does not set it keeps the default
    #[test]
    fn overrides_replace_the_blocked_countries() {
        let layered = |overrides: &str| -> Vec<String> {
            let settings: Settings = Config::builder()
                .add_source(File::from_str(
                    include_str!("../Revolt.toml"),
                    FileFormat::Toml,
                ))
                .add_source(File::from_str(overrides, FileFormat::Toml))
                .build()
                .expect("the layered config builds")
                .try_deserialize()
                .expect("the layered config deserializes");
            settings.features.payments.cipher_blocked_countries
        };

        assert_eq!(
            layered("[features.payments]\ncipher_blocked_countries = []\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            layered("[features.payments]\ncipher_blocked_countries = [\"DE\", \"US\"]\n"),
            ["DE", "US"]
        );
        assert_eq!(
            layered("[features.payments]\nenabled = true\n"),
            CIPHER_BLOCKED_COUNTRIES_DEFAULT
                .map(str::to_string)
                .to_vec()
        );
    }

    /// The blocked list from the environment: one comma-separated string,
    /// each entry trimmed. An empty entry is kept for the payments config
    /// to refuse, never dropped.
    #[test]
    fn environment_sets_the_blocked_countries_as_a_comma_separated_string() {
        let from_env = |value: &str| -> Vec<String> {
            let settings: Settings = Config::builder()
                .add_source(File::from_str(
                    include_str!("../Revolt.toml"),
                    FileFormat::Toml,
                ))
                .add_source(
                    Environment::with_prefix("REVOLT")
                        .separator("__")
                        .source(Some(
                            [(
                                "REVOLT__FEATURES__PAYMENTS__CIPHER_BLOCKED_COUNTRIES".to_string(),
                                value.to_string(),
                            )]
                            .into(),
                        )),
                )
                .build()
                .expect("the config builds")
                .try_deserialize()
                .expect("the config deserializes");
            settings.features.payments.cipher_blocked_countries
        };

        assert_eq!(from_env("DE,FR"), ["DE", "FR"]);
        assert_eq!(from_env(" DE , US "), ["DE", "US"]);
        assert_eq!(from_env("GB"), ["GB"]);
        assert_eq!(from_env("DE,"), ["DE", ""]);
        assert_eq!(from_env(""), [""]);
    }

    /// The documented env form (double underscores) reaches the nested keys
    #[test]
    fn environment_override_reaches_the_tables() {
        let vars: HashMap<String, String> = [
            ("REVOLT__FEATURES__PAYMENTS__ENABLED", "true"),
            ("REVOLT__FEATURES__PAYMENTS__CIPHER_CAP", "250"),
            ("REVOLT__API__STRIPE__WEBHOOK_SECRET", WEBHOOK_SECRET),
            ("REVOLT__API__STRIPE__EXPECT_LIVEMODE", "true"),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .into();

        let settings: Settings = Config::builder()
            .add_source(File::from_str(
                include_str!("../Revolt.toml"),
                FileFormat::Toml,
            ))
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(vars)),
            )
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes");

        let payments = &settings.features.payments;
        assert!(payments.enabled);
        assert_eq!(payments.cipher_cap, 250);
        assert!(!payments.cipher_sales_open);

        let stripe = &settings.api.stripe;
        assert!(
            stripe.webhook_secret == WEBHOOK_SECRET,
            "webhook_secret did not take the override"
        );
        assert!(stripe.expect_livemode);
        assert!(stripe.secret_key.is_empty());
        assert_eq!(stripe.tolerance_secs, 300);
    }

    /// The test config layered on top, as CONFIG_BUILDER does under TEST_DB
    #[test]
    fn test_config_enables_payments_with_dummy_secrets() {
        let settings: Settings = Config::builder()
            .add_source(File::from_str(
                include_str!("../Revolt.toml"),
                FileFormat::Toml,
            ))
            .add_source(File::from_str(
                include_str!("../Revolt.test.toml"),
                FileFormat::Toml,
            ))
            .build()
            .expect("the test config builds")
            .try_deserialize()
            .expect("the test config deserializes");

        let payments = &settings.features.payments;
        assert!(payments.enabled);
        assert!(payments.cipher_sales_open);
        assert_eq!(payments.cipher_cap, 1000);
        assert_eq!(settings.api.stripe.secret_key, "sk_test_dummy");
        assert_eq!(settings.api.stripe.webhook_secret, "whsec_test_dummy");
    }

    #[test]
    fn stripe_debug_redacts_the_secrets_only() {
        let stripe = ApiStripe {
            secret_key: SECRET_KEY.to_string(),
            webhook_secret: WEBHOOK_SECRET.to_string(),
            ..Default::default()
        };

        let debug = format!("{stripe:?}");
        assert!(
            !debug.contains(SECRET_KEY),
            "ApiStripe Debug leaks secret_key"
        );
        assert!(
            !debug.contains(WEBHOOK_SECRET),
            "ApiStripe Debug leaks webhook_secret"
        );
        assert_eq!(
            debug,
            r#"ApiStripe { secret_key: "<redacted>", webhook_secret: "<redacted>", expect_livemode: false, success_url_web: "https://app.sloga.gg/settings?cipher=success", cancel_url_web: "https://app.sloga.gg/settings?cipher=cancel", success_url_shell: "https://sloga.gg/cipher/thanks/", cancel_url_shell: "https://sloga.gg/cipher/", tolerance_secs: 300, automatic_tax: false }"#
        );

        // Empty secrets say so, so a missing override is visible in the dump
        let debug = format!("{:?}", ApiStripe::default());
        assert!(debug.contains(r#"secret_key: "<unset>""#));
        assert!(debug.contains(r#"webhook_secret: "<unset>""#));
    }

    /// Nested in Settings, the way `init()` prints it
    #[test]
    fn settings_debug_never_prints_a_stripe_secret() {
        let overrides = format!(
            "[api.stripe]\nsecret_key = \"{SECRET_KEY}\"\nwebhook_secret = \"{WEBHOOK_SECRET}\"\n"
        );
        let settings: Settings = Config::builder()
            .add_source(File::from_str(
                include_str!("../Revolt.toml"),
                FileFormat::Toml,
            ))
            .add_source(File::from_str(&overrides, FileFormat::Toml))
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes");

        // The secrets really did deserialize, or the assertions below prove nothing
        assert!(
            settings.api.stripe.secret_key == SECRET_KEY,
            "secret_key not loaded"
        );
        assert!(
            settings.api.stripe.webhook_secret == WEBHOOK_SECRET,
            "webhook_secret not loaded"
        );

        let debug = format!("{settings:?}");
        assert!(
            !debug.contains(SECRET_KEY),
            "Settings Debug leaks secret_key"
        );
        assert!(
            !debug.contains(WEBHOOK_SECRET),
            "Settings Debug leaks webhook_secret"
        );
    }
}

// Built from in-process sources only, never the cached `config()`, so no
// local Revolt.overrides.toml or environment variable can skew the result.
// `ProtectionFeatures` holds no secrets and has no PartialEq, so whole values
// are compared through their Debug output.
#[cfg(test)]
mod prot_config_tests {
    use std::collections::HashMap;

    use config::{Config, ConfigError, Environment, File, FileFormat};

    use super::{
        FeaturePayments, ProtPackConfig, ProtTierCosts, ProtectionFeatures, Settings,
        CIPHER_BLOCKED_COUNTRIES_DEFAULT, PROT_BLOCKED_COUNTRIES_DEFAULT,
    };

    /// The embedded Revolt.toml with each overlay layered on top, in order
    fn layered(overlays: &[&str]) -> Result<Settings, ConfigError> {
        let embedded = File::from_str(include_str!("../Revolt.toml"), FileFormat::Toml);
        let mut builder = Config::builder().add_source(embedded);
        for overlay in overlays {
            builder = builder.add_source(File::from_str(overlay, FileFormat::Toml));
        }
        builder.build()?.try_deserialize()
    }

    fn settings(overlays: &[&str]) -> Settings {
        layered(overlays).expect("the layered config deserializes")
    }

    fn pack(id: &str, cents: i64, prot: i64) -> ProtPackConfig {
        ProtPackConfig {
            id: id.to_string(),
            cents,
            prot,
        }
    }

    fn default_packs() -> Vec<ProtPackConfig> {
        vec![
            pack("p5", 500, 500),
            pack("p10", 1000, 1000),
            pack("p25", 2500, 2600),
            pack("p50", 5000, 5300),
            pack("p100", 10000, 11000),
        ]
    }

    fn assert_protection_defaults(protection: &ProtectionFeatures) {
        assert!(!protection.enabled);
        assert!(!protection.self_serve_enabled);
        assert!(!protection.burn_enabled);
        assert!(!protection.deletion_enabled);
        assert!(!protection.cipher_grants_enabled);
        assert_eq!(
            protection.channel_daily_cost,
            ProtTierCosts {
                t10: 40,
                t25: 90,
                t50: 160,
                t100: 280,
            }
        );
        assert_eq!(
            protection.server_daily_cost,
            ProtTierCosts {
                t10: 60,
                t25: 135,
                t50: 240,
                t100: 420,
            }
        );
        assert_eq!(protection.grace_days, 5);
        assert_eq!(protection.freeze_days, 25);
        assert_eq!(protection.final_warning_day, 20);
        assert_eq!(protection.warn_days, [7, 3, 1]);
        assert_eq!(protection.min_reactivation_days, 1);
        assert_eq!(protection.launch_goal_deadline_days, 30);
        assert_eq!(protection.launch_window_days, 7);
        assert_eq!(protection.launch_seat_window_days, 7);
        assert_eq!(protection.min_contribution, 50);
        assert_eq!(protection.min_launch_goal_days, 30);
        assert_eq!(protection.withdraw_cutoff_hours, 48);
        assert_eq!(protection.contribute_hold_hours, 72);
        assert_eq!(protection.wallet_cap, 100000);
    }

    fn assert_prot_payments_defaults(payments: &FeaturePayments) {
        assert!(!payments.prot_sales_open);
        assert_eq!(payments.prot_packs, default_packs());
        assert_eq!(payments.prot_exact_min_cents, 50);
        assert_eq!(payments.prot_exact_max_cents, 50000);
        assert_eq!(
            payments.prot_blocked_countries,
            PROT_BLOCKED_COUNTRIES_DEFAULT.map(str::to_string).to_vec()
        );
        assert_eq!(
            payments.prot_success_url,
            "https://app.sloga.gg/settings?prot=success"
        );
        assert_eq!(
            payments.prot_cancel_url,
            "https://app.sloga.gg/settings?prot=cancel"
        );
        assert_eq!(
            payments.prot_shell_return_url,
            "https://sloga.gg/prot/thanks/"
        );
    }

    #[test]
    fn hand_written_prot_defaults_have_the_planned_values() {
        assert_protection_defaults(&ProtectionFeatures::default());
        assert_protection_defaults(&super::BoostFeatures::default().protection);
        assert_prot_payments_defaults(&FeaturePayments::default());
    }

    /// The default packs pass the rules the payments config enforces: ids
    /// unique "p" + digits, at least Stripe's 50 cents, never fewer Prot than
    /// cents, and within the pay-exact ceiling
    #[test]
    fn default_packs_are_well_formed() {
        let payments = FeaturePayments::default();
        let mut seen: Vec<&str> = Vec::new();
        for p in &payments.prot_packs {
            assert!(!seen.contains(&p.id.as_str()), "{} repeats", p.id);
            seen.push(&p.id);

            let digits = p.id.strip_prefix('p').expect("ids start with p");
            assert!(
                !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()),
                "{} is not p + digits",
                p.id
            );
            assert!(p.cents >= 50, "{} costs under 50 cents", p.id);
            assert!(p.prot >= p.cents, "{} credits less than it costs", p.id);
            assert!(
                p.cents <= payments.prot_exact_max_cents,
                "{} costs more than the pay-exact ceiling",
                p.id
            );
        }
        assert_eq!(seen.len(), 5);
    }

    /// The embedded tables must not drift from the code defaults, and the
    /// protection table stays commented out (its defaults live in code)
    #[test]
    fn embedded_tables_match_the_code_defaults() {
        let config = Config::builder()
            .add_source(File::from_str(
                include_str!("../Revolt.toml"),
                FileFormat::Toml,
            ))
            .build()
            .expect("the embedded Revolt.toml builds");
        assert!(config.get_table("features.boosts.protection").is_err());

        let settings: Settings = config
            .try_deserialize()
            .expect("the embedded Revolt.toml deserializes");
        assert_protection_defaults(&settings.features.boosts.protection);
        assert_prot_payments_defaults(&settings.features.payments);
    }

    /// The commented `[features.boosts.protection]` block in Revolt.toml,
    /// uncommented, parses to exactly the code defaults, so the documented
    /// values cannot drift
    #[test]
    fn documented_protection_block_matches_the_code_defaults() {
        let block = include_str!("../Revolt.toml")
            .lines()
            .skip_while(|line| *line != "# [features.boosts.protection]")
            .take_while(|line| line.starts_with('#'))
            .map(|line| line.trim_start_matches('#').trim_start())
            .collect::<Vec<_>>()
            .join("\n");

        // Every key is in the block, or the comparison below proves little
        let documented = block.lines().filter(|line| line.contains(" = ")).count();
        assert_eq!(documented, 21, "the documented block lists every key");

        let protection = settings(&[block.as_str()]).features.boosts.protection;
        let expected = ProtectionFeatures::default();
        assert_eq!(format!("{protection:?}"), format!("{expected:?}"));
    }

    /// The test config turns on `enabled` and `prot_sales_open` only:
    /// `cipher_grants_enabled` stays off, so the Cipher tests never post Prot
    #[test]
    fn test_config_turns_on_prot_and_prot_sales_only() {
        let settings = settings(&[include_str!("../Revolt.test.toml")]);

        let protection = &settings.features.boosts.protection;
        assert!(protection.enabled);
        assert!(!protection.cipher_grants_enabled);
        let expected = ProtectionFeatures {
            enabled: true,
            self_serve_enabled: true,
            ..Default::default()
        };
        assert_eq!(format!("{protection:?}"), format!("{expected:?}"));
        assert!(!settings.features.boosts.enabled);

        let payments = &settings.features.payments;
        assert!(payments.prot_sales_open);
        assert_eq!(payments.prot_packs, default_packs());
        assert_eq!(
            payments.prot_blocked_countries,
            PROT_BLOCKED_COUNTRIES_DEFAULT.map(str::to_string).to_vec()
        );
    }

    /// The Prot default is the Cipher list plus Norway, Iceland and
    /// Liechtenstein, each code once; widening it must not touch Cipher's
    #[test]
    fn prot_blocked_countries_default_adds_the_rest_of_the_eea() {
        assert_eq!(
            PROT_BLOCKED_COUNTRIES_DEFAULT[..28],
            CIPHER_BLOCKED_COUNTRIES_DEFAULT
        );
        assert_eq!(PROT_BLOCKED_COUNTRIES_DEFAULT[28..], ["NO", "IS", "LI"]);
        let mut codes = PROT_BLOCKED_COUNTRIES_DEFAULT.to_vec();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), 31);
        for code in ["US", "CH", "UK", "EL"] {
            assert!(!codes.contains(&code), "{code} must not be listed");
        }

        // Cipher keeps the 27 EU member states and the UK, in code and in
        // the embedded Revolt.toml
        let cipher = [
            "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE",
            "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE", "GB",
        ]
        .map(str::to_string)
        .to_vec();
        assert_eq!(FeaturePayments::default().cipher_blocked_countries, cipher);
        assert_eq!(
            settings(&[]).features.payments.cipher_blocked_countries,
            cipher
        );
    }

    /// Prot keeps its own flags in both directions
    #[test]
    fn boosts_and_prot_switch_independently() {
        let boosts_on = settings(&["[features.boosts]\nenabled = true\n"]);
        assert!(boosts_on.features.boosts.enabled);
        assert_protection_defaults(&boosts_on.features.boosts.protection);

        let prot_on = settings(&["[features.boosts.protection]\nenabled = true\n"]);
        assert!(prot_on.features.boosts.protection.enabled);
        assert!(!prot_on.features.boosts.enabled);
        assert!(!prot_on.features.boosts.purchases_enabled);
        assert_eq!(prot_on.features.boosts.tier_thresholds, [2, 7, 14]);
    }

    /// An overrides file sets protection keys (the rest keep their defaults)
    /// and replaces the whole pack list
    #[test]
    fn overrides_set_the_prot_keys() {
        let overrides = r#"
[features.boosts.protection]
cipher_grants_enabled = true
channel_daily_cost = { 10 = 1, 25 = 2, 50 = 3, 100 = 4 }
warn_days = [2]
wallet_cap = 2500

[features.payments]
prot_sales_open = true
prot_packs = [{ id = "p7", cents = 700, prot = 750 }]
prot_blocked_countries = []
prot_shell_return_url = "https://example.test/prot/thanks/"
"#;
        let settings = settings(&[overrides]);

        let protection = &settings.features.boosts.protection;
        assert!(protection.cipher_grants_enabled);
        assert!(!protection.enabled);
        assert_eq!(
            protection.channel_daily_cost,
            ProtTierCosts {
                t10: 1,
                t25: 2,
                t50: 3,
                t100: 4,
            }
        );
        assert_eq!(
            protection.server_daily_cost,
            ProtectionFeatures::default().server_daily_cost
        );
        assert_eq!(protection.warn_days, [2]);
        assert_eq!(protection.wallet_cap, 2500);
        assert_eq!(protection.contribute_hold_hours, 72);

        let payments = &settings.features.payments;
        assert!(payments.prot_sales_open);
        assert_eq!(payments.prot_packs, [pack("p7", 700, 750)]);
        assert!(payments.prot_blocked_countries.is_empty());
        assert_eq!(
            payments.prot_shell_return_url,
            "https://example.test/prot/thanks/"
        );
        assert_eq!(
            payments.prot_success_url,
            "https://app.sloga.gg/settings?prot=success"
        );
        // The Cipher keys are untouched
        assert!(!payments.cipher_sales_open);
        assert_eq!(
            payments.cipher_blocked_countries,
            CIPHER_BLOCKED_COUNTRIES_DEFAULT
                .map(str::to_string)
                .to_vec()
        );
    }

    /// A cost table missing a tier fails the config instead of pricing that
    /// tier at zero; so does a pack missing a field
    #[test]
    fn partial_cost_tables_and_packs_fail_the_config() {
        let overlays = [
            "[features.boosts.protection]\nchannel_daily_cost = { 10 = 1 }\n",
            "[features.boosts.protection]\nserver_daily_cost = { 10 = 1, 25 = 2, 50 = 3 }\n",
            "[features.payments]\nprot_packs = [{ id = \"p7\", cents = 700 }]\n",
        ];
        for overlay in overlays {
            assert!(layered(&[overlay]).is_err(), "accepted: {overlay}");
        }
    }

    /// The documented env form (double underscores) reaches the nested keys,
    /// including a cost table given tier by tier
    #[test]
    fn environment_override_reaches_the_prot_keys() {
        // Each key is prefixed with REVOLT__FEATURES__
        let vars: HashMap<String, String> = [
            ("BOOSTS__PROTECTION__ENABLED", "true"),
            ("BOOSTS__PROTECTION__WALLET_CAP", "5000"),
            ("BOOSTS__PROTECTION__SERVER_DAILY_COST__10", "61"),
            ("BOOSTS__PROTECTION__SERVER_DAILY_COST__25", "136"),
            ("BOOSTS__PROTECTION__SERVER_DAILY_COST__50", "241"),
            ("BOOSTS__PROTECTION__SERVER_DAILY_COST__100", "421"),
            ("PAYMENTS__PROT_SALES_OPEN", "true"),
            ("PAYMENTS__PROT_EXACT_MAX_CENTS", "20000"),
            ("PAYMENTS__PROT_BLOCKED_COUNTRIES", "DE, FR"),
        ]
        .map(|(k, v)| (format!("REVOLT__FEATURES__{k}"), v.to_owned()))
        .into();

        let settings: Settings = Config::builder()
            .add_source(File::from_str(
                include_str!("../Revolt.toml"),
                FileFormat::Toml,
            ))
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(vars)),
            )
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes");

        let protection = &settings.features.boosts.protection;
        assert!(protection.enabled);
        assert!(!protection.cipher_grants_enabled);
        assert_eq!(protection.wallet_cap, 5000);
        assert_eq!(
            protection.server_daily_cost,
            ProtTierCosts {
                t10: 61,
                t25: 136,
                t50: 241,
                t100: 421,
            }
        );
        assert_eq!(
            protection.channel_daily_cost,
            ProtectionFeatures::default().channel_daily_cost
        );

        let payments = &settings.features.payments;
        assert!(payments.prot_sales_open);
        assert_eq!(payments.prot_exact_max_cents, 20000);
        assert_eq!(payments.prot_exact_min_cents, 50);
        assert_eq!(payments.prot_blocked_countries, ["DE", "FR"]);
        assert_eq!(payments.prot_packs, default_packs());
        assert!(!settings.features.boosts.enabled);
    }
}

// In-app Prot (S6): `[api.appstore]`, `[api.googleplay]` and the
// `prot_store_*` keys of `[features.payments]`. Built from in-process sources
// only, like the modules above. The two store structs have no PartialEq, and
// their Debug redacts the key, so whole values are compared through Debug
// with the keys checked separately.
#[cfg(test)]
mod prot_store_config_tests {
    use std::collections::HashMap;

    use config::{Config, ConfigError, Environment, File, FileFormat};

    use super::{ApiAppStore, ApiGooglePlay, FeaturePayments, ProtStoreProductConfig, Settings};

    const APPSTORE_KEY: &str = concat!(
        "-----BEGIN PRIVATE",
        " KEY-----s6w1L1aFakeAppStoreKeyNotARealKey-----END PRIVATE KEY-----"
    );
    const GOOGLEPLAY_KEY: &str = concat!(
        "-----BEGIN PRIVATE",
        " KEY-----s6w1L1aFakeGooglePlayKeyNotARealKey-----END PRIVATE KEY-----"
    );
    /// The distinctive middle of each key: a derived Debug escapes nothing in
    /// it, so its absence is the real proof
    const APPSTORE_KEY_BODY: &str = "s6w1L1aFakeAppStoreKeyNotARealKey";
    const GOOGLEPLAY_KEY_BODY: &str = "s6w1L1aFakeGooglePlayKeyNotARealKey";
    const G3_SHA256: &str = "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179";

    /// The embedded Revolt.toml with each overlay layered on top, in order
    fn layered(overlays: &[&str]) -> Result<Settings, ConfigError> {
        let embedded = File::from_str(include_str!("../Revolt.toml"), FileFormat::Toml);
        let mut builder = Config::builder().add_source(embedded);
        for overlay in overlays {
            builder = builder.add_source(File::from_str(overlay, FileFormat::Toml));
        }
        builder.build()?.try_deserialize()
    }

    fn settings(overlays: &[&str]) -> Settings {
        layered(overlays).expect("the layered config deserializes")
    }

    fn product(store: &str, product_id: &str, prot: i64) -> ProtStoreProductConfig {
        ProtStoreProductConfig {
            store: store.to_string(),
            product_id: product_id.to_string(),
            prot,
        }
    }

    /// Section 4 of the S6 contracts: five products, the same ids on both
    /// stores, crediting the web packs' Prot
    fn default_store_products() -> Vec<ProtStoreProductConfig> {
        let mut rows = Vec::new();
        for store in ["apple", "play"] {
            rows.push(product(store, "gg.sloga.prot.p5", 500));
            rows.push(product(store, "gg.sloga.prot.p10", 1000));
            rows.push(product(store, "gg.sloga.prot.p25", 2600));
            rows.push(product(store, "gg.sloga.prot.p50", 5300));
            rows.push(product(store, "gg.sloga.prot.p100", 11000));
        }
        rows
    }

    fn assert_appstore_defaults(appstore: &ApiAppStore) {
        assert!(appstore.issuer_id.is_empty());
        assert!(appstore.key_id.is_empty());
        assert!(appstore.private_key.is_empty());
        assert_eq!(appstore.bundle_id, "gg.sloga.app");
        assert_eq!(appstore.app_apple_id, 6809989506);
        assert_eq!(appstore.environment, "Production");
        assert_eq!(appstore.root_ca_g3_sha256, G3_SHA256);
    }

    fn assert_googleplay_defaults(googleplay: &ApiGooglePlay) {
        assert_eq!(googleplay.package_name, "gg.sloga.app");
        assert!(googleplay.client_email.is_empty());
        assert!(googleplay.private_key.is_empty());
        assert_eq!(googleplay.token_uri, "https://oauth2.googleapis.com/token");
        assert!(googleplay.pubsub_subscription.is_empty());
    }

    /// Both stores closed, crediting on, every list empty
    fn assert_store_payments_defaults(payments: &FeaturePayments) {
        assert!(!payments.prot_store_apple_open);
        assert!(!payments.prot_store_play_open);
        assert!(!payments.prot_store_credit_paused);
        assert_eq!(payments.prot_store_products, default_store_products());
        assert!(payments.prot_store_preview_user_ids.is_empty());
        assert!(payments.prot_store_test_user_ids.is_empty());
        assert_eq!(payments.prot_store_test_max_prot, 25000);
        assert!(!payments.prot_store_us_web_link);
        assert_eq!(payments.ops_alert_email, "");
    }

    /// The lines of one table of the embedded Revolt.toml, header excluded
    fn embedded_table(header: &str) -> String {
        let lines: Vec<&str> = include_str!("../Revolt.toml")
            .lines()
            .skip_while(|line| *line != header)
            .skip(1)
            .take_while(|line| !line.trim_start().starts_with('['))
            .collect();
        assert!(!lines.is_empty(), "{header} is missing from Revolt.toml");
        lines.join("\n")
    }

    fn keys_in(block: &str) -> usize {
        block
            .lines()
            .filter(|line| !line.trim_start().starts_with('#') && line.contains(" = "))
            .filter(|line| !line.trim_start().starts_with('{'))
            .count()
    }

    #[test]
    fn hand_written_store_defaults_ship_dark() {
        assert_appstore_defaults(&ApiAppStore::default());
        assert_googleplay_defaults(&ApiGooglePlay::default());
        assert_store_payments_defaults(&FeaturePayments::default());
    }

    /// The default table is the 10 rows of section 4: each (store, id) once,
    /// both stores carrying the same five ids, every amount one of the web
    /// packs and within 1..=100,000 (the bounds the payments config enforces)
    #[test]
    fn default_store_products_are_well_formed() {
        let payments = FeaturePayments::default();
        let rows = &payments.prot_store_products;
        assert_eq!(rows.len(), 10);

        let mut seen: Vec<(&str, &str)> = Vec::new();
        for row in rows {
            let key = (row.store.as_str(), row.product_id.as_str());
            assert!(!seen.contains(&key), "{key:?} repeats");
            seen.push(key);

            assert!(
                row.store == "apple" || row.store == "play",
                "{} is not a store",
                row.store
            );
            assert!(
                (1..=100_000).contains(&row.prot),
                "{key:?} credits {}",
                row.prot
            );
            let pack = row
                .product_id
                .strip_prefix("gg.sloga.prot.")
                .expect("ids are gg.sloga.prot.<pack>");
            let web = payments
                .prot_packs
                .iter()
                .find(|p| p.id == pack)
                .unwrap_or_else(|| panic!("{key:?} names no web pack"));
            assert_eq!(row.prot, web.prot, "{key:?} differs from the web pack");
        }

        let apple: Vec<&str> = rows
            .iter()
            .filter(|row| row.store == "apple")
            .map(|row| row.product_id.as_str())
            .collect();
        let play: Vec<&str> = rows
            .iter()
            .filter(|row| row.store == "play")
            .map(|row| row.product_id.as_str())
            .collect();
        assert_eq!(apple, play);
    }

    /// The embedded tables ship the same dark defaults as the code
    #[test]
    fn embedded_store_tables_match_the_code_defaults() {
        let config = Config::builder()
            .add_source(File::from_str(
                include_str!("../Revolt.toml"),
                FileFormat::Toml,
            ))
            .build()
            .expect("the embedded Revolt.toml builds");
        // The tables are really there, or this test only re-checks Default
        assert!(config.get_table("api.appstore").is_ok());
        assert!(config.get_table("api.googleplay").is_ok());

        let settings: Settings = config
            .try_deserialize()
            .expect("the embedded Revolt.toml deserializes");
        assert_appstore_defaults(&settings.api.appstore);
        assert_googleplay_defaults(&settings.api.googleplay);
        assert_store_payments_defaults(&settings.features.payments);
    }

    /// Each documented block, read on its own, parses to exactly the code
    /// defaults, and lists every key (a key missing from the block would
    /// silently take its default, so the count is what proves completeness)
    #[test]
    fn documented_store_blocks_match_the_code_defaults() {
        let block = embedded_table("[api.appstore]");
        assert_eq!(keys_in(&block), 7, "[api.appstore] lists every key");
        let appstore: ApiAppStore = Config::builder()
            .add_source(File::from_str(&block, FileFormat::Toml))
            .build()
            .expect("[api.appstore] builds")
            .try_deserialize()
            .expect("[api.appstore] deserializes");
        assert!(appstore.private_key.is_empty());
        assert_eq!(
            format!("{appstore:?}"),
            format!("{:?}", ApiAppStore::default())
        );

        let block = embedded_table("[api.googleplay]");
        assert_eq!(keys_in(&block), 5, "[api.googleplay] lists every key");
        let googleplay: ApiGooglePlay = Config::builder()
            .add_source(File::from_str(&block, FileFormat::Toml))
            .build()
            .expect("[api.googleplay] builds")
            .try_deserialize()
            .expect("[api.googleplay] deserializes");
        assert!(googleplay.private_key.is_empty());
        assert_eq!(
            format!("{googleplay:?}"),
            format!("{:?}", ApiGooglePlay::default())
        );

        // The store keys of [features.payments], from the first to the last
        let payments = embedded_table("[features.payments]");
        let block = payments
            .lines()
            .skip_while(|line| !line.starts_with("prot_store_apple_open = "))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(keys_in(&block), 9, "the store keys are all documented");
        let parsed: FeaturePayments = Config::builder()
            .add_source(File::from_str(&block, FileFormat::Toml))
            .build()
            .expect("the store keys build")
            .try_deserialize()
            .expect("the store keys deserialize");
        let expected = FeaturePayments::default();
        assert_eq!(parsed.prot_store_apple_open, expected.prot_store_apple_open);
        assert_eq!(parsed.prot_store_play_open, expected.prot_store_play_open);
        assert_eq!(
            parsed.prot_store_credit_paused,
            expected.prot_store_credit_paused
        );
        assert_eq!(parsed.prot_store_products, expected.prot_store_products);
        assert_eq!(
            parsed.prot_store_preview_user_ids,
            expected.prot_store_preview_user_ids
        );
        assert_eq!(
            parsed.prot_store_test_user_ids,
            expected.prot_store_test_user_ids
        );
        assert_eq!(
            parsed.prot_store_test_max_prot,
            expected.prot_store_test_max_prot
        );
        assert_eq!(
            parsed.prot_store_us_web_link,
            expected.prot_store_us_web_link
        );
        assert_eq!(parsed.ops_alert_email, expected.ops_alert_email);
    }

    /// A Revolt.toml without the two store tables still loads (`#[serde(default)]`
    /// on `Api.appstore` / `Api.googleplay`), unconfigured
    #[test]
    fn missing_store_tables_take_the_defaults() {
        let mut skipping = false;
        let stripped = include_str!("../Revolt.toml")
            .lines()
            .filter(|line| {
                let line = line.trim_start();
                if line.starts_with('[') {
                    skipping = line == "[api.appstore]" || line == "[api.googleplay]";
                }
                !skipping
            })
            .collect::<Vec<_>>()
            .join("\n");

        let config = Config::builder()
            .add_source(File::from_str(&stripped, FileFormat::Toml))
            .build()
            .expect("the stripped config builds");
        // Only the store tables are gone, or this test proves nothing
        assert!(config.get_table("api.appstore").is_err());
        assert!(config.get_table("api.googleplay").is_err());
        assert!(config.get_table("api.stripe").is_ok());
        assert!(config.get_table("features.payments").is_ok());

        let settings: Settings = config
            .try_deserialize()
            .expect("a config without the store tables must deserialize");
        assert_appstore_defaults(&settings.api.appstore);
        assert_googleplay_defaults(&settings.api.googleplay);
    }

    /// The test config opens both stores and sets no credentials (route tests
    /// use the managed store mocks)
    #[test]
    fn test_config_opens_both_stores_without_credentials() {
        let settings = settings(&[include_str!("../Revolt.test.toml")]);

        let payments = &settings.features.payments;
        assert!(payments.prot_store_apple_open);
        assert!(payments.prot_store_play_open);
        assert!(!payments.prot_store_credit_paused);
        assert!(!payments.prot_store_us_web_link);
        assert_eq!(payments.prot_store_products, default_store_products());
        assert!(payments.prot_store_preview_user_ids.is_empty());
        assert!(payments.prot_store_test_user_ids.is_empty());

        assert_appstore_defaults(&settings.api.appstore);
        assert_googleplay_defaults(&settings.api.googleplay);
    }

    /// An overrides file replaces the whole product table and sets the
    /// lists; the other store keys keep their defaults
    #[test]
    fn overrides_set_the_store_keys() {
        let overrides = r#"
[features.payments]
prot_store_play_open = true
prot_store_products = [{ store = "play", product_id = "gg.sloga.prot.p7", prot = 750 }]
prot_store_preview_user_ids = ["01PREVIEW"]
prot_store_test_user_ids = ["01TESTER1", "01TESTER2"]
ops_alert_email = "ops@example.test"

[api.googleplay]
pubsub_subscription = "projects/p/subscriptions/s"
"#;
        let settings = settings(&[overrides]);

        let payments = &settings.features.payments;
        assert!(payments.prot_store_play_open);
        assert!(!payments.prot_store_apple_open);
        assert_eq!(
            payments.prot_store_products,
            [product("play", "gg.sloga.prot.p7", 750)]
        );
        assert_eq!(payments.prot_store_preview_user_ids, ["01PREVIEW"]);
        assert_eq!(
            payments.prot_store_test_user_ids,
            ["01TESTER1", "01TESTER2"]
        );
        assert_eq!(payments.prot_store_test_max_prot, 25000);
        assert_eq!(payments.ops_alert_email, "ops@example.test");
        // The web packs are untouched
        assert_eq!(payments.prot_packs, FeaturePayments::default().prot_packs);

        let googleplay = &settings.api.googleplay;
        assert_eq!(googleplay.pubsub_subscription, "projects/p/subscriptions/s");
        assert_eq!(googleplay.package_name, "gg.sloga.app");
        assert_appstore_defaults(&settings.api.appstore);
    }

    /// A product row missing a field fails the config instead of crediting a
    /// default; the table's rules (ids, amounts, duplicates) are the payments
    /// config's to enforce
    #[test]
    fn partial_store_product_rows_fail_the_config() {
        let overlays = [
            "[features.payments]\nprot_store_products = [{ store = \"apple\", product_id = \"gg.sloga.prot.p5\" }]\n",
            "[features.payments]\nprot_store_products = [{ store = \"apple\", prot = 500 }]\n",
            "[features.payments]\nprot_store_products = [{ product_id = \"gg.sloga.prot.p5\", prot = 500 }]\n",
        ];
        for overlay in overlays {
            assert!(layered(&[overlay]).is_err(), "accepted: {overlay}");
        }
    }

    /// The documented env form (double underscores) reaches the store keys
    #[test]
    fn environment_override_reaches_the_store_keys() {
        let vars: HashMap<String, String> = [
            ("REVOLT__API__APPSTORE__KEY_ID", "S6W1L1AKEY"),
            ("REVOLT__API__APPSTORE__ISSUER_ID", "s6w1-l1a-issuer"),
            ("REVOLT__API__APPSTORE__PRIVATE_KEY", APPSTORE_KEY),
            ("REVOLT__API__APPSTORE__ENVIRONMENT", "Sandbox"),
            (
                "REVOLT__API__GOOGLEPLAY__CLIENT_EMAIL",
                "s6w1@example.iam.gserviceaccount.com",
            ),
            ("REVOLT__API__GOOGLEPLAY__PRIVATE_KEY", GOOGLEPLAY_KEY),
            ("REVOLT__FEATURES__PAYMENTS__PROT_STORE_APPLE_OPEN", "true"),
            (
                "REVOLT__FEATURES__PAYMENTS__PROT_STORE_CREDIT_PAUSED",
                "true",
            ),
            (
                "REVOLT__FEATURES__PAYMENTS__PROT_STORE_TEST_MAX_PROT",
                "1000",
            ),
            (
                "REVOLT__FEATURES__PAYMENTS__OPS_ALERT_EMAIL",
                "ops@example.test",
            ),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .into();

        let settings: Settings = Config::builder()
            .add_source(File::from_str(
                include_str!("../Revolt.toml"),
                FileFormat::Toml,
            ))
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(vars)),
            )
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes");

        let appstore = &settings.api.appstore;
        assert_eq!(appstore.key_id, "S6W1L1AKEY");
        assert_eq!(appstore.issuer_id, "s6w1-l1a-issuer");
        assert!(
            appstore.private_key == APPSTORE_KEY,
            "[api.appstore] private_key did not take the override"
        );
        assert_eq!(appstore.environment, "Sandbox");
        assert_eq!(appstore.bundle_id, "gg.sloga.app");
        assert_eq!(appstore.app_apple_id, 6809989506);

        let googleplay = &settings.api.googleplay;
        assert_eq!(
            googleplay.client_email,
            "s6w1@example.iam.gserviceaccount.com"
        );
        assert!(
            googleplay.private_key == GOOGLEPLAY_KEY,
            "[api.googleplay] private_key did not take the override"
        );
        assert!(googleplay.pubsub_subscription.is_empty());

        let payments = &settings.features.payments;
        assert!(payments.prot_store_apple_open);
        assert!(!payments.prot_store_play_open);
        assert!(payments.prot_store_credit_paused);
        assert_eq!(payments.prot_store_test_max_prot, 1000);
        assert_eq!(payments.ops_alert_email, "ops@example.test");
        assert_eq!(payments.prot_store_products, default_store_products());
    }

    #[test]
    fn appstore_and_googleplay_debug_redact_the_private_keys() {
        let appstore = ApiAppStore {
            issuer_id: "s6w1-l1a-issuer".to_string(),
            key_id: "S6W1L1AKEY".to_string(),
            private_key: APPSTORE_KEY.to_string(),
            ..Default::default()
        };
        let debug = format!("{appstore:?}");
        assert!(
            !debug.contains(APPSTORE_KEY_BODY),
            "ApiAppStore Debug leaks private_key"
        );
        assert_eq!(
            debug,
            format!(
                r#"ApiAppStore {{ issuer_id: "s6w1-l1a-issuer", key_id: "S6W1L1AKEY", private_key: "<redacted>", bundle_id: "gg.sloga.app", app_apple_id: 6809989506, environment: "Production", root_ca_g3_sha256: "{G3_SHA256}" }}"#
            )
        );

        let googleplay = ApiGooglePlay {
            client_email: "s6w1@example.iam.gserviceaccount.com".to_string(),
            private_key: GOOGLEPLAY_KEY.to_string(),
            ..Default::default()
        };
        let debug = format!("{googleplay:?}");
        assert!(
            !debug.contains(GOOGLEPLAY_KEY_BODY),
            "ApiGooglePlay Debug leaks private_key"
        );
        assert_eq!(
            debug,
            r#"ApiGooglePlay { package_name: "gg.sloga.app", client_email: "s6w1@example.iam.gserviceaccount.com", private_key: "<redacted>", token_uri: "https://oauth2.googleapis.com/token", pubsub_subscription: "" }"#
        );

        // Empty keys say so, so a missing override is visible in the dump
        let debug = format!("{:?}", ApiAppStore::default());
        assert!(debug.contains(r#"private_key: "<unset>""#));
        let debug = format!("{:?}", ApiGooglePlay::default());
        assert!(debug.contains(r#"private_key: "<unset>""#));
    }

    /// Nested in Settings, the way `init()` prints it
    #[test]
    fn settings_debug_never_prints_a_store_key() {
        let overrides = format!(
            "[api.appstore]\nprivate_key = \"{APPSTORE_KEY}\"\n\n[api.googleplay]\nprivate_key = \"{GOOGLEPLAY_KEY}\"\n"
        );
        let settings = settings(&[overrides.as_str()]);

        // The keys really did deserialize, or the assertions below prove nothing
        assert!(
            settings.api.appstore.private_key == APPSTORE_KEY,
            "[api.appstore] private_key not loaded"
        );
        assert!(
            settings.api.googleplay.private_key == GOOGLEPLAY_KEY,
            "[api.googleplay] private_key not loaded"
        );

        let debug = format!("{settings:?}");
        assert!(
            !debug.contains(APPSTORE_KEY_BODY),
            "Settings Debug leaks the App Store key"
        );
        assert!(
            !debug.contains(GOOGLEPLAY_KEY_BODY),
            "Settings Debug leaks the Google Play key"
        );
        // Both structs are in the dump, through the redacting impls
        assert!(debug.contains("ApiAppStore {"));
        assert!(debug.contains("ApiGooglePlay {"));
    }
}

// Built from in-process sources only, never the cached `config()`, so no
// local Revolt.overrides.toml or environment variable can skew the result.
#[cfg(test)]
mod takedown_config_tests {
    use config::{Config, Environment, File, FileFormat};

    use super::{FeaturesTakedown, Settings};

    const EMBEDDED: &str = include_str!("../Revolt.toml");
    const TABLE: &str = "[features.takedown]\n";
    const HEX_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn build(toml: &[&str], env: &[(&str, &str)]) -> Settings {
        let mut builder = Config::builder();
        for source in toml {
            builder = builder.add_source(File::from_str(source, FileFormat::Toml));
        }
        builder
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(
                        env.iter()
                            .map(|(key, value)| (key.to_string(), value.to_string()))
                            .collect(),
                    )),
            )
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes")
    }

    /// The embedded Revolt.toml with its `[features.takedown]` table cut out
    /// (up to the next table header)
    fn embedded_without_the_table() -> String {
        let start = EMBEDDED.find(TABLE).expect("the embedded table");
        let end = EMBEDDED[start + TABLE.len()..]
            .find("\n[")
            .map_or(EMBEDDED.len(), |at| start + TABLE.len() + at + 1);
        let cut = format!("{}{}", &EMBEDDED[..start], &EMBEDDED[end..]);
        assert!(
            !cut.contains("copy_confirm_threshold"),
            "the cut left the table behind"
        );
        cut
    }

    fn assert_defaults(takedown: &FeaturesTakedown) {
        assert!(!takedown.enabled);
        assert!(takedown.data_key.is_empty());
        assert!(takedown.reviewers.is_empty());
        assert!(takedown.staff_alert_emails.is_empty());
        assert!(takedown.alert_webhook_url.is_empty());
        assert_eq!(
            takedown.status_url_base,
            "https://sloga.gg/legal/take-it-down-status.html"
        );
        assert_eq!(takedown.auto_hide_hour, 44);
        assert_eq!(takedown.auto_hide_daily_cap, 3);
        assert_eq!(takedown.copy_confirm_threshold, 25);
        assert_eq!(takedown.per_address_daily_soft_limit, 5);
        assert_eq!(takedown.retention_adult_days, 30);
        assert_eq!(takedown.retention_requester_days, 365);
        assert!(!takedown.restore_enabled);
        assert!(!takedown.active());
    }

    #[test]
    fn hand_written_default_has_the_planned_values() {
        assert_defaults(&FeaturesTakedown::default());
    }

    /// The embedded table must not drift from the code default
    #[test]
    fn embedded_table_matches_the_code_default() {
        let settings = build(&[EMBEDDED], &[]);
        assert_defaults(&settings.features.takedown);
        assert!(settings.features.legal_links.take_it_down.is_empty());
    }

    #[test]
    fn missing_table_takes_the_defaults() {
        let cut = embedded_without_the_table();
        let without_link = cut
            .lines()
            .filter(|line| !line.starts_with("take_it_down"))
            .collect::<Vec<_>>()
            .join("\n");
        let settings = build(&[&without_link], &[]);
        assert_defaults(&settings.features.takedown);
        assert!(settings.features.legal_links.take_it_down.is_empty());
    }

    /// A partial table (what an overrides file holds) keeps every other default
    #[test]
    fn partial_table_keeps_the_other_defaults() {
        let settings = build(
            &[
                &embedded_without_the_table(),
                "[features.takedown]\nenabled = true\nreviewers = [\" 01ABC \", \"\"]\n",
            ],
            &[],
        );
        let takedown = &settings.features.takedown;
        assert!(takedown.enabled);
        assert_eq!(takedown.reviewers, ["01ABC"]);
        assert_eq!(takedown.copy_confirm_threshold, 25);
        assert_eq!(takedown.retention_requester_days, 365);
        // No key yet, so still off
        assert!(!takedown.active());
    }

    #[test]
    fn environment_form_sets_the_key_and_comma_lists() {
        let settings = build(
            &[EMBEDDED],
            &[
                ("REVOLT__FEATURES__TAKEDOWN__ENABLED", "true"),
                ("REVOLT__FEATURES__TAKEDOWN__DATA_KEY", HEX_KEY),
                ("REVOLT__FEATURES__TAKEDOWN__REVIEWERS", "01AAA, 01BBB,,"),
                ("REVOLT__FEATURES__TAKEDOWN__STAFF_ALERT_EMAILS", ""),
                ("REVOLT__FEATURES__TAKEDOWN__AUTO_HIDE_HOUR", "0"),
            ],
        );
        let takedown = &settings.features.takedown;
        assert!(takedown.active());
        assert_eq!(takedown.reviewers, ["01AAA", "01BBB"]);
        assert!(takedown.staff_alert_emails.is_empty());
        assert_eq!(takedown.auto_hide_hour, 0);
    }

    #[test]
    fn active_needs_the_switch_and_a_64_hex_key() {
        let with = |enabled: bool, key: &str| FeaturesTakedown {
            enabled,
            data_key: key.to_string(),
            ..Default::default()
        };

        assert!(with(true, HEX_KEY).active());
        assert!(with(true, &HEX_KEY.to_uppercase()).active());
        assert!(!with(false, HEX_KEY).active());
        assert!(!with(true, "").active());
        assert!(!with(true, &HEX_KEY[..63]).active());
        assert!(!with(true, &format!("{HEX_KEY}0")).active());
        assert!(!with(true, &format!("{}zz", &HEX_KEY[..62])).active());
    }

    #[test]
    fn debug_never_prints_the_secrets() {
        let takedown = FeaturesTakedown {
            enabled: true,
            data_key: HEX_KEY.to_string(),
            staff_alert_emails: vec!["staff-alerts@example.com".to_string()],
            alert_webhook_url: "https://ntfy.example/secret-topic".to_string(),
            ..Default::default()
        };
        let printed = format!("{takedown:?}");
        assert!(!printed.contains(HEX_KEY));
        assert!(!printed.contains("staff-alerts@example.com"));
        assert!(!printed.contains("secret-topic"));
        assert!(printed.contains("data_key: \"<redacted>\""));
        assert!(printed.contains("staff_alert_emails: 1"));
        assert!(printed.contains("auto_hide_hour: 44"));
        assert!(format!("{:?}", FeaturesTakedown::default()).contains("data_key: \"<unset>\""));
    }
}

// Built from in-process sources only, never the cached `config()`, so no
// local Revolt.overrides.toml or environment variable can skew the result.
#[cfg(test)]
mod tv_config_tests {
    use config::{Config, Environment, File, FileFormat};

    use super::{FeaturesTv, Settings};

    const EMBEDDED: &str = include_str!("../Revolt.toml");
    const TABLE: &str = "[features.tv]\n";
    const HEX_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn build(toml: &[&str], env: &[(&str, &str)]) -> Settings {
        let mut builder = Config::builder();
        for source in toml {
            builder = builder.add_source(File::from_str(source, FileFormat::Toml));
        }
        builder
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(
                        env.iter()
                            .map(|(key, value)| (key.to_string(), value.to_string()))
                            .collect(),
                    )),
            )
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes")
    }

    /// The embedded `[features.tv]` table, up to the next table header
    fn embedded_table() -> &'static str {
        let start = EMBEDDED.find(TABLE).expect("the embedded table");
        let end = EMBEDDED[start + TABLE.len()..]
            .find("\n[")
            .map_or(EMBEDDED.len(), |at| start + TABLE.len() + at + 1);
        &EMBEDDED[start..end]
    }

    fn embedded_without_the_table() -> String {
        let cut = EMBEDDED.replace(embedded_table(), "");
        assert!(!cut.contains("code_key"), "the cut left the table behind");
        cut
    }

    #[test]
    fn hand_written_default_has_the_expected_values() {
        let tv = FeaturesTv::default();
        assert!(!tv.enabled);
        assert!(tv.allowed_users.is_empty());
        assert_eq!(tv.code_key, "");
        assert_eq!(tv.domain, "sloga.tv");
        assert_eq!(tv.max_servers, 150);
        assert_eq!(tv.min_helper_version, "");
        assert_eq!(tv.stale_after_days, 7);
        assert_eq!(tv.sweep_hold_min, 3);
        assert_eq!(tv.sweep_hold_pct, 20);
        assert_eq!(tv.dns_api_url, "https://api.cloudflare.com/client/v4");
        assert_eq!(tv.dns_api_token, "");
        assert_eq!(tv.dns_zone_id, "");
        assert_eq!(tv.dns_settle_secs, 15);
        assert_eq!(tv.acme_directory, "");
        assert_eq!(tv.acme_credentials, "");
        assert_eq!(tv.certs_per_week, 45);
        assert!(!tv.active());
        assert!(!tv.dns_configured());
        assert!(!tv.acme_configured());
    }

    /// The embedded table holds every key, with the code default's value
    #[test]
    fn embedded_table_matches_the_code_default() {
        let settings = build(&[EMBEDDED], &[]);
        assert_eq!(*settings.features.tv, FeaturesTv::default());

        for key in [
            "enabled",
            "allowed_users",
            "code_key",
            "domain",
            "max_servers",
            "min_helper_version",
            "stale_after_days",
            "sweep_hold_min",
            "sweep_hold_pct",
            "dns_api_url",
            "dns_api_token",
            "dns_zone_id",
            "dns_settle_secs",
            "acme_directory",
            "acme_credentials",
            "certs_per_week",
        ] {
            let assignment = format!("{key} = ");
            assert!(
                embedded_table()
                    .lines()
                    .any(|line| line.starts_with(&assignment)),
                "{key} is not in the embedded table"
            );
        }
    }

    #[test]
    fn missing_table_takes_the_defaults() {
        let settings = build(&[&embedded_without_the_table()], &[]);
        assert_eq!(*settings.features.tv, FeaturesTv::default());
    }

    /// A partial table (what an overrides file holds) keeps every other default
    #[test]
    fn partial_table_keeps_the_other_defaults() {
        let settings = build(
            &[
                &embedded_without_the_table(),
                "[features.tv]\nenabled = true\nallowed_users = [\" 01ABC \", \"\"]\n",
            ],
            &[],
        );
        assert_eq!(
            *settings.features.tv,
            FeaturesTv {
                enabled: true,
                allowed_users: vec!["01ABC".to_string()],
                ..Default::default()
            }
        );
        // No key yet, so still off
        assert!(!settings.features.tv.active());
    }

    #[test]
    fn environment_form_sets_the_key_and_the_comma_list() {
        let settings = build(
            &[EMBEDDED],
            &[
                ("REVOLT__FEATURES__TV__ENABLED", "true"),
                ("REVOLT__FEATURES__TV__CODE_KEY", HEX_KEY),
                ("REVOLT__FEATURES__TV__ALLOWED_USERS", "01AAA, 01BBB,,"),
                ("REVOLT__FEATURES__TV__MAX_SERVERS", "5"),
            ],
        );
        let tv = &settings.features.tv;
        assert!(tv.active());
        assert_eq!(tv.allowed_users, ["01AAA", "01BBB"]);
        assert_eq!(tv.max_servers, 5);

        let emptied = build(&[EMBEDDED], &[("REVOLT__FEATURES__TV__ALLOWED_USERS", "")]);
        assert!(emptied.features.tv.allowed_users.is_empty());
    }

    #[test]
    fn active_needs_the_switch_and_a_64_hex_key() {
        let with = |enabled: bool, key: &str| FeaturesTv {
            enabled,
            code_key: key.to_string(),
            allowed_users: vec!["*".to_string()],
            ..Default::default()
        };

        assert!(with(true, HEX_KEY).active());
        assert!(with(true, &HEX_KEY.to_uppercase()).active());
        assert!(!with(false, HEX_KEY).active());
        assert!(!with(true, "").active());
        assert!(!with(true, &HEX_KEY[..63]).active());
        assert!(!with(true, &format!("{HEX_KEY}0")).active());
        assert!(!with(true, &format!("{}zz", &HEX_KEY[..62])).active());
    }

    #[test]
    fn an_empty_allow_list_allows_nobody() {
        let with = |entries: &[&str]| FeaturesTv {
            enabled: true,
            code_key: HEX_KEY.to_string(),
            allowed_users: entries.iter().map(|entry| entry.to_string()).collect(),
            ..Default::default()
        };

        assert!(!with(&[]).allows("01AAA"));
        assert!(!with(&[]).allows(""));
        assert!(!with(&[]).allows("*"));
        assert!(with(&["01AAA", "01BBB"]).allows("01BBB"));
        assert!(!with(&["01AAA", "01BBB"]).allows("01CCC"));
        assert!(!with(&["01AAA"]).allows("01AA"));
        assert!(!with(&["01AAA"]).allows("01aaa"));
        assert!(with(&["*"]).allows("01CCC"));
        assert!(with(&["01AAA", "*"]).allows("01CCC"));
        assert!(!with(&["01*"]).allows("01CCC"));
    }

    #[test]
    fn dns_and_certificates_each_need_both_halves() {
        let dns = |token: &str, zone: &str| {
            FeaturesTv {
                dns_api_token: token.to_string(),
                dns_zone_id: zone.to_string(),
                ..Default::default()
            }
            .dns_configured()
        };
        assert!(dns("token", "zone"));
        assert!(!dns("token", ""));
        assert!(!dns("", "zone"));

        let acme = |directory: &str, credentials: &str| {
            FeaturesTv {
                acme_directory: directory.to_string(),
                acme_credentials: credentials.to_string(),
                ..Default::default()
            }
            .acme_configured()
        };
        assert!(acme("https://acme.example/directory", "{}"));
        assert!(!acme("https://acme.example/directory", ""));
        assert!(!acme("", "{}"));
    }

    #[test]
    fn debug_never_prints_the_secrets() {
        let tv = FeaturesTv {
            code_key: HEX_KEY.to_string(),
            dns_api_token: "dns-token-marker".to_string(),
            acme_credentials: "acme-credentials-marker".to_string(),
            ..Default::default()
        };
        let printed = format!("{tv:?}");
        assert!(!printed.contains(HEX_KEY));
        assert!(!printed.contains("marker"));
        assert!(printed.contains("code_key: \"<redacted>\""));
        assert!(printed.contains("dns_api_token: \"<redacted>\""));
        assert!(printed.contains("acme_credentials: \"<redacted>\""));
        assert!(printed.contains("certs_per_week: 45"));
        assert!(format!("{:?}", FeaturesTv::default()).contains("code_key: \"<unset>\""));
    }
}

// Guest access: the `[features.guests]` switches and the `limits.guest`
// block. Built from in-process sources only, never the cached `config()`, so
// no local Revolt.overrides.toml or environment variable can skew the result.
#[cfg(test)]
mod guests_config_tests {
    use config::{Config, ConfigError, Environment, File, FileFormat};

    use super::{FeaturesGuests, Settings};

    const EMBEDDED: &str = include_str!("../Revolt.toml");
    const TABLE: &str = "[features.guests]\n";
    const LIMITS_TABLE: &str = "[features.limits.guest]\n";
    const LIMITS_SIZES_TABLE: &str = "[features.limits.guest.file_upload_size_limit]\n";

    fn try_build(toml: &[&str], env: &[(&str, &str)]) -> Result<Settings, ConfigError> {
        let mut builder = Config::builder();
        for source in toml {
            builder = builder.add_source(File::from_str(source, FileFormat::Toml));
        }
        builder
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(
                        env.iter()
                            .map(|(key, value)| (key.to_string(), value.to_string()))
                            .collect(),
                    )),
            )
            .build()?
            .try_deserialize()
    }

    fn build(toml: &[&str], env: &[(&str, &str)]) -> Settings {
        try_build(toml, env).expect("the config builds and deserializes")
    }

    /// `toml` with one table cut out (up to the next table header, or to
    /// the end when it is the last one)
    fn without_table(toml: &str, table: &str) -> String {
        let start = toml.find(table).expect("the table is in the config");
        let end = toml[start + table.len()..]
            .find("\n[")
            .map_or(toml.len(), |at| start + table.len() + at + 1);
        format!("{}{}", &toml[..start], &toml[end..])
    }

    /// The embedded Revolt.toml with its `[features.guests]` table cut out
    fn embedded_without_the_table() -> String {
        let cut = without_table(EMBEDDED, TABLE);
        assert!(!cut.contains("per_server_alive"), "the cut left a key behind");
        cut
    }

    /// Every field except `enabled` at the planned default
    fn assert_defaults_except_enabled(guests: &FeaturesGuests) {
        assert_eq!(guests.lifetime_days, 7);
        assert!(guests.require_captcha);
        assert_eq!(guests.per_ip_hour, 3);
        assert_eq!(guests.site_hour, 200);
        assert_eq!(guests.site_day, 1000);
        assert_eq!(guests.per_server_alive, 50);
        assert!(!guests.purge_all);
    }

    fn assert_defaults(guests: &FeaturesGuests) {
        assert!(!guests.enabled);
        assert_defaults_except_enabled(guests);
    }

    #[test]
    fn hand_written_default_has_the_planned_values() {
        assert_defaults(&FeaturesGuests::default());
    }

    /// The embedded config ships guest access off, with the captcha on and
    /// the guest limits in place. The embedded table must not drift from the
    /// code default either
    #[test]
    fn the_embedded_config_ships_guests_off() {
        let settings = build(&[EMBEDDED], &[]);

        let guests = &settings.features.guests;
        assert!(!guests.enabled);
        assert!(guests.require_captcha);
        assert_eq!(guests.lifetime_days, 7);
        assert_defaults(guests);

        let limits = &settings.features.limits.guest;
        assert_eq!(limits.servers, 1);
        assert_eq!(limits.bots, 0);
        assert_eq!(limits.message_attachments, 0);
    }

    /// A prod override file (or any config) without the table, or with an
    /// empty one, reads the code defaults: off, and the captcha still
    /// required (true, not bool's false)
    #[test]
    fn a_config_without_the_table_takes_the_defaults() {
        let without_table = embedded_without_the_table();
        assert_defaults(&build(&[without_table.as_str()], &[]).features.guests);

        let empty_table = format!("{without_table}\n{TABLE}");
        assert_defaults(&build(&[empty_table.as_str()], &[]).features.guests);
    }

    /// A partial table (what an overrides file holds) keeps every other
    /// default: turning the feature on does not turn the captcha off
    #[test]
    fn a_partial_table_keeps_the_other_defaults() {
        let without_table = embedded_without_the_table();
        let guests = build(
            &[without_table.as_str(), "[features.guests]\nenabled = true\n"],
            &[],
        )
        .features
        .guests;
        assert!(guests.enabled);
        assert_defaults_except_enabled(&guests);

        // The same on top of the embedded table, as CONFIG_BUILDER layers it
        let guests = build(&[EMBEDDED, "[features.guests]\nenabled = true\n"], &[])
            .features
            .guests;
        assert!(guests.enabled);
        assert_defaults_except_enabled(&guests);
    }

    #[test]
    fn explicit_values_in_the_table_are_read() {
        let guests = build(
            &[
                EMBEDDED,
                concat!(
                    "[features.guests]\n",
                    "enabled = true\n",
                    "lifetime_days = 3\n",
                    "require_captcha = false\n",
                    "per_ip_hour = 1\n",
                    "site_hour = 20\n",
                    "site_day = 100\n",
                    "per_server_alive = 5\n",
                    "purge_all = true\n",
                ),
            ],
            &[],
        )
        .features
        .guests;
        assert!(guests.enabled);
        assert_eq!(guests.lifetime_days, 3);
        assert!(!guests.require_captcha);
        assert_eq!(guests.per_ip_hour, 1);
        assert_eq!(guests.site_hour, 20);
        assert_eq!(guests.site_day, 100);
        assert_eq!(guests.per_server_alive, 5);
        assert!(guests.purge_all);
    }

    /// The documented environment form (double underscores), on the embedded
    /// config and on one without the table
    #[test]
    fn the_environment_overrides_are_read() {
        let guests = build(
            &[EMBEDDED],
            &[
                ("REVOLT__FEATURES__GUESTS__ENABLED", "true"),
                ("REVOLT__FEATURES__GUESTS__LIFETIME_DAYS", "3"),
                ("REVOLT__FEATURES__GUESTS__REQUIRE_CAPTCHA", "false"),
                ("REVOLT__FEATURES__GUESTS__PER_IP_HOUR", "1"),
                ("REVOLT__FEATURES__GUESTS__SITE_HOUR", "20"),
                ("REVOLT__FEATURES__GUESTS__SITE_DAY", "100"),
                ("REVOLT__FEATURES__GUESTS__PER_SERVER_ALIVE", "5"),
                ("REVOLT__FEATURES__GUESTS__PURGE_ALL", "true"),
            ],
        )
        .features
        .guests;
        assert!(guests.enabled);
        assert_eq!(guests.lifetime_days, 3);
        assert!(!guests.require_captcha);
        assert_eq!(guests.per_ip_hour, 1);
        assert_eq!(guests.site_hour, 20);
        assert_eq!(guests.site_day, 100);
        assert_eq!(guests.per_server_alive, 5);
        assert!(guests.purge_all);

        // One variable on a config without the table
        let without_table = embedded_without_the_table();
        let guests = build(
            &[without_table.as_str()],
            &[("REVOLT__FEATURES__GUESTS__ENABLED", "true")],
        )
        .features
        .guests;
        assert!(guests.enabled);
        assert_defaults_except_enabled(&guests);
    }

    /// The purge switch ships off, in the code default and in the embedded
    /// table alike, and neither switch moves the other: the purge can run
    /// with guest access off (the rollback order), and turning guest access
    /// on never starts one
    #[test]
    fn purge_all_is_off_unless_set_and_does_not_follow_enabled() {
        assert!(!FeaturesGuests::default().purge_all);
        assert!(!build(&[EMBEDDED], &[]).features.guests.purge_all);
        assert!(
            EMBEDDED.contains("\npurge_all = false"),
            "the embedded table names the key, set to false"
        );

        // Set on its own: guest access stays off, the other defaults stay
        let guests = build(&[EMBEDDED, "[features.guests]\npurge_all = true\n"], &[])
            .features
            .guests;
        assert!(guests.purge_all);
        assert!(!guests.enabled);
        assert!(guests.require_captcha);
        assert_eq!(guests.lifetime_days, 7);

        // The same on a config without the table (code defaults underneath)
        let without_table = embedded_without_the_table();
        let guests = build(
            &[
                without_table.as_str(),
                "[features.guests]\npurge_all = true\n",
            ],
            &[],
        )
        .features
        .guests;
        assert!(guests.purge_all);
        assert!(!guests.enabled);
        assert!(guests.require_captcha);
        assert_eq!(guests.per_server_alive, 50);

        // And by the environment alone
        let guests = build(
            &[without_table.as_str()],
            &[("REVOLT__FEATURES__GUESTS__PURGE_ALL", "true")],
        )
        .features
        .guests;
        assert!(guests.purge_all);
        assert!(!guests.enabled);

        // Guest access on leaves the purge off
        let guests = build(&[EMBEDDED, "[features.guests]\nenabled = true\n"], &[])
            .features
            .guests;
        assert!(guests.enabled);
        assert!(!guests.purge_all);
    }

    /// The single-underscore form is dropped without a warning, so it
    /// leaves guest access OFF
    #[test]
    fn a_single_underscore_prefix_is_ignored() {
        let guests = build(
            &[EMBEDDED],
            &[("REVOLT_FEATURES__GUESTS__ENABLED", "true")],
        )
        .features
        .guests;
        assert_defaults(&guests);
    }

    /// One server (the one the guest was invited to), no friends, no bots,
    /// no uploads, no video and a shorter message; the voice keys are the
    /// new-user ones
    #[test]
    fn the_embedded_guest_limits_have_the_planned_values() {
        let settings = build(&[EMBEDDED], &[]);
        let guest = &settings.features.limits.guest;
        let new_user = &settings.features.limits.new_user;

        assert_eq!(guest.servers, 1);
        assert_eq!(guest.outgoing_friend_requests, 0);
        assert_eq!(guest.bots, 0);
        assert_eq!(guest.message_attachments, 0);
        assert_eq!(guest.message_length, 1000);
        assert!(!guest.video);

        assert_eq!(guest.voice_quality, new_user.voice_quality);
        assert_eq!(guest.video_resolution, new_user.video_resolution);
        assert_eq!(guest.video_aspect_ratio, new_user.video_aspect_ratio);

        // Every upload tag a new user has is listed for a guest, at 0
        let sizes = &guest.file_upload_size_limit;
        assert!(sizes.values().all(|size| *size == 0), "{sizes:?}");
        let mut tags: Vec<&String> = sizes.keys().collect();
        tags.sort();
        let mut expected: Vec<&String> = new_user.file_upload_size_limit.keys().collect();
        expected.sort();
        assert!(!expected.is_empty());
        assert_eq!(tags, expected);
    }

    /// `guest` is its own field: the table does not also land in the
    /// catch-all `roles` map, and it leaves the two other blocks alone
    #[test]
    fn the_guest_table_is_not_a_role() {
        let limits = build(&[EMBEDDED], &[]).features.limits;
        assert!(!limits.roles.contains_key("guest"));
        assert_eq!(limits.new_user.servers, 50);
        assert_eq!(limits.default.servers, 100);
    }

    /// An overrides file that names one guest limit moves only that one
    #[test]
    fn a_partial_guest_limits_table_keeps_the_other_values() {
        let limits = build(
            &[EMBEDDED, "[features.limits.guest]\nmessage_length = 500\n"],
            &[],
        )
        .features
        .limits;
        assert_eq!(limits.guest.message_length, 500);
        assert_eq!(limits.guest.servers, 1);
        assert_eq!(limits.guest.bots, 0);
        assert_eq!(limits.guest.message_attachments, 0);
        assert!(!limits.guest.video);
        assert_eq!(limits.new_user.message_length, 4000);
    }

    /// There is no code default for the guest limits: a config without the
    /// table does not load, so a guest can never fall back to another block
    #[test]
    fn a_config_without_the_guest_limits_does_not_load() {
        let cut = without_table(&without_table(EMBEDDED, LIMITS_TABLE), LIMITS_SIZES_TABLE);
        assert!(
            !cut.contains("[features.limits.guest"),
            "the cut left a table behind"
        );
        // The neighbors are still there, so only the guest block is missing
        assert!(cut.contains("[features.limits.new_user]"));
        assert!(cut.contains("[features.limits.default]"));

        let error = match try_build(&[cut.as_str()], &[]) {
            Ok(_) => panic!("a config without [features.limits.guest] loaded"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("guest"), "refused as {error}");
    }
}

// The message status kill switch, built from in-process sources only so no
// local override file or environment variable can skew the result.
#[cfg(test)]
mod message_status_config_tests {
    use config::{Config, ConfigBuilder, Environment, File, FileFormat};

    use super::Settings;

    fn embedded() -> File<config::FileSourceString, FileFormat> {
        File::from_str(include_str!("../Revolt.toml"), FileFormat::Toml)
    }

    fn settings(builder: ConfigBuilder<config::builder::DefaultState>) -> Settings {
        builder
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes")
    }

    fn with_env(name: &str, value: &str) -> Settings {
        settings(
            Config::builder().add_source(embedded()).add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some([(name.to_string(), value.to_string())].into())),
            ),
        )
    }

    /// Ships off, in the embedded file and when the key is missing
    #[test]
    fn message_status_ships_off() {
        assert!(
            !settings(Config::builder().add_source(embedded()))
                .features
                .message_status
        );

        let stripped = include_str!("../Revolt.toml")
            .lines()
            .filter(|line| !line.trim_start().starts_with("message_status"))
            .collect::<Vec<_>>()
            .join("\n");
        let config = Config::builder()
            .add_source(File::from_str(&stripped, FileFormat::Toml))
            .build()
            .expect("the stripped config builds");
        assert!(config.get_bool("features.message_status").is_err());
        let settings: Settings = config.try_deserialize().expect("deserializes");
        assert!(!settings.features.message_status);
    }

    #[test]
    fn message_status_turns_on_from_overrides_and_environment() {
        let settings = settings(Config::builder().add_source(embedded()).add_source(
            File::from_str("[features]\nmessage_status = true\n", FileFormat::Toml),
        ));
        assert!(settings.features.message_status);
        assert!(
            with_env("REVOLT__FEATURES__MESSAGE_STATUS", "true")
                .features
                .message_status
        );
        assert!(
            !with_env("REVOLT_FEATURES__MESSAGE_STATUS", "true")
                .features
                .message_status,
            "the single-underscore form is ignored"
        );
    }
}

// The voice channel encryption mode switch (`[features.voice_e2ee_mode]`).
// Built from in-process sources only, never the cached `config()`, so no
// local Revolt.overrides.toml or environment variable can skew the result.
#[cfg(test)]
mod voice_e2ee_mode_config_tests {
    use config::{Config, Environment, File, FileFormat};

    use super::{FeaturesVoiceE2eeMode, Settings};

    const EMBEDDED: &str = include_str!("../Revolt.toml");
    const TABLE: &str = "[features.voice_e2ee_mode]\n";

    fn build(toml: &[&str], env: &[(&str, &str)]) -> Settings {
        let mut builder = Config::builder();
        for source in toml {
            builder = builder.add_source(File::from_str(source, FileFormat::Toml));
        }
        builder
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(
                        env.iter()
                            .map(|(key, value)| (key.to_string(), value.to_string()))
                            .collect(),
                    )),
            )
            .build()
            .expect("the config builds")
            .try_deserialize()
            .expect("the config deserializes")
    }

    /// Where the table sits in `toml`: from its header up to the next table
    /// header, or to the end when it is the last one
    fn table_span(toml: &str) -> (usize, usize) {
        let start = toml.find(TABLE).expect("the table is in the config");
        let end = toml[start + TABLE.len()..]
            .find("\n[")
            .map_or(toml.len(), |at| start + TABLE.len() + at + 1);
        (start, end)
    }

    /// The embedded Revolt.toml with its `[features.voice_e2ee_mode]` table
    /// cut out: a config file written before the table existed
    fn embedded_without_the_table() -> String {
        let (start, end) = table_span(EMBEDDED);
        let cut = format!("{}{}", &EMBEDDED[..start], &EMBEDDED[end..]);
        assert!(!cut.contains("voice_e2ee_mode"), "the cut left the table behind");
        assert!(!cut.contains("client_level"), "the cut left a key behind");
        cut
    }

    fn assert_defaults(mode: &FeaturesVoiceE2eeMode) {
        assert!(!mode.enabled);
        assert_eq!(mode.client_level, 2);
    }

    #[test]
    fn hand_written_default_is_off_at_level_two() {
        assert_defaults(&FeaturesVoiceE2eeMode::default());
    }

    /// The embedded config ships the switch off at level 2, and its table
    /// names both keys, so it cannot drift from the code default unseen
    #[test]
    fn the_embedded_config_ships_the_switch_off_at_level_two() {
        assert_defaults(&build(&[EMBEDDED], &[]).features.voice_e2ee_mode);

        let (start, end) = table_span(EMBEDDED);
        let table = &EMBEDDED[start..end];
        assert!(table.contains("\nenabled = false\n"), "{table}");
        assert!(table.contains("\nclient_level = 2\n"), "{table}");
    }

    /// A config written before this table existed (a deployed file, a prod
    /// override), or one with an empty table, still loads and reads the code
    /// defaults: off, and level 2 (not u32's 0)
    #[test]
    fn a_config_without_the_table_takes_the_defaults() {
        let without_table = embedded_without_the_table();
        assert_defaults(&build(&[without_table.as_str()], &[]).features.voice_e2ee_mode);

        let empty_table = format!("{without_table}\n{TABLE}");
        assert_defaults(&build(&[empty_table.as_str()], &[]).features.voice_e2ee_mode);
    }

    /// A partial table (what an overrides file holds) keeps the other
    /// default: turning the switch on does not drop the level to 0
    #[test]
    fn a_partial_table_keeps_the_other_default() {
        let without_table = embedded_without_the_table();
        for base in [without_table.as_str(), EMBEDDED] {
            let mode = build(&[base, "[features.voice_e2ee_mode]\nenabled = true\n"], &[])
                .features
                .voice_e2ee_mode;
            assert!(mode.enabled);
            assert_eq!(mode.client_level, 2);

            let mode = build(&[base, "[features.voice_e2ee_mode]\nclient_level = 3\n"], &[])
                .features
                .voice_e2ee_mode;
            assert!(!mode.enabled);
            assert_eq!(mode.client_level, 3);
        }
    }

    #[test]
    fn explicit_values_in_the_table_are_read() {
        let without_table = embedded_without_the_table();
        for base in [without_table.as_str(), EMBEDDED] {
            let mode = build(
                &[base, "[features.voice_e2ee_mode]\nenabled = true\nclient_level = 3\n"],
                &[],
            )
            .features
            .voice_e2ee_mode;
            assert!(mode.enabled);
            assert_eq!(mode.client_level, 3);
        }
    }

    /// The documented environment form (double underscores), on the embedded
    /// config and on one without the table
    #[test]
    fn the_environment_overrides_are_read() {
        let without_table = embedded_without_the_table();
        for base in [without_table.as_str(), EMBEDDED] {
            let mode = build(
                &[base],
                &[
                    ("REVOLT__FEATURES__VOICE_E2EE_MODE__ENABLED", "true"),
                    ("REVOLT__FEATURES__VOICE_E2EE_MODE__CLIENT_LEVEL", "3"),
                ],
            )
            .features
            .voice_e2ee_mode;
            assert!(mode.enabled);
            assert_eq!(mode.client_level, 3);
        }
    }

    /// The single-underscore form is dropped without a warning, so it
    /// leaves the switch OFF
    #[test]
    fn a_single_underscore_prefix_is_ignored() {
        let mode = build(
            &[EMBEDDED],
            &[("REVOLT_FEATURES__VOICE_E2EE_MODE__ENABLED", "true")],
        )
        .features
        .voice_e2ee_mode;
        assert_defaults(&mode);
    }

    /// Two separate switches: neither turns the other on
    #[test]
    fn the_switch_does_not_follow_guest_access() {
        let settings = build(&[EMBEDDED, "[features.guests]\nenabled = true\n"], &[]);
        assert!(settings.features.guests.enabled);
        assert_defaults(&settings.features.voice_e2ee_mode);

        let settings = build(&[EMBEDDED, "[features.voice_e2ee_mode]\nenabled = true\n"], &[]);
        assert!(settings.features.voice_e2ee_mode.enabled);
        assert!(!settings.features.guests.enabled);
    }
}

// Chunked E2EE attachments (phase 4 slice 2, lane B). Built from in-process
// sources only, the way CONFIG_BUILDER layers them, so no local override file
// or environment variable can skew the result; every load goes through
// `try_deserialize::<Settings>().unwrap()`, as `config_no_cache` does.
#[cfg(test)]
mod e2ee_attachments_config_tests {
    use config::{Config, Environment, File, FileFormat};

    use super::{
        ae2a_ciphertext_len, DirectAudience, E2eeAttachmentFeatures, E2eeAttachmentTier,
        E2eeEgressLimits, FilesS3, Settings, Transfer, TransferMode, E2EE_FREE_SELF_ABORTS_PER_DAY,
        E2EE_ONE_SHOT_PLAINTEXT_BOUNDARY, E2EE_STREAMED_PLAINTEXT_CEILING,
    };

    const EMBEDDED: &str = include_str!("../Revolt.toml");
    const EXAMPLE_HEADER: &str = "# [features.e2ee_attachments]";
    const DEV_A: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const DEV_B: &str = "01BX5ZZKBKACTAV9WEVGEMMVRZ";

    fn builder(toml: &[&str], env: &[(&str, &str)]) -> Config {
        let mut builder = Config::builder();
        for source in toml {
            builder = builder.add_source(File::from_str(source, FileFormat::Toml));
        }
        builder
            .add_source(
                Environment::with_prefix("REVOLT")
                    .separator("__")
                    .source(Some(
                        env.iter()
                            .map(|(key, value)| (key.to_string(), value.to_string()))
                            .collect(),
                    )),
            )
            .build()
            .expect("the config builds")
    }

    /// Exactly what `config_no_cache` does with the built config
    fn load(built: Config) -> Settings {
        built.try_deserialize::<Settings>().unwrap()
    }

    fn build(toml: &[&str], env: &[(&str, &str)]) -> Settings {
        load(builder(toml, env))
    }

    fn switched_on() -> E2eeAttachmentFeatures {
        E2eeAttachmentFeatures {
            enabled: true,
            ..Default::default()
        }
    }

    /// The commented example in the embedded Revolt.toml, uncommented
    fn uncommented_example() -> String {
        let lines: Vec<&str> = EMBEDDED
            .lines()
            .skip_while(|line| *line != EXAMPLE_HEADER)
            .take_while(|line| line.starts_with("# "))
            .map(|line| &line[2..])
            .collect();
        assert!(
            !lines.is_empty(),
            "the commented example is in the embedded config"
        );
        lines.join("\n") + "\n"
    }

    fn default_tier() -> E2eeAttachmentTier {
        E2eeAttachmentTier {
            developer: false,
            max_bytes: 5_000_000_000,
            max_ciphertext: 5_000_076_316,
            session_ttl_hours: 48,
            retention_hours: 48,
            fanout_bytes: 200_000_000_000,
            budget_bytes: 10_000_152_632,
            sender_egress_bytes_per_day: 200_000_000_000,
        }
    }

    #[test]
    fn defaults_ship_disabled_and_valid() {
        let block = E2eeAttachmentFeatures::default();
        assert!(!block.enabled);
        assert!(!block.is_enabled());
        assert_eq!(block.validate(), Ok(()));
        assert_eq!(
            block.startup_report(),
            "e2ee_attachments: enabled=false, developers=0, faults=[]"
        );

        assert_eq!(block.default_max_bytes, 5_000_000_000);
        assert_eq!(block.developer_max_bytes, 100_000_000_000);
        assert!(block.developer_user_ids.is_empty());
        assert_eq!(block.default_session_ttl_hours, 48);
        assert_eq!(block.developer_session_ttl_hours, 144);
        assert_eq!(block.default_retention_hours, 48);
        assert_eq!(block.developer_retention_hours, 144);
        assert_eq!(block.default_fanout_bytes, 200_000_000_000);
        assert_eq!(block.developer_fanout_bytes, 2_000_000_000_000);
        assert_eq!(block.default_budget_bytes, 10_000_152_632);
        assert_eq!(block.developer_budget_bytes, 200_003_051_800);
        assert_eq!(
            block.default_budget_bytes,
            2 * ae2a_ciphertext_len(block.default_max_bytes)
        );
        assert_eq!(
            block.developer_budget_bytes,
            2 * ae2a_ciphertext_len(block.developer_max_bytes)
        );
        assert_eq!(block.default_sender_egress_bytes_per_day, 200_000_000_000);
        assert_eq!(
            block.developer_sender_egress_bytes_per_day,
            2_000_000_000_000
        );
        assert_eq!(block.recipient_egress_bytes_per_day, 50_000_000_000);
        assert_eq!(block.e2ee_egress_bytes_per_day, 1_000_000_000_000);
        assert_eq!(block.complete_budget_secs, 900);
        assert_eq!(block.complete_grace_secs, 3600);
        assert_eq!(block.idle_window_secs, 7200);
        assert_eq!(block.min_upload_rate_bps, 1_000_000);
        assert_eq!(block.store_multipart_expiry_hours, 168);
        assert_eq!(block.effective_complete_grace_secs(), 3600);

        // The defaults are valid as they stand: switching on is the only step
        assert!(switched_on().is_enabled());

        // The embedded config carries the block only as a commented example,
        // so the shipped block is the code default
        let built = builder(&[EMBEDDED], &[]);
        assert!(
            built.get_table("features.e2ee_attachments").is_err(),
            "the embedded block must stay a commented example"
        );
        let shipped = load(built).features.e2ee_attachments;
        assert!(!shipped.is_enabled());
        assert_eq!(shipped.validate(), Ok(()));
        assert_eq!(format!("{shipped:?}"), format!("{block:?}"));

        // Uncommented, the example names every key (an unknown one would be
        // a fault) at its default, and ships off
        let example = uncommented_example();
        assert_eq!(
            example.lines().filter(|line| line.contains(" = ")).count(),
            21
        );
        let uncommented = build(&[EMBEDDED, example.as_str()], &[])
            .features
            .e2ee_attachments;
        assert_eq!(uncommented.validate(), Ok(()));
        assert!(!uncommented.is_enabled());
        assert_eq!(format!("{uncommented:?}"), format!("{block:?}"));

        // And switched on, it is on: the example is a real starting point
        let switched = example.replace("enabled = false", "enabled = true");
        assert!(build(&[EMBEDDED, switched.as_str()], &[])
            .features
            .e2ee_attachments
            .is_enabled());
    }

    /// One rule per row, each mutation chosen so that exactly that rule fails
    #[test]
    fn each_validator_rule_disables() {
        type Row = (&'static str, fn(&mut E2eeAttachmentFeatures), &'static str);
        let rows: &[Row] = &[
            (
                "every max at or under the ceiling",
                |b| {
                    b.developer_max_bytes = 256_000_000_001;
                    b.developer_budget_bytes = i64::MAX as u64;
                },
                "features.e2ee_attachments.developer_max_bytes 256000000001 is above the ceiling",
            ),
            (
                "every max strictly above the one-shot boundary",
                |b| b.default_max_bytes = E2EE_ONE_SHOT_PLAINTEXT_BOUNDARY,
                "features.e2ee_attachments.default_max_bytes 90000000 must be above the one-shot boundary",
            ),
            (
                "a max under the one-shot boundary",
                |b| b.default_max_bytes = 89_999_999,
                "features.e2ee_attachments.default_max_bytes 89999999 must be above the one-shot boundary",
            ),
            (
                "default at or under developer",
                |b| b.developer_max_bytes = 4_999_999_999,
                "features.e2ee_attachments.default_max_bytes 5000000000 is above features.e2ee_attachments.developer_max_bytes",
            ),
            (
                "default budget at least 2 x ciphertext(max)",
                |b| b.default_budget_bytes = 10_000_152_631,
                "features.e2ee_attachments.default_budget_bytes 10000152631 is below 2 x ciphertext(features.e2ee_attachments.default_max_bytes)",
            ),
            (
                "developer budget at least 2 x ciphertext(max)",
                |b| b.developer_budget_bytes = 200_003_051_799,
                "features.e2ee_attachments.developer_budget_bytes 200003051799 is below 2 x ciphertext(features.e2ee_attachments.developer_max_bytes)",
            ),
            (
                "default ttl plus grace before the store expiry",
                |b| b.default_session_ttl_hours = 167,
                "features.e2ee_attachments.default_session_ttl_hours 167 plus features.e2ee_attachments.complete_grace_secs 3600 must end before",
            ),
            (
                "developer ttl plus grace before the dev MinIO expiry",
                |b| b.store_multipart_expiry_hours = 72,
                "features.e2ee_attachments.developer_session_ttl_hours 144 plus features.e2ee_attachments.complete_grace_secs 3600 must end before features.e2ee_attachments.store_multipart_expiry_hours 72",
            ),
            (
                "71 h is one hour too many under the dev MinIO",
                |b| {
                    b.store_multipart_expiry_hours = 72;
                    b.developer_session_ttl_hours = 71;
                },
                "features.e2ee_attachments.developer_session_ttl_hours 71 plus features.e2ee_attachments.complete_grace_secs",
            ),
            (
                "the grace counts against the store expiry",
                |b| b.complete_grace_secs = 86_400,
                "features.e2ee_attachments.developer_session_ttl_hours 144 plus features.e2ee_attachments.complete_grace_secs 86400",
            ),
            (
                "store expiry at most a year",
                |b| b.store_multipart_expiry_hours = 8761,
                "features.e2ee_attachments.store_multipart_expiry_hours 8761 is above 8760 hours",
            ),
            (
                "default ttl at most a year",
                |b| {
                    b.store_multipart_expiry_hours = 8760;
                    b.default_session_ttl_hours = 8761;
                },
                "features.e2ee_attachments.default_session_ttl_hours 8761 is above 8760 hours",
            ),
            (
                "developer ttl at most a year",
                |b| {
                    b.store_multipart_expiry_hours = 8760;
                    b.developer_session_ttl_hours = u32::MAX;
                },
                "features.e2ee_attachments.developer_session_ttl_hours 4294967295 is above 8760 hours",
            ),
            (
                "default ttl fits max at the minimum rate",
                |b| b.default_session_ttl_hours = 1,
                "features.e2ee_attachments.default_session_ttl_hours 1 cannot fit features.e2ee_attachments.default_max_bytes at features.e2ee_attachments.min_upload_rate_bps",
            ),
            (
                "developer ttl fits max at the minimum rate",
                |b| b.developer_session_ttl_hours = 27,
                "features.e2ee_attachments.developer_session_ttl_hours 27 cannot fit features.e2ee_attachments.developer_max_bytes",
            ),
            (
                "a slower minimum rate needs a longer ttl",
                |b| b.min_upload_rate_bps = 100_000,
                "features.e2ee_attachments.developer_session_ttl_hours 144 cannot fit features.e2ee_attachments.developer_max_bytes",
            ),
            (
                "a minimum rate of 0 is no rate",
                |b| b.min_upload_rate_bps = 0,
                "features.e2ee_attachments.min_upload_rate_bps must be at least 1",
            ),
            (
                "a session ttl of 0",
                |b| {
                    b.default_session_ttl_hours = 0;
                    b.min_upload_rate_bps = u64::MAX;
                },
                "features.e2ee_attachments.default_session_ttl_hours must be at least 1",
            ),
            (
                "grace at least the complete budget",
                |b| b.complete_grace_secs = 899,
                "features.e2ee_attachments.complete_grace_secs 899 is below features.e2ee_attachments.complete_budget_secs 900",
            ),
            (
                "a complete budget above 0",
                |b| b.complete_budget_secs = 0,
                "features.e2ee_attachments.complete_budget_secs must be above 0",
            ),
            (
                "idle window above the complete budget",
                |b| b.idle_window_secs = 900,
                "features.e2ee_attachments.idle_window_secs 900 must be above features.e2ee_attachments.complete_budget_secs 900",
            ),
            (
                "default fan-out at least one file",
                |b| b.default_fanout_bytes = 5_000_076_315,
                "features.e2ee_attachments.default_fanout_bytes 5000076315 is below one file at features.e2ee_attachments.default_max_bytes",
            ),
            (
                "developer fan-out at least one file",
                |b| b.developer_fanout_bytes = 100_001_525_899,
                "features.e2ee_attachments.developer_fanout_bytes 100001525899 is below one file",
            ),
            (
                "default sender egress at least the fan-out",
                |b| b.default_sender_egress_bytes_per_day = 199_999_999_999,
                "features.e2ee_attachments.default_sender_egress_bytes_per_day 199999999999 is below features.e2ee_attachments.default_fanout_bytes",
            ),
            (
                "developer sender egress at least the fan-out",
                |b| b.developer_sender_egress_bytes_per_day = 1_999_999_999_999,
                "features.e2ee_attachments.developer_sender_egress_bytes_per_day 1999999999999 is below features.e2ee_attachments.developer_fanout_bytes",
            ),
            (
                "developer id of 25 characters",
                |b| b.developer_user_ids = vec![DEV_A[..25].to_owned()],
                "features.e2ee_attachments.developer_user_ids[0] is not a 26-character upper-case ULID",
            ),
            (
                "developer id in lower case",
                |b| b.developer_user_ids = vec![DEV_A.to_lowercase()],
                "features.e2ee_attachments.developer_user_ids[0] is not a 26-character upper-case ULID",
            ),
            (
                "developer id outside Crockford base32",
                |b| b.developer_user_ids = vec![DEV_B.to_owned(), format!("{}U", &DEV_A[..25])],
                "features.e2ee_attachments.developer_user_ids[1] is not a 26-character upper-case ULID",
            ),
            (
                "developer id above 128 bits",
                |b| b.developer_user_ids = vec![format!("8{}", &DEV_A[1..])],
                "features.e2ee_attachments.developer_user_ids[0] is not a 26-character upper-case ULID",
            ),
            (
                "developer ids unique",
                |b| {
                    b.developer_user_ids =
                        vec![DEV_A.to_owned(), DEV_B.to_owned(), DEV_A.to_owned()]
                },
                "features.e2ee_attachments.developer_user_ids[2] repeats an earlier entry",
            ),
            (
                "default retention at least 1",
                |b| b.default_retention_hours = 0,
                "features.e2ee_attachments.default_retention_hours must be at least 1",
            ),
            (
                "developer retention at least 1",
                |b| b.developer_retention_hours = 0,
                "features.e2ee_attachments.developer_retention_hours must be at least 1",
            ),
            (
                "default retention at most a year",
                |b| b.default_retention_hours = 8761,
                "features.e2ee_attachments.default_retention_hours 8761 is above 8760 hours",
            ),
            (
                "developer retention at most a year",
                |b| b.developer_retention_hours = 8761,
                "features.e2ee_attachments.developer_retention_hours 8761 is above 8760 hours",
            ),
            (
                "a recipient day budget of 0",
                |b| b.recipient_egress_bytes_per_day = 0,
                "features.e2ee_attachments.recipient_egress_bytes_per_day must be at least 1",
            ),
            (
                "a fleet day cap of 0",
                |b| b.e2ee_egress_bytes_per_day = 0,
                "features.e2ee_attachments.e2ee_egress_bytes_per_day must be at least 1",
            ),
            (
                "recipient day budget inside the counter range",
                |b| b.recipient_egress_bytes_per_day = 9_223_372_036_854_775_808,
                "features.e2ee_attachments.recipient_egress_bytes_per_day 9223372036854775808 is above 9223372036854775807",
            ),
            (
                "fleet day cap inside the counter range",
                |b| b.e2ee_egress_bytes_per_day = u64::MAX,
                "features.e2ee_attachments.e2ee_egress_bytes_per_day 18446744073709551615 is above 9223372036854775807",
            ),
            (
                "default sender egress inside the counter range",
                |b| b.default_sender_egress_bytes_per_day = 9_223_372_036_854_775_808,
                "features.e2ee_attachments.default_sender_egress_bytes_per_day 9223372036854775808 is above 9223372036854775807",
            ),
            (
                "developer sender egress inside the counter range",
                |b| b.developer_sender_egress_bytes_per_day = 9_223_372_036_854_775_808,
                "features.e2ee_attachments.developer_sender_egress_bytes_per_day 9223372036854775808 is above 9223372036854775807",
            ),
            (
                "default budget inside the counter range",
                |b| b.default_budget_bytes = 9_223_372_036_854_775_808,
                "features.e2ee_attachments.default_budget_bytes 9223372036854775808 is above 9223372036854775807",
            ),
            (
                "developer budget inside the counter range",
                |b| b.developer_budget_bytes = 9_223_372_036_854_775_808,
                "features.e2ee_attachments.developer_budget_bytes 9223372036854775808 is above 9223372036854775807",
            ),
            (
                "default fan-out inside the counter range",
                |b| b.default_fanout_bytes = 9_223_372_036_854_775_808,
                "features.e2ee_attachments.default_fanout_bytes 9223372036854775808 is above 9223372036854775807",
            ),
            (
                "developer fan-out inside the counter range",
                |b| b.developer_fanout_bytes = 9_223_372_036_854_775_808,
                "features.e2ee_attachments.developer_fanout_bytes 9223372036854775808 is above 9223372036854775807",
            ),
            (
                "default ttl, grace and retention inside the backstop",
                |b| b.default_retention_hours = 672,
                "features.e2ee_attachments.default_retention_hours 672 plus features.e2ee_attachments.default_session_ttl_hours 48 plus features.e2ee_attachments.complete_grace_secs 3600 must end within the 720 hour backstop",
            ),
            (
                "developer ttl, grace and retention inside the backstop",
                |b| b.developer_retention_hours = 576,
                "features.e2ee_attachments.developer_retention_hours 576 plus features.e2ee_attachments.developer_session_ttl_hours 144 plus features.e2ee_attachments.complete_grace_secs 3600 must end within the 720 hour backstop",
            ),
            (
                "a long ttl counts against the backstop",
                |b| {
                    b.store_multipart_expiry_hours = 8760;
                    b.developer_session_ttl_hours = 576;
                },
                "features.e2ee_attachments.developer_retention_hours 144 plus features.e2ee_attachments.developer_session_ttl_hours 576 plus",
            ),
            (
                "a started grace hour counts whole against the backstop",
                |b| {
                    b.default_retention_hours = 671;
                    b.complete_grace_secs = 3601;
                },
                "features.e2ee_attachments.default_retention_hours 671 plus features.e2ee_attachments.default_session_ttl_hours 48 plus features.e2ee_attachments.complete_grace_secs 3601",
            ),
        ];

        for (rule, mutate, expected) in rows {
            let mut block = switched_on();
            assert!(block.is_enabled(), "{rule}: the base must be on");
            mutate(&mut block);

            let faults = block.validate().expect_err(rule);
            assert_eq!(faults.len(), 1, "{rule}: exactly one fault, got {faults:?}");
            assert!(
                faults[0].starts_with("features.e2ee_attachments."),
                "{rule}: a fault starts with the full key, got {:?}",
                faults[0]
            );
            assert!(
                faults[0].contains(expected),
                "{rule}: expected {expected:?}, got {:?}",
                faults[0]
            );
            assert!(!block.is_enabled(), "{rule}: the fault must turn it off");
            assert!(block
                .startup_report()
                .starts_with("e2ee_attachments: FEATURE OFF"));
            assert_eq!(block.effective_complete_grace_secs(), 3600, "{rule}");
        }

        // The edges themselves are valid
        let edges: &[(&str, fn(&mut E2eeAttachmentFeatures))] = &[
            ("developer at the ceiling", |b| {
                b.developer_max_bytes = E2EE_STREAMED_PLAINTEXT_CEILING;
                b.developer_budget_bytes = 2 * ae2a_ciphertext_len(E2EE_STREAMED_PLAINTEXT_CEILING);
            }),
            ("default one byte above the one-shot boundary", |b| {
                b.default_max_bytes = E2EE_ONE_SHOT_PLAINTEXT_BOUNDARY + 1
            }),
            ("a store expiry of a year", |b| {
                b.store_multipart_expiry_hours = 8760
            }),
            // 48 + 671 + 1 and 144 + 575 + 1 are both exactly 720
            ("both retentions at the backstop", |b| {
                b.default_retention_hours = 671;
                b.developer_retention_hours = 575;
            }),
            ("the longest ttl under the backstop", |b| {
                b.store_multipart_expiry_hours = 8760;
                b.developer_session_ttl_hours = 575;
            }),
            ("day budgets of one byte", |b| {
                b.recipient_egress_bytes_per_day = 1;
                b.e2ee_egress_bytes_per_day = 1;
            }),
            ("byte settings at the top of the counter range", |b| {
                b.recipient_egress_bytes_per_day = i64::MAX as u64;
                b.e2ee_egress_bytes_per_day = i64::MAX as u64;
                b.developer_sender_egress_bytes_per_day = i64::MAX as u64;
                b.developer_fanout_bytes = i64::MAX as u64;
                b.developer_budget_bytes = i64::MAX as u64;
            }),
            ("default equal to developer", |b| {
                b.developer_max_bytes = 5_000_000_000;
                b.developer_fanout_bytes = 200_000_000_000;
            }),
            ("the dev MinIO override", |b| {
                b.store_multipart_expiry_hours = 72;
                b.developer_session_ttl_hours = 70;
            }),
            ("grace equal to the complete budget", |b| {
                b.complete_grace_secs = 900
            }),
            ("idle window one second above the budget", |b| {
                b.idle_window_secs = 901
            }),
            ("fan-out of exactly one file", |b| {
                b.default_fanout_bytes = 5_000_076_316
            }),
            ("two developers", |b| {
                b.developer_user_ids = vec![DEV_A.to_owned(), DEV_B.to_owned()]
            }),
        ];
        for (edge, mutate) in edges {
            let mut block = switched_on();
            mutate(&mut block);
            assert_eq!(block.validate(), Ok(()), "{edge}");
            assert!(block.is_enabled(), "{edge}");
        }
        let mut grace = switched_on();
        grace.complete_grace_secs = 1800;
        assert_eq!(grace.effective_complete_grace_secs(), 1800);
    }

    /// A wrong type anywhere in the block must not panic the load (every
    /// service unwraps it); the block loads as invalid, and the rest of the
    /// config is untouched
    #[test]
    fn bad_type_in_block_loads_and_disables() {
        let cases: &[(&str, &[(&str, &str)], &str)] = &[
            (
                "[features.e2ee_attachments]\nenabled = \"maybe\"\n",
                &[],
                "features.e2ee_attachments.enabled has the wrong type",
            ),
            (
                "[features.e2ee_attachments]\nenabled = true\ndefault_max_bytes = \"lots\"\n",
                &[],
                "features.e2ee_attachments.default_max_bytes has the wrong type",
            ),
            (
                "[features.e2ee_attachments]\nenabled = true\ndeveloper_max_bytes = -1\n",
                &[],
                "features.e2ee_attachments.developer_max_bytes has the wrong type",
            ),
            (
                "[features.e2ee_attachments]\nenabled = true\ndefault_session_ttl_hours = 5_000_000_000\n",
                &[],
                "features.e2ee_attachments.default_session_ttl_hours has the wrong type",
            ),
            (
                "[features.e2ee_attachments]\nenabled = true\ncomplete_grace_secs = { minutes = 60 }\n",
                &[],
                "features.e2ee_attachments.complete_grace_secs has the wrong type",
            ),
            (
                "[features.e2ee_attachments]\nenabled = true\nidle_window_secs = [7200]\n",
                &[],
                "features.e2ee_attachments.idle_window_secs has the wrong type",
            ),
            (
                "[features.e2ee_attachments]\nenabled = true\ndeveloper_user_ids = 5\n",
                &[],
                "features.e2ee_attachments.developer_user_ids has the wrong type",
            ),
            (
                "[features.e2ee_attachments]\nenabled = true\ndeveloper_user_ids = [1]\n",
                &[],
                "features.e2ee_attachments.developer_user_ids has the wrong type",
            ),
            (
                "[features.e2ee_attachments]\nenable = true\n",
                &[],
                "features.e2ee_attachments.enable is not a known setting",
            ),
            (
                "[features]\ne2ee_attachments = 5\n",
                &[],
                "features.e2ee_attachments must be a table",
            ),
            (
                "[features]\ne2ee_attachments = \"on\"\n",
                &[],
                "features.e2ee_attachments must be a table",
            ),
            (
                "",
                &[
                    ("REVOLT__FEATURES__E2EE_ATTACHMENTS__ENABLED", "true"),
                    ("REVOLT__FEATURES__E2EE_ATTACHMENTS__COMPLETE_GRACE_SECS", "an hour"),
                ],
                "features.e2ee_attachments.complete_grace_secs has the wrong type",
            ),
        ];

        for (toml, env, expected) in cases {
            let settings = build(&[EMBEDDED, *toml], env);
            let block = &settings.features.e2ee_attachments;

            assert!(!block.is_enabled(), "{toml:?} {env:?}: must load disabled");
            let faults = block.validate().expect_err(expected);
            assert!(
                faults.iter().any(|fault| fault.contains(expected)),
                "{toml:?} {env:?}: expected {expected:?}, got {faults:?}"
            );
            assert!(block
                .startup_report()
                .starts_with("e2ee_attachments: FEATURE OFF"));
            assert_eq!(block.effective_complete_grace_secs(), 3600);

            // Everything else loaded as the embedded config says
            assert!(settings.features.e2ee_enabled);
            assert!(settings.features.afk_auto_move);
            assert!(settings.features.ios_call_e2ee);
        }

        // Control: the same harness with good values turns it on, so a red
        // above is the bad value and not the harness
        let settings = build(
            &[
                EMBEDDED,
                "[features.e2ee_attachments]\nenabled = true\ndefault_max_bytes = 4_000_000_000\n",
            ],
            &[],
        );
        assert!(settings.features.e2ee_attachments.is_enabled());
        assert_eq!(
            settings.features.e2ee_attachments.default_max_bytes,
            4_000_000_000
        );
    }

    /// The documented env form arrives as strings, and config-rs's own
    /// coercion still turns them into a bool, numbers and (as one
    /// comma-separated string) the id list
    #[test]
    fn env_string_enables_block() {
        let ids = format!("{DEV_A}, {DEV_B}");
        let built = builder(
            &[EMBEDDED],
            &[
                ("REVOLT__FEATURES__E2EE_ATTACHMENTS__ENABLED", "true"),
                (
                    "REVOLT__FEATURES__E2EE_ATTACHMENTS__DEFAULT_MAX_BYTES",
                    "4000000000",
                ),
                (
                    "REVOLT__FEATURES__E2EE_ATTACHMENTS__DEVELOPER_USER_IDS",
                    ids.as_str(),
                ),
                (
                    "REVOLT__FEATURES__E2EE_ATTACHMENTS__DEVELOPER_SESSION_TTL_HOURS",
                    "70",
                ),
                (
                    "REVOLT__FEATURES__E2EE_ATTACHMENTS__STORE_MULTIPART_EXPIRY_HOURS",
                    "72",
                ),
            ],
        );

        // The value really is a string at the source, or this proves nothing
        let raw = built
            .get::<config::Value>("features.e2ee_attachments.enabled")
            .expect("the env key reached the table");
        assert!(matches!(raw.kind, config::ValueKind::String(_)));

        let block = load(built).features.e2ee_attachments;
        assert_eq!(block.validate(), Ok(()));
        assert!(block.is_enabled());
        assert_eq!(block.default_max_bytes, 4_000_000_000);
        assert_eq!(block.developer_session_ttl_hours, 70);
        assert_eq!(block.store_multipart_expiry_hours, 72);
        assert_eq!(block.developer_user_ids, vec![DEV_A, DEV_B]);
        assert!(block.tier_for(DEV_B).developer);
        assert_eq!(
            block.tier_for("01HZZZZZZZZZZZZZZZZZZZZZZZ").max_bytes,
            4_000_000_000
        );

        // The same string form turns it off again over a file that turned it on
        let block = build(
            &[EMBEDDED, "[features.e2ee_attachments]\nenabled = true\n"],
            &[("REVOLT__FEATURES__E2EE_ATTACHMENTS__ENABLED", "false")],
        )
        .features
        .e2ee_attachments;
        assert_eq!(block.validate(), Ok(()));
        assert!(!block.enabled);
        assert!(!block.is_enabled());
    }

    #[test]
    fn bad_key_report_says_feature_off_and_names_the_key() {
        for (toml, key) in [
            (
                "[features.e2ee_attachments]\nenabled = true\ndefualt_max_bytes = 6000000000\n",
                "defualt_max_bytes",
            ),
            (
                "[features.e2ee_attachments]\nenabled = true\ndefault_max_bytes = \"lots\"\n",
                "default_max_bytes",
            ),
            ("[features.e2ee_attachments]\nenable = true\n", "enable"),
            // A validator fault (not a load fault) names its key the same way
            (
                "[features.e2ee_attachments]\nenabled = true\ndefault_budget_bytes = 10000000000\n",
                "default_budget_bytes",
            ),
            (
                "[features.e2ee_attachments]\nenabled = true\ndeveloper_retention_hours = 9000\n",
                "developer_retention_hours",
            ),
        ] {
            let settings = build(&[EMBEDDED, toml], &[]);
            let block = &settings.features.e2ee_attachments;
            assert!(block.has_faults(), "{toml}");
            assert!(!block.is_enabled(), "{toml}");
            let report = block.startup_report();
            assert!(report.contains("FEATURE OFF"), "{report}");
            assert!(
                report.contains(&format!("features.e2ee_attachments.{key}")),
                "{report}"
            );
            let faults = block.validate().expect_err(toml);
            assert!(
                faults
                    .iter()
                    .all(|fault| fault.starts_with(&format!("features.e2ee_attachments.{key}"))),
                "{faults:?}"
            );
        }

        // A clean block reports no faults and is not flagged
        let clean = switched_on();
        assert!(!clean.has_faults());
        assert!(!clean.startup_report().contains("FEATURE OFF"));
    }

    #[test]
    fn developer_ids_never_logged() {
        let lower_b = DEV_B.to_lowercase();
        let ids = [DEV_A, DEV_B, lower_b.as_str()];
        let assert_no_id = |what: &str, text: &str| {
            for id in ids {
                assert!(!text.contains(id), "{what} names a developer id: {text}");
            }
        };

        let mut block = switched_on();
        block.developer_user_ids = vec![DEV_A.to_owned(), DEV_B.to_owned()];
        let report = block.startup_report();
        assert_eq!(
            report,
            "e2ee_attachments: enabled=true, developers=2, faults=[]"
        );
        assert_no_id("the report", &report);
        assert_no_id("Debug", &format!("{block:?}"));

        // Faults about ids name the position only
        block.developer_user_ids = vec![
            DEV_A.to_owned(),
            DEV_A.to_owned(),
            lower_b.clone(),
            DEV_B[..25].to_owned(),
        ];
        let faults = block.validate().expect_err("bad ids are faults");
        assert_eq!(faults.len(), 3, "{faults:?}");
        assert_no_id("the faults", &faults.join("; "));
        assert_no_id("the faulty report", &block.startup_report());
        assert!(!block.startup_report().contains(&DEV_B[..25]));
        assert!(block.startup_report().contains("developers=4"));

        // Through the loader: the whole Settings Debug (`init()` prints it),
        // a list of the wrong shape, and the env string with a bad id
        let sources: &[(&str, &[(&str, &str)])] = &[
            (
                "[features.e2ee_attachments]\nenabled = true\ndeveloper_user_ids = [\"01ARZ3NDEKTSV4RRFFQ69G5FAV\", \"01BX5ZZKBKACTAV9WEVGEMMVRZ\"]\n",
                &[],
            ),
            (
                "[features.e2ee_attachments]\nenabled = true\ndeveloper_user_ids = [[\"01ARZ3NDEKTSV4RRFFQ69G5FAV\"]]\n",
                &[],
            ),
            (
                "",
                &[(
                    "REVOLT__FEATURES__E2EE_ATTACHMENTS__DEVELOPER_USER_IDS",
                    "01ARZ3NDEKTSV4RRFFQ69G5FAV,01bx5zzkbkactav9wevgemmvrz",
                )],
            ),
        ];
        for (toml, env) in sources {
            let settings = build(&[EMBEDDED, *toml], env);
            let block = &settings.features.e2ee_attachments;
            assert_no_id("the loaded report", &block.startup_report());
            assert_no_id("the Settings Debug", &format!("{settings:?}"));
        }
    }

    #[test]
    fn tier_for_developer_and_default() {
        let mut block = switched_on();
        block.developer_user_ids = vec![DEV_A.to_owned()];

        assert_eq!(
            block.tier_for(DEV_A),
            E2eeAttachmentTier {
                developer: true,
                max_bytes: 100_000_000_000,
                max_ciphertext: 100_001_525_900,
                session_ttl_hours: 144,
                retention_hours: 144,
                fanout_bytes: 2_000_000_000_000,
                budget_bytes: 200_003_051_800,
                sender_egress_bytes_per_day: 2_000_000_000_000,
            }
        );
        assert_eq!(block.tier_for(DEV_B), default_tier());
        // Exact match only: an id in another case is not the listed user
        assert_eq!(block.tier_for(&DEV_A.to_lowercase()), default_tier());
        assert_eq!(block.tier_for(""), default_tier());

        // Fan-out at the default tier: 39 recipient devices of a full file
        let tier = default_tier();
        assert_eq!(tier.fanout_bytes / tier.max_ciphertext, 39);

        // Taking the id off the list drops the user to the default tier
        block.developer_user_ids.clear();
        assert_eq!(block.tier_for(DEV_A), default_tier());

        // A raised default tier follows the config
        block.default_max_bytes = 10_000_000_000;
        block.default_budget_bytes = 2 * ae2a_ciphertext_len(10_000_000_000);
        assert!(block.is_enabled());
        let raised = block.tier_for(DEV_B);
        assert!(!raised.developer);
        assert_eq!(raised.max_bytes, 10_000_000_000);
        assert_eq!(raised.max_ciphertext, 10_000_152_604);
    }

    fn default_egress() -> E2eeEgressLimits {
        E2eeEgressLimits {
            sender_bytes_per_day: 200_000_000_000,
            recipient_bytes_per_day: 50_000_000_000,
            fleet_bytes_per_day: 1_000_000_000_000,
        }
    }

    #[test]
    fn egress_limits_default_and_developer() {
        let mut block = switched_on();
        block.developer_user_ids = vec![DEV_A.to_owned()];

        assert_eq!(block.egress_limits_for(DEV_B), default_egress());
        assert_eq!(
            block.egress_limits_for(DEV_A),
            E2eeEgressLimits {
                sender_bytes_per_day: 2_000_000_000_000,
                ..default_egress()
            }
        );
        // Exact match only, as `tier_for`
        assert_eq!(
            block.egress_limits_for(&DEV_A.to_lowercase()),
            default_egress()
        );
        assert_eq!(block.egress_limits_for(""), default_egress());

        // A valid block is read whatever `enabled` says
        block.enabled = false;
        block.default_sender_egress_bytes_per_day = 300_000_000_000;
        block.developer_sender_egress_bytes_per_day = 3_000_000_000_000;
        block.recipient_egress_bytes_per_day = 60_000_000_000;
        block.e2ee_egress_bytes_per_day = 500_000_000_000;
        assert_eq!(block.validate(), Ok(()));
        assert!(!block.is_enabled());
        assert_eq!(
            block.egress_limits_for(DEV_B),
            E2eeEgressLimits {
                sender_bytes_per_day: 300_000_000_000,
                recipient_bytes_per_day: 60_000_000_000,
                fleet_bytes_per_day: 500_000_000_000,
            }
        );
        assert_eq!(
            block.egress_limits_for(DEV_A).sender_bytes_per_day,
            3_000_000_000_000
        );

        // The top of the counter range converts exactly
        block.e2ee_egress_bytes_per_day = i64::MAX as u64;
        assert_eq!(block.validate(), Ok(()));
        assert_eq!(block.egress_limits_for(DEV_B).fleet_bytes_per_day, i64::MAX);
    }

    #[test]
    fn egress_limits_fall_back_when_block_invalid() {
        // Numbers of its own, a listed developer, and one validator fault
        let mut block = switched_on();
        block.developer_user_ids = vec![DEV_A.to_owned()];
        block.default_sender_egress_bytes_per_day = 300_000_000_000;
        block.developer_sender_egress_bytes_per_day = 3_000_000_000_000;
        block.recipient_egress_bytes_per_day = 60_000_000_000;
        block.e2ee_egress_bytes_per_day = 500_000_000_000;
        assert_eq!(block.validate(), Ok(()));
        assert_eq!(
            block.egress_limits_for(DEV_A).sender_bytes_per_day,
            3_000_000_000_000,
            "the base must read its own numbers"
        );

        block.default_budget_bytes = 1;
        assert!(block.validate().is_err());
        // Defaults at the default tier, for the listed developer too
        assert_eq!(block.egress_limits_for(DEV_A), default_egress());
        assert_eq!(block.egress_limits_for(DEV_B), default_egress());

        // A day budget of 0 or above the counter range is never handed out
        let mut zero = switched_on();
        zero.recipient_egress_bytes_per_day = 0;
        assert_eq!(zero.egress_limits_for(DEV_B), default_egress());
        let mut over = switched_on();
        over.e2ee_egress_bytes_per_day = u64::MAX;
        assert_eq!(over.egress_limits_for(DEV_B), default_egress());

        // A load fault falls back the same way, through the loader
        let loaded = build(
            &[
                EMBEDDED,
                "[features.e2ee_attachments]\nenabled = true\nrecipient_egress_bytes_per_day = 7\ne2ee_egress_bytes_per_day = \"lots\"\n",
            ],
            &[],
        )
        .features
        .e2ee_attachments;
        assert!(loaded.has_faults());
        assert_eq!(loaded.recipient_egress_bytes_per_day, 7);
        assert_eq!(loaded.egress_limits_for(DEV_B), default_egress());

        // Control: the same source without the bad key reads its own number
        let loaded = build(
            &[
                EMBEDDED,
                "[features.e2ee_attachments]\nenabled = true\nrecipient_egress_bytes_per_day = 7\n",
            ],
            &[],
        )
        .features
        .e2ee_attachments;
        assert_eq!(loaded.validate(), Ok(()));
        assert_eq!(
            loaded.egress_limits_for(DEV_B),
            E2eeEgressLimits {
                recipient_bytes_per_day: 7,
                ..default_egress()
            }
        );
    }

    /// Prod carries no `[features.e2ee_attachments]` table at all
    #[test]
    fn absent_block_loads_defaults() {
        let built = builder(&[EMBEDDED], &[]);
        assert!(
            built.get_table("features.e2ee_attachments").is_err(),
            "the source must carry no block, or this proves nothing"
        );
        let absent = load(built).features.e2ee_attachments;
        let default = E2eeAttachmentFeatures::default();

        assert!(!absent.enabled);
        assert!(!absent.is_enabled());
        assert!(!absent.has_faults());
        assert_eq!(absent.validate(), Ok(()));
        assert_eq!(format!("{absent:?}"), format!("{default:?}"));
        assert_eq!(
            absent.startup_report(),
            "e2ee_attachments: enabled=false, developers=0, faults=[]"
        );
        assert_eq!(absent.tier_for(DEV_A), default_tier());
        assert_eq!(absent.egress_limits_for(DEV_A), default_egress());
        assert_eq!(absent.effective_complete_grace_secs(), 3600);

        // The defaults sit inside the 30-day backstop with room to spare:
        // ttl + retention + one grace hour, per tier
        assert_eq!(
            default.default_session_ttl_hours + default.default_retention_hours + 1,
            97
        );
        assert_eq!(
            default.developer_session_ttl_hours + default.developer_retention_hours + 1,
            289
        );
    }

    #[test]
    fn free_self_aborts_is_one() {
        assert_eq!(E2EE_FREE_SELF_ABORTS_PER_DAY, 1);
    }

    #[test]
    fn free_dm_self_aborts_is_three() {
        assert_eq!(super::E2EE_FREE_DM_SELF_ABORTS_PER_DAY, 3);
    }

    // Direct transfer (phase 4 slice 3b, lane B)

    const DIRECT_EXAMPLE_FIRST: &str = "# download_transfer = \"proxied\"";
    const BUCKET: &str = "e2ee-chunked-test";
    const DOWN_KEY_ID: &str = "w1bDownKeyId0123456789";
    const DOWN_SECRET: &str = "w1bDownSecret9876543210";
    const UP_KEY_ID: &str = "w1bUpKeyId0123456789";
    const UP_SECRET: &str = "w1bUpSecret9876543210";
    const SIGNING_VALUES: [&str; 4] = [DOWN_KEY_ID, DOWN_SECRET, UP_KEY_ID, UP_SECRET];

    /// On, downloads direct, with everything that switch needs
    fn direct_download() -> E2eeAttachmentFeatures {
        let mut block = switched_on();
        block.download_transfer = TransferMode::Direct;
        block.chunked_bucket = BUCKET.to_owned();
        block.download_signing_key_id = DOWN_KEY_ID.to_owned();
        block.download_signing_secret = DOWN_SECRET.to_owned();
        block
    }

    /// On, both directions direct, with every credential
    fn direct_both() -> E2eeAttachmentFeatures {
        let mut block = direct_download();
        block.upload_transfer = TransferMode::Direct;
        block.upload_signing_key_id = UP_KEY_ID.to_owned();
        block.upload_signing_secret = UP_SECRET.to_owned();
        block
    }

    fn signing_fault(switch: &str, setting: &str) -> String {
        format!(
            "features.e2ee_attachments.{switch}_{setting} must be set while \
             features.e2ee_attachments.{switch}_transfer is direct"
        )
    }

    fn assert_no_signing_value(what: &str, text: &str) {
        for value in SIGNING_VALUES {
            assert!(!text.contains(value), "{what} quotes a signing value: {text}");
        }
    }

    /// The direct-transfer keys of the embedded Revolt.toml, uncommented
    /// under the block header
    fn uncommented_direct_example() -> String {
        let lines: Vec<&str> = EMBEDDED
            .lines()
            .skip_while(|line| *line != DIRECT_EXAMPLE_FIRST)
            .take_while(|line| line.starts_with("# "))
            .map(|line| &line[2..])
            .collect();
        format!("[features.e2ee_attachments]\n{}\n", lines.join("\n"))
    }

    #[test]
    fn direct_transfer_defaults_and_example() {
        let block = E2eeAttachmentFeatures::default();
        assert_eq!(block.download_transfer, TransferMode::Proxied);
        assert_eq!(block.upload_transfer, TransferMode::Proxied);
        assert_eq!(block.direct_audience, DirectAudience::Listed);
        assert!(block.direct_user_ids.is_empty());
        assert_eq!(block.link_ttl_secs, 60);
        assert_eq!(block.direct_alert_bytes_per_day, 1_000_000_000_000);
        assert!(block.chunked_bucket.is_empty());
        assert!(block.download_signing_key_id.is_empty());
        assert!(block.download_signing_secret.is_empty());
        assert!(block.upload_signing_key_id.is_empty());
        assert!(block.upload_signing_secret.is_empty());
        assert!(block.signing_faults().is_empty());
        assert_eq!(TransferMode::default(), TransferMode::Proxied);
        assert_eq!(TransferMode::Proxied.as_str(), "proxied");
        assert_eq!(TransferMode::Direct.as_str(), "direct");
        assert_eq!(DirectAudience::default(), DirectAudience::Listed);
        assert_eq!(DirectAudience::Listed.as_str(), "listed");
        assert_eq!(DirectAudience::Everyone.as_str(), "everyone");

        // The first example stops before the new keys: uncommenting it on a
        // fleet that still has an older build sets none of them
        assert!(!uncommented_example().contains("_transfer"));
        assert!(!uncommented_example().contains("signing"));
        assert!(!uncommented_example().contains("direct"));

        // The second example names every new key at its default
        let example = uncommented_direct_example();
        assert_eq!(
            example.lines().filter(|line| line.contains(" = ")).count(),
            11
        );
        for key in [
            "download_transfer",
            "upload_transfer",
            "direct_audience",
            "direct_user_ids",
            "link_ttl_secs",
            "direct_alert_bytes_per_day",
            "chunked_bucket",
            "download_signing_key_id",
            "download_signing_secret",
            "upload_signing_key_id",
            "upload_signing_secret",
        ] {
            assert!(example.contains(&format!("\n{key} = ")), "{key}");
        }
        let uncommented = build(&[EMBEDDED, example.as_str()], &[])
            .features
            .e2ee_attachments;
        assert_eq!(uncommented.validate(), Ok(()));
        assert!(!uncommented.is_enabled());
        assert_eq!(format!("{uncommented:?}"), format!("{block:?}"));

        // Both examples together, switched on, are on for autumn too
        let both = uncommented_example().replace("enabled = false", "enabled = true")
            + example
                .strip_prefix("[features.e2ee_attachments]\n")
                .expect("the example starts with the header");
        let on = build(&[EMBEDDED, both.as_str()], &[])
            .features
            .e2ee_attachments;
        assert!(on.is_enabled());
        assert!(on.for_autumn().is_enabled());
    }

    #[test]
    fn link_ttl_bounds_15_to_300() {
        for ttl in [15, 16, 60, 299, 300] {
            let mut block = switched_on();
            block.link_ttl_secs = ttl;
            assert_eq!(block.validate(), Ok(()), "{ttl}");
            assert!(block.is_enabled(), "{ttl}");
        }
        for ttl in [0, 1, 14, 301, 3600, u32::MAX] {
            let mut block = switched_on();
            block.link_ttl_secs = ttl;
            assert_eq!(
                block.validate(),
                Err(vec![format!(
                    "features.e2ee_attachments.link_ttl_secs {ttl} must be between 15 and 300"
                )])
            );
            assert!(!block.is_enabled(), "{ttl}");
            assert!(block
                .startup_report()
                .starts_with("e2ee_attachments: FEATURE OFF"));
        }

        // Through the loader, in the file form and the env form
        for (ttl, on) in [(15, true), (300, true), (14, false), (301, false)] {
            let toml = format!(
                "[features.e2ee_attachments]\nenabled = true\nlink_ttl_secs = {ttl}\n"
            );
            let block = build(&[EMBEDDED, toml.as_str()], &[])
                .features
                .e2ee_attachments;
            assert_eq!(block.link_ttl_secs, ttl);
            assert_eq!(block.is_enabled(), on, "file {ttl}");

            let ttl_text = ttl.to_string();
            let block = build(
                &[EMBEDDED],
                &[
                    ("REVOLT__FEATURES__E2EE_ATTACHMENTS__ENABLED", "true"),
                    (
                        "REVOLT__FEATURES__E2EE_ATTACHMENTS__LINK_TTL_SECS",
                        ttl_text.as_str(),
                    ),
                ],
            )
            .features
            .e2ee_attachments;
            assert_eq!(block.link_ttl_secs, ttl);
            assert_eq!(block.is_enabled(), on, "env {ttl}");
        }
    }

    #[test]
    fn direct_alert_bounds() {
        for bytes in [1, 2, 1_000_000_000_000, i64::MAX as u64] {
            let mut block = switched_on();
            block.direct_alert_bytes_per_day = bytes;
            assert_eq!(block.validate(), Ok(()), "{bytes}");
            assert!(block.is_enabled(), "{bytes}");
        }

        let mut zero = switched_on();
        zero.direct_alert_bytes_per_day = 0;
        assert_eq!(
            zero.validate(),
            Err(vec![
                "features.e2ee_attachments.direct_alert_bytes_per_day must be at least 1"
                    .to_owned()
            ])
        );
        assert!(!zero.is_enabled());

        for bytes in [i64::MAX as u64 + 1, u64::MAX] {
            let mut over = switched_on();
            over.direct_alert_bytes_per_day = bytes;
            assert_eq!(
                over.validate(),
                Err(vec![format!(
                    "features.e2ee_attachments.direct_alert_bytes_per_day {bytes} is above 9223372036854775807"
                )])
            );
            assert!(!over.is_enabled(), "{bytes}");
        }

        // Through the loader: a value is read, a negative one is a load fault
        let read = build(
            &[
                EMBEDDED,
                "[features.e2ee_attachments]\nenabled = true\ndirect_alert_bytes_per_day = 7\n",
            ],
            &[],
        )
        .features
        .e2ee_attachments;
        assert_eq!(read.direct_alert_bytes_per_day, 7);
        assert!(read.is_enabled());

        let negative = build(
            &[
                EMBEDDED,
                "[features.e2ee_attachments]\nenabled = true\ndirect_alert_bytes_per_day = -1\n",
            ],
            &[],
        )
        .features
        .e2ee_attachments;
        assert!(!negative.is_enabled());
        assert_eq!(
            negative.validate(),
            Err(vec![
                "features.e2ee_attachments.direct_alert_bytes_per_day has the wrong type or is out of range"
                    .to_owned()
            ])
        );
    }

    #[test]
    fn transfer_mode_other_word_is_load_fault() {
        // Control: the two words load, in the file form and the env form
        let good = build(
            &[
                EMBEDDED,
                "[features.e2ee_attachments]\nenabled = true\ndownload_transfer = \"direct\"\nupload_transfer = \"proxied\"\nchunked_bucket = \"e2ee-chunked-test\"\n",
            ],
            &[],
        )
        .features
        .e2ee_attachments;
        assert_eq!(good.validate(), Ok(()));
        assert!(good.is_enabled());
        assert_eq!(good.download_transfer, TransferMode::Direct);
        assert_eq!(good.upload_transfer, TransferMode::Proxied);

        let good = build(
            &[EMBEDDED],
            &[
                ("REVOLT__FEATURES__E2EE_ATTACHMENTS__ENABLED", "true"),
                ("REVOLT__FEATURES__E2EE_ATTACHMENTS__UPLOAD_TRANSFER", "direct"),
                ("REVOLT__FEATURES__E2EE_ATTACHMENTS__CHUNKED_BUCKET", BUCKET),
            ],
        )
        .features
        .e2ee_attachments;
        assert_eq!(good.validate(), Ok(()));
        assert!(good.is_enabled());
        assert_eq!(good.download_transfer, TransferMode::Proxied);
        assert_eq!(good.upload_transfer, TransferMode::Direct);
        assert_eq!(good.chunked_bucket, BUCKET);

        // Any other word, or anything that is not a word, is a load fault
        // and the switch stays proxied
        for key in ["download_transfer", "upload_transfer"] {
            for value in [
                "\"presigned\"",
                "\"Direct\"",
                "\"DIRECT\"",
                "\" direct\"",
                "\"\"",
                "true",
                "1",
                "[\"direct\"]",
            ] {
                let toml = format!(
                    "[features.e2ee_attachments]\nenabled = true\n{key} = {value}\nchunked_bucket = \"e2ee-chunked-test\"\n"
                );
                let block = build(&[EMBEDDED, toml.as_str()], &[])
                    .features
                    .e2ee_attachments;
                assert_eq!(
                    block.validate(),
                    Err(vec![format!(
                        "features.e2ee_attachments.{key} must be proxied or direct"
                    )]),
                    "{toml}"
                );
                assert!(!block.is_enabled(), "{toml}");
                assert!(block.has_faults(), "{toml}");
                assert_eq!(block.download_transfer, TransferMode::Proxied, "{toml}");
                assert_eq!(block.upload_transfer, TransferMode::Proxied, "{toml}");
                let report = block.startup_report();
                assert!(report.starts_with("e2ee_attachments: FEATURE OFF"), "{report}");
                assert!(!report.contains("presigned"), "{report}");
            }
        }

        let env = build(
            &[EMBEDDED],
            &[
                ("REVOLT__FEATURES__E2EE_ATTACHMENTS__ENABLED", "true"),
                ("REVOLT__FEATURES__E2EE_ATTACHMENTS__DOWNLOAD_TRANSFER", "Proxied"),
            ],
        )
        .features
        .e2ee_attachments;
        assert!(!env.is_enabled());
        assert_eq!(
            env.validate(),
            Err(vec![
                "features.e2ee_attachments.download_transfer must be proxied or direct".to_owned()
            ])
        );
    }

    #[test]
    fn chunked_bucket_required_while_direct() {
        let expected = "features.e2ee_attachments.chunked_bucket must be set while \
                        features.e2ee_attachments.download_transfer or \
                        features.e2ee_attachments.upload_transfer is direct";
        let switches: &[(&str, fn(&mut E2eeAttachmentFeatures))] = &[
            ("download", |b| b.download_transfer = TransferMode::Direct),
            ("upload", |b| b.upload_transfer = TransferMode::Direct),
            ("both", |b| {
                b.download_transfer = TransferMode::Direct;
                b.upload_transfer = TransferMode::Direct;
            }),
        ];
        for (switch, set) in switches {
            let mut block = switched_on();
            set(&mut block);
            assert_eq!(block.validate(), Err(vec![expected.to_owned()]), "{switch}");
            assert!(!block.is_enabled(), "{switch}");
            assert!(block.startup_report().contains(expected), "{switch}");

            // Naming the bucket is the whole fix for the shared validator
            block.chunked_bucket = BUCKET.to_owned();
            assert_eq!(block.validate(), Ok(()), "{switch}");
            assert!(block.is_enabled(), "{switch}");
        }

        // Proxied both ways, the bucket may be empty or set
        let mut proxied = switched_on();
        assert_eq!(proxied.validate(), Ok(()));
        proxied.chunked_bucket = BUCKET.to_owned();
        assert_eq!(proxied.validate(), Ok(()));
        assert!(proxied.is_enabled());

        // Through the loader
        let loaded = build(
            &[
                EMBEDDED,
                "[features.e2ee_attachments]\nenabled = true\nupload_transfer = \"direct\"\n",
            ],
            &[],
        )
        .features
        .e2ee_attachments;
        assert_eq!(loaded.validate(), Err(vec![expected.to_owned()]));
        assert!(!loaded.is_enabled());
    }

    #[test]
    fn chunked_bucket_helper_falls_back_to_default() {
        let files = FilesS3 {
            endpoint: "http://minio:9000".to_owned(),
            path_style_buckets: true,
            region: "minio".to_owned(),
            access_key_id: "w1bAccessKeyId".to_owned(),
            secret_access_key: "w1bSecretAccessKey".to_owned(),
            default_bucket: "w1b-default-bucket".to_owned(),
        };

        let mut block = switched_on();
        assert_eq!(block.chunked_bucket(&files), "w1b-default-bucket");
        assert_eq!(
            E2eeAttachmentFeatures::default().chunked_bucket(&files),
            "w1b-default-bucket"
        );

        block.chunked_bucket = BUCKET.to_owned();
        assert_eq!(block.chunked_bucket(&files), BUCKET);
        // Whatever the switches say
        assert_eq!(direct_both().chunked_bucket(&files), BUCKET);

        // Through the loader, against the files section of the same config
        let settings = build(&[EMBEDDED], &[]);
        assert!(!settings.files.s3.default_bucket.is_empty());
        assert_eq!(
            settings
                .features
                .e2ee_attachments
                .chunked_bucket(&settings.files.s3),
            settings.files.s3.default_bucket
        );
        let settings = build(
            &[
                EMBEDDED,
                "[features.e2ee_attachments]\nchunked_bucket = \"e2ee-chunked-test\"\n",
            ],
            &[],
        );
        assert_ne!(settings.files.s3.default_bucket, BUCKET);
        assert_eq!(
            settings
                .features
                .e2ee_attachments
                .chunked_bucket(&settings.files.s3),
            BUCKET
        );
    }

    #[test]
    fn direct_without_signing_credentials_is_feature_off() {
        // Control: with its credentials each base is on for autumn, so a red
        // below is the missing credential
        for full in [direct_download(), direct_both()] {
            assert!(full.signing_faults().is_empty());
            let full = full.for_autumn();
            assert_eq!(full.validate(), Ok(()));
            assert!(full.is_enabled());
            assert!(!full.has_faults());
            assert!(!full.startup_report().contains("FEATURE OFF"));
        }

        type Row = (
            &'static str,
            fn(&mut E2eeAttachmentFeatures),
            &'static [(&'static str, &'static str)],
        );
        let rows: &[Row] = &[
            (
                "download without a key id",
                |b| b.download_signing_key_id.clear(),
                &[("download", "signing_key_id")],
            ),
            (
                "download without a secret",
                |b| b.download_signing_secret.clear(),
                &[("download", "signing_secret")],
            ),
            (
                "download with the upload credentials only",
                |b| {
                    b.download_signing_key_id.clear();
                    b.download_signing_secret.clear();
                    b.upload_signing_key_id = UP_KEY_ID.to_owned();
                    b.upload_signing_secret = UP_SECRET.to_owned();
                },
                &[("download", "signing_key_id"), ("download", "signing_secret")],
            ),
            (
                "upload with the download credentials only",
                |b| b.upload_transfer = TransferMode::Direct,
                &[("upload", "signing_key_id"), ("upload", "signing_secret")],
            ),
            (
                "upload without a secret",
                |b| {
                    b.upload_transfer = TransferMode::Direct;
                    b.upload_signing_key_id = UP_KEY_ID.to_owned();
                },
                &[("upload", "signing_secret")],
            ),
            (
                "both without anything",
                |b| {
                    b.upload_transfer = TransferMode::Direct;
                    b.download_signing_key_id.clear();
                    b.download_signing_secret.clear();
                },
                &[
                    ("download", "signing_key_id"),
                    ("download", "signing_secret"),
                    ("upload", "signing_key_id"),
                    ("upload", "signing_secret"),
                ],
            ),
        ];

        for (rule, mutate, missing) in rows {
            let mut block = direct_download();
            mutate(&mut block);
            let expected: Vec<String> = missing
                .iter()
                .map(|(switch, setting)| signing_fault(switch, setting))
                .collect();

            assert_eq!(block.signing_faults(), expected, "{rule}");

            let autumn = block.clone().for_autumn();
            assert!(!autumn.is_enabled(), "{rule}: autumn must read it off");
            assert!(autumn.has_faults(), "{rule}");
            assert_eq!(autumn.validate(), Err(expected.clone()), "{rule}");
            let report = autumn.startup_report();
            assert!(
                report.starts_with("e2ee_attachments: FEATURE OFF"),
                "{rule}: {report}"
            );
            for fault in &expected {
                assert!(report.contains(fault.as_str()), "{rule}: {report}");
            }
            assert_no_signing_value("the report", &report);
            assert_no_signing_value("Debug", &format!("{autumn:?}"));

            // Off as any invalid block is: no number of its own is handed out
            assert_eq!(autumn.egress_limits_for(DEV_B), default_egress(), "{rule}");
            assert_eq!(autumn.effective_complete_grace_secs(), 3600, "{rule}");

            // A second pass adds nothing
            assert_eq!(autumn.clone().for_autumn().validate(), Err(expected), "{rule}");
        }

        // Through the loader: the switch from a file, then the credentials
        // from the environment
        let toml = "[features.e2ee_attachments]\nenabled = true\ndownload_transfer = \"direct\"\nchunked_bucket = \"e2ee-chunked-test\"\n";
        let bare = build(&[EMBEDDED, toml], &[]).features.e2ee_attachments;
        assert!(!bare.for_autumn().is_enabled());

        let with_key_only = build(
            &[EMBEDDED, toml],
            &[(
                "REVOLT__FEATURES__E2EE_ATTACHMENTS__DOWNLOAD_SIGNING_KEY_ID",
                DOWN_KEY_ID,
            )],
        )
        .features
        .e2ee_attachments
        .for_autumn();
        assert!(!with_key_only.is_enabled());
        assert_eq!(
            with_key_only.validate(),
            Err(vec![signing_fault("download", "signing_secret")])
        );

        let complete = build(
            &[EMBEDDED, toml],
            &[
                (
                    "REVOLT__FEATURES__E2EE_ATTACHMENTS__DOWNLOAD_SIGNING_KEY_ID",
                    DOWN_KEY_ID,
                ),
                (
                    "REVOLT__FEATURES__E2EE_ATTACHMENTS__DOWNLOAD_SIGNING_SECRET",
                    DOWN_SECRET,
                ),
            ],
        )
        .features
        .e2ee_attachments
        .for_autumn();
        assert_eq!(complete.download_signing_key_id, DOWN_KEY_ID);
        assert_eq!(complete.download_signing_secret, DOWN_SECRET);
        assert_eq!(complete.validate(), Ok(()));
        assert!(complete.is_enabled());
    }

    #[test]
    fn proxied_with_empty_credentials_is_valid() {
        let rows: &[(&str, fn(&mut E2eeAttachmentFeatures))] = &[
            ("nothing set", |_| {}),
            ("the bucket set", |b| b.chunked_bucket = BUCKET.to_owned()),
            ("a key id without its secret", |b| {
                b.download_signing_key_id = DOWN_KEY_ID.to_owned();
                b.upload_signing_key_id = UP_KEY_ID.to_owned();
            }),
            ("a secret without its key id", |b| {
                b.download_signing_secret = DOWN_SECRET.to_owned();
                b.upload_signing_secret = UP_SECRET.to_owned();
            }),
        ];
        for (rule, mutate) in rows {
            let mut block = switched_on();
            mutate(&mut block);
            assert_eq!(block.download_transfer, TransferMode::Proxied);
            assert_eq!(block.upload_transfer, TransferMode::Proxied);
            assert!(block.signing_faults().is_empty(), "{rule}");

            let autumn = block.for_autumn();
            assert_eq!(autumn.validate(), Ok(()), "{rule}");
            assert!(autumn.is_enabled(), "{rule}");
            assert!(!autumn.has_faults(), "{rule}");
        }

        // Back at proxied with the download token deleted, uploads still
        // direct: only the direction at direct needs its credentials
        let mut block = direct_both();
        block.download_transfer = TransferMode::Proxied;
        block.download_signing_key_id.clear();
        block.download_signing_secret.clear();
        assert!(block.signing_faults().is_empty());
        let autumn = block.for_autumn();
        assert_eq!(autumn.validate(), Ok(()));
        assert!(autumn.is_enabled());
        assert_eq!(
            autumn.startup_report(),
            "e2ee_attachments: enabled=true, developers=0, faults=[]"
        );

        // Through the loader: a block that sets none of the new keys
        let loaded = build(
            &[EMBEDDED, "[features.e2ee_attachments]\nenabled = true\n"],
            &[],
        )
        .features
        .e2ee_attachments
        .for_autumn();
        assert_eq!(loaded.validate(), Ok(()));
        assert!(loaded.is_enabled());

        // And no block at all stays off without a fault
        let absent = build(&[EMBEDDED], &[])
            .features
            .e2ee_attachments
            .for_autumn();
        assert!(!absent.is_enabled());
        assert!(!absent.has_faults());
        assert_eq!(
            absent.startup_report(),
            "e2ee_attachments: enabled=false, developers=0, faults=[]"
        );
    }

    /// crond reads the same block without `for_autumn` and holds no signing
    /// secrets: the shared validator must not know the credential rule
    #[test]
    fn crond_ignores_signing_rule() {
        let rows: &[(&str, fn(&mut E2eeAttachmentFeatures))] = &[
            ("download", |b| b.download_transfer = TransferMode::Direct),
            ("upload", |b| b.upload_transfer = TransferMode::Direct),
            ("both", |b| {
                b.download_transfer = TransferMode::Direct;
                b.upload_transfer = TransferMode::Direct;
            }),
        ];
        for (switch, set) in rows {
            let mut block = switched_on();
            set(&mut block);
            block.chunked_bucket = BUCKET.to_owned();
            block.complete_grace_secs = 1800;

            // The rule does apply to this block, or this proves nothing
            assert!(!block.signing_faults().is_empty(), "{switch}");
            assert!(!block.clone().for_autumn().is_enabled(), "{switch}");

            assert_eq!(block.validate(), Ok(()), "{switch}");
            assert!(block.is_enabled(), "{switch}");
            assert!(!block.has_faults(), "{switch}");
            assert_eq!(
                block.startup_report(),
                "e2ee_attachments: enabled=true, developers=0, faults=[]",
                "{switch}"
            );
            // crond's own reads come from the block, not the fallback
            assert_eq!(block.effective_complete_grace_secs(), 1800, "{switch}");
        }

        // Through the loader, as crond gets it
        let loaded = build(
            &[
                EMBEDDED,
                "[features.e2ee_attachments]\nenabled = true\ndownload_transfer = \"direct\"\nupload_transfer = \"direct\"\nchunked_bucket = \"e2ee-chunked-test\"\ncomplete_grace_secs = 1800\n",
            ],
            &[],
        )
        .features
        .e2ee_attachments;
        assert_eq!(loaded.signing_faults().len(), 4);
        assert_eq!(loaded.validate(), Ok(()));
        assert!(loaded.is_enabled());
        assert!(!loaded.has_faults());
        assert_eq!(loaded.effective_complete_grace_secs(), 1800);
    }

    #[test]
    fn secrets_redacted_in_debug() {
        let block = direct_both();
        let debug = format!("{block:?}");
        assert_no_signing_value("Debug", &debug);
        assert!(debug.contains("download_signing_secret: <redacted>"), "{debug}");
        assert!(debug.contains("upload_signing_secret: <redacted>"), "{debug}");
        assert!(debug.contains("download_signing_key_id: <set>"), "{debug}");
        assert!(debug.contains("upload_signing_key_id: <set>"), "{debug}");
        assert!(debug.contains("download_transfer: Direct"), "{debug}");
        assert!(debug.contains("direct_audience: Listed"), "{debug}");
        assert!(debug.contains("direct_user_ids: <0 ids>"), "{debug}");
        assert!(debug.contains(&format!("chunked_bucket: {BUCKET:?}")), "{debug}");
        assert_no_signing_value("the report", &block.startup_report());

        // An unset secret prints the same, so Debug does not tell them apart
        let empty = format!("{:?}", E2eeAttachmentFeatures::default());
        assert!(empty.contains("download_signing_secret: <redacted>"), "{empty}");
        assert!(empty.contains("upload_signing_secret: <redacted>"), "{empty}");
        assert!(empty.contains("download_signing_key_id: <empty>"), "{empty}");
        assert!(empty.contains("upload_signing_key_id: <empty>"), "{empty}");

        // Faults of every kind beside the values: none quotes one
        let mut faulty = direct_both();
        faulty.link_ttl_secs = 5;
        faulty.direct_alert_bytes_per_day = 0;
        faulty.chunked_bucket.clear();
        faulty.upload_signing_secret.clear();
        let faulty = faulty.for_autumn();
        let faults = faulty.validate().expect_err("the block is faulty");
        assert_eq!(faults.len(), 4, "{faults:?}");
        assert_no_signing_value("the faults", &faults.join("; "));
        assert_no_signing_value("the faulty report", &faulty.startup_report());
        assert_no_signing_value("the faulty Debug", &format!("{faulty:?}"));

        // Through the loader: the whole Settings Debug (`init()` prints it),
        // from a file, from the environment, and with a value of the wrong
        // shape
        let file = format!(
            "[features.e2ee_attachments]\nenabled = true\ndownload_transfer = \"direct\"\nupload_transfer = \"direct\"\nchunked_bucket = \"e2ee-chunked-test\"\ndownload_signing_key_id = \"{DOWN_KEY_ID}\"\ndownload_signing_secret = \"{DOWN_SECRET}\"\nupload_signing_key_id = \"{UP_KEY_ID}\"\nupload_signing_secret = \"{UP_SECRET}\"\n"
        );
        let wrong_shape = format!(
            "[features.e2ee_attachments]\nenabled = true\ndownload_signing_key_id = [\"{DOWN_KEY_ID}\"]\ndownload_signing_secret = {{ value = \"{DOWN_SECRET}\" }}\nupload_signing_key_id = \"{UP_KEY_ID}\"\nupload_signing_secret = \"{UP_SECRET}\"\nupload_transfer = \"{UP_SECRET}\"\n"
        );
        let sources: &[(&str, &[(&str, &str)], bool)] = &[
            (file.as_str(), &[], true),
            (
                "[features.e2ee_attachments]\nenabled = true\n",
                &[
                    (
                        "REVOLT__FEATURES__E2EE_ATTACHMENTS__DOWNLOAD_SIGNING_KEY_ID",
                        DOWN_KEY_ID,
                    ),
                    (
                        "REVOLT__FEATURES__E2EE_ATTACHMENTS__DOWNLOAD_SIGNING_SECRET",
                        DOWN_SECRET,
                    ),
                    (
                        "REVOLT__FEATURES__E2EE_ATTACHMENTS__UPLOAD_SIGNING_KEY_ID",
                        UP_KEY_ID,
                    ),
                    (
                        "REVOLT__FEATURES__E2EE_ATTACHMENTS__UPLOAD_SIGNING_SECRET",
                        UP_SECRET,
                    ),
                ],
                true,
            ),
            (wrong_shape.as_str(), &[], false),
        ];
        for (toml, env, on) in sources {
            let settings = build(&[EMBEDDED, *toml], env);
            assert_no_signing_value("the Settings Debug", &format!("{settings:?}"));
            let block = settings.features.e2ee_attachments.for_autumn();
            assert_eq!(block.is_enabled(), *on, "{toml}");
            assert_no_signing_value("the loaded report", &block.startup_report());
            assert_no_signing_value("the loaded Debug", &format!("{block:?}"));
            if *on {
                // The values did load, or the checks above prove nothing
                assert_eq!(block.download_signing_key_id, DOWN_KEY_ID);
                assert_eq!(block.download_signing_secret, DOWN_SECRET);
                assert_eq!(block.upload_signing_key_id, UP_KEY_ID);
                assert_eq!(block.upload_signing_secret, UP_SECRET);
            } else {
                let faults = block.validate().expect_err("the wrong shapes are faults");
                assert_eq!(faults.len(), 3, "{faults:?}");
            }
        }
    }

    // Who may go direct

    const PROXIED: Transfer = Transfer {
        download: TransferMode::Proxied,
        upload: TransferMode::Proxied,
    };

    const BUCKET_FAULT: &str = "features.e2ee_attachments.chunked_bucket must be 3 to 63 \
                                lowercase letters, digits or hyphens, starting and ending with \
                                a letter or digit";

    /// Each direction alone at direct, then both, with every credential, and
    /// what a caller in the audience gets
    fn direct_switches() -> [(&'static str, E2eeAttachmentFeatures, Transfer); 3] {
        let download = direct_download();
        let mut upload = direct_both();
        upload.download_transfer = TransferMode::Proxied;
        [
            (
                "download",
                download,
                Transfer {
                    download: TransferMode::Direct,
                    upload: TransferMode::Proxied,
                },
            ),
            (
                "upload",
                upload,
                Transfer {
                    download: TransferMode::Proxied,
                    upload: TransferMode::Direct,
                },
            ),
            (
                "both",
                direct_both(),
                Transfer {
                    download: TransferMode::Direct,
                    upload: TransferMode::Direct,
                },
            ),
        ]
    }

    #[test]
    fn transfer_for_defaults_give_nobody_direct() {
        assert_eq!(
            E2eeAttachmentFeatures::default().transfer_for(DEV_A),
            PROXIED
        );
        assert_eq!(switched_on().transfer_for(DEV_A), PROXIED);
        for (switch, block, _) in direct_switches() {
            assert_eq!(block.direct_audience, DirectAudience::Listed, "{switch}");
            assert!(block.is_enabled(), "{switch}");
            assert_eq!(block.transfer_for(DEV_A), PROXIED, "{switch}");
        }

        // Through the loader: switches alone, without either new key
        let loaded = build(
            &[
                EMBEDDED,
                "[features.e2ee_attachments]\nenabled = true\ndownload_transfer = \"direct\"\nupload_transfer = \"direct\"\nchunked_bucket = \"e2ee-chunked-test\"\n",
            ],
            &[],
        )
        .features
        .e2ee_attachments;
        assert!(loaded.is_enabled());
        assert_eq!(loaded.direct_audience, DirectAudience::Listed);
        assert!(loaded.direct_user_ids.is_empty());
        assert_eq!(loaded.transfer_for(DEV_A), PROXIED);
    }

    #[test]
    fn transfer_for_listed_caller_follows_each_switch() {
        for (switch, mut block, expected) in direct_switches() {
            block.direct_user_ids = vec![DEV_A.to_owned(), DEV_B.to_owned()];
            assert_eq!(block.transfer_for(DEV_A), expected, "{switch}");
            assert_eq!(block.transfer_for(DEV_B), expected, "{switch}");
            // As autumn reads the block
            let autumn = block.for_autumn();
            assert_eq!(autumn.transfer_for(DEV_A), expected, "{switch}");
        }

        // Being listed is no switch of its own
        let mut proxied = switched_on();
        proxied.direct_user_ids = vec![DEV_A.to_owned()];
        assert!(proxied.is_enabled());
        assert_eq!(proxied.transfer_for(DEV_A), PROXIED);
    }

    #[test]
    fn transfer_for_unlisted_caller_is_proxied() {
        for (switch, mut block, expected) in direct_switches() {
            block.direct_user_ids = vec![DEV_A.to_owned()];
            // Control: the block does hand out direct to the listed caller
            assert_eq!(block.transfer_for(DEV_A), expected, "{switch}");
            assert_eq!(block.transfer_for(DEV_B), PROXIED, "{switch}");
            assert_eq!(block.transfer_for(""), PROXIED, "{switch}");
        }
    }

    #[test]
    fn transfer_for_empty_list_is_nobody() {
        for (switch, block, _) in direct_switches() {
            assert!(block.direct_user_ids.is_empty());
            // A valid block that is on, not a fault
            assert_eq!(block.validate(), Ok(()), "{switch}");
            assert!(block.is_enabled(), "{switch}");
            for caller in [DEV_A, DEV_B, ""] {
                assert_eq!(block.transfer_for(caller), PROXIED, "{switch}");
            }
        }
    }

    #[test]
    fn transfer_for_everyone_admits_every_caller() {
        for (switch, mut block, expected) in direct_switches() {
            block.direct_audience = DirectAudience::Everyone;
            assert_eq!(block.validate(), Ok(()), "{switch}");
            assert_eq!(block.transfer_for(DEV_A), expected, "{switch}");
            assert_eq!(block.transfer_for(DEV_B), expected, "{switch}");

            // A list left in place narrows nothing
            block.direct_user_ids = vec![DEV_A.to_owned()];
            assert_eq!(block.transfer_for(DEV_B), expected, "{switch}");
        }

        // The switches still decide
        let mut proxied = switched_on();
        proxied.direct_audience = DirectAudience::Everyone;
        assert!(proxied.is_enabled());
        assert_eq!(proxied.transfer_for(DEV_A), PROXIED);
    }

    #[test]
    fn transfer_for_disabled_block_is_proxied() {
        for audience in [DirectAudience::Listed, DirectAudience::Everyone] {
            for (switch, mut block, expected) in direct_switches() {
                block.direct_audience = audience;
                block.direct_user_ids = vec![DEV_A.to_owned()];
                assert_eq!(block.transfer_for(DEV_A), expected, "{switch}");

                block.enabled = false;
                assert_eq!(block.validate(), Ok(()), "{switch}");
                assert_eq!(block.transfer_for(DEV_A), PROXIED, "{switch} {audience:?}");
            }
        }
    }

    #[test]
    fn transfer_for_faulty_block_is_proxied() {
        for audience in [DirectAudience::Listed, DirectAudience::Everyone] {
            for (switch, mut base, expected) in direct_switches() {
                base.direct_audience = audience;
                base.direct_user_ids = vec![DEV_A.to_owned()];
                assert_eq!(base.transfer_for(DEV_A), expected, "{switch}");

                // A validator fault, of a key that has nothing to do with it
                let mut invalid = base.clone();
                invalid.default_budget_bytes = 1;
                assert_eq!(
                    invalid.transfer_for(DEV_A),
                    PROXIED,
                    "{switch} {audience:?}"
                );

                // Another entry of the list itself
                let mut bad_list = base.clone();
                bad_list.direct_user_ids.push(DEV_B.to_lowercase());
                assert_eq!(
                    bad_list.transfer_for(DEV_A),
                    PROXIED,
                    "{switch} {audience:?}"
                );

                // A missing signing secret, which only autumn's reading knows
                let mut unsigned = base.clone();
                unsigned.download_signing_secret.clear();
                unsigned.upload_signing_secret.clear();
                assert_eq!(
                    unsigned.for_autumn().transfer_for(DEV_A),
                    PROXIED,
                    "{switch} {audience:?}"
                );
            }
        }

        // A load fault, through the loader
        let good = "[features.e2ee_attachments]\nenabled = true\ndownload_transfer = \"direct\"\nupload_transfer = \"direct\"\nchunked_bucket = \"e2ee-chunked-test\"\ndirect_audience = \"everyone\"\n";
        let loaded = build(&[EMBEDDED, good], &[]).features.e2ee_attachments;
        assert_eq!(
            loaded.transfer_for(DEV_A),
            Transfer {
                download: TransferMode::Direct,
                upload: TransferMode::Direct,
            }
        );
        let bad = format!("{good}not_a_setting = 1\n");
        let loaded = build(&[EMBEDDED, bad.as_str()], &[])
            .features
            .e2ee_attachments;
        assert_eq!(loaded.download_transfer, TransferMode::Direct);
        assert_eq!(loaded.direct_audience, DirectAudience::Everyone);
        assert_eq!(loaded.transfer_for(DEV_A), PROXIED);
    }

    #[test]
    fn direct_list_and_developer_list_are_separate() {
        for (switch, mut block, expected) in direct_switches() {
            // The developer list alone gives nobody direct
            block.developer_user_ids = vec![DEV_A.to_owned()];
            assert!(block.is_enabled(), "{switch}");
            assert!(block.tier_for(DEV_A).developer, "{switch}");
            assert_eq!(block.transfer_for(DEV_A), PROXIED, "{switch}");

            // And a listed caller stays on the default tier
            block.direct_user_ids = vec![DEV_B.to_owned()];
            assert_eq!(block.transfer_for(DEV_B), expected, "{switch}");
            assert_eq!(block.transfer_for(DEV_A), PROXIED, "{switch}");
            assert_eq!(block.tier_for(DEV_B), default_tier(), "{switch}");
            assert_eq!(block.egress_limits_for(DEV_B), default_egress(), "{switch}");

            // The same id may be on both lists
            block.direct_user_ids.push(DEV_A.to_owned());
            assert_eq!(block.validate(), Ok(()), "{switch}");
            assert_eq!(block.transfer_for(DEV_A), expected, "{switch}");
            assert!(block.tier_for(DEV_A).developer, "{switch}");
        }
    }

    #[test]
    fn transfer_for_matches_the_exact_id_only() {
        let near = [
            DEV_A.to_lowercase(),
            format!(" {DEV_A}"),
            format!("{DEV_A} "),
            format!("{DEV_A}\n"),
            DEV_A[..25].to_owned(),
            format!("{DEV_A}0"),
        ];
        for (switch, mut block, expected) in direct_switches() {
            block.direct_user_ids = vec![DEV_A.to_owned()];
            assert_eq!(block.transfer_for(DEV_A), expected, "{switch}");
            for caller in &near {
                assert_eq!(block.transfer_for(caller), PROXIED, "{switch} {caller:?}");
            }

            // The other way round, a list entry that is not a plain id lets
            // nobody in, the caller who sends the very same text included
            for entry in &near {
                block.direct_user_ids = vec![entry.clone()];
                assert_eq!(block.transfer_for(DEV_A), PROXIED, "{switch} {entry:?}");
                assert_eq!(block.transfer_for(entry), PROXIED, "{switch} {entry:?}");
            }
        }
    }

    #[test]
    fn both_id_lists_get_the_same_checks() {
        type Set = fn(&mut E2eeAttachmentFeatures, Vec<String>);
        let lists: &[(&str, Set)] = &[
            ("developer_user_ids", |b, ids| b.developer_user_ids = ids),
            ("direct_user_ids", |b, ids| b.direct_user_ids = ids),
        ];
        let not_a_ulid = "is not a 26-character upper-case ULID";
        let repeats = "repeats an earlier entry";
        let rows: &[(&str, Vec<String>, &[(usize, &str)])] = &[
            ("good ids", vec![DEV_A.to_owned(), DEV_B.to_owned()], &[]),
            ("an empty entry", vec![String::new()], &[(0, not_a_ulid)]),
            (
                "25 characters",
                vec![DEV_A[..25].to_owned()],
                &[(0, not_a_ulid)],
            ),
            (
                "27 characters",
                vec![format!("{DEV_A}0")],
                &[(0, not_a_ulid)],
            ),
            (
                "lower case, second",
                vec![DEV_A.to_owned(), DEV_B.to_lowercase()],
                &[(1, not_a_ulid)],
            ),
            ("padded", vec![format!(" {DEV_A}")], &[(0, not_a_ulid)]),
            (
                "outside Crockford base32",
                vec![format!("{}U", &DEV_A[..25])],
                &[(0, not_a_ulid)],
            ),
            (
                "above 128 bits",
                vec![format!("8{}", &DEV_A[1..])],
                &[(0, not_a_ulid)],
            ),
            (
                "a repeat, third",
                vec![DEV_A.to_owned(), DEV_B.to_owned(), DEV_A.to_owned()],
                &[(2, repeats)],
            ),
            (
                "one of each",
                vec![DEV_A.to_owned(), DEV_A.to_owned(), DEV_B[..25].to_owned()],
                &[(1, repeats), (2, not_a_ulid)],
            ),
        ];

        for (key, set) in lists {
            for (rule, ids, expected) in rows {
                let mut block = switched_on();
                set(&mut block, ids.clone());
                let expected: Vec<String> = expected
                    .iter()
                    .map(|(at, fault)| format!("features.e2ee_attachments.{key}[{at}] {fault}"))
                    .collect();
                assert_eq!(
                    block.validate().err().unwrap_or_default(),
                    expected,
                    "{key}: {rule}"
                );
                assert_eq!(block.is_enabled(), expected.is_empty(), "{key}: {rule}");
            }
        }
    }

    #[test]
    fn direct_ids_never_logged() {
        let lower_b = DEV_B.to_lowercase();
        let ids = [&DEV_A[..25], &DEV_B[..25], &lower_b[..25]];
        let assert_no_id = |what: &str, text: &str| {
            for id in ids {
                assert!(!text.contains(id), "{what} names a listed id: {text}");
            }
        };

        let mut block = direct_both();
        block.direct_user_ids = vec![DEV_A.to_owned(), DEV_B.to_owned()];
        assert!(block.is_enabled());
        let debug = format!("{block:?}");
        assert!(debug.contains("direct_user_ids: <2 ids>"), "{debug}");
        assert!(debug.contains("direct_audience: Listed"), "{debug}");
        assert_no_id("Debug", &debug);
        assert_no_id("the report", &block.startup_report());
        block.direct_audience = DirectAudience::Everyone;
        let debug = format!("{block:?}");
        assert!(debug.contains("direct_audience: Everyone"), "{debug}");

        // Faults about ids name the position only
        block.direct_user_ids = vec![
            DEV_A.to_owned(),
            DEV_A.to_owned(),
            lower_b.clone(),
            DEV_B[..25].to_owned(),
        ];
        let faults = block.validate().expect_err("bad ids are faults");
        assert_eq!(faults.len(), 3, "{faults:?}");
        assert_no_id("the faults", &faults.join("; "));
        let report = block.startup_report();
        assert!(
            report.contains("features.e2ee_attachments.direct_user_ids[2] "),
            "{report}"
        );
        assert_no_id("the faulty report", &report);
        assert_no_id("the faulty Debug", &format!("{block:?}"));

        // Through the loader: a good list, a list of the wrong shape, an id
        // in the place of the audience word, and the env string with a bad id
        type Source<'a> = (&'a str, &'a [(&'a str, &'a str)], bool);
        let sources: &[Source] = &[
            (
                "[features.e2ee_attachments]\nenabled = true\ndirect_user_ids = [\"01ARZ3NDEKTSV4RRFFQ69G5FAV\", \"01BX5ZZKBKACTAV9WEVGEMMVRZ\"]\n",
                &[],
                true,
            ),
            (
                "[features.e2ee_attachments]\nenabled = true\ndirect_user_ids = [[\"01ARZ3NDEKTSV4RRFFQ69G5FAV\"]]\n",
                &[],
                false,
            ),
            (
                "[features.e2ee_attachments]\nenabled = true\ndirect_audience = \"01ARZ3NDEKTSV4RRFFQ69G5FAV\"\n",
                &[],
                false,
            ),
            (
                "[features.e2ee_attachments]\nenabled = true\n",
                &[(
                    "REVOLT__FEATURES__E2EE_ATTACHMENTS__DIRECT_USER_IDS",
                    "01ARZ3NDEKTSV4RRFFQ69G5FAV,01bx5zzkbkactav9wevgemmvrz",
                )],
                false,
            ),
        ];
        for (toml, env, on) in sources {
            let settings = build(&[EMBEDDED, *toml], env);
            assert_no_id("the Settings Debug", &format!("{settings:?}"));
            let block = &settings.features.e2ee_attachments;
            assert_eq!(block.is_enabled(), *on, "{toml}");
            assert_no_id("the loaded report", &block.startup_report());
            assert_no_id(
                "the loaded faults",
                &block.validate().err().unwrap_or_default().join("; "),
            );
        }
    }

    #[test]
    fn direct_audience_and_ids_load_from_file_and_env() {
        let file = build(
            &[
                EMBEDDED,
                "[features.e2ee_attachments]\nenabled = true\ndownload_transfer = \"direct\"\nchunked_bucket = \"e2ee-chunked-test\"\ndirect_audience = \"listed\"\ndirect_user_ids = [\"01ARZ3NDEKTSV4RRFFQ69G5FAV\", \"01BX5ZZKBKACTAV9WEVGEMMVRZ\"]\n",
            ],
            &[],
        )
        .features
        .e2ee_attachments;
        assert_eq!(file.validate(), Ok(()));
        assert!(file.is_enabled());
        assert_eq!(file.direct_audience, DirectAudience::Listed);
        assert_eq!(file.direct_user_ids, vec![DEV_A, DEV_B]);
        assert!(file.developer_user_ids.is_empty());
        assert_eq!(file.transfer_for(DEV_B).download, TransferMode::Direct);

        // One comma-separated string: spaces and a trailing comma are fine
        let ids = format!("{DEV_A}, {DEV_B},");
        let env = build(
            &[EMBEDDED],
            &[
                ("REVOLT__FEATURES__E2EE_ATTACHMENTS__ENABLED", "true"),
                (
                    "REVOLT__FEATURES__E2EE_ATTACHMENTS__UPLOAD_TRANSFER",
                    "direct",
                ),
                ("REVOLT__FEATURES__E2EE_ATTACHMENTS__CHUNKED_BUCKET", BUCKET),
                (
                    "REVOLT__FEATURES__E2EE_ATTACHMENTS__DIRECT_AUDIENCE",
                    "listed",
                ),
                (
                    "REVOLT__FEATURES__E2EE_ATTACHMENTS__DIRECT_USER_IDS",
                    ids.as_str(),
                ),
            ],
        )
        .features
        .e2ee_attachments;
        assert_eq!(env.validate(), Ok(()));
        assert!(env.is_enabled());
        assert_eq!(env.direct_audience, DirectAudience::Listed);
        assert_eq!(env.direct_user_ids, vec![DEV_A, DEV_B]);
        assert_eq!(env.transfer_for(DEV_A).upload, TransferMode::Direct);

        // The other word, in both forms; the environment wins over the file
        let file = build(
            &[
                EMBEDDED,
                "[features.e2ee_attachments]\nenabled = true\ndirect_audience = \"everyone\"\n",
            ],
            &[],
        )
        .features
        .e2ee_attachments;
        assert!(file.is_enabled());
        assert_eq!(file.direct_audience, DirectAudience::Everyone);
        let env = build(
            &[
                EMBEDDED,
                "[features.e2ee_attachments]\nenabled = true\ndirect_audience = \"listed\"\n",
            ],
            &[(
                "REVOLT__FEATURES__E2EE_ATTACHMENTS__DIRECT_AUDIENCE",
                "everyone",
            )],
        )
        .features
        .e2ee_attachments;
        assert!(env.is_enabled());
        assert_eq!(env.direct_audience, DirectAudience::Everyone);
    }

    /// Each fault is asserted whole, so it cannot quote the value
    #[test]
    fn direct_audience_other_word_or_type_is_load_fault() {
        let fault = "features.e2ee_attachments.direct_audience must be listed or everyone";
        for value in [
            "\"nobody\"",
            "\"Everyone\"",
            "\"LISTED\"",
            "\" everyone\"",
            "\"everyone \"",
            "\"\"",
            "true",
            "1",
            "[\"everyone\"]",
            "{ everyone = true }",
        ] {
            let toml = format!(
                "[features.e2ee_attachments]\nenabled = true\ndownload_transfer = \"direct\"\nchunked_bucket = \"e2ee-chunked-test\"\ndirect_audience = {value}\n"
            );
            let block = build(&[EMBEDDED, toml.as_str()], &[])
                .features
                .e2ee_attachments;
            assert_eq!(block.validate(), Err(vec![fault.to_owned()]), "{toml}");
            assert!(!block.is_enabled(), "{toml}");
            assert_eq!(block.direct_audience, DirectAudience::Listed, "{toml}");
            assert_eq!(block.transfer_for(DEV_A), PROXIED, "{toml}");
            assert!(
                block
                    .startup_report()
                    .ends_with(&format!("faults=[{fault}]")),
                "{toml}"
            );
        }

        let env = build(
            &[EMBEDDED],
            &[
                ("REVOLT__FEATURES__E2EE_ATTACHMENTS__ENABLED", "true"),
                ("REVOLT__FEATURES__E2EE_ATTACHMENTS__DIRECT_AUDIENCE", "all"),
            ],
        )
        .features
        .e2ee_attachments;
        assert_eq!(env.validate(), Err(vec![fault.to_owned()]));
        assert!(!env.is_enabled());
    }

    #[test]
    fn direct_user_ids_wrong_type_is_load_fault() {
        for value in [
            "5",
            "true",
            "[1]",
            "[[\"01ARZ3NDEKTSV4RRFFQ69G5FAV\"]]",
            "{ a = 1 }",
        ] {
            let toml =
                format!("[features.e2ee_attachments]\nenabled = true\ndirect_user_ids = {value}\n");
            let block = build(&[EMBEDDED, toml.as_str()], &[])
                .features
                .e2ee_attachments;
            assert_eq!(
                block.validate(),
                Err(vec![
                    "features.e2ee_attachments.direct_user_ids has the wrong type or is out of range"
                        .to_owned()
                ]),
                "{toml}"
            );
            assert!(!block.is_enabled(), "{toml}");
            assert!(block.direct_user_ids.is_empty(), "{toml}");
        }
    }

    #[test]
    fn chunked_bucket_name_rule() {
        let longest = "a".repeat(63);
        let too_long = "a".repeat(64);
        let good = [
            "",
            "abc",
            "a-1",
            "123",
            "sloga-e2ee-files",
            "a--b",
            BUCKET,
            longest.as_str(),
        ];
        let bad = [
            "sloga.e2ee.files",
            "Sloga-e2ee-files",
            "sloga-E2ee-files",
            "sloga_e2ee_files",
            "ab",
            "a",
            too_long.as_str(),
            "-sloga-e2ee-files",
            "sloga-e2ee-files-",
            "---",
            " sloga-e2ee-files",
            "sloga-e2ee-files\n",
            "sloga/e2ee/files",
            "sloga-e2ee-fil\u{e9}s",
        ];

        for name in good {
            let mut block = switched_on();
            block.chunked_bucket = name.to_owned();
            assert_eq!(block.validate(), Ok(()), "{name:?}");
            assert!(block.is_enabled(), "{name:?}");
        }

        for name in bad {
            // With both switches at proxied, and with both at direct
            for base in [switched_on(), direct_both()] {
                let mut block = base;
                assert!(block.is_enabled());
                block.chunked_bucket = name.to_owned();
                assert_eq!(
                    block.validate(),
                    Err(vec![BUCKET_FAULT.to_owned()]),
                    "{name:?}"
                );
                assert!(!block.is_enabled(), "{name:?}");
                let report = block.startup_report();
                assert!(
                    report.starts_with("e2ee_attachments: FEATURE OFF"),
                    "{report}"
                );
                assert!(
                    report.ends_with(&format!("faults=[{BUCKET_FAULT}]")),
                    "{report}"
                );
            }
        }

        // Through the loader. Only a string is a name: a bare word or number
        // is a fault, although its text would pass the rule
        let wrong_type =
            "features.e2ee_attachments.chunked_bucket has the wrong type or is out of range";
        for (value, fault) in [
            ("\"sloga-e2ee-files\"", None),
            ("\"false\"", None),
            ("\"123\"", None),
            ("\"sloga.e2ee.files\"", Some(BUCKET_FAULT)),
            ("true", Some(wrong_type)),
            ("false", Some(wrong_type)),
            ("123", Some(wrong_type)),
            ("[\"sloga-e2ee-files\"]", Some(wrong_type)),
        ] {
            let toml =
                format!("[features.e2ee_attachments]\nenabled = true\nchunked_bucket = {value}\n");
            let block = build(&[EMBEDDED, toml.as_str()], &[])
                .features
                .e2ee_attachments;
            let expected: Vec<String> = fault.iter().map(|fault| fault.to_string()).collect();
            assert_eq!(
                block.validate().err().unwrap_or_default(),
                expected,
                "{value}"
            );
            assert_eq!(block.is_enabled(), fault.is_none(), "{value}");
        }

        // An environment value is a string whatever it looks like, so a name
        // of digits only stays usable there
        for name in ["123", "false", "sloga-e2ee-files"] {
            let block = build(
                &[EMBEDDED, "[features.e2ee_attachments]\nenabled = true\n"],
                &[("REVOLT__FEATURES__E2EE_ATTACHMENTS__CHUNKED_BUCKET", name)],
            )
            .features
            .e2ee_attachments;
            assert_eq!(block.validate(), Ok(()), "{name}");
            assert_eq!(block.chunked_bucket, name);
        }
    }

    /// An id or a secret in the place of a key must not reach the log
    #[test]
    fn unknown_key_is_named_only_when_it_is_a_plain_word() {
        let hidden = "features.e2ee_attachments.<key not shown> is not a known setting";
        let lower_a = DEV_A.to_lowercase();
        for (key, fault) in [
            (
                "direct_user_idz",
                "features.e2ee_attachments.direct_user_idz is not a known setting",
            ),
            (DEV_A, hidden),
            (lower_a.as_str(), hidden),
            ("k3y", hidden),
            ("max-bytes", hidden),
        ] {
            let toml = format!("[features.e2ee_attachments]\nenabled = true\n\"{key}\" = true\n");
            let settings = build(&[EMBEDDED, toml.as_str()], &[]);
            let block = &settings.features.e2ee_attachments;
            assert_eq!(block.validate(), Err(vec![fault.to_owned()]), "{key}");
            assert!(!block.is_enabled(), "{key}");
            if fault == hidden {
                for text in [block.startup_report(), format!("{settings:?}")] {
                    assert!(!text.contains(key), "{key} is quoted: {text}");
                }
            }
        }

        // The environment form of the same slip
        let name = format!("REVOLT__FEATURES__E2EE_ATTACHMENTS__{DEV_A}");
        let env = build(&[EMBEDDED], &[(name.as_str(), "true")])
            .features
            .e2ee_attachments;
        assert_eq!(env.validate(), Err(vec![hidden.to_owned()]));
    }

    /// The operator notes in the embedded Revolt.toml name the order of the
    /// steps back to an older build
    #[test]
    fn revolt_toml_documents_the_way_back() {
        let notes: String = EMBEDDED
            .lines()
            .skip_while(|line| *line != EXAMPLE_HEADER)
            .take_while(|line| line.starts_with('#'))
            .map(|line| line.trim_start_matches('#'))
            .collect();
        let at = |text: &str| {
            notes
                .find(text)
                .unwrap_or_else(|| panic!("the notes must say {text:?}"))
        };
        let proxied = at("first set both switches to \"proxied\"");
        let remove = at("then remove these two keys");
        let binary = at("then change the binary");
        assert!(proxied < remove && remove < binary);
        at("only once both crond and autumn run a build that knows them");
        // The two ways back name their builds
        at("before going back to a build older than slice 3b");
        at("To go back to a slice 3b build without them, first set both switches");
    }

    #[test]
    fn ae2a_literals_256g_100g_5g_90m_20mib() {
        const PART: u64 = 33_554_432;

        assert_eq!(E2EE_STREAMED_PLAINTEXT_CEILING, 256_000_000_000);
        assert_eq!(E2EE_ONE_SHOT_PLAINTEXT_BOUNDARY, 90_000_000);

        assert_eq!(ae2a_ciphertext_len(256_000_000_000), 256_003_906_268);
        assert_eq!(ae2a_ciphertext_len(256_000_000_000).div_ceil(PART), 7_630);
        assert_eq!(ae2a_ciphertext_len(100_000_000_000), 100_001_525_900);
        assert_eq!(ae2a_ciphertext_len(100_000_000_000).div_ceil(PART), 2_981);
        assert_eq!(ae2a_ciphertext_len(5_000_000_000), 5_000_076_316);
        assert_eq!(ae2a_ciphertext_len(90_000_000), 90_001_388);
        assert_eq!(ae2a_ciphertext_len(20 * 1024 * 1024), 20_971_852);

        // The chunk edges: an empty plaintext is one empty chunk
        assert_eq!(ae2a_ciphertext_len(0), 28);
        assert_eq!(ae2a_ciphertext_len(1), 29);
        assert_eq!(ae2a_ciphertext_len(1024 * 1024), 1_048_604);
        assert_eq!(ae2a_ciphertext_len(1024 * 1024 + 1), 1_048_621);

        // Saturates instead of overflowing, so the validator never panics
        assert_eq!(ae2a_ciphertext_len(u64::MAX), u64::MAX);
        let mut huge = switched_on();
        huge.default_max_bytes = u64::MAX;
        huge.developer_max_bytes = u64::MAX;
        assert!(huge.validate().is_err());

        // Usable in a const context, as autumn's caps are
        const FLOOR: u64 = ae2a_ciphertext_len(E2EE_ONE_SHOT_PLAINTEXT_BOUNDARY);
        assert_eq!(FLOOR, 90_001_388);
    }
}
