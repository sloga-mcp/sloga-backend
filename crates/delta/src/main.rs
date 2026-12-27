// A dropped `Result` is a compile error in this crate, not a warning (AFK
// Stage 6 F-B4). Every permission gate here is a
// `throw_if_lacking_*(..)?;`, and without this a gate with its `?` deleted
// still compiled - with a warning nobody reads - and checked nothing.
#![deny(unused_must_use)]

#[macro_use]
extern crate rocket;
#[macro_use]
extern crate revolt_rocket_okapi;
#[macro_use]
extern crate serde_json;

pub mod routes;
pub mod util;

use revolt_config::config;
use revolt_database::AMQP;
use revolt_ratelimits::rocket as ratelimiter;
use rocket::{Build, Rocket};
use rocket_cors::{AllowedOrigins, CorsOptions};
use rocket_prometheus::PrometheusMetrics;
use std::net::Ipv4Addr;
use std::str::FromStr;

use revolt_database::voice::VoiceClient;
use revolt_payments::settings::ProtStoreSettings;
use revolt_payments::store::{AppleStoreApi, PlayStoreApi, ReqwestAppleStore, ReqwestPlayStore};
use revolt_payments::stripe::{ReqwestStripe, StripeApi};
use rocket::data::ToByteUnit;
use std::sync::Arc;

pub async fn web() -> Rocket<Build> {
    // Stripe client for the payments routes. An empty key is accepted: every
    // Stripe call then fails closed without touching the network. The key
    // stays inside the client, whose Debug output redacts it.
    let stripe: Arc<dyn StripeApi> = Arc::new(ReqwestStripe::new(
        config().await.api.stripe.secret_key.clone(),
    ));

    web_with_stripe(stripe).await
}

/// [`web`] with the Stripe client supplied by the caller, and the App Store
/// and Google Play clients for the in-app Prot routes built from the store
/// config. Without credentials, or with a store config that does not
/// validate (logged), a store client reports `configured()` false and every
/// call fails closed without touching the network, so that store is not
/// sold through. The keys stay inside the clients, whose Debug output
/// redacts them.
pub async fn web_with_stripe(stripe: Arc<dyn StripeApi>) -> Rocket<Build> {
    let st = ProtStoreSettings::load_or_closed().await;
    let apple: Arc<dyn AppleStoreApi> = Arc::new(ReqwestAppleStore::new(st.apple));
    let play: Arc<dyn PlayStoreApi> = Arc::new(ReqwestPlayStore::new(st.play));

    web_with_clients(stripe, apple, play).await
}

/// [`web`] with every payment client supplied by the caller, so the test
/// harness can manage `MockStripe`, `MockAppleStore` and `MockPlayStore`.
pub async fn web_with_clients(
    stripe: Arc<dyn StripeApi>,
    apple: Arc<dyn AppleStoreApi>,
    play: Arc<dyn PlayStoreApi>,
) -> Rocket<Build> {
    // Get settings
    let config = config().await;

    // Ensure environment variables are present
    config.preflight_checks();

    // Passkeys: have `[features.passkeys]` checked now. A refused rp_id or
    // origin list keeps passkeys off for the whole process either way; asking
    // here puts the one error line about it in the boot log instead of at
    // the first passkey request. Off, or valid, it says nothing.
    let _ = util::passkey::assert_available().await;

    // Setup database
    let db = revolt_database::DatabaseInfo::Auto.connect().await.unwrap();
    db.migrate_database().await.unwrap();

    // Configure CORS
    let cors = CorsOptions {
        allowed_origins: AllowedOrigins::All,
        allowed_methods: [
            "Get", "Put", "Post", "Delete", "Options", "Head", "Trace", "Connect", "Patch",
        ]
        .iter()
        .map(|s| FromStr::from_str(s).unwrap())
        .collect(),
        expose_headers: [
            "X-Ratelimit-Limit",
            "X-Ratelimit-Bucket",
            "X-Ratelimit-Remaining",
            "X-Ratelimit-Reset-After",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect(),
        ..Default::default()
    }
    .to_cors()
    .expect("Failed to create CORS.");

    // Configure Swagger
    let swagger = revolt_rocket_okapi::swagger_ui::make_swagger_ui(
        &revolt_rocket_okapi::swagger_ui::SwaggerUIConfig {
            url: "/openapi.json".to_owned(),
            ..Default::default()
        },
    )
    .into();

    // Voice handler
    let voice_client = VoiceClient::new(config.api.livekit.nodes.clone());
    // Configure Rabbit

    let amqp = AMQP::new_auto().await;

    // Launch background task workers
    revolt_database::tasks::start_workers(db.clone(), amqp.clone());

    // Configure Rocket
    let rocket = rocket::build();
    let prometheus = PrometheusMetrics::new();

    // Ratelimits
    let ratelimits = ratelimiter::RatelimitStorage::new(util::ratelimits::DeltaRatelimits);

    routes::mount(config, rocket)
        // Rocket answers a failed request guard with a page of its own. This
        // puts the refusal a guest was given (`GuestNotAllowed`,
        // `GuestsDisabled`) in the body of that 403, and `TvReplaced` in the
        // body of the 410 a replaced home server gets; every other answer is
        // left as it was.
        .register(
            "/",
            vec![
                revolt_result::guard_refusal_catcher(),
                revolt_result::guard_gone_catcher(),
            ],
        )
        .attach(prometheus.clone())
        .mount("/metrics", prometheus)
        .mount("/", rocket_cors::catch_all_options_routes())
        .mount("/", ratelimiter::routes())
        .mount("/swagger/", swagger)
        .manage(db)
        .manage(amqp)
        .manage(cors.clone())
        .manage(voice_client)
        .manage(stripe)
        .manage(apple)
        .manage(play)
        .manage(ratelimits)
        .attach(ratelimiter::RatelimitFairing)
        .attach(cors)
        .configure(rocket::Config {
            limits: rocket::data::Limits::default().limit("string", 5.megabytes()),
            address: Ipv4Addr::new(0, 0, 0, 0).into(),
            port: 14702,
            ip_header: Some("X-Forwarded-For".into()),
            ..Default::default()
        })
}

#[rocket::main]
async fn main() -> Result<(), rocket::Error> {
    // Configure logging and environment. The Sentry guard this binds must
    // outlive launch(), so it has to live in main rather than a #[launch] fn.
    revolt_config::configure!(api);

    // Start web server
    if let Err(error) = web().await.launch().await {
        error.pretty_print();
        return Err(error);
    }

    Ok(())
}
