use std::{future::Future, panic::AssertUnwindSafe, time::Duration};

use futures::FutureExt;
use revolt_config::{capture_error, configure};
use revolt_database::{Database, DatabaseInfo, AMQP};
use revolt_files::{FileKeyring, COMMITTED_DEFAULT_KEY_FP, LEGACY_KEY_ID};
use revolt_result::Result;
use tasks::*;
use tokio::{join, time::sleep};

pub mod tasks;

pub async fn cron_task_wrapper<Fut: Future<Output = Result<()>>>(
    func: fn(Database, AMQP) -> Fut,
    db: Database,
    amqp: AMQP,
) {
    loop {
        let wrapper = AssertUnwindSafe(func(db.clone(), amqp.clone()));

        match wrapper.catch_unwind().await {
            Ok(Ok(())) => {
                log::error!("cron unexpectedly finshed, Retrying after 60s");
            }
            Ok(Err(error)) => {
                log::error!("cron task failed unexpectedly: {error:?}\nRetrying after 60s");
                capture_error(&error);
            }
            _ => {
                log::error!("cron task failed unexpectedly\nRetrying after 60s");
            }
        }

        sleep(Duration::from_secs(60)).await;
    }
}

/// `Message::send` (scheduled delivery, import system messages) only *queues*
/// last_message_id / mention+push / embed work into process-local queues;
/// these workers drain them. Without this, crond silently drops all of it.
fn start_side_effect_workers(db: &Database, amqp: &AMQP) {
    revolt_database::tasks::start_workers(db.clone(), amqp.clone());
}

/// Build the server file keyring before any task runs, so a bad `[files]`
/// key config stops crond at boot instead of panicking inside a task later.
/// Logs key ids and fingerprints only, never a key.
async fn init_file_keyring() {
    let keyring = match FileKeyring::init_global().await {
        Ok(keyring) => keyring,
        Err(error) => {
            eprintln!("invalid [files] key config: {error:#}");
            log::error!("invalid [files] key config: {error:#}");
            std::process::exit(1);
        }
    };

    log::info!(
        "file keyring: primary id={}",
        keyring.primary_id().unwrap_or(LEGACY_KEY_ID)
    );

    for id in keyring.key_ids() {
        let key_id = (id != LEGACY_KEY_ID).then_some(id.as_str());
        match keyring.fingerprint(key_id) {
            Ok(fingerprint) => log::info!("file keyring: id={id} fingerprint={fingerprint}"),
            Err(error) => log::error!("file keyring: id={id} has no fingerprint: {error:#}"),
        }
    }

    if keyring.fingerprint(keyring.primary_id()).ok().as_deref() == Some(COMMITTED_DEFAULT_KEY_FP) {
        log::warn!(
            "files.encryption_key is upstream's committed default; anyone with the bucket can decrypt"
        );
    }
}

/// The `RUST_LOG` crond starts with: the operator's (or `info`), with the
/// WebSocket frame logs and the web client's connection logs forced off.
///
/// tungstenite traces every frame's whole payload, and the Stoat reconcile's
/// `Authenticate` frame carries the bot token (the REST calls mark theirs
/// sensitive; a frame cannot be). A directive later in the list wins over an
/// earlier one for the same module, so appending overrides `trace` set by
/// hand.
///
/// The web client's connector is off for the same reason: it logs every address
/// it connects to, and `tv_dns` connects to people's homes.
fn log_filter(operator: Option<String>) -> String {
    let base = operator
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "info".to_string());
    format!("{base},tungstenite=off,tokio_tungstenite=off,hyper_util::client::legacy::connect=off")
}

#[tokio::main]
async fn main() {
    std::env::set_var("RUST_LOG", log_filter(std::env::var("RUST_LOG").ok()));
    configure!(crond);
    init_file_keyring().await;

    // The upload-session reaper reads `complete_grace_secs` of this block: a
    // fault falls back to the default, never silently
    let e2ee_attachments = revolt_config::config().await.features.e2ee_attachments;
    if e2ee_attachments.has_faults() {
        log::error!("{}", e2ee_attachments.startup_report());
    }

    let db = DatabaseInfo::Auto.connect().await.expect("database");
    let amqp = AMQP::new_auto().await;
    start_side_effect_workers(&db, &amqp);

    join!(
        cron_task_wrapper(file_deletion::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prune_dangling_files::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prune_large_attachments::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prune_members::task, db.clone(), amqp.clone()),
        cron_task_wrapper(delete_accounts::task, db.clone(), amqp.clone()),
        cron_task_wrapper(acks::task, db.clone(), amqp.clone()),
        cron_task_wrapper(acks::sweep_task, db.clone(), amqp.clone()),
        cron_task_wrapper(prune_mfa_tickets::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prune_e2ee_envelopes::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prune_e2ee_blobs::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prune_mls_groups::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prune_remote_control_grants::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prune_mls_key_packages::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prune_mls_text_commits::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prune_upload_sessions::task, db.clone(), amqp.clone()),
        cron_task_wrapper(event_reminders::task, db.clone(), amqp.clone()),
        cron_task_wrapper(poll_expiry::task, db.clone(), amqp.clone()),
        cron_task_wrapper(scheduled_messages::task, db.clone(), amqp.clone()),
        cron_task_wrapper(message_expiries::task, db.clone(), amqp.clone()),
        cron_task_wrapper(thread_archiver::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prune_interactions::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prune_audit_log::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prune_expired_boosts::task, db.clone(), amqp.clone()),
        cron_task_wrapper(qualify_referrals::task, db.clone(), amqp.clone()),
        cron_task_wrapper(expire_supporters::task, db.clone(), amqp.clone()),
        cron_task_wrapper(stream_live::task, db.clone(), amqp.clone()),
        cron_task_wrapper(discord_import::task, db.clone(), amqp.clone()),
        cron_task_wrapper(stoat_import::reconcile::task, db.clone(), amqp.clone()),
        cron_task_wrapper(fluxer_import::reconcile::task, db.clone(), amqp.clone()),
        cron_task_wrapper(afk_sweep::task, db.clone(), amqp.clone()),
        cron_task_wrapper(antispam_daily::task, db.clone(), amqp.clone()),
        cron_task_wrapper(payments_reconcile::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prot_cipher_backfill::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prot_tank_clock::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prot_goals::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prot_store_reconcile::task, db.clone(), amqp.clone()),
        cron_task_wrapper(protected_access_sweep::task, db.clone(), amqp.clone()),
        cron_task_wrapper(protected_server_repair::task, db.clone(), amqp.clone()),
        cron_task_wrapper(closed_server_messages::task, db.clone(), amqp.clone()),
        cron_task_wrapper(history_wipes::task, db.clone(), amqp.clone()),
        cron_task_wrapper(prune_protected_blobs::task, db.clone(), amqp.clone()),
        cron_task_wrapper(takedown::task, db.clone(), amqp.clone()),
        cron_task_wrapper(purge_guests::task, db.clone(), amqp.clone()),
        cron_task_wrapper(guests_off_voice_sweep::task, db.clone(), amqp.clone()),
        cron_task_wrapper(tv_dns::task, db.clone(), amqp.clone()),
    );
}

#[cfg(test)]
mod tests {
    use log::{Level, Metadata};

    use super::log_filter;

    fn enabled(filter: &str, target: &str, level: Level) -> bool {
        env_logger::filter::Builder::new()
            .parse(filter)
            .build()
            .enabled(&Metadata::builder().level(level).target(target).build())
    }

    /// The bot token rides a WebSocket frame, and tungstenite traces frames
    /// whole: no operator `RUST_LOG` may turn that back on.
    #[test]
    fn frame_traces_stay_off_whatever_rust_log_says() {
        for operator in [
            None,
            Some(""),
            Some("info"),
            Some("trace"),
            Some("tungstenite=trace,tokio_tungstenite=trace"),
            Some("debug,revolt_crond=trace"),
        ] {
            let filter = log_filter(operator.map(str::to_string));
            for target in [
                "tungstenite::protocol",
                "tungstenite::protocol::frame",
                "tokio_tungstenite",
            ] {
                assert!(
                    !enabled(&filter, target, Level::Error),
                    "{operator:?} {target}"
                );
            }
        }

        // Everything else keeps the operator's level.
        assert!(enabled(&log_filter(None), "revolt_crond", Level::Info));
        assert!(!enabled(&log_filter(None), "revolt_crond", Level::Debug));
        assert!(enabled(
            &log_filter(Some("trace".into())),
            "revolt_crond",
            Level::Trace
        ));
    }

    /// The connector logs the address of every connection, and the outside check
    /// of home servers connects to people's homes.
    #[test]
    fn connection_addresses_stay_out_of_the_log() {
        for operator in [None, Some("trace"), Some("hyper_util=trace")] {
            let filter = log_filter(operator.map(str::to_string));
            for target in [
                "hyper_util::client::legacy::connect::http",
                "hyper_util::client::legacy::connect::dns",
            ] {
                assert!(
                    !enabled(&filter, target, Level::Error),
                    "{operator:?} {target}"
                );
            }
        }
        assert!(enabled(
            &log_filter(Some("trace".into())),
            "hyper_util::client::legacy::pool",
            Level::Trace
        ));
    }

    /// `main.rs` without its tests
    fn shipped_main() -> &'static str {
        const SOURCE: &str = include_str!("main.rs");
        &SOURCE[..SOURCE.find("#[cfg(test)]").expect("the tests")]
    }

    /// `module::task` is registered exactly once, inside `join!(`, and named
    /// nowhere else. The needle is built from the module name, so this file
    /// never spells it out (the task modules' own pins count it in the whole
    /// of `main.rs`). These pins live here, not in the task module, so they
    /// survive the module being dropped with its registration.
    fn assert_registered_once(module: &str) {
        let main = shipped_main();
        let start = main.find("join!(").expect("main.rs has a join!(");
        let end = start + main[start..].find(");").expect("join!( is closed");
        let task = format!("{module}::task");
        let registration = format!("cron_task_wrapper({task}, db.clone(), amqp.clone()),");

        assert_eq!(
            main[start..end]
                .lines()
                .filter(|line| line.trim() == registration)
                .count(),
            1,
            "main.rs must register {task} exactly once inside join!("
        );
        assert_eq!(main.matches(task.as_str()).count(), 1, "{task}");
    }

    /// S5b 13.3: the hourly fuel-tank clock runs
    #[test]
    fn prot_tank_clock_is_registered_once() {
        assert_registered_once("prot_tank_clock");
    }

    /// S5b 13.3: the goal sweep (the capture backstop, 6.7) runs
    #[test]
    fn prot_goals_is_registered_once() {
        assert_registered_once("prot_goals");
    }

    /// S3 7.7.5: the reconciler of protected-channel files runs
    #[test]
    fn prune_protected_blobs_is_registered_once() {
        assert_registered_once("prune_protected_blobs");
    }

    /// Seats and storage of Protected servers are kept in line with their
    /// rows, and their channels are looked over once a day
    #[test]
    fn protected_server_repair_is_registered_once() {
        assert_registered_once("protected_server_repair");
    }

    /// The messages of closed Protected servers are deleted, if that is
    /// switched on.
    /// Control: the line in `join!` left out
    #[test]
    fn closed_server_messages_is_registered_once() {
        assert_registered_once("closed_server_messages");
    }

    /// Guests are removed when their time is up, and the guest upgrade
    /// reconciler runs
    #[test]
    fn purge_guests_is_registered_once() {
        assert_registered_once("purge_guests");
    }

    /// While guest access is off, guests still seated in calls are removed
    /// from them (owner decision, 2026-12-10)
    #[test]
    fn guests_off_voice_sweep_is_registered_once() {
        assert_registered_once("guests_off_voice_sweep");
    }

    /// Addresses and certificates of home servers are kept up to date, and
    /// taken back when the feature is switched off
    #[test]
    fn tv_dns_is_registered_once() {
        assert_registered_once("tv_dns");
    }
}
