use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::{middleware::from_fn_with_state, Router};

use axum_macros::FromRef;
use revolt_config::{E2eeAttachmentFeatures, TransferMode};
use revolt_database::mongodb::bson::{doc, Bson, Document};
use revolt_database::{Database, DatabaseInfo, MongoDb, UploadSessionState};
use revolt_files::{FileKeyring, COMMITTED_DEFAULT_KEY_FP, LEGACY_KEY_ID};
use revolt_ratelimits::axum as ratelimiter;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use utoipa::{
    openapi::security::{ApiKey, ApiKeyValue, SecurityScheme},
    Modify, OpenApi,
};
use utoipa_scalar::{Scalar, Servable as ScalarServable};

mod api;
pub mod clamav;
mod download;
mod e2ee;
mod e2ee_egress;
mod e2ee_upload;
pub mod exif;
pub mod metadata;
pub mod mime_type;
mod protected_blobs;
mod protected_upload;
mod ratelimits;
mod upload;
mod utils;
pub mod video;

#[derive(FromRef, Clone)]
struct AppState {
    database: Database,
    ratelimit_storage: ratelimiter::RatelimitStorage,
}

// API schema (module level, so a test can read what it documents)
#[derive(OpenApi)]
#[openapi(
    modifiers(&SecurityAddon),
    paths(
        api::root,
        api::upload_file,
        api::fetch_preview,
        api::fetch_file,
        upload::create_upload,
        upload::upload_part,
        upload::get_upload_session,
        upload::complete_upload,
        upload::abort_upload,
        e2ee::upload_blob,
        e2ee::fetch_blob,
        e2ee::delete_blob,
        e2ee::ack_blob,
        e2ee::link_blob,
        e2ee_upload::create_e2ee_upload,
        e2ee_upload::e2ee_upload_limits,
        e2ee_upload::get_e2ee_upload,
        e2ee_upload::upload_e2ee_part,
        e2ee_upload::link_e2ee_part,
        e2ee_upload::commit_e2ee_part,
        e2ee_upload::complete_e2ee_upload,
        e2ee_upload::abort_e2ee_upload,
        protected_blobs::upload_protected_blob,
        protected_blobs::fetch_protected_blob,
        protected_blobs::link_protected_blob,
        protected_upload::create_protected_upload,
        protected_upload::get_protected_upload,
        protected_upload::upload_protected_part,
        protected_upload::link_protected_part,
        protected_upload::commit_protected_part,
        protected_upload::complete_protected_upload,
        protected_upload::abort_protected_upload
    ),
    components(
        schemas(
            revolt_result::Error,
            revolt_result::ErrorType,
            api::RootResponse,
            api::Tag,
            api::UploadPayload,
            api::UploadResponse,
            upload::CreateUploadPayload,
            upload::CreateUploadResponse,
            upload::UploadSessionStatus,
            e2ee::BlobUploadPayload,
            e2ee::BlobUploadResponse,
            e2ee::BlobLinkRequest,
            e2ee::BlobLinkResponse,
            e2ee_upload::E2eeCreateUploadPayload,
            e2ee_upload::E2eeRecipient,
            e2ee_upload::E2eeUploadSessionStatus,
            e2ee_upload::E2eeUploadLimits,
            e2ee_upload::E2eeTransfer,
            e2ee_upload::E2eePartLinkPayload,
            e2ee_upload::E2eePartLink,
            protected_blobs::ProtectedBlobUploadPayload,
            protected_blobs::ProtectedBlobUploadResponse,
            protected_blobs::ProtectedBlobLinkPayload,
            protected_blobs::ProtectedBlobLinkResponse,
            protected_upload::ProtectedCreateUploadPayload,
            protected_upload::ProtectedUploadSessionStatus,
            protected_upload::ProtectedPartLinkPayload,
            protected_upload::ProtectedPartLinkResponse
        )
    ),
    tags(
        // (name = "Files", description = "File uploads API")
    )
)]
struct ApiDoc;

struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = openapi.components.as_mut() {
            components.add_security_scheme(
                "bot_token",
                SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::new("X-Bot-Token"))),
            );
            components.add_security_scheme(
                "session_token",
                SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::new("X-Session-Token"))),
            );
        }
    }
}

/// The transfer modes in effect, for the startup log: the block's switches
/// while the block is on, else `proxied` both ways, then who they are for:
/// the audience word and the number of listed accounts. A caller outside
/// the audience is `proxied` whatever the switches say (`transfer_for`).
/// `block` is the block as autumn reads it (`for_autumn`). Names no
/// account, no bucket, no key id and no secret.
fn transfer_report(block: &E2eeAttachmentFeatures) -> String {
    let (download, upload) = if block.is_enabled() {
        (block.download_transfer, block.upload_transfer)
    } else {
        (TransferMode::Proxied, TransferMode::Proxied)
    };

    format!(
        "e2ee_attachments: transfer in effect: download={}, upload={}, audience={}, \
         listed_ids={}",
        download.as_str(),
        upload.as_str(),
        block.direct_audience.as_str(),
        block.direct_user_ids.len()
    )
}

/// Log the `[features.e2ee_attachments]` block once at startup, read the
/// way autumn reads it (`for_autumn`, applied again here: it changes
/// nothing the second time). A block with any fault switches the feature
/// off, so it is logged at ERROR and handed to `capture` (Sentry in
/// production): a typo must never switch 5 GB DMs off silently. A valid
/// block is logged at INFO.
///
/// A switch at `direct` without its signing credentials is such a fault.
/// It gets an ERROR line of its own after the report, since it switches
/// off the whole feature and not only the direct path. The last line is
/// the transfer modes in effect and the audience. No line names a key id, a
/// secret or an account: a fault names the config key and never its value.
fn report_e2ee_attachments_block(block: &E2eeAttachmentFeatures, capture: impl FnOnce(&str)) {
    let block = block.clone().for_autumn();
    let report = block.startup_report();
    if block.has_faults() {
        tracing::error!("{report}");
        let signing = block.signing_faults();
        if !signing.is_empty() {
            tracing::error!(
                "e2ee_attachments: DIRECT TRANSFER IS NOT IN EFFECT: a transfer switch says \
                 direct but its signing credentials are not set, so the whole feature is off \
                 until they are set or the switch says proxied ({})",
                signing.join("; ")
            );
        }
        capture(&report);
    } else {
        tracing::info!("{report}");
    }
    tracing::info!("{}", transfer_report(&block));
}

/// The buckets whose incomplete multipart uploads the store must reap: the
/// default bucket, and the bucket of new chunked E2EE objects when it is
/// another one
fn lifecycle_buckets(default_bucket: &str, chunked_bucket: &str) -> Vec<String> {
    let mut buckets = vec![default_bucket.to_string()];
    if chunked_bucket != default_bucket {
        buckets.push(chunked_bucket.to_string());
    }
    buckets
}

#[tokio::main]
async fn main() -> Result<(), std::io::Error> {
    // Configure logging and environment
    revolt_config::configure!(files);

    // Read as every autumn route reads it: a switch at `direct` without its
    // signing credentials is a fault, and the feature is off
    let attachments_block = revolt_config::config()
        .await
        .features
        .e2ee_attachments
        .for_autumn();
    report_e2ee_attachments_block(&attachments_block, |report| {
        revolt_config::capture_message(report, revolt_config::Level::Error);
    });

    // Build the file keyring before anything serves, so a bad [files] key
    // config stops the process here instead of panicking inside a request
    let keyring = init_file_keyring().await;

    // Wait for ClamAV
    clamav::init().await;

    // Connect to the database
    let db = DatabaseInfo::Auto.connect().await.unwrap();

    // Refuse to serve without every file key the stored objects need, then
    // prove each needed key really decrypts one of them
    guard_file_keys(&db, &keyring).await;

    let ratelimits = ratelimiter::RatelimitStorage::new(ratelimits::AutumnRatelimits);

    // Ensure orphaned multipart uploads get reaped server-side (ship gate
    // for chunked uploads). On MinIO this is a no-op with a log line — its
    // `api stale_uploads_expiry` setting (72h in prod) is the real backstop.
    // New chunked E2EE objects may have a bucket of their own, whatever the
    // switches say: it gets the same rule, with the same tolerance.
    {
        let s3 = revolt_config::config().await.files.s3;
        let chunked_bucket = attachments_block.chunked_bucket(&s3);
        for bucket in lifecycle_buckets(&s3.default_bucket, chunked_bucket) {
            if let Err(error) = revolt_files::ensure_bucket_lifecycle(&bucket).await {
                tracing::warn!("could not apply bucket lifecycle to {bucket}: {error:?}");
            }
        }
    }

    let state = AppState {
        database: db,
        ratelimit_storage: ratelimits,
    };

    // Configure Axum and router
    let app = Router::new()
        .merge(Scalar::with_url("/scalar", ApiDoc::openapi()))
        .nest("/", api::router().await)
        .nest("/", ratelimiter::routes())
        .layer(from_fn_with_state(
            state.clone(),
            ratelimiter::ratelimit_middleware,
        ))
        .with_state(state);

    // Configure TCP listener and bind
    let address = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 14704));
    let listener = TcpListener::bind(&address).await?;
    axum::serve(listener, app.into_make_service()).await
}

/// Stop the process before it serves; `reason` never carries a key value
fn refuse_to_start(reason: &str) -> ! {
    eprintln!("autumn: refusing to start: {reason}");
    tracing::error!("refusing to start: {reason}");
    std::process::exit(1)
}

/// "legacy" names the rows that have no `key_id`; every other id is used as is
fn key_id_option(id: &str) -> Option<&str> {
    if id == LEGACY_KEY_ID {
        None
    } else {
        Some(id)
    }
}

/// Build the process-wide file keyring and log what it holds (ids and
/// fingerprints only). Exits non-zero when the [files] key config is invalid.
async fn init_file_keyring() -> Arc<FileKeyring> {
    let keyring = match FileKeyring::init_global().await {
        Ok(keyring) => keyring,
        // The error names the failed rule and the id, never a key value
        Err(error) => refuse_to_start(&format!("invalid [files] key config: {error:#}")),
    };

    tracing::info!(
        "file keyring: primary id {}",
        keyring.primary_id().unwrap_or(LEGACY_KEY_ID)
    );
    for id in keyring.key_ids() {
        match keyring.fingerprint(key_id_option(&id)) {
            Ok(fingerprint) => tracing::info!("file keyring: id={id} fingerprint={fingerprint}"),
            Err(error) => tracing::error!("file keyring: id={id} has no fingerprint: {error:#}"),
        }
    }

    if matches!(
        keyring.fingerprint(keyring.primary_id()),
        Ok(fingerprint) if fingerprint == COMMITTED_DEFAULT_KEY_FP
    ) {
        tracing::warn!(
            "files.encryption_key is upstream's committed default; \
             anyone with the bucket can decrypt"
        );
    }

    keyring
}

/// Upload session states whose parts may still be written or read back
fn active_session_states() -> Bson {
    Bson::Array(vec![
        Bson::String(UploadSessionState::Pending.as_variant_str().to_string()),
        Bson::String(UploadSessionState::Completing.as_variant_str().to_string()),
    ])
}

/// The guard's legacy predicate for upload sessions: active ones with no
/// `key_id`, of the plaintext kind only (a row written before `kind` existed
/// has no field). E2EE and protected sessions carry no key_id and store
/// their parts raw.
fn guard_legacy_session_filter() -> Document {
    doc! {
        "key_id": Bson::Null,
        "state": { "$in": active_session_states() },
        "$or": [{ "kind": { "$exists": false } }, { "kind": "Attachment" }],
    }
}

/// Every file key id that a stored object or an active upload session still
/// needs. "legacy" stands for rows with no `key_id`.
///
/// `key_id: null` matches an absent field AND an explicit null; the same
/// predicate is used for every collection.
async fn needed_key_ids(mongo: &MongoDb) -> Result<BTreeSet<String>, String> {
    let mut needed = BTreeSet::new();

    let named = doc! { "key_id": { "$ne": Bson::Null } };
    let named_sessions = doc! {
        "key_id": { "$ne": Bson::Null },
        "state": { "$in": active_session_states() },
    };
    for (collection, filter) in [
        ("attachment_hashes", named.clone()),
        ("e2ee_blobs", named),
        ("upload_sessions", named_sessions),
    ] {
        let values = mongo
            .col::<Document>(collection)
            .distinct("key_id", filter)
            .await
            .map_err(|error| format!("distinct key_id in {collection}: {error}"))?;
        for value in values {
            match value {
                Bson::String(id) => {
                    needed.insert(id);
                }
                // No reader can resolve a key_id that is not a string, so it
                // fails closed like a missing key
                other => {
                    return Err(format!(
                        "{collection} holds a key_id of type {:?}",
                        other.element_type()
                    ))
                }
            }
        }
    }

    let legacy = [
        (
            "attachment_hashes",
            doc! { "key_id": Bson::Null, "iv": { "$ne": "" } },
        ),
        (
            "e2ee_blobs",
            doc! { "key_id": Bson::Null, "iv": { "$ne": "" } },
        ),
        ("upload_sessions", guard_legacy_session_filter()),
    ];
    for (collection, filter) in legacy {
        let count = mongo
            .col::<Document>(collection)
            .count_documents(filter)
            .limit(1)
            .await
            .map_err(|error| format!("count legacy rows in {collection}: {error}"))?;
        if count > 0 {
            needed.insert(LEGACY_KEY_ID.to_string());
            break;
        }
    }

    Ok(needed)
}

/// The ids in `needed` that the keyring has no key for, in order
fn missing_key_ids(needed: &BTreeSet<String>, keyring: &FileKeyring) -> Vec<String> {
    needed
        .iter()
        .filter(|id| !keyring.has(key_id_option(id)))
        .cloned()
        .collect()
}

/// Most quarantined hash ids the probe excludes by `_id: {$nin: [...]}`;
/// above this the exclusion is skipped
const MAX_QUARANTINE_EXCLUSION: usize = 10_000;

/// Smallest candidate objects the probe tries per key id
const PROBE_CANDIDATES: i64 = 5;

/// Hash ids the migrator journaled as quarantined in `file_key_migrations`
/// (field `status`, value "quarantine"). Their objects failed decrypt or hash
/// at migration, so a probe must not judge a key by them.
///
/// None = probe without the exclusion (journal unreadable or too large); that
/// can only add a false FAIL, never a false PASS.
async fn quarantined_hash_ids(mongo: &MongoDb) -> Option<Vec<Bson>> {
    let journal = mongo.col::<Document>("file_key_migrations");
    let filter = doc! { "status": "quarantine" };

    // Count first so an oversized set is never loaded; a missing collection
    // counts 0, an empty set
    let count = match journal.count_documents(filter.clone()).await {
        Ok(count) => count,
        Err(error) => {
            tracing::warn!(
                "file key probe: could not read file_key_migrations ({error}); \
                 probing without the quarantine exclusion"
            );
            return None;
        }
    };
    if count > MAX_QUARANTINE_EXCLUSION as u64 {
        tracing::warn!(
            "file key probe: {count} quarantined rows exceed {MAX_QUARANTINE_EXCLUSION}; \
             probing without the quarantine exclusion"
        );
        return None;
    }
    if count == 0 {
        return Some(Vec::new());
    }

    match journal.distinct("_id", filter).await {
        Ok(ids) => {
            let len = ids.len();
            let exclusion = capped_exclusion(ids);
            if exclusion.is_none() {
                tracing::warn!(
                    "file key probe: {len} quarantined rows exceed \
                     {MAX_QUARANTINE_EXCLUSION}; probing without the quarantine exclusion"
                );
            }
            exclusion
        }
        Err(error) => {
            tracing::warn!(
                "file key probe: could not read file_key_migrations ({error}); \
                 probing without the quarantine exclusion"
            );
            None
        }
    }
}

/// The exclusion list, or None when it is over the cap
fn capped_exclusion(ids: Vec<Bson>) -> Option<Vec<Bson>> {
    if ids.len() > MAX_QUARANTINE_EXCLUSION {
        None
    } else {
        Some(ids)
    }
}

/// Probe candidates for one key id: v1 rows (no `format_version`) with a
/// non-empty iv under that key, minus the excluded hash ids. "legacy" uses the
/// same `key_id: null` predicate as the guard.
fn probe_filter(id: &str, exclude: Option<&[Bson]>) -> Document {
    let key_filter = match key_id_option(id) {
        Some(id) => Bson::String(id.to_string()),
        None => Bson::Null,
    };
    let mut filter = doc! {
        "key_id": key_filter,
        "iv": { "$ne": "" },
        "format_version": Bson::Null,
    };
    if let Some(ids) = exclude {
        if !ids.is_empty() {
            filter.insert("_id", doc! { "$nin": Bson::Array(ids.to_vec()) });
        }
    }
    filter
}

/// Result of the known-answer probe for one key id
#[derive(Debug)]
enum ProbeOutcome {
    /// The candidate with this hash prefix decrypted and matched its hash
    Pass { hash_prefix: String },
    /// Every candidate failed: (hash prefix, fixed reason) per attempt
    Fail {
        attempts: Vec<(String, &'static str)>,
    },
    /// No candidate row exists for this id
    Skipped,
}

/// Verdict over the attempts made, in order: PASS at the first success, FAIL
/// only when every attempt failed, SKIPPED when nothing was tried.
///
/// Sound because a wrong key cannot pass both the AES-GCM tag check and the
/// sha256 match, so one success proves the key.
fn probe_verdict(attempts: Vec<(String, Result<(), &'static str>)>) -> ProbeOutcome {
    if attempts.is_empty() {
        return ProbeOutcome::Skipped;
    }

    let mut failures = Vec::with_capacity(attempts.len());
    for (hash_prefix, result) in attempts {
        match result {
            Ok(()) => return ProbeOutcome::Pass { hash_prefix },
            Err(reason) => failures.push((hash_prefix, reason)),
        }
    }
    ProbeOutcome::Fail { attempts: failures }
}

/// Decrypt one candidate row and check it against its recorded hash
async fn probe_candidate(row: &Document, id: &str) -> Result<(), &'static str> {
    let (Ok(hash_id), Ok(processed_hash), Ok(bucket_id), Ok(path), Ok(iv)) = (
        row.get_str("_id"),
        row.get_str("processed_hash"),
        row.get_str("bucket_id"),
        row.get_str("path"),
        row.get_str("iv"),
    ) else {
        return Err("row is missing a storage field");
    };

    let Ok(plaintext) = revolt_files::fetch_from_s3(bucket_id, path, iv, key_id_option(id)).await
    else {
        return Err("fetch or decrypt failed");
    };
    let digest = format!("{:02x}", Sha256::digest(&plaintext));

    // Healed rows store the original bytes, so the plaintext may match the
    // row's own id instead of processed_hash
    if digest == processed_hash || digest == hash_id {
        Ok(())
    } else {
        Err("decrypted bytes do not match the recorded hash")
    }
}

/// Try the smallest candidate objects stored under `id`, in order, stopping
/// at the first that decrypts and matches its hash. Logs nothing; the caller
/// logs ids, fingerprints and hash prefixes only, never plaintext, keys or
/// object paths.
async fn probe_file_key(mongo: &MongoDb, id: &str, exclude: Option<&[Bson]>) -> ProbeOutcome {
    let mut attempts = Vec::new();

    let cursor = mongo
        .col::<Document>("attachment_hashes")
        .find(probe_filter(id, exclude))
        .sort(doc! { "size": 1_i32, "_id": 1_i32 })
        .projection(doc! {
            "_id": 1_i32,
            "processed_hash": 1_i32,
            "bucket_id": 1_i32,
            "path": 1_i32,
            "iv": 1_i32,
        })
        .limit(PROBE_CANDIDATES)
        .await;
    let mut cursor = match cursor {
        Ok(cursor) => cursor,
        Err(_) => {
            attempts.push(("-".to_string(), Err("could not read attachment_hashes")));
            return probe_verdict(attempts);
        }
    };

    loop {
        match cursor.advance().await {
            Ok(true) => {}
            Ok(false) => break,
            Err(_) => {
                attempts.push(("-".to_string(), Err("could not read attachment_hashes")));
                break;
            }
        }
        let Ok(row) = cursor.deserialize_current() else {
            attempts.push(("-".to_string(), Err("row could not be decoded")));
            continue;
        };

        let hash_prefix: String = row
            .get_str("_id")
            .unwrap_or_default()
            .chars()
            .take(12)
            .collect();
        let result = probe_candidate(&row, id).await;
        let passed = result.is_ok();
        attempts.push((hash_prefix, result));
        if passed {
            break;
        }
    }

    probe_verdict(attempts)
}

/// [A1] boot guard and [A9] known-answer probe, run before the listener binds.
///
/// Every file key id a stored object or an active upload session needs must
/// be in the keyring, or the process exits. Each needed key then has to
/// decrypt one of the 5 smallest non-quarantined v1 objects stored under it; a
/// failed probe is fatal only when `files.require_rotated_key` is set. Raw
/// Mongo only.
async fn guard_file_keys(db: &Database, keyring: &FileKeyring) {
    let mongo = match db {
        Database::MongoDb(mongo) => mongo,
        Database::Reference(_) => {
            tracing::info!("file key boot guard skipped (reference driver)");
            return;
        }
    };

    // Fail closed when the guard cannot read the database (Mongo down at boot
    // included): exit non-zero and let systemd's Restart= bring autumn back up
    // to try again, rather than serve without the check
    let needed = match needed_key_ids(mongo).await {
        Ok(needed) => needed,
        Err(reason) => refuse_to_start(&format!(
            "file key boot guard could not read the database: {reason}"
        )),
    };

    let missing = missing_key_ids(&needed, keyring);
    if !missing.is_empty() {
        refuse_to_start(&format!(
            "stored files need file key ids missing from the keyring: {missing:?}"
        ));
    }

    let needed_list = needed
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    tracing::info!("file key boot guard: needed ids [{needed_list}] are all in the keyring");

    let exclude = if needed.is_empty() {
        None
    } else {
        quarantined_hash_ids(mongo).await
    };

    let mut failed = Vec::new();
    for id in &needed {
        let fingerprint = keyring
            .fingerprint(key_id_option(id))
            .unwrap_or_else(|_| "unknown".to_string());
        match probe_file_key(mongo, id, exclude.as_deref()).await {
            ProbeOutcome::Pass { hash_prefix } => tracing::info!(
                "file key probe PASS for {id} (fingerprint={fingerprint}, hash {hash_prefix})"
            ),
            ProbeOutcome::Skipped => tracing::warn!(
                "file key probe SKIPPED for {id} (no v1 row) (fingerprint={fingerprint})"
            ),
            ProbeOutcome::Fail { attempts } => {
                let detail = attempts
                    .iter()
                    .map(|(hash_prefix, reason)| format!("hash {hash_prefix}: {reason}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                tracing::error!(
                    "file key probe FAIL for {id} (fingerprint={fingerprint}): \
                     all {} candidates failed ({detail})",
                    attempts.len()
                );
                failed.push(id.as_str());
            }
        }
    }

    if !failed.is_empty() {
        let failed = failed.join(", ");
        if revolt_config::config().await.files.require_rotated_key {
            refuse_to_start(&format!(
                "file key probe failed for {failed} and files.require_rotated_key is set"
            ));
        }
        tracing::error!(
            "file key probe failed for {failed}; continuing because \
             files.require_rotated_key is off"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};
    use std::sync::{Arc, Mutex};

    use base64::{prelude::BASE64_STANDARD, Engine};
    use revolt_config::{DirectAudience, E2eeAttachmentFeatures, TransferMode};
    use revolt_database::mongodb::bson::{doc, Bson};
    use revolt_files::FileKeyring;

    use super::{
        capped_exclusion, key_id_option, missing_key_ids, probe_filter, probe_verdict,
        ProbeOutcome, MAX_QUARANTINE_EXCLUSION,
    };

    /// A valid 32-byte key, distinct per `byte`
    fn key(byte: u8) -> String {
        BASE64_STANDARD.encode([byte; 32])
    }

    fn ids(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|id| id.to_string()).collect()
    }

    fn test_keyring(primary_id: &str, decrypt_ids: &[&str]) -> FileKeyring {
        let decrypt: HashMap<String, String> = decrypt_ids
            .iter()
            .enumerate()
            .map(|(index, id)| (id.to_string(), key(index as u8 + 10)))
            .collect();
        FileKeyring::from_parts(&key(1), primary_id, &decrypt, false).expect("valid test keyring")
    }

    #[test]
    fn legacy_needed_and_present_is_ok() {
        let keyring = test_keyring("legacy", &[]);
        assert!(missing_key_ids(&ids(&["legacy"]), &keyring).is_empty());
    }

    #[test]
    fn named_id_missing_from_the_keyring_is_reported() {
        let keyring = test_keyring("legacy", &[]);
        assert_eq!(
            missing_key_ids(&ids(&["k1", "legacy"]), &keyring),
            vec!["k1".to_string()]
        );
    }

    #[test]
    fn legacy_needed_under_a_rotated_primary_without_a_legacy_key_is_reported() {
        let keyring = test_keyring("k1", &[]);
        assert_eq!(
            missing_key_ids(&ids(&["k1", "legacy"]), &keyring),
            vec!["legacy".to_string()]
        );
    }

    #[test]
    fn rotated_primary_with_a_legacy_decrypt_key_covers_both() {
        let keyring = test_keyring("k1", &["legacy"]);
        assert!(missing_key_ids(&ids(&["k1", "legacy"]), &keyring).is_empty());
        assert_eq!(
            missing_key_ids(&ids(&["k1", "k2", "legacy"]), &keyring),
            vec!["k2".to_string()]
        );
    }

    #[test]
    fn nothing_needed_means_nothing_missing() {
        let keyring = test_keyring("k1", &[]);
        assert!(missing_key_ids(&BTreeSet::new(), &keyring).is_empty());
    }

    #[test]
    fn legacy_maps_to_no_key_id() {
        assert_eq!(key_id_option("legacy"), None);
        assert_eq!(key_id_option("k1"), Some("k1"));
    }

    fn attempt(
        prefix: &str,
        result: Result<(), &'static str>,
    ) -> (String, Result<(), &'static str>) {
        (prefix.to_string(), result)
    }

    #[test]
    fn probe_with_no_candidates_is_skipped() {
        assert!(matches!(probe_verdict(Vec::new()), ProbeOutcome::Skipped));
    }

    #[test]
    fn probe_passes_on_the_first_success_after_failures() {
        let verdict = probe_verdict(vec![
            attempt("aaa", Err("fetch or decrypt failed")),
            attempt("bbb", Ok(())),
        ]);
        assert!(
            matches!(&verdict, ProbeOutcome::Pass { hash_prefix } if hash_prefix == "bbb"),
            "{verdict:?}"
        );
    }

    #[test]
    fn probe_fails_only_when_every_candidate_fails() {
        let verdict = probe_verdict(vec![
            attempt("aaa", Err("fetch or decrypt failed")),
            attempt("bbb", Err("decrypted bytes do not match the recorded hash")),
            attempt("ccc", Err("fetch or decrypt failed")),
        ]);
        match verdict {
            ProbeOutcome::Fail { attempts } => assert_eq!(
                attempts,
                vec![
                    ("aaa".to_string(), "fetch or decrypt failed"),
                    (
                        "bbb".to_string(),
                        "decrypted bytes do not match the recorded hash"
                    ),
                    ("ccc".to_string(), "fetch or decrypt failed"),
                ]
            ),
            other => panic!("expected FAIL, got {other:?}"),
        }
    }

    #[test]
    fn probe_filter_uses_the_null_predicate_for_legacy() {
        assert_eq!(
            probe_filter("legacy", None),
            doc! { "key_id": Bson::Null, "iv": { "$ne": "" }, "format_version": Bson::Null }
        );
        let none: [Bson; 0] = [];
        assert_eq!(
            probe_filter("k1", Some(&none[..])),
            doc! { "key_id": "k1", "iv": { "$ne": "" }, "format_version": Bson::Null }
        );
    }

    #[test]
    fn probe_filter_excludes_quarantined_ids() {
        let quarantined = [Bson::String("hash-q".to_string())];
        assert_eq!(
            probe_filter("legacy", Some(&quarantined[..])),
            doc! {
                "key_id": Bson::Null,
                "iv": { "$ne": "" },
                "format_version": Bson::Null,
                "_id": { "$nin": ["hash-q"] },
            }
        );
    }

    #[test]
    fn quarantine_exclusion_is_dropped_over_the_cap() {
        let at_cap = vec![Bson::Null; MAX_QUARANTINE_EXCLUSION];
        assert_eq!(capped_exclusion(at_cap).map(|ids| ids.len()), Some(10_000));
        let over_cap = vec![Bson::Null; MAX_QUARANTINE_EXCLUSION + 1];
        assert!(capped_exclusion(over_cap).is_none());
    }

    /// Every chunked route is in the published schema, with its methods
    #[test]
    fn openapi_lists_chunked_routes() {
        use utoipa::openapi::PathItemType::{Delete, Get, Post, Put};
        use utoipa::OpenApi;

        let doc = super::ApiDoc::openapi();
        for (path, methods) in [
            ("/e2ee/upload/create", &[Post][..]),
            ("/e2ee/upload/limits", &[Get]),
            ("/e2ee/upload/{session_id}", &[Get, Delete]),
            ("/e2ee/upload/{session_id}/part/{part_number}", &[Put]),
            ("/e2ee/upload/{session_id}/complete", &[Post]),
            ("/protected/{channel_id}/uploads", &[Post]),
            (
                "/protected/{channel_id}/uploads/{session_id}",
                &[Get, Delete],
            ),
            (
                "/protected/{channel_id}/uploads/{session_id}/part/{part_number}",
                &[Put],
            ),
            (
                "/protected/{channel_id}/uploads/{session_id}/complete",
                &[Post],
            ),
            ("/e2ee/{blob_id}", &[Get, Delete]),
            ("/e2ee/{blob_id}/ack", &[Post]),
            // Slice 3b: the two download links, the two part links and the
            // two part commits
            ("/e2ee/{blob_id}/link", &[Post]),
            ("/protected/{channel_id}/blobs/{blob_id}/link", &[Post]),
            ("/e2ee/upload/{session_id}/part/{part_number}/link", &[Post]),
            (
                "/e2ee/upload/{session_id}/part/{part_number}/commit",
                &[Post],
            ),
            (
                "/protected/{channel_id}/uploads/{session_id}/part/{part_number}/link",
                &[Post],
            ),
            (
                "/protected/{channel_id}/uploads/{session_id}/part/{part_number}/commit",
                &[Post],
            ),
            // The routes they sit beside keep their own methods
            ("/protected/{channel_id}/blobs", &[Post]),
            ("/protected/{channel_id}/blobs/{blob_id}", &[Get]),
        ] {
            let item = doc
                .paths
                .paths
                .get(path)
                .unwrap_or_else(|| panic!("{path} is not in the schema"));
            for method in methods {
                assert!(item.operations.contains_key(method), "{path} is missing a method");
            }
            assert_eq!(item.operations.len(), methods.len(), "{path}");
        }

        let schemas = &doc.components.as_ref().expect("components").schemas;
        for name in [
            "E2eeCreateUploadPayload",
            "E2eeRecipient",
            "E2eeUploadSessionStatus",
            "E2eeUploadLimits",
            "ProtectedCreateUploadPayload",
            "ProtectedUploadSessionStatus",
            "CreateUploadResponse",
            "BlobUploadResponse",
            // Slice 3b
            "BlobLinkRequest",
            "BlobLinkResponse",
            "ProtectedBlobLinkPayload",
            "ProtectedBlobLinkResponse",
            "E2eePartLinkPayload",
            "E2eePartLink",
            "E2eeTransfer",
            "ProtectedPartLinkPayload",
            "ProtectedPartLinkResponse",
        ] {
            assert!(schemas.contains_key(name), "{name} is not in the schema");
        }

        // Each link route documents its JSON body and its answer; a commit
        // takes no body
        let operation = |path: &str| {
            doc.paths
                .paths
                .get(path)
                .and_then(|item| item.operations.get(&Post))
                .unwrap_or_else(|| panic!("POST {path} is not in the schema"))
        };
        for path in [
            "/e2ee/{blob_id}/link",
            "/protected/{channel_id}/blobs/{blob_id}/link",
            "/e2ee/upload/{session_id}/part/{part_number}/link",
            "/protected/{channel_id}/uploads/{session_id}/part/{part_number}/link",
        ] {
            let documented = operation(path);
            let body = documented
                .request_body
                .as_ref()
                .unwrap_or_else(|| panic!("{path} documents no body"));
            assert!(body.content.contains_key("application/json"), "{path}");
            assert!(documented.responses.responses.contains_key("200"), "{path}");
        }
        for path in [
            "/e2ee/upload/{session_id}/part/{part_number}/commit",
            "/protected/{channel_id}/uploads/{session_id}/part/{part_number}/commit",
        ] {
            let documented = operation(path);
            assert!(documented.request_body.is_none(), "{path}");
            assert!(documented.responses.responses.contains_key("200"), "{path}");
        }
    }

    /// Log lines written while `report` runs, and what it captured
    fn logged(block: &E2eeAttachmentFeatures) -> (String, Vec<String>) {
        #[derive(Clone, Default)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish();

        let mut captured = Vec::new();
        tracing::subscriber::with_default(subscriber, || {
            super::report_e2ee_attachments_block(block, |report| captured.push(report.to_string()));
        });

        let log = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        (log, captured)
    }

    /// A bad `[features.e2ee_attachments]` block is an ERROR naming the key,
    /// captured for Sentry; a valid one is an INFO line and no capture
    #[test]
    fn autumn_logs_error_when_block_faulty() {
        // A value of the wrong type: loads, reads off, names its key
        let unreadable: E2eeAttachmentFeatures =
            serde_json::from_value(serde_json::json!({ "enabled": "maybe" })).unwrap();
        assert!(unreadable.has_faults() && !unreadable.is_enabled());

        // A value that breaks a rule
        let mut broken = E2eeAttachmentFeatures::default();
        broken.enabled = true;
        broken.default_budget_bytes = 1;
        assert!(broken.has_faults() && !broken.is_enabled());

        for (block, key) in [
            (&unreadable, "features.e2ee_attachments.enabled"),
            (&broken, "features.e2ee_attachments.default_budget_bytes"),
        ] {
            let (log, captured) = logged(block);
            let line = log
                .lines()
                .find(|line| line.contains("e2ee_attachments:"))
                .unwrap_or_else(|| panic!("no report line in {log:?}"));
            assert!(line.contains("ERROR"), "{line}");
            assert!(line.contains("FEATURE OFF"), "{line}");
            assert!(line.contains(key), "{line}");
            assert_eq!(captured, vec![block.startup_report()]);
            assert!(captured[0].contains("FEATURE OFF") && captured[0].contains(key));
        }

        // Valid, off and on: INFO, nothing captured
        let mut on = E2eeAttachmentFeatures::default();
        on.enabled = true;
        on.developer_user_ids = vec!["01DDDDDDDDDDDDDDDDDDDDDDDD".to_string()];
        for block in [E2eeAttachmentFeatures::default(), on] {
            assert!(!block.has_faults());
            let (log, captured) = logged(&block);
            let line = log
                .lines()
                .find(|line| line.contains("e2ee_attachments:"))
                .unwrap_or_else(|| panic!("no report line in {log:?}"));
            assert!(line.contains("INFO"), "{line}");
            assert!(
                !line.contains("ERROR") && !line.contains("FEATURE OFF"),
                "{line}"
            );
            assert!(captured.is_empty(), "{captured:?}");
        }
    }

    const DOWNLOAD_KEY_ID: &str = "w4r-download-key-id";
    const DOWNLOAD_SECRET: &str = "w4r-download-signing-secret";
    const UPLOAD_KEY_ID: &str = "w4r-upload-key-id";
    const UPLOAD_SECRET: &str = "w4r-upload-signing-secret";
    const CHUNKED_BUCKET: &str = "w4r-chunked-bucket";

    /// Switched on, both switches at `proxied`, no signing credential
    fn proxied_block() -> E2eeAttachmentFeatures {
        let mut block = E2eeAttachmentFeatures::default();
        block.enabled = true;
        block.developer_user_ids = vec!["01DDDDDDDDDDDDDDDDDDDDDDDD".to_string()];
        block
    }

    /// `proxied_block` with both switches at `direct`, the chunked bucket
    /// named and both signing credentials set
    fn direct_block() -> E2eeAttachmentFeatures {
        let mut block = proxied_block();
        block.download_transfer = TransferMode::Direct;
        block.upload_transfer = TransferMode::Direct;
        block.chunked_bucket = CHUNKED_BUCKET.to_string();
        block.download_signing_key_id = DOWNLOAD_KEY_ID.to_string();
        block.download_signing_secret = DOWNLOAD_SECRET.to_string();
        block.upload_signing_key_id = UPLOAD_KEY_ID.to_string();
        block.upload_signing_secret = UPLOAD_SECRET.to_string();
        block
    }

    /// The lines of `log` that belong to the block's startup report
    fn report_lines(log: &str) -> Vec<&str> {
        log.lines()
            .filter(|line| line.contains("e2ee_attachments:"))
            .collect()
    }

    /// No startup line names a signing key id, a secret or the bucket
    #[track_caller]
    fn assert_names_no_credential(log: &str, captured: &[String]) {
        for text in captured.iter().map(String::as_str).chain([log]) {
            for value in [
                DOWNLOAD_KEY_ID,
                DOWNLOAD_SECRET,
                UPLOAD_KEY_ID,
                UPLOAD_SECRET,
                CHUNKED_BUCKET,
            ] {
                assert!(!text.contains(value), "{value} is in {text:?}");
            }
        }
    }

    /// The startup report names the transfer modes in effect, at INFO, and
    /// never a key id, a secret or the bucket
    #[test]
    fn autumn_reports_transfer_modes_in_effect() {
        let mut download_only = direct_block();
        download_only.upload_transfer = TransferMode::Proxied;
        let mut off = direct_block();
        off.enabled = false;

        for (block, modes) in [
            // Production today: no block at all
            (
                E2eeAttachmentFeatures::default(),
                "download=proxied, upload=proxied",
            ),
            // Empty credentials are valid while both switches say proxied
            (proxied_block(), "download=proxied, upload=proxied"),
            (direct_block(), "download=direct, upload=direct"),
            (download_only, "download=direct, upload=proxied"),
            // Valid but switched off: the switches are not in effect
            (off, "download=proxied, upload=proxied"),
        ] {
            assert!(!block.clone().for_autumn().has_faults());
            let (log, captured) = logged(&block);
            let lines = report_lines(&log);
            assert_eq!(lines.len(), 2, "{log}");
            assert!(lines[0].contains("INFO") && lines[0].contains("faults=[]"));
            assert!(lines[1].contains("INFO"), "{}", lines[1]);
            assert!(
                lines[1].ends_with(&format!(
                    "transfer in effect: {modes}, audience=listed, listed_ids=0"
                )),
                "{}",
                lines[1]
            );
            assert!(!log.contains("ERROR"), "{log}");
            assert!(captured.is_empty(), "{captured:?}");
            assert_names_no_credential(&log, &captured);
        }
    }

    /// The report names the audience and counts the listed accounts,
    /// whatever the switches say and with the block off. No line and no
    /// capture holds an id, a mistyped one included.
    #[test]
    fn startup_report_names_the_audience_and_counts_ids() {
        let ids = ["01AAAAAAAAAAAAAAAAAAAAAAAA", "01BBBBBBBBBBBBBBBBBBBBBBBB"];
        let mistyped = "someone-by-name";

        let mut listed = direct_block();
        listed.direct_user_ids = ids.map(String::from).to_vec();
        let mut one = listed.clone();
        one.direct_user_ids.truncate(1);
        let mut everyone = listed.clone();
        everyone.direct_audience = DirectAudience::Everyone;
        let mut proxied = proxied_block();
        proxied.direct_audience = DirectAudience::Everyone;
        let mut off = listed.clone();
        off.enabled = false;
        // One id that is no id switches the whole feature off
        let mut faulty = listed.clone();
        faulty.direct_user_ids.push(mistyped.to_string());

        for (block, faults, expected) in [
            (
                listed,
                false,
                "download=direct, upload=direct, audience=listed, listed_ids=2",
            ),
            (
                one,
                false,
                "download=direct, upload=direct, audience=listed, listed_ids=1",
            ),
            (
                everyone,
                false,
                "download=direct, upload=direct, audience=everyone, listed_ids=2",
            ),
            (
                proxied,
                false,
                "download=proxied, upload=proxied, audience=everyone, listed_ids=0",
            ),
            (
                off,
                false,
                "download=proxied, upload=proxied, audience=listed, listed_ids=2",
            ),
            (
                faulty,
                true,
                "download=proxied, upload=proxied, audience=listed, listed_ids=3",
            ),
        ] {
            assert_eq!(block.has_faults(), faults, "{expected}");
            let (log, captured) = logged(&block);
            let lines = report_lines(&log);
            assert_eq!(lines.len(), 2, "{log}");
            assert!(
                lines[1].ends_with(&format!("transfer in effect: {expected}")),
                "{}",
                lines[1]
            );

            // The fault names the position, and the capture is the report
            assert_eq!(lines[0].contains("direct_user_ids[2]"), faults, "{log}");
            assert_eq!(captured.len(), usize::from(faults));
            for text in captured.iter().map(String::as_str).chain([log.as_str()]) {
                for id in ids.into_iter().chain([mistyped]) {
                    assert!(!text.contains(id), "an id is in {text:?}");
                }
            }
            assert_names_no_credential(&log, &captured);
        }
    }

    /// Contract 2.12 row 5: a switch at `direct` without its signing
    /// credentials is an ERROR that names the missing keys, is captured, and
    /// says the feature is off; the modes in effect are then `proxied`.
    /// Handing the function the block as the config holds it is enough.
    #[test]
    fn autumn_logs_error_when_direct_lacks_signing_credentials() {
        // (the block, the keys the report must name, the keys it must not)
        let mut no_download = direct_block();
        no_download.download_signing_key_id.clear();
        no_download.download_signing_secret.clear();
        let mut no_upload_secret = direct_block();
        no_upload_secret.upload_signing_secret.clear();
        let mut nothing = direct_block();
        for value in [
            &mut nothing.download_signing_key_id,
            &mut nothing.download_signing_secret,
            &mut nothing.upload_signing_key_id,
            &mut nothing.upload_signing_secret,
        ] {
            value.clear();
        }

        let all = [
            "download_signing_key_id",
            "download_signing_secret",
            "upload_signing_key_id",
            "upload_signing_secret",
        ];
        for (raw, missing) in [
            (no_download, &all[..2]),
            (no_upload_secret, &all[3..]),
            (nothing, &all[..]),
        ] {
            // Valid for crond, which holds no signing secret
            assert!(!raw.has_faults() && raw.is_enabled());
            assert!(!raw.signing_faults().is_empty());
            let folded = raw.clone().for_autumn();
            assert!(folded.has_faults() && !folded.is_enabled());

            // The block as the config holds it, and as `main` hands it over
            for block in [&raw, &folded] {
                let (log, captured) = logged(block);
                let lines = report_lines(&log);
                assert_eq!(lines.len(), 3, "{log}");

                let report = lines[0];
                assert!(report.contains("ERROR"), "{report}");
                assert!(report.contains("FEATURE OFF"), "{report}");
                let direct = lines[1];
                assert!(direct.contains("ERROR"), "{direct}");
                assert!(
                    direct.contains("DIRECT TRANSFER IS NOT IN EFFECT")
                        && direct.contains("the whole feature is off"),
                    "{direct}"
                );
                for key in all {
                    let named = format!("features.e2ee_attachments.{key} must be set");
                    let expected = missing.contains(&key);
                    assert_eq!(report.contains(&named), expected, "{key}: {report}");
                    assert_eq!(direct.contains(&named), expected, "{key}: {direct}");
                }

                // What is in effect is the proxied path, and it is off too
                assert!(lines[2].contains("INFO"), "{}", lines[2]);
                assert!(
                    lines[2].ends_with(
                        "transfer in effect: download=proxied, upload=proxied, \
                         audience=listed, listed_ids=0"
                    ),
                    "{}",
                    lines[2]
                );

                assert_eq!(captured, vec![folded.startup_report()]);
                assert_names_no_credential(&log, &captured);
            }
        }

        // Control: the same block with its credentials is two INFO lines
        let (log, captured) = logged(&direct_block());
        assert!(!log.contains("ERROR") && captured.is_empty(), "{log}");
        assert_eq!(report_lines(&log).len(), 2, "{log}");

        // A fault of another kind is not reported as a signing fault
        let mut broken = proxied_block();
        broken.default_budget_bytes = 1;
        let (log, _) = logged(&broken);
        assert!(log.contains("FEATURE OFF"), "{log}");
        assert!(!log.contains("DIRECT TRANSFER"), "{log}");
    }

    /// Contract 2.10: the multipart lifecycle rule goes to the default
    /// bucket and, when it is another one, to the chunked bucket, once each
    #[test]
    fn lifecycle_covers_the_chunked_bucket_once() {
        let files = revolt_config::FilesS3 {
            endpoint: "http://store.example".to_string(),
            path_style_buckets: true,
            region: "auto".to_string(),
            access_key_id: "main-key-id".to_string(),
            secret_access_key: "main-secret".to_string(),
            default_bucket: "default-bucket".to_string(),
        };

        // No chunked bucket named: the helper answers the default one
        let unset = proxied_block();
        assert_eq!(
            super::lifecycle_buckets(&files.default_bucket, unset.chunked_bucket(&files)),
            vec!["default-bucket".to_string()]
        );

        // Named, whatever the switches say
        let mut named = proxied_block();
        named.chunked_bucket = CHUNKED_BUCKET.to_string();
        for block in [named, direct_block()] {
            assert_eq!(
                super::lifecycle_buckets(&files.default_bucket, block.chunked_bucket(&files)),
                vec!["default-bucket".to_string(), CHUNKED_BUCKET.to_string()]
            );
        }

        // Named as the default bucket itself: listed once
        let mut same = proxied_block();
        same.chunked_bucket = "default-bucket".to_string();
        assert_eq!(
            super::lifecycle_buckets(&files.default_bucket, same.chunked_bucket(&files)),
            vec!["default-bucket".to_string()]
        );
    }

    // -----------------------------------------------------------------
    // Contract 10.2: every production read of the block in this crate goes
    // through `for_autumn()`. A scan of the crate's own source.
    // -----------------------------------------------------------------

    /// A read of the block: this field access
    const BLOCK_FIELD: &str = ".e2ee_attachments";

    /// `source` without its top-level test modules, without its comments
    /// and without white space: production code, each method chain unbroken
    fn production_code(source: &str) -> String {
        let lines: Vec<&str> = source.lines().collect();
        let mut code = String::new();
        let mut at = 0;
        while at < lines.len() {
            let opens_test_module = lines[at] == "#[cfg(test)]"
                && lines.get(at + 1).is_some_and(|next| {
                    // With its body here: `mod name;` has no brace to end at
                    next.ends_with('{')
                        && ["mod ", "pub mod ", "pub(crate) mod "]
                            .iter()
                            .any(|start| next.starts_with(*start))
                });
            if opens_test_module {
                // A top-level module ends at the first brace in column 0
                let length = lines[at..]
                    .iter()
                    .position(|line| *line == "}")
                    .expect("a test module that ends");
                at += length + 1;
                continue;
            }

            let line = lines[at].split("//").next().unwrap_or("");
            code.extend(line.chars().filter(|c| !c.is_whitespace()));
            at += 1;
        }
        code
    }

    /// Where `code` (as `production_code` leaves it) reads the block, and
    /// whether each read goes straight into `for_autumn()`
    fn block_reads(code: &str) -> Vec<(usize, bool)> {
        let mut reads = Vec::new();
        let mut from = 0;
        while let Some(found) = code[from..].find(BLOCK_FIELD) {
            let at = from + found;
            from = at + BLOCK_FIELD.len();
            let rest = &code[from..];
            // A longer name is another field
            if rest.starts_with(|c: char| c.is_alphanumeric() || c == '_') {
                continue;
            }
            let folded =
                rest.starts_with(".for_autumn()") || rest.starts_with(".clone().for_autumn()");
            reads.push((at, folded));
        }
        reads
    }

    /// The one read that is folded a call away: `UploadSettings::load`
    /// hands the block to `UploadSettings::assemble` as its second argument,
    /// and the first statement of `assemble` folds its second parameter
    fn folded_by_assemble(code: &str, read_at: usize) -> bool {
        const CALL: &str = "UploadSettings::assemble(";
        const SIGNATURE: &str = "fnassemble(";
        const BODY: &str = ")->UploadSettings{";

        let second_argument = code[..read_at].rfind(CALL).is_some_and(|call| {
            let before = &code[call + CALL.len()..read_at];
            before.matches(',').count() == 1 && !before.contains([';', '(', ')', '{', '}'])
        });

        let folds_second_parameter = code.find(SIGNATURE).is_some_and(|signature| {
            let rest = &code[signature + SIGNATURE.len()..];
            rest.find(BODY).is_some_and(|body| {
                let parameters: Vec<&str> = rest[..body].split(',').collect();
                parameters.get(1) == Some(&"block:E2eeAttachmentFeatures")
                    && rest[body + BODY.len()..].starts_with("letblock=block.for_autumn();")
            })
        });

        second_argument && folds_second_parameter
    }

    /// Every `.rs` file under this crate's `src`, by its path from there
    fn crate_sources() -> Vec<(String, String)> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut pending = vec![root.clone()];
        let mut sources = Vec::new();
        while let Some(directory) = pending.pop() {
            for entry in std::fs::read_dir(&directory).expect("a source directory") {
                let path = entry.expect("a directory entry").path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension().and_then(|extension| extension.to_str()) == Some("rs") {
                    let name = path
                        .strip_prefix(&root)
                        .expect("a path under src")
                        .to_string_lossy()
                        .replace('\\', "/");
                    let source = std::fs::read_to_string(&path).expect("a source file");
                    sources.push((name, source));
                }
            }
        }
        sources.sort();
        sources
    }

    /// The code on both sides of a read, for a failure message
    fn around(code: &str, at: usize) -> String {
        let before: Vec<char> = code[..at].chars().rev().take(60).collect();
        let before: String = before.into_iter().rev().collect();
        let after: String = code[at..].chars().take(80).collect();
        format!("{before}{after}")
    }

    /// Contract 10.2: a production read of `features.e2ee_attachments` that
    /// does not go through `for_autumn()` would keep the feature on with a
    /// switch at `direct` and no signing credentials. The three reads are
    /// `e2ee_attachments()` (its branch outside tests, which no behavioural
    /// test reaches), `UploadSettings::load` and the startup report.
    #[test]
    fn every_autumn_reader_uses_for_autumn() {
        // The scan tells these apart before it is trusted with the crate
        let unfolded = |source: &str| {
            let reads = block_reads(&production_code(source));
            (
                reads.len(),
                reads.iter().filter(|(_, folded)| !folded).count(),
            )
        };
        assert_eq!(
            unfolded("fn f() {\n    let block = config.features.e2ee_attachments.clone();\n}\n"),
            (1, 1)
        );
        assert_eq!(
            unfolded("fn f() {\n    let block = &config.features.e2ee_attachments;\n}\n"),
            (1, 1)
        );
        assert_eq!(
            unfolded("fn f() {\n    config().await.features.e2ee_attachments.is_enabled()\n}\n"),
            (1, 1)
        );
        assert_eq!(
            unfolded(
                "fn f() {\n    config()\n        .await\n        .features\n        \
                 .e2ee_attachments\n        .clone()\n        .for_autumn()\n}\n"
            ),
            (1, 0)
        );
        assert_eq!(
            unfolded("fn f() {\n    config().await.features.e2ee_attachments.for_autumn()\n}\n"),
            (1, 0)
        );
        // A comment, another field, a call of the reader, and a test module
        assert_eq!(
            unfolded(
                "// config.features.e2ee_attachments.clone()\n\
                 fn f() {\n    config.features.e2ee_attachments_next.clone();\n    \
                 crate::e2ee_upload::e2ee_attachments().await;\n}\n\
                 #[cfg(test)]\nmod tests {\n    fn g() {\n        \
                 config.features.e2ee_attachments.clone();\n    }\n}\n\
                 fn h() {}\n"
            ),
            (0, 0)
        );
        // Production code after a test module is still read
        assert_eq!(
            unfolded(
                "#[cfg(test)]\nmod tests {\n    fn g() {}\n}\n\
                 fn h() {\n    config.features.e2ee_attachments.clone();\n}\n"
            ),
            (1, 1)
        );

        // The read that is folded a call away, and the same code without
        // the fold, with the block in another argument, or folding another
        // parameter
        let settings = |call: &str, parameters: &str, first: &str| {
            production_code(&format!(
                "impl UploadSettings {{\n    async fn load() -> UploadSettings {{\n        \
                 UploadSettings::assemble({call})\n    }}\n\n    \
                 fn assemble({parameters}) -> UploadSettings {{\n        {first}\n        \
                 UploadSettings {{ files, block }}\n    }}\n}}\n"
            ))
        };
        let call = "files, config.features.e2ee_attachments.clone(), endpoint";
        let parameters = "files: Settings, block: E2eeAttachmentFeatures, endpoint: String";
        let fold = "let block = block.for_autumn();";
        for (call, parameters, first, expected) in [
            (call, parameters, fold, true),
            (call, parameters, "let block = block;", false),
            (call, parameters, "let files = files.for_autumn();", false),
            (
                "config.features.e2ee_attachments.clone(), files, endpoint",
                parameters,
                fold,
                false,
            ),
            (
                call,
                "block: E2eeAttachmentFeatures, files: Settings, endpoint: String",
                fold,
                false,
            ),
        ] {
            let code = settings(call, parameters, first);
            let reads = block_reads(&code);
            assert_eq!(reads.len(), 1, "{code}");
            assert!(!reads[0].1, "{code}");
            assert_eq!(folded_by_assemble(&code, reads[0].0), expected, "{code}");
        }

        // The crate
        let mut found = std::collections::BTreeMap::new();
        for (name, source) in crate_sources() {
            let code = production_code(&source);
            for (at, folded) in block_reads(&code) {
                let through_assemble =
                    name == "protected_upload.rs" && folded_by_assemble(&code, at);
                assert!(
                    folded || through_assemble,
                    "{name} reads features.e2ee_attachments without for_autumn(): {}",
                    around(&code, at)
                );
                *found.entry(name.clone()).or_insert(0_usize) += 1;
            }
        }

        // Not vacuous: the three known reads were found where they are
        for name in ["e2ee_upload.rs", "protected_upload.rs", "main.rs"] {
            assert!(
                found.get(name).copied().unwrap_or(0) >= 1,
                "no read of the block was found in {name}: {found:?}"
            );
        }
        assert!(found.values().sum::<usize>() >= 3, "{found:?}");
    }
}
