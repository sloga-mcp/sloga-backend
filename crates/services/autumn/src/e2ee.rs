//! Opaque-blob transit storage for E2EE attachments (implementation plan,
//! slice 3.5).
//!
//! Blobs are client-side AES-256-GCM ciphertext; the per-file key travels
//! INSIDE the message envelope ciphertext and never reaches the server. The
//! server therefore does NO probing, processing, thumbnailing, metadata
//! stripping or virus scanning here — the bytes are opaque by construction
//! and served back exactly as uploaded (clients verify a digest of the
//! ciphertext before use, so a swapped or truncated blob fails closed).
//!
//! Lifecycle mirrors the envelope queue — transit storage, not history:
//! deleted once every declared recipient device has fetched it or given it
//! up, or as soon as its uploader deletes it, with a size-tiered TTL backstop
//! swept by crond (`prune_e2ee_blobs`).

use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use axum_typed_multipart::{FieldData, TryFromMultipart, TypedMultipart};
use revolt_config::config;
use revolt_database::{
    Database, E2EEBlob, E2EEBlobRecipient, Session, User, E2EE_MAX_BLOB_RECIPIENTS,
};
use revolt_files::{delete_from_s3, fetch_from_s3, upload_to_s3, FileKeyring};
use revolt_permissions::{calculate_user_permissions, UserPermission};
use revolt_result::{create_error, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::Read;
use tempfile::NamedTempFile;
use utoipa::ToSchema;

use revolt_database::util::permissions::DatabasePermissionQuery;

/// Maximum ciphertext size per blob: 90 MB of plaintext plus headroom for
/// the streaming-AEAD header and per-chunk authentication tags.
///
/// 🔴 The ceiling here is the CDN, not the crypto. This route is a single
/// POST, and the CDN in front of the API returns 413 AT THE EDGE for any
/// request body over 100 MB — the file never reaches this service and the
/// upload appears to freeze at a low percentage rather than failing. So
/// `E2EE_BLOB_BODY_LIMIT` (this plus multipart overhead) must stay under the
/// 95 MB line the client encodes as `MAX_UPLOAD_REQUEST_SIZE`. Raising this
/// past that does not raise the real limit; it only moves the failure to the
/// edge, where it is much harder to diagnose.
///
/// Going meaningfully above this requires the blob route to adopt the chunked
/// upload machinery in `upload.rs` (each part its own sub-100 MB request),
/// which is a later phase. `blob_size_cap_covers_stream_overhead` pins both
/// ends of this arithmetic.
pub const MAX_E2EE_BLOB_SIZE: usize = 91_000_000;

/// Body limit for the upload route (multipart overhead on top of the blob)
pub const E2EE_BLOB_BODY_LIMIT: usize = MAX_E2EE_BLOB_SIZE + 64 * 1024;

/// A recipient device declared at upload
#[derive(Deserialize, Debug)]
pub struct BlobRecipient {
    pub user_id: String,
    pub device_id: String,
}

/// Request body for a blob upload
#[derive(ToSchema, TryFromMultipart)]
pub struct BlobUploadPayload {
    /// Client-side encrypted file bytes (opaque to the server)
    #[schema(format = Binary)]
    #[form_data(limit = "unlimited")] // handled by axum's body limit
    file: FieldData<NamedTempFile>,
    /// JSON array of recipient devices:
    /// `[{"user_id": "...", "device_id": "..."}, ...]`
    recipients: String,
}

/// Successful blob upload response
#[derive(Serialize, Debug, ToSchema)]
pub struct BlobUploadResponse {
    /// Blob id to embed (with key + digest) inside the message envelope
    id: String,
}

/// Resolve the caller's device-bound E2EE device id: the device whose
/// identity is bound to THIS session (design §8 / int-H3 — web session
/// tokens have no bound device and are refused). This is the same binding
/// rule as `E2EEIdentity::require_device_bound_session`, but it returns the
/// device id because blob fetch tracking is per recipient device.
async fn require_bound_device_id(db: &Database, user: &User, session: &Session) -> Result<String> {
    for identity in db.fetch_e2ee_identities(&user.id).await? {
        if identity.last_session_id == session.id {
            return Ok(identity.device_id);
        }
    }

    Err(create_error!(NotAuthenticated))
}

/// Parse + validate a declared recipient set: well-formed ids only, no
/// duplicates, between 1 and the fan-out cap.
fn parse_recipients(raw: &str) -> Result<Vec<BlobRecipient>> {
    let recipients: Vec<BlobRecipient> = serde_json::from_str(raw).map_err(|_| {
        create_error!(FailedValidation {
            error: "recipients must be a JSON array of {user_id, device_id}".to_string()
        })
    })?;

    if recipients.is_empty() || recipients.len() > E2EE_MAX_BLOB_RECIPIENTS {
        return Err(create_error!(FailedValidation {
            error: format!("between 1 and {E2EE_MAX_BLOB_RECIPIENTS} recipients per blob")
        }));
    }

    let mut seen = HashSet::new();
    for recipient in &recipients {
        if !revolt_database::is_valid_device_id(&recipient.device_id)
            || recipient.user_id.len() != 26
        {
            return Err(create_error!(FailedValidation {
                error: "invalid recipient".to_string()
            }));
        }

        if !seen.insert((recipient.user_id.clone(), recipient.device_id.clone())) {
            return Err(create_error!(FailedValidation {
                error: "duplicate recipient".to_string()
            }));
        }
    }

    Ok(recipients)
}

/// All blob routes sit behind the operator feature flag (parity with the
/// delta E2EE routes)
async fn require_e2ee_enabled() -> Result<()> {
    if !config().await.features.e2ee_enabled {
        return Err(create_error!(FeatureDisabled {
            feature: "e2ee".to_string()
        }));
    }

    Ok(())
}

/// Upload an E2EE attachment blob
///
/// Accepts an opaque ciphertext blob plus the declared recipient devices
/// (the server would learn the same set from the message envelopes, so this
/// adds nothing to the accepted metadata). No processing of any kind is
/// performed on the bytes. Requires a device-bound session.
#[utoipa::path(
    post,
    path = "/e2ee",
    responses(
        (status = 200, description = "Upload was successful", body = BlobUploadResponse)
    ),
    request_body(content_type = "multipart/form-data", content = BlobUploadPayload),
    security(("session_token" = []))
)]
pub async fn upload_blob(
    State(db): State<Database>,
    user: User,
    session: Session,
    TypedMultipart(BlobUploadPayload {
        mut file,
        recipients,
    }): TypedMultipart<BlobUploadPayload>,
) -> Result<Json<BlobUploadResponse>> {
    require_e2ee_enabled().await?;

    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    let uploader_device_id = require_bound_device_id(&db, &user, &session).await?;

    let recipients = parse_recipients(&recipients)?;

    // Every distinct recipient user must be DM-eligible (mirrors the
    // envelope relay: a blocked sender can neither deliver nor probe);
    // the sender's own devices are always permitted
    let recipient_user_ids: HashSet<&String> = recipients
        .iter()
        .map(|recipient| &recipient.user_id)
        .filter(|id| **id != user.id)
        .collect();

    for recipient_id in recipient_user_ids {
        let recipient = db.fetch_user(recipient_id).await?;

        let mut query = DatabasePermissionQuery::new(&db, &user).user(&recipient);
        calculate_user_permissions(&mut query)
            .await
            .throw_if_lacking_user_permission(UserPermission::SendMessage)?;
    }

    // Read the ciphertext; size caps are the ONLY content inspection
    let mut buf = Vec::<u8>::new();
    file.contents
        .read_to_end(&mut buf)
        .map_err(|_| create_error!(InternalError))?;

    if buf.is_empty() {
        return Err(create_error!(FileTooSmall));
    }

    if buf.len() > MAX_E2EE_BLOB_SIZE {
        return Err(create_error!(FileTooLarge {
            max: MAX_E2EE_BLOB_SIZE
        }));
    }

    let id = ulid::Ulid::new().to_string();
    let bucket_id = config().await.files.s3.default_bucket;
    let path = E2EEBlob::s3_path(&id);

    // Snapshot the primary file key id before the write; the row must name
    // exactly the key the at-rest layer used, or the blob is unreadable
    let kid: Option<String> = FileKeyring::global().await.primary_id().map(str::to_string);

    // Upload to S3 first, then commit the record — an orphaned S3 object is
    // recoverable garbage, an orphaned record is a broken fetch
    let (iv, key_id) = upload_to_s3(&bucket_id, &path, &buf).await?;

    if key_id != kid {
        tracing::error!(
            "e2ee blob {id} was encrypted under file key {key_id:?}, expected {kid:?}; discarding it"
        );

        if let Err(error) = delete_from_s3(&bucket_id, &path).await {
            tracing::warn!("failed to delete discarded e2ee blob {id} from S3: {error:?}");
        }

        return Err(create_error!(InternalError));
    }

    db.insert_e2ee_blob(&E2EEBlob {
        id: id.clone(),
        uploader_user_id: user.id,
        uploader_device_id,
        size: buf.len() as i64,
        bucket_id,
        iv,
        key_id,
        path: None,
        chunked: false,
        expires_at: None,
        recipients: recipients
            .into_iter()
            .map(|recipient| E2EEBlobRecipient {
                user_id: recipient.user_id,
                device_id: recipient.device_id,
                fetched: false,
            })
            .collect(),
    })
    .await?;

    Ok(Json(BlobUploadResponse { id }))
}

/// Remove a blob's S3 object, then its record; returns whether both are gone.
///
/// The record is only removed after the S3 object is gone — otherwise the
/// object would be orphaned with nothing left to point the TTL sweep at it.
/// On S3 failure the record stays and the sweep retries both.
async fn remove_blob(db: &Database, blob: &E2EEBlob) -> Result<bool> {
    match delete_from_s3(&blob.bucket_id, &E2EEBlob::s3_path(&blob.id)).await {
        Ok(()) => {
            db.delete_e2ee_blob(&blob.id).await?;
            Ok(true)
        }
        Err(error) => {
            tracing::warn!(
                "failed to delete e2ee blob {} from S3 (TTL sweep will retry): {error:?}",
                blob.id
            );
            Ok(false)
        }
    }
}

/// Mark one recipient device as done with a blob, and remove the blob once
/// every recipient device is
async fn mark_fetched(
    db: &Database,
    blob: &E2EEBlob,
    user_id: &str,
    device_id: &str,
) -> Result<()> {
    let updated = db
        .mark_e2ee_blob_fetched(&blob.id, user_id, device_id)
        .await?;

    if updated.fully_fetched() {
        remove_blob(db, &updated).await?;
    }

    Ok(())
}

/// Fetch an E2EE attachment blob
///
/// Serves the ciphertext exactly as uploaded. Only a declared recipient
/// device (proven by its device-bound session) may fetch; the fetch is
/// tracked per device and the blob is deleted once every recipient has
/// fetched it. A missing/expired blob is a 404 — clients surface it as
/// "attachment expired before delivery" (honesty about loss), never a
/// silent gap.
#[utoipa::path(
    get,
    path = "/e2ee/{blob_id}",
    responses(
        (status = 200, description = "Blob ciphertext", body = Vec<u8>)
    ),
    params(
        ("blob_id" = String, Path, description = "Blob identifier")
    ),
    security(("session_token" = []))
)]
pub async fn fetch_blob(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path(blob_id): Path<String>,
) -> Result<Response> {
    require_e2ee_enabled().await?;

    let device_id = require_bound_device_id(&db, &user, &session).await?;

    let blob = db.fetch_e2ee_blob(&blob_id).await?;

    // Authorization: declared recipients only. NotFound (not Forbidden) so
    // non-recipients cannot distinguish "exists" from "expired".
    if !blob.authorizes_fetch(&user.id, &device_id) {
        return Err(create_error!(NotFound));
    }

    // No shared in-memory cache for blobs: each is fetched approximately
    // once per device and deleted afterwards; caching ciphertext would only
    // extend its lifetime in RAM
    let data = fetch_from_s3(
        &blob.bucket_id,
        &E2EEBlob::s3_path(&blob.id),
        &blob.iv,
        blob.key_id.as_deref(),
    )
    .await?;

    // Track the fetch; delete the blob once every recipient has it
    mark_fetched(&db, &blob, &user.id, &device_id).await?;

    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
            (header::CONTENT_DISPOSITION, "attachment".to_owned()),
            // Ciphertext in transit storage: never cache on shared
            // infrastructure, never persist beyond this response
            (header::CACHE_CONTROL, "private, no-store".to_owned()),
        ],
        data,
    )
        .into_response())
}

/// What a delete call does to a blob, by who is calling
#[derive(Debug, PartialEq, Eq)]
enum BlobDeletion {
    /// The uploader withdraws the blob from every device
    Remove,
    /// A recipient device gives up its own claim; the others keep theirs
    MarkFetched,
}

/// Decide what a delete call from this device may do; `None` means the caller
/// may not know the blob exists.
///
/// The uploading USER comes first, from any of their devices, listed as a
/// recipient or not: deleting a message for everyone is an account-level
/// action. A recipient never removes a blob outright.
fn decide_deletion(blob: &E2EEBlob, user_id: &str, device_id: &str) -> Option<BlobDeletion> {
    if blob.uploader_user_id == user_id {
        Some(BlobDeletion::Remove)
    } else if blob.authorizes_fetch(user_id, device_id) {
        Some(BlobDeletion::MarkFetched)
    } else {
        None
    }
}

/// Delete an E2EE attachment blob
///
/// The uploader's call removes the blob for every device. A recipient's call
/// only marks the calling device as done, as if it had fetched; the blob goes
/// once every recipient device is. Anyone else, and any blob already gone,
/// gets a 404. Requires a device-bound session.
#[utoipa::path(
    delete,
    path = "/e2ee/{blob_id}",
    responses(
        (status = 204, description = "Blob was deleted, or released by this device")
    ),
    params(
        ("blob_id" = String, Path, description = "Blob identifier")
    ),
    security(("session_token" = []))
)]
pub async fn delete_blob(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path(blob_id): Path<String>,
) -> Result<StatusCode> {
    require_e2ee_enabled().await?;

    let device_id = require_bound_device_id(&db, &user, &session).await?;

    let blob = db.fetch_e2ee_blob(&blob_id).await?;

    // No SendMessage check: the sender must still be able to withdraw a file,
    // and a recipient to release one, after either side blocks the other
    match decide_deletion(&blob, &user.id, &device_id) {
        Some(BlobDeletion::Remove) => {
            // The blob is still there if S3 refused, so do not report it gone;
            // the caller can retry
            if !remove_blob(&db, &blob).await? {
                return Err(create_error!(InternalError));
            }
        }
        Some(BlobDeletion::MarkFetched) => {
            mark_fetched(&db, &blob, &user.id, &device_id).await?;
        }
        // NotFound (not Forbidden), as in `fetch_blob`
        None => return Err(create_error!(NotFound)),
    }

    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ratelimits::AutumnRatelimits, AppState};
    use axum::middleware::from_fn_with_state;
    use revolt_database::{iso8601_timestamp::Timestamp, DatabaseInfo, E2EEIdentity};
    use revolt_files::object_exists_in_s3;
    use revolt_ratelimits::axum as ratelimiter;
    use revolt_result::ErrorType;
    use std::future::Future;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn recipients_json(count: usize) -> String {
        let entries: Vec<String> = (0..count)
            .map(|i| {
                format!(
                    r#"{{"user_id":"01USERAAAAAAAAAAAAAAAA{i:04}","device_id":"{:032x}"}}"#,
                    i
                )
            })
            .collect();
        format!("[{}]", entries.join(","))
    }

    #[test]
    fn recipients_validation() {
        // Well-formed set accepted
        assert_eq!(parse_recipients(&recipients_json(3)).unwrap().len(), 3);

        // Empty, over-cap, malformed JSON all rejected
        assert!(parse_recipients("[]").is_err());
        assert!(parse_recipients(&recipients_json(E2EE_MAX_BLOB_RECIPIENTS + 1)).is_err());
        assert!(parse_recipients("not json").is_err());

        // Bad device id (not 128-bit lowercase hex) rejected
        assert!(parse_recipients(
            r#"[{"user_id":"01USERAAAAAAAAAAAAAAAA0000","device_id":"../escape"}]"#
        )
        .is_err());

        // Bad user id length rejected
        assert!(parse_recipients(
            r#"[{"user_id":"short","device_id":"00000000000000000000000000000000"}]"#
        )
        .is_err());

        // Duplicate recipient rejected
        let duplicate = format!(
            "[{entry},{entry}]",
            entry = r#"{"user_id":"01USERAAAAAAAAAAAAAAAA0000","device_id":"00000000000000000000000000000000"}"#
        );
        assert!(parse_recipients(&duplicate).is_err());
    }

    #[test]
    fn blob_size_cap_covers_stream_overhead() {
        // 90 MB of plaintext in 1 MiB STREAM chunks: one 16-byte tag per
        // chunk plus the 12-byte header (4 magic + 1 version + 7 nonce).
        // Must equal e2ee-core's MAX_ATTACHMENT_PLAINTEXT.
        let plaintext_cap: usize = 90_000_000;
        let worst_case = 12 + plaintext_cap + plaintext_cap.div_ceil(1024 * 1024) * 16;
        assert!(worst_case <= MAX_E2EE_BLOB_SIZE);
        assert!(MAX_E2EE_BLOB_SIZE < E2EE_BLOB_BODY_LIMIT);

        // 🔴 The CDN returns 413 at the edge above 100 MB, and the client
        // encodes a 95 MB safety line as MAX_UPLOAD_REQUEST_SIZE. The whole
        // REQUEST — blob plus multipart overhead — has to fit under it, or
        // uploads at the cap hang instead of succeeding. This is the
        // assertion that actually keeps the feature working.
        assert!(E2EE_BLOB_BODY_LIMIT < 95_000_000);
    }

    /// The scratch bucket autumn's S3-backed tests use; never the prod one
    const TEST_BUCKET: &str = "autumn-upload-tests";

    /// A bucket nobody creates: every delete in it fails
    const MISSING_BUCKET: &str = "autumn-e2ee-no-such-bucket";

    const ALICE: &str = "01AAAAAAAAAAAAAAAAAAAAAAAA";
    const BOB: &str = "01BBBBBBBBBBBBBBBBBBBBBBBB";
    const CAROL: &str = "01CCCCCCCCCCCCCCCCCCCCCCCC";
    const MALLORY: &str = "01MMMMMMMMMMMMMMMMMMMMMMMM";

    const CIPHERTEXT: &[u8] = b"opaque ciphertext";

    /// Run a test body on the driver `TEST_DB` names, in a throwaway database
    /// dropped afterwards even if the body panics. `DatabaseInfo::Test`
    /// refuses to connect at all when `TEST_DB` is unset.
    async fn with_db<F, Fut>(e2ee_enabled: bool, test: F)
    where
        F: FnOnce(Database) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        // The config is built once per process, so this holds under nextest
        // (one process per test); prove the override reached it
        std::env::set_var("REVOLT__FEATURES__E2EE_ENABLED", e2ee_enabled.to_string());
        assert_eq!(config().await.features.e2ee_enabled, e2ee_enabled);

        let db = DatabaseInfo::Test(format!("revolt_test_{}", ulid::Ulid::new().0))
            .connect()
            .await
            .expect("test database");

        let outcome = tokio::spawn(test(db.clone())).await;

        if let Database::MongoDb(mongo) = &db {
            assert!(mongo.1.starts_with("revolt_test_"));
            mongo.db().drop().await.expect("drop the test database");
        }

        if let Err(error) = outcome {
            std::panic::resume_unwind(error.into_panic());
        }
    }

    /// A device id in the shape the server accepts
    fn device(n: u32) -> String {
        format!("{n:032x}")
    }

    fn user(id: &str) -> User {
        User {
            id: id.to_string(),
            username: id.to_string(),
            discriminator: "0001".to_string(),
            ..Default::default()
        }
    }

    fn session(user_id: &str, id: &str) -> Session {
        Session {
            id: id.to_string(),
            user_id: user_id.to_string(),
            token: format!("token-{id}"),
            name: "test".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: None,
            guest: false,
        }
    }

    /// A signed-in device: an identity bound to its own session
    async fn sign_in(db: &Database, user_id: &str, device_id: &str) -> (User, Session) {
        let session = session(user_id, &format!("{user_id}-{device_id}"));
        let now = Timestamp::now_utc();

        // Deserialized so that fields with a default can be left out
        let identity: E2EEIdentity = serde_json::from_value(serde_json::json!({
            "_id": format!("{user_id}:{device_id}"),
            "user_id": user_id,
            "device_id": device_id,
            "protocol_version": 1,
            "ed25519_key": format!("ed-{user_id}-{device_id}"),
            "curve25519_key": format!("curve-{user_id}-{device_id}"),
            "signature": "signature",
            "fallback_key": { "key_id": "key", "key": "key", "signature": "signature" },
            "created_at": now,
            "last_seen_at": now,
            "last_session_id": session.id,
        }))
        .expect("test identity");
        db.insert_e2ee_identity(&identity).await.unwrap();

        (user(user_id), session)
    }

    fn blob(bucket_id: &str, recipients: &[(&str, u32)]) -> E2EEBlob {
        E2EEBlob {
            id: ulid::Ulid::new().to_string(),
            uploader_user_id: ALICE.to_string(),
            uploader_device_id: device(1),
            size: CIPHERTEXT.len() as i64,
            bucket_id: bucket_id.to_string(),
            iv: String::new(),
            key_id: None,
            path: None,
            chunked: false,
            expires_at: None,
            recipients: recipients
                .iter()
                .map(|(user_id, n)| E2EEBlobRecipient {
                    user_id: user_id.to_string(),
                    device_id: device(*n),
                    fetched: false,
                })
                .collect(),
        }
    }

    /// A blob uploaded by Alice's device 1: the S3 object, then the record
    async fn stored_blob(db: &Database, recipients: &[(&str, u32)]) -> E2EEBlob {
        use revolt_files::{EncryptionKey, FileStorageRepository, S3Storage};
        let storage = S3Storage::from_config(EncryptionKey::from_config().await).await;
        // Already-exists is fine
        let _ = storage.create_bucket(TEST_BUCKET).await;

        let mut blob = blob(TEST_BUCKET, recipients);
        let (iv, key_id) = upload_to_s3(TEST_BUCKET, &E2EEBlob::s3_path(&blob.id), CIPHERTEXT)
            .await
            .unwrap();
        blob.iv = iv;
        blob.key_id = key_id;
        db.insert_e2ee_blob(&blob).await.unwrap();
        assert!(object_exists(&blob).await, "setup: the object is in place");
        blob
    }

    async fn object_exists(blob: &E2EEBlob) -> bool {
        object_exists_in_s3(&blob.bucket_id, &E2EEBlob::s3_path(&blob.id))
            .await
            .unwrap()
    }

    async fn delete(
        db: &Database,
        (user, session): &(User, Session),
        blob_id: &str,
    ) -> Result<StatusCode> {
        delete_blob(
            State(db.clone()),
            user.clone(),
            session.clone(),
            Path(blob_id.to_string()),
        )
        .await
    }

    async fn fetch(
        db: &Database,
        (user, session): &(User, Session),
        blob_id: &str,
    ) -> Result<Vec<u8>> {
        let response = fetch_blob(
            State(db.clone()),
            user.clone(),
            session.clone(),
            Path(blob_id.to_string()),
        )
        .await?;
        Ok(axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec())
    }

    /// The devices a blob's record says are done with it
    async fn fetched_by(db: &Database, blob: &E2EEBlob) -> Vec<(String, String)> {
        db.fetch_e2ee_blob(&blob.id)
            .await
            .unwrap()
            .recipients
            .into_iter()
            .filter(|recipient| recipient.fetched)
            .map(|recipient| (recipient.user_id, recipient.device_id))
            .collect()
    }

    /// Neither the record nor the object is left
    async fn assert_gone(db: &Database, blob: &E2EEBlob) {
        assert_not_found(db.fetch_e2ee_blob(&blob.id).await);
        assert!(!object_exists(blob).await, "the object must be gone");
    }

    #[track_caller]
    fn assert_not_found<T: std::fmt::Debug>(result: Result<T>) {
        match result {
            Err(error) if matches!(error.error_type, ErrorType::NotFound) => {}
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    #[test]
    fn deletion_is_decided_by_who_uploaded() {
        let blob = blob(TEST_BUCKET, &[(BOB, 1), (ALICE, 2)]);

        // The uploader, from the uploading device, a listed other device, and
        // a device linked after the upload
        for n in [1, 2, 3] {
            assert_eq!(
                decide_deletion(&blob, ALICE, &device(n)),
                Some(BlobDeletion::Remove)
            );
        }

        // A recipient device
        assert_eq!(
            decide_deletion(&blob, BOB, &device(1)),
            Some(BlobDeletion::MarkFetched)
        );

        // A recipient's unlisted device, and an outsider, including one
        // borrowing a listed or the uploading device id
        assert_eq!(decide_deletion(&blob, BOB, &device(2)), None);
        for n in [1, 2, 9] {
            assert_eq!(decide_deletion(&blob, MALLORY, &device(n)), None);
        }
    }

    /// The uploader's delete removes the blob for everyone, whoever has not
    /// fetched yet, from any of the uploader's devices; a second is a 404
    #[tokio::test]
    async fn uploader_delete_removes_the_blob() {
        with_db(true, |db| async move {
            let bob = sign_in(&db, BOB, &device(1)).await;
            let alice_listed = sign_in(&db, ALICE, &device(2)).await;

            // The uploading device, a listed other device, an unlisted one
            let uploading = sign_in(&db, ALICE, &device(1)).await;
            let unlisted = sign_in(&db, ALICE, &device(3)).await;
            for alice in [&uploading, &alice_listed, &unlisted] {
                let blob = stored_blob(&db, &[(BOB, 1), (ALICE, 2)]).await;
                assert_eq!(
                    delete(&db, alice, &blob.id).await.unwrap(),
                    StatusCode::NO_CONTENT
                );
                assert_gone(&db, &blob).await;

                assert_not_found(fetch(&db, &bob, &blob.id).await);
                assert_not_found(fetch(&db, &alice_listed, &blob.id).await);
                assert_not_found(delete(&db, alice, &blob.id).await);
                assert_not_found(delete(&db, &bob, &blob.id).await);
            }
        })
        .await;
    }

    /// A recipient's delete marks its own device and nothing else, however
    /// often it is repeated; the other devices can still fetch
    #[tokio::test]
    async fn recipient_delete_only_marks_its_own_device() {
        with_db(true, |db| async move {
            let bob_1 = sign_in(&db, BOB, &device(1)).await;
            let bob_2 = sign_in(&db, BOB, &device(2)).await;
            let carol = sign_in(&db, CAROL, &device(1)).await;
            let blob = stored_blob(&db, &[(BOB, 1), (BOB, 2), (CAROL, 1)]).await;

            for _ in 0..3 {
                assert_eq!(
                    delete(&db, &bob_1, &blob.id).await.unwrap(),
                    StatusCode::NO_CONTENT
                );
                assert_eq!(
                    fetched_by(&db, &blob).await,
                    vec![(BOB.to_string(), device(1))]
                );
                assert!(object_exists(&blob).await, "others still need it");
            }

            assert_eq!(fetch(&db, &bob_2, &blob.id).await.unwrap(), CIPHERTEXT);
            assert_eq!(fetch(&db, &carol, &blob.id).await.unwrap(), CIPHERTEXT);

            // Carol's was the last one
            assert_gone(&db, &blob).await;
        })
        .await;
    }

    /// The last listed device's delete removes the blob, after deletes and
    /// fetches from the others alike
    #[tokio::test]
    async fn last_recipient_delete_removes_the_blob() {
        with_db(true, |db| async move {
            let bob = sign_in(&db, BOB, &device(1)).await;
            let alice_listed = sign_in(&db, ALICE, &device(2)).await;
            let carol = sign_in(&db, CAROL, &device(1)).await;
            let blob = stored_blob(&db, &[(ALICE, 2), (BOB, 1), (CAROL, 1)]).await;

            fetch(&db, &alice_listed, &blob.id).await.unwrap();
            delete(&db, &bob, &blob.id).await.unwrap();
            assert!(object_exists(&blob).await, "Carol still needs it");

            assert_eq!(
                delete(&db, &carol, &blob.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert_gone(&db, &blob).await;
            assert_not_found(delete(&db, &carol, &blob.id).await);
            assert_not_found(delete(&db, &bob, &blob.id).await);
        })
        .await;
    }

    /// An outsider, a recipient's unlisted device and a blob that does not
    /// exist all get the same 404, and nothing changes. A session bound to no
    /// device is refused before the lookup, so it learns nothing either.
    #[tokio::test]
    async fn outsiders_get_the_missing_blob_404() {
        with_db(true, |db| async move {
            // Mallory's device id is one Bob has listed
            let mallory = sign_in(&db, MALLORY, &device(1)).await;
            let bob_unlisted = sign_in(&db, BOB, &device(2)).await;
            let blob = stored_blob(&db, &[(BOB, 1)]).await;
            let missing = ulid::Ulid::new().to_string();

            for caller in [&mallory, &bob_unlisted] {
                assert_not_found(delete(&db, caller, &blob.id).await);
                assert_not_found(delete(&db, caller, &missing).await);
                assert_not_found(fetch(&db, caller, &blob.id).await);
            }

            // The uploader's web session, and Mallory holding Alice's
            // session id, have no device of their own bound to it
            let (alice, alice_session) = sign_in(&db, ALICE, &device(1)).await;
            let web = (alice, session(ALICE, "web"));
            let borrowed = (mallory.0.clone(), alice_session);
            for caller in [&web, &borrowed] {
                for id in [&blob.id, &missing] {
                    let error = delete(&db, caller, id).await.unwrap_err();
                    assert!(
                        matches!(error.error_type, ErrorType::NotAuthenticated),
                        "{error:?}"
                    );
                }
            }

            assert!(fetched_by(&db, &blob).await.is_empty());
            assert!(object_exists(&blob).await);

            let _ = delete_from_s3(TEST_BUCKET, &E2EEBlob::s3_path(&blob.id)).await;
        })
        .await;
    }

    /// When S3 refuses the delete the record stays for the TTL sweep, so the
    /// object is never untracked; the uploader is told, the recipient's own
    /// mark stands
    #[tokio::test]
    async fn s3_failure_keeps_the_record() {
        with_db(true, |db| async move {
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let bob = sign_in(&db, BOB, &device(1)).await;

            let blob = blob(MISSING_BUCKET, &[(BOB, 1)]);
            db.insert_e2ee_blob(&blob).await.unwrap();

            for _ in 0..2 {
                let error = delete(&db, &alice, &blob.id).await.unwrap_err();
                assert!(
                    matches!(error.error_type, ErrorType::InternalError),
                    "{error:?}"
                );
                assert!(fetched_by(&db, &blob).await.is_empty());
            }

            assert_eq!(
                delete(&db, &bob, &blob.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert_eq!(
                fetched_by(&db, &blob).await,
                vec![(BOB.to_string(), device(1))]
            );
        })
        .await;
    }

    /// With the feature off nobody can delete, and a real blob answers like a
    /// missing one
    #[tokio::test]
    async fn delete_is_behind_the_feature_flag() {
        with_db(false, |db| async move {
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let blob = blob(MISSING_BUCKET, &[(BOB, 1)]);
            db.insert_e2ee_blob(&blob).await.unwrap();

            for id in [blob.id.clone(), ulid::Ulid::new().to_string()] {
                let error = delete(&db, &alice, &id).await.unwrap_err();
                assert!(
                    matches!(
                        &error.error_type,
                        ErrorType::FeatureDisabled { feature } if feature == "e2ee"
                    ),
                    "{error:?}"
                );
            }
            assert!(db.fetch_e2ee_blob(&blob.id).await.is_ok());
        })
        .await;
    }

    /// One HTTP/1.1 request, raw: (status, lowercased head, body)
    async fn http(
        address: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (u16, String, String) {
        let mut request =
            format!("{method} {path} HTTP/1.1\r\nHost: autumn.test\r\nConnection: close\r\n");
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");

        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();

        let (head, body) = raw.split_once("\r\n\r\n").expect("a response head");
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, head.to_lowercase(), body.to_string())
    }

    /// Over the wire, through the real router, auth extractors and rate
    /// limiter: the route is registered, a webview preflight allows DELETE,
    /// and the 404s are the same bytes for a hidden and a missing blob
    #[allow(clippy::disallowed_methods)]
    #[tokio::test]
    async fn delete_over_http() {
        with_db(true, |db| async move {
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let mallory = sign_in(&db, MALLORY, &device(1)).await;
            for (user, session) in [&alice, &mallory] {
                db.insert_user(user).await.unwrap();
                db.save_session(session).await.unwrap();
            }
            let blob = stored_blob(&db, &[(BOB, 1)]).await;
            let path = format!("/e2ee/{}", blob.id);
            let missing = format!("/e2ee/{}", ulid::Ulid::new());

            let state = AppState {
                database: db.clone(),
                ratelimit_storage: ratelimiter::RatelimitStorage::new(AutumnRatelimits),
            };
            let app = crate::api::router()
                .await
                .layer(from_fn_with_state(
                    state.clone(),
                    ratelimiter::ratelimit_middleware,
                ))
                .with_state(state);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                axum::serve(listener, app.into_make_service())
                    .await
                    .unwrap();
            });

            for origin in ["https://tauri.localhost", "app://sloga", "null"] {
                let (status, head, _) = http(
                    address,
                    "OPTIONS",
                    &path,
                    &[
                        ("Origin", origin),
                        ("Access-Control-Request-Method", "DELETE"),
                        ("Access-Control-Request-Headers", "x-session-token"),
                    ],
                )
                .await;
                assert_eq!(status, 200, "{head}");
                assert!(head.contains("access-control-allow-origin: *"), "{head}");
                let methods = head
                    .lines()
                    .find(|line| line.starts_with("access-control-allow-methods:"))
                    .expect("allowed methods");
                assert!(methods.contains("delete"), "{methods}");
                assert!(
                    head.contains("access-control-allow-headers: x-session-token"),
                    "{head}"
                );
            }

            let alice_token = [("X-Session-Token", alice.1.token.as_str())];
            let mallory_token = [("X-Session-Token", mallory.1.token.as_str())];

            // No credentials: refused, real blob or not
            let (hidden, ..) = http(address, "DELETE", &path, &[]).await;
            let (absent, ..) = http(address, "DELETE", &missing, &[]).await;
            assert_eq!((hidden, absent), (401, 401));

            let (status, head, hidden) = http(address, "DELETE", &path, &mallory_token).await;
            assert_eq!(status, 404);
            assert!(head.contains("x-ratelimit-limit: 100"), "{head}");
            let (status, _, absent) = http(address, "DELETE", &missing, &mallory_token).await;
            assert_eq!(status, 404);
            assert_eq!(hidden, absent);
            assert!(object_exists(&blob).await);

            let (status, _, body) = http(address, "DELETE", &path, &alice_token).await;
            assert_eq!((status, body.as_str()), (204, ""));
            assert_gone(&db, &blob).await;

            let (status, _, gone) = http(address, "DELETE", &path, &alice_token).await;
            assert_eq!(status, 404);
            assert_eq!(gone, absent);

            server.abort();
        })
        .await;
    }
}
