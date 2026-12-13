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
//!
//! A chunked blob (phase 4, `e2ee_upload.rs`) is stored raw at its own path
//! and fetched in strict ranges. A GET never marks it (F13): a recipient
//! releases it with DELETE once the whole ciphertext is verified.

use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use axum_typed_multipart::{FieldData, TryFromMultipart, TypedMultipart};
use revolt_config::{config, report_internal_error};
use revolt_database::{
    Database, E2EEBlob, E2EEBlobRecipient, Session, User, E2EE_MAX_BLOB_RECIPIENTS,
};
use revolt_files::{
    delete_from_s3, fetch_from_s3, fetch_range_from_s3, fetch_stream_from_s3, object_exists_in_s3,
    upload_to_s3, FileKeyring,
};
use revolt_permissions::{calculate_user_permissions, UserPermission};
use revolt_result::{create_error, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::Read;
use tempfile::NamedTempFile;
use utoipa::ToSchema;

use revolt_database::util::permissions::DatabasePermissionQuery;

use crate::protected_blobs::{blob_response, parse_blob_range, BlobRange};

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

/// The one-shot cap while `[features.e2ee_attachments]` is off: the AE2A
/// length of 20 MiB, the largest DM file any client sends until the joint
/// raise (OD-R5-8, audit M1)
pub const E2EE_ONE_SHOT_CAP_OFF: usize =
    revolt_config::ae2a_ciphertext_len(20 * 1024 * 1024) as usize;

/// The one-shot route's ciphertext cap. It follows the chunked block, so a
/// build that can prepare 90 MB never sends it before DMs light together
/// (M1): `MAX_E2EE_BLOB_SIZE` when the block is on, 20 MiB of AE2A when it
/// is off or invalid. The body limit stays at `MAX_E2EE_BLOB_SIZE`.
pub(crate) fn e2ee_one_shot_cap(enabled: bool) -> usize {
    if enabled {
        MAX_E2EE_BLOB_SIZE
    } else {
        E2EE_ONE_SHOT_CAP_OFF
    }
}

/// The one-shot size rule: not empty, and no more than the cap
fn check_one_shot_size(len: usize, enabled: bool) -> Result<()> {
    if len == 0 {
        return Err(create_error!(FileTooSmall));
    }

    let cap = e2ee_one_shot_cap(enabled);
    if len > cap {
        // `max` is the one-shot CIPHERTEXT cap (the AE2A body), not a
        // plaintext size
        return Err(create_error!(FileTooLarge { max: cap }));
    }

    Ok(())
}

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
    pub id: String,
}

/// Resolve the caller's device-bound E2EE device id: the device whose
/// identity is bound to THIS session (design §8 / int-H3 — web session
/// tokens have no bound device and are refused). This is the same binding
/// rule as `E2EEIdentity::require_device_bound_session`, but it returns the
/// device id because blob fetch tracking is per recipient device.
pub(crate) async fn require_bound_device_id(
    db: &Database,
    user: &User,
    session: &Session,
) -> Result<String> {
    for identity in db.fetch_e2ee_identities(&user.id).await? {
        if identity.last_session_id == session.id {
            return Ok(identity.device_id);
        }
    }

    Err(create_error!(NotAuthenticated))
}

/// Parse + validate a declared recipient set (see `validate_recipients`)
fn parse_recipients(raw: &str) -> Result<Vec<BlobRecipient>> {
    let recipients: Vec<BlobRecipient> = serde_json::from_str(raw).map_err(|_| {
        create_error!(FailedValidation {
            error: "recipients must be a JSON array of {user_id, device_id}".to_string()
        })
    })?;

    validate_recipients(&recipients)?;
    Ok(recipients)
}

/// Validate a declared recipient set: well-formed ids only, no duplicates,
/// between 1 and the fan-out cap. The one-shot and the chunked DM uploads
/// share it.
pub(crate) fn validate_recipients(recipients: &[BlobRecipient]) -> Result<()> {
    if recipients.is_empty() || recipients.len() > E2EE_MAX_BLOB_RECIPIENTS {
        return Err(create_error!(FailedValidation {
            error: format!("between 1 and {E2EE_MAX_BLOB_RECIPIENTS} recipients per blob")
        }));
    }

    let mut seen = HashSet::new();
    for recipient in recipients {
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

    Ok(())
}

/// Every distinct recipient user other than the caller must be DM-eligible
/// (mirrors the envelope relay: a blocked sender can neither deliver nor
/// probe); the caller's own devices are always permitted
pub(crate) async fn require_recipients_sendable<'a>(
    db: &Database,
    user: &User,
    recipient_user_ids: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    let others: HashSet<&str> = recipient_user_ids
        .into_iter()
        .filter(|id| *id != user.id.as_str())
        .collect();

    for recipient_id in others {
        let recipient = db.fetch_user(recipient_id).await?;

        let mut query = DatabasePermissionQuery::new(db, user).user(&recipient);
        calculate_user_permissions(&mut query)
            .await
            .throw_if_lacking_user_permission(UserPermission::SendMessage)?;
    }

    Ok(())
}

/// All blob routes sit behind the operator feature flag (parity with the
/// delta E2EE routes)
pub(crate) async fn require_e2ee_enabled() -> Result<()> {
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
    let enabled = crate::e2ee_upload::e2ee_attachments().await.is_enabled();
    store_one_shot(&db, user, &session, &recipients, enabled, move || {
        let mut buf = Vec::<u8>::new();
        file.contents
            .read_to_end(&mut buf)
            .map_err(|_| create_error!(InternalError))?;
        Ok(buf)
    })
    .await
    .map(Json)
}

/// The one-shot upload behind its multipart extractor. `read` yields the
/// ciphertext once every caller check has passed; `enabled` is the chunked
/// block's state, which picks the size cap.
async fn store_one_shot(
    db: &Database,
    user: User,
    session: &Session,
    recipients: &str,
    enabled: bool,
    read: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<BlobUploadResponse> {
    require_e2ee_enabled().await?;

    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }

    let uploader_device_id = require_bound_device_id(db, &user, session).await?;

    let recipients = parse_recipients(recipients)?;
    require_recipients_sendable(
        db,
        &user,
        recipients
            .iter()
            .map(|recipient| recipient.user_id.as_str()),
    )
    .await?;

    // Read the ciphertext; size caps are the ONLY content inspection
    let buf = read()?;
    check_one_shot_size(buf.len(), enabled)?;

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
                served: 0,
            })
            .collect(),
    })
    .await?;

    Ok(BlobUploadResponse { id })
}

/// Remove a blob's S3 object, then its record; returns whether both are gone.
///
/// The record is only removed after the S3 object is gone — otherwise the
/// object would be orphaned with nothing left to point the TTL sweep at it.
/// On S3 failure the record stays and the sweep retries both.
async fn remove_blob(db: &Database, blob: &E2EEBlob) -> Result<bool> {
    // The row's own path: a chunked blob does not live at the legacy key
    match delete_from_s3(&blob.bucket_id, &blob.object_path()).await {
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
///
/// A chunked blob is served raw, whole (200) or as one strict `bytes=`
/// range (206; anything else is a 416), and a GET never marks it: the
/// recipient releases it with DELETE once the whole ciphertext verified.
#[utoipa::path(
    get,
    path = "/e2ee/{blob_id}",
    responses(
        (status = 200, description = "Blob ciphertext", body = Vec<u8>),
        (status = 206, description = "A range of a chunked blob", body = Vec<u8>),
        (status = 416, description = "Range not satisfiable (chunked blobs)")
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
    headers: HeaderMap,
) -> Result<Response> {
    require_e2ee_enabled().await?;

    let device_id = require_bound_device_id(&db, &user, &session).await?;

    let blob = db.fetch_e2ee_blob(&blob_id).await?;

    // Authorization: declared recipients only. NotFound (not Forbidden) so
    // non-recipients cannot distinguish "exists" from "expired".
    if !blob.authorizes_fetch(&user.id, &device_id) {
        return Err(create_error!(NotFound));
    }

    // F13: a chunked GET never marks. A recipient pulls it over many ranged
    // requests and may resume; only its DELETE says it is done.
    if blob.chunked {
        let range = headers
            .get(header::RANGE)
            .map(|value| value.to_str().unwrap_or(""));
        return serve_chunked(&blob, range).await;
    }

    // No shared in-memory cache for blobs: each is fetched approximately
    // once per device and deleted afterwards; caching ciphertext would only
    // extend its lifetime in RAM
    let data = fetch_from_s3(
        &blob.bucket_id,
        &blob.object_path(),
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

/// Serve a chunked blob: raw at the row's path, whole or as one strict
/// range, streamed and never buffered. It marks nothing (F13).
async fn serve_chunked(blob: &E2EEBlob, range: Option<&str>) -> Result<Response> {
    let size = u64::try_from(blob.size)
        .ok()
        .filter(|size| *size > 0)
        .ok_or_else(|| create_error!(InternalError))?;

    let (status, start, end) = match parse_blob_range(range, size) {
        BlobRange::Full => (StatusCode::OK, 0, size - 1),
        BlobRange::Partial(start, end) => (StatusCode::PARTIAL_CONTENT, start, end),
        BlobRange::Unsatisfiable => {
            return report_internal_error!(blob_response()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{size}"))
                .body(Body::empty()));
        }
    };
    let length = end - start + 1;

    let mut builder = blob_response()
        .status(status)
        .header(header::CONTENT_LENGTH, length);
    if status == StatusCode::PARTIAL_CONTENT {
        builder = builder.header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{size}"));
    }

    // A row without its object is a miss like any other
    let path = blob.object_path();
    if !object_exists_in_s3(&blob.bucket_id, &path).await? {
        return Err(create_error!(NotFound));
    }
    let object = if status == StatusCode::PARTIAL_CONTENT {
        fetch_range_from_s3(&blob.bucket_id, &path, start, end).await?
    } else {
        fetch_stream_from_s3(&blob.bucket_id, &path).await?
    };

    let stream = futures::stream::unfold(object, |mut object| async move {
        object.next().await.map(|chunk| (chunk, object))
    });

    report_internal_error!(builder.body(Body::from_stream(stream)))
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
pub(crate) mod tests {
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
    pub(crate) const TEST_BUCKET: &str = "autumn-upload-tests";

    /// A bucket nobody creates: every delete in it fails
    const MISSING_BUCKET: &str = "autumn-e2ee-no-such-bucket";

    pub(crate) const ALICE: &str = "01AAAAAAAAAAAAAAAAAAAAAAAA";
    pub(crate) const BOB: &str = "01BBBBBBBBBBBBBBBBBBBBBBBB";
    pub(crate) const CAROL: &str = "01CCCCCCCCCCCCCCCCCCCCCCCC";
    pub(crate) const MALLORY: &str = "01MMMMMMMMMMMMMMMMMMMMMMMM";

    const CIPHERTEXT: &[u8] = b"opaque ciphertext";

    /// Run a test body on the driver `TEST_DB` names, in a throwaway database
    /// dropped afterwards even if the body panics. `DatabaseInfo::Test`
    /// refuses to connect at all when `TEST_DB` is unset.
    pub(crate) async fn with_db<F, Fut>(e2ee_enabled: bool, test: F)
    where
        F: FnOnce(Database) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        // The config is built once per process, so this holds under nextest
        // (one process per test); prove the overrides reached it. Sessions
        // take the default bucket, so it must be the scratch one.
        std::env::set_var("REVOLT__FEATURES__E2EE_ENABLED", e2ee_enabled.to_string());
        std::env::set_var("REVOLT__FILES__S3__DEFAULT_BUCKET", TEST_BUCKET);
        assert_eq!(config().await.features.e2ee_enabled, e2ee_enabled);
        assert_eq!(config().await.files.s3.default_bucket, TEST_BUCKET);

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
    pub(crate) fn device(n: u32) -> String {
        format!("{n:032x}")
    }

    pub(crate) fn user(id: &str) -> User {
        User {
            id: id.to_string(),
            username: id.to_string(),
            discriminator: "0001".to_string(),
            ..Default::default()
        }
    }

    pub(crate) fn session(user_id: &str, id: &str) -> Session {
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
    pub(crate) async fn sign_in(db: &Database, user_id: &str, device_id: &str) -> (User, Session) {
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
                    served: 0,
                })
                .collect(),
        }
    }

    /// Create the scratch bucket on the dev store if it is not there yet
    pub(crate) async fn ensure_bucket() {
        use revolt_files::{EncryptionKey, FileStorageRepository, S3Storage};
        let storage = S3Storage::from_config(EncryptionKey::from_config().await).await;
        // Already-exists is fine
        let _ = storage.create_bucket(TEST_BUCKET).await;
    }

    /// Deterministic bytes that no two seeds share
    pub(crate) fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    /// Put `bytes` at `path` in the scratch bucket RAW, the way a chunked
    /// upload's assembly leaves them: a one-part multipart upload, so no
    /// server key touches them
    pub(crate) async fn put_raw_object(path: &str, bytes: &[u8]) {
        ensure_bucket().await;
        let upload_id = revolt_files::create_multipart_in_s3(TEST_BUCKET, path)
            .await
            .unwrap();
        let etag =
            revolt_files::upload_part_to_s3(TEST_BUCKET, path, &upload_id, 1, bytes.to_vec())
                .await
                .unwrap();
        revolt_files::complete_multipart_in_s3(TEST_BUCKET, path, &upload_id, &[(1, etag)])
            .await
            .unwrap();
        assert!(object_exists_in_s3(TEST_BUCKET, path).await.unwrap());
    }

    /// A chunked blob of Alice's device 1, raw at `e2ee_chunked/{id}`
    async fn chunked_blob(db: &Database, bytes: &[u8], recipients: &[(&str, u32)]) -> E2EEBlob {
        let mut blob = blob(TEST_BUCKET, recipients);
        blob.size = bytes.len() as i64;
        blob.path = Some(format!("e2ee_chunked/{}", blob.id));
        blob.chunked = true;
        put_raw_object(&blob.object_path(), bytes).await;
        db.insert_e2ee_blob(&blob).await.unwrap();
        blob
    }

    /// A blob uploaded by Alice's device 1: the S3 object, then the record
    pub(crate) async fn stored_blob(db: &Database, recipients: &[(&str, u32)]) -> E2EEBlob {
        ensure_bucket().await;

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

    /// Whether the blob's object is in the store, at the row's own path
    pub(crate) async fn object_exists(blob: &E2EEBlob) -> bool {
        object_exists_in_s3(&blob.bucket_id, &blob.object_path())
            .await
            .unwrap()
    }

    pub(crate) async fn delete(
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

    /// The fetch route's response, with `range` as the `Range` header
    pub(crate) async fn fetch_response(
        db: &Database,
        (user, session): &(User, Session),
        blob_id: &str,
        range: Option<&str>,
    ) -> Result<Response> {
        let mut headers = HeaderMap::new();
        if let Some(range) = range {
            headers.insert(header::RANGE, range.parse().unwrap());
        }
        fetch_blob(
            State(db.clone()),
            user.clone(),
            session.clone(),
            Path(blob_id.to_string()),
            headers,
        )
        .await
    }

    pub(crate) async fn fetch(
        db: &Database,
        caller: &(User, Session),
        blob_id: &str,
    ) -> Result<Vec<u8>> {
        let response = fetch_response(db, caller, blob_id, None).await?;
        Ok(axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec())
    }

    /// The devices a blob's record says are done with it
    pub(crate) async fn fetched_by(db: &Database, blob: &E2EEBlob) -> Vec<(String, String)> {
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
    pub(crate) fn assert_not_found<T: std::fmt::Debug>(result: Result<T>) {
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

    // -----------------------------------------------------------------
    // Phase 4: the one-shot cap and chunked blobs
    // -----------------------------------------------------------------

    /// M1: the one-shot cap follows `[features.e2ee_attachments]`. Off, it
    /// is the AE2A length of 20 MiB; on, the full one-shot size
    #[tokio::test]
    async fn m1_one_shot_cap_follows_enabled() {
        assert_eq!(E2EE_ONE_SHOT_CAP_OFF, 20_971_852);
        assert_eq!(MAX_E2EE_BLOB_SIZE, 91_000_000);
        assert_eq!(e2ee_one_shot_cap(false), 20_971_852);
        assert_eq!(e2ee_one_shot_cap(true), 91_000_000);
        for enabled in [false, true] {
            let cap = e2ee_one_shot_cap(enabled);
            assert!(check_one_shot_size(1, enabled).is_ok());
            assert!(check_one_shot_size(cap, enabled).is_ok());
            assert!(matches!(
                check_one_shot_size(cap + 1, enabled).unwrap_err().error_type,
                ErrorType::FileTooLarge { max } if max == cap
            ));
            assert!(matches!(
                check_one_shot_size(0, enabled).unwrap_err().error_type,
                ErrorType::FileTooSmall
            ));
        }

        with_db(true, |db| async move {
            ensure_bucket().await;
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let recipients = format!(r#"[{{"user_id":"{ALICE}","device_id":"{}"}}]"#, device(2));
            let over_off = pseudo_random(E2EE_ONE_SHOT_CAP_OFF + 1, 11);
            let upload = |enabled: bool, bytes: Vec<u8>| {
                let (user, session) = alice.clone();
                let db = db.clone();
                let recipients = recipients.clone();
                async move {
                    store_one_shot(&db, user, &session, &recipients, enabled, move || Ok(bytes))
                        .await
                }
            };

            // Off: one byte over 20 MiB of AE2A is refused, nothing stored
            let error = upload(false, over_off.clone()).await.unwrap_err();
            assert!(
                matches!(
                    error.error_type,
                    ErrorType::FileTooLarge { max: 20_971_852 }
                ),
                "{error:?}"
            );

            // On: the same bytes are a one-shot blob at the legacy key
            let accepted = upload(true, over_off.clone()).await.unwrap();
            let blob = db.fetch_e2ee_blob(&accepted.id).await.unwrap();
            assert_eq!(blob.size, over_off.len() as i64);
            assert!(!blob.chunked && blob.path.is_none());
            assert!(object_exists(&blob).await);

            // On: one byte over the full one-shot size is refused
            let error = upload(true, vec![0u8; MAX_E2EE_BLOB_SIZE + 1])
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error.error_type,
                    ErrorType::FileTooLarge { max: 91_000_000 }
                ),
                "{error:?}"
            );

            assert_eq!(
                delete(&db, &alice, &accepted.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert_gone(&db, &blob).await;
        })
        .await;
    }

    /// F13: a chunked blob survives any number of GETs, whole or ranged, by
    /// its only recipient; the one-shot control is gone after one
    #[tokio::test]
    async fn chunked_get_never_marks() {
        with_db(true, |db| async move {
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let bob = sign_in(&db, BOB, &device(1)).await;
            let bytes = pseudo_random(4096, 5);
            let blob = chunked_blob(&db, &bytes, &[(BOB, 1)]).await;

            for _ in 0..2 {
                assert!(fetch(&db, &bob, &blob.id).await.unwrap() == bytes);
                let ranged = fetch_response(&db, &bob, &blob.id, Some("bytes=0-99"))
                    .await
                    .unwrap();
                assert_eq!(ranged.status(), StatusCode::PARTIAL_CONTENT);
                assert!(fetched_by(&db, &blob).await.is_empty());
                assert!(object_exists(&blob).await);
            }

            // Control: the same single recipient's one-shot GET releases it
            let one_shot = stored_blob(&db, &[(BOB, 1)]).await;
            assert_eq!(fetch(&db, &bob, &one_shot.id).await.unwrap(), CIPHERTEXT);
            assert_gone(&db, &one_shot).await;

            assert_eq!(
                delete(&db, &alice, &blob.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert_gone(&db, &blob).await;
        })
        .await;
    }

    /// One `bytes=` range or the whole blob; everything else is a 416 that
    /// names the size, never a silent full body
    #[tokio::test]
    async fn chunked_range_serve_is_strict() {
        with_db(true, |db| async move {
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let bob = sign_in(&db, BOB, &device(1)).await;
            let bytes = pseudo_random(1000, 9);
            let blob = chunked_blob(&db, &bytes, &[(BOB, 1)]).await;

            let header_of = |response: &Response, name: header::HeaderName| {
                response
                    .headers()
                    .get(name)
                    .map(|value| value.to_str().unwrap().to_string())
            };

            let whole = fetch_response(&db, &bob, &blob.id, None).await.unwrap();
            assert_eq!(whole.status(), StatusCode::OK);
            assert_eq!(
                header_of(&whole, header::CONTENT_LENGTH).as_deref(),
                Some("1000")
            );
            assert_eq!(header_of(&whole, header::CONTENT_RANGE), None);
            assert_eq!(
                header_of(&whole, header::ACCEPT_RANGES).as_deref(),
                Some("bytes")
            );
            assert_eq!(
                header_of(&whole, header::CACHE_CONTROL).as_deref(),
                Some("private, no-store")
            );
            assert_eq!(
                header_of(&whole, header::CONTENT_TYPE).as_deref(),
                Some("application/octet-stream")
            );
            let body = axum::body::to_bytes(whole.into_body(), usize::MAX)
                .await
                .unwrap();
            assert!(body[..] == bytes[..]);

            for (range, start, end) in [
                ("bytes=0-99", 0usize, 99usize),
                ("bytes=990-2000", 990, 999),
                ("bytes=-10", 990, 999),
                ("bytes=500-", 500, 999),
                ("bytes=7-7", 7, 7),
            ] {
                let response = fetch_response(&db, &bob, &blob.id, Some(range))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT, "{range}");
                assert_eq!(
                    header_of(&response, header::CONTENT_RANGE),
                    Some(format!("bytes {start}-{end}/1000")),
                    "{range}"
                );
                assert_eq!(
                    header_of(&response, header::CONTENT_LENGTH),
                    Some((end - start + 1).to_string()),
                    "{range}"
                );
                let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap();
                assert!(body[..] == bytes[start..=end], "{range}");
            }

            for range in [
                "bytes=1000-",
                "bytes=5-2",
                "bytes=0-1,5-6",
                "items=0-1",
                "bytes=abc",
                "bytes=-0",
                "",
            ] {
                let response = fetch_response(&db, &bob, &blob.id, Some(range))
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    "{range}"
                );
                assert_eq!(
                    header_of(&response, header::CONTENT_RANGE).as_deref(),
                    Some("bytes */1000"),
                    "{range}"
                );
                let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap();
                assert!(body.is_empty(), "{range}");
            }
            assert!(fetched_by(&db, &blob).await.is_empty());

            // A row whose object is missing is the one 404, not a 500
            let mut orphan = blob.clone();
            orphan.id = ulid::Ulid::new().to_string();
            orphan.path = Some(format!("e2ee_chunked/{}", orphan.id));
            db.insert_e2ee_blob(&orphan).await.unwrap();
            assert_not_found(fetch(&db, &bob, &orphan.id).await);
            db.delete_e2ee_blob(&orphan.id).await.unwrap();

            delete(&db, &alice, &blob.id).await.unwrap();
            assert_gone(&db, &blob).await;
        })
        .await;
    }

    /// The uploader's DELETE removes the object at the row's own path, not
    /// the legacy `e2ee_{id}` key it never had
    #[tokio::test]
    async fn chunked_uploader_delete_leaves_no_object() {
        with_db(true, |db| async move {
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let bob = sign_in(&db, BOB, &device(1)).await;
            let blob = chunked_blob(&db, &pseudo_random(2048, 13), &[(BOB, 1)]).await;
            assert_ne!(blob.object_path(), E2EEBlob::s3_path(&blob.id));

            assert_eq!(
                delete(&db, &alice, &blob.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert_gone(&db, &blob).await;
            assert!(
                !object_exists_in_s3(TEST_BUCKET, &format!("e2ee_chunked/{}", blob.id))
                    .await
                    .unwrap()
            );
            assert_not_found(fetch(&db, &bob, &blob.id).await);
        })
        .await;
    }

    /// A recipient's DELETE releases only its own device; the last one
    /// takes the object with it
    #[tokio::test]
    async fn chunked_recipient_delete_releases_device() {
        with_db(true, |db| async move {
            let first = sign_in(&db, BOB, &device(1)).await;
            let second = sign_in(&db, BOB, &device(2)).await;
            let bytes = pseudo_random(2048, 17);
            let blob = chunked_blob(&db, &bytes, &[(BOB, 1), (BOB, 2)]).await;

            assert!(fetch(&db, &first, &blob.id).await.unwrap() == bytes);
            assert_eq!(
                delete(&db, &first, &blob.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert_eq!(
                fetched_by(&db, &blob).await,
                vec![(BOB.to_string(), device(1))]
            );
            assert!(object_exists(&blob).await);

            // The other device still reads it, then releases the last claim
            assert!(fetch(&db, &second, &blob.id).await.unwrap() == bytes);
            assert_eq!(
                delete(&db, &second, &blob.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert_gone(&db, &blob).await;
        })
        .await;
    }
}
