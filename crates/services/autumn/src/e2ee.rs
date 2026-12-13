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
//! releases it with an ack (or DELETE) once the whole ciphertext is verified,
//! and is refused afterwards. Every chunked GET is metered before its first
//! byte (`e2ee_egress.rs`).

use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use axum_typed_multipart::{FieldData, TryFromMultipart, TypedMultipart};
use revolt_config::{config, report_internal_error};
use revolt_database::{
    iso8601_timestamp::Timestamp, Database, E2EEBlob, E2EEBlobRecipient, Session, User,
    E2EE_MAX_BLOB_RECIPIENTS,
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

use crate::e2ee_egress::{
    charge_dm_chunked, check_dm_chunked, count_fleet_one_shot, limits_for, meter_fleet,
};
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
/// recipient releases it with an ack once the whole ciphertext verified, and
/// gets a 404 from then on. The bytes of each response are counted against
/// the device's share of the blob and the day budgets; over one of them the
/// answer is a 429.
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
    method: Method,
    headers: HeaderMap,
) -> Result<Response> {
    // A value that is not text cannot be a range: the empty string is refused
    let range = headers
        .get(header::RANGE)
        .map(|value| value.to_str().unwrap_or(""));
    let head = method == Method::HEAD;
    let now = Timestamp::now_utc();

    fetch_blob_at(&db, &user, &session, &blob_id, head, range, now).await
}

/// Unix seconds of a request clock
fn unix_seconds(now: &Timestamp) -> i64 {
    now.duration_since(Timestamp::UNIX_EPOCH).whole_seconds()
}

/// The fetch route behind its extractors, at the clock `now`
async fn fetch_blob_at(
    db: &Database,
    user: &User,
    session: &Session,
    blob_id: &str,
    head: bool,
    range: Option<&str>,
    now: Timestamp,
) -> Result<Response> {
    require_e2ee_enabled().await?;

    let device_id = require_bound_device_id(db, user, session).await?;

    let blob = db.fetch_e2ee_blob(blob_id).await?;

    // Authorization: declared recipients only. NotFound (not Forbidden) so
    // non-recipients cannot distinguish "exists" from "expired".
    if !blob.authorizes_fetch(&user.id, &device_id) {
        return Err(create_error!(NotFound));
    }

    // F13: a chunked GET never marks. A recipient pulls it over many ranged
    // requests and may resume; only its ack (or DELETE) says it is done.
    if blob.chunked {
        // A device that released the blob is refused like one never listed,
        // before the range, the budgets and the store
        if !blob.authorizes_chunked_fetch(&user.id, &device_id) {
            return Err(create_error!(NotFound));
        }
        return serve_chunked(db, &blob, &user.id, &device_id, head, range, now).await;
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
    mark_fetched(db, &blob, &user.id, &device_id).await?;

    // OD-R5-13: counted toward the fleet total while the chunked block is
    // on, never refused, and a counter fault never fails the fetch
    count_fleet_one_shot(db, data.len() as u64, unix_seconds(&now)).await;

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
///
/// The bytes of the response are checked against every limit before the
/// store is asked, then charged before the first byte and never refunded:
/// to this device's share of the blob, the sender's day and the caller's
/// own day. The fleet total counts what is really streamed. A `HEAD` and a
/// 416 serve nothing, are neither checked nor charged and never reach the
/// store.
async fn serve_chunked(
    db: &Database,
    blob: &E2EEBlob,
    user_id: &str,
    device_id: &str,
    head: bool,
    range: Option<&str>,
    now: Timestamp,
) -> Result<Response> {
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

    if head {
        return report_internal_error!(builder.body(Body::empty()));
    }

    // Asked before the store: a caller over a limit costs no store call.
    // Reads only; any counter fault ends the fetch here.
    let limits = limits_for(&blob.uploader_user_id).await;
    check_dm_chunked(db, blob, user_id, device_id, length, now, &limits).await?;

    // The object comes before the charge. A row without its object is a miss
    // like any other, and a store that fails is a 500; neither is charged.
    let path = blob.object_path();
    if !object_exists_in_s3(&blob.bucket_id, &path).await? {
        return Err(create_error!(NotFound));
    }
    let object = if status == StatusCode::PARTIAL_CONTENT {
        fetch_range_from_s3(&blob.bucket_id, &path, start, end).await?
    } else {
        fetch_stream_from_s3(&blob.bucket_id, &path).await?
    };

    #[cfg(test)]
    tests::racing_request(db).await;

    // Charged by the length of this response. The atomic adds decide: a
    // fetch that passed the check above can still be refused here, and a
    // device that released the blob meanwhile is a miss.
    charge_dm_chunked(db, blob, user_id, device_id, length, now, &limits).await?;

    let stream = futures::stream::unfold(object, |mut object| async move {
        object.next().await.map(|chunk| (chunk, object))
    });
    // Past every refusal: the fleet total counts the bytes that leave
    let fleet_cap = limits.fleet_bytes_per_day;
    let stream = meter_fleet(stream, db.clone(), unix_seconds(&now), fleet_cap);

    report_internal_error!(builder.body(Body::from_stream(stream)))
}

/// Acknowledge a chunked E2EE attachment blob
///
/// A recipient device calls this once it holds the whole verified
/// ciphertext: the device is marked done and the blob goes once every
/// recipient device is. Repeating it is harmless while the blob exists. A
/// blob that is gone, a one-shot blob and a caller that is not a recipient
/// device all get the same 404; a client treats that 404 as success.
/// Requires a device-bound session.
#[utoipa::path(
    post,
    path = "/e2ee/{blob_id}/ack",
    responses(
        (status = 204, description = "Blob was released by this device")
    ),
    params(
        ("blob_id" = String, Path, description = "Blob identifier")
    ),
    security(("session_token" = []))
)]
pub async fn ack_blob(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path(blob_id): Path<String>,
) -> Result<StatusCode> {
    // Not behind `[features.e2ee_attachments]`: a blob outlives a flag flip
    require_e2ee_enabled().await?;

    let device = require_bound_device_id(&db, &user, &session).await?;

    let blob = db.fetch_e2ee_blob(&blob_id).await?;

    // Chunked blobs only; a one-shot blob is released by its GET. NotFound
    // (not Forbidden), as in `fetch_blob`. The uploader withdraws with DELETE.
    if !blob.chunked || !blob.authorizes_fetch(&user.id, &device) {
        return Err(create_error!(NotFound));
    }

    // An already-acked device is marked again; the last ack removes the
    // object, then the row
    mark_fetched(&db, &blob, &user.id, &device).await?;

    Ok(StatusCode::NO_CONTENT)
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
    use crate::e2ee_upload::tests::{override_block, switched_on};
    use crate::{ratelimits::AutumnRatelimits, AppState};
    use axum::middleware::from_fn_with_state;
    use futures::{future::BoxFuture, StreamExt};
    use revolt_config::E2eeAttachmentFeatures;
    use revolt_database::mongodb::bson;
    use revolt_database::{
        iso8601_timestamp::{Duration, Timestamp},
        DatabaseInfo, E2EEIdentity, E2eeDayCounter, E2eeDayScope,
    };
    use std::cell::RefCell;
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
            Method::GET,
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

    // -----------------------------------------------------------------
    // Phase 4 slice 3: ack, the released device and chunked metering.
    // Time is a parameter: the fetches below run at `NOW_SECS`.
    // -----------------------------------------------------------------

    /// 2026-12-01 12:00:00 UTC
    const NOW_SECS: i64 = 1_796_126_400;
    const DAY: i32 = 20_261_201;
    /// From `NOW_SECS` to the next UTC midnight
    const TO_MIDNIGHT: u64 = 43_200;

    /// The size of the chunked blobs below
    const SIZE: usize = 1_000;

    fn at(secs: i64) -> Timestamp {
        Timestamp::UNIX_EPOCH
            .checked_add(Duration::seconds(secs))
            .unwrap()
    }

    type Race = Box<dyn FnOnce(Database) -> BoxFuture<'static, ()> + Send>;

    thread_local! {
        /// What the next chunked GET on this thread finds done between its
        /// check and its charge: the request that raced it
        static RACE: RefCell<Option<Race>> = RefCell::new(None);
    }

    /// Called by `serve_chunked` between the check and the charge
    /// (`#[cfg(test)]` only). Fires once per staged race.
    pub(super) async fn racing_request(db: &Database) {
        let race = RACE.with(|slot| slot.borrow_mut().take());
        if let Some(race) = race {
            race(db.clone()).await;
        }
    }

    fn stage_race<F, Fut>(race: F)
    where
        F: FnOnce(Database) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let race: Race =
            Box::new(move |db: Database| -> BoxFuture<'static, ()> { Box::pin(race(db)) });
        RACE.with(|slot| *slot.borrow_mut() = Some(race));
    }

    /// Whether a staged race is still waiting: the GET never got as far as
    /// its charge
    fn race_pending() -> bool {
        RACE.with(|slot| slot.borrow().is_some())
    }

    /// The block switched on, with the recipient day budget and the fleet
    /// cap given (a sender budget cannot go under one file, so the tests
    /// fill the sender's counter instead)
    fn block_with(recipient: u64, fleet: u64) -> E2eeAttachmentFeatures {
        let mut block = switched_on();
        block.recipient_egress_bytes_per_day = recipient;
        block.e2ee_egress_bytes_per_day = fleet;
        assert!(block.is_enabled(), "{}", block.startup_report());
        block
    }

    /// Switched on, but one rule fails: the block reads off
    fn invalid_block() -> E2eeAttachmentFeatures {
        let mut block = switched_on();
        block.default_budget_bytes = 1;
        assert!(!block.is_enabled() && block.has_faults());
        block
    }

    /// A chunked blob of `uploader`'s device 1, raw at `e2ee_chunked/{id}`
    async fn chunked_blob_of(
        db: &Database,
        uploader: &str,
        bytes: &[u8],
        recipients: &[(&str, u32)],
        expires_at: Option<Timestamp>,
    ) -> E2EEBlob {
        let mut blob = blob(TEST_BUCKET, recipients);
        blob.uploader_user_id = uploader.to_string();
        blob.size = bytes.len() as i64;
        blob.path = Some(format!("e2ee_chunked/{}", blob.id));
        blob.chunked = true;
        blob.expires_at = expires_at;
        put_raw_object(&blob.object_path(), bytes).await;
        db.insert_e2ee_blob(&blob).await.unwrap();
        blob
    }

    /// Remove what a test left in the store
    async fn discard(blob: &E2EEBlob) {
        let _ = delete_from_s3(&blob.bucket_id, &blob.object_path()).await;
    }

    async fn ack(
        db: &Database,
        (user, session): &(User, Session),
        blob_id: &str,
    ) -> Result<StatusCode> {
        ack_blob(
            State(db.clone()),
            user.clone(),
            session.clone(),
            Path(blob_id.to_string()),
        )
        .await
    }

    /// The fetch route at `now_secs`
    async fn fetch_at(
        db: &Database,
        (user, session): &(User, Session),
        blob_id: &str,
        head: bool,
        range: Option<&str>,
        now_secs: i64,
    ) -> Result<Response> {
        fetch_blob_at(db, user, session, blob_id, head, range, at(now_secs)).await
    }

    /// A GET at `now_secs`, its body read to the end: (status, body)
    async fn get_at(
        db: &Database,
        caller: &(User, Session),
        blob_id: &str,
        range: Option<&str>,
        now_secs: i64,
    ) -> Result<(StatusCode, Vec<u8>)> {
        let response = fetch_at(db, caller, blob_id, false, range, now_secs).await?;
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        Ok((status, body.to_vec()))
    }

    /// A HEAD at `now_secs`: (status, Content-Length, Content-Range). Its
    /// body must be empty.
    async fn head_at(
        db: &Database,
        caller: &(User, Session),
        blob_id: &str,
        range: Option<&str>,
        now_secs: i64,
    ) -> Result<(StatusCode, Option<String>, Option<String>)> {
        let response = fetch_at(db, caller, blob_id, true, range, now_secs).await?;
        let answer = {
            let header_of = |name: header::HeaderName| {
                response
                    .headers()
                    .get(name)
                    .map(|value| value.to_str().unwrap().to_string())
            };
            (
                response.status(),
                header_of(header::CONTENT_LENGTH),
                header_of(header::CONTENT_RANGE),
            )
        };
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(body.is_empty(), "a HEAD carries no body");
        Ok(answer)
    }

    #[track_caller]
    fn retry_after_of<T: std::fmt::Debug>(result: Result<T>) -> u64 {
        match result {
            Err(error) => match error.error_type {
                ErrorType::InSlowmode { retry_after } => retry_after,
                other => panic!("expected InSlowmode, got {other:?}"),
            },
            Ok(value) => panic!("expected InSlowmode, got {value:?}"),
        }
    }

    #[track_caller]
    fn assert_internal_error<T: std::fmt::Debug>(result: Result<T>) {
        match result {
            Err(error) if matches!(error.error_type, ErrorType::InternalError) => {}
            other => panic!("expected InternalError, got {other:?}"),
        }
    }

    /// Bytes charged to one device of a blob so far
    async fn served(db: &Database, blob: &E2EEBlob, user_id: &str, n: u32) -> i64 {
        db.fetch_e2ee_blob(&blob.id)
            .await
            .unwrap()
            .served_by(user_id, &device(n))
            .expect("a listed device")
    }

    async fn sender_bytes(db: &Database, user_id: &str, day: i32) -> i64 {
        db.fetch_e2ee_day_bytes(E2eeDayScope::Sender, Some(user_id), day)
            .await
            .unwrap()
    }

    async fn recipient_bytes(db: &Database, user_id: &str, day: i32) -> i64 {
        db.fetch_e2ee_day_bytes(E2eeDayScope::Recipient, Some(user_id), day)
            .await
            .unwrap()
    }

    async fn fleet_bytes(db: &Database, day: i32) -> i64 {
        db.fetch_e2ee_day_bytes(E2eeDayScope::Fleet, None, day)
            .await
            .unwrap()
    }

    /// Put a user's day counter of `scope` at exactly `total`
    async fn fill_day(db: &Database, scope: E2eeDayScope, user_id: &str, day: i32, total: i64) {
        let held = db
            .fetch_e2ee_day_bytes(scope, Some(user_id), day)
            .await
            .unwrap();
        assert!(held <= total, "setup: the counter is already past {total}");
        if total > held {
            db.add_e2ee_day_bytes(scope, Some(user_id), day, total - held, None)
                .await
                .unwrap();
        }
    }

    /// No fleet counter of `day` was ever written: a claim at threshold 0
    /// finds nothing to claim
    async fn assert_no_fleet_counter(db: &Database, day: i32) {
        assert_eq!(fleet_bytes(db, day).await, 0);
        assert!(
            !db.claim_e2ee_fleet_alert(day, false, 0).await.unwrap(),
            "a fleet counter was written"
        );
    }

    /// Wait, without sleeping, until the fleet counter of `day` holds
    /// `expected`: the add of a dropped stream runs in a task of its own
    async fn fleet_settles_at(db: &Database, day: i32, expected: i64) {
        let settled = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while fleet_bytes(db, day).await != expected {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(
            settled.is_ok(),
            "fleet counter is {}, expected {expected}",
            fleet_bytes(db, day).await
        );
    }

    #[test]
    fn slice_3_test_clock_is_one_utc_day() {
        assert_eq!(revolt_database::release_day(&at(NOW_SECS)), DAY);
        assert_eq!(
            revolt_database::release_day(&at(NOW_SECS + TO_MIDNIGHT as i64)),
            DAY + 1
        );
        assert_eq!(unix_seconds(&at(NOW_SECS)), NOW_SECS);
    }

    /// Gate 1: an ack marks the calling device and nothing else. The other
    /// devices still read the blob, and the uploader, who is no recipient,
    /// has no ack to give.
    #[tokio::test]
    async fn ack_marks_only_the_calling_device() {
        with_db(true, |db| async move {
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let bob_1 = sign_in(&db, BOB, &device(1)).await;
            let bob_2 = sign_in(&db, BOB, &device(2)).await;
            let carol = sign_in(&db, CAROL, &device(1)).await;
            let bytes = pseudo_random(2048, 21);
            let blob = chunked_blob(&db, &bytes, &[(BOB, 1), (BOB, 2), (CAROL, 1)]).await;
            let only_bob_1 = vec![(BOB.to_string(), device(1))];

            assert_eq!(
                ack(&db, &bob_1, &blob.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert_eq!(fetched_by(&db, &blob).await, only_bob_1);
            assert!(object_exists(&blob).await, "others still need it");

            // The same user's other device and another user still read it,
            // and their reads mark nothing
            assert!(fetch(&db, &bob_2, &blob.id).await.unwrap() == bytes);
            assert!(fetch(&db, &carol, &blob.id).await.unwrap() == bytes);
            assert_eq!(fetched_by(&db, &blob).await, only_bob_1);

            // An ack charges nothing
            assert_eq!(served(&db, &blob, BOB, 1).await, 0);

            // The uploader is not a recipient device: withdrawing is DELETE
            assert_not_found(ack(&db, &alice, &blob.id).await);
            assert_eq!(fetched_by(&db, &blob).await, only_bob_1);
            assert!(object_exists(&blob).await);

            assert_eq!(
                delete(&db, &alice, &blob.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert_gone(&db, &blob).await;
        })
        .await;
    }

    /// Gate 1 (F9): an ack can be repeated while the row exists, and once
    /// the blob is gone it is the 404 a missing blob gets
    #[tokio::test]
    async fn ack_is_idempotent_then_404_once_gone() {
        with_db(true, |db| async move {
            let bob = sign_in(&db, BOB, &device(1)).await;
            let carol = sign_in(&db, CAROL, &device(1)).await;
            let blob = chunked_blob(&db, &pseudo_random(2048, 22), &[(BOB, 1), (CAROL, 1)]).await;

            for _ in 0..3 {
                assert_eq!(
                    ack(&db, &bob, &blob.id).await.unwrap(),
                    StatusCode::NO_CONTENT
                );
                assert_eq!(
                    fetched_by(&db, &blob).await,
                    vec![(BOB.to_string(), device(1))]
                );
                assert!(object_exists(&blob).await, "Carol still needs it");
            }

            // Carol's is the last one
            assert_eq!(
                ack(&db, &carol, &blob.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert_gone(&db, &blob).await;

            let missing = ulid::Ulid::new().to_string();
            for caller in [&bob, &carol] {
                assert_not_found(ack(&db, caller, &blob.id).await);
                assert_not_found(ack(&db, caller, &missing).await);
            }
        })
        .await;
    }

    /// Gate 1: an outsider, a recipient's unlisted device, a missing blob
    /// and every one-shot blob get the same 404 and nothing changes. A
    /// session bound to no device is refused before the lookup.
    #[tokio::test]
    async fn ack_outsider_and_one_shot_blob_get_404() {
        with_db(true, |db| async move {
            // Mallory's device id is one Bob has listed
            let mallory = sign_in(&db, MALLORY, &device(1)).await;
            let bob = sign_in(&db, BOB, &device(1)).await;
            let bob_unlisted = sign_in(&db, BOB, &device(2)).await;
            let chunked = chunked_blob(&db, &pseudo_random(2048, 23), &[(BOB, 1)]).await;
            let one_shot = stored_blob(&db, &[(BOB, 1)]).await;
            let missing = ulid::Ulid::new().to_string();

            for caller in [&mallory, &bob_unlisted] {
                for id in [&chunked.id, &one_shot.id, &missing] {
                    assert_not_found(ack(&db, caller, id).await);
                }
            }

            // A listed device of a one-shot blob: its GET releases it, an
            // ack never does
            assert_not_found(ack(&db, &bob, &one_shot.id).await);

            let (alice, alice_session) = sign_in(&db, ALICE, &device(1)).await;
            let web = (alice, session(ALICE, "web"));
            let borrowed = (mallory.0.clone(), alice_session);
            for caller in [&web, &borrowed] {
                for id in [&chunked.id, &one_shot.id, &missing] {
                    let error = ack(&db, caller, id).await.unwrap_err();
                    assert!(
                        matches!(error.error_type, ErrorType::NotAuthenticated),
                        "{error:?}"
                    );
                }
            }

            for blob in [&chunked, &one_shot] {
                assert!(fetched_by(&db, blob).await.is_empty());
                assert!(object_exists(blob).await);
            }

            // Control: the listed device releases each blob its own way
            assert_eq!(fetch(&db, &bob, &one_shot.id).await.unwrap(), CIPHERTEXT);
            assert_gone(&db, &one_shot).await;
            assert_eq!(
                ack(&db, &bob, &chunked.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert_gone(&db, &chunked).await;
        })
        .await;
    }

    /// D7: the ack is not behind `[features.e2ee_attachments]`. A chunked
    /// blob outlives a flag flip, so with the block off or invalid its
    /// recipients can still release it.
    #[tokio::test]
    async fn ack_answers_with_block_off() {
        with_db(true, |db| async move {
            let bob = sign_in(&db, BOB, &device(1)).await;
            let carol = sign_in(&db, CAROL, &device(1)).await;

            for (seed, off) in [E2eeAttachmentFeatures::default(), invalid_block()]
                .into_iter()
                .enumerate()
            {
                let _block = override_block(off);
                assert!(!crate::e2ee_upload::e2ee_attachments().await.is_enabled());

                let bytes = pseudo_random(2048, 24 + seed as u64);
                let blob = chunked_blob(&db, &bytes, &[(BOB, 1), (CAROL, 1)]).await;
                let one_shot = stored_blob(&db, &[(BOB, 1)]).await;

                assert_eq!(
                    ack(&db, &bob, &blob.id).await.unwrap(),
                    StatusCode::NO_CONTENT
                );
                assert_eq!(
                    fetched_by(&db, &blob).await,
                    vec![(BOB.to_string(), device(1))]
                );
                assert!(object_exists(&blob).await);

                // Every blob that is not chunked is a 404
                assert_not_found(ack(&db, &bob, &one_shot.id).await);
                assert!(fetched_by(&db, &one_shot).await.is_empty());

                assert_eq!(
                    ack(&db, &carol, &blob.id).await.unwrap(),
                    StatusCode::NO_CONTENT
                );
                assert_gone(&db, &blob).await;

                assert_eq!(fetch(&db, &bob, &one_shot.id).await.unwrap(), CIPHERTEXT);
                assert_gone(&db, &one_shot).await;
            }
        })
        .await;
    }

    /// The ack is behind the operator's E2EE flag like every blob route,
    /// and a real blob answers like a missing one
    #[tokio::test]
    async fn ack_is_behind_the_e2ee_flag() {
        with_db(false, |db| async move {
            let bob = sign_in(&db, BOB, &device(1)).await;
            let mut blob = blob(MISSING_BUCKET, &[(BOB, 1)]);
            blob.path = Some(format!("e2ee_chunked/{}", blob.id));
            blob.chunked = true;
            db.insert_e2ee_blob(&blob).await.unwrap();

            for id in [blob.id.clone(), ulid::Ulid::new().to_string()] {
                let error = ack(&db, &bob, &id).await.unwrap_err();
                assert!(
                    matches!(
                        &error.error_type,
                        ErrorType::FeatureDisabled { feature } if feature == "e2ee"
                    ),
                    "{error:?}"
                );
            }
            assert!(fetched_by(&db, &blob).await.is_empty());
        })
        .await;
    }

    /// When the store refuses the delete behind the last ack, the ack is
    /// still a 204 and the row stays, fully fetched, for the TTL sweep. The
    /// device has released it all the same, and a repeated ack tries the
    /// delete again.
    #[tokio::test]
    async fn ack_with_failed_object_delete_answers_204_and_keeps_row() {
        with_db(true, |db| async move {
            let bob = sign_in(&db, BOB, &device(1)).await;
            let expires_at = Some(at(NOW_SECS + 3_600));
            let mut blob = blob(MISSING_BUCKET, &[(BOB, 1)]);
            blob.path = Some(format!("e2ee_chunked/{}", blob.id));
            blob.chunked = true;
            blob.expires_at = expires_at;
            db.insert_e2ee_blob(&blob).await.unwrap();
            assert!(
                delete_from_s3(MISSING_BUCKET, &blob.object_path())
                    .await
                    .is_err(),
                "setup: the store refuses this delete"
            );

            // The second ack retries the delete, which fails again
            for _ in 0..2 {
                assert_eq!(
                    ack(&db, &bob, &blob.id).await.unwrap(),
                    StatusCode::NO_CONTENT
                );

                // The row is what the sweep finds the object by
                let row = db.fetch_e2ee_blob(&blob.id).await.unwrap();
                assert!(row.chunked && row.fully_fetched());
                assert_eq!(row.recipients.len(), 1);
                assert_eq!(row.object_path(), blob.object_path());
                assert_eq!(row.expires_at, expires_at);
                assert_eq!(
                    fetched_by(&db, &blob).await,
                    vec![(BOB.to_string(), device(1))]
                );

                // Released: refused before the range and the store
                assert_not_found(fetch(&db, &bob, &blob.id).await);
                assert_not_found(get_at(&db, &bob, &blob.id, Some("bytes=0-9"), NOW_SECS).await);
                assert_not_found(head_at(&db, &bob, &blob.id, None, NOW_SECS).await);
                assert_eq!(served(&db, &blob, BOB, 1).await, 0);
            }
        })
        .await;
    }

    /// Gate 2: one recipient has fetched and acked, the other is part of
    /// the way through. The object and the row stay until the second one
    /// acks, and the second one can resume.
    #[tokio::test]
    async fn two_recipient_partial_fetch_object_survives() {
        with_db(true, |db| async move {
            let bob = sign_in(&db, BOB, &device(1)).await;
            let carol = sign_in(&db, CAROL, &device(1)).await;
            let bytes = pseudo_random(4096, 26);
            let blob = chunked_blob(&db, &bytes, &[(BOB, 1), (CAROL, 1)]).await;
            let only_carol = vec![(CAROL.to_string(), device(1))];

            // Bob starts
            let (status, body) = get_at(&db, &bob, &blob.id, Some("bytes=0-99"), NOW_SECS)
                .await
                .unwrap();
            assert_eq!(status, StatusCode::PARTIAL_CONTENT);
            assert!(body[..] == bytes[..100]);

            // Carol fetches all of it and acks
            let (status, body) = get_at(&db, &carol, &blob.id, None, NOW_SECS).await.unwrap();
            assert_eq!(status, StatusCode::OK);
            assert!(body == bytes);
            assert!(fetched_by(&db, &blob).await.is_empty(), "a GET never marks");
            assert_eq!(
                ack(&db, &carol, &blob.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );

            // Bob has not acked: nothing is removed
            assert_eq!(fetched_by(&db, &blob).await, only_carol);
            assert!(object_exists(&blob).await, "Bob still needs it");

            // Bob resumes where he stopped, and that marks nothing either
            let (status, body) = get_at(&db, &bob, &blob.id, Some("bytes=100-"), NOW_SECS)
                .await
                .unwrap();
            assert_eq!(status, StatusCode::PARTIAL_CONTENT);
            assert!(body[..] == bytes[100..]);
            assert_eq!(fetched_by(&db, &blob).await, only_carol);
            assert!(object_exists(&blob).await);

            // A repeated ack from Carol removes nothing
            assert_eq!(
                ack(&db, &carol, &blob.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert!(object_exists(&blob).await);
            assert!(db.fetch_e2ee_blob(&blob.id).await.is_ok());

            assert_eq!(
                ack(&db, &bob, &blob.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert_gone(&db, &blob).await;
        })
        .await;
    }

    /// Gate 2: the last ack removes the object at the row's own path, then
    /// the row, whether the earlier devices acked or used DELETE
    #[tokio::test]
    async fn last_ack_removes_object_and_row() {
        with_db(true, |db| async move {
            let bob_1 = sign_in(&db, BOB, &device(1)).await;
            let bob_2 = sign_in(&db, BOB, &device(2)).await;
            let carol = sign_in(&db, CAROL, &device(1)).await;
            let listed = [(BOB, 1), (BOB, 2), (CAROL, 1)];
            let bytes = pseudo_random(2048, 27);

            let blob = chunked_blob(&db, &bytes, &listed).await;
            for caller in [&bob_1, &bob_2, &carol] {
                assert!(fetch(&db, caller, &blob.id).await.unwrap() == bytes);
            }
            for caller in [&bob_1, &bob_2] {
                assert_eq!(
                    ack(&db, caller, &blob.id).await.unwrap(),
                    StatusCode::NO_CONTENT
                );
                assert!(object_exists(&blob).await, "Carol still needs it");
                assert!(db.fetch_e2ee_blob(&blob.id).await.is_ok());
            }

            assert_eq!(
                ack(&db, &carol, &blob.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert_gone(&db, &blob).await;
            assert!(
                !object_exists_in_s3(TEST_BUCKET, &format!("e2ee_chunked/{}", blob.id))
                    .await
                    .unwrap()
            );
            for caller in [&bob_1, &bob_2, &carol] {
                assert_not_found(ack(&db, caller, &blob.id).await);
                assert_not_found(fetch(&db, caller, &blob.id).await);
            }

            // A DELETE release counts like an ack toward the last one
            let blob = chunked_blob(&db, &bytes, &listed).await;
            delete(&db, &bob_1, &blob.id).await.unwrap();
            ack(&db, &bob_2, &blob.id).await.unwrap();
            assert!(object_exists(&blob).await);
            ack(&db, &carol, &blob.id).await.unwrap();
            assert_gone(&db, &blob).await;
        })
        .await;
    }

    /// Gate 9: a device that released a chunked blob gets the 404 of a
    /// missing blob on every form of the fetch, before the range, the
    /// budgets and the store, while the same user's other devices are
    /// still served. A release that lands between a fetch's check and its
    /// charge is the same 404.
    #[tokio::test]
    async fn released_device_gets_404_on_chunked_get() {
        with_db(true, |db| async move {
            let _block = override_block(switched_on());
            let bob_1 = sign_in(&db, BOB, &device(1)).await;
            let bob_2 = sign_in(&db, BOB, &device(2)).await;
            let bob_3 = sign_in(&db, BOB, &device(3)).await;
            let bytes = pseudo_random(SIZE, 28);
            let size = SIZE as i64;

            // Two recipient devices: one releases, the other does not
            let blob = chunked_blob(&db, &bytes, &[(BOB, 1), (BOB, 2)]).await;
            for caller in [&bob_1, &bob_2] {
                let (status, body) = get_at(&db, caller, &blob.id, None, NOW_SECS).await.unwrap();
                assert_eq!(status, StatusCode::OK);
                assert!(body == bytes);
            }
            assert_eq!(
                ack(&db, &bob_1, &blob.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );

            let probe = |range: Option<&'static str>| {
                let (db, caller, id) = (db.clone(), bob_1.clone(), blob.id.clone());
                async move { get_at(&db, &caller, &id, range, NOW_SECS).await }
            };
            assert_not_found(probe(None).await);
            assert_not_found(probe(Some("bytes=0-9")).await);
            // Not even the size: an unsatisfiable range is no 416
            assert_not_found(probe(Some("bytes=abc")).await);
            assert_not_found(probe(Some("bytes=5000-")).await);
            assert_not_found(head_at(&db, &bob_1, &blob.id, None, NOW_SECS).await);
            assert_not_found(head_at(&db, &bob_1, &blob.id, Some("bytes=0-9"), NOW_SECS).await);
            assert_not_found(fetch(&db, &bob_1, &blob.id).await);

            // Nothing was charged for any of it
            assert_eq!(served(&db, &blob, BOB, 1).await, size);
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, 2 * size);
            assert_eq!(recipient_bytes(&db, BOB, DAY).await, 0);

            // The device that has not released is still served
            let (status, body) = get_at(&db, &bob_2, &blob.id, Some("bytes=0-9"), NOW_SECS)
                .await
                .unwrap();
            assert_eq!(status, StatusCode::PARTIAL_CONTENT);
            assert!(body[..] == bytes[..10]);
            let (status, _, _) = head_at(&db, &bob_2, &blob.id, None, NOW_SECS).await.unwrap();
            assert_eq!(status, StatusCode::OK);

            // The 404 comes before any budget answer: with the sender's day
            // spent the unreleased device gets a 429, the released one
            // still the 404
            let limits = limits_for(ALICE).await;
            let spent = limits.sender_bytes_per_day;
            fill_day(&db, E2eeDayScope::Sender, ALICE, DAY + 1, spent).await;
            let tomorrow = NOW_SECS + 86_400;
            let fresh = chunked_blob(&db, &bytes, &[(BOB, 1), (BOB, 2)]).await;
            db.mark_e2ee_blob_fetched(&fresh.id, BOB, &device(1))
                .await
                .unwrap();
            let refused = get_at(&db, &bob_2, &fresh.id, None, tomorrow).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
            assert_not_found(get_at(&db, &bob_1, &fresh.id, None, tomorrow).await);

            // A release between the check and the charge: the charge
            // refuses, nothing is served, the third device is unaffected
            let raced = chunked_blob(&db, &bytes, &[(BOB, 2), (BOB, 3)]).await;
            stage_race({
                let id = raced.id.clone();
                move |db| async move {
                    db.mark_e2ee_blob_fetched(&id, BOB, &device(2))
                        .await
                        .unwrap();
                }
            });
            assert_not_found(get_at(&db, &bob_2, &raced.id, None, NOW_SECS).await);
            assert!(!race_pending(), "the fetch never reached its charge");
            assert_eq!(served(&db, &raced, BOB, 2).await, 0);
            let (status, body) = get_at(&db, &bob_3, &raced.id, None, NOW_SECS).await.unwrap();
            assert_eq!(status, StatusCode::OK);
            assert!(body == bytes);

            for left in [&blob, &fresh, &raced] {
                discard(left).await;
            }
        })
        .await;
    }

    /// Gate 5 (F15): a device is served a blob four times over and no
    /// more. Past that the answer is a 429 that waits for the blob's
    /// expiry (a day when it has none), the count stays where it was, and
    /// the user's other device has a count of its own.
    #[tokio::test]
    async fn chunked_get_429_at_4x_served() {
        with_db(true, |db| async move {
            let _block = override_block(switched_on());
            let bob_1 = sign_in(&db, BOB, &device(1)).await;
            let bob_2 = sign_in(&db, BOB, &device(2)).await;
            let bytes = pseudo_random(SIZE, 29);
            let size = SIZE as i64;
            assert_eq!(revolt_database::E2EE_SERVED_FACTOR, 4);

            let expires_at = at(NOW_SECS + 3_600);
            let blob = chunked_blob_of(
                &db,
                ALICE,
                &bytes,
                &[(BOB, 1), (BOB, 2)],
                Some(expires_at),
            )
            .await;
            assert_eq!(blob.served_cap(), 4 * size);

            for pass in 1..=4 {
                let (status, body) = get_at(&db, &bob_1, &blob.id, None, NOW_SECS).await.unwrap();
                assert_eq!(status, StatusCode::OK, "pass {pass}");
                assert!(body == bytes, "pass {pass}");
                assert_eq!(served(&db, &blob, BOB, 1).await, pass * size);
            }

            // The fifth pass, and a single byte of one
            let refused = get_at(&db, &bob_1, &blob.id, None, NOW_SECS).await;
            assert_eq!(retry_after_of(refused), 3_600);
            let refused = get_at(&db, &bob_1, &blob.id, Some("bytes=7-7"), NOW_SECS).await;
            assert_eq!(retry_after_of(refused), 3_600);
            // The wait shrinks with the clock and is never 0
            for (later, wait) in [(3_599, 1), (3_600, 1), (7_200, 1), (1_800, 1_800)] {
                let refused = get_at(&db, &bob_1, &blob.id, None, NOW_SECS + later).await;
                assert_eq!(retry_after_of(refused), wait, "{later} s later");
            }
            assert_eq!(served(&db, &blob, BOB, 1).await, 4 * size);

            // The other device counts for itself, to the byte
            for _ in 0..3 {
                get_at(&db, &bob_2, &blob.id, None, NOW_SECS).await.unwrap();
            }
            let (status, _) = get_at(&db, &bob_2, &blob.id, Some("bytes=0-998"), NOW_SECS)
                .await
                .unwrap();
            assert_eq!(status, StatusCode::PARTIAL_CONTENT);
            assert_eq!(served(&db, &blob, BOB, 2).await, 4 * size - 1);
            let refused = get_at(&db, &bob_2, &blob.id, Some("bytes=0-1"), NOW_SECS).await;
            assert_eq!(retry_after_of(refused), 3_600);
            assert_eq!(served(&db, &blob, BOB, 2).await, 4 * size - 1);
            get_at(&db, &bob_2, &blob.id, Some("bytes=7-7"), NOW_SECS)
                .await
                .unwrap();
            assert_eq!(served(&db, &blob, BOB, 2).await, 4 * size);

            // Each device's first pass was the sender's, the rest its own
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, 2 * size);
            assert_eq!(recipient_bytes(&db, BOB, DAY).await, 6 * size);

            // No `expires_at`: the wait is a day. Here the check passes and
            // the charge refuses: another request of the same device took
            // the last pass in between.
            let plain = chunked_blob(&db, &bytes, &[(BOB, 1)]).await;
            for _ in 0..3 {
                get_at(&db, &bob_1, &plain.id, None, NOW_SECS).await.unwrap();
            }
            stage_race({
                let id = plain.id.clone();
                move |db| async move {
                    db.charge_e2ee_blob_served(&id, BOB, &device(1), 1_000, 4_000)
                        .await
                        .unwrap();
                }
            });
            let refused = get_at(&db, &bob_1, &plain.id, None, NOW_SECS).await;
            assert_eq!(retry_after_of(refused), 86_400);
            assert!(!race_pending(), "the fetch never reached its charge");
            assert_eq!(served(&db, &plain, BOB, 1).await, 4 * size);
            let refused = get_at(&db, &bob_1, &plain.id, Some("bytes=0-0"), NOW_SECS).await;
            assert_eq!(retry_after_of(refused), 86_400);

            for left in [&blob, &plain] {
                discard(left).await;
            }
        })
        .await;
    }

    /// A HEAD and a 416 answer headers only: no store call, no check and no
    /// charge, on a row with no object and with the sender's day spent
    #[tokio::test]
    async fn chunked_head_and_416_charge_nothing() {
        with_db(true, |db| async move {
            let _block = override_block(switched_on());
            let bob = sign_in(&db, BOB, &device(1)).await;
            let bytes = pseudo_random(SIZE, 30);
            let blob = chunked_blob(&db, &bytes, &[(BOB, 1)]).await;

            // A row whose object is missing: any store call is a 404
            let mut orphan = blob.clone();
            orphan.id = ulid::Ulid::new().to_string();
            orphan.path = Some(format!("e2ee_chunked/{}", orphan.id));
            db.insert_e2ee_blob(&orphan).await.unwrap();

            let unsatisfiable = ["bytes=1000-", "bytes=5-2", "bytes=abc", "bytes=0-1,5-6", ""];
            let probes = |label: &'static str| {
                let (db, bob) = (db.clone(), bob.clone());
                let ids = [blob.id.clone(), orphan.id.clone()];
                async move {
                    for id in &ids {
                        assert_eq!(
                            head_at(&db, &bob, id, None, NOW_SECS).await.unwrap(),
                            (StatusCode::OK, Some("1000".to_string()), None),
                            "{label}"
                        );
                        assert_eq!(
                            head_at(&db, &bob, id, Some("bytes=10-109"), NOW_SECS)
                                .await
                                .unwrap(),
                            (
                                StatusCode::PARTIAL_CONTENT,
                                Some("100".to_string()),
                                Some("bytes 10-109/1000".to_string())
                            ),
                            "{label}"
                        );
                        for range in unsatisfiable {
                            let (status, body) = get_at(&db, &bob, id, Some(range), NOW_SECS)
                                .await
                                .unwrap();
                            assert_eq!(
                                status,
                                StatusCode::RANGE_NOT_SATISFIABLE,
                                "{label} {range}"
                            );
                            assert!(body.is_empty(), "{label} {range}");
                            let (status, _, content_range) =
                                head_at(&db, &bob, id, Some(range), NOW_SECS).await.unwrap();
                            assert_eq!(
                                (status, content_range.as_deref()),
                                (StatusCode::RANGE_NOT_SATISFIABLE, Some("bytes */1000")),
                                "{label} {range}"
                            );
                        }
                    }
                }
            };

            probes("fresh").await;
            for row in [&blob, &orphan] {
                assert_eq!(served(&db, row, BOB, 1).await, 0);
            }
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, 0);
            assert_eq!(recipient_bytes(&db, BOB, DAY).await, 0);
            assert_no_fleet_counter(&db, DAY).await;

            // Control: a GET does reach the store, and a miss there is not
            // charged
            assert_not_found(get_at(&db, &bob, &orphan.id, None, NOW_SECS).await);
            assert_eq!(served(&db, &orphan, BOB, 1).await, 0);
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, 0);
            assert_no_fleet_counter(&db, DAY).await;

            // Control: a GET is checked, the same requests as HEAD are not.
            // The sender's day is spent.
            let spent = limits_for(ALICE).await.sender_bytes_per_day;
            fill_day(&db, E2eeDayScope::Sender, ALICE, DAY, spent).await;
            let refused = get_at(&db, &bob, &blob.id, None, NOW_SECS).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
            probes("sender day spent").await;
            for row in [&blob, &orphan] {
                assert_eq!(served(&db, row, BOB, 1).await, 0);
            }
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, spent);
            assert_no_fleet_counter(&db, DAY).await;

            // Control: the next day a GET of the same blob is charged
            let tomorrow = NOW_SECS + 86_400;
            let (status, body) = get_at(&db, &bob, &blob.id, None, tomorrow).await.unwrap();
            assert_eq!(status, StatusCode::OK);
            assert!(body == bytes);
            assert_eq!(served(&db, &blob, BOB, 1).await, SIZE as i64);

            db.delete_e2ee_blob(&orphan.id).await.unwrap();
            discard(&blob).await;
        })
        .await;
    }

    /// Gate 5: a response is charged by its own length, a range by
    /// `end - start + 1` and a whole GET by the size, and the bytes a
    /// device had not been served before are the sender's. Metered with the
    /// block off too: a chunked blob outlives a flag flip.
    #[tokio::test]
    async fn chunked_charge_is_by_response_length() {
        with_db(true, |db| async move {
            let _block = override_block(E2eeAttachmentFeatures::default());
            let bob = sign_in(&db, BOB, &device(1)).await;
            let bytes = pseudo_random(SIZE, 31);
            let blob = chunked_blob(&db, &bytes, &[(BOB, 1)]).await;

            // (range, bytes of the response, served, sender, recipient)
            for (range, length, served_after, sender, recipient) in [
                (Some("bytes=0-99"), 100usize, 100i64, 100i64, 0i64),
                // Clamped to the end of the blob: 10 bytes, not 1011
                (Some("bytes=990-2000"), 10, 110, 110, 0),
                (Some("bytes=7-7"), 1, 111, 111, 0),
                // The whole blob: 889 bytes are new to this device
                (None, 1_000, 1_111, 1_000, 111),
                (Some("bytes=-10"), 10, 1_121, 1_000, 121),
            ] {
                let (_, body) = get_at(&db, &bob, &blob.id, range, NOW_SECS).await.unwrap();
                assert_eq!(body.len(), length, "{range:?}");
                assert_eq!(served(&db, &blob, BOB, 1).await, served_after, "{range:?}");
                assert_eq!(sender_bytes(&db, ALICE, DAY).await, sender, "{range:?}");
                assert_eq!(recipient_bytes(&db, BOB, DAY).await, recipient, "{range:?}");
                // Every body was read to its end, so the fleet holds it all
                assert_eq!(fleet_bytes(&db, DAY).await, served_after, "{range:?}");
            }

            // Nothing lands on the sender as a recipient or on another day
            assert_eq!(recipient_bytes(&db, ALICE, DAY).await, 0);
            assert_eq!(sender_bytes(&db, BOB, DAY).await, 0);
            assert_eq!(sender_bytes(&db, ALICE, DAY + 1).await, 0);

            discard(&blob).await;
        })
        .await;
    }

    /// Gate 6 (M6): a recipient who downloads again pays for it. Each
    /// hostile device costs the sender exactly one size, the rest lands on
    /// the hostile user's own day and stops there, across senders, while an
    /// honest recipient is still served the same blob and the sender's
    /// other blob.
    #[tokio::test]
    async fn m6_hostile_recipient_pays_own_slop() {
        with_db(true, |db| async move {
            let own_budget = 2_500;
            let _block = override_block(block_with(own_budget as u64, 1_000_000_000_000));
            let hostile = [
                sign_in(&db, MALLORY, &device(1)).await,
                sign_in(&db, MALLORY, &device(2)).await,
                sign_in(&db, MALLORY, &device(3)).await,
            ];
            let honest = sign_in(&db, BOB, &device(1)).await;
            let bytes = pseudo_random(SIZE, 32);
            let size = SIZE as i64;
            let listed = [(MALLORY, 1), (MALLORY, 2), (MALLORY, 3), (BOB, 1)];

            // Two blobs of one sender and one of a second sender
            let first = chunked_blob_of(&db, ALICE, &bytes, &listed, None).await;
            let other = chunked_blob_of(&db, ALICE, &bytes, &listed, None).await;
            let second_sender = chunked_blob_of(&db, CAROL, &bytes, &listed, None).await;

            // (a) each hostile device's first pass is the sender's: exactly
            // one size per device
            for (n, device) in hostile.iter().enumerate() {
                let (status, _) = get_at(&db, device, &first.id, None, NOW_SECS).await.unwrap();
                assert_eq!(status, StatusCode::OK);
                assert_eq!(sender_bytes(&db, ALICE, DAY).await, (n as i64 + 1) * size);
                assert_eq!(recipient_bytes(&db, MALLORY, DAY).await, 0);
            }

            // (b) everything after that is the hostile user's own
            for (n, device) in hostile.iter().take(2).enumerate() {
                get_at(&db, device, &first.id, None, NOW_SECS).await.unwrap();
                assert_eq!(sender_bytes(&db, ALICE, DAY).await, 3 * size);
                assert_eq!(
                    recipient_bytes(&db, MALLORY, DAY).await,
                    (n as i64 + 1) * size
                );
            }
            // 2000 of 2500 used: another whole pass does not fit
            let refused = get_at(&db, &hostile[2], &first.id, None, NOW_SECS).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
            assert_eq!(served(&db, &first, MALLORY, 3).await, size);
            // What is left does, to the byte, and then nothing more
            get_at(&db, &hostile[2], &first.id, Some("bytes=0-499"), NOW_SECS)
                .await
                .unwrap();
            assert_eq!(recipient_bytes(&db, MALLORY, DAY).await, own_budget);
            for device in &hostile {
                let refused = get_at(&db, device, &first.id, Some("bytes=0-0"), NOW_SECS).await;
                assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
            }
            assert_eq!(recipient_bytes(&db, MALLORY, DAY).await, own_budget);
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, 3 * size);

            // The budget is the hostile user's across senders: a first pass
            // of the second sender's blob is that sender's, a second pass
            // is refused
            get_at(&db, &hostile[0], &second_sender.id, None, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(sender_bytes(&db, CAROL, DAY).await, size);
            let refused = get_at(&db, &hostile[0], &second_sender.id, None, NOW_SECS).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
            assert_eq!(sender_bytes(&db, CAROL, DAY).await, size);
            assert_eq!(recipient_bytes(&db, MALLORY, DAY).await, own_budget);

            // (c) with the hostile user at 429, the honest recipient gets
            // the same blob, whole and ranged, and the sender's other blob
            let (status, body) = get_at(&db, &honest, &first.id, None, NOW_SECS).await.unwrap();
            assert_eq!(status, StatusCode::OK);
            assert!(body == bytes);
            let (status, body) = get_at(&db, &honest, &first.id, Some("bytes=0-99"), NOW_SECS)
                .await
                .unwrap();
            assert_eq!(status, StatusCode::PARTIAL_CONTENT);
            assert!(body[..] == bytes[..100]);
            let (status, body) = get_at(&db, &honest, &other.id, None, NOW_SECS).await.unwrap();
            assert_eq!(status, StatusCode::OK);
            assert!(body == bytes);
            let (status, _) = get_at(&db, &honest, &second_sender.id, None, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(status, StatusCode::OK);

            // The sender paid one size per device that fetched, never the
            // hostile user's repeats
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, 5 * size);
            assert_eq!(sender_bytes(&db, CAROL, DAY).await, 2 * size);
            assert_eq!(recipient_bytes(&db, BOB, DAY).await, 100);
            assert_eq!(recipient_bytes(&db, MALLORY, DAY).await, own_budget);

            for left in [&first, &other, &second_sender] {
                discard(left).await;
            }
        })
        .await;
    }

    /// Gate 6: with the sender's day spent, a first pass of that sender's
    /// blob is a 429 until the next UTC midnight and adds nothing. Other
    /// senders are not held back, and a fetch that passed the check can
    /// still lose at the charge.
    #[tokio::test]
    async fn sender_budget_429_until_next_utc_day() {
        with_db(true, |db| async move {
            let _block = override_block(switched_on());
            let bob = sign_in(&db, BOB, &device(1)).await;
            let bob_2 = sign_in(&db, BOB, &device(2)).await;
            let carol = sign_in(&db, CAROL, &device(1)).await;
            let bytes = pseudo_random(SIZE, 33);
            let size = SIZE as i64;
            let budget = limits_for(ALICE).await.sender_bytes_per_day;
            assert_eq!(budget, 200_000_000_000);

            let blob = chunked_blob(&db, &bytes, &[(BOB, 1), (CAROL, 1)]).await;
            let of_mallory =
                chunked_blob_of(&db, MALLORY, &bytes, &[(BOB, 1), (BOB, 2)], None).await;

            // Room for one and a half files
            fill_day(&db, E2eeDayScope::Sender, ALICE, DAY, budget - 1_500).await;
            let (status, body) = get_at(&db, &bob, &blob.id, None, NOW_SECS).await.unwrap();
            assert_eq!(status, StatusCode::OK);
            assert!(body == bytes);
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, budget - 500);

            // Carol's first pass does not fit
            for (later, wait) in [(0, TO_MIDNIGHT), (43_199, 1)] {
                let refused = get_at(&db, &carol, &blob.id, None, NOW_SECS + later).await;
                assert_eq!(retry_after_of(refused), wait);
            }
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, budget - 500);
            assert_eq!(served(&db, &blob, CAROL, 1).await, 0);

            // Exactly what is left does, and then not one byte
            let (status, _) = get_at(&db, &carol, &blob.id, Some("bytes=0-499"), NOW_SECS)
                .await
                .unwrap();
            assert_eq!(status, StatusCode::PARTIAL_CONTENT);
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, budget);
            let refused = get_at(&db, &carol, &blob.id, Some("bytes=500-500"), NOW_SECS).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
            assert_eq!(served(&db, &blob, CAROL, 1).await, 500);

            // Another sender's blob is not held back
            let (status, _) = get_at(&db, &bob, &of_mallory.id, None, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(status, StatusCode::OK);
            assert_eq!(sender_bytes(&db, MALLORY, DAY).await, size);
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, budget);

            // The charge decides: the check sees room for one file, another
            // fetch takes a byte of it first, and this one is refused with
            // nothing added and nothing served
            fill_day(&db, E2eeDayScope::Sender, MALLORY, DAY, budget - size).await;
            stage_race(|db| async move {
                db.add_e2ee_day_bytes(E2eeDayScope::Sender, Some(MALLORY), DAY, 1, None)
                    .await
                    .unwrap();
            });
            let refused = get_at(&db, &bob_2, &of_mallory.id, None, NOW_SECS).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
            assert!(!race_pending(), "the fetch never reached its charge");
            assert_eq!(sender_bytes(&db, MALLORY, DAY).await, budget - size + 1);

            // The next UTC day starts from zero
            let tomorrow = NOW_SECS + TO_MIDNIGHT as i64;
            let (status, body) = get_at(&db, &carol, &blob.id, None, tomorrow).await.unwrap();
            assert_eq!(status, StatusCode::OK);
            assert!(body == bytes);
            // 500 bytes were new to Carol's device, 500 are her own repeat
            assert_eq!(sender_bytes(&db, ALICE, DAY + 1).await, 500);
            assert_eq!(recipient_bytes(&db, CAROL, DAY + 1).await, 500);
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, budget);

            for left in [&blob, &of_mallory] {
                discard(left).await;
            }
        })
        .await;
    }

    /// 9.4: a recipient's day budget stops that recipient's repeats and
    /// nobody else's, and never a first pass. A fetch that passed the
    /// check can still lose at the charge.
    #[tokio::test]
    async fn recipient_budget_429_only_that_recipient() {
        with_db(true, |db| async move {
            let own_budget = 1_500;
            let _block = override_block(block_with(own_budget as u64, 1_000_000_000_000));
            let bob = sign_in(&db, BOB, &device(1)).await;
            let carol = sign_in(&db, CAROL, &device(1)).await;
            let bytes = pseudo_random(SIZE, 34);
            let size = SIZE as i64;
            let blob = chunked_blob(&db, &bytes, &[(BOB, 1), (CAROL, 1)]).await;
            let another = chunked_blob(&db, &bytes, &[(BOB, 1)]).await;

            // First passes are the sender's
            for caller in [&bob, &carol] {
                get_at(&db, caller, &blob.id, None, NOW_SECS).await.unwrap();
            }
            assert_eq!(recipient_bytes(&db, BOB, DAY).await, 0);
            assert_eq!(recipient_bytes(&db, CAROL, DAY).await, 0);

            // Bob's second pass is his own; a third does not fit
            get_at(&db, &bob, &blob.id, None, NOW_SECS).await.unwrap();
            assert_eq!(recipient_bytes(&db, BOB, DAY).await, size);
            for (later, wait) in [(0, TO_MIDNIGHT), (43_199, 1)] {
                let refused = get_at(&db, &bob, &blob.id, None, NOW_SECS + later).await;
                assert_eq!(retry_after_of(refused), wait);
            }
            assert_eq!(recipient_bytes(&db, BOB, DAY).await, size);
            assert_eq!(served(&db, &blob, BOB, 1).await, 2 * size);

            // Exactly what is left fits, then not one byte
            get_at(&db, &bob, &blob.id, Some("bytes=0-499"), NOW_SECS)
                .await
                .unwrap();
            assert_eq!(recipient_bytes(&db, BOB, DAY).await, own_budget);
            let refused = get_at(&db, &bob, &blob.id, Some("bytes=0-0"), NOW_SECS).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);

            // Only Bob: Carol's repeat of the same blob is served, and a
            // first pass of another blob is not Bob's to pay
            let (status, body) = get_at(&db, &carol, &blob.id, None, NOW_SECS).await.unwrap();
            assert_eq!(status, StatusCode::OK);
            assert!(body == bytes);
            assert_eq!(recipient_bytes(&db, CAROL, DAY).await, size);
            let (status, _) = get_at(&db, &bob, &another.id, None, NOW_SECS).await.unwrap();
            assert_eq!(status, StatusCode::OK);
            assert_eq!(recipient_bytes(&db, BOB, DAY).await, own_budget);
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, 3 * size);

            // The charge decides: Carol has room for 500 more at the check,
            // another of her fetches takes it first, and this one is
            // refused with nothing added
            stage_race(|db| async move {
                db.add_e2ee_day_bytes(E2eeDayScope::Recipient, Some(CAROL), DAY, 500, None)
                    .await
                    .unwrap();
            });
            let refused = get_at(&db, &carol, &blob.id, Some("bytes=0-499"), NOW_SECS).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
            assert!(!race_pending(), "the fetch never reached its charge");
            assert_eq!(recipient_bytes(&db, CAROL, DAY).await, own_budget);

            // The next UTC day Bob's repeats are served again
            let tomorrow = NOW_SECS + TO_MIDNIGHT as i64;
            let (status, _) = get_at(&db, &bob, &blob.id, Some("bytes=0-499"), tomorrow)
                .await
                .unwrap();
            assert_eq!(status, StatusCode::PARTIAL_CONTENT);
            assert_eq!(recipient_bytes(&db, BOB, DAY + 1).await, 500);

            for left in [&blob, &another] {
                discard(left).await;
            }
        })
        .await;
    }

    /// Gate 7 (OD-R5-13): at the fleet cap a chunked GET is a 429 until the
    /// next UTC midnight and charges nothing, while a one-shot GET is
    /// still served and still counted
    #[tokio::test]
    async fn fleet_cap_429_chunked_one_shot_serves() {
        with_db(true, |db| async move {
            let cap = 2 * SIZE as i64;
            let _block = override_block(block_with(50_000_000_000, cap as u64));
            let bob = sign_in(&db, BOB, &device(1)).await;
            let carol = sign_in(&db, CAROL, &device(1)).await;
            let bytes = pseudo_random(SIZE, 35);
            let blob = chunked_blob(&db, &bytes, &[(BOB, 1), (CAROL, 1)]).await;

            // Under the cap chunked fetches are served and counted as sent
            get_at(&db, &bob, &blob.id, None, NOW_SECS).await.unwrap();
            assert_eq!(fleet_bytes(&db, DAY).await, SIZE as i64);
            get_at(&db, &carol, &blob.id, None, NOW_SECS).await.unwrap();
            assert_eq!(fleet_bytes(&db, DAY).await, cap);

            // At the cap: refused, whatever the size asked for
            for (range, later, wait) in [
                (None, 0, TO_MIDNIGHT),
                (Some("bytes=0-0"), 0, TO_MIDNIGHT),
                (Some("bytes=0-0"), 43_199, 1),
            ] {
                let refused = get_at(&db, &bob, &blob.id, range, NOW_SECS + later).await;
                assert_eq!(retry_after_of(refused), wait, "{range:?}");
            }
            assert_eq!(served(&db, &blob, BOB, 1).await, SIZE as i64);
            assert_eq!(recipient_bytes(&db, BOB, DAY).await, 0);
            assert_eq!(fleet_bytes(&db, DAY).await, cap);

            // A one-shot blob is never refused, and still counts
            let one_shot = stored_blob(&db, &[(BOB, 1), (CAROL, 1)]).await;
            for (n, caller) in [&bob, &carol].into_iter().enumerate() {
                let (status, body) = get_at(&db, caller, &one_shot.id, None, NOW_SECS)
                    .await
                    .unwrap();
                assert_eq!(status, StatusCode::OK);
                assert_eq!(body, CIPHERTEXT);
                assert_eq!(
                    fleet_bytes(&db, DAY).await,
                    cap + (n as i64 + 1) * CIPHERTEXT.len() as i64
                );
            }
            assert_gone(&db, &one_shot).await;
            let refused = get_at(&db, &carol, &blob.id, None, NOW_SECS).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);

            // The next UTC day starts from zero
            let tomorrow = NOW_SECS + TO_MIDNIGHT as i64;
            let (status, body) = get_at(&db, &bob, &blob.id, None, tomorrow).await.unwrap();
            assert_eq!(status, StatusCode::OK);
            assert!(body == bytes);
            assert_eq!(fleet_bytes(&db, DAY + 1).await, SIZE as i64);

            discard(&blob).await;
        })
        .await;
    }

    /// Dark / D8: with the block off or invalid a one-shot fetch is what
    /// it was before this slice. It writes no counter of any scope.
    #[tokio::test]
    async fn flag_off_one_shot_fetch_writes_no_counter() {
        with_db(true, |db| async move {
            let bob = sign_in(&db, BOB, &device(1)).await;
            let carol = sign_in(&db, CAROL, &device(1)).await;

            for off in [E2eeAttachmentFeatures::default(), invalid_block()] {
                let _block = override_block(off);
                assert!(!crate::e2ee_upload::e2ee_attachments().await.is_enabled());

                let one_shot = stored_blob(&db, &[(BOB, 1), (CAROL, 1)]).await;
                let (status, body) = get_at(&db, &bob, &one_shot.id, None, NOW_SECS)
                    .await
                    .unwrap();
                assert_eq!(status, StatusCode::OK);
                assert_eq!(body, CIPHERTEXT);
                assert_eq!(
                    fetched_by(&db, &one_shot).await,
                    vec![(BOB.to_string(), device(1))]
                );
                assert_eq!(fetch(&db, &carol, &one_shot.id).await.unwrap(), CIPHERTEXT);
                assert_gone(&db, &one_shot).await;

                assert_no_fleet_counter(&db, DAY).await;
                let today = revolt_database::release_day(&Timestamp::now_utc());
                for day in [today - 1, today, today + 1] {
                    // A neighbour of `today` is no calendar day at a month's edge
                    if db
                        .fetch_e2ee_day_bytes(E2eeDayScope::Fleet, None, day)
                        .await
                        .is_ok()
                    {
                        assert_no_fleet_counter(&db, day).await;
                    }
                }
                for user_id in [ALICE, BOB, CAROL] {
                    assert_eq!(sender_bytes(&db, user_id, DAY).await, 0);
                    assert_eq!(recipient_bytes(&db, user_id, DAY).await, 0);
                }
            }
        })
        .await;
    }

    /// 9.4: with the block on every one-shot fetch is added to the fleet
    /// counter by its length, and to no other counter
    #[tokio::test]
    async fn flag_on_one_shot_fetch_counts_fleet() {
        with_db(true, |db| async move {
            let _block = override_block(switched_on());
            let bob = sign_in(&db, BOB, &device(1)).await;
            let carol = sign_in(&db, CAROL, &device(1)).await;
            let length = CIPHERTEXT.len() as i64;

            let one_shot = stored_blob(&db, &[(BOB, 1), (CAROL, 1)]).await;
            assert_no_fleet_counter(&db, DAY).await;

            let (status, body) = get_at(&db, &bob, &one_shot.id, None, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, CIPHERTEXT);
            assert_eq!(fleet_bytes(&db, DAY).await, length);

            // The next UTC day has a counter of its own
            let tomorrow = NOW_SECS + TO_MIDNIGHT as i64;
            get_at(&db, &carol, &one_shot.id, None, tomorrow)
                .await
                .unwrap();
            assert_eq!(fleet_bytes(&db, DAY + 1).await, length);
            assert_eq!(fleet_bytes(&db, DAY).await, length);
            assert_gone(&db, &one_shot).await;

            // A fetch that is refused counts nothing
            assert_not_found(get_at(&db, &bob, &one_shot.id, None, NOW_SECS).await);
            assert_eq!(fleet_bytes(&db, DAY).await, length);

            for user_id in [ALICE, BOB, CAROL] {
                for day in [DAY, DAY + 1] {
                    assert_eq!(sender_bytes(&db, user_id, day).await, 0);
                    assert_eq!(recipient_bytes(&db, user_id, day).await, 0);
                }
            }
        })
        .await;
    }

    /// 9.4, MONGODB (the Reference map is typed and cannot hold one): a
    /// stored counter that cannot be read ends a chunked GET with a 500
    /// before the store and before any charge, whichever scope it is
    #[tokio::test]
    async fn chunked_get_fails_closed_on_malformed_counter() {
        with_db(true, |db| async move {
            let _block = override_block(switched_on());
            let bob = sign_in(&db, BOB, &device(1)).await;
            let mallory = sign_in(&db, MALLORY, &device(1)).await;
            let bytes = pseudo_random(SIZE, 36);
            let size = SIZE as i64;

            let of_alice = chunked_blob(&db, &bytes, &[(BOB, 1), (MALLORY, 1)]).await;
            let of_carol = chunked_blob_of(&db, CAROL, &bytes, &[(BOB, 1)], None).await;

            // Control, both drivers: with sound counters these are served
            let (status, _) = get_at(&db, &mallory, &of_alice.id, None, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(status, StatusCode::OK);
            let (status, _) = get_at(&db, &bob, &of_alice.id, Some("bytes=0-9"), NOW_SECS)
                .await
                .unwrap();
            assert_eq!(status, StatusCode::PARTIAL_CONTENT);

            if let Database::MongoDb(mongo) = &db {
                let counters = mongo.col::<bson::Document>("e2ee_day_counters");
                let expires_at = bson::DateTime::from_millis(4_102_444_800_000);
                let raw = |scope: E2eeDayScope, name: &str, user: Option<&str>, day: i32| {
                    let mut row = bson::doc! {
                        "_id": E2eeDayCounter::key(&scope, user, day),
                        "scope": name,
                        "day": day,
                        "bytes": "12",
                        "expires_at": expires_at
                    };
                    if let Some(user) = user {
                        row.insert("user_id", user);
                    }
                    row
                };

                // The sender's day: Bob's first pass of Carol's blob
                counters
                    .insert_one(raw(E2eeDayScope::Sender, "Sender", Some(CAROL), DAY))
                    .await
                    .unwrap();
                for range in [None, Some("bytes=0-0")] {
                    assert_internal_error(get_at(&db, &bob, &of_carol.id, range, NOW_SECS).await);
                }
                assert_eq!(served(&db, &of_carol, BOB, 1).await, 0);

                // The recipient's own day: Mallory's second pass
                counters
                    .insert_one(raw(E2eeDayScope::Recipient, "Recipient", Some(MALLORY), DAY))
                    .await
                    .unwrap();
                assert_internal_error(get_at(&db, &mallory, &of_alice.id, None, NOW_SECS).await);
                assert_eq!(served(&db, &of_alice, MALLORY, 1).await, size);

                // The fleet's day (the next one, which has no counter yet):
                // nothing of any blob is served
                let tomorrow = NOW_SECS + 86_400;
                counters
                    .insert_one(raw(E2eeDayScope::Fleet, "Fleet", None, DAY + 1))
                    .await
                    .unwrap();
                assert_internal_error(
                    get_at(&db, &bob, &of_alice.id, Some("bytes=10-19"), tomorrow).await,
                );
                assert_eq!(served(&db, &of_alice, BOB, 1).await, 10);
                assert_eq!(sender_bytes(&db, ALICE, DAY + 1).await, 0);

                // A HEAD reads no counter and still answers
                let (status, _, _) = head_at(&db, &bob, &of_alice.id, None, tomorrow)
                    .await
                    .unwrap();
                assert_eq!(status, StatusCode::OK);
            }

            for left in [&of_alice, &of_carol] {
                discard(left).await;
            }
        })
        .await;
    }

    /// 9.4 / 9.5: a GET that is refused, by the served cap, the sender's
    /// day, the recipient's day, a release, or the charge after a stale
    /// check, never touches the fleet counter. Neither does a HEAD or a
    /// 416.
    #[tokio::test]
    async fn dm_refusal_never_charges_fleet() {
        with_db(true, |db| async move {
            let own_budget = 500;
            let _block = override_block(block_with(own_budget as u64, 1_000_000_000_000));
            let bob = sign_in(&db, BOB, &device(1)).await;
            let bob_2 = sign_in(&db, BOB, &device(2)).await;
            let mallory = sign_in(&db, MALLORY, &device(1)).await;
            let bytes = pseudo_random(SIZE, 37);
            let size = SIZE as i64;

            // The served cap: this device already had its four passes
            let capped = chunked_blob(&db, &bytes, &[(BOB, 1), (BOB, 2)]).await;
            db.charge_e2ee_blob_served(&capped.id, BOB, &device(1), 4 * size, 4 * size)
                .await
                .unwrap();
            let refused = get_at(&db, &bob, &capped.id, Some("bytes=0-0"), NOW_SECS).await;
            assert_eq!(retry_after_of(refused), 86_400);

            // The sender's day is spent
            let of_carol = chunked_blob_of(&db, CAROL, &bytes, &[(BOB, 1)], None).await;
            let spent = limits_for(CAROL).await.sender_bytes_per_day;
            fill_day(&db, E2eeDayScope::Sender, CAROL, DAY, spent).await;
            let refused = get_at(&db, &bob, &of_carol.id, None, NOW_SECS).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);

            // The recipient's own day is spent: Mallory had her first pass
            let repeat = chunked_blob(&db, &bytes, &[(MALLORY, 1)]).await;
            db.charge_e2ee_blob_served(&repeat.id, MALLORY, &device(1), size, 4 * size)
                .await
                .unwrap();
            fill_day(&db, E2eeDayScope::Recipient, MALLORY, DAY, own_budget).await;
            let refused = get_at(&db, &mallory, &repeat.id, Some("bytes=0-0"), NOW_SECS).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);

            // Refused by the charge, after a check that passed
            let of_mallory = chunked_blob_of(&db, MALLORY, &bytes, &[(BOB, 1)], None).await;
            let spent = limits_for(MALLORY).await.sender_bytes_per_day;
            stage_race(move |db| async move {
                db.add_e2ee_day_bytes(E2eeDayScope::Sender, Some(MALLORY), DAY, spent, None)
                    .await
                    .unwrap();
            });
            let refused = get_at(&db, &bob, &of_mallory.id, None, NOW_SECS).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
            assert!(!race_pending(), "the fetch never reached its charge");

            // A released device, a HEAD and a 416
            db.mark_e2ee_blob_fetched(&capped.id, BOB, &device(1))
                .await
                .unwrap();
            assert_not_found(get_at(&db, &bob, &capped.id, None, NOW_SECS).await);
            head_at(&db, &bob_2, &capped.id, None, NOW_SECS).await.unwrap();
            let (status, _) = get_at(&db, &bob_2, &capped.id, Some("bytes=abc"), NOW_SECS)
                .await
                .unwrap();
            assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);

            assert_no_fleet_counter(&db, DAY).await;

            // Control: a GET that is served does count, by what it sent
            let (status, _) = get_at(&db, &bob_2, &capped.id, Some("bytes=0-99"), NOW_SECS)
                .await
                .unwrap();
            assert_eq!(status, StatusCode::PARTIAL_CONTENT);
            assert_eq!(fleet_bytes(&db, DAY).await, 100);

            for left in [&capped, &of_carol, &repeat, &of_mallory] {
                discard(left).await;
            }
        })
        .await;
    }

    /// 9.5: a GET the client drops has paid its declared length to the
    /// device, the sender and nobody's fleet. The fleet counter holds only
    /// the bytes that left before the drop.
    #[tokio::test]
    async fn dropped_chunked_get_charges_fleet_only_what_was_sent() {
        with_db(true, |db| async move {
            let _block = override_block(switched_on());
            let bob = sign_in(&db, BOB, &device(1)).await;
            let bytes = pseudo_random(4 * 1024 * 1024, 38);
            let size = bytes.len() as i64;
            let blob = chunked_blob(&db, &bytes, &[(BOB, 1)]).await;

            let response = fetch_at(&db, &bob, &blob.id, false, None, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            // Charged before the first byte, by the whole response
            assert_eq!(served(&db, &blob, BOB, 1).await, size);
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, size);
            assert_no_fleet_counter(&db, DAY).await;

            // The client takes the first chunk and goes away
            let mut body = response.into_body().into_data_stream();
            let first = body.next().await.expect("a first chunk").unwrap();
            let sent = first.len();
            assert!(first[..] == bytes[..sent]);
            assert!(
                sent > 0 && sent < bytes.len(),
                "setup: the store must hand a blob of this size over in several chunks, got {sent}"
            );
            assert_eq!(fleet_bytes(&db, DAY).await, 0);
            drop(body);

            fleet_settles_at(&db, DAY, sent as i64).await;
            // Nothing more arrives once the tasks have run
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }
            assert_eq!(fleet_bytes(&db, DAY).await, sent as i64);
            // The charges made up front are not refunded
            assert_eq!(served(&db, &blob, BOB, 1).await, size);
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, size);

            // Control: a GET read to its end counts all of it
            let (_, body) = get_at(&db, &bob, &blob.id, Some("bytes=0-99"), NOW_SECS)
                .await
                .unwrap();
            assert_eq!(body.len(), 100);
            assert_eq!(fleet_bytes(&db, DAY).await, sent as i64 + 100);

            discard(&blob).await;
        })
        .await;
    }

    /// Over the wire, through the real router, auth extractors and rate
    /// limiter: the ack route is registered with its preflight and its own
    /// bucket, its 404s are the same bytes for a hidden and a missing blob,
    /// and a real HEAD of a chunked blob is answered without a charge
    #[allow(clippy::disallowed_methods)]
    #[tokio::test]
    async fn ack_and_head_over_http() {
        with_db(true, |db| async move {
            let bob = sign_in(&db, BOB, &device(1)).await;
            let carol = sign_in(&db, CAROL, &device(1)).await;
            let mallory = sign_in(&db, MALLORY, &device(1)).await;
            for (user, session) in [&bob, &carol, &mallory] {
                db.insert_user(user).await.unwrap();
                db.save_session(session).await.unwrap();
            }
            let blob = chunked_blob(&db, &pseudo_random(SIZE, 39), &[(BOB, 1), (CAROL, 1)]).await;
            let blob_path = format!("/e2ee/{}", blob.id);
            let path = format!("/e2ee/{}/ack", blob.id);
            let missing = format!("/e2ee/{}/ack", ulid::Ulid::new());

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

            let (status, head, _) = http(
                address,
                "OPTIONS",
                &path,
                &[
                    ("Origin", "https://tauri.localhost"),
                    ("Access-Control-Request-Method", "POST"),
                    ("Access-Control-Request-Headers", "x-session-token"),
                ],
            )
            .await;
            assert_eq!(status, 200, "{head}");
            let methods = head
                .lines()
                .find(|line| line.starts_with("access-control-allow-methods:"))
                .expect("allowed methods");
            assert!(methods.contains("post"), "{methods}");

            let bob_token = [("X-Session-Token", bob.1.token.as_str())];
            let carol_token = [("X-Session-Token", carol.1.token.as_str())];
            let mallory_token = [("X-Session-Token", mallory.1.token.as_str())];

            // No credentials: refused, real blob or not
            let (hidden, ..) = http(address, "POST", &path, &[]).await;
            let (absent, ..) = http(address, "POST", &missing, &[]).await;
            assert_eq!((hidden, absent), (401, 401));

            let (status, head, hidden) = http(address, "POST", &path, &mallory_token).await;
            assert_eq!(status, 404);
            assert!(head.contains("x-ratelimit-limit: 20"), "{head}");
            let (status, _, absent) = http(address, "POST", &missing, &mallory_token).await;
            assert_eq!(status, 404);
            assert_eq!(hidden, absent);
            assert!(fetched_by(&db, &blob).await.is_empty());

            // A HEAD is answered from the row and charges nothing
            let (status, head, body) = http(address, "HEAD", &blob_path, &bob_token).await;
            assert_eq!((status, body.as_str()), (200, ""), "{head}");
            assert!(head.contains("content-length: 1000"), "{head}");
            assert_eq!(served(&db, &blob, BOB, 1).await, 0);

            for _ in 0..2 {
                let (status, _, body) = http(address, "POST", &path, &bob_token).await;
                assert_eq!((status, body.as_str()), (204, ""));
                assert_eq!(
                    fetched_by(&db, &blob).await,
                    vec![(BOB.to_string(), device(1))]
                );
                assert!(object_exists(&blob).await);
            }

            // Released: the same answer as for a blob that is gone
            let (status, ..) = http(address, "HEAD", &blob_path, &bob_token).await;
            assert_eq!(status, 404);

            let (status, _, body) = http(address, "POST", &path, &carol_token).await;
            assert_eq!((status, body.as_str()), (204, ""));
            assert_gone(&db, &blob).await;

            let (status, _, gone) = http(address, "POST", &path, &carol_token).await;
            assert_eq!(status, 404);
            assert_eq!(gone, absent);

            server.abort();
        })
        .await;
    }

    /// Over the wire: a device that released a chunked blob and a blob that
    /// does not exist get the same status, the same body bytes and the same
    /// headers, whatever the range. Nothing in the answer carries the size.
    #[allow(clippy::disallowed_methods)]
    #[tokio::test]
    async fn released_and_gone_chunked_get_are_indistinguishable_over_http() {
        with_db(true, |db| async move {
            let bob = sign_in(&db, BOB, &device(1)).await;
            let carol = sign_in(&db, CAROL, &device(1)).await;
            for (user, session) in [&bob, &carol] {
                db.insert_user(user).await.unwrap();
                db.save_session(session).await.unwrap();
            }
            let blob = chunked_blob(&db, &pseudo_random(SIZE, 40), &[(BOB, 1), (CAROL, 1)]).await;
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

            let bob_token = ("X-Session-Token", bob.1.token.as_str());
            let carol_token = ("X-Session-Token", carol.1.token.as_str());

            // Bob releases; Carol has not, so the row and the object stay
            let ack_path = format!("{path}/ack");
            let (status, ..) = http(address, "POST", &ack_path, &[bob_token]).await;
            assert_eq!(status, 204);
            assert_eq!(
                fetched_by(&db, &blob).await,
                vec![(BOB.to_string(), device(1))]
            );
            assert!(object_exists(&blob).await);

            // The head without the lines that differ between any two
            // requests: the clock and the rate limiter's countdown
            fn stable(head: &str) -> Vec<&str> {
                head.lines()
                    .filter(|line| {
                        !line.starts_with("date:")
                            && !line.starts_with("x-ratelimit-remaining:")
                            && !line.starts_with("x-ratelimit-reset-after:")
                    })
                    .collect()
            }

            for (method, range) in [
                ("GET", None),
                ("GET", Some("bytes=0-9")),
                ("GET", Some("bytes=5000-")),
                ("GET", Some("bytes=abc")),
                ("HEAD", None),
            ] {
                let mut headers = vec![bob_token];
                if let Some(range) = range {
                    headers.push(("Range", range));
                }
                let (status, head, released) = http(address, method, &path, &headers).await;
                assert_eq!(status, 404, "{method} {range:?}: {head}");
                let (status, gone_head, gone) = http(address, method, &missing, &headers).await;
                assert_eq!(status, 404, "{method} {range:?}: {gone_head}");

                assert_eq!(released.as_bytes(), gone.as_bytes(), "{method} {range:?}");
                assert_eq!(stable(&head), stable(&gone_head), "{method} {range:?}");
                for line in head.lines() {
                    for name in ["content-range:", "accept-ranges:", "content-disposition:"] {
                        assert!(!line.starts_with(name), "{head}");
                    }
                    assert_ne!(line, "content-length: 1000", "{head}");
                }
            }

            // Control: the blob is there, and to a device that has not
            // released it the same requests do carry its size
            let (status, head, _) = http(address, "HEAD", &path, &[carol_token]).await;
            assert_eq!(status, 200, "{head}");
            assert!(head.contains("content-length: 1000"), "{head}");
            let unsatisfiable = [carol_token, ("Range", "bytes=5000-")];
            let (status, head, _) = http(address, "GET", &path, &unsatisfiable).await;
            assert_eq!(status, 416, "{head}");
            assert!(head.contains("content-range: bytes */1000"), "{head}");

            server.abort();
            discard(&blob).await;
        })
        .await;
    }
}
