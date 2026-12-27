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
//!
//! A recipient device may also ask for a download link (slice 3b): a
//! short-lived signed link to one range of a chunked blob in the object
//! store. It is admitted and charged like the GET of that range, and the
//! bytes then go from the store to the device without passing through this
//! process.

use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use axum_typed_multipart::{FieldData, TryFromMultipart, TypedMultipart};
use revolt_config::{config, report_internal_error, TransferMode};
use revolt_database::{
    iso8601_timestamp::Timestamp, Database, E2EEBlob, E2EEBlobRecipient, Session, User,
    E2EE_MAX_BLOB_RECIPIENTS,
};
use revolt_files::{
    canonical_e2ee_path, delete_from_s3, fetch_from_s3, fetch_range_from_s3, fetch_stream_from_s3,
    head_object_in_s3, sign_e2ee_link, upload_to_s3, FileKeyring, LinkOp, LinkRoute, LinkSigner,
};
use revolt_permissions::{calculate_user_permissions, UserPermission};
use revolt_result::{create_error, Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::Read;
use std::time::Instant;
use tempfile::NamedTempFile;
use utoipa::ToSchema;

use revolt_database::util::permissions::DatabasePermissionQuery;

use crate::e2ee_egress::{
    charge_dm_chunked, check_dm_chunked, check_dm_chunked_budgets, count_direct,
    count_fleet_one_shot, limits_for, link_store_now, meter_fleet, note_store_clock, FleetStep,
    Prechecked,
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

/// A request's clock: the wall clock it was read at, and the monotonic
/// clock at that moment
#[derive(Clone, Copy)]
struct RequestClock {
    now: Timestamp,
    started: Instant,
}

impl RequestClock {
    fn starting_at(now: Timestamp) -> Self {
        Self {
            now,
            started: Instant::now(),
        }
    }

    /// This process's clock at the moment of the call, in Unix seconds: the
    /// request clock moved on by the monotonic time since it was read. A
    /// store answer's `Date` is compared with this, read right after the
    /// answer, never with the clock the request began at.
    fn local_secs(&self) -> i64 {
        let elapsed = i64::try_from(self.started.elapsed().as_secs()).unwrap_or(i64::MAX);
        unix_seconds(&self.now).saturating_add(elapsed)
    }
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
    let clock = RequestClock::starting_at(now);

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
        return serve_chunked(db, &blob, &user.id, &device_id, head, range, clock).await;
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

/// What a range of a chunked blob is asked before anything is charged, by
/// the GET and by the link alike: the day limits, this device's budgets,
/// the fleet when `fleet` says so, then the store, in that order. A caller
/// over a limit costs no store call. A row without its object is a miss
/// like any other, and a store that fails is a 500. Reads only: the caller
/// charges.
async fn precheck_dm_range(
    db: &Database,
    blob: &E2EEBlob,
    user_id: &str,
    device_id: &str,
    length: u64,
    now: Timestamp,
    fleet: FleetStep,
) -> Result<Prechecked> {
    let limits = limits_for(&blob.uploader_user_id).await;
    match fleet {
        FleetStep::Check => {
            check_dm_chunked(db, blob, user_id, device_id, length, now, &limits).await?
        }
        FleetStep::Skip => {
            check_dm_chunked_budgets(db, blob, user_id, device_id, length, now, &limits).await?
        }
    }

    let head = head_object_in_s3(&blob.bucket_id, &blob.object_path())
        .await?
        .ok_or_else(|| create_error!(NotFound))?;

    Ok(Prechecked { limits, head })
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
    clock: RequestClock,
) -> Result<Response> {
    let now = clock.now;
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
    // Reads only; any counter fault ends the fetch here. The bytes of a GET
    // pass through this process, so the fleet is asked too.
    let fleet = FleetStep::Check;
    let Prechecked {
        limits,
        head: stored,
    } = precheck_dm_range(db, blob, user_id, device_id, length, now, fleet).await?;

    // The store's clock is noted for the links signed on it. A GET is
    // served whatever the two clocks say.
    note_store_clock(clock.local_secs(), stored.store_date_unix);

    // The object comes before the charge. A row without its object is a miss
    // like any other, and a store that fails is a 500; neither is charged.
    let path = blob.object_path();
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

/// Largest range one download link is signed for, in bytes
pub(crate) const LINK_MAX_RANGE_BYTES: u64 = 33_554_432;

/// Smallest range one download link is signed for, in bytes, unless the
/// object ends sooner
pub(crate) const LINK_MIN_RANGE_BYTES: u64 = 1_048_576;

/// The feature a refused direct transfer names
pub(crate) const DIRECT_FEATURE: &str = "e2ee_direct";

/// The answer while direct transfer is not on offer to the caller: the
/// client uses the proxied route, for every file
pub(crate) fn direct_disabled() -> Error {
    create_error!(FeatureDisabled {
        feature: DIRECT_FEATURE.to_string()
    })
}

/// The range rule of a download link into an object of `size` bytes: one
/// inclusive range inside the object, no longer than `LINK_MAX_RANGE_BYTES`
/// and no shorter than `LINK_MIN_RANGE_BYTES`, or than what is left of the
/// object from `start` when that is less. Returns the length of the range.
pub(crate) fn check_link_range(start: u64, end: u64, size: u64) -> Result<u64> {
    if start > end || end >= size {
        return Err(create_error!(InvalidOperation));
    }

    let length = end - start + 1;
    if length > LINK_MAX_RANGE_BYTES {
        return Err(create_error!(InvalidOperation));
    }
    if length < LINK_MIN_RANGE_BYTES.min(size - start) {
        return Err(create_error!(InvalidOperation));
    }

    Ok(length)
}

/// Request body for a download link: one inclusive byte range of the blob
#[derive(Deserialize, ToSchema)]
pub struct BlobLinkRequest {
    /// First byte of the range
    pub start: u64,
    /// Last byte of the range, inclusive
    pub end: u64,
}

/// A download link. It is a bearer credential until it expires, so the type
/// has no `Debug`: it is never logged.
#[derive(Serialize, ToSchema)]
pub struct BlobLinkResponse {
    /// GET this with the header `Range: bytes={start}-{end}`, exactly the
    /// range that was asked for
    pub url: String,
    /// Seconds until the link expires
    pub expires_in: u32,
}

/// Admit a caller to a chunked blob: a device-bound session whose device is
/// a declared recipient of the blob and has not released it. Returns the
/// blob and the caller's device id. Everyone else, a missing blob and every
/// one-shot blob get the same 404.
async fn admit_dm_chunked(
    db: &Database,
    user: &User,
    session: &Session,
    blob_id: &str,
) -> Result<(E2EEBlob, String)> {
    let device_id = require_bound_device_id(db, user, session).await?;

    let blob = db.fetch_e2ee_blob(blob_id).await?;

    // NotFound (not Forbidden), as in `fetch_blob`
    if !blob.authorizes_fetch(&user.id, &device_id) {
        return Err(create_error!(NotFound));
    }

    // A one-shot blob has no link; its GET serves and releases it
    let one_shot = !blob.chunked;
    // A device that released the blob is refused like one never listed
    let released = !blob.authorizes_chunked_fetch(&user.id, &device_id);
    if one_shot || released {
        return Err(create_error!(NotFound));
    }

    Ok((blob, device_id))
}

/// Get a download link for a range of a chunked E2EE attachment blob
///
/// Answers a short-lived signed link to the object store for exactly the
/// inclusive byte range asked for. The caller GETs it with the header
/// `Range: bytes={start}-{end}`; any other range, and any other request, is
/// refused by the store. Only chunked blobs have links, and only while
/// direct download is switched on for the caller: otherwise the answer is
/// `FeatureDisabled` and the client fetches the range from
/// `/e2ee/{blob_id}` instead.
///
/// The range must lie inside the blob, be at most 32 MiB long and at least
/// 1 MiB, or reach the end of the blob; any other range is
/// `InvalidOperation`. So is every range of a blob no link can be signed
/// for: the client fetches that one blob from `/e2ee/{blob_id}`.
///
/// The link is admitted and charged like the GET of the same range: a
/// caller that is not a recipient device, a device that released the blob
/// and a blob that is gone get the same 404, and a caller over one of its
/// limits a 429. The bytes are charged when the link is made, whether or
/// not it is used. Requires a device-bound session.
#[utoipa::path(
    post,
    path = "/e2ee/{blob_id}/link",
    responses(
        (status = 200, description = "A signed link to the range", body = BlobLinkResponse)
    ),
    params(
        ("blob_id" = String, Path, description = "Blob identifier")
    ),
    request_body(content_type = "application/json", content = BlobLinkRequest),
    security(("session_token" = []))
)]
pub async fn link_blob(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path(blob_id): Path<String>,
    Json(range): Json<BlobLinkRequest>,
) -> Result<Response> {
    let BlobLinkRequest { start, end } = range;
    let now = Timestamp::now_utc();

    let link = link_blob_at(&db, &user, &session, &blob_id, start, end, now).await?;

    // The answer carries a credential: never cached, never stored
    Ok((
        [(header::CACHE_CONTROL, "private, no-store".to_owned())],
        Json(link),
    )
        .into_response())
}

/// The link route behind its extractors, at the clock `now`.
///
/// Order: the two gates, admit, the row's bucket and path, the range rule,
/// the budgets and the store (`precheck_dm_range`, without the fleet), the
/// store's clock, the charge, the direct count, the signature. Nothing
/// before the charge writes, and nothing but the signature comes after it.
async fn link_blob_at(
    db: &Database,
    user: &User,
    session: &Session,
    blob_id: &str,
    start: u64,
    end: u64,
    now: Timestamp,
) -> Result<BlobLinkResponse> {
    let clock = RequestClock::starting_at(now);

    // Both gates come before any lookup: while direct download is off for
    // the caller, a blob that exists answers like one that does not
    require_e2ee_enabled().await?;
    let block = crate::e2ee_upload::e2ee_attachments().await.for_autumn();
    if block.transfer_for(&user.id).download != TransferMode::Direct {
        return Err(direct_disabled());
    }

    let (blob, device_id) = admit_dm_chunked(db, user, session, blob_id).await?;

    // Past admit, so only a recipient device learns it: a blob stored
    // before the chunked bucket was set, or at a key links are not signed
    // for, is fetched through the proxied route. Not `FeatureDisabled`: the
    // client would stop asking for links to its other files too
    let files = config().await.files.s3;
    let bucket = block.chunked_bucket(&files);
    let stored_path = blob.object_path();
    if blob.bucket_id != bucket {
        return Err(create_error!(InvalidOperation));
    }
    if canonical_e2ee_path(&LinkRoute::Dm, &blob.id).as_deref() != Some(stored_path.as_str()) {
        tracing::error!("E2EE_LINK_PATH_NOT_CANONICAL blob={}", blob.id);
        return Err(create_error!(InvalidOperation));
    }

    // The range rule reads the row only. A refusal reads no counter and no
    // store, and charges nothing.
    let size = u64::try_from(blob.size)
        .ok()
        .filter(|size| *size > 0)
        .ok_or_else(|| create_error!(InternalError))?;
    let length = check_link_range(start, end, size)?;

    // The bytes of a link never pass through this process: the fleet
    // counter is neither asked nor moved
    let fleet = FleetStep::Skip;
    let Prechecked {
        limits,
        head: stored,
    } = precheck_dm_range(db, &blob, &user.id, &device_id, length, now, fleet).await?;

    // The link is signed on the store's clock. More than 30 s between that
    // clock and this one, or an answer without a `Date`, is a 500 here,
    // before anything is charged.
    let signed_at = link_store_now(clock.local_secs(), stored.store_date_unix)?;

    #[cfg(test)]
    tests::racing_request(db).await;

    // Charged by the length of the signed range, like the GET of it, and
    // never refunded: the atomic adds decide, and a device that released the
    // blob meanwhile is a miss
    charge_dm_chunked(db, &blob, &user.id, &device_id, length, now, &limits).await?;

    // Counted for the day's alert only; it refuses nothing
    let alert_mark = block.direct_alert_bytes_per_day;
    count_direct(db, length, unix_seconds(&now), alert_mark).await;

    // Signed for the chunked bucket, never for a bucket a row names. A
    // signing failure is a 500 and the range stays charged.
    let signer = LinkSigner::new(
        files.endpoint.as_str(),
        files.region.as_str(),
        block.download_signing_key_id.as_str(),
        block.download_signing_secret.as_str(),
    );
    let range = LinkOp::Get {
        start,
        end_inclusive: end,
    };
    let ttl_secs = block.link_ttl_secs;
    let link = sign_e2ee_link(
        &signer,
        bucket,
        LinkRoute::Dm,
        &blob.id,
        &stored_path,
        range,
        ttl_secs,
        signed_at,
    )?;

    Ok(BlobLinkResponse {
        url: link.expose().to_owned(),
        expires_in: ttl_secs,
    })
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
    use crate::e2ee_egress::tests::override_store_date;
    use crate::e2ee_upload::tests::{for_listed, override_block, switched_on};
    use crate::{ratelimits::AutumnRatelimits, AppState};
    use axum::middleware::from_fn_with_state;
    use futures::{future::BoxFuture, StreamExt};
    use revolt_config::{DirectAudience, E2eeAttachmentFeatures};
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

    /// The account row behind a signed-in test user. A session without one
    /// is refused, so a fixture that stores a session stores this too. Safe
    /// to call again for the same user
    pub(crate) async fn store_account(db: &Database, user_id: &str) {
        if db.fetch_account(user_id).await.is_ok() {
            return;
        }
        let address = format!("{}@example.com", user_id.to_lowercase());
        let account: revolt_database::Account = serde_json::from_value(serde_json::json!({
            "_id": user_id,
            "email": address,
            "email_normalised": address,
            "password": "x",
            "disabled": false,
            "verification": { "status": "Verified" },
            "mfa": { "totp_token": { "status": "Disabled" } },
        }))
        .expect("test account");
        db.insert_account(&account).await.unwrap();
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
                store_account(&db, &session.user_id).await;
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
                store_account(&db, &session.user_id).await;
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
                store_account(&db, &session.user_id).await;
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

    // -----------------------------------------------------------------
    // Phase 4 slice 3b: the download link, and the proxied GET beside it.
    // Every seam here is thread-local, and `with_db` runs the body on the
    // test's own current-thread runtime. A link on the fixed clock holds
    // `override_store_date`, which puts the store on that clock too.
    // -----------------------------------------------------------------

    const MIB: u64 = 1_048_576;

    /// A bucket name no row of these tests is stored in
    const OTHER_BUCKET: &str = "autumn-e2ee-chunked-elsewhere";

    /// The block switched on with direct download for everyone. Links are
    /// signed for the scratch bucket with the dev store's own credential, so
    /// the store accepts them.
    async fn direct_block() -> E2eeAttachmentFeatures {
        let s3 = config().await.files.s3;
        let mut block = switched_on();
        block.download_transfer = TransferMode::Direct;
        block.direct_audience = DirectAudience::Everyone;
        block.chunked_bucket = TEST_BUCKET.to_string();
        block.download_signing_key_id = s3.access_key_id;
        block.download_signing_secret = s3.secret_access_key;
        assert!(block.signing_faults().is_empty());
        assert!(block.is_enabled(), "{}", block.startup_report());
        assert_eq!(block.link_ttl_secs, 60);
        block
    }

    /// `direct_block` with the recipient day budget and the fleet cap given
    async fn direct_block_with(recipient: u64, fleet: u64) -> E2eeAttachmentFeatures {
        let mut block = direct_block().await;
        block.recipient_egress_bytes_per_day = recipient;
        block.e2ee_egress_bytes_per_day = fleet;
        assert!(block.is_enabled(), "{}", block.startup_report());
        block
    }

    /// A link answer a test may print: never the link itself
    struct Linked {
        url: String,
        expires_in: u32,
    }

    impl std::fmt::Debug for Linked {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Linked(<redacted>)")
        }
    }

    /// The link route at `now_secs`, for the inclusive range `start..=end`
    async fn link_at(
        db: &Database,
        (user, session): &(User, Session),
        blob_id: &str,
        start: u64,
        end: u64,
        now_secs: i64,
    ) -> Result<Linked> {
        let BlobLinkResponse { url, expires_in } =
            link_blob_at(db, user, session, blob_id, start, end, at(now_secs)).await?;

        Ok(Linked { url, expires_in })
    }

    /// The value of one query parameter of a link, as it is written there
    fn link_param<'a>(url: &'a str, name: &str) -> Option<&'a str> {
        let (_, query) = url.split_once('?')?;
        query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value)
    }

    async fn direct_bytes(db: &Database, day: i32) -> i64 {
        db.fetch_e2ee_day_bytes(E2eeDayScope::Direct, None, day)
            .await
            .unwrap()
    }

    #[track_caller]
    fn assert_direct_disabled<T: std::fmt::Debug>(result: Result<T>) {
        match result {
            Err(error)
                if matches!(
                    &error.error_type,
                    ErrorType::FeatureDisabled { feature } if feature == "e2ee_direct"
                ) => {}
            other => panic!("expected FeatureDisabled e2ee_direct, got {other:?}"),
        }
    }

    #[track_caller]
    fn assert_invalid_operation<T: std::fmt::Debug>(result: Result<T>) {
        match result {
            Err(error) if matches!(error.error_type, ErrorType::InvalidOperation) => {}
            other => panic!("expected InvalidOperation, got {other:?}"),
        }
    }

    #[track_caller]
    fn assert_not_authenticated<T: std::fmt::Debug>(result: Result<T>) {
        match result {
            Err(error) if matches!(error.error_type, ErrorType::NotAuthenticated) => {}
            other => panic!("expected NotAuthenticated, got {other:?}"),
        }
    }

    /// Take back a staged race nothing reached; whether there was one
    fn unstage_race() -> bool {
        RACE.with(|slot| slot.borrow_mut().take().is_some())
    }

    /// Stage a race that does nothing: `race_pending()` then tells whether
    /// a request got as far as the hook in front of its charge
    fn stage_marker() {
        stage_race(|_db| async move {});
    }

    /// A chunked row of Alice's device 1 that says it holds `size` bytes,
    /// at its canonical key, over a small stand-in object. The link route
    /// reads the size from the row and asks the store only whether the
    /// object is there, so a test of the range rule or of the charges needs
    /// no object of that size. Never fetch through a link made for one.
    async fn sized_row(db: &Database, size: u64, recipients: &[(&str, u32)]) -> E2EEBlob {
        let mut blob = blob(TEST_BUCKET, recipients);
        blob.size = size as i64;
        blob.path = Some(format!("e2ee_chunked/{}", blob.id));
        blob.chunked = true;
        put_raw_object(&blob.object_path(), b"stand-in object").await;
        db.insert_e2ee_blob(&blob).await.unwrap();
        blob
    }

    /// A chunked row at its canonical key in `bucket_id`, with no object
    async fn row_without_object(
        db: &Database,
        bucket_id: &str,
        size: u64,
        recipients: &[(&str, u32)],
    ) -> E2EEBlob {
        let mut blob = blob(bucket_id, recipients);
        blob.size = size as i64;
        blob.path = Some(format!("e2ee_chunked/{}", blob.id));
        blob.chunked = true;
        db.insert_e2ee_blob(&blob).await.unwrap();
        blob
    }

    /// (this device's served, the sender's day, the recipient's own day,
    /// the direct day) on `DAY`, for a blob of Alice's
    async fn charged(
        db: &Database,
        blob: &E2EEBlob,
        user_id: &str,
        n: u32,
    ) -> (i64, i64, i64, i64) {
        (
            served(db, blob, user_id, n).await,
            sender_bytes(db, ALICE, DAY).await,
            recipient_bytes(db, user_id, DAY).await,
            direct_bytes(db, DAY).await,
        )
    }

    /// One GET of a store link over a plain socket: (status, lowercased
    /// head, body)
    async fn store_get(url: &str, range: Option<&str>) -> (u16, String, Vec<u8>) {
        let rest = url
            .strip_prefix("http://")
            .expect("setup: the dev store is reached over plain http");
        let (authority, path) = rest.split_once('/').expect("a path");

        let mut request =
            format!("GET /{path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n");
        if let Some(range) = range {
            request.push_str(&format!("Range: {range}\r\n"));
        }
        request.push_str("\r\n");

        let mut stream = tokio::net::TcpStream::connect(authority).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();

        let split = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("a response head");
        let head = String::from_utf8_lossy(&raw[..split]).to_lowercase();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, head, raw[split + 4..].to_vec())
    }

    #[test]
    fn link_range_rule() {
        assert_eq!(LINK_MAX_RANGE_BYTES, 33_554_432);
        assert_eq!(LINK_MIN_RANGE_BYTES, 1_048_576);
        let size = 100 * MIB;

        // (start, end) -> the length
        for (start, end, length) in [
            (0, MIB - 1, MIB),
            (0, 32 * MIB - 1, 32 * MIB),
            (5, MIB + 4, MIB),
            (68 * MIB, size - 1, 32 * MIB),
            // What is left of the object is under the minimum
            (size - 1, size - 1, 1),
            (size - MIB + 1, size - 1, MIB - 1),
        ] {
            assert_eq!(
                check_link_range(start, end, size).unwrap(),
                length,
                "{start}-{end}"
            );
        }

        for (start, end) in [
            // Reversed, past the end, starting at the end
            (5, 2),
            (0, size),
            (size, size),
            (size, size + MIB),
            (0, u64::MAX),
            (u64::MAX, u64::MAX),
            // One byte over the cap, and the whole object
            (0, 32 * MIB),
            (0, size - 1),
            // Under the minimum while more of the object is left
            (0, 0),
            (0, MIB - 2),
            (size - MIB, size - 2),
            (size - 100, size - 2),
        ] {
            assert_invalid_operation(check_link_range(start, end, size));
        }

        // An object under the minimum is linked to its end, from anywhere
        assert_eq!(check_link_range(0, 999, 1_000).unwrap(), 1_000);
        assert_eq!(check_link_range(500, 999, 1_000).unwrap(), 500);
        assert_invalid_operation(check_link_range(0, 998, 1_000));
        assert_invalid_operation(check_link_range(0, 1_000, 1_000));
        // No object has no range
        assert_invalid_operation(check_link_range(0, 0, 0));
    }

    /// Gate 1: a link is charged by its signed range, `end - start + 1`, to
    /// the device, the sender's day and, for bytes the device was served
    /// before, the recipient's own day, and it is counted on the direct
    /// day. The answer is a link to the blob's own object, signed for the
    /// `range` header at the store's time, for `link_ttl_secs`.
    #[tokio::test]
    async fn link_charges_by_signed_range() {
        with_db(true, |db| async move {
            let _block = override_block(direct_block().await);
            let _date = override_store_date(Some(NOW_SECS));
            let bob = sign_in(&db, BOB, &device(1)).await;
            let size = 3 * MIB + 17;
            let blob = sized_row(&db, size, &[(BOB, 1)]).await;
            let whole = size as i64;
            let mib = MIB as i64;

            let endpoint = config().await.files.s3.endpoint;
            let object = format!(
                "{}/{TEST_BUCKET}/e2ee_chunked/{}?",
                endpoint.trim_end_matches('/'),
                blob.id
            );

            // (start, end, served, sender, recipient): direct equals served
            for (start, end, served_after, sender, recipient) in [
                // The shortest link there is while more is left
                (0, MIB - 1, mib, mib, 0),
                (MIB, 3 * MIB - 1, 3 * mib, 3 * mib, 0),
                // The tail: 17 bytes, not a megabyte and not the size
                (3 * MIB, size - 1, whole, whole, 0),
                // Asked again: the recipient's own
                (7, MIB + 6, whole + mib, whole, mib),
            ] {
                let linked = link_at(&db, &bob, &blob.id, start, end, NOW_SECS)
                    .await
                    .unwrap();
                assert_eq!(
                    charged(&db, &blob, BOB, 1).await,
                    (served_after, sender, recipient, served_after),
                    "{start}-{end}"
                );

                assert_eq!(linked.expires_in, 60);
                assert!(linked.url.starts_with(&object), "{start}-{end}");
                assert_eq!(link_param(&linked.url, "X-Amz-Expires"), Some("60"));
                assert_eq!(
                    link_param(&linked.url, "X-Amz-SignedHeaders"),
                    Some("host%3Brange")
                );
                // Signed at the store's time
                assert_eq!(
                    link_param(&linked.url, "X-Amz-Date"),
                    Some("20261201T120000Z")
                );
                assert_eq!(
                    link_param(&linked.url, "X-Amz-Signature").map(str::len),
                    Some(64)
                );
            }

            // Nothing lands on another day, on the sender as a recipient,
            // or on the fleet
            assert_eq!(sender_bytes(&db, ALICE, DAY + 1).await, 0);
            assert_eq!(recipient_bytes(&db, ALICE, DAY).await, 0);
            assert_eq!(direct_bytes(&db, DAY + 1).await, 0);
            assert_no_fleet_counter(&db, DAY).await;

            discard(&blob).await;
        })
        .await;
    }

    /// Gate 1, against the dev store on the real clock: the route's answer
    /// is `private, no-store`, and the store serves the link's own range
    /// and refuses every other request made with it
    #[tokio::test]
    async fn link_serves_exactly_the_signed_range() {
        with_db(true, |db| async move {
            let _block = override_block(direct_block().await);
            let bob = sign_in(&db, BOB, &device(1)).await;
            let bytes = pseudo_random(2 * MIB as usize + 17, 43);
            let blob = chunked_blob(&db, &bytes, &[(BOB, 1)]).await;
            let (start, end) = (MIB - 5, 2 * MIB + 9);

            let response = link_blob(
                State(db.clone()),
                bob.0.clone(),
                bob.1.clone(),
                Path(blob.id.clone()),
                Json(BlobLinkRequest { start, end }),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response
                    .headers()
                    .get(header::CACHE_CONTROL)
                    .map(|value| value.to_str().unwrap()),
                Some("private, no-store")
            );
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let answer: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let fields = answer.as_object().expect("an object");
            assert_eq!(fields.len(), 2, "url and expires_in only");
            assert_eq!(answer["expires_in"], 60);
            let url = answer["url"].as_str().expect("a link").to_string();
            assert_eq!(served(&db, &blob, BOB, 1).await, (end - start + 1) as i64);

            // The signed range, and only it
            let range = format!("bytes={start}-{end}");
            let (status, head, body) = store_get(&url, Some(&range)).await;
            assert_eq!(status, 206, "the store refused the link's own range");
            assert!(body[..] == bytes[start as usize..=end as usize]);
            assert!(head.contains("cache-control: no-store"), "{head}");
            assert!(
                head.contains("content-type: application/octet-stream"),
                "{head}"
            );
            assert!(head.contains("content-disposition: attachment"), "{head}");

            // Another range, the whole object, and no range at all
            for other in [
                Some(format!("bytes={start}-{}", end + 1)),
                Some("bytes=0-9".to_string()),
                Some(format!("bytes=0-{}", bytes.len() - 1)),
                None,
            ] {
                let (status, _, body) = store_get(&url, other.as_deref()).await;
                assert!((400..500).contains(&status), "{other:?}: {status}");
                assert!(
                    !body.windows(64).any(|window| *window == bytes[..64]),
                    "{other:?}"
                );
            }

            discard(&blob).await;
        })
        .await;
    }

    /// Gate 1 (mutation 1): a device that released the blob gets the 404
    /// of a missing blob from the link route, before the range rule, the
    /// bucket answer, the budgets and the store, while the same user's
    /// other device is still given links
    #[tokio::test]
    async fn link_released_device_404() {
        with_db(true, |db| async move {
            let _block = override_block(direct_block().await);
            let _date = override_store_date(Some(NOW_SECS));
            let bob_1 = sign_in(&db, BOB, &device(1)).await;
            let bob_2 = sign_in(&db, BOB, &device(2)).await;
            let size = 2 * MIB;
            let blob = sized_row(&db, size, &[(BOB, 1), (BOB, 2)]).await;
            let mib = MIB as i64;

            // Control: before its release the device is given a link
            link_at(&db, &bob_1, &blob.id, 0, MIB - 1, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(charged(&db, &blob, BOB, 1).await, (mib, mib, 0, mib));
            assert_eq!(
                ack(&db, &bob_1, &blob.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );

            stage_marker();
            for (start, end) in [(0, MIB - 1), (MIB, size - 1), (size - 1, size - 1)] {
                assert_not_found(link_at(&db, &bob_1, &blob.id, start, end, NOW_SECS).await);
            }
            // Not even the range rule: these are a 400 to a device that has
            // not released, and tell the size apart
            for (start, end) in [(5, 2), (0, size), (0, 9), (size + 5, size + 9)] {
                assert_not_found(link_at(&db, &bob_1, &blob.id, start, end, NOW_SECS).await);
                assert_invalid_operation(
                    link_at(&db, &bob_2, &blob.id, start, end, NOW_SECS).await,
                );
            }
            {
                // Nor the bucket answer an admitted device gets
                let mut elsewhere = direct_block().await;
                elsewhere.chunked_bucket = OTHER_BUCKET.to_string();
                let _elsewhere = override_block(elsewhere);
                assert_not_found(link_at(&db, &bob_1, &blob.id, 0, MIB - 1, NOW_SECS).await);
                assert_invalid_operation(
                    link_at(&db, &bob_2, &blob.id, 0, MIB - 1, NOW_SECS).await,
                );
            }
            let _block = override_block(direct_block().await);

            // None of it was charged or got as far as the charge
            assert!(unstage_race(), "a refused link reached its charge");
            assert_eq!(charged(&db, &blob, BOB, 1).await, (mib, mib, 0, mib));
            assert_eq!(served(&db, &blob, BOB, 2).await, 0);

            // The device that has not released is still given links
            link_at(&db, &bob_2, &blob.id, MIB, size - 1, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(served(&db, &blob, BOB, 2).await, mib);
            assert_eq!(direct_bytes(&db, DAY).await, 2 * mib);

            discard(&blob).await;
        })
        .await;
    }

    /// Gate 1: an outsider, a recipient's unlisted device, a missing blob
    /// and every one-shot blob get the same 404 from the link route, and a
    /// session bound to no device is refused before the lookup. Nothing is
    /// charged, marked or counted.
    #[tokio::test]
    async fn link_outsider_and_one_shot_404() {
        with_db(true, |db| async move {
            let _block = override_block(direct_block().await);
            let _date = override_store_date(Some(NOW_SECS));
            // Mallory's device id is one Bob has listed
            let mallory = sign_in(&db, MALLORY, &device(1)).await;
            let bob = sign_in(&db, BOB, &device(1)).await;
            let bob_unlisted = sign_in(&db, BOB, &device(2)).await;
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let chunked = sized_row(&db, 2 * MIB, &[(BOB, 1)]).await;
            let one_shot = stored_blob(&db, &[(BOB, 1)]).await;
            let missing = ulid::Ulid::new().to_string();
            let last = CIPHERTEXT.len() as u64 - 1;

            stage_marker();
            // The uploader is no recipient device either
            for caller in [&mallory, &bob_unlisted, &alice] {
                for (id, end) in [(&chunked.id, MIB - 1), (&one_shot.id, last), (&missing, 0)] {
                    assert_not_found(link_at(&db, caller, id, 0, end, NOW_SECS).await);
                    // The same 404 whatever the range
                    assert_not_found(link_at(&db, caller, id, 5, 2, NOW_SECS).await);
                }
            }
            // A listed device of a one-shot blob, and a blob that is gone
            assert_not_found(link_at(&db, &bob, &one_shot.id, 0, last, NOW_SECS).await);
            assert_not_found(link_at(&db, &bob, &missing, 0, MIB - 1, NOW_SECS).await);

            let web = (alice.0.clone(), session(ALICE, "web"));
            let borrowed = (mallory.0.clone(), alice.1.clone());
            for caller in [&web, &borrowed] {
                for id in [&chunked.id, &one_shot.id, &missing] {
                    assert_not_authenticated(link_at(&db, caller, id, 0, MIB - 1, NOW_SECS).await);
                }
            }

            assert!(unstage_race(), "a refused link reached its charge");
            for blob in [&chunked, &one_shot] {
                assert!(fetched_by(&db, blob).await.is_empty());
                assert!(object_exists(blob).await);
                assert_eq!(served(&db, blob, BOB, 1).await, 0);
            }
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, 0);
            assert_eq!(direct_bytes(&db, DAY).await, 0);

            // Control: the listed device is given a link to the chunked
            // blob, and the one-shot blob is still served by its GET
            link_at(&db, &bob, &chunked.id, 0, MIB - 1, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(direct_bytes(&db, DAY).await, MIB as i64);
            assert_eq!(fetch(&db, &bob, &one_shot.id).await.unwrap(), CIPHERTEXT);
            assert_gone(&db, &one_shot).await;

            discard(&chunked).await;
        })
        .await;
    }

    /// Gate 4 (mutation 11): a one-shot blob has no link, for its own
    /// recipient device and whatever its row says about its path. The
    /// answer is the 404 of a missing blob, not the proxied-route hint an
    /// odd path would get, and the blob is neither marked nor charged.
    #[tokio::test]
    async fn dm_link_one_shot_404() {
        with_db(true, |db| async move {
            let _block = override_block(direct_block().await);
            let _date = override_store_date(Some(NOW_SECS));
            let bob = sign_in(&db, BOB, &device(1)).await;
            let last = CIPHERTEXT.len() as u64 - 1;

            // As the one-shot route stores it: at the legacy key
            let one_shot = stored_blob(&db, &[(BOB, 1)]).await;
            assert!(!one_shot.chunked && one_shot.path.is_none());
            assert_eq!(one_shot.bucket_id, TEST_BUCKET);

            // A row that is not chunked but sits at a chunked key, object
            // and all: only the `chunked` flag stands between it and a link
            let mut at_chunked_key = blob(TEST_BUCKET, &[(BOB, 1)]);
            at_chunked_key.size = 2 * MIB as i64;
            at_chunked_key.path = Some(format!("e2ee_chunked/{}", at_chunked_key.id));
            put_raw_object(&at_chunked_key.object_path(), b"stand-in object").await;
            db.insert_e2ee_blob(&at_chunked_key).await.unwrap();

            stage_marker();
            for (start, end) in [(0, last), (0, 0), (5, 2)] {
                assert_not_found(link_at(&db, &bob, &one_shot.id, start, end, NOW_SECS).await);
            }
            for (start, end) in [(0, MIB - 1), (MIB, 2 * MIB - 1), (5, 2)] {
                assert_not_found(
                    link_at(&db, &bob, &at_chunked_key.id, start, end, NOW_SECS).await,
                );
            }
            assert!(unstage_race(), "a refused link reached its charge");
            for row in [&one_shot, &at_chunked_key] {
                assert!(fetched_by(&db, row).await.is_empty());
                assert!(object_exists(row).await);
                assert_eq!(served(&db, row, BOB, 1).await, 0);
            }
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, 0);
            assert_eq!(direct_bytes(&db, DAY).await, 0);

            // Control: the same device is given a link to a chunked blob,
            // and the one-shot blob is served and released by its GET
            let chunked = sized_row(&db, 2 * MIB, &[(BOB, 1)]).await;
            link_at(&db, &bob, &chunked.id, 0, MIB - 1, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(direct_bytes(&db, DAY).await, MIB as i64);
            assert_eq!(fetch(&db, &bob, &one_shot.id).await.unwrap(), CIPHERTEXT);
            assert_gone(&db, &one_shot).await;

            for left in [&at_chunked_key, &chunked] {
                discard(left).await;
            }
        })
        .await;
    }

    /// Gate 1 (F15, mutation 3): links count toward the device's four
    /// passes like GETs do. Past them the answer is the GET's 429, nothing
    /// more is charged or counted, and the user's other device has a count
    /// of its own. A link that passed the check can still lose at the
    /// charge.
    #[tokio::test]
    async fn link_429_at_4x_served() {
        with_db(true, |db| async move {
            let _block = override_block(direct_block().await);
            let _date = override_store_date(Some(NOW_SECS));
            let bob_1 = sign_in(&db, BOB, &device(1)).await;
            let bob_2 = sign_in(&db, BOB, &device(2)).await;
            let size = 2 * MIB;
            let whole = size as i64;

            let mut blob = blob(TEST_BUCKET, &[(BOB, 1), (BOB, 2)]);
            blob.size = whole;
            blob.path = Some(format!("e2ee_chunked/{}", blob.id));
            blob.chunked = true;
            blob.expires_at = Some(at(NOW_SECS + 3_600));
            put_raw_object(&blob.object_path(), b"stand-in object").await;
            db.insert_e2ee_blob(&blob).await.unwrap();
            assert_eq!(blob.served_cap(), 4 * whole);

            for pass in 1..=4 {
                link_at(&db, &bob_1, &blob.id, 0, size - 1, NOW_SECS)
                    .await
                    .unwrap();
                assert_eq!(
                    served(&db, &blob, BOB, 1).await,
                    pass * whole,
                    "pass {pass}"
                );
                assert_eq!(direct_bytes(&db, DAY).await, pass * whole, "pass {pass}");
            }

            // The fifth pass, a megabyte of one, and its last byte
            for (start, end) in [(0, size - 1), (0, MIB - 1), (size - 1, size - 1)] {
                let refused = link_at(&db, &bob_1, &blob.id, start, end, NOW_SECS).await;
                assert_eq!(retry_after_of(refused), 3_600, "{start}-{end}");
            }
            // The proxied GET says the same
            let refused = get_at(&db, &bob_1, &blob.id, Some("bytes=0-0"), NOW_SECS).await;
            assert_eq!(retry_after_of(refused), 3_600);
            assert_eq!(served(&db, &blob, BOB, 1).await, 4 * whole);
            assert_eq!(direct_bytes(&db, DAY).await, 4 * whole);

            // The other device counts for itself, to the byte
            for _ in 0..3 {
                link_at(&db, &bob_2, &blob.id, 0, size - 1, NOW_SECS)
                    .await
                    .unwrap();
            }
            link_at(&db, &bob_2, &blob.id, 0, size - 2, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(served(&db, &blob, BOB, 2).await, 4 * whole - 1);
            let refused = link_at(&db, &bob_2, &blob.id, 0, MIB - 1, NOW_SECS).await;
            assert_eq!(retry_after_of(refused), 3_600);
            link_at(&db, &bob_2, &blob.id, size - 1, size - 1, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(served(&db, &blob, BOB, 2).await, 4 * whole);
            assert_eq!(direct_bytes(&db, DAY).await, 8 * whole);

            // The charge decides: the check sees room for the last pass,
            // another request of the same device takes it first, and this
            // link is refused with nothing counted
            let plain = sized_row(&db, size, &[(BOB, 1)]).await;
            for _ in 0..3 {
                link_at(&db, &bob_1, &plain.id, 0, size - 1, NOW_SECS)
                    .await
                    .unwrap();
            }
            stage_race({
                let id = plain.id.clone();
                move |db| async move {
                    db.charge_e2ee_blob_served(&id, BOB, &device(1), whole, 4 * whole)
                        .await
                        .unwrap();
                }
            });
            let refused = link_at(&db, &bob_1, &plain.id, 0, size - 1, NOW_SECS).await;
            assert_eq!(retry_after_of(refused), 86_400);
            assert!(!race_pending(), "the link never reached its charge");
            assert_eq!(served(&db, &plain, BOB, 1).await, 4 * whole);
            assert_eq!(direct_bytes(&db, DAY).await, 11 * whole);

            for left in [&blob, &plain] {
                discard(left).await;
            }
        })
        .await;
    }

    /// Gate 1 (M6): the bytes a device is linked to again are its own
    /// user's, not the sender's, and stop at that user's day budget, for
    /// links and GETs together, while an honest recipient is still given
    /// links to the same blob
    #[tokio::test]
    async fn link_m6_split() {
        with_db(true, |db| async move {
            let own_budget = 2 * MIB + MIB / 2;
            let _block = override_block(direct_block_with(own_budget, 1_000_000_000_000).await);
            let _date = override_store_date(Some(NOW_SECS));
            let hostile = [
                sign_in(&db, MALLORY, &device(1)).await,
                sign_in(&db, MALLORY, &device(2)).await,
            ];
            let honest = sign_in(&db, BOB, &device(1)).await;
            let size = MIB;
            let whole = size as i64;
            let own_budget = own_budget as i64;
            let blob = sized_row(&db, size, &[(MALLORY, 1), (MALLORY, 2), (BOB, 1)]).await;

            // Each device's first megabyte is the sender's
            for (n, device) in hostile.iter().enumerate() {
                link_at(&db, device, &blob.id, 0, size - 1, NOW_SECS)
                    .await
                    .unwrap();
                assert_eq!(sender_bytes(&db, ALICE, DAY).await, (n as i64 + 1) * whole);
                assert_eq!(recipient_bytes(&db, MALLORY, DAY).await, 0);
            }

            // Everything after that is the hostile user's own
            for (n, device) in hostile.iter().enumerate() {
                link_at(&db, device, &blob.id, 0, size - 1, NOW_SECS)
                    .await
                    .unwrap();
                assert_eq!(sender_bytes(&db, ALICE, DAY).await, 2 * whole);
                assert_eq!(
                    recipient_bytes(&db, MALLORY, DAY).await,
                    (n as i64 + 1) * whole
                );
            }
            // Two of two and a half megabytes used: another does not fit
            let refused = link_at(&db, &hostile[0], &blob.id, 0, size - 1, NOW_SECS).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
            assert_eq!(served(&db, &blob, MALLORY, 1).await, 2 * whole);
            // The half that is left does, to the byte, and then nothing
            link_at(&db, &hostile[0], &blob.id, MIB / 2, size - 1, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(recipient_bytes(&db, MALLORY, DAY).await, own_budget);
            for device in &hostile {
                let refused = link_at(&db, device, &blob.id, size - 1, size - 1, NOW_SECS).await;
                assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
                // One budget for both routes
                let refused = get_at(&db, device, &blob.id, Some("bytes=0-0"), NOW_SECS).await;
                assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
            }
            assert_eq!(recipient_bytes(&db, MALLORY, DAY).await, own_budget);
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, 2 * whole);
            let linked = 4 * whole + whole / 2;
            assert_eq!(direct_bytes(&db, DAY).await, linked);

            // The honest recipient is not held back, first pass or repeat
            link_at(&db, &honest, &blob.id, 0, size - 1, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, 3 * whole);
            assert_eq!(recipient_bytes(&db, BOB, DAY).await, 0);
            link_at(&db, &honest, &blob.id, size - 100, size - 1, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(recipient_bytes(&db, BOB, DAY).await, 100);
            assert_eq!(sender_bytes(&db, ALICE, DAY).await, 3 * whole);
            assert_eq!(recipient_bytes(&db, MALLORY, DAY).await, own_budget);
            assert_eq!(direct_bytes(&db, DAY).await, linked + whole + 100);

            discard(&blob).await;
        })
        .await;
    }

    /// Gate 1: a row whose object is missing is the 404 of a missing blob,
    /// and nothing is charged or counted for it
    #[tokio::test]
    async fn link_missing_object_404_uncharged() {
        with_db(true, |db| async move {
            let _block = override_block(direct_block().await);
            let _date = override_store_date(Some(NOW_SECS));
            ensure_bucket().await;
            let bob = sign_in(&db, BOB, &device(1)).await;
            let size = 2 * MIB;
            let orphan = row_without_object(&db, TEST_BUCKET, size, &[(BOB, 1)]).await;
            assert!(!object_exists(&orphan).await, "setup: no object");

            stage_marker();
            for (start, end) in [(0, MIB - 1), (0, size - 1), (size - 1, size - 1)] {
                assert_not_found(link_at(&db, &bob, &orphan.id, start, end, NOW_SECS).await);
            }
            assert!(unstage_race(), "a refused link reached its charge");
            assert_eq!(charged(&db, &orphan, BOB, 1).await, (0, 0, 0, 0));
            // The row is still there for the sweep
            assert!(db.fetch_e2ee_blob(&orphan.id).await.is_ok());

            // Control: the same request for a row with its object is
            // charged
            let stored = sized_row(&db, size, &[(BOB, 1)]).await;
            link_at(&db, &bob, &stored.id, 0, MIB - 1, NOW_SECS)
                .await
                .unwrap();
            let mib = MIB as i64;
            assert_eq!(charged(&db, &stored, BOB, 1).await, (mib, mib, 0, mib));

            db.delete_e2ee_blob(&orphan.id).await.unwrap();
            discard(&stored).await;
        })
        .await;
    }

    /// Gate 1: a release that lands between a link's check and its charge
    /// is the 404 of a missing blob. Nothing is charged or counted, and
    /// the other device is unaffected.
    #[tokio::test]
    async fn link_device_released_between_check_and_charge_404() {
        with_db(true, |db| async move {
            let _block = override_block(direct_block().await);
            let _date = override_store_date(Some(NOW_SECS));
            let bob_2 = sign_in(&db, BOB, &device(2)).await;
            let bob_3 = sign_in(&db, BOB, &device(3)).await;
            let size = 2 * MIB;
            let raced = sized_row(&db, size, &[(BOB, 2), (BOB, 3)]).await;

            stage_race({
                let id = raced.id.clone();
                move |db| async move {
                    db.mark_e2ee_blob_fetched(&id, BOB, &device(2))
                        .await
                        .unwrap();
                }
            });
            assert_not_found(link_at(&db, &bob_2, &raced.id, 0, MIB - 1, NOW_SECS).await);
            assert!(!race_pending(), "the link never reached its charge");
            assert_eq!(charged(&db, &raced, BOB, 2).await, (0, 0, 0, 0));
            assert_eq!(
                fetched_by(&db, &raced).await,
                vec![(BOB.to_string(), device(2))]
            );

            // Control: with no release in between the same request is
            // charged, for the device that is still listed
            stage_marker();
            link_at(&db, &bob_3, &raced.id, 0, MIB - 1, NOW_SECS)
                .await
                .unwrap();
            assert!(!race_pending(), "the hook sits in front of the charge");
            let mib = MIB as i64;
            assert_eq!(charged(&db, &raced, BOB, 3).await, (mib, mib, 0, mib));

            discard(&raced).await;
        })
        .await;
    }

    /// Gate 2 (mutation 4): a range that is reversed, open, outside the
    /// blob or longer than 32 MiB is a 400. It reads no counter and no
    /// store, and charges nothing.
    #[tokio::test]
    async fn link_refuses_open_long_or_outside_range_uncharged() {
        with_db(true, |db| async move {
            let _block = override_block(direct_block().await);
            let _date = override_store_date(Some(NOW_SECS));
            ensure_bucket().await;
            let bob = sign_in(&db, BOB, &device(1)).await;
            let size = 40 * MIB;
            let cap = 32 * MIB;
            let blob = sized_row(&db, size, &[(BOB, 1)]).await;
            // No object: any store call for this row is a 404
            let orphan = row_without_object(&db, TEST_BUCKET, size, &[(BOB, 1)]).await;
            // The sender's day is spent: any budget check is a 429
            let spent = limits_for(ALICE).await.sender_bytes_per_day;
            fill_day(&db, E2eeDayScope::Sender, ALICE, DAY + 1, spent).await;
            let tomorrow = NOW_SECS + 86_400;

            stage_marker();
            for (start, end) in [
                // Reversed
                (5, 2),
                (size - 1, 0),
                // Outside the blob
                (size - MIB, size),
                (size, size),
                (size, size + MIB - 1),
                // Open-ended
                (0, u64::MAX),
                (size - MIB, u64::MAX),
                // Long: one byte over the cap, and the whole blob
                (0, cap),
                (MIB, MIB + cap),
                (0, size - 1),
            ] {
                for row in [&blob, &orphan] {
                    for now_secs in [NOW_SECS, tomorrow] {
                        assert_invalid_operation(
                            link_at(&db, &bob, &row.id, start, end, now_secs).await,
                        );
                    }
                }
            }
            assert!(unstage_race(), "a refused link reached its charge");
            for row in [&blob, &orphan] {
                assert_eq!(charged(&db, row, BOB, 1).await, (0, 0, 0, 0));
            }
            assert_eq!(direct_bytes(&db, DAY + 1).await, 0);

            // Control: the same rows do reach the store and the budgets
            // with a range inside the rule
            assert_not_found(link_at(&db, &bob, &orphan.id, 0, cap - 1, NOW_SECS).await);
            let refused = link_at(&db, &bob, &blob.id, 0, cap - 1, tomorrow).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);

            // Control: exactly the cap is signed and charged, from the
            // start and to the end of the blob
            let cap_bytes = cap as i64;
            link_at(&db, &bob, &blob.id, 0, cap - 1, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(
                charged(&db, &blob, BOB, 1).await,
                (cap_bytes, cap_bytes, 0, cap_bytes)
            );
            link_at(&db, &bob, &blob.id, size - cap, size - 1, NOW_SECS)
                .await
                .unwrap();
            assert_eq!(served(&db, &blob, BOB, 1).await, 2 * cap_bytes);

            db.delete_e2ee_blob(&orphan.id).await.unwrap();
            discard(&blob).await;
        })
        .await;
    }

    /// Gate 2 (mutation 4): a range under 1 MiB is a 400 unless it runs to
    /// the end of the blob. It reads no counter and no store, and charges
    /// nothing.
    #[tokio::test]
    async fn link_refuses_sub_minimum_range_uncharged() {
        with_db(true, |db| async move {
            let _block = override_block(direct_block().await);
            let _date = override_store_date(Some(NOW_SECS));
            ensure_bucket().await;
            let bob = sign_in(&db, BOB, &device(1)).await;
            let size = 3 * MIB + 17;
            let blob = sized_row(&db, size, &[(BOB, 1)]).await;
            let orphan = row_without_object(&db, TEST_BUCKET, size, &[(BOB, 1)]).await;
            let small = sized_row(&db, 1_000, &[(BOB, 1)]).await;

            stage_marker();
            for (start, end) in [
                (0, 0),
                (0, 99),
                (0, MIB - 2),
                (MIB, 2 * MIB - 2),
                // Near the end, but not to it
                (size - 100, size - 2),
                (3 * MIB, size - 2),
                (size - 2, size - 2),
            ] {
                for row in [&blob, &orphan] {
                    assert_invalid_operation(
                        link_at(&db, &bob, &row.id, start, end, NOW_SECS).await,
                    );
                }
            }
            // A blob under the minimum: only a range to its end
            for (start, end) in [(0, 0), (0, 998), (500, 998)] {
                assert_invalid_operation(link_at(&db, &bob, &small.id, start, end, NOW_SECS).await);
            }
            assert!(unstage_race(), "a refused link reached its charge");
            for row in [&blob, &orphan, &small] {
                assert_eq!(charged(&db, row, BOB, 1).await, (0, 0, 0, 0));
            }

            // Control: the same row does reach the store with a range
            // inside the rule
            assert_not_found(link_at(&db, &bob, &orphan.id, 0, MIB - 1, NOW_SECS).await);

            // Control: exactly the minimum, and anything that runs to the
            // end, is signed and charged by its own length
            let mut total = 0;
            for (start, end) in [
                (0, MIB - 1),
                (MIB + 3, 2 * MIB + 2),
                (size - 100, size - 1),
                (size - 1, size - 1),
            ] {
                link_at(&db, &bob, &blob.id, start, end, NOW_SECS)
                    .await
                    .unwrap();
                total += (end - start + 1) as i64;
                assert_eq!(served(&db, &blob, BOB, 1).await, total, "{start}-{end}");
            }
            assert_eq!(total, 2 * MIB as i64 + 101);
            for (start, end, total) in [(0, 999, 1_000), (500, 999, 1_500), (999, 999, 1_501)] {
                link_at(&db, &bob, &small.id, start, end, NOW_SECS)
                    .await
                    .unwrap();
                assert_eq!(served(&db, &small, BOB, 1).await, total, "{start}-{end}");
            }

            db.delete_e2ee_blob(&orphan.id).await.unwrap();
            for left in [&blob, &small] {
                discard(left).await;
            }
        })
        .await;
    }

    /// Gate 3 (mutation 5): a link neither writes the fleet counter nor
    /// asks it. With the fleet at its cap a link is still signed and the
    /// cap alert is not claimed, while the proxied GET of the same blob is
    /// refused by that counter.
    #[tokio::test]
    async fn link_never_reads_or_writes_fleet() {
        with_db(true, |db| async move {
            let cap: i64 = 1_000;
            let _block = override_block(direct_block_with(50_000_000_000, cap as u64).await);
            let bob = sign_in(&db, BOB, &device(1)).await;
            let size = 2 * MIB;
            let mib = MIB as i64;
            let blob = sized_row(&db, size, &[(BOB, 1)]).await;

            // Never written: a day of links leaves no fleet counter
            {
                let _date = override_store_date(Some(NOW_SECS));
                for (start, end) in [(0, MIB - 1), (MIB, size - 1), (0, size - 1)] {
                    link_at(&db, &bob, &blob.id, start, end, NOW_SECS)
                        .await
                        .unwrap();
                }
            }
            assert_no_fleet_counter(&db, DAY).await;
            // Control: those links were counted, on the direct day
            assert_eq!(direct_bytes(&db, DAY).await, 4 * mib);
            assert_eq!(served(&db, &blob, BOB, 1).await, 4 * mib);

            // Never asked: the next day the fleet is over its cap
            let tomorrow = NOW_SECS + 86_400;
            db.add_e2ee_day_bytes(E2eeDayScope::Fleet, None, DAY + 1, cap + 1, None)
                .await
                .unwrap();
            {
                let _date = override_store_date(Some(tomorrow));
                link_at(&db, &bob, &blob.id, 0, MIB - 1, tomorrow)
                    .await
                    .unwrap();
            }
            assert_eq!(served(&db, &blob, BOB, 1).await, 5 * mib);
            assert_eq!(direct_bytes(&db, DAY + 1).await, mib);
            assert_eq!(fleet_bytes(&db, DAY + 1).await, cap + 1);
            // The link did not raise the cap alert: it is still there to
            // be claimed
            assert!(
                db.claim_e2ee_fleet_alert(DAY + 1, true, 0).await.unwrap(),
                "the link claimed the fleet alert"
            );

            // Control: that counter does refuse the proxied GET
            let refused = get_at(&db, &bob, &blob.id, Some("bytes=0-0"), tomorrow).await;
            assert_eq!(retry_after_of(refused), TO_MIDNIGHT);
            assert_eq!(served(&db, &blob, BOB, 1).await, 5 * mib);

            discard(&blob).await;
        })
        .await;
    }

    /// Gate 3 (mutation 5): the proxied GET still asks the fleet counter,
    /// whatever the download switch says. At the cap it is a 429 that
    /// charges nothing, while a link to the same blob is signed.
    #[tokio::test]
    async fn proxied_get_still_checks_fleet() {
        with_db(true, |db| async move {
            let cap = 2 * SIZE as i64;
            let bob = sign_in(&db, BOB, &device(1)).await;
            let bytes = pseudo_random(SIZE, 44);
            let size = SIZE as i64;

            let proxied = block_with(50_000_000_000, cap as u64);
            assert_eq!(proxied.download_transfer, TransferMode::Proxied);
            let direct = direct_block_with(50_000_000_000, cap as u64).await;
            for (n, block) in [proxied, direct].into_iter().enumerate() {
                let links = block.download_transfer == TransferMode::Direct;
                let _block = override_block(block);
                // Two days of its own for each block
                let day = DAY + 2 * n as i32;
                let now_secs = NOW_SECS + 2 * n as i64 * 86_400;
                let _date = override_store_date(Some(now_secs));
                let blob = chunked_blob(&db, &bytes, &[(BOB, 1)]).await;

                // Under the cap the GET is served and counted as sent
                let (status, body) = get_at(&db, &bob, &blob.id, None, now_secs).await.unwrap();
                assert_eq!(status, StatusCode::OK);
                assert!(body == bytes);
                assert_eq!(fleet_bytes(&db, day).await, size);
                let (status, _) = get_at(&db, &bob, &blob.id, None, now_secs).await.unwrap();
                assert_eq!(status, StatusCode::OK);
                assert_eq!(fleet_bytes(&db, day).await, cap);
                assert_eq!(served(&db, &blob, BOB, 1).await, 2 * size);

                // At the cap: refused, whole or one byte, nothing charged
                for range in [None, Some("bytes=0-0"), Some("bytes=10-109")] {
                    let refused = get_at(&db, &bob, &blob.id, range, now_secs).await;
                    assert_eq!(retry_after_of(refused), TO_MIDNIGHT, "{range:?}");
                }
                assert_eq!(served(&db, &blob, BOB, 1).await, 2 * size);
                assert_eq!(recipient_bytes(&db, BOB, day).await, size);
                assert_eq!(fleet_bytes(&db, day).await, cap);

                // Control: the next day the same requests are served again
                let (status, _) = get_at(&db, &bob, &blob.id, Some("bytes=0-0"), now_secs + 86_400)
                    .await
                    .unwrap();
                assert_eq!(status, StatusCode::PARTIAL_CONTENT);
                assert_eq!(served(&db, &blob, BOB, 1).await, 2 * size + 1);

                // Control: a link to the same blob is not held back by it
                if links {
                    link_at(&db, &bob, &blob.id, 0, SIZE as u64 - 1, now_secs)
                        .await
                        .unwrap();
                    assert_eq!(served(&db, &blob, BOB, 1).await, 3 * size + 1);
                    assert_eq!(fleet_bytes(&db, day).await, cap);
                    assert_eq!(direct_bytes(&db, day).await, size);
                }

                discard(&blob).await;
            }
        })
        .await;
    }

    /// Gate 4: a blob whose row names another bucket than the chunked one,
    /// or a key links are not signed for, answers `InvalidOperation` to its
    /// recipient device, so the client keeps direct on for its other files,
    /// and the missing blob's 404 to everyone else. It is not charged, and
    /// the proxied GET still serves it.
    #[tokio::test]
    async fn row_in_other_bucket_is_invalid_operation() {
        with_db(true, |db| async move {
            let _date = override_store_date(Some(NOW_SECS));
            let bob = sign_in(&db, BOB, &device(1)).await;
            let mallory = sign_in(&db, MALLORY, &device(1)).await;
            let bytes = pseudo_random(2 * MIB as usize, 45);
            let size = bytes.len() as u64;
            let mib = MIB as i64;

            // Stored in the scratch bucket, as every blob here is
            let blob = chunked_blob(&db, &bytes, &[(BOB, 1)]).await;
            // The same, at a key that is not `e2ee_chunked/{id}`
            let mut odd = blob.clone();
            odd.id = ulid::Ulid::new().to_string();
            odd.path = Some(format!("e2ee_chunked/{}", blob.id));
            db.insert_e2ee_blob(&odd).await.unwrap();

            {
                // New chunked blobs now go to another bucket
                let mut elsewhere = direct_block().await;
                elsewhere.chunked_bucket = OTHER_BUCKET.to_string();
                assert!(elsewhere.is_enabled(), "{}", elsewhere.startup_report());

                // Only a caller in the audience learns even that
                {
                    let _block = override_block(for_listed(elsewhere.clone(), &[MALLORY]));
                    assert_direct_disabled(
                        link_at(&db, &bob, &blob.id, 0, MIB - 1, NOW_SECS).await,
                    );
                }
                let _block = override_block(elsewhere);

                stage_marker();
                for (start, end) in [(0, MIB - 1), (0, size - 1), (5, 2), (0, u64::MAX)] {
                    assert_invalid_operation(
                        link_at(&db, &bob, &blob.id, start, end, NOW_SECS).await,
                    );
                    // No oracle: an outsider learns nothing of the row
                    assert_not_found(link_at(&db, &mallory, &blob.id, start, end, NOW_SECS).await);
                }
                assert!(unstage_race(), "a refused link reached its charge");
                assert_eq!(charged(&db, &blob, BOB, 1).await, (0, 0, 0, 0));

                // The proxied route serves it from the row's own bucket
                let range = Some("bytes=0-99");
                let (status, body) = get_at(&db, &bob, &blob.id, range, NOW_SECS).await.unwrap();
                assert_eq!(status, StatusCode::PARTIAL_CONTENT);
                assert!(body[..] == bytes[..100]);
                assert_eq!(charged(&db, &blob, BOB, 1).await, (100, 100, 0, 0));
            }

            let _block = override_block(direct_block().await);

            // The right bucket, the wrong key
            stage_marker();
            for (start, end) in [(0, MIB - 1), (5, 2)] {
                assert_invalid_operation(link_at(&db, &bob, &odd.id, start, end, NOW_SECS).await);
                assert_not_found(link_at(&db, &mallory, &odd.id, start, end, NOW_SECS).await);
            }
            assert!(unstage_race(), "a refused link reached its charge");
            assert_eq!(served(&db, &odd, BOB, 1).await, 0);
            assert_eq!(direct_bytes(&db, DAY).await, 0);

            // Control: with the row's bucket the chunked one, and the key
            // its own, the link is signed for that bucket and charged
            let linked = link_at(&db, &bob, &blob.id, 0, MIB - 1, NOW_SECS)
                .await
                .unwrap();
            assert!(linked
                .url
                .contains(&format!("/{TEST_BUCKET}/e2ee_chunked/{}?", blob.id)));
            assert!(!linked.url.contains(OTHER_BUCKET));
            assert_eq!(
                charged(&db, &blob, BOB, 1).await,
                (100 + mib, 100 + mib, 0, mib)
            );

            db.delete_e2ee_blob(&odd.id).await.unwrap();
            discard(&blob).await;
        })
        .await;
    }

    /// The block switched on with direct upload only, for everyone: its
    /// signing credential is set, the download switch still says `proxied`
    async fn upload_only_block() -> E2eeAttachmentFeatures {
        let s3 = config().await.files.s3;
        let mut block = switched_on();
        block.upload_transfer = TransferMode::Direct;
        block.direct_audience = DirectAudience::Everyone;
        block.chunked_bucket = TEST_BUCKET.to_string();
        block.upload_signing_key_id = s3.access_key_id;
        block.upload_signing_secret = s3.secret_access_key;
        assert!(block.signing_faults().is_empty());
        assert!(block.is_enabled(), "{}", block.startup_report());
        assert_eq!(block.download_transfer, TransferMode::Proxied);
        block
    }

    /// Gate 5 (mutation 10): with the block off or invalid, or the download
    /// switch at `proxied`, the link route answers `FeatureDisabled` before
    /// any lookup: the same answer for a recipient device, an outsider, a
    /// session with no device and a blob that does not exist
    #[tokio::test]
    async fn link_gated_off_is_feature_disabled_before_lookup() {
        with_db(true, |db| async move {
            let _date = override_store_date(Some(NOW_SECS));
            let bob = sign_in(&db, BOB, &device(1)).await;
            let mallory = sign_in(&db, MALLORY, &device(1)).await;
            let web = (bob.0.clone(), session(BOB, "web"));
            let size = 2 * MIB;
            let blob = sized_row(&db, size, &[(BOB, 1)]).await;
            let one_shot = stored_blob(&db, &[(BOB, 1)]).await;
            let missing = ulid::Ulid::new().to_string();

            for (label, off) in [
                ("no block", E2eeAttachmentFeatures::default()),
                ("invalid block", invalid_block()),
                ("both proxied", switched_on()),
                ("upload only", upload_only_block().await),
            ] {
                let _block = override_block(off);

                stage_marker();
                for caller in [&bob, &mallory, &web] {
                    for id in [&blob.id, &one_shot.id, &missing] {
                        for (start, end) in [(0, MIB - 1), (5, 2)] {
                            assert_direct_disabled(
                                link_at(&db, caller, id, start, end, NOW_SECS).await,
                            );
                        }
                    }
                }
                assert!(unstage_race(), "{label}: a refused link reached its charge");
                assert_eq!(charged(&db, &blob, BOB, 1).await, (0, 0, 0, 0), "{label}");
            }

            // Control: with direct download on, each of them gets the
            // answer its own lookup gives
            let _block = override_block(direct_block().await);
            assert_not_found(link_at(&db, &bob, &missing, 0, MIB - 1, NOW_SECS).await);
            assert_not_found(link_at(&db, &bob, &one_shot.id, 0, MIB - 1, NOW_SECS).await);
            assert_not_found(link_at(&db, &mallory, &blob.id, 0, MIB - 1, NOW_SECS).await);
            assert_not_authenticated(link_at(&db, &web, &blob.id, 0, MIB - 1, NOW_SECS).await);
            assert_invalid_operation(link_at(&db, &bob, &blob.id, 5, 2, NOW_SECS).await);
            link_at(&db, &bob, &blob.id, 0, MIB - 1, NOW_SECS)
                .await
                .unwrap();
            let mib = MIB as i64;
            assert_eq!(charged(&db, &blob, BOB, 1).await, (mib, mib, 0, mib));

            discard(&blob).await;
            discard(&one_shot).await;
        })
        .await;
    }

    /// A caller outside the audience is told that direct download is off
    /// before anything is looked up: the answer is the same for a blob they
    /// may fetch, one in another bucket, a one-shot blob, none at all, and
    /// without a device. Nothing is charged and the proxied GET serves
    /// them. An empty list is nobody, `everyone` is every caller, the
    /// developer list lets nobody in, and a block that is off beats both.
    #[tokio::test]
    async fn link_is_for_the_audience_only() {
        with_db(true, |db| async move {
            let _date = override_store_date(Some(NOW_SECS));
            let bob = sign_in(&db, BOB, &device(1)).await;
            let carol = sign_in(&db, CAROL, &device(1)).await;
            let mallory = sign_in(&db, MALLORY, &device(1)).await;
            let web = (carol.0.clone(), session(CAROL, "web"));
            let bytes = pseudo_random(2 * MIB as usize, 48);
            let size = bytes.len() as u64;
            let mib = MIB as i64;

            // Carol's device is a recipient of each of these
            let blob = chunked_blob(&db, &bytes, &[(BOB, 1), (CAROL, 1)]).await;
            let elsewhere = row_without_object(&db, OTHER_BUCKET, size, &[(CAROL, 1)]).await;
            let one_shot = stored_blob(&db, &[(CAROL, 1)]).await;
            let missing = ulid::Ulid::new().to_string();

            let mut developer = for_listed(direct_block().await, &[BOB]);
            developer.developer_user_ids = vec![CAROL.to_string()];
            let mut off = for_listed(direct_block().await, &[CAROL]);
            off.enabled = false;
            let mut off_for_everyone = direct_block().await;
            off_for_everyone.enabled = false;
            for (case, block) in [
                (
                    "others listed",
                    for_listed(direct_block().await, &[BOB, MALLORY]),
                ),
                ("empty list", for_listed(direct_block().await, &[])),
                ("a developer, not listed", developer),
                ("listed, block off", off),
                ("everyone, block off", off_for_everyone),
            ] {
                assert!(!block.has_faults(), "{case}: {}", block.startup_report());
                let _block = override_block(block);

                stage_marker();
                for caller in [&carol, &web] {
                    for id in [&blob.id, &elsewhere.id, &one_shot.id, &missing] {
                        for (start, end) in [(0, MIB - 1), (5, 2)] {
                            assert_direct_disabled(
                                link_at(&db, caller, id, start, end, NOW_SECS).await,
                            );
                        }
                    }
                }
                assert!(unstage_race(), "{case}: a refused link reached its charge");
                assert_eq!(charged(&db, &blob, CAROL, 1).await, (0, 0, 0, 0), "{case}");
            }

            // Bob is listed and gets a link; Carol is not, and the proxied
            // GET serves her
            {
                let _block = override_block(for_listed(direct_block().await, &[BOB]));
                link_at(&db, &bob, &blob.id, 0, MIB - 1, NOW_SECS)
                    .await
                    .unwrap();
                assert_eq!(charged(&db, &blob, BOB, 1).await, (mib, mib, 0, mib));
                assert_direct_disabled(link_at(&db, &carol, &blob.id, 0, MIB - 1, NOW_SECS).await);
                let range = Some("bytes=0-99");
                let (status, body) = get_at(&db, &carol, &blob.id, range, NOW_SECS)
                    .await
                    .unwrap();
                assert_eq!(status, StatusCode::PARTIAL_CONTENT);
                assert!(body[..] == bytes[..100]);
                assert_eq!(served(&db, &blob, CAROL, 1).await, 100);
                assert_eq!(direct_bytes(&db, DAY).await, mib);
            }

            // Listed, each lookup gives its own answer
            {
                let _block = override_block(for_listed(direct_block().await, &[CAROL, MALLORY]));
                link_at(&db, &carol, &blob.id, 0, MIB - 1, NOW_SECS)
                    .await
                    .unwrap();
                assert_invalid_operation(
                    link_at(&db, &carol, &elsewhere.id, 0, MIB - 1, NOW_SECS).await,
                );
                assert_not_found(link_at(&db, &carol, &one_shot.id, 0, 9, NOW_SECS).await);
                assert_not_found(link_at(&db, &carol, &missing, 0, MIB - 1, NOW_SECS).await);
                assert_not_found(link_at(&db, &mallory, &blob.id, 0, MIB - 1, NOW_SECS).await);
                assert_not_authenticated(link_at(&db, &web, &blob.id, 0, 9, NOW_SECS).await);
                assert_direct_disabled(link_at(&db, &bob, &blob.id, 0, MIB - 1, NOW_SECS).await);
            }

            // Everyone, whatever the list holds
            {
                let mut everyone = for_listed(direct_block().await, &[BOB]);
                everyone.direct_audience = DirectAudience::Everyone;
                let _block = override_block(everyone);
                link_at(&db, &carol, &blob.id, MIB, size - 1, NOW_SECS)
                    .await
                    .unwrap();
            }
            assert_eq!(served(&db, &blob, CAROL, 1).await, 100 + 2 * mib);
            assert_eq!(direct_bytes(&db, DAY).await, 3 * mib);

            discard(&blob).await;
            discard(&one_shot).await;
        })
        .await;
    }

    /// The link route is behind the operator's E2EE flag like every blob
    /// route, before the transfer gate and any lookup
    #[tokio::test]
    async fn link_is_behind_the_e2ee_flag() {
        with_db(false, |db| async move {
            let _block = override_block(direct_block().await);
            let _date = override_store_date(Some(NOW_SECS));
            let bob = sign_in(&db, BOB, &device(1)).await;
            let web = (bob.0.clone(), session(BOB, "web"));
            let blob = row_without_object(&db, MISSING_BUCKET, 2 * MIB, &[(BOB, 1)]).await;

            for caller in [&bob, &web] {
                for id in [blob.id.clone(), ulid::Ulid::new().to_string()] {
                    let error = link_at(&db, caller, &id, 0, MIB - 1, NOW_SECS)
                        .await
                        .unwrap_err();
                    assert!(
                        matches!(
                            &error.error_type,
                            ErrorType::FeatureDisabled { feature } if feature == "e2ee"
                        ),
                        "{error:?}"
                    );
                }
            }
            assert_eq!(served(&db, &blob, BOB, 1).await, 0);
        })
        .await;
    }

    /// Gate 5 (the DM download half of 2.12): in every state of the block
    /// the proxied routes do what they did. The GET of a chunked blob is
    /// served and charged, a one-shot blob is served and released by its
    /// GET, an ack releases. Only the link route follows the download
    /// switch.
    #[tokio::test]
    async fn flag_off_matrix_unchanged() {
        with_db(true, |db| async move {
            let bob = sign_in(&db, BOB, &device(1)).await;
            let bytes = pseudo_random(2 * MIB as usize, 46);
            let size = bytes.len() as u64;
            let mib = MIB as i64;

            for (n, (label, block, links)) in [
                ("no block", E2eeAttachmentFeatures::default(), false),
                ("invalid block", invalid_block(), false),
                ("both proxied", switched_on(), false),
                ("upload only", upload_only_block().await, false),
                ("download direct", direct_block().await, true),
            ]
            .into_iter()
            .enumerate()
            {
                // A day and a clock of its own for each state
                let day = DAY + n as i32;
                let now_secs = NOW_SECS + n as i64 * 86_400;
                let fleet_counted = block.is_enabled();
                let _block = override_block(block);
                let _date = override_store_date(Some(now_secs));
                let blob = chunked_blob(&db, &bytes, &[(BOB, 1)]).await;
                let one_shot = stored_blob(&db, &[(BOB, 1)]).await;

                // The link route
                let linked = link_at(&db, &bob, &blob.id, 0, MIB - 1, now_secs).await;
                if links {
                    linked.unwrap();
                    assert_eq!(served(&db, &blob, BOB, 1).await, mib, "{label}");
                    assert_eq!(direct_bytes(&db, day).await, mib, "{label}");
                } else {
                    assert_direct_disabled(linked);
                    assert_eq!(served(&db, &blob, BOB, 1).await, 0, "{label}");
                    assert_eq!(direct_bytes(&db, day).await, 0, "{label}");
                }
                let linked = if links { mib } else { 0 };

                // The chunked GET: whole, ranged, HEAD and 416, as before
                let (status, body) = get_at(&db, &bob, &blob.id, None, now_secs).await.unwrap();
                assert_eq!(status, StatusCode::OK, "{label}");
                assert!(body == bytes, "{label}");
                let (status, body) = get_at(&db, &bob, &blob.id, Some("bytes=10-109"), now_secs)
                    .await
                    .unwrap();
                assert_eq!(status, StatusCode::PARTIAL_CONTENT, "{label}");
                assert!(body[..] == bytes[10..110], "{label}");
                assert_eq!(
                    head_at(&db, &bob, &blob.id, None, now_secs).await.unwrap(),
                    (StatusCode::OK, Some(size.to_string()), None),
                    "{label}"
                );
                let (status, _) = get_at(&db, &bob, &blob.id, Some("bytes=abc"), now_secs)
                    .await
                    .unwrap();
                assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE, "{label}");
                let got = size as i64 + 100;
                assert_eq!(served(&db, &blob, BOB, 1).await, linked + got, "{label}");
                assert_eq!(sender_bytes(&db, ALICE, day).await, size as i64, "{label}");
                assert_eq!(
                    recipient_bytes(&db, BOB, day).await,
                    linked + got - size as i64,
                    "{label}"
                );
                // The bytes of the GETs, never those of the link
                assert_eq!(fleet_bytes(&db, day).await, got, "{label}");
                assert_eq!(direct_bytes(&db, day).await, linked, "{label}");
                assert!(fetched_by(&db, &blob).await.is_empty(), "{label}");

                // The one-shot GET serves and releases; it is counted on
                // the fleet only while the block is on
                let (status, body) = get_at(&db, &bob, &one_shot.id, None, now_secs)
                    .await
                    .unwrap();
                assert_eq!(status, StatusCode::OK, "{label}");
                assert_eq!(body, CIPHERTEXT, "{label}");
                assert_gone(&db, &one_shot).await;
                let one_shot_counted = if fleet_counted {
                    CIPHERTEXT.len() as i64
                } else {
                    0
                };
                assert_eq!(
                    fleet_bytes(&db, day).await,
                    got + one_shot_counted,
                    "{label}"
                );

                // The ack releases the chunked blob, object and row
                assert_eq!(
                    ack(&db, &bob, &blob.id).await.unwrap(),
                    StatusCode::NO_CONTENT,
                    "{label}"
                );
                assert_gone(&db, &blob).await;
            }
        })
        .await;
    }

    /// Gate 5: a block that says `direct` without the download signing
    /// credential is the feature being off. The link route answers
    /// `FeatureDisabled` before any lookup and the signer is never
    /// reached.
    #[tokio::test]
    async fn direct_without_signing_credentials_is_feature_off() {
        with_db(true, |db| async move {
            let _date = override_store_date(Some(NOW_SECS));
            let bob = sign_in(&db, BOB, &device(1)).await;
            let web = (bob.0.clone(), session(BOB, "web"));
            let size = 2 * MIB;
            let blob = sized_row(&db, size, &[(BOB, 1)]).await;
            let missing = ulid::Ulid::new().to_string();

            let complete = direct_block().await;
            for (label, key_id, secret) in [
                ("neither", false, false),
                ("no secret", true, false),
                ("no key id", false, true),
            ] {
                let mut block = complete.clone();
                if !key_id {
                    block.download_signing_key_id = String::new();
                }
                if !secret {
                    block.download_signing_secret = String::new();
                }
                // The shared rules do not know the signing rule; autumn's
                // reading of the block does
                assert!(!block.signing_faults().is_empty(), "{label}");
                assert!(!block.clone().for_autumn().is_enabled(), "{label}");
                let _block = override_block(block);

                stage_marker();
                for caller in [&bob, &web] {
                    for id in [&blob.id, &missing] {
                        assert_direct_disabled(
                            link_at(&db, caller, id, 0, MIB - 1, NOW_SECS).await,
                        );
                    }
                }
                assert!(unstage_race(), "{label}: a refused link reached its charge");
                assert_eq!(charged(&db, &blob, BOB, 1).await, (0, 0, 0, 0), "{label}");
            }

            // Control: with both set the same request is signed
            let _block = override_block(complete);
            link_at(&db, &bob, &blob.id, 0, MIB - 1, NOW_SECS)
                .await
                .unwrap();
            let mib = MIB as i64;
            assert_eq!(charged(&db, &blob, BOB, 1).await, (mib, mib, 0, mib));

            discard(&blob).await;
        })
        .await;
    }

    /// Gate 12 (mutation 22): a store clock far from this one, or a store
    /// answer without a `Date`, is a 500 from the link route before the
    /// charge. Nothing is charged, counted or signed. (The 30 s edge
    /// itself is `e2ee_egress`'s `signing_time_refuses_past_thirty_seconds`.)
    #[tokio::test]
    async fn link_clock_skew_500_uncharged() {
        with_db(true, |db| async move {
            let _block = override_block(direct_block().await);
            let bob = sign_in(&db, BOB, &device(1)).await;
            let size = 2 * MIB;
            let mib = MIB as i64;
            let blob = sized_row(&db, size, &[(BOB, 1)]).await;

            for store_date in [
                Some(NOW_SECS + 120),
                Some(NOW_SECS - 120),
                Some(NOW_SECS + 86_400),
                Some(0),
                // The store sent no `Date`
                None,
            ] {
                let _date = override_store_date(store_date);
                stage_marker();
                assert_internal_error(link_at(&db, &bob, &blob.id, 0, MIB - 1, NOW_SECS).await);
                assert!(
                    unstage_race(),
                    "{store_date:?}: the refused link reached its charge"
                );
                assert_eq!(
                    charged(&db, &blob, BOB, 1).await,
                    (0, 0, 0, 0),
                    "{store_date:?}"
                );
            }

            // Control: a few seconds either way the same request is
            // charged, and signed at the store's time
            for (store_date, signed_at, total) in [
                (NOW_SECS + 10, "20261201T120010Z", mib),
                (NOW_SECS - 10, "20261201T115950Z", 2 * mib),
            ] {
                let _date = override_store_date(Some(store_date));
                stage_marker();
                let linked = link_at(&db, &bob, &blob.id, 0, MIB - 1, NOW_SECS)
                    .await
                    .unwrap();
                assert!(!race_pending(), "the hook sits in front of the charge");
                assert_eq!(link_param(&linked.url, "X-Amz-Date"), Some(signed_at));
                assert_eq!(charged(&db, &blob, BOB, 1).await, (total, total, 0, total));
            }

            // Each link is judged by its own answer, not the last good one
            let _date = override_store_date(Some(NOW_SECS + 120));
            assert_internal_error(link_at(&db, &bob, &blob.id, MIB, size - 1, NOW_SECS).await);
            assert_eq!(
                charged(&db, &blob, BOB, 1).await,
                (2 * mib, 2 * mib, 0, 2 * mib)
            );

            discard(&blob).await;
        })
        .await;
    }

    /// 10.1 (mutation 25): the proxied GET notes the store's clock and
    /// never refuses on it. Under a skew, and under a store answer with no
    /// `Date`, that makes the link route a 500, the GET is served and
    /// charged as ever.
    #[tokio::test]
    async fn proxied_get_ignores_clock_skew() {
        with_db(true, |db| async move {
            let _block = override_block(direct_block().await);
            let bob = sign_in(&db, BOB, &device(1)).await;
            let bytes = pseudo_random(2 * MIB as usize, 47);
            let size = bytes.len() as i64;
            let blob = chunked_blob(&db, &bytes, &[(BOB, 1)]).await;

            let mut total = 0;
            for store_date in [
                Some(NOW_SECS + 3_600),
                Some(NOW_SECS - 3_600),
                Some(0),
                None,
            ] {
                let _date = override_store_date(store_date);

                // Control: this clock does refuse a link
                assert_internal_error(link_at(&db, &bob, &blob.id, 0, MIB - 1, NOW_SECS).await);
                assert_eq!(served(&db, &blob, BOB, 1).await, total, "{store_date:?}");

                let (status, body) = get_at(&db, &bob, &blob.id, Some("bytes=0-99"), NOW_SECS)
                    .await
                    .unwrap();
                assert_eq!(status, StatusCode::PARTIAL_CONTENT, "{store_date:?}");
                assert!(body[..] == bytes[..100], "{store_date:?}");
                total += 100;
                assert_eq!(served(&db, &blob, BOB, 1).await, total, "{store_date:?}");
            }

            // The whole blob too, and the bytes were metered
            let _date = override_store_date(Some(NOW_SECS - 3_600));
            let (status, body) = get_at(&db, &bob, &blob.id, None, NOW_SECS).await.unwrap();
            assert_eq!(status, StatusCode::OK);
            assert!(body == bytes);
            assert_eq!(served(&db, &blob, BOB, 1).await, total + size);
            assert_eq!(fleet_bytes(&db, DAY).await, total + size);
            assert_eq!(direct_bytes(&db, DAY).await, 0);

            discard(&blob).await;
        })
        .await;
    }

    /// 10.1 (mutation 25): the proxied GET opens the object before it
    /// charges. A store that answers the HEAD and then refuses the open is
    /// a 500 that charged nothing and never got as far as the charge.
    #[tokio::test]
    async fn proxied_get_store_fault_on_open_uncharged() {
        with_db(true, |db| async move {
            let bob = sign_in(&db, BOB, &device(1)).await;
            let bytes = pseudo_random(SIZE, 48);

            for (n, block) in [switched_on(), direct_block().await]
                .into_iter()
                .enumerate()
            {
                let _block = override_block(block);
                // A day of its own for each block
                let day = DAY + n as i32;
                let now_secs = NOW_SECS + n as i64 * 86_400;
                let _date = override_store_date(Some(now_secs));

                // The row says twice what the object holds: the store has
                // the object, and no byte of the second half of the row
                let mut blob = blob(TEST_BUCKET, &[(BOB, 1)]);
                blob.size = 2 * SIZE as i64;
                blob.path = Some(format!("e2ee_chunked/{}", blob.id));
                blob.chunked = true;
                put_raw_object(&blob.object_path(), &bytes).await;
                db.insert_e2ee_blob(&blob).await.unwrap();

                stage_marker();
                for range in ["bytes=1500-1999", "bytes=1000-1000", "bytes=1000-"] {
                    assert_internal_error(get_at(&db, &bob, &blob.id, Some(range), now_secs).await);
                }
                assert!(
                    unstage_race(),
                    "a GET that could not open reached its charge"
                );
                assert_eq!(served(&db, &blob, BOB, 1).await, 0);
                assert_eq!(sender_bytes(&db, ALICE, day).await, 0);
                assert_eq!(recipient_bytes(&db, BOB, day).await, 0);
                assert_no_fleet_counter(&db, day).await;

                // Control: a range the store does hold is opened, charged
                // and metered, through the same hook
                stage_marker();
                let (status, body) = get_at(&db, &bob, &blob.id, Some("bytes=0-99"), now_secs)
                    .await
                    .unwrap();
                assert!(!race_pending(), "the hook sits in front of the charge");
                assert_eq!(status, StatusCode::PARTIAL_CONTENT);
                assert!(body[..] == bytes[..100]);
                assert_eq!(served(&db, &blob, BOB, 1).await, 100);
                assert_eq!(sender_bytes(&db, ALICE, day).await, 100);
                assert_eq!(fleet_bytes(&db, day).await, 100);

                discard(&blob).await;
            }
        })
        .await;
    }

    trait NotPrintable {
        const HAS_DEBUG: bool = false;
        const HAS_DISPLAY: bool = false;
    }

    impl<T> NotPrintable for T {}

    /// `Printable::<T>::HAS_DEBUG` is the inherent `true` only when
    /// `T: Debug`, and `HAS_DISPLAY` only when `T: Display`
    struct Printable<T>(std::marker::PhantomData<T>);

    impl<T: std::fmt::Debug> Printable<T> {
        const HAS_DEBUG: bool = true;
    }

    impl<T: std::fmt::Display> Printable<T> {
        const HAS_DISPLAY: bool = true;
    }

    /// What the log holds, shared with the subscriber that writes it
    #[derive(Clone, Default)]
    struct LogBuffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl LogBuffer {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).to_string()
        }
    }

    /// Gate 12, this route's half: the link answer cannot be printed, and
    /// neither a signed link nor a refused one leaves any part of the link
    /// or of the signing secret in the log or in an error
    #[tokio::test]
    async fn no_link_in_logs_or_debug() {
        use tracing::instrument::WithSubscriber;

        // The answer type has no `Debug` and no `Display`; the probe can
        // tell
        let _probes = (
            Printable::<String>(std::marker::PhantomData),
            Printable::<BlobLinkResponse>(std::marker::PhantomData),
        );
        let printable = [
            Printable::<String>::HAS_DEBUG,
            Printable::<String>::HAS_DISPLAY,
            Printable::<BlobLinkResponse>::HAS_DEBUG,
            Printable::<BlobLinkResponse>::HAS_DISPLAY,
        ];
        assert_eq!(printable, [true, true, false, false]);

        with_db(true, |db| async move {
            let block = direct_block().await;
            let secret = block.download_signing_secret.clone();
            let _block = override_block(block);
            let bob = sign_in(&db, BOB, &device(1)).await;
            let size = 2 * MIB;
            let blob = sized_row(&db, size, &[(BOB, 1)]).await;
            // A row at a key links are not signed for: its refusal is logged
            let mut odd = blob.clone();
            odd.id = ulid::Ulid::new().to_string();
            db.insert_e2ee_blob(&odd).await.unwrap();

            let log = LogBuffer::default();
            let writer = log.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .finish();
            let dispatch = tracing::Dispatch::new(subscriber);

            // A link that is signed
            let linked = {
                let _date = override_store_date(Some(NOW_SECS));
                link_at(&db, &bob, &blob.id, 0, MIB - 1, NOW_SECS)
                    .with_subscriber(dispatch.clone())
                    .await
                    .unwrap()
            };
            let signature = link_param(&linked.url, "X-Amz-Signature")
                .expect("a signature")
                .to_string();
            let credential = link_param(&linked.url, "X-Amz-Credential")
                .expect("a credential")
                .to_string();
            assert_eq!(format!("{linked:?}"), "Linked(<redacted>)");

            // Links that are refused, each with its own log line
            let mut errors = Vec::new();
            {
                let _date = override_store_date(Some(NOW_SECS + 3_600));
                let refused = link_at(&db, &bob, &blob.id, 0, MIB - 1, NOW_SECS)
                    .with_subscriber(dispatch.clone())
                    .await;
                errors.push(format!("{:?}", refused.unwrap_err()));
            }
            {
                let _date = override_store_date(None);
                let refused = link_at(&db, &bob, &blob.id, 0, MIB - 1, NOW_SECS)
                    .with_subscriber(dispatch.clone())
                    .await;
                errors.push(format!("{:?}", refused.unwrap_err()));
            }
            {
                let _date = override_store_date(Some(NOW_SECS));
                let refused = link_at(&db, &bob, &odd.id, 0, MIB - 1, NOW_SECS)
                    .with_subscriber(dispatch.clone())
                    .await;
                errors.push(format!("{:?}", refused.unwrap_err()));
                let refused = link_at(&db, &bob, &blob.id, 5, 2, NOW_SECS)
                    .with_subscriber(dispatch.clone())
                    .await;
                errors.push(format!("{:?}", refused.unwrap_err()));
            }

            // Control: the log was being captured
            let text = log.text();
            for line in [
                "E2EE_LINK_CLOCK_SKEW",
                "E2EE_LINK_CLOCK_UNKNOWN",
                "E2EE_LINK_PATH_NOT_CANONICAL",
            ] {
                assert!(text.contains(line), "{line} was not logged");
            }

            let (object, _) = linked.url.split_once('?').expect("a query");
            for printed in errors.iter().chain([&text]) {
                for (what, leaked) in [
                    ("the signature", signature.as_str()),
                    ("the credential", credential.as_str()),
                    ("the secret", secret.as_str()),
                    ("the link", linked.url.as_str()),
                    ("the object address", object),
                    ("a signing parameter", "X-Amz-"),
                ] {
                    assert!(!printed.contains(leaked), "{what} was printed");
                }
            }

            db.delete_e2ee_blob(&odd.id).await.unwrap();
            discard(&blob).await;
        })
        .await;
    }
}
