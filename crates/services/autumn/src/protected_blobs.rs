//! Channel-owned encrypted files of protected channels (S3; design 7.7.3,
//! 7.7.7, 7.7.12).
//!
//! The server stores and serves ciphertext and nothing else: no mime check,
//! no file name, no probing. Name, type and key ride inside the message
//! envelope. Access is decided by live state on every request (the seat,
//! the access predicate the send gate uses and the open Text group), and
//! every access miss answers the same 404.

use axum::{
    body::Body,
    extract::{Multipart, Path, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::Response,
    Json,
};
use futures::{Stream, StreamExt};
use revolt_config::{config, report_internal_error};
use revolt_database::{
    iso8601_timestamp::{Duration, Timestamp},
    util::protected_access::seat_holder_lacks_access,
    Channel, ChannelEntitlement, Database, MlsGroup, MlsGroupKind, ProtectedBlobDeletedReason,
    ProtectedBlobState, ProtectedChannelBlob, Session, User,
};
use revolt_files::{
    delete_from_s3, fetch_range_from_s3, fetch_stream_from_s3, upload_raw_stream_to_s3,
};
use revolt_result::{create_error, Error, ErrorType, Result};
use serde::Serialize;
use utoipa::ToSchema;

/// Largest plaintext of a channel file in this slice (S3a). Equals the
/// native `MAX_ATTACHMENT_PLAINTEXT`; the two move together.
pub const MAX_PROTECTED_BLOB_PLAINTEXT: u64 = 20 * 1024 * 1024;

/// AE2A stream layout, as the native `attachments.rs` writes it: a 12-byte
/// header, then 1 MiB chunks, each followed by a 16-byte tag
const AE2A_HEADER_SIZE: u64 = 12;
const AE2A_CHUNK_SIZE: u64 = 1024 * 1024;
const AE2A_TAG_SIZE: u64 = 16;

/// Ciphertext length of an AE2A stream over `plaintext_len` bytes (the
/// native `expected_ciphertext_len`; an empty plaintext is one empty chunk)
pub const fn ae2a_ciphertext_len(plaintext_len: u64) -> u64 {
    let chunks = plaintext_len.div_ceil(AE2A_CHUNK_SIZE);
    let chunks = if chunks == 0 { 1 } else { chunks };
    AE2A_HEADER_SIZE + plaintext_len + chunks * AE2A_TAG_SIZE
}

/// Largest ciphertext the upload route accepts
pub const MAX_PROTECTED_BLOB_SIZE: usize =
    ae2a_ciphertext_len(MAX_PROTECTED_BLOB_PLAINTEXT) as usize;

/// Body limit for the upload route (multipart overhead on top of the blob)
pub const PROTECTED_BLOB_BODY_LIMIT: usize = MAX_PROTECTED_BLOB_SIZE + 64 * 1024;

/// The one multipart field of an upload
pub const BLOB_FIELD_NAME: &str = "file";

/// Request header that declares the ciphertext length. The quota is
/// reserved before the body is read, and the body must be exactly this long.
pub const BLOB_LENGTH_HEADER: &str = "x-blob-length";

const SECONDS_PER_DAY: i64 = 86_400;

/// Upload body, for the API schema only: the handler reads the multipart
/// stream itself
#[derive(ToSchema)]
pub struct ProtectedBlobUploadPayload {
    /// Client-side encrypted file bytes (opaque to the server)
    #[schema(value_type = String, format = Binary)]
    #[allow(dead_code)]
    file: Vec<u8>,
}

/// Successful upload response
#[derive(Serialize, Debug, ToSchema)]
pub struct ProtectedBlobUploadResponse {
    /// Blob id to list in the message's `blob_ids`
    id: String,
}

/// What the routes read from the config
struct Settings {
    e2ee_enabled: bool,
    attachments: bool,
    bucket_id: String,
    storage_per_slot_bytes: i64,
    storage_max_share_pct: u8,
    egress_bytes_per_day: i64,
}

impl Settings {
    async fn load() -> Settings {
        let config = config().await;
        let protected = &config.features.protected_channels;
        Settings {
            e2ee_enabled: config.features.e2ee_enabled,
            attachments: protected.attachments,
            bucket_id: config.files.s3.default_bucket.clone(),
            storage_per_slot_bytes: protected.storage_per_slot_bytes,
            storage_max_share_pct: protected.storage_max_share_pct,
            egress_bytes_per_day: protected.channel_egress_bytes_per_day,
        }
    }
}

/// The one answer of every access miss (steps 3 to 5 and the row lookup)
fn not_found() -> Error {
    create_error!(NotFound)
}

/// A read that found nothing is an access miss like any other
fn or_miss<T>(result: Result<T>) -> Result<T> {
    result.map_err(|error| match error.error_type {
        ErrorType::NotFound => not_found(),
        _ => error,
    })
}

/// Steps 1 and 1b: the text plane's kill switch, then the files flag
fn flag_gate(e2ee_enabled: bool, attachments: bool) -> Result<()> {
    if !e2ee_enabled {
        return Err(create_error!(FeatureDisabled {
            feature: "e2ee".to_string()
        }));
    }
    if !attachments {
        return Err(create_error!(FeatureDisabled {
            feature: "protected_attachments".to_string()
        }));
    }

    Ok(())
}

/// Step 2: the E2EE device this session is bound to. A bot has none.
async fn bound_device_id(db: &Database, user: &User, session: &Session) -> Result<String> {
    if user.bot.is_some() || session.user_id != user.id {
        return Err(create_error!(NotAuthenticated));
    }

    for identity in db.fetch_e2ee_identities(&user.id).await? {
        if identity.last_session_id == session.id {
            return Ok(identity.device_id);
        }
    }

    Err(create_error!(NotAuthenticated))
}

/// A caller that passed steps 3 to 5
struct LiveAccess {
    /// The protected channel, as loaded at step 3
    channel: Channel,
    /// Its server
    server_id: String,
    /// Its open Text group, with the caller's device in it
    group: MlsGroup,
}

/// Steps 3 to 5, every miss the same `NotFound`: the channel is a protected
/// server text channel, the caller keeps access to it (the predicate the
/// seat reconciler and the send gate share), holds an active seat, and the
/// calling device is a member of the channel's open Text group.
async fn live_access(
    db: &Database,
    user: &User,
    device_id: &str,
    channel_id: &str,
) -> Result<LiveAccess> {
    // 3. A protected server text channel
    let channel = or_miss(db.fetch_channel(channel_id).await)?;
    if !channel.is_protected() {
        return Err(not_found());
    }
    let Some(server_id) = channel.server().map(str::to_string) else {
        return Err(not_found());
    };
    let server = or_miss(db.fetch_server(&server_id).await)?;

    // 4. Access (ViewChannel, not a bot, not staff) and an active seat
    let member = or_miss(db.fetch_member(&server.id, &user.id).await)?;
    if seat_holder_lacks_access(db, Some(user), Some(&member), &channel, &server).await {
        return Err(not_found());
    }
    let seated = db
        .fetch_channel_seats_for_user(&user.id)
        .await?
        .iter()
        .any(|seat| seat.channel_id == channel.id() && seat.user_id == user.id && seat.is_active());
    if !seated {
        return Err(not_found());
    }

    // 5. The device is in the open Text group
    let group = db
        .fetch_open_mls_group_for_channel(channel.id(), MlsGroupKind::Text)
        .await?
        .filter(|group| group.has_member(&user.id, device_id))
        .ok_or_else(not_found)?;

    Ok(LiveAccess {
        channel,
        server_id,
        group,
    })
}

/// Steps 2 to 5. Returns the calling device with the access.
async fn authorize(
    db: &Database,
    user: &User,
    session: &Session,
    channel_id: &str,
) -> Result<(String, LiveAccess)> {
    let device_id = bound_device_id(db, user, session).await?;
    let access = live_access(db, user, &device_id, channel_id).await?;
    Ok((device_id, access))
}

/// Step 6: files need an entitlement that allows text traffic (Active or
/// Grace). A missing entitlement refuses.
fn entitlement_allows_files(
    entitlement: Option<&ChannelEntitlement>,
) -> Result<&ChannelEntitlement> {
    match entitlement {
        Some(entitlement) if entitlement.allows_text_traffic() => Ok(entitlement),
        _ => Err(create_error!(ProtTankFrozen)),
    }
}

/// Step 6b (upload only): a send is refused while a removal is pending, so
/// its files are too
fn refuse_if_resecuring(group: &MlsGroup) -> Result<()> {
    if !group.pending_removals.is_empty() || !group.pending_device_removals.is_empty() {
        return Err(create_error!(ProtectedChannelResecuring {
            reason: "pending_removal".to_string()
        }));
    }

    Ok(())
}

/// Step 7: the declared ciphertext length
fn declared_blob_len(header: Option<&str>) -> Result<u64> {
    let declared = header
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| create_error!(ProtectedBlobInvalid))?;

    if declared == 0 {
        return Err(create_error!(FileTooSmall));
    }
    if declared > MAX_PROTECTED_BLOB_SIZE as u64 {
        return Err(create_error!(FileTooLarge {
            max: MAX_PROTECTED_BLOB_SIZE
        }));
    }

    Ok(declared)
}

/// Step 8: the allowance the route passes to the reservation, `per slot x
/// paid slots`. The driver adds the channel's extra storage itself. An
/// overflow refuses.
fn storage_allowance(per_slot_bytes: i64, slot_cap: u32) -> Result<i64> {
    if per_slot_bytes <= 0 {
        return Err(create_error!(InternalError));
    }

    per_slot_bytes
        .checked_mul(i64::from(slot_cap))
        .ok_or_else(|| create_error!(InternalError))
}

/// The quota refusals go to the client as they are; a row the driver calls
/// invalid is a server bug
fn reservation_refusal(error: Error) -> Error {
    match error.error_type {
        ErrorType::InvalidOperation => create_error!(InternalError),
        _ => error,
    }
}

/// A body that is not exactly the declared length is an invalid blob
fn stream_failure(error: Error) -> Error {
    match error.error_type {
        ErrorType::FileTooSmall | ErrorType::FileTooLarge { .. } => {
            create_error!(ProtectedBlobInvalid)
        }
        _ => error,
    }
}

/// Mark a blob of THIS request `Deleted { Aborted }`, releasing its bytes.
/// Only ever called with the id this request minted.
async fn release_reservation(db: &Database, blob_id: &str) -> Result<()> {
    let released = db
        .mark_protected_blob_deleted(blob_id, ProtectedBlobDeletedReason::Aborted)
        .await;
    if let Err(error) = &released {
        tracing::warn!("failed to release protected blob {blob_id}: {error:?}");
    }

    released
}

/// After a failed commit: whether the stored object has no live row left
/// and must be deleted here. An `Attached` or held row keeps its object,
/// and so does a row whose state could not be read.
fn object_is_unowned(released: &Result<()>) -> bool {
    match released {
        Ok(()) => true,
        Err(error) => matches!(error.error_type, ErrorType::NotFound),
    }
}

/// Step 9: stream the body to the row's path, then commit the row. On any
/// failure the row goes `Deleted { Aborted }` and no object is left.
async fn store_reserved_blob<S, B>(
    db: &Database,
    blob: &ProtectedChannelBlob,
    stream: S,
    max_len: u64,
) -> Result<()>
where
    S: Stream<Item = Result<B>>,
    B: AsRef<[u8]>,
{
    let declared_len = u64::try_from(blob.size).map_err(|_| create_error!(InternalError))?;

    if let Err(error) =
        upload_raw_stream_to_s3(&blob.bucket_id, &blob.path, stream, declared_len, max_len).await
    {
        // The helper leaves no object behind
        let _ = release_reservation(db, &blob.id).await;
        return Err(stream_failure(error));
    }

    if let Err(error) = db.mark_protected_blob_uploaded(&blob.id).await {
        tracing::warn!("failed to commit protected blob {}: {error:?}", blob.id);

        let released = release_reservation(db, &blob.id).await;
        if object_is_unowned(&released) {
            if let Err(error) = delete_from_s3(&blob.bucket_id, &blob.path).await {
                tracing::error!(
                    "failed to delete the object of protected blob {}: {error:?}",
                    blob.id
                );
            }
        }

        return Err(create_error!(InternalError));
    }

    Ok(())
}

/// The upload route behind its extractors
async fn upload(
    db: &Database,
    user: &User,
    session: &Session,
    channel_id: &str,
    declared_len: Option<&str>,
    mut multipart: Multipart,
    settings: &Settings,
) -> Result<String> {
    // 1, 1b
    flag_gate(settings.e2ee_enabled, settings.attachments)?;

    // 2 to 5
    let (device_id, access) = authorize(db, user, session, channel_id).await?;

    // 6, 6b
    let entitlement = db.fetch_channel_entitlement(access.channel.id()).await?;
    let entitlement = entitlement_allows_files(entitlement.as_ref())?;
    refuse_if_resecuring(&access.group)?;

    // 7
    let size = declared_blob_len(declared_len)?;

    // 8. The allowance and the row to reserve
    let allowance = storage_allowance(settings.storage_per_slot_bytes, entitlement.slot_cap)?;
    let id = ulid::Ulid::new().to_string();
    let now = Timestamp::now_utc();
    let blob = ProtectedChannelBlob {
        id: id.clone(),
        channel_id: access.channel.id().to_string(),
        server_id: access.server_id.clone(),
        uploader_user_id: user.id.clone(),
        uploader_device_id: device_id,
        size: i64::try_from(size).map_err(|_| create_error!(InternalError))?,
        bucket_id: settings.bucket_id.clone(),
        path: ProtectedChannelBlob::object_path(access.channel.id(), &id),
        chunked: false,
        state: ProtectedBlobState::Reserved,
        message_id: None,
        deleted_reason: None,
        held: false,
        created_at: now,
        updated_at: now,
    };

    // The reservation and the upload run in their own task: a client that
    // goes away cannot leave a reservation behind or an upload half done
    let task_db = db.clone();
    let max_share_pct = settings.storage_max_share_pct;
    let task = tokio::spawn(async move {
        // 8. Reserve the quota and insert the row
        task_db
            .insert_protected_blob_reserved(&blob, allowance, max_share_pct)
            .await
            .map_err(reservation_refusal)?;

        // 9. Stream the one field to the row's path, then commit the row
        match multipart.next_field().await {
            Ok(Some(field)) if field.name() == Some(BLOB_FIELD_NAME) => {
                let stream =
                    field.map(|chunk| chunk.map_err(|_| create_error!(ProtectedBlobInvalid)));
                store_reserved_blob(&task_db, &blob, stream, MAX_PROTECTED_BLOB_SIZE as u64).await
            }
            _ => {
                let _ = release_reservation(&task_db, &blob.id).await;
                Err(create_error!(ProtectedBlobInvalid))
            }
        }
    });

    match task.await {
        Ok(result) => result?,
        Err(error) => {
            tracing::error!("protected blob {id} upload task failed: {error}");
            let _ = release_reservation(db, &id).await;
            return Err(create_error!(InternalError));
        }
    }

    Ok(id)
}

/// Upload a channel file
///
/// Accepts one opaque ciphertext blob for a protected channel, as the
/// multipart field `file`, with its exact length in `x-blob-length`. The
/// caller must hold a seat in the channel and call from a device in its
/// text group. Nothing about the file is stored except its size.
#[utoipa::path(
    post,
    path = "/protected/{channel_id}/blobs",
    responses(
        (status = 201, description = "Upload was successful", body = ProtectedBlobUploadResponse)
    ),
    params(
        ("channel_id" = String, Path, description = "Protected channel"),
        ("x-blob-length" = u64, Header, description = "Exact ciphertext length in bytes")
    ),
    request_body(content_type = "multipart/form-data", content = ProtectedBlobUploadPayload),
    security(("session_token" = []))
)]
pub async fn upload_protected_blob(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path(channel_id): Path<String>,
    headers: HeaderMap,
    multipart: Multipart,
) -> Result<(StatusCode, Json<ProtectedBlobUploadResponse>)> {
    let settings = Settings::load().await;
    let declared_len = headers
        .get(BLOB_LENGTH_HEADER)
        .and_then(|value| value.to_str().ok());

    let id = upload(
        &db,
        &user,
        &session,
        &channel_id,
        declared_len,
        multipart,
        &settings,
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(ProtectedBlobUploadResponse { id }),
    ))
}

/// Whether `blob` may be served to this caller: it belongs to the channel
/// in the path and is `Attached`, or is the calling device's own `Uploaded`
/// blob. `held` changes nothing for members.
fn blob_visible_to(
    blob: &ProtectedChannelBlob,
    channel_id: &str,
    user_id: &str,
    device_id: &str,
) -> bool {
    blob.channel_id == channel_id
        && match blob.state {
            ProtectedBlobState::Attached => true,
            ProtectedBlobState::Uploaded => {
                blob.uploader_user_id == user_id && blob.uploader_device_id == device_id
            }
            ProtectedBlobState::Reserved | ProtectedBlobState::Deleted => false,
        }
}

/// Fetch step 7: the row, looked up under the path's channel. Every miss is
/// the access 404.
async fn visible_blob(
    db: &Database,
    channel_id: &str,
    blob_id: &str,
    user_id: &str,
    device_id: &str,
) -> Result<ProtectedChannelBlob> {
    let blob = or_miss(db.fetch_protected_blob(channel_id, blob_id).await)?;
    if !blob_visible_to(&blob, channel_id, user_id, device_id) {
        return Err(not_found());
    }

    Ok(blob)
}

/// Outcome of a `Range` header against a blob's size
#[derive(Debug, PartialEq, Eq)]
enum BlobRange {
    /// No `Range` header: the whole blob with a 200
    Full,
    /// Inclusive byte range to serve with a 206
    Partial(u64, u64),
    /// Malformed, multi-range or out of bounds: 416
    Unsatisfiable,
}

/// Parse a single `bytes=` range. Stricter than the plain download route:
/// the served bytes are charged to the channel, so a header that does not
/// parse is refused and never falls back to the whole blob.
fn parse_blob_range(header: Option<&str>, size: u64) -> BlobRange {
    let Some(header) = header else {
        return BlobRange::Full;
    };
    if size == 0 {
        return BlobRange::Unsatisfiable;
    }
    let Some(spec) = header.strip_prefix("bytes=") else {
        return BlobRange::Unsatisfiable;
    };
    let Some((start, end)) = spec.split_once('-') else {
        return BlobRange::Unsatisfiable;
    };

    // Digits only: `parse` alone would take a leading `+`
    let number = |text: &str| {
        if text.bytes().all(|byte| byte.is_ascii_digit()) {
            text.parse::<u64>().ok()
        } else {
            None
        }
    };

    match (start.is_empty(), end.is_empty()) {
        // bytes=a-b
        (false, false) => match (number(start), number(end)) {
            (Some(a), Some(b)) if a <= b && a < size => BlobRange::Partial(a, b.min(size - 1)),
            _ => BlobRange::Unsatisfiable,
        },
        // bytes=a-
        (false, true) => match number(start) {
            Some(a) if a < size => BlobRange::Partial(a, size - 1),
            _ => BlobRange::Unsatisfiable,
        },
        // bytes=-n (final n bytes)
        (true, false) => match number(end) {
            Some(n) if n > 0 => BlobRange::Partial(size.saturating_sub(n), size - 1),
            _ => BlobRange::Unsatisfiable,
        },
        (true, true) => BlobRange::Unsatisfiable,
    }
}

/// The egress day of one clock read
#[derive(Debug, PartialEq, Eq)]
struct EgressWindow {
    /// UTC date as `yyyymmdd`
    day: i32,
    /// Seconds until the next UTC midnight
    retry_after: u64,
    /// End of the day plus two days, in unix seconds
    expires_at_secs: i64,
}

/// `(year, month, day)` of a day count since 1970-01-01 (proleptic
/// Gregorian)
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);

    (year, month, day)
}

/// The egress window of `now_secs` (unix seconds, UTC); `None` outside the
/// years a `yyyymmdd` day can hold
fn egress_window(now_secs: i64) -> Option<EgressWindow> {
    if now_secs < 0 {
        return None;
    }

    let days = now_secs.div_euclid(SECONDS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    if !(1_000..=9_999).contains(&year) {
        return None;
    }

    let midnight = (days + 1) * SECONDS_PER_DAY;
    Some(EgressWindow {
        day: i32::try_from(year * 10_000 + month * 100 + day).ok()?,
        retry_after: u64::try_from(midnight - now_secs).ok()?,
        expires_at_secs: midnight + 2 * SECONDS_PER_DAY,
    })
}

/// What a fetch answers for the outcome of the egress add: over the budget
/// is a 429 until the next UTC midnight; a rejected add is a server bug
fn egress_verdict(charged: Result<bool>, retry_after: u64) -> Result<()> {
    match charged {
        Ok(true) => Ok(()),
        Ok(false) => Err(create_error!(InSlowmode { retry_after })),
        Err(error) if matches!(error.error_type, ErrorType::InvalidOperation) => {
            Err(create_error!(InternalError))
        }
        Err(error) => Err(error),
    }
}

/// Fetch step 7b: count `bytes` against the channel's daily budget.
///
/// Seam: a per-user share of the channel budget is an open question for
/// the wave audit. It would be charged here, which is why the caller is
/// passed in; today only the channel counter exists.
async fn charge_channel_egress(
    db: &Database,
    channel_id: &str,
    _user_id: &str,
    bytes: u64,
    now_secs: i64,
    budget: i64,
) -> Result<()> {
    let window = egress_window(now_secs).ok_or_else(|| create_error!(InternalError))?;
    let bytes = i64::try_from(bytes).map_err(|_| create_error!(InternalError))?;
    let expires_at = Timestamp::UNIX_EPOCH
        .checked_add(Duration::seconds(window.expires_at_secs))
        .ok_or_else(|| create_error!(InternalError))?;

    egress_verdict(
        db.add_protected_channel_egress(channel_id, window.day, bytes, budget, expires_at)
            .await,
        window.retry_after,
    )
}

fn blob_response() -> axum::http::response::Builder {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_DISPOSITION, "attachment")
        // Ciphertext for seated members only: never cached, never stored
        .header(header::CACHE_CONTROL, "private, no-store")
        .header(header::ACCEPT_RANGES, "bytes")
}

/// Fetch steps 7b and 8: charge the bytes this response serves, then stream
/// them from the row's path. A `HEAD` serves and charges nothing.
async fn serve_blob(
    db: &Database,
    blob: &ProtectedChannelBlob,
    user_id: &str,
    head: bool,
    range: Option<&str>,
    now_secs: i64,
    budget: i64,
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

    // Charged up front and never refunded
    charge_channel_egress(db, &blob.channel_id, user_id, length, now_secs, budget).await?;

    let object = if status == StatusCode::PARTIAL_CONTENT {
        fetch_range_from_s3(&blob.bucket_id, &blob.path, start, end).await?
    } else {
        fetch_stream_from_s3(&blob.bucket_id, &blob.path).await?
    };
    let stream = futures::stream::unfold(object, |mut object| async move {
        object.next().await.map(|chunk| (chunk, object))
    });

    report_internal_error!(builder.body(Body::from_stream(stream)))
}

/// The fetch route behind its extractors
#[allow(clippy::too_many_arguments)]
async fn fetch(
    db: &Database,
    user: &User,
    session: &Session,
    channel_id: &str,
    blob_id: &str,
    head: bool,
    range: Option<&str>,
    now: Timestamp,
    settings: &Settings,
) -> Result<Response> {
    // 1, 1b
    flag_gate(settings.e2ee_enabled, settings.attachments)?;

    // 2 to 5
    let (device_id, access) = authorize(db, user, session, channel_id).await?;

    // 6
    let entitlement = db.fetch_channel_entitlement(access.channel.id()).await?;
    entitlement_allows_files(entitlement.as_ref())?;

    // 7
    let blob = visible_blob(db, access.channel.id(), blob_id, &user.id, &device_id).await?;

    // 7b, 8
    let now_secs = now.duration_since(Timestamp::UNIX_EPOCH).whole_seconds();
    serve_blob(
        db,
        &blob,
        &user.id,
        head,
        range,
        now_secs,
        settings.egress_bytes_per_day,
    )
    .await
}

/// Fetch a channel file
///
/// Serves the ciphertext exactly as uploaded, whole or as one byte range.
/// The caller must hold a seat in the channel and call from a device in its
/// text group. Served bytes count against the channel's daily budget.
#[utoipa::path(
    get,
    path = "/protected/{channel_id}/blobs/{blob_id}",
    responses(
        (status = 200, description = "Blob ciphertext", body = Vec<u8>),
        (status = 206, description = "The requested byte range", body = Vec<u8>),
        (status = 416, description = "The Range header cannot be served")
    ),
    params(
        ("channel_id" = String, Path, description = "Protected channel"),
        ("blob_id" = String, Path, description = "Blob identifier")
    ),
    security(("session_token" = []))
)]
pub async fn fetch_protected_blob(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path((channel_id, blob_id)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response> {
    let settings = Settings::load().await;
    // A value that is not text cannot be a range: the empty string is refused
    let range = headers
        .get(header::RANGE)
        .map(|value| value.to_str().unwrap_or(""));

    fetch(
        &db,
        &user,
        &session,
        &channel_id,
        &blob_id,
        method == Method::HEAD,
        range,
        Timestamp::now_utc(),
        &settings,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{extract::FromRequest, response::IntoResponse};
    use revolt_database::{
        BotInformation, ChannelEntitlementSource, ChannelEntitlementState, ChannelSeat,
        E2EEIdentity, E2EESignedKey, Member, MemberCompositeKey, ProtectedChannelEgress, Server,
    };
    use revolt_permissions::{ChannelPermission, OverrideField, DEFAULT_PERMISSION_SERVER};

    /// The scratch bucket autumn's S3-backed tests use; never the prod one.
    /// Rows carry their bucket, so no config override is needed.
    const TEST_BUCKET: &str = "autumn-upload-tests";

    const SERVER: &str = "01HZXSERVERSERVERSERVERSER";
    const CHANNEL: &str = "01J9Z3K4M5N6P7Q8R9S0T1V2W3";
    const OTHER_CHANNEL: &str = "01J9Z3K4M5N6P7Q8R9S0T1V2W4";
    const UNKNOWN_CHANNEL: &str = "01J9Z3K4M5N6P7Q8R9S0T1V2ZZ";
    const OWNER: &str = "01HZXAAAAAAAAAAAAAAAAAAAAA";
    /// The caller: a plain member, seated, device in the group
    const MEMBER: &str = "01HZXBBBBBBBBBBBBBBBBBBBBB";
    const DEVICE: &str = "00112233445566778899aabbccddeeff";
    const OTHER_DEVICE: &str = "ffeeddccbbaa99887766554433221100";
    const SESSION: &str = "01HZXSESS10NSESS10NSESS10N";
    const WEB_SESSION: &str = "01HZXWEBSESS10NWEBSESS10NW";
    const GROUP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    /// 2026-11-29T15:04:05Z
    const NOW_SECS: i64 = 1_795_964_645;
    const TODAY: i32 = 2026_11_29;

    macro_rules! reference {
        ($db:expr) => {
            match &$db {
                Database::Reference(reference) => reference,
                _ => panic!("these tests use the reference database"),
            }
        };
    }

    fn settings() -> Settings {
        Settings {
            e2ee_enabled: true,
            attachments: true,
            bucket_id: TEST_BUCKET.to_string(),
            storage_per_slot_bytes: 1_000,
            storage_max_share_pct: 100,
            egress_bytes_per_day: 10_000,
        }
    }

    fn user(id: &str) -> User {
        User {
            id: id.to_string(),
            username: format!("user{}", &id[20..]),
            discriminator: "0001".to_string(),
            ..Default::default()
        }
    }

    fn session(id: &str, user_id: &str) -> Session {
        Session {
            id: id.to_string(),
            user_id: user_id.to_string(),
            token: format!("token-{id}"),
            name: "test".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: None,
        }
    }

    fn channel(id: &str, protected: bool, default_permissions: Option<OverrideField>) -> Channel {
        Channel::TextChannel {
            id: id.to_string(),
            server: SERVER.to_string(),
            name: "protected".to_string(),
            description: None,
            icon: None,
            last_message_id: None,
            default_permissions,
            role_permissions: Default::default(),
            nsfw: false,
            spoiler: false,
            voice: None,
            slowmode: None,
            announcement: None,
            protected,
            protected_history: None,
        }
    }

    fn entitlement(state: ChannelEntitlementState) -> ChannelEntitlement {
        ChannelEntitlement {
            id: "01HZXENT1TLEMENTENT1TLEMEN".to_string(),
            channel_id: CHANNEL.to_string(),
            server_id: SERVER.to_string(),
            source: ChannelEntitlementSource::AdminGrant,
            slot_cap: 10,
            device_cap: None,
            state,
            granted_by: "admin".to_string(),
            created_at: Timestamp::now_utc(),
        }
    }

    fn identity(user_id: &str, device_id: &str, session_id: &str) -> E2EEIdentity {
        E2EEIdentity {
            id: format!("{user_id}:{device_id}"),
            user_id: user_id.to_string(),
            device_id: device_id.to_string(),
            protocol_version: 1,
            ed25519_key: "ed".to_string(),
            curve25519_key: "curve".to_string(),
            signature: "sig".to_string(),
            fallback_key: E2EESignedKey {
                key_id: "k".to_string(),
                key: "key".to_string(),
                signature: "sig".to_string(),
            },
            previous_fallback_key: None,
            created_at: Timestamp::now_utc(),
            last_seen_at: Timestamp::now_utc(),
            last_session_id: session_id.to_string(),
        }
    }

    /// An open Text group of `CHANNEL` with `members` as (user, device)
    fn group(members: &[(&str, &str)]) -> MlsGroup {
        let now = serde_json::to_value(Timestamp::now_utc()).unwrap();
        serde_json::from_value(serde_json::json!({
            "_id": GROUP,
            "channel_id": CHANNEL,
            "open": true,
            "created_by": { "user_id": OWNER, "device_id": OTHER_DEVICE },
            "created_at": now,
            "current_epoch": 3,
            "members": members
                .iter()
                .map(|(user_id, device_id)| {
                    serde_json::json!({ "user_id": user_id, "device_id": device_id })
                })
                .collect::<Vec<_>>(),
            "kind": "Text",
        }))
        .unwrap()
    }

    /// One pending removal, as the group stores it
    fn pending_removal() -> serde_json::Value {
        serde_json::json!([
            { "user_id": OWNER, "created_at": serde_json::to_value(Timestamp::now_utc()).unwrap() }
        ])
    }

    fn at(secs: i64) -> Timestamp {
        Timestamp::UNIX_EPOCH
            .checked_add(Duration::seconds(secs))
            .unwrap()
    }

    struct World {
        db: Database,
        user: User,
        session: Session,
    }

    /// `MEMBER` is a member of `SERVER`, seated in the protected `CHANNEL`
    /// (Active entitlement, 10 slots), and `DEVICE`, bound to `SESSION`, is
    /// in the channel's open Text group
    async fn world() -> World {
        let db = Database::Reference(Default::default());

        for id in [OWNER, MEMBER] {
            db.insert_user(&user(id)).await.unwrap();
        }
        let server: Server = serde_json::from_value(serde_json::json!({
            "_id": SERVER,
            "owner": OWNER,
            "name": "protected",
            "channels": [CHANNEL],
            "default_permissions": *DEFAULT_PERMISSION_SERVER as i64,
        }))
        .unwrap();
        db.insert_server(&server).await.unwrap();
        db.insert_or_merge_member(&Member {
            id: MemberCompositeKey {
                server: SERVER.to_string(),
                user: MEMBER.to_string(),
            },
            ..Default::default()
        })
        .await
        .unwrap();
        db.insert_channel(&channel(CHANNEL, true, None))
            .await
            .unwrap();

        {
            let reference = reference!(db);
            let granted = entitlement(ChannelEntitlementState::Active);
            reference
                .channel_entitlements
                .lock()
                .await
                .insert(granted.id.clone(), granted);
            reference.channel_seats.lock().await.insert(
                ChannelSeat::composite_id(CHANNEL, MEMBER),
                ChannelSeat {
                    id: ChannelSeat::composite_id(CHANNEL, MEMBER),
                    channel_id: CHANNEL.to_string(),
                    user_id: MEMBER.to_string(),
                    seated_at: Timestamp::now_utc(),
                    released_at: None,
                    cooldown_until: None,
                    release_cause: None,
                    keys_received_at: None,
                },
            );
            let bound = identity(MEMBER, DEVICE, SESSION);
            reference
                .e2ee_identities
                .lock()
                .await
                .insert(bound.id.clone(), bound);
            reference
                .mls_groups
                .lock()
                .await
                .insert(GROUP.to_string(), group(&[(MEMBER, DEVICE)]));
        }

        World {
            db,
            user: user(MEMBER),
            session: session(SESSION, MEMBER),
        }
    }

    impl World {
        async fn authorize(&self, channel_id: &str) -> Result<(String, LiveAccess)> {
            authorize(&self.db, &self.user, &self.session, channel_id).await
        }

        async fn upload(&self, declared: Option<&str>, body: Multipart) -> Result<String> {
            upload(
                &self.db,
                &self.user,
                &self.session,
                CHANNEL,
                declared,
                body,
                &settings(),
            )
            .await
        }

        async fn fetch(&self, blob_id: &str, head: bool, range: Option<&str>) -> Result<Response> {
            fetch(
                &self.db,
                &self.user,
                &self.session,
                CHANNEL,
                blob_id,
                head,
                range,
                at(NOW_SECS),
                &settings(),
            )
            .await
        }

        async fn set_state(&self, state: Option<ChannelEntitlementState>) {
            let mut entitlements = reference!(self.db).channel_entitlements.lock().await;
            entitlements.clear();
            if let Some(state) = state {
                let granted = entitlement(state);
                entitlements.insert(granted.id.clone(), granted);
            }
        }

        /// Put a blob row straight into the store
        async fn put_row(&self, blob: ProtectedChannelBlob) {
            reference!(self.db)
                .protected_channel_blobs
                .lock()
                .await
                .insert(blob.id.clone(), blob);
        }

        async fn row(&self, id: &str) -> Option<ProtectedChannelBlob> {
            reference!(self.db)
                .protected_channel_blobs
                .lock()
                .await
                .get(id)
                .cloned()
        }

        async fn rows(&self) -> Vec<ProtectedChannelBlob> {
            reference!(self.db)
                .protected_channel_blobs
                .lock()
                .await
                .values()
                .cloned()
                .collect()
        }

        /// Bytes counted against `CHANNEL` today
        async fn egress(&self) -> i64 {
            reference!(self.db)
                .protected_channel_egress
                .lock()
                .await
                .get(&ProtectedChannelEgress::key(CHANNEL, TODAY))
                .map_or(0, |row| row.bytes)
        }

        /// `(used, reserved)` of `CHANNEL`
        async fn storage(&self) -> (i64, i64) {
            let storage = self.db.fetch_protected_storage(CHANNEL).await.unwrap();
            (storage.used, storage.reserved)
        }
    }

    fn blob_row(id: &str, channel_id: &str, state: ProtectedBlobState) -> ProtectedChannelBlob {
        ProtectedChannelBlob {
            id: id.to_string(),
            channel_id: channel_id.to_string(),
            server_id: SERVER.to_string(),
            uploader_user_id: MEMBER.to_string(),
            uploader_device_id: DEVICE.to_string(),
            size: 100,
            bucket_id: TEST_BUCKET.to_string(),
            path: ProtectedChannelBlob::object_path(channel_id, id),
            chunked: false,
            state,
            message_id: None,
            deleted_reason: None,
            held: false,
            created_at: Timestamp::now_utc(),
            updated_at: Timestamp::now_utc(),
        }
    }

    fn kind<T>(result: Result<T>) -> ErrorType {
        match result {
            Ok(_) => panic!("expected a refusal"),
            Err(error) => error.error_type,
        }
    }

    /// Status and JSON body of an error, as a client receives it
    async fn wire(error: Error) -> (u16, serde_json::Value) {
        let response = error.into_response();
        let status = response.status().as_u16();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    async fn body_of(response: Response) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec()
    }

    fn header_of(response: &Response, name: header::HeaderName) -> Option<String> {
        response
            .headers()
            .get(name)
            .map(|value| value.to_str().unwrap().to_string())
    }

    async fn multipart(field: &str, bytes: &[u8]) -> Multipart {
        let boundary = "blobboundary";
        let mut body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"blob\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let request = axum::http::Request::builder()
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(body))
            .unwrap();
        Multipart::from_request(request, &()).await.unwrap()
    }

    /// A body no test expects to be read
    async fn unread_body() -> Multipart {
        multipart(BLOB_FIELD_NAME, b"unread").await
    }

    // -----------------------------------------------------------------
    // Pure decisions
    // -----------------------------------------------------------------

    #[test]
    fn ciphertext_cap_follows_the_ae2a_formula() {
        // Header, the plaintext, one tag per started 1 MiB chunk
        assert_eq!(ae2a_ciphertext_len(0), 12 + 16);
        assert_eq!(ae2a_ciphertext_len(1), 12 + 1 + 16);
        assert_eq!(ae2a_ciphertext_len(1024 * 1024), 12 + 1024 * 1024 + 16);
        assert_eq!(
            ae2a_ciphertext_len(1024 * 1024 + 1),
            12 + 1024 * 1024 + 1 + 32
        );

        // The same arithmetic as the one-shot E2EE route's size test
        let plaintext_cap: usize = 90_000_000;
        let worst_case = 12 + plaintext_cap + plaintext_cap.div_ceil(1024 * 1024) * 16;
        assert_eq!(ae2a_ciphertext_len(plaintext_cap as u64), worst_case as u64);
        assert!(worst_case <= crate::e2ee::MAX_E2EE_BLOB_SIZE);

        // S3a: 20 MiB of plaintext in 20 chunks
        assert_eq!(MAX_PROTECTED_BLOB_PLAINTEXT, 20_971_520);
        assert_eq!(MAX_PROTECTED_BLOB_SIZE, 20_971_852);
        assert!(MAX_PROTECTED_BLOB_SIZE < PROTECTED_BLOB_BODY_LIMIT);
        // Far under the 95 MB request line of the edge
        assert!(PROTECTED_BLOB_BODY_LIMIT < 95_000_000);
    }

    #[test]
    fn flags_are_checked_in_order() {
        assert!(flag_gate(true, true).is_ok());
        for (e2ee, attachments, feature) in [
            (false, true, "e2ee"),
            (false, false, "e2ee"),
            (true, false, "protected_attachments"),
        ] {
            match kind(flag_gate(e2ee, attachments)) {
                ErrorType::FeatureDisabled { feature: named } => assert_eq!(named, feature),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn declared_length_is_checked() {
        assert_eq!(declared_blob_len(Some("1")).unwrap(), 1);
        assert_eq!(
            declared_blob_len(Some("20971852")).unwrap(),
            MAX_PROTECTED_BLOB_SIZE as u64
        );

        assert!(matches!(
            kind(declared_blob_len(Some("0"))),
            ErrorType::FileTooSmall
        ));
        assert!(matches!(
            kind(declared_blob_len(Some("20971853"))),
            ErrorType::FileTooLarge { max } if max == MAX_PROTECTED_BLOB_SIZE
        ));

        for bad in [
            None,
            Some(""),
            Some("+5"),
            Some("-5"),
            Some("5 "),
            Some("0x10"),
            Some("1e3"),
            Some("99999999999999999999999999"),
        ] {
            assert!(
                matches!(
                    kind(declared_blob_len(bad)),
                    ErrorType::ProtectedBlobInvalid
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn allowance_is_per_slot_times_slots() {
        assert_eq!(
            storage_allowance(5_000_000_000, 10).unwrap(),
            50_000_000_000
        );
        assert_eq!(storage_allowance(5_000_000_000, 0).unwrap(), 0);
        assert_eq!(storage_allowance(i64::MAX, 1).unwrap(), i64::MAX);

        // An overflow or a broken config refuses; nothing wraps
        for (per_slot, slots) in [(i64::MAX, 2), (i64::MAX / 2 + 1, 2), (0, 10), (-1, 10)] {
            assert!(
                matches!(
                    kind(storage_allowance(per_slot, slots)),
                    ErrorType::InternalError
                ),
                "{per_slot} x {slots}"
            );
        }
    }

    #[test]
    fn entitlement_and_removal_gates() {
        for state in [
            ChannelEntitlementState::Active,
            ChannelEntitlementState::Grace,
        ] {
            assert!(entitlement_allows_files(Some(&entitlement(state))).is_ok());
        }
        for state in [
            ChannelEntitlementState::Frozen,
            ChannelEntitlementState::Deleted,
        ] {
            assert!(matches!(
                kind(entitlement_allows_files(Some(&entitlement(state)))),
                ErrorType::ProtTankFrozen
            ));
        }
        // No entitlement refuses too
        assert!(matches!(
            kind(entitlement_allows_files(None)),
            ErrorType::ProtTankFrozen
        ));

        let mut text_group = group(&[(MEMBER, DEVICE)]);
        assert!(refuse_if_resecuring(&text_group).is_ok());
        text_group.pending_removals = serde_json::from_value(pending_removal()).unwrap();
        match kind(refuse_if_resecuring(&text_group)) {
            ErrorType::ProtectedChannelResecuring { reason } => {
                assert_eq!(reason, "pending_removal")
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn only_this_channels_attached_or_own_uploaded_blobs_are_visible() {
        let visible = |blob: &ProtectedChannelBlob| blob_visible_to(blob, CHANNEL, MEMBER, DEVICE);

        assert!(visible(&blob_row(
            "a",
            CHANNEL,
            ProtectedBlobState::Attached
        )));
        assert!(visible(&blob_row(
            "a",
            CHANNEL,
            ProtectedBlobState::Uploaded
        )));
        assert!(!visible(&blob_row(
            "a",
            CHANNEL,
            ProtectedBlobState::Reserved
        )));
        assert!(!visible(&blob_row(
            "a",
            CHANNEL,
            ProtectedBlobState::Deleted
        )));

        // A row of another channel is never visible, whatever its state
        for state in [ProtectedBlobState::Attached, ProtectedBlobState::Uploaded] {
            assert!(!visible(&blob_row("a", OTHER_CHANNEL, state)));
        }

        // `Uploaded` is the uploading device's only
        let mut other_device = blob_row("a", CHANNEL, ProtectedBlobState::Uploaded);
        other_device.uploader_device_id = OTHER_DEVICE.to_string();
        assert!(!visible(&other_device));
        let mut other_user = blob_row("a", CHANNEL, ProtectedBlobState::Uploaded);
        other_user.uploader_user_id = OWNER.to_string();
        assert!(!visible(&other_user));

        // Anyone seated may read another member's attached blob
        let mut attached = other_user.clone();
        attached.state = ProtectedBlobState::Attached;
        assert!(visible(&attached));

        // `held` changes nothing for members
        let mut held = blob_row("a", CHANNEL, ProtectedBlobState::Attached);
        held.held = true;
        assert!(visible(&held));
        held.state = ProtectedBlobState::Deleted;
        assert!(!visible(&held));
    }

    #[test]
    fn range_parsing_is_strict() {
        use BlobRange::{Full, Partial, Unsatisfiable};

        assert_eq!(parse_blob_range(None, 100), Full);
        assert_eq!(parse_blob_range(Some("bytes=0-49"), 100), Partial(0, 49));
        assert_eq!(parse_blob_range(Some("bytes=0-0"), 100), Partial(0, 0));
        assert_eq!(parse_blob_range(Some("bytes=99-99"), 100), Partial(99, 99));
        // End clamps to the blob
        assert_eq!(parse_blob_range(Some("bytes=50-500"), 100), Partial(50, 99));
        // Open-ended and suffix forms
        assert_eq!(parse_blob_range(Some("bytes=30-"), 100), Partial(30, 99));
        assert_eq!(parse_blob_range(Some("bytes=-20"), 100), Partial(80, 99));
        assert_eq!(parse_blob_range(Some("bytes=-500"), 100), Partial(0, 99));

        // Out of bounds
        for header in ["bytes=100-", "bytes=200-300", "bytes=-0", "bytes=100-100"] {
            assert_eq!(
                parse_blob_range(Some(header), 100),
                Unsatisfiable,
                "{header}"
            );
        }
        // Malformed, inverted, multi-range, another unit: refused, never
        // served whole
        for header in [
            "",
            "bytes",
            "bytes=",
            "bytes=-",
            "bytes=5",
            "bytes=9-5",
            "bytes=a-b",
            "bytes=+1-5",
            "bytes=1-+5",
            "bytes= 1-5",
            "bytes=0-1,5-9",
            "bytes=--5",
            "bytes=99999999999999999999999-",
            "chapters=1-2",
            "Bytes=0-1",
        ] {
            assert_eq!(
                parse_blob_range(Some(header), 100),
                Unsatisfiable,
                "{header:?}"
            );
        }
        // Nothing to serve from an empty blob
        assert_eq!(parse_blob_range(Some("bytes=0-"), 0), Unsatisfiable);
    }

    #[test]
    fn egress_window_is_the_utc_day() {
        let window = |secs: i64| {
            let window = egress_window(secs).unwrap();
            (window.day, window.retry_after, window.expires_at_secs)
        };

        assert_eq!(window(0), (1970_01_01, 86_400, 259_200));
        // A leap day, at noon
        assert_eq!(window(951_825_600), (2000_02_29, 43_200, 952_041_600));
        assert_eq!(window(1_709_251_199), (2024_02_29, 1, 1_709_424_000));
        // The last second of a year, then the first of the next
        assert_eq!(window(1_735_689_599), (2024_12_31, 1, 1_735_862_400));
        assert_eq!(window(1_735_689_600), (2025_01_01, 86_400, 1_735_948_800));
        assert_eq!(window(NOW_SECS), (TODAY, 32_155, 1_796_169_600));
        // 2100 is not a leap year
        assert_eq!(window(4_107_542_401), (2100_03_01, 86_399, 4_107_801_600));

        // `expires_at` is the end of the day plus two days
        for secs in [0, 951_825_600, NOW_SECS] {
            let (_, retry_after, expires_at) = window(secs);
            assert_eq!(expires_at, secs + retry_after as i64 + 2 * 86_400);
            assert!((1..=86_400).contains(&retry_after));
        }

        // Outside what a yyyymmdd day can hold
        assert_eq!(egress_window(-1), None);
        assert_eq!(egress_window(253_402_300_799).unwrap().day, 9999_12_31);
        assert_eq!(egress_window(253_402_300_800), None);
    }

    #[test]
    fn egress_refusals() {
        assert!(egress_verdict(Ok(true), 60).is_ok());

        // Over the budget: 429 until the next UTC midnight
        match kind(egress_verdict(Ok(false), 60)) {
            ErrorType::InSlowmode { retry_after } => assert_eq!(retry_after, 60),
            other => panic!("{other:?}"),
        }

        // A rejected add is a server bug, never a 429
        assert!(matches!(
            kind(egress_verdict(Err(create_error!(InvalidOperation)), 60)),
            ErrorType::InternalError
        ));
        // Any other failure passes through
        assert!(matches!(
            kind(egress_verdict(
                Err(create_error!(DatabaseError {
                    operation: "update_one".to_string(),
                    collection: "protected_channel_egress".to_string()
                })),
                60
            )),
            ErrorType::DatabaseError { .. }
        ));
    }

    #[test]
    fn upload_failures_are_remapped() {
        assert!(matches!(
            stream_failure(create_error!(FileTooSmall)).error_type,
            ErrorType::ProtectedBlobInvalid
        ));
        assert!(matches!(
            stream_failure(create_error!(FileTooLarge { max: 5 })).error_type,
            ErrorType::ProtectedBlobInvalid
        ));
        assert!(matches!(
            stream_failure(create_error!(ProtectedBlobInvalid)).error_type,
            ErrorType::ProtectedBlobInvalid
        ));
        assert!(matches!(
            stream_failure(create_error!(InternalError)).error_type,
            ErrorType::InternalError
        ));

        // The quota refusals reach the client; an invalid row is a bug
        assert!(matches!(
            reservation_refusal(create_error!(ProtectedStorageFull {
                used: 1,
                allowance: 2
            }))
            .error_type,
            ErrorType::ProtectedStorageFull {
                used: 1,
                allowance: 2
            }
        ));
        assert!(matches!(
            reservation_refusal(create_error!(ProtectedStorageShareFull {
                used: 1,
                max_share: 2
            }))
            .error_type,
            ErrorType::ProtectedStorageShareFull {
                used: 1,
                max_share: 2
            }
        ));
        assert!(matches!(
            reservation_refusal(create_error!(InvalidOperation)).error_type,
            ErrorType::InternalError
        ));
    }

    #[test]
    fn object_is_deleted_only_when_no_row_owns_it() {
        // The row is `Deleted` now, or gone
        assert!(object_is_unowned(&Ok(())));
        assert!(object_is_unowned(&Err(create_error!(NotFound))));
        // A claim landed first, or the state is unknown: keep the object
        assert!(!object_is_unowned(&Err(create_error!(
            ProtectedBlobInvalid
        ))));
        assert!(!object_is_unowned(&Err(create_error!(InternalError))));
    }

    // -----------------------------------------------------------------
    // Check order, on the reference database
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn seated_device_passes() {
        let world = world().await;
        let (device_id, access) = world.authorize(CHANNEL).await.unwrap();
        assert_eq!(device_id, DEVICE);
        assert_eq!(access.channel.id(), CHANNEL);
        assert_eq!(access.server_id, SERVER);
        assert_eq!(access.group.id, GROUP);
    }

    #[tokio::test]
    async fn every_access_miss_is_the_same_404() {
        let mut answers: Vec<(&str, Result<(String, LiveAccess)>)> = vec![];

        let case = world().await;
        answers.push(("unknown channel", case.authorize(UNKNOWN_CHANNEL).await));

        let case = world().await;
        reference!(case.db)
            .channels
            .lock()
            .await
            .insert(CHANNEL.to_string(), channel(CHANNEL, false, None));
        answers.push(("not protected", case.authorize(CHANNEL).await));

        let case = world().await;
        reference!(case.db).server_members.lock().await.clear();
        answers.push(("not a member", case.authorize(CHANNEL).await));

        let case = world().await;
        reference!(case.db).channels.lock().await.insert(
            CHANNEL.to_string(),
            channel(
                CHANNEL,
                true,
                Some(OverrideField {
                    a: 0,
                    d: ChannelPermission::ViewChannel as i64,
                }),
            ),
        );
        answers.push(("no ViewChannel", case.authorize(CHANNEL).await));

        let mut case = world().await;
        case.user.privileged = true;
        answers.push(("staff", case.authorize(CHANNEL).await));

        let case = world().await;
        reference!(case.db).channel_seats.lock().await.clear();
        answers.push(("no seat", case.authorize(CHANNEL).await));

        let case = world().await;
        reference!(case.db)
            .channel_seats
            .lock()
            .await
            .get_mut(&ChannelSeat::composite_id(CHANNEL, MEMBER))
            .unwrap()
            .released_at = Some(Timestamp::now_utc());
        answers.push(("released seat", case.authorize(CHANNEL).await));

        let case = world().await;
        reference!(case.db)
            .mls_groups
            .lock()
            .await
            .insert(GROUP.to_string(), group(&[(MEMBER, OTHER_DEVICE)]));
        answers.push(("another device of the user", case.authorize(CHANNEL).await));

        let case = world().await;
        reference!(case.db)
            .mls_groups
            .lock()
            .await
            .insert(GROUP.to_string(), group(&[(OWNER, DEVICE)]));
        answers.push((
            "the device id under another user",
            case.authorize(CHANNEL).await,
        ));

        let case = world().await;
        reference!(case.db)
            .mls_groups
            .lock()
            .await
            .get_mut(GROUP)
            .unwrap()
            .open = false;
        answers.push(("no open group", case.authorize(CHANNEL).await));

        let case = world().await;
        reference!(case.db)
            .mls_groups
            .lock()
            .await
            .get_mut(GROUP)
            .unwrap()
            .kind = MlsGroupKind::Call;
        answers.push(("a Call group only", case.authorize(CHANNEL).await));

        assert_eq!(answers.len(), 11);
        for (case, answer) in answers {
            let error = match answer {
                Ok(_) => panic!("{case}: passed"),
                Err(error) => error,
            };
            assert!(
                matches!(error.error_type, ErrorType::NotFound),
                "{case}: {error:?}"
            );
            assert_eq!(
                wire(error).await,
                (404, serde_json::json!({ "type": "NotFound" })),
                "{case}"
            );
        }
    }

    #[tokio::test]
    async fn unbound_session_is_refused_before_the_channel_is_read() {
        let world = world().await;

        // Another session of the same user, bound to no device
        let web = session(WEB_SESSION, MEMBER);
        for channel_id in [CHANNEL, UNKNOWN_CHANNEL] {
            assert!(matches!(
                kind(authorize(&world.db, &world.user, &web, channel_id).await),
                ErrorType::NotAuthenticated
            ));
        }

        // A bot, even with a bound session id
        let mut bot = user(MEMBER);
        bot.bot = Some(BotInformation {
            owner: OWNER.to_string(),
        });
        assert!(matches!(
            kind(authorize(&world.db, &bot, &world.session, CHANNEL).await),
            ErrorType::NotAuthenticated
        ));

        // A session of someone else
        assert!(matches!(
            kind(authorize(&world.db, &user(OWNER), &world.session, CHANNEL).await),
            ErrorType::NotAuthenticated
        ));
    }

    #[tokio::test]
    async fn flags_come_before_everything() {
        let world = world().await;
        let web = session(WEB_SESSION, MEMBER);

        for (e2ee_enabled, attachments, feature) in [
            (false, true, "e2ee"),
            (true, false, "protected_attachments"),
        ] {
            let off = Settings {
                e2ee_enabled,
                attachments,
                ..settings()
            };

            // Even for an unbound session on an unknown channel
            let uploaded = upload(
                &world.db,
                &world.user,
                &web,
                UNKNOWN_CHANNEL,
                Some("5"),
                unread_body().await,
                &off,
            )
            .await;
            match kind(uploaded) {
                ErrorType::FeatureDisabled { feature: named } => assert_eq!(named, feature),
                other => panic!("{other:?}"),
            }

            let fetched = fetch(
                &world.db,
                &world.user,
                &web,
                UNKNOWN_CHANNEL,
                "blob",
                false,
                None,
                at(NOW_SECS),
                &off,
            )
            .await;
            match kind(fetched) {
                ErrorType::FeatureDisabled { feature: named } => assert_eq!(named, feature),
                other => panic!("{other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn frozen_is_answered_to_seated_members_only() {
        for state in [
            Some(ChannelEntitlementState::Frozen),
            Some(ChannelEntitlementState::Deleted),
            None,
        ] {
            // Seated: the stage is theirs to see
            let case = world().await;
            case.set_state(state.clone()).await;
            assert!(
                matches!(
                    kind(case.upload(Some("5"), unread_body().await).await),
                    ErrorType::ProtTankFrozen
                ),
                "{state:?}"
            );
            assert!(
                matches!(
                    kind(case.fetch("blob", false, None).await),
                    ErrorType::ProtTankFrozen
                ),
                "{state:?}"
            );

            // Unseated: the same 404 as on a live channel
            reference!(case.db).channel_seats.lock().await.clear();
            assert!(
                matches!(
                    kind(case.upload(Some("5"), unread_body().await).await),
                    ErrorType::NotFound
                ),
                "{state:?}"
            );
            assert!(
                matches!(
                    kind(case.fetch("blob", false, None).await),
                    ErrorType::NotFound
                ),
                "{state:?}"
            );
            assert!(case.rows().await.is_empty());
        }
    }

    #[tokio::test]
    async fn refusals_before_the_reservation_write_nothing() {
        // A pending removal refuses the upload, not the fetch
        let case = world().await;
        case.put_row(blob_row("attached", CHANNEL, ProtectedBlobState::Attached))
            .await;
        reference!(case.db)
            .mls_groups
            .lock()
            .await
            .get_mut(GROUP)
            .unwrap()
            .pending_removals = serde_json::from_value(pending_removal()).unwrap();
        match kind(case.upload(Some("5"), unread_body().await).await) {
            ErrorType::ProtectedChannelResecuring { reason } => {
                assert_eq!(reason, "pending_removal")
            }
            other => panic!("{other:?}"),
        }
        // The fetch gets as far as its Range check
        let response = case
            .fetch("attached", false, Some("bytes=100-"))
            .await
            .unwrap();
        assert_eq!(response.status(), 416);

        // A frozen channel answers before the pending removal
        case.set_state(Some(ChannelEntitlementState::Frozen)).await;
        assert!(matches!(
            kind(case.upload(Some("5"), unread_body().await).await),
            ErrorType::ProtTankFrozen
        ));
        assert_eq!(case.rows().await.len(), 1);

        // Step 7: the declared length
        let case = world().await;
        for declared in [None, Some("x"), Some("-1")] {
            assert!(
                matches!(
                    kind(case.upload(declared, unread_body().await).await),
                    ErrorType::ProtectedBlobInvalid
                ),
                "{declared:?}"
            );
        }
        assert!(matches!(
            kind(case.upload(Some("0"), unread_body().await).await),
            ErrorType::FileTooSmall
        ));
        assert!(matches!(
            kind(case.upload(Some("20971853"), unread_body().await).await),
            ErrorType::FileTooLarge { .. }
        ));

        // Step 8: over the allowance (10 slots x 1000 bytes)
        match kind(case.upload(Some("10001"), unread_body().await).await) {
            ErrorType::ProtectedStorageFull { used, allowance } => {
                assert_eq!((used, allowance), (0, 10_000))
            }
            other => panic!("{other:?}"),
        }

        assert!(case.rows().await.is_empty());
        assert_eq!(case.storage().await, (0, 0));
    }

    #[tokio::test]
    async fn fetch_lookup_hides_every_other_row() {
        let world = world().await;

        let mut other_device = blob_row("otherdevice", CHANNEL, ProtectedBlobState::Uploaded);
        other_device.uploader_device_id = OTHER_DEVICE.to_string();
        for row in [
            blob_row("attached", CHANNEL, ProtectedBlobState::Attached),
            blob_row("uploaded", CHANNEL, ProtectedBlobState::Uploaded),
            blob_row("reserved", CHANNEL, ProtectedBlobState::Reserved),
            blob_row("deleted", CHANNEL, ProtectedBlobState::Deleted),
            blob_row("foreign", OTHER_CHANNEL, ProtectedBlobState::Attached),
            other_device,
        ] {
            world.put_row(row).await;
        }

        for id in ["attached", "uploaded"] {
            let blob = visible_blob(&world.db, CHANNEL, id, MEMBER, DEVICE)
                .await
                .unwrap();
            assert_eq!(blob.id, id);
        }

        let outsider = wire(not_found()).await;
        for id in ["reserved", "deleted", "foreign", "otherdevice", "missing"] {
            let refusal = match visible_blob(&world.db, CHANNEL, id, MEMBER, DEVICE).await {
                Ok(_) => panic!("{id}: visible"),
                Err(error) => error,
            };
            assert!(matches!(refusal.error_type, ErrorType::NotFound), "{id}");
            // The same answer as an access miss
            assert_eq!(wire(refusal).await, outsider, "{id}");

            // Through the route too
            assert!(
                matches!(
                    kind(world.fetch(id, false, None).await),
                    ErrorType::NotFound
                ),
                "{id}"
            );
        }
        // Nothing was charged
        assert_eq!(world.egress().await, 0);
    }

    #[tokio::test]
    async fn egress_is_counted_and_refused_over_the_budget() {
        let world = world().await;
        let db = &world.db;

        charge_channel_egress(db, CHANNEL, MEMBER, 600, NOW_SECS, 1_000)
            .await
            .unwrap();
        charge_channel_egress(db, CHANNEL, MEMBER, 400, NOW_SECS, 1_000)
            .await
            .unwrap();
        assert_eq!(world.egress().await, 1_000);

        // Over the budget: 429 until the next UTC midnight, nothing added
        match kind(charge_channel_egress(db, CHANNEL, MEMBER, 1, NOW_SECS, 1_000).await) {
            ErrorType::InSlowmode { retry_after } => assert_eq!(retry_after, 32_155),
            other => panic!("{other:?}"),
        }
        assert_eq!(world.egress().await, 1_000);

        // The day's row expires at the end of the day plus two days
        let expires_at = reference!(world.db)
            .protected_channel_egress
            .lock()
            .await
            .get(&ProtectedChannelEgress::key(CHANNEL, TODAY))
            .unwrap()
            .expires_at;
        assert_eq!(
            expires_at
                .duration_since(Timestamp::UNIX_EPOCH)
                .whole_seconds(),
            1_796_169_600
        );

        // The next day starts from zero
        charge_channel_egress(db, CHANNEL, MEMBER, 1_000, NOW_SECS + 86_400, 1_000)
            .await
            .unwrap();
        assert_eq!(world.egress().await, 1_000);

        // The route never sends zero bytes to the driver; if it did, the
        // driver's refusal is a 500 and never a 429
        assert!(matches!(
            kind(charge_channel_egress(db, CHANNEL, MEMBER, 0, NOW_SECS, 1_000).await),
            ErrorType::InternalError
        ));
    }

    // -----------------------------------------------------------------
    // Store-backed (the scratch bucket, like the other autumn S3 tests)
    // -----------------------------------------------------------------

    async fn ensure_bucket() {
        use revolt_files::{EncryptionKey, FileStorageRepository, S3Storage};
        let storage = S3Storage::from_config(EncryptionKey::from_config().await).await;
        // Already-exists is fine
        let _ = storage.create_bucket(TEST_BUCKET).await;
    }

    async fn object_exists(blob: &ProtectedChannelBlob) -> bool {
        revolt_files::object_exists_in_s3(&blob.bucket_id, &blob.path)
            .await
            .unwrap()
    }

    /// A fresh `Reserved` row of 100 bytes, inserted through the driver
    async fn reserved(world: &World) -> ProtectedChannelBlob {
        let blob = blob_row(
            &ulid::Ulid::new().to_string(),
            CHANNEL,
            ProtectedBlobState::Reserved,
        );
        world
            .db
            .insert_protected_blob_reserved(&blob, 10_000, 100)
            .await
            .unwrap();
        assert_eq!(world.storage().await, (0, 100));
        blob
    }

    #[tokio::test]
    async fn upload_then_fetch_round_trip() {
        ensure_bucket().await;
        let world = world().await;
        let data: Vec<u8> = (0..200u8).collect();

        let id = world
            .upload(Some("200"), multipart(BLOB_FIELD_NAME, &data).await)
            .await
            .unwrap();

        let row = world.row(&id).await.expect("the row");
        assert_eq!(row.state, ProtectedBlobState::Uploaded);
        assert_eq!(row.size, 200);
        assert_eq!(row.channel_id, CHANNEL);
        assert_eq!(row.server_id, SERVER);
        assert_eq!(row.uploader_user_id, MEMBER);
        assert_eq!(row.uploader_device_id, DEVICE);
        assert_eq!(row.path, format!("e2ee_pc/{CHANNEL}/{id}"));
        assert_eq!(row.bucket_id, TEST_BUCKET);
        assert_eq!(world.storage().await, (200, 0));
        assert!(object_exists(&row).await);

        // The whole blob, to the uploading device before it is attached
        let response = world.fetch(&id, false, None).await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            header_of(&response, header::CONTENT_TYPE).as_deref(),
            Some("application/octet-stream")
        );
        assert_eq!(
            header_of(&response, header::CONTENT_DISPOSITION).as_deref(),
            Some("attachment")
        );
        assert_eq!(
            header_of(&response, header::CACHE_CONTROL).as_deref(),
            Some("private, no-store")
        );
        assert_eq!(
            header_of(&response, header::ACCEPT_RANGES).as_deref(),
            Some("bytes")
        );
        assert_eq!(
            header_of(&response, header::CONTENT_LENGTH).as_deref(),
            Some("200")
        );
        assert_eq!(header_of(&response, header::CONTENT_RANGE), None);
        assert_eq!(body_of(response).await, data);
        assert_eq!(world.egress().await, 200);

        // A range is charged its own length
        let response = world.fetch(&id, false, Some("bytes=10-19")).await.unwrap();
        assert_eq!(response.status(), 206);
        assert_eq!(
            header_of(&response, header::CONTENT_RANGE).as_deref(),
            Some("bytes 10-19/200")
        );
        assert_eq!(
            header_of(&response, header::CONTENT_LENGTH).as_deref(),
            Some("10")
        );
        assert_eq!(body_of(response).await, data[10..=19].to_vec());
        assert_eq!(world.egress().await, 210);

        // HEAD: the headers, no body, nothing charged
        let response = world.fetch(&id, true, None).await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            header_of(&response, header::CONTENT_LENGTH).as_deref(),
            Some("200")
        );
        assert!(body_of(response).await.is_empty());
        assert_eq!(world.egress().await, 210);

        // 416: nothing charged
        for range in ["bytes=200-", "bytes=9-5", "garbage"] {
            let response = world.fetch(&id, false, Some(range)).await.unwrap();
            assert_eq!(response.status(), 416, "{range}");
            assert_eq!(
                header_of(&response, header::CONTENT_RANGE).as_deref(),
                Some("bytes */200")
            );
            assert!(body_of(response).await.is_empty());
        }
        assert_eq!(world.egress().await, 210);

        // Over the day's budget (10 000): refused whole, nothing charged,
        // and the blob stays
        reference!(world.db)
            .protected_channel_egress
            .lock()
            .await
            .get_mut(&ProtectedChannelEgress::key(CHANNEL, TODAY))
            .unwrap()
            .bytes = 9_900;
        match kind(world.fetch(&id, false, None).await) {
            ErrorType::InSlowmode { retry_after } => assert_eq!(retry_after, 32_155),
            other => panic!("{other:?}"),
        }
        assert_eq!(world.egress().await, 9_900);
        // A smaller range still fits
        let response = world.fetch(&id, false, Some("bytes=0-99")).await.unwrap();
        assert_eq!(body_of(response).await, data[..100].to_vec());
        assert_eq!(world.egress().await, 10_000);
        assert_eq!(
            world.row(&id).await.unwrap().state,
            ProtectedBlobState::Uploaded
        );
        assert!(object_exists(&row).await);

        let _ = delete_from_s3(&row.bucket_id, &row.path).await;
    }

    #[tokio::test]
    async fn failed_upload_releases_the_reservation_and_leaves_no_object() {
        ensure_bucket().await;
        let data = [7u8; 50];

        for (case, declared, field) in [
            ("short body", "51", BLOB_FIELD_NAME),
            ("long body", "49", BLOB_FIELD_NAME),
            ("wrong field name", "50", "document"),
        ] {
            let world = world().await;
            let refusal = kind(
                world
                    .upload(Some(declared), multipart(field, &data).await)
                    .await,
            );
            assert!(
                matches!(refusal, ErrorType::ProtectedBlobInvalid),
                "{case}: {refusal:?}"
            );

            let rows = world.rows().await;
            assert_eq!(rows.len(), 1, "{case}");
            assert_eq!(rows[0].state, ProtectedBlobState::Deleted, "{case}");
            assert_eq!(
                rows[0].deleted_reason,
                Some(ProtectedBlobDeletedReason::Aborted),
                "{case}"
            );
            assert_eq!(world.storage().await, (0, 0), "{case}");
            assert!(!object_exists(&rows[0]).await, "{case}");

            // A deleted row is not served, even to its uploader
            assert!(
                matches!(
                    kind(world.fetch(&rows[0].id, false, None).await),
                    ErrorType::NotFound
                ),
                "{case}"
            );
        }
    }

    #[tokio::test]
    async fn stream_error_aborts_the_upload() {
        ensure_bucket().await;
        let world = world().await;
        let blob = reserved(&world).await;

        let stream = futures::stream::iter(vec![
            Ok(vec![1u8; 60]),
            Err(create_error!(ProtectedBlobInvalid)),
        ]);
        let refusal = kind(store_reserved_blob(&world.db, &blob, stream, 1_000).await);
        assert!(
            matches!(refusal, ErrorType::ProtectedBlobInvalid),
            "{refusal:?}"
        );

        let row = world.row(&blob.id).await.unwrap();
        assert_eq!(row.state, ProtectedBlobState::Deleted);
        assert_eq!(
            row.deleted_reason,
            Some(ProtectedBlobDeletedReason::Aborted)
        );
        assert_eq!(world.storage().await, (0, 0));
        assert!(!object_exists(&blob).await);
    }

    #[tokio::test]
    async fn object_is_deleted_when_the_row_is_gone_after_the_stream() {
        ensure_bucket().await;
        let world = world().await;
        let blob = reserved(&world).await;

        // The row disappears while the last chunk is in flight
        let (db, id) = (world.db.clone(), blob.id.clone());
        let stream = futures::stream::unfold(0u8, move |sent| {
            let (db, id) = (db.clone(), id.clone());
            async move {
                match sent {
                    0 => Some((Ok::<Vec<u8>, Error>(vec![1u8; 60]), 1)),
                    1 => {
                        reference!(db)
                            .protected_channel_blobs
                            .lock()
                            .await
                            .remove(&id);
                        Some((Ok(vec![2u8; 40]), 2))
                    }
                    _ => None,
                }
            }
        });

        let refusal = kind(store_reserved_blob(&world.db, &blob, Box::pin(stream), 1_000).await);
        assert!(matches!(refusal, ErrorType::InternalError), "{refusal:?}");
        assert!(world.row(&blob.id).await.is_none());
        assert!(!object_exists(&blob).await);
    }

    #[tokio::test]
    async fn attached_blob_keeps_its_object_when_the_commit_fails() {
        ensure_bucket().await;
        let world = world().await;
        let blob = reserved(&world).await;

        // Not reachable through the routes (only this request can commit
        // the row); forced here to pin that a live row keeps its object
        let (db, id) = (world.db.clone(), blob.id.clone());
        let stream = futures::stream::unfold(false, move |sent| {
            let (db, id) = (db.clone(), id.clone());
            async move {
                if sent {
                    return None;
                }
                reference!(db)
                    .protected_channel_blobs
                    .lock()
                    .await
                    .get_mut(&id)
                    .unwrap()
                    .state = ProtectedBlobState::Attached;
                Some((Ok::<Vec<u8>, Error>(vec![3u8; 100]), true))
            }
        });

        let refusal = kind(store_reserved_blob(&world.db, &blob, Box::pin(stream), 1_000).await);
        assert!(matches!(refusal, ErrorType::InternalError), "{refusal:?}");
        assert_eq!(
            world.row(&blob.id).await.unwrap().state,
            ProtectedBlobState::Attached
        );
        assert!(object_exists(&blob).await);

        let _ = delete_from_s3(&blob.bucket_id, &blob.path).await;
    }
}
