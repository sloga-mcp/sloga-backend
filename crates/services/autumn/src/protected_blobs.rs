//! Channel-owned encrypted files of protected channels (S3; design 7.7.3,
//! 7.7.7, 7.7.12).
//!
//! The server stores and serves ciphertext and nothing else: no mime check,
//! no file name, no probing. Name, type and key ride inside the message
//! envelope. Access is decided by live state on every request (the seat,
//! the seat reconciler's access predicate and the open Text group), and
//! every access miss answers the same 404.

use axum::{
    body::Body,
    extract::{Multipart, Path, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use futures::{Stream, StreamExt};
use revolt_config::{config, report_internal_error, E2eeAttachmentFeatures, TransferMode};
use revolt_database::{
    iso8601_timestamp::{Duration, Timestamp},
    protected_slot_allowance,
    util::{permissions::DatabasePermissionQuery, protected_access::seat_holder_lacks_access},
    Channel, ChannelEntitlement, Database, MlsGroup, MlsGroupKind, PoolKey,
    ProtectedBlobDeletedReason, ProtectedBlobState, ProtectedChannelBlob, Session, User,
};
use revolt_files::{
    canonical_e2ee_path, delete_from_s3, fetch_range_from_s3, fetch_stream_from_s3,
    head_object_in_s3, sign_e2ee_link, upload_raw_stream_to_s3, LinkOp, LinkRoute, LinkSigner,
};
use revolt_permissions::{calculate_channel_permissions, ChannelPermission};
use revolt_result::{create_error, Error, ErrorType, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration as StdDuration;
use tokio::time::Instant;
use utoipa::ToSchema;

use crate::e2ee_egress::{
    check_fleet_chunked, count_direct, count_fleet_one_shot, limits_for, link_store_now,
    meter_fleet, note_store_clock, FleetStep, Prechecked,
};
use crate::e2ee_upload::e2ee_attachments;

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

/// Longest wait for the next piece of an upload body. Only the wait on the
/// client counts, not the time the store takes between two reads.
pub const UPLOAD_IDLE_TIMEOUT: StdDuration = StdDuration::from_secs(30);

/// Longest an upload may take, from its reservation to its last byte
pub const UPLOAD_TOTAL_TIMEOUT: StdDuration = StdDuration::from_secs(10 * 60);

/// `UPLOAD_TOTAL_TIMEOUT`, or what a test put in its place
fn upload_total_timeout() -> StdDuration {
    #[cfg(test)]
    if let Some(total) = tests::total_timeout_override() {
        return total;
    }

    UPLOAD_TOTAL_TIMEOUT
}

const SECONDS_PER_DAY: i64 = 86_400;

/// Longest byte range one download link is signed for
const LINK_MAX_RANGE: u64 = 33_554_432;

/// Shortest byte range one download link is signed for, unless less than
/// this is left of the object from the start of the range
const LINK_MIN_RANGE: u64 = 1_048_576;

/// Body limit for the download link route (two numbers)
pub const PROTECTED_BLOB_LINK_BODY_LIMIT: usize = 1024;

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
    pub(crate) id: String,
}

/// Body of a download link request: one inclusive byte range
#[derive(Deserialize, ToSchema)]
pub struct ProtectedBlobLinkPayload {
    /// First byte of the range
    pub start: u64,
    /// Last byte of the range, inclusive
    pub end: u64,
}

/// A signed download link. The link is a bearer credential until it
/// expires: this type has no `Debug` and is never logged.
#[derive(Serialize, ToSchema)]
pub struct ProtectedBlobLinkResponse {
    /// Where to GET the range, with the header `Range: bytes={start}-{end}`
    pub(crate) url: String,
    /// Seconds until the link expires
    pub(crate) expires_in: u32,
}

/// What the routes read from the config
pub(crate) struct Settings {
    pub(crate) e2ee_enabled: bool,
    pub(crate) attachments: bool,
    pub(crate) bucket_id: String,
    /// The bucket of new chunked objects, and the only one a download link
    /// is signed for. A one-shot row keeps `bucket_id`.
    pub(crate) chunked_bucket_id: String,
    pub(crate) storage_per_slot_bytes: i64,
    pub(crate) storage_max_share_pct: u8,
    pub(crate) egress_bytes_per_day: i64,
    pub(crate) egress_user_share_pct: u8,
}

impl Settings {
    pub(crate) async fn load() -> Settings {
        #[cfg(test)]
        if let Some(settings) = tests::settings_override() {
            return settings;
        }

        let config = config().await;
        let protected = &config.features.protected_channels;
        let block = e2ee_attachments().await.for_autumn();
        Settings {
            e2ee_enabled: config.features.e2ee_enabled,
            attachments: protected.attachments,
            bucket_id: config.files.s3.default_bucket.clone(),
            chunked_bucket_id: block.chunked_bucket(&config.files.s3).to_string(),
            storage_per_slot_bytes: protected.storage_per_slot_bytes,
            storage_max_share_pct: protected.storage_max_share_pct,
            egress_bytes_per_day: protected.channel_egress_bytes_per_day,
            egress_user_share_pct: protected.channel_egress_user_share_pct,
        }
    }
}

/// The one answer of every access miss (steps 3 to 5 and the row lookup)
pub(crate) fn not_found() -> Error {
    create_error!(NotFound)
}

/// A read that found nothing is an access miss like any other
pub(crate) fn or_miss<T>(result: Result<T>) -> Result<T> {
    result.map_err(|error| match error.error_type {
        ErrorType::NotFound => not_found(),
        _ => error,
    })
}

/// Steps 1 and 1b: the text plane's kill switch, then the files flag
pub(crate) fn flag_gate(e2ee_enabled: bool, attachments: bool) -> Result<()> {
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
pub(crate) async fn bound_device_id(
    db: &Database,
    user: &User,
    session: &Session,
) -> Result<String> {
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
pub(crate) struct LiveAccess {
    /// The protected channel, as loaded at step 3
    pub(crate) channel: Channel,
    /// Its server
    pub(crate) server_id: String,
    /// Whose storage, daily downloads and daily releases count here: the
    /// channel's, or its whole Protected server's. Worked out from the
    /// server as read at step 3, without another read for it
    pub(crate) pool: PoolKey,
    /// Its open Text group, with the caller's device in it
    pub(crate) group: MlsGroup,
}

/// Steps 3 to 5, every miss the same `NotFound`: the channel is a protected
/// server text channel, the caller keeps access to it (the predicate of the
/// seat reconciler; the send gate does not call it), holds an active seat,
/// and the calling device is a member of the channel's open Text group.
pub(crate) async fn live_access(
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
        pool: PoolKey::of_channel(&server, channel.id()),
        channel,
        server_id,
        group,
    })
}

/// Steps 2 to 5. Returns the calling device with the access.
pub(crate) async fn authorize(
    db: &Database,
    user: &User,
    session: &Session,
    channel_id: &str,
) -> Result<(String, LiveAccess)> {
    let device_id = bound_device_id(db, user, session).await?;
    let access = live_access(db, user, &device_id, channel_id).await?;
    Ok((device_id, access))
}

/// Step 5b (upload only): a file is part of a send with files, so the
/// caller needs `SendMessage` and `UploadFiles`, computed as the send route
/// computes them and refused in its order. It runs after steps 3 to 5, so a
/// caller without access still gets the 404.
pub(crate) async fn require_send_with_files(
    db: &Database,
    user: &User,
    channel: &Channel,
) -> Result<()> {
    let mut query = DatabasePermissionQuery::new(db, user).channel(channel);
    let permissions = calculate_channel_permissions(&mut query).await;
    permissions.throw_if_lacking_channel_permission(ChannelPermission::SendMessage)?;
    permissions.throw_if_lacking_channel_permission(ChannelPermission::UploadFiles)
}

/// Step 6: files need an entitlement that allows text traffic (Active or
/// Grace). A missing entitlement refuses.
pub(crate) fn entitlement_allows_files(
    entitlement: Option<&ChannelEntitlement>,
) -> Result<&ChannelEntitlement> {
    match entitlement {
        Some(entitlement) if entitlement.allows_text_traffic() => Ok(entitlement),
        _ => Err(create_error!(ProtTankFrozen)),
    }
}

/// Step 6b (upload only): a send is refused while the list signer's device
/// is lost or a removal is pending, so its files are too. In the send
/// gate's order: the lost signer answers first.
pub(crate) fn refuse_if_resecuring(group: &MlsGroup) -> Result<()> {
    if group.signer_lost.is_some() {
        return Err(create_error!(ProtectedChannelResecuring {
            reason: "owner_device_lost".to_string()
        }));
    }
    if !group.pending_removals.is_empty() || !group.pending_device_removals.is_empty() {
        return Err(create_error!(ProtectedChannelResecuring {
            reason: "pending_removal".to_string()
        }));
    }

    Ok(())
}

/// Step 7: the declared ciphertext length
fn declared_blob_len(header: Option<&str>) -> Result<u64> {
    let digits = header
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or_else(|| create_error!(ProtectedBlobInvalid))?;
    // Digits only, so a failed parse is a number past u64: too large
    let declared = digits.parse::<u64>().unwrap_or(u64::MAX);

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

/// The quota refusals go to the client as they are; a row the driver calls
/// invalid is a server bug
pub(crate) fn reservation_refusal(error: Error) -> Error {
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

/// How long the next read of an upload body may wait: the idle limit, cut
/// to what is left until `deadline`. `None` once the deadline has passed.
fn upload_wait(idle: StdDuration, deadline: Instant, now: Instant) -> Option<StdDuration> {
    let left = deadline
        .checked_duration_since(now)
        .filter(|left| !left.is_zero())?;
    Some(idle.min(left))
}

/// Bound an upload body in time. The stream yields one error and ends when
/// a chunk is awaited for longer than `idle`, or once `deadline` has
/// passed. A body that is late is a broken body: the error is the one a
/// short body gets, and it takes the store helper's own abort path. The
/// helper's future is never timed out or dropped.
///
/// The idle clock runs only while a chunk is awaited, so the time the
/// store takes between two reads counts toward the deadline alone.
fn with_upload_deadlines<S, B>(
    stream: S,
    idle: StdDuration,
    deadline: Instant,
) -> impl Stream<Item = Result<B>>
where
    S: Stream<Item = Result<B>>,
{
    futures::stream::unfold(Some(Box::pin(stream)), move |state| async move {
        let mut stream = state?;
        let Some(wait) = upload_wait(idle, deadline, Instant::now()) else {
            return Some((Err(create_error!(ProtectedBlobInvalid)), None));
        };

        let next = tokio::time::timeout(wait, stream.next()).await;
        match next {
            Ok(Some(chunk)) => Some((chunk, Some(stream))),
            Ok(None) => None,
            Err(_) => Some((Err(create_error!(ProtectedBlobInvalid)), None)),
        }
    })
}

/// Mark a blob of THIS request `Deleted { Aborted }`, releasing its bytes.
/// Only ever called with the id this request minted.
pub(crate) async fn release_reservation(db: &Database, blob_id: &str) -> Result<()> {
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

    // 5b
    require_send_with_files(db, user, &access.channel).await?;

    // 6, 6b
    let entitlement = db.fetch_channel_entitlement(access.channel.id()).await?;
    let entitlement = entitlement_allows_files(entitlement.as_ref())?;
    refuse_if_resecuring(&access.group)?;

    // 7
    let size = declared_blob_len(declared_len)?;

    // 8. The allowance (the driver adds the pool's extra storage itself)
    // and the row to reserve
    let allowance =
        protected_slot_allowance(settings.storage_per_slot_bytes, entitlement.slot_cap)?;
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
        reserved_until: None,
        created_at: now,
        updated_at: now,
        pool: access.pool.blob_pool(),
    };

    // The reservation and the upload run in their own task: a client that
    // goes away cannot leave a reservation behind or an upload half done
    let task_db = db.clone();
    let max_share_pct = settings.storage_max_share_pct;
    let task = tokio::spawn(async move {
        // The reservation is held no longer than this
        let deadline = Instant::now() + upload_total_timeout();

        // 8. Reserve the quota and insert the row
        task_db
            .insert_protected_blob_reserved(&blob, allowance, max_share_pct)
            .await
            .map_err(reservation_refusal)?;

        // 9. The one field, its header read against the clock like its
        // bytes; then stream it to the row's path and commit the row
        let next = match upload_wait(UPLOAD_IDLE_TIMEOUT, deadline, Instant::now()) {
            Some(wait) => tokio::time::timeout(wait, multipart.next_field())
                .await
                .ok(),
            None => None,
        };
        match next {
            Some(Ok(Some(field))) if field.name() == Some(BLOB_FIELD_NAME) => {
                let stream = with_upload_deadlines(
                    field.map(|chunk| chunk.map_err(|_| create_error!(ProtectedBlobInvalid))),
                    UPLOAD_IDLE_TIMEOUT,
                    deadline,
                );
                store_reserved_blob(&task_db, &blob, stream, MAX_PROTECTED_BLOB_SIZE as u64).await
            }
            // Another field, a broken body, or one that did not come in time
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
/// caller must hold a seat in the channel, call from a device in its text
/// group and be allowed to send messages there. Nothing about the file is
/// stored except its size. A body that stalls for 30 seconds, or is not
/// complete after 10 minutes, is refused.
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
pub(crate) enum BlobRange {
    /// No `Range` header: the whole blob with a 200
    Full,
    /// Inclusive byte range to serve with a 206
    Partial(u64, u64),
    /// Malformed, multi-range or out of bounds: 416
    Unsatisfiable,
}

/// Parse a single `bytes=` range. Stricter than the plain download route:
/// the served bytes are charged to the daily budget, so a header that does not
/// parse is refused and never falls back to the whole blob.
pub(crate) fn parse_blob_range(header: Option<&str>, size: u64) -> BlobRange {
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
pub(crate) struct EgressWindow {
    /// UTC date as `yyyymmdd`
    pub(crate) day: i32,
    /// Seconds until the next UTC midnight
    pub(crate) retry_after: u64,
    /// End of the day plus two days, in unix seconds
    pub(crate) expires_at_secs: i64,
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
pub(crate) fn egress_window(now_secs: i64) -> Option<EgressWindow> {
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
/// is a 429 until the next UTC midnight; a rejected add is a server bug.
///
/// Only a day's download limit may answer `InSlowmode` on these routes: apps
/// tell it by that type from the request rate limit, whose 429 has no type
pub(crate) fn egress_verdict(charged: Result<bool>, retry_after: u64) -> Result<()> {
    match charged {
        Ok(true) => Ok(()),
        Ok(false) => Err(create_error!(InSlowmode { retry_after })),
        Err(error) if matches!(error.error_type, ErrorType::InvalidOperation) => {
            Err(create_error!(InternalError))
        }
        Err(error) => Err(error),
    }
}

/// A member's share of a pool's daily egress budget: `share_pct` percent of
/// it, rounded down. No minimum is applied: a budget of a few bytes rounds
/// to a share of 0, and such a pool serves no file. A budget or a percentage
/// the config refuses at load is a server bug.
pub(crate) fn user_egress_budget(pool_budget: i64, share_pct: u8) -> Result<i64> {
    if pool_budget <= 0 || !(1..=100).contains(&share_pct) {
        return Err(create_error!(InternalError));
    }

    i64::try_from(i128::from(pool_budget) * i128::from(share_pct) / 100)
        .map_err(|_| create_error!(InternalError))
}

/// What one fetch asks of the egress counters
pub(crate) struct EgressTerms {
    window: EgressWindow,
    bytes: i64,
    user_budget: i64,
    expires_at: Timestamp,
}

/// The terms of a fetch of `bytes` at `now_secs`, the same for the check
/// and for the charge
pub(crate) fn egress_terms(
    bytes: u64,
    now_secs: i64,
    budget: i64,
    user_share_pct: u8,
) -> Result<EgressTerms> {
    let window = egress_window(now_secs).ok_or_else(|| create_error!(InternalError))?;
    let bytes = i64::try_from(bytes).map_err(|_| create_error!(InternalError))?;
    let expires_at = Timestamp::UNIX_EPOCH
        .checked_add(Duration::seconds(window.expires_at_secs))
        .ok_or_else(|| create_error!(InternalError))?;
    let user_budget = user_egress_budget(budget, user_share_pct)?;

    Ok(EgressTerms {
        window,
        bytes,
        user_budget,
        expires_at,
    })
}

/// Fetch step 7b, first half: whether `bytes` still fit under the caller's
/// share and under the budget of `pool` (`LiveAccess::pool`). Asked before
/// the store, so a caller over either costs no store call. It counts nothing
/// and its answer can be old; `charge_pool_egress` decides. The refusal is
/// the charge's.
pub(crate) async fn check_pool_egress(
    db: &Database,
    pool: &PoolKey,
    user_id: &str,
    bytes: u64,
    now_secs: i64,
    budget: i64,
    user_share_pct: u8,
) -> Result<()> {
    let terms = egress_terms(bytes, now_secs, budget, user_share_pct)?;

    egress_verdict(
        db.protected_pool_egress_fits_for_user(
            pool,
            user_id,
            terms.window.day,
            terms.bytes,
            terms.user_budget,
            budget,
        )
        .await,
        terms.window.retry_after,
    )
}

/// Fetch step 7b: count `bytes` against the caller's share of the pool's
/// daily budget, then against the budget itself. Both refusals are the
/// same 429, and a refused caller leaves the pool's counter as it was.
pub(crate) async fn charge_pool_egress(
    db: &Database,
    pool: &PoolKey,
    user_id: &str,
    bytes: u64,
    now_secs: i64,
    budget: i64,
    user_share_pct: u8,
) -> Result<()> {
    let terms = egress_terms(bytes, now_secs, budget, user_share_pct)?;

    egress_verdict(
        db.add_protected_pool_egress_for_user(
            pool,
            user_id,
            terms.window.day,
            terms.bytes,
            terms.user_budget,
            budget,
            terms.expires_at,
        )
        .await,
        terms.window.retry_after,
    )
}

pub(crate) fn blob_response() -> axum::http::response::Builder {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_DISPOSITION, "attachment")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        // Ciphertext for seated members only: never cached, never stored
        .header(header::CACHE_CONTROL, "private, no-store")
        .header(header::ACCEPT_RANGES, "bytes")
}

/// Fetch steps 7b and 8 up to the store's answer for the object, shared by
/// the fetch and the download link: whether `length` bytes still fit the
/// caller's share and the pool's budget, then (`FleetStep::Check`, a
/// chunked blob only) whether the day's fleet total is under its cap, then
/// the object's HeadObject. A row without its object is the access 404 and
/// a store that fails is a 500. Reads only: nothing is counted, and with
/// `FleetStep::Skip` the fleet counter is neither read nor written. A
/// one-shot blob is never held to the fleet cap.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn precheck_channel_range(
    db: &Database,
    blob: &ProtectedChannelBlob,
    pool: &PoolKey,
    user_id: &str,
    length: u64,
    now_secs: i64,
    settings: &Settings,
    fleet: FleetStep,
) -> Result<Prechecked> {
    // 7b. The budget is asked before the store: a caller over it is refused
    // here and costs no store call.
    check_pool_egress(
        db,
        pool,
        user_id,
        length,
        now_secs,
        settings.egress_bytes_per_day,
        settings.egress_user_share_pct,
    )
    .await?;

    // OD-R5-13, after the pool's own check: a chunked blob is refused
    // once the day's fleet total is at its cap. Read only; a counter fault
    // serves nothing.
    let limits = limits_for("").await;
    if blob.chunked && fleet == FleetStep::Check {
        check_fleet_chunked(db, length, now_secs, limits.fleet_bytes_per_day).await?;
    }

    // 8. The object, at the row's bucket and path
    let head = head_object_in_s3(&blob.bucket_id, &blob.path)
        .await?
        .ok_or_else(not_found)?;

    Ok(Prechecked { limits, head })
}

/// This process's clock, in unix seconds, read when a HeadObject answer has
/// just arrived. The store's `Date` is compared with this read and not with
/// the request's `now`, which is older by the checks and the store call.
fn clock_after_head(request_now_secs: i64) -> i64 {
    #[cfg(test)]
    {
        tests::clock_after_head(request_now_secs)
    }
    #[cfg(not(test))]
    {
        let _ = request_now_secs;
        Timestamp::now_utc()
            .duration_since(Timestamp::UNIX_EPOCH)
            .whole_seconds()
    }
}

/// Fetch steps 7b and 8: ask whether the bytes this response serves still
/// fit the budget, open the object at the row's path, charge the bytes, then
/// stream them. A `HEAD` and a 416 serve nothing, are neither checked nor
/// charged and never reach the store. The fleet total (OD-R5-13) refuses
/// chunked blobs only and is never charged by a refused fetch.
#[allow(clippy::too_many_arguments)]
async fn serve_blob(
    db: &Database,
    blob: &ProtectedChannelBlob,
    pool: &PoolKey,
    user_id: &str,
    head: bool,
    range: Option<&str>,
    now_secs: i64,
    settings: &Settings,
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

    // 7b and the first half of 8: the budget, the fleet and the object, in
    // that order. The bytes are streamed by this process, so the fleet is
    // asked. Nothing is counted yet.
    let fleet = FleetStep::Check;
    let checked =
        precheck_channel_range(db, blob, pool, user_id, length, now_secs, settings, fleet).await?;
    // The store's clock is noted for the link routes. A fetch is never
    // refused on it.
    let head_at = clock_after_head(now_secs);
    note_store_clock(head_at, checked.head.store_date_unix);
    let fleet_cap = blob.chunked.then_some(checked.limits.fleet_bytes_per_day);

    // 8. The object is opened before the charge: one that does not open is
    // a 500 and is not charged.
    let object = if status == StatusCode::PARTIAL_CONTENT {
        fetch_range_from_s3(&blob.bucket_id, &blob.path, start, end).await?
    } else {
        fetch_stream_from_s3(&blob.bucket_id, &blob.path).await?
    };

    #[cfg(test)]
    tests::racing_request(db).await;

    // 7b. Charged before the first byte and never refunded. The one atomic
    // add decides: a fetch that passed the check above can still lose here.
    charge_pool_egress(
        db,
        pool,
        user_id,
        length,
        now_secs,
        settings.egress_bytes_per_day,
        settings.egress_user_share_pct,
    )
    .await?;

    let stream = futures::stream::unfold(object, |mut object| async move {
        object.next().await.map(|chunk| (chunk, object))
    });
    #[cfg(test)]
    let stream = tests::metered(stream);

    // Past every refusal. A chunked blob adds to the fleet total the bytes
    // that really leave; a one-shot blob is counted while the chunked block
    // is on, and a fault of that count never fails the fetch.
    if let Some(cap) = fleet_cap {
        let stream = meter_fleet(stream, db.clone(), now_secs, cap);
        return report_internal_error!(builder.body(Body::from_stream(stream)));
    }
    count_fleet_one_shot(db, length, now_secs).await;

    report_internal_error!(builder.body(Body::from_stream(stream)))
}

/// Fetch steps 1 to 7, shared by the fetch and the download link: the
/// flags, the calling device's live access, the entitlement and the row
/// under the path's channel. With the row comes the pool its download counts
/// against, from the server and not from the row: one stored before pools
/// existed names none. Nothing here reaches the store, a counter or the link
/// signer.
pub(crate) async fn admit_channel_blob(
    db: &Database,
    user: &User,
    session: &Session,
    channel_id: &str,
    blob_id: &str,
    settings: &Settings,
) -> Result<(ProtectedChannelBlob, PoolKey)> {
    // 1, 1b
    flag_gate(settings.e2ee_enabled, settings.attachments)?;

    // 2 to 5
    let (device_id, access) = authorize(db, user, session, channel_id).await?;

    // 6
    let entitlement = db.fetch_channel_entitlement(access.channel.id()).await?;
    entitlement_allows_files(entitlement.as_ref())?;

    // 7
    let blob = visible_blob(db, access.channel.id(), blob_id, &user.id, &device_id).await?;
    Ok((blob, access.pool))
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
    // 1 to 7
    let (blob, pool) = admit_channel_blob(db, user, session, channel_id, blob_id, settings).await?;

    // 7b, 8
    let now_secs = now.duration_since(Timestamp::UNIX_EPOCH).whole_seconds();
    serve_blob(db, &blob, &pool, &user.id, head, range, now_secs, settings).await
}

/// What a download link answers while links are off for the caller. The
/// client uses the fetch route instead, for every file.
fn direct_disabled() -> Error {
    create_error!(FeatureDisabled {
        feature: "e2ee_direct".to_string()
    })
}

/// Link step 1c: direct downloads are on for the caller. `block` is the
/// block as autumn reads it (`for_autumn`), so a switch at `direct` without
/// its signing credential reads as off.
fn require_direct_download(block: &E2eeAttachmentFeatures, user_id: &str) -> Result<()> {
    if block.transfer_for(user_id).download == TransferMode::Direct {
        Ok(())
    } else {
        Err(direct_disabled())
    }
}

/// Link step 3: the length of the range `start..=end` of an object of `size`
/// bytes, when a link may be signed for it. The range lies inside the
/// object, is at most `LINK_MAX_RANGE` long and at least `LINK_MIN_RANGE`,
/// or runs to the object's end when less than that is left.
fn link_range_len(start: u64, end: u64, size: u64) -> Result<u64> {
    if start > end || end >= size {
        return Err(create_error!(InvalidOperation));
    }
    let signed_len = end - start + 1;
    if signed_len > LINK_MAX_RANGE {
        return Err(create_error!(InvalidOperation));
    }
    if signed_len < LINK_MIN_RANGE.min(size - start) {
        return Err(create_error!(InvalidOperation));
    }

    Ok(signed_len)
}

/// The download link route behind its extractors. The link is charged like
/// the fetch it replaces, by the length of its range, before it is signed.
/// Its bytes never pass through this process: the fleet counter is neither
/// asked nor moved, and the bytes are added to the day's direct counter.
#[allow(clippy::too_many_arguments)]
async fn link(
    db: &Database,
    user: &User,
    session: &Session,
    channel_id: &str,
    blob_id: &str,
    start: u64,
    end: u64,
    now: Timestamp,
    settings: &Settings,
) -> Result<ProtectedBlobLinkResponse> {
    // 1, 1b, then 1c: all three before any lookup
    flag_gate(settings.e2ee_enabled, settings.attachments)?;
    let block = e2ee_attachments().await.for_autumn();
    require_direct_download(&block, &user.id)?;

    // 1 to 7, as the fetch. Only a chunked blob has links; a one-shot blob
    // is a miss like any other.
    let (blob, pool) = admit_channel_blob(db, user, session, channel_id, blob_id, settings).await?;
    if !blob.chunked {
        return Err(not_found());
    }

    // Only an admitted caller gets this far. A row in another bucket than
    // the one links are signed for, or at another key than its own, is left
    // to the fetch route. Not `FeatureDisabled`: the client would stop
    // asking for links to its other files too.
    if blob.bucket_id != settings.chunked_bucket_id {
        return Err(create_error!(InvalidOperation));
    }
    let route = LinkRoute::Channel(&blob.channel_id);
    if canonical_e2ee_path(&route, &blob.id).as_deref() != Some(blob.path.as_str()) {
        tracing::error!("E2EE_LINK_PATH_NOT_CANONICAL blob_id={}", blob.id);
        return Err(create_error!(InvalidOperation));
    }

    // 3. The range. A refusal has read nothing and charged nothing.
    let size = u64::try_from(blob.size)
        .ok()
        .filter(|size| *size > 0)
        .ok_or_else(|| create_error!(InternalError))?;
    let length = link_range_len(start, end, size)?;
    let now_secs = now.duration_since(Timestamp::UNIX_EPOCH).whole_seconds();

    // 7b and the first half of 8, as the fetch, without the fleet: the
    // bytes of a link are not streamed by this process.
    let fleet = FleetStep::Skip;
    let checked = precheck_channel_range(
        db, &blob, &pool, &user.id, length, now_secs, settings, fleet,
    )
    .await?;

    // The link is signed on the store's clock. A clock more than 30 s from
    // this one, or an answer without a `Date`, is a 500 before any charge.
    let head_at = clock_after_head(now_secs);
    let signed_at = link_store_now(head_at, checked.head.store_date_unix)?;

    #[cfg(test)]
    tests::racing_request(db).await;

    // 7b. Charged by the length of the signed range, before the link exists,
    // and never refunded. The one atomic add decides.
    let charge = charge_pool_egress(
        db,
        &pool,
        &user.id,
        length,
        now_secs,
        settings.egress_bytes_per_day,
        settings.egress_user_share_pct,
    );
    charge.await?;

    // Past every refusal. Counted, never refused.
    count_direct(db, length, now_secs, block.direct_alert_bytes_per_day).await;

    // Signed for the bucket links are made for, never the row's own word.
    // A signing fault is a 500 and the range stays charged.
    let config = config().await;
    let signer = LinkSigner::new(
        config.files.s3.endpoint.clone(),
        config.files.s3.region.clone(),
        block.download_signing_key_id.clone(),
        block.download_signing_secret.clone(),
    );
    let op = LinkOp::Get {
        start,
        end_inclusive: end,
    };
    let signed = sign_e2ee_link(
        &signer,
        &settings.chunked_bucket_id,
        route,
        &blob.id,
        &blob.path,
        op,
        block.link_ttl_secs,
        signed_at,
    )?;

    Ok(ProtectedBlobLinkResponse {
        url: signed.expose().to_string(),
        expires_in: block.link_ttl_secs,
    })
}

/// The answer of the link route: never cached, never stored
fn link_response(answer: ProtectedBlobLinkResponse) -> Response {
    ([(header::CACHE_CONTROL, "private, no-store")], Json(answer)).into_response()
}

/// Fetch a channel file
///
/// Serves the ciphertext exactly as uploaded, whole or as one byte range.
/// The caller must hold a seat in the channel and call from a device in its
/// text group. Served bytes count against the daily budget of the channel,
/// or of its whole Protected server, and against the caller's share of it.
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

/// Get a download link for a range of a chunked channel file
///
/// Answers a short-lived link to one byte range of the ciphertext, to be
/// fetched from the object store with `Range: bytes={start}-{end}`. The
/// range is at most 32 MiB and at least 1 MiB, or runs to the end of the
/// file. The caller must hold a seat in the channel and call from a device
/// in its text group. The range counts against the daily budget of the
/// channel, or of its whole Protected server, and against the caller's share
/// of it when the link is made.
///
/// `FeatureDisabled` means links are off for the caller: use the fetch
/// route. `InvalidOperation` is a range no link is signed for, or a file no
/// link can be signed for: use the fetch route for that file.
#[utoipa::path(
    post,
    path = "/protected/{channel_id}/blobs/{blob_id}/link",
    responses(
        (status = 200, description = "A signed link for the range", body = ProtectedBlobLinkResponse)
    ),
    params(
        ("channel_id" = String, Path, description = "Protected channel"),
        ("blob_id" = String, Path, description = "Blob identifier")
    ),
    request_body(content_type = "application/json", content = ProtectedBlobLinkPayload),
    security(("session_token" = []))
)]
pub async fn link_protected_blob(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path((channel_id, blob_id)): Path<(String, String)>,
    Json(payload): Json<ProtectedBlobLinkPayload>,
) -> Result<Response> {
    let settings = Settings::load().await;

    let answer = link(
        &db,
        &user,
        &session,
        &channel_id,
        &blob_id,
        payload.start,
        payload.end,
        Timestamp::now_utc(),
        &settings,
    )
    .await?;

    Ok(link_response(answer))
}

// Crate-visible: the router tests in `api.rs` seed and read through it
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::e2ee_egress::tests::override_store_date;
    use crate::e2ee_upload::tests::{for_listed, override_block, switched_on};
    use axum::{extract::FromRequest, response::IntoResponse};
    use futures::future::BoxFuture;
    use revolt_config::{DirectAudience, E2eeAttachmentFeatures};
    use revolt_database::{release_day, DatabaseInfo, E2eeDayScope};
    use revolt_database::{
        mongodb::bson::{doc, Document},
        BlobPool, BotInformation, ChannelEntitlementSource, ChannelEntitlementState, ChannelSeat,
        E2EEIdentity, E2EESignedKey, EncryptedPayload, Member, MemberCompositeKey, Message,
        ProtectedChannelEgress, Server,
    };
    use revolt_permissions::{ChannelPermission, OverrideField, DEFAULT_PERMISSION_SERVER};

    /// The scratch bucket autumn's S3-backed tests use; never the prod one.
    /// Rows carry their bucket, so no config override is needed.
    pub(crate) const TEST_BUCKET: &str = "autumn-upload-tests";

    pub(crate) const SERVER: &str = "01HZXSERVERSERVERSERVERSER";
    pub(crate) const CHANNEL: &str = "01J9Z3K4M5N6P7Q8R9S0T1V2W3";
    /// A second protected channel of `SERVER`; `seed_other_channel` seats
    /// `MEMBER` and `SECOND` in it
    pub(crate) const OTHER_CHANNEL: &str = "01J9Z3K4M5N6P7Q8R9S0T1V2W4";
    pub(crate) const UNKNOWN_CHANNEL: &str = "01J9Z3K4M5N6P7Q8R9S0T1V2ZZ";
    pub(crate) const OWNER: &str = "01HZXAAAAAAAAAAAAAAAAAAAAA";
    /// The caller: a plain member, seated, device in the group
    pub(crate) const MEMBER: &str = "01HZXBBBBBBBBBBBBBBBBBBBBB";
    pub(crate) const DEVICE: &str = "00112233445566778899aabbccddeeff";
    pub(crate) const OTHER_DEVICE: &str = "ffeeddccbbaa99887766554433221100";
    /// A second member, seated by `World::seat_second`
    pub(crate) const SECOND: &str = "01HZXCCCCCCCCCCCCCCCCCCCCC";
    pub(crate) const SECOND_DEVICE: &str = "0123456789abcdef0123456789abcdef";
    pub(crate) const SECOND_SESSION: &str = "01HZXSECONDSESS10NSECONDSE";
    pub(crate) const SESSION: &str = "01HZXSESS10NSESS10NSESS10N";
    pub(crate) const WEB_SESSION: &str = "01HZXWEBSESS10NWEBSESS10NW";
    /// A user with a bound device who is neither a member nor seated; only
    /// `seed` inserts it
    pub(crate) const OUTSIDER: &str = "01HZXDDDDDDDDDDDDDDDDDDDDD";
    const OUTSIDER_DEVICE: &str = "fedcba9876543210fedcba9876543210";
    pub(crate) const OUTSIDER_SESSION: &str = "01HZXOUTS1DERSESS10N0UTS1D";
    pub(crate) const GROUP: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    /// The open Text group of `OTHER_CHANNEL`
    pub(crate) const OTHER_GROUP: &str =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const ENTITLEMENT: &str = "01HZXENT1TLEMENTENT1TLEMEN";
    const OTHER_ENTITLEMENT: &str = "01HZXENT1TLEMENTENT1TLEM0T";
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

    thread_local! {
        /// What `Settings::load` returns on this thread instead of the
        /// config. A tokio test serves and calls on one thread, so it never
        /// reaches another test.
        static SETTINGS_OVERRIDE: std::cell::Cell<Option<fn() -> Settings>> =
            const { std::cell::Cell::new(None) };
    }

    /// Called by `Settings::load` (`#[cfg(test)]` only)
    pub(super) fn settings_override() -> Option<Settings> {
        SETTINGS_OVERRIDE.get().map(|settings| settings())
    }

    /// Puts the config back when dropped
    pub(crate) struct SettingsOverride(());

    impl Drop for SettingsOverride {
        fn drop(&mut self) {
            SETTINGS_OVERRIDE.set(None);
        }
    }

    /// Run the routes of this thread under `settings`, with the files flag
    /// on or off, until the guard is dropped
    pub(crate) fn override_settings(attachments: bool) -> SettingsOverride {
        SETTINGS_OVERRIDE.set(Some(if attachments { settings } else { settings_off }));
        SettingsOverride(())
    }

    /// Run the routes of this thread under settings with room for a file of
    /// the largest size, until the guard is dropped
    pub(crate) fn override_settings_for_large_files() -> SettingsOverride {
        SETTINGS_OVERRIDE.set(Some(settings_large));
        SettingsOverride(())
    }

    /// `settings` with room for a file of the largest size, and for a
    /// hundred fetches of it
    fn settings_large() -> Settings {
        Settings {
            storage_per_slot_bytes: MAX_PROTECTED_BLOB_SIZE as i64,
            egress_bytes_per_day: 100 * MAX_PROTECTED_BLOB_SIZE as i64,
            ..settings()
        }
    }

    thread_local! {
        /// What `upload_total_timeout` returns on this thread instead of
        /// `UPLOAD_TOTAL_TIMEOUT`
        static TOTAL_TIMEOUT_OVERRIDE: std::cell::Cell<Option<StdDuration>> =
            const { std::cell::Cell::new(None) };

        /// Bytes each fetch of this thread has taken from the store
        static STORE_READS: std::cell::RefCell<Vec<usize>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    type Race = Box<dyn FnOnce(Database) -> BoxFuture<'static, ()> + Send>;

    thread_local! {
        /// Seconds a HeadObject answer takes on this thread, as
        /// `clock_after_head` reads the clock
        static HEAD_DELAY: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };

        /// What the next fetch or link of this thread finds done between
        /// its check and its charge: the request that raced it
        static RACE: std::cell::RefCell<Option<Race>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Called by `clock_after_head` (`#[cfg(test)]` only): the request's own
    /// clock, later by what `delay_head` set
    pub(super) fn clock_after_head(request_now_secs: i64) -> i64 {
        request_now_secs + HEAD_DELAY.get()
    }

    /// Ends the delay when dropped
    struct HeadDelay(());

    impl Drop for HeadDelay {
        fn drop(&mut self) {
            HEAD_DELAY.set(0);
        }
    }

    /// On this thread the store's answer for the object arrives `secs`
    /// after the request's clock was read, until the guard is dropped
    fn delay_head(secs: i64) -> HeadDelay {
        HEAD_DELAY.set(secs);
        HeadDelay(())
    }

    /// Called by `serve_blob` and `link` between the check and the charge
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
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let race: Race =
            Box::new(move |db: Database| -> BoxFuture<'static, ()> { Box::pin(race(db)) });
        RACE.with(|slot| *slot.borrow_mut() = Some(race));
    }

    /// Whether a staged race is still waiting: the request never got as far
    /// as its charge
    fn race_pending() -> bool {
        RACE.with(|slot| slot.borrow().is_some())
    }

    fn forget_race() {
        RACE.with(|slot| *slot.borrow_mut() = None);
    }

    /// Called by `upload_total_timeout` (`#[cfg(test)]` only)
    pub(super) fn total_timeout_override() -> Option<StdDuration> {
        TOTAL_TIMEOUT_OVERRIDE.get()
    }

    /// Puts the total timeout back when dropped
    pub(crate) struct TotalTimeoutOverride(());

    impl Drop for TotalTimeoutOverride {
        fn drop(&mut self) {
            TOTAL_TIMEOUT_OVERRIDE.set(None);
        }
    }

    /// Give the uploads of this thread `total` instead of
    /// `UPLOAD_TOTAL_TIMEOUT`, until the guard is dropped
    pub(crate) fn override_total_timeout(total: StdDuration) -> TotalTimeoutOverride {
        TOTAL_TIMEOUT_OVERRIDE.set(Some(total));
        TotalTimeoutOverride(())
    }

    /// Put around the store stream of a fetch by `serve_blob`
    /// (`#[cfg(test)]` only): counts what is taken from it
    pub(super) fn metered<S, B, E>(stream: S) -> impl Stream<Item = std::result::Result<B, E>>
    where
        S: Stream<Item = std::result::Result<B, E>>,
        B: AsRef<[u8]>,
    {
        let fetch = STORE_READS.with_borrow_mut(|reads| {
            reads.push(0);
            reads.len() - 1
        });
        stream.inspect(move |chunk| {
            if let Ok(chunk) = chunk {
                STORE_READS.with_borrow_mut(|reads| {
                    if let Some(read) = reads.get_mut(fetch) {
                        *read += chunk.as_ref().len();
                    }
                });
            }
        })
    }

    /// Bytes each fetch since `forget_store_reads` has taken from the store,
    /// in the order the fetches were opened
    pub(crate) fn store_reads() -> Vec<usize> {
        STORE_READS.with_borrow(Vec::clone)
    }

    pub(crate) fn forget_store_reads() {
        STORE_READS.with_borrow_mut(Vec::clear);
    }

    /// `settings` with the files flag off
    fn settings_off() -> Settings {
        Settings {
            attachments: false,
            ..settings()
        }
    }

    fn settings() -> Settings {
        Settings {
            e2ee_enabled: true,
            attachments: true,
            bucket_id: TEST_BUCKET.to_string(),
            chunked_bucket_id: TEST_BUCKET.to_string(),
            storage_per_slot_bytes: 1_000,
            storage_max_share_pct: 100,
            egress_bytes_per_day: 10_000,
            egress_user_share_pct: 100,
        }
    }

    pub(crate) fn user(id: &str) -> User {
        User {
            id: id.to_string(),
            username: format!("user{}", &id[20..]),
            discriminator: "0001".to_string(),
            ..Default::default()
        }
    }

    /// The token of the session `id`, as the tests store it
    pub(crate) fn token(id: &str) -> String {
        format!("token-{id}")
    }

    pub(crate) fn session(id: &str, user_id: &str) -> Session {
        Session {
            id: id.to_string(),
            user_id: user_id.to_string(),
            token: token(id),
            name: "test".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: None,
            guest: false,
        }
    }

    pub(crate) fn channel(
        id: &str,
        protected: bool,
        default_permissions: Option<OverrideField>,
    ) -> Channel {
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
            no_text: false,
        }
    }

    pub(crate) fn entitlement(state: ChannelEntitlementState) -> ChannelEntitlement {
        entitlement_in(ENTITLEMENT, CHANNEL, state)
    }

    /// An entitlement `id` of `channel_id` with 10 slots
    pub(crate) fn entitlement_in(
        id: &str,
        channel_id: &str,
        state: ChannelEntitlementState,
    ) -> ChannelEntitlement {
        ChannelEntitlement {
            id: id.to_string(),
            channel_id: channel_id.to_string(),
            server_id: SERVER.to_string(),
            source: ChannelEntitlementSource::AdminGrant,
            slot_cap: 10,
            device_cap: None,
            state,
            granted_by: "admin".to_string(),
            created_at: Timestamp::now_utc(),
            server_scope: false,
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
            features: 0,
            features_signature: None,
        }
    }

    /// An open Text group of `CHANNEL` with `members` as (user, device)
    pub(crate) fn group(members: &[(&str, &str)]) -> MlsGroup {
        group_in(GROUP, CHANNEL, members)
    }

    /// An open Text group `id` of `channel_id` with `members` as (user,
    /// device)
    pub(crate) fn group_in(id: &str, channel_id: &str, members: &[(&str, &str)]) -> MlsGroup {
        let now = serde_json::to_value(Timestamp::now_utc()).unwrap();
        serde_json::from_value(serde_json::json!({
            "_id": id,
            "channel_id": channel_id,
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
    pub(crate) fn pending_removal() -> serde_json::Value {
        serde_json::json!([
            { "user_id": OWNER, "created_at": serde_json::to_value(Timestamp::now_utc()).unwrap() }
        ])
    }

    /// A lost list signer, as the group stores it
    pub(crate) fn signer_lost() -> serde_json::Value {
        serde_json::json!({
            "user_id": OWNER,
            "device_id": OTHER_DEVICE,
            "cause": "device_revoked",
            "at": serde_json::to_value(Timestamp::now_utc()).unwrap(),
        })
    }

    fn at(secs: i64) -> Timestamp {
        Timestamp::UNIX_EPOCH
            .checked_add(Duration::seconds(secs))
            .unwrap()
    }

    /// The channel of `world` on either driver: `MEMBER` and `SECOND` are
    /// members and seated, `OUTSIDER` is neither, and each has a stored
    /// session bound to a device. The two members' devices are in the open
    /// Text group.
    pub(crate) async fn seed(db: &Database) {
        for id in [OWNER, MEMBER, SECOND, OUTSIDER] {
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
        db.insert_channel(&channel(CHANNEL, true, None))
            .await
            .unwrap();

        for (user_id, device_id, session_id) in [
            (MEMBER, DEVICE, SESSION),
            (SECOND, SECOND_DEVICE, SECOND_SESSION),
            (OUTSIDER, OUTSIDER_DEVICE, OUTSIDER_SESSION),
        ] {
            db.insert_e2ee_identity(&identity(user_id, device_id, session_id))
                .await
                .unwrap();
            db.save_session(&session(session_id, user_id))
                .await
                .unwrap();
            crate::e2ee::tests::store_account(db, user_id).await;
        }

        let granted = entitlement(ChannelEntitlementState::Active);
        let text_group = group(&[(MEMBER, DEVICE), (SECOND, SECOND_DEVICE)]);
        let mut seats = vec![];
        for user_id in [MEMBER, SECOND] {
            db.insert_or_merge_member(&Member {
                id: MemberCompositeKey {
                    server: SERVER.to_string(),
                    user: user_id.to_string(),
                },
                ..Default::default()
            })
            .await
            .unwrap();
            seats.push(ChannelSeat {
                id: ChannelSeat::composite_id(CHANNEL, user_id),
                channel_id: CHANNEL.to_string(),
                user_id: user_id.to_string(),
                seated_at: Timestamp::now_utc(),
                released_at: None,
                cooldown_until: None,
                release_cause: None,
                keys_received_at: None,
            });
        }

        // The rows no driver method writes on its own
        match db {
            Database::Reference(reference) => {
                reference
                    .channel_entitlements
                    .lock()
                    .await
                    .insert(granted.id.clone(), granted);
                for seat in seats {
                    reference
                        .channel_seats
                        .lock()
                        .await
                        .insert(seat.id.clone(), seat);
                }
                reference
                    .mls_groups
                    .lock()
                    .await
                    .insert(GROUP.to_string(), text_group);
            }
            Database::MongoDb(mongo) => {
                mongo
                    .insert_one("channel_entitlements", granted)
                    .await
                    .unwrap();
                for seat in seats {
                    mongo.insert_one("channel_seats", seat).await.unwrap();
                }
                mongo.insert_one("mls_groups", text_group).await.unwrap();
            }
        }
    }

    /// A second protected channel of `SERVER`, on either driver, after
    /// `seed`: `OTHER_CHANNEL`, with its own Active entitlement (10 slots),
    /// `MEMBER` and `SECOND` seated in it and their devices in its open Text
    /// group `OTHER_GROUP`. A caller with access to both channels can only be
    /// told apart by the channel a row or a session is bound to.
    pub(crate) async fn seed_other_channel(db: &Database) {
        db.insert_channel(&channel(OTHER_CHANNEL, true, None))
            .await
            .unwrap();

        let granted = entitlement_in(
            OTHER_ENTITLEMENT,
            OTHER_CHANNEL,
            ChannelEntitlementState::Active,
        );
        let text_group = group_in(
            OTHER_GROUP,
            OTHER_CHANNEL,
            &[(MEMBER, DEVICE), (SECOND, SECOND_DEVICE)],
        );
        let seats: Vec<ChannelSeat> = [MEMBER, SECOND]
            .into_iter()
            .map(|user_id| ChannelSeat {
                id: ChannelSeat::composite_id(OTHER_CHANNEL, user_id),
                channel_id: OTHER_CHANNEL.to_string(),
                user_id: user_id.to_string(),
                seated_at: Timestamp::now_utc(),
                released_at: None,
                cooldown_until: None,
                release_cause: None,
                keys_received_at: None,
            })
            .collect();

        match db {
            Database::Reference(reference) => {
                reference
                    .channel_entitlements
                    .lock()
                    .await
                    .insert(granted.id.clone(), granted);
                for seat in seats {
                    reference
                        .channel_seats
                        .lock()
                        .await
                        .insert(seat.id.clone(), seat);
                }
                reference
                    .mls_groups
                    .lock()
                    .await
                    .insert(OTHER_GROUP.to_string(), text_group);
            }
            Database::MongoDb(mongo) => {
                mongo
                    .insert_one("channel_entitlements", granted)
                    .await
                    .unwrap();
                for seat in seats {
                    mongo.insert_one("channel_seats", seat).await.unwrap();
                }
                mongo.insert_one("mls_groups", text_group).await.unwrap();
            }
        }
    }

    /// Make `SERVER` a Protected server whose stored channels follow its
    /// grant, on either driver. Written over the rows of `seed`: a stored
    /// Protected server takes no such channel through the driver.
    pub(crate) async fn protect_seeded_server(db: &Database) {
        match db {
            Database::Reference(reference) => {
                reference
                    .servers
                    .lock()
                    .await
                    .get_mut(SERVER)
                    .unwrap()
                    .protected_mode = true;
                for row in reference.channel_entitlements.lock().await.values_mut() {
                    row.server_scope = true;
                }
            }
            Database::MongoDb(mongo) => {
                let written = mongo
                    .col::<Document>("servers")
                    .update_one(
                        doc! { "_id": SERVER },
                        doc! { "$set": { "protected_mode": true } },
                    )
                    .await
                    .unwrap();
                assert_eq!(written.matched_count, 1);
                mongo
                    .col::<Document>("channel_entitlements")
                    .update_many(doc! {}, doc! { "$set": { "server_scope": true } })
                    .await
                    .unwrap();
            }
        }
        assert!(db.fetch_server(SERVER).await.unwrap().protected_mode);
    }

    pub(crate) fn server_pool() -> PoolKey {
        PoolKey::Server(SERVER.to_string())
    }

    /// `(used, reserved)` of the pool of `SERVER`
    pub(crate) async fn pool_storage(db: &Database) -> (i64, i64) {
        let storage = db
            .fetch_protected_pool_storage(&server_pool())
            .await
            .unwrap();
        (storage.used, storage.reserved)
    }

    /// Bytes counted against the pool of `SERVER` over all days, on either
    /// driver. The members' own counters are left out.
    async fn pool_egress(db: &Database) -> i64 {
        match db {
            Database::Reference(reference) => {
                let prefix = format!("{SERVER}:");
                reference
                    .protected_server_egress
                    .lock()
                    .await
                    .iter()
                    .filter(|(id, _)| id.starts_with(&prefix))
                    .map(|(_, row)| row.bytes)
                    .sum()
            }
            Database::MongoDb(mongo) => mongo
                .find::<Document>(
                    "protected_server_egress",
                    doc! { "server_id": SERVER, "user_id": { "$exists": false } },
                )
                .await
                .unwrap()
                .iter()
                .map(|row| row.get_i64("bytes").unwrap())
                .sum(),
        }
    }

    /// `charge_pool_egress` for a channel with its own limits
    async fn charge_channel_egress(
        db: &Database,
        channel_id: &str,
        user_id: &str,
        bytes: u64,
        now_secs: i64,
        budget: i64,
        user_share_pct: u8,
    ) -> Result<()> {
        let pool = PoolKey::Channel(channel_id.to_string());
        charge_pool_egress(db, &pool, user_id, bytes, now_secs, budget, user_share_pct).await
    }

    /// Bytes counted against `CHANNEL` over all days, on either driver. The
    /// members' own counters are left out.
    pub(crate) async fn channel_egress(db: &Database) -> i64 {
        match db {
            Database::Reference(reference) => {
                let prefix = format!("{CHANNEL}:");
                reference
                    .protected_channel_egress
                    .lock()
                    .await
                    .iter()
                    .filter(|(id, _)| id.starts_with(&prefix))
                    .map(|(_, row)| row.bytes)
                    .sum()
            }
            Database::MongoDb(mongo) => mongo
                .find::<Document>(
                    "protected_channel_egress",
                    doc! { "channel_id": CHANNEL, "user_id": { "$exists": false } },
                )
                .await
                .unwrap()
                .iter()
                .map(|row| row.get_i64("bytes").unwrap())
                .sum(),
        }
    }

    /// An encrypted message to `CHANNEL` by `MEMBER` on `DEVICE` that lists
    /// `blob_ids`
    pub(crate) fn files_message(blob_ids: &[&str]) -> Message {
        Message {
            id: ulid::Ulid::new().to_string(),
            nonce: Some(ulid::Ulid::new().to_string()),
            channel: CHANNEL.to_string(),
            author: MEMBER.to_string(),
            flags: Some(0),
            encrypted: Some(EncryptedPayload {
                v: 1,
                group_id: GROUP.to_string(),
                epoch: 3,
                sender_device_id: DEVICE.to_string(),
                // All zero bytes: 24, 17 and 64 of them
                nonce: "A".repeat(32),
                ciphertext: "A".repeat(23),
                sig: "A".repeat(86),
                franking: None,
            }),
            blob_ids: Some(blob_ids.iter().map(|id| id.to_string()).collect()),
            ..Default::default()
        }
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

        async fn fetch_as(
            &self,
            user: &User,
            session: &Session,
            blob_id: &str,
            range: Option<&str>,
            settings: &Settings,
        ) -> Result<Response> {
            fetch(
                &self.db,
                user,
                session,
                CHANNEL,
                blob_id,
                false,
                range,
                at(NOW_SECS),
                settings,
            )
            .await
        }

        /// Seat `SECOND` beside `MEMBER`: a member with an active seat and
        /// a bound device in the group
        async fn seat_second(&self) -> (User, Session) {
            self.db.insert_user(&user(SECOND)).await.unwrap();
            self.db
                .insert_or_merge_member(&Member {
                    id: MemberCompositeKey {
                        server: SERVER.to_string(),
                        user: SECOND.to_string(),
                    },
                    ..Default::default()
                })
                .await
                .unwrap();

            let reference = reference!(self.db);
            reference.channel_seats.lock().await.insert(
                ChannelSeat::composite_id(CHANNEL, SECOND),
                ChannelSeat {
                    id: ChannelSeat::composite_id(CHANNEL, SECOND),
                    channel_id: CHANNEL.to_string(),
                    user_id: SECOND.to_string(),
                    seated_at: Timestamp::now_utc(),
                    released_at: None,
                    cooldown_until: None,
                    release_cause: None,
                    keys_received_at: None,
                },
            );
            let bound = identity(SECOND, SECOND_DEVICE, SECOND_SESSION);
            reference
                .e2ee_identities
                .lock()
                .await
                .insert(bound.id.clone(), bound);
            reference.mls_groups.lock().await.insert(
                GROUP.to_string(),
                group(&[(MEMBER, DEVICE), (SECOND, SECOND_DEVICE)]),
            );

            (user(SECOND), session(SECOND_SESSION, SECOND))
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

        /// Bytes counted against `user_id`'s share of `CHANNEL` today
        async fn user_egress(&self, user_id: &str) -> i64 {
            reference!(self.db)
                .protected_channel_egress
                .lock()
                .await
                .get(&ProtectedChannelEgress::user_key(CHANNEL, user_id, TODAY))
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
            reserved_until: None,
            created_at: Timestamp::now_utc(),
            updated_at: Timestamp::now_utc(),
            pool: None,
        }
    }

    pub(crate) fn kind<T>(result: Result<T>) -> ErrorType {
        match result {
            Ok(_) => panic!("expected a refusal"),
            Err(error) => error.error_type,
        }
    }

    pub(crate) fn refused<T>(result: Result<T>) -> Error {
        match result {
            Ok(_) => panic!("expected a refusal"),
            Err(error) => error,
        }
    }

    /// Status and JSON body of an error, as a client receives it
    pub(crate) async fn wire(error: Error) -> (u16, serde_json::Value) {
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

    /// The opening of a `file` field, up to its first byte
    const FIELD_HEADER: &str = "--blobboundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"blob\"\r\nContent-Type: application/octet-stream\r\n\r\n";

    /// A body that sends `sent` and then nothing more, without ending
    async fn stalled_multipart(sent: &str) -> Multipart {
        let sent: Vec<std::result::Result<Vec<u8>, std::io::Error>> = if sent.is_empty() {
            vec![]
        } else {
            vec![Ok(sent.as_bytes().to_vec())]
        };
        let body = futures::stream::iter(sent).chain(futures::stream::pending());

        let request = axum::http::Request::builder()
            .header(
                header::CONTENT_TYPE,
                "multipart/form-data; boundary=blobboundary",
            )
            .body(Body::from_stream(body))
            .unwrap();
        Multipart::from_request(request, &()).await.unwrap()
    }

    /// One-byte chunks, each after its own wait in seconds
    fn timed_chunks(waits: Vec<u64>) -> impl Stream<Item = Result<Vec<u8>>> {
        futures::stream::iter(waits).then(|secs| async move {
            if secs > 0 {
                tokio::time::sleep(StdDuration::from_secs(secs)).await;
            }
            Ok::<Vec<u8>, Error>(vec![1u8])
        })
    }

    /// Paused time moves in whole timer ticks: within a second of `secs`
    fn assert_took(started: Instant, secs: u64) {
        let took = started.elapsed();
        assert!(
            took >= StdDuration::from_secs(secs) && took < StdDuration::from_secs(secs + 1),
            "took {took:?}, expected {secs} s"
        );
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

    /// The route tests replace the settings; this pins what they replace
    #[tokio::test]
    async fn settings_come_from_the_config() {
        let loaded = Settings::load().await;
        let config = config().await;
        let protected = &config.features.protected_channels;

        assert_eq!(loaded.e2ee_enabled, config.features.e2ee_enabled);
        assert_eq!(loaded.attachments, protected.attachments);
        assert_eq!(loaded.bucket_id, config.files.s3.default_bucket);
        assert_eq!(
            loaded.chunked_bucket_id,
            config
                .features
                .e2ee_attachments
                .chunked_bucket(&config.files.s3)
        );
        assert_eq!(
            loaded.storage_per_slot_bytes,
            protected.storage_per_slot_bytes
        );
        assert_eq!(
            loaded.storage_max_share_pct,
            protected.storage_max_share_pct
        );
        assert_eq!(
            loaded.egress_bytes_per_day,
            protected.channel_egress_bytes_per_day
        );
        assert_eq!(
            loaded.egress_user_share_pct,
            protected.channel_egress_user_share_pct
        );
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
        ] {
            assert!(
                matches!(
                    kind(declared_blob_len(bad)),
                    ErrorType::ProtectedBlobInvalid
                ),
                "{bad:?}"
            );
        }

        // Digits past u64 are still a length, and too large
        for huge in ["18446744073709551616", "99999999999999999999999999"] {
            assert!(
                matches!(
                    kind(declared_blob_len(Some(huge))),
                    ErrorType::FileTooLarge { max } if max == MAX_PROTECTED_BLOB_SIZE
                ),
                "{huge}"
            );
        }
    }

    #[test]
    fn allowance_is_per_slot_times_slots() {
        assert_eq!(
            protected_slot_allowance(5_000_000_000, 10).unwrap(),
            50_000_000_000
        );
        assert_eq!(protected_slot_allowance(5_000_000_000, 0).unwrap(), 0);
        assert_eq!(protected_slot_allowance(i64::MAX, 1).unwrap(), i64::MAX);

        // An overflow or a broken config refuses; nothing wraps
        for (per_slot, slots) in [(i64::MAX, 2), (i64::MAX / 2 + 1, 2), (0, 10), (-1, 10)] {
            assert!(
                matches!(
                    kind(protected_slot_allowance(per_slot, slots)),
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

        // A lost signer answers first, as in the send gate, and alone too
        text_group.signer_lost = serde_json::from_value(signer_lost()).unwrap();
        for pending in [true, false] {
            if !pending {
                text_group.pending_removals.clear();
            }
            match kind(refuse_if_resecuring(&text_group)) {
                ErrorType::ProtectedChannelResecuring { reason } => {
                    assert_eq!(reason, "owner_device_lost", "pending {pending}")
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn user_share_of_the_egress_budget() {
        assert_eq!(
            user_egress_budget(50_000_000_000, 25).unwrap(),
            12_500_000_000
        );
        assert_eq!(user_egress_budget(10_000, 100).unwrap(), 10_000);
        assert_eq!(user_egress_budget(10_000, 1).unwrap(), 100);

        // Rounded down, to 0 for a budget of a few bytes; no minimum
        assert_eq!(user_egress_budget(999, 25).unwrap(), 249);
        assert_eq!(user_egress_budget(3, 25).unwrap(), 0);
        assert_eq!(user_egress_budget(1, 99).unwrap(), 0);
        assert_eq!(user_egress_budget(1, 100).unwrap(), 1);

        // Nothing wraps at the top, and a share never passes the budget
        assert_eq!(user_egress_budget(i64::MAX, 100).unwrap(), i64::MAX);
        assert_eq!(user_egress_budget(i64::MAX, 50).unwrap(), i64::MAX / 2);
        for pct in 1..=100u8 {
            let share = user_egress_budget(1_000_003, pct).unwrap();
            assert!((0..=1_000_003).contains(&share), "{pct}");
        }

        // What the config refuses at load is a bug here
        for (budget, pct) in [(0, 25), (-1, 25), (10_000, 0), (10_000, 101), (10_000, 255)] {
            assert!(
                matches!(
                    kind(user_egress_budget(budget, pct)),
                    ErrorType::InternalError
                ),
                "{budget} at {pct}%"
            );
        }
    }

    #[tokio::test]
    async fn upload_wait_is_the_idle_limit_cut_to_the_deadline() {
        let now = Instant::now();
        let secs = StdDuration::from_secs;

        assert_eq!(upload_wait(secs(30), now + secs(600), now), Some(secs(30)));
        assert_eq!(upload_wait(secs(30), now + secs(30), now), Some(secs(30)));
        // Less than the idle limit is left
        assert_eq!(upload_wait(secs(30), now + secs(20), now), Some(secs(20)));
        // At the deadline and after it there is no wait at all
        assert_eq!(upload_wait(secs(30), now, now), None);
        assert_eq!(upload_wait(secs(30), now, now + secs(1)), None);

        assert_eq!(UPLOAD_IDLE_TIMEOUT, secs(30));
        assert_eq!(UPLOAD_TOTAL_TIMEOUT, secs(600));
    }

    #[tokio::test(start_paused = true)]
    async fn upload_stream_fails_after_an_idle_gap() {
        let started = Instant::now();
        let stream = with_upload_deadlines(
            timed_chunks(vec![29, 29, 31, 0]),
            UPLOAD_IDLE_TIMEOUT,
            started + UPLOAD_TOTAL_TIMEOUT,
        );
        futures::pin_mut!(stream);

        assert_eq!(stream.next().await.unwrap().unwrap(), vec![1u8]);
        assert_eq!(stream.next().await.unwrap().unwrap(), vec![1u8]);
        assert_took(started, 58);

        // 31 s of nothing: the broken-body error, 30 s after the last chunk
        assert!(matches!(
            kind(stream.next().await.unwrap()),
            ErrorType::ProtectedBlobInvalid
        ));
        assert_took(started, 88);

        // One error, then the end
        assert!(stream.next().await.is_none());
        assert_took(started, 88);
    }

    #[tokio::test(start_paused = true)]
    async fn upload_stream_fails_at_the_total_deadline() {
        let started = Instant::now();
        // A byte every 20 s: never idle, never done
        let stream = with_upload_deadlines(
            timed_chunks(vec![20; 100]),
            UPLOAD_IDLE_TIMEOUT,
            started + UPLOAD_TOTAL_TIMEOUT,
        );
        futures::pin_mut!(stream);

        let mut chunks = 0;
        let error = loop {
            match stream.next().await.expect("an error before the end") {
                Ok(_) => chunks += 1,
                Err(error) => break error,
            }
        };
        assert!(matches!(error.error_type, ErrorType::ProtectedBlobInvalid));
        assert_took(started, 600);
        assert!((29..=30).contains(&chunks), "{chunks}");
        assert!(stream.next().await.is_none());

        // A chunk that is ready after the deadline is not taken either
        let started = Instant::now();
        let stream = with_upload_deadlines(
            timed_chunks(vec![0, 0]),
            UPLOAD_IDLE_TIMEOUT,
            started + UPLOAD_TOTAL_TIMEOUT,
        );
        futures::pin_mut!(stream);
        assert!(stream.next().await.unwrap().is_ok());
        tokio::time::sleep(UPLOAD_TOTAL_TIMEOUT).await;
        assert!(matches!(
            kind(stream.next().await.unwrap()),
            ErrorType::ProtectedBlobInvalid
        ));
        assert!(stream.next().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn upload_stream_passes_a_steady_body() {
        // A chunk every 29 s for 580 s: slow, inside both limits
        let started = Instant::now();
        let stream = with_upload_deadlines(
            timed_chunks(vec![29; 20]),
            UPLOAD_IDLE_TIMEOUT,
            started + UPLOAD_TOTAL_TIMEOUT,
        );
        futures::pin_mut!(stream);
        let mut chunks = 0;
        while let Some(chunk) = stream.next().await {
            assert_eq!(chunk.unwrap(), vec![1u8]);
            chunks += 1;
        }
        assert_eq!(chunks, 20);
        assert_took(started, 580);

        // The time the reader takes between two chunks is not idle time
        let started = Instant::now();
        let stream = with_upload_deadlines(
            timed_chunks(vec![0, 0, 0]),
            UPLOAD_IDLE_TIMEOUT,
            started + UPLOAD_TOTAL_TIMEOUT,
        );
        futures::pin_mut!(stream);
        for _ in 0..3 {
            assert!(stream.next().await.unwrap().is_ok());
            tokio::time::sleep(StdDuration::from_secs(120)).await;
        }
        assert!(stream.next().await.is_none());

        // An error of the body itself passes through as it is
        let body = futures::stream::iter(vec![
            Ok(vec![1u8]),
            Err(create_error!(InternalError)),
            Ok(vec![2u8]),
        ]);
        let stream = with_upload_deadlines(
            body,
            UPLOAD_IDLE_TIMEOUT,
            Instant::now() + UPLOAD_TOTAL_TIMEOUT,
        );
        futures::pin_mut!(stream);
        assert!(stream.next().await.unwrap().is_ok());
        assert!(matches!(
            kind(stream.next().await.unwrap()),
            ErrorType::InternalError
        ));
        assert_eq!(stream.next().await.unwrap().unwrap(), vec![2u8]);
        assert!(stream.next().await.is_none());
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

        charge_channel_egress(db, CHANNEL, MEMBER, 600, NOW_SECS, 1_000, 100)
            .await
            .unwrap();
        charge_channel_egress(db, CHANNEL, MEMBER, 400, NOW_SECS, 1_000, 100)
            .await
            .unwrap();
        assert_eq!(world.egress().await, 1_000);

        // Over the budget: 429 until the next UTC midnight, nothing added
        match kind(charge_channel_egress(db, CHANNEL, MEMBER, 1, NOW_SECS, 1_000, 100).await) {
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

        // The next day starts from zero, under its own key
        charge_channel_egress(db, CHANNEL, MEMBER, 1_000, NOW_SECS + 86_400, 1_000, 100)
            .await
            .unwrap();
        let tomorrow = reference!(world.db)
            .protected_channel_egress
            .lock()
            .await
            .get(&ProtectedChannelEgress::key(CHANNEL, TODAY + 1))
            .map_or(0, |row| row.bytes);
        assert_eq!(tomorrow, 1_000);
        assert_eq!(world.egress().await, 1_000);

        // The route never sends zero bytes to the driver; if it did, the
        // driver's refusal is a 500 and never a 429
        assert!(matches!(
            kind(charge_channel_egress(db, CHANNEL, MEMBER, 0, NOW_SECS, 1_000, 100).await),
            ErrorType::InternalError
        ));
    }

    #[tokio::test]
    async fn each_member_is_held_to_their_share_of_the_egress() {
        let world = world().await;
        let db = &world.db;

        // 1 000 a day for the channel, a quarter of it for each member
        charge_channel_egress(db, CHANNEL, MEMBER, 250, NOW_SECS, 1_000, 25)
            .await
            .unwrap();
        assert_eq!(world.egress().await, 250);
        assert_eq!(world.user_egress(MEMBER).await, 250);

        // One byte past the share: refused, and the channel's counter does
        // not move
        let user_refusal =
            refused(charge_channel_egress(db, CHANNEL, MEMBER, 1, NOW_SECS, 1_000, 25).await);
        match &user_refusal.error_type {
            ErrorType::InSlowmode { retry_after } => assert_eq!(*retry_after, 32_155),
            other => panic!("{other:?}"),
        }
        assert_eq!(world.egress().await, 250);
        assert_eq!(world.user_egress(MEMBER).await, 250);

        // Another member is not held back by it
        charge_channel_egress(db, CHANNEL, SECOND, 250, NOW_SECS, 1_000, 25)
            .await
            .unwrap();
        assert_eq!(world.egress().await, 500);
        assert_eq!(world.user_egress(SECOND).await, 250);
        assert_eq!(world.user_egress(MEMBER).await, 250);

        // A spent channel budget gives a third member the very same answer
        let channel_refusal =
            refused(charge_channel_egress(db, CHANNEL, OWNER, 1, NOW_SECS, 500, 100).await);
        let user_refusal = wire(user_refusal).await;
        assert_eq!(user_refusal.0, 429);
        assert_eq!(user_refusal, wire(channel_refusal).await);
        assert_eq!(world.egress().await, 500);

        // A new day, a new share
        charge_channel_egress(db, CHANNEL, MEMBER, 250, NOW_SECS + 86_400, 1_000, 25)
            .await
            .unwrap();
        assert_eq!(world.user_egress(MEMBER).await, 250);

        // A share that rounds to 0 serves nothing
        assert!(matches!(
            kind(charge_channel_egress(db, OTHER_CHANNEL, MEMBER, 1, NOW_SECS, 3, 25).await),
            ErrorType::InSlowmode { .. }
        ));
    }

    #[tokio::test]
    async fn upload_needs_send_message() {
        let denied = (
            403,
            serde_json::json!({ "type": "MissingPermission", "permission": "SendMessage" }),
        );

        // Denied on the channel
        let case = world().await;
        case.put_row(blob_row("attached", CHANNEL, ProtectedBlobState::Attached))
            .await;
        reference!(case.db).channels.lock().await.insert(
            CHANNEL.to_string(),
            channel(
                CHANNEL,
                true,
                Some(OverrideField {
                    a: 0,
                    d: ChannelPermission::SendMessage as i64,
                }),
            ),
        );
        let refusal = refused(case.upload(Some("5"), unread_body().await).await);
        match &refusal.error_type {
            ErrorType::MissingPermission { permission } => assert_eq!(permission, "SendMessage"),
            other => panic!("{other:?}"),
        }
        assert_eq!(wire(refusal).await, denied);
        // Nothing was reserved
        assert_eq!(case.rows().await.len(), 1);
        assert_eq!(case.storage().await, (0, 0));

        // The fetch is not held to it: it gets as far as its Range check
        let response = case
            .fetch("attached", false, Some("bytes=100-"))
            .await
            .unwrap();
        assert_eq!(response.status(), 416);

        // It answers before the frozen stage, as it does for a send
        case.set_state(Some(ChannelEntitlementState::Frozen)).await;
        assert!(matches!(
            kind(case.upload(Some("5"), unread_body().await).await),
            ErrorType::MissingPermission { .. }
        ));

        // Without a seat it is the 404, never the permission
        reference!(case.db).channel_seats.lock().await.clear();
        assert_eq!(
            wire(refused(case.upload(Some("5"), unread_body().await).await)).await,
            wire(not_found()).await
        );

        // A member in timeout keeps the seat and the view, not the send
        let case = world().await;
        for member in reference!(case.db).server_members.lock().await.values_mut() {
            member.timeout = Some(
                Timestamp::now_utc()
                    .checked_add(Duration::minutes(5))
                    .unwrap(),
            );
        }
        assert!(case.authorize(CHANNEL).await.is_ok());
        assert_eq!(
            wire(refused(case.upload(Some("5"), unread_body().await).await)).await,
            denied
        );
        assert!(case.rows().await.is_empty());

        reference!(case.db).channel_seats.lock().await.clear();
        assert_eq!(
            wire(refused(case.upload(Some("5"), unread_body().await).await)).await,
            wire(not_found()).await
        );
    }

    /// An upload is a send with files: it needs `UploadFiles` as the send
    /// gate does for `blob_ids`, answered after `SendMessage` and before the
    /// tank, and never instead of the 404
    #[tokio::test]
    async fn upload_needs_upload_files() {
        let denied = (
            403,
            serde_json::json!({ "type": "MissingPermission", "permission": "UploadFiles" }),
        );
        let deny = |permissions: i64| {
            channel(
                CHANNEL,
                true,
                Some(OverrideField {
                    a: 0,
                    d: permissions,
                }),
            )
        };

        let case = world().await;
        case.put_row(blob_row("attached", CHANNEL, ProtectedBlobState::Attached))
            .await;
        reference!(case.db).channels.lock().await.insert(
            CHANNEL.to_string(),
            deny(ChannelPermission::UploadFiles as i64),
        );
        let refusal = refused(case.upload(Some("5"), unread_body().await).await);
        match &refusal.error_type {
            ErrorType::MissingPermission { permission } => assert_eq!(permission, "UploadFiles"),
            other => panic!("{other:?}"),
        }
        assert_eq!(wire(refusal).await, denied);
        // Nothing was reserved
        assert_eq!(case.rows().await.len(), 1);
        assert_eq!(case.storage().await, (0, 0));

        // The fetch is not held to it: it gets as far as its Range check
        let response = case
            .fetch("attached", false, Some("bytes=100-"))
            .await
            .unwrap();
        assert_eq!(response.status(), 416);

        // It answers before the frozen stage, as `SendMessage` does
        case.set_state(Some(ChannelEntitlementState::Frozen)).await;
        assert_eq!(
            wire(refused(case.upload(Some("5"), unread_body().await).await)).await,
            denied
        );
        case.set_state(Some(ChannelEntitlementState::Active)).await;

        // Without both, `SendMessage` answers first, as in the send route
        reference!(case.db).channels.lock().await.insert(
            CHANNEL.to_string(),
            deny(ChannelPermission::UploadFiles as i64 | ChannelPermission::SendMessage as i64),
        );
        match kind(case.upload(Some("5"), unread_body().await).await) {
            ErrorType::MissingPermission { permission } => assert_eq!(permission, "SendMessage"),
            other => panic!("{other:?}"),
        }

        // Without a seat it is the 404, never the permission
        reference!(case.db).channels.lock().await.insert(
            CHANNEL.to_string(),
            deny(ChannelPermission::UploadFiles as i64),
        );
        reference!(case.db).channel_seats.lock().await.clear();
        assert_eq!(
            wire(refused(case.upload(Some("5"), unread_body().await).await)).await,
            wire(not_found()).await
        );
        assert_eq!(case.rows().await.len(), 1);
    }

    #[tokio::test]
    async fn lost_signer_refuses_the_upload_not_the_fetch() {
        let case = world().await;
        case.put_row(blob_row("attached", CHANNEL, ProtectedBlobState::Attached))
            .await;
        {
            let mut groups = reference!(case.db).mls_groups.lock().await;
            let text_group = groups.get_mut(GROUP).unwrap();
            text_group.signer_lost = serde_json::from_value(signer_lost()).unwrap();
            // With a removal pending as well, the lost signer answers
            text_group.pending_removals = serde_json::from_value(pending_removal()).unwrap();
        }

        let refusal = refused(case.upload(Some("5"), unread_body().await).await);
        assert_eq!(
            wire(refusal).await,
            (
                409,
                serde_json::json!({
                    "type": "ProtectedChannelResecuring",
                    "reason": "owner_device_lost"
                })
            )
        );
        assert_eq!(case.rows().await.len(), 1);
        assert_eq!(case.storage().await, (0, 0));

        // The fetch gets as far as its Range check
        let response = case
            .fetch("attached", false, Some("bytes=100-"))
            .await
            .unwrap();
        assert_eq!(response.status(), 416);

        // A frozen channel answers before it
        case.set_state(Some(ChannelEntitlementState::Frozen)).await;
        assert!(matches!(
            kind(case.upload(Some("5"), unread_body().await).await),
            ErrorType::ProtTankFrozen
        ));

        // Without a seat it is the 404
        case.set_state(Some(ChannelEntitlementState::Active)).await;
        reference!(case.db).channel_seats.lock().await.clear();
        assert!(matches!(
            kind(case.upload(Some("5"), unread_body().await).await),
            ErrorType::NotFound
        ));
    }

    // -----------------------------------------------------------------
    // Store-backed (the scratch bucket, like the other autumn S3 tests)
    // -----------------------------------------------------------------

    pub(crate) async fn ensure_bucket() {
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
            header_of(&response, header::X_CONTENT_TYPE_OPTIONS).as_deref(),
            Some("nosniff")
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
            assert_eq!(
                header_of(&response, header::X_CONTENT_TYPE_OPTIONS).as_deref(),
                Some("nosniff")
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

    #[tokio::test]
    async fn one_member_cannot_drain_the_channels_egress() {
        ensure_bucket().await;
        let world = world().await;
        let (second, second_session) = world.seat_second().await;
        // 10 000 a day for the channel, a quarter of it for each member
        let shared = Settings {
            egress_user_share_pct: 25,
            ..settings()
        };
        let data = vec![9u8; 1_000];

        let id = world
            .upload(Some("1000"), multipart(BLOB_FIELD_NAME, &data).await)
            .await
            .unwrap();
        // Attached: every seated member may read it
        reference!(world.db)
            .protected_channel_blobs
            .lock()
            .await
            .get_mut(&id)
            .unwrap()
            .state = ProtectedBlobState::Attached;
        let row = world.row(&id).await.unwrap();

        for _ in 0..2 {
            let response = world
                .fetch_as(&world.user, &world.session, &id, None, &shared)
                .await
                .unwrap();
            assert_eq!(body_of(response).await, data);
        }
        assert_eq!(world.egress().await, 2_000);
        assert_eq!(world.user_egress(MEMBER).await, 2_000);

        // A third download would pass the member's 2 500: refused, and the
        // channel's counter does not move
        let user_refusal = refused(
            world
                .fetch_as(&world.user, &world.session, &id, None, &shared)
                .await,
        );
        match &user_refusal.error_type {
            ErrorType::InSlowmode { retry_after } => assert_eq!(*retry_after, 32_155),
            other => panic!("{other:?}"),
        }
        assert_eq!(world.egress().await, 2_000);
        assert_eq!(world.user_egress(MEMBER).await, 2_000);

        // What is left of the share still serves, and not a byte more
        let response = world
            .fetch_as(
                &world.user,
                &world.session,
                &id,
                Some("bytes=0-499"),
                &shared,
            )
            .await
            .unwrap();
        assert_eq!(body_of(response).await, data[..500].to_vec());
        assert_eq!(world.user_egress(MEMBER).await, 2_500);
        assert!(matches!(
            kind(
                world
                    .fetch_as(&world.user, &world.session, &id, Some("bytes=0-0"), &shared)
                    .await
            ),
            ErrorType::InSlowmode { .. }
        ));
        assert_eq!(world.egress().await, 2_500);

        // Another member of the channel still downloads
        let response = world
            .fetch_as(&second, &second_session, &id, None, &shared)
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(body_of(response).await, data);
        assert_eq!(world.egress().await, 3_500);
        assert_eq!(world.user_egress(SECOND).await, 1_000);

        // A spent channel budget answers that member the very same way
        reference!(world.db)
            .protected_channel_egress
            .lock()
            .await
            .get_mut(&ProtectedChannelEgress::key(CHANNEL, TODAY))
            .unwrap()
            .bytes = 9_500;
        let channel_refusal = refused(
            world
                .fetch_as(&second, &second_session, &id, None, &shared)
                .await,
        );
        let user_refusal = wire(user_refusal).await;
        assert_eq!(user_refusal.0, 429);
        assert_eq!(user_refusal, wire(channel_refusal).await);
        assert_eq!(world.egress().await, 9_500);

        let _ = delete_from_s3(&row.bucket_id, &row.path).await;
    }

    #[tokio::test]
    async fn row_without_an_object_is_the_same_404_and_charges_nothing() {
        ensure_bucket().await;
        let world = world().await;
        // A fresh id: nothing was ever stored at its path
        let id = ulid::Ulid::new().to_string();
        world
            .put_row(blob_row(&id, CHANNEL, ProtectedBlobState::Attached))
            .await;
        assert!(!object_exists(&world.row(&id).await.unwrap()).await);

        for range in [None, Some("bytes=0-9")] {
            let refusal = refused(world.fetch(&id, false, range).await);
            assert!(
                matches!(refusal.error_type, ErrorType::NotFound),
                "{range:?}: {refusal:?}"
            );
            assert_eq!(wire(refusal).await, wire(not_found()).await, "{range:?}");
        }
        assert_eq!(world.egress().await, 0);
        assert_eq!(world.user_egress(MEMBER).await, 0);

        // HEAD and 416 never reach the store, and charge nothing either
        let response = world.fetch(&id, true, None).await.unwrap();
        assert_eq!(response.status(), 200);
        let response = world.fetch(&id, false, Some("bytes=100-")).await.unwrap();
        assert_eq!(response.status(), 416);
        assert_eq!(world.egress().await, 0);
        assert_eq!(world.user_egress(MEMBER).await, 0);
    }

    /// The budget is asked before the store. Over it, a row with no object
    /// and a row whose bucket only answers errors both get the 429, never
    /// the store's 404 or 500, and nothing is counted. What still fits goes
    /// on to the store and gets its answer.
    #[tokio::test]
    async fn over_budget_fetch_is_refused_before_the_store() {
        ensure_bucket().await;
        let world = world().await;

        // Nothing was ever stored at this path
        let missing = ulid::Ulid::new().to_string();
        world
            .put_row(blob_row(&missing, CHANNEL, ProtectedBlobState::Attached))
            .await;
        assert!(!object_exists(&world.row(&missing).await.unwrap()).await);
        // An invalid bucket name: the store answers 400 to any call
        let broken = ulid::Ulid::new().to_string();
        let mut row = blob_row(&broken, CHANNEL, ProtectedBlobState::Attached);
        row.bucket_id = "ab".to_string();
        assert!(
            revolt_files::object_exists_in_s3(&row.bucket_id, &row.path)
                .await
                .is_err(),
            "the setup needs a store error"
        );
        world.put_row(row).await;

        // 50 bytes are left of the day's 10 000; the rows are 100 long
        charge_channel_egress(&world.db, CHANNEL, MEMBER, 9_950, NOW_SECS, 10_000, 100)
            .await
            .unwrap();

        for id in [&missing, &broken] {
            let refusal = refused(world.fetch(id, false, None).await);
            match &refusal.error_type {
                ErrorType::InSlowmode { retry_after } => assert_eq!(*retry_after, 32_155),
                other => panic!("{id}: {other:?}"),
            }
            assert_eq!(wire(refusal).await.0, 429, "{id}");
            assert!(matches!(
                kind(world.fetch(id, false, Some("bytes=0-50")).await),
                ErrorType::InSlowmode { .. }
            ));
        }
        assert_eq!(world.egress().await, 9_950);
        assert_eq!(world.user_egress(MEMBER).await, 9_950);

        // Ten bytes still fit: these fetches reach the store
        assert!(matches!(
            kind(world.fetch(&missing, false, Some("bytes=0-9")).await),
            ErrorType::NotFound
        ));
        assert!(matches!(
            kind(world.fetch(&broken, false, Some("bytes=0-9")).await),
            ErrorType::InternalError
        ));
        // HEAD and 416 stay free and are not held to the budget
        let response = world.fetch(&missing, true, None).await.unwrap();
        assert_eq!(response.status(), 200);
        let response = world
            .fetch(&missing, false, Some("bytes=100-"))
            .await
            .unwrap();
        assert_eq!(response.status(), 416);
        assert_eq!(world.egress().await, 9_950);
        assert_eq!(world.user_egress(MEMBER).await, 9_950);

        // The member's own share refuses the same way, the channel's
        // budget far from spent
        let shared = Settings {
            egress_bytes_per_day: 1_000_000,
            egress_user_share_pct: 1,
            ..settings()
        };
        let refusal = refused(
            world
                .fetch_as(&world.user, &world.session, &broken, None, &shared)
                .await,
        );
        assert!(
            matches!(refusal.error_type, ErrorType::InSlowmode { .. }),
            "{refusal:?}"
        );
        assert_eq!(world.user_egress(MEMBER).await, 9_950);
    }

    #[tokio::test]
    async fn store_failure_is_a_500_and_charges_nothing() {
        ensure_bucket().await;
        let world = world().await;

        // Buckets the store answers with an error that is not "missing": an
        // invalid name (400) and MinIO's reserved one (403)
        for bucket in ["ab", "minio"] {
            let id = ulid::Ulid::new().to_string();
            let mut row = blob_row(&id, CHANNEL, ProtectedBlobState::Attached);
            row.bucket_id = bucket.to_string();
            assert!(
                revolt_files::object_exists_in_s3(&row.bucket_id, &row.path)
                    .await
                    .is_err(),
                "{bucket}: the setup needs a store error"
            );
            world.put_row(row).await;

            for range in [None, Some("bytes=0-9")] {
                let refusal = refused(world.fetch(&id, false, range).await);
                assert!(
                    matches!(refusal.error_type, ErrorType::InternalError),
                    "{bucket} {range:?}: {refusal:?}"
                );
                assert_eq!(
                    wire(refusal).await,
                    (500, serde_json::json!({ "type": "InternalError" })),
                    "{bucket} {range:?}"
                );
            }
        }
        assert_eq!(world.egress().await, 0);
        assert_eq!(world.user_egress(MEMBER).await, 0);
    }

    #[tokio::test]
    async fn object_that_does_not_open_is_a_500_and_charges_nothing() {
        ensure_bucket().await;
        let world = world().await;

        // The row says 100 bytes and the object holds 10: it is there, but
        // the store refuses a range past its end
        let id = ulid::Ulid::new().to_string();
        let row = blob_row(&id, CHANNEL, ProtectedBlobState::Attached);
        let body = futures::stream::iter(vec![Ok::<Vec<u8>, Error>(vec![7u8; 10])]);
        upload_raw_stream_to_s3(&row.bucket_id, &row.path, body, 10, 100)
            .await
            .unwrap();
        assert!(object_exists(&row).await);
        world.put_row(row.clone()).await;

        let refusal = refused(world.fetch(&id, false, Some("bytes=50-59")).await);
        assert!(
            matches!(refusal.error_type, ErrorType::InternalError),
            "{refusal:?}"
        );
        assert_eq!(
            wire(refusal).await,
            (500, serde_json::json!({ "type": "InternalError" }))
        );
        assert_eq!(world.egress().await, 0);
        assert_eq!(world.user_egress(MEMBER).await, 0);

        // The bytes it does hold are served and charged
        let response = world.fetch(&id, false, Some("bytes=0-9")).await.unwrap();
        assert_eq!(response.status(), 206);
        assert_eq!(body_of(response).await, vec![7u8; 10]);
        assert_eq!(world.egress().await, 10);

        let _ = delete_from_s3(&row.bucket_id, &row.path).await;
    }

    #[tokio::test(start_paused = true)]
    async fn silent_upload_is_dropped_after_the_idle_timeout() {
        let mut dropped = vec![];

        for (case, sent) in [
            ("nothing sent", ""),
            ("the field header only", FIELD_HEADER),
        ] {
            let world = world().await;
            let started = Instant::now();
            let refusal = kind(
                world
                    .upload(Some("50"), stalled_multipart(sent).await)
                    .await,
            );
            assert!(
                matches!(refusal, ErrorType::ProtectedBlobInvalid),
                "{case}: {refusal:?}"
            );
            assert_took(started, 30);

            // The reservation is gone
            let rows = world.rows().await;
            assert_eq!(rows.len(), 1, "{case}");
            assert_eq!(rows[0].state, ProtectedBlobState::Deleted, "{case}");
            assert_eq!(
                rows[0].deleted_reason,
                Some(ProtectedBlobDeletedReason::Aborted),
                "{case}"
            );
            assert_eq!(world.storage().await, (0, 0), "{case}");
            dropped.push((case, rows[0].clone()));
        }

        // Nothing reached the store. Checked on the real clock: the store
        // client keeps timers of its own.
        tokio::time::resume();
        ensure_bucket().await;
        for (case, row) in dropped {
            assert!(!object_exists(&row).await, "{case}");
        }
    }

    #[tokio::test]
    async fn timed_out_upload_leaves_no_object_and_no_reservation() {
        ensure_bucket().await;
        let short = StdDuration::from_millis(300);
        let long = StdDuration::from_secs(60);

        // 60 bytes of the 100, then nothing: the idle limit
        let first = world().await;
        let blob = reserved(&first).await;
        let body = futures::stream::iter(vec![Ok::<Vec<u8>, Error>(vec![1u8; 60])])
            .chain(futures::stream::pending());
        let started = Instant::now();
        let stream = with_upload_deadlines(body, short, started + long);
        let refusal = kind(store_reserved_blob(&first.db, &blob, stream, 1_000).await);
        assert!(
            matches!(refusal, ErrorType::ProtectedBlobInvalid),
            "{refusal:?}"
        );
        // Stopped by the idle limit, long before the deadline
        assert!(started.elapsed() < long / 2, "{:?}", started.elapsed());

        let row = first.row(&blob.id).await.unwrap();
        assert_eq!(row.state, ProtectedBlobState::Deleted);
        assert_eq!(
            row.deleted_reason,
            Some(ProtectedBlobDeletedReason::Aborted)
        );
        assert_eq!(first.storage().await, (0, 0));
        assert!(!object_exists(&blob).await);

        // A byte every 50 ms, never idle: the deadline
        let world = world().await;
        let blob = reserved(&world).await;
        let body = futures::stream::unfold((), |()| async {
            tokio::time::sleep(StdDuration::from_millis(50)).await;
            Some((Ok::<Vec<u8>, Error>(vec![2u8]), ()))
        });
        let stream = with_upload_deadlines(body, long, Instant::now() + short);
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

    // -----------------------------------------------------------------
    // The fleet total (OD-R5-13), on the driver `TEST_DB` names
    // -----------------------------------------------------------------

    /// The UTC day after `TODAY`
    const TOMORROW: i32 = 2026_11_30;
    /// From `NOW_SECS` to the next UTC midnight
    const TO_MIDNIGHT: u64 = 32_155;

    /// Run a test on the driver `TEST_DB` names, in a throwaway database
    /// seeded by `seed` and dropped afterwards, even if the body panics.
    /// `DatabaseInfo::Test` refuses to connect at all when `TEST_DB` is
    /// unset.
    async fn with_seeded_db<F, Fut>(test: F)
    where
        F: FnOnce(Database) -> Fut,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        ensure_bucket().await;
        let db = DatabaseInfo::Test(format!("revolt_test_{}", ulid::Ulid::new().0))
            .connect()
            .await
            .expect("test database");
        seed(&db).await;

        let outcome = tokio::spawn(test(db.clone())).await;

        if let Database::MongoDb(mongo) = &db {
            assert!(mongo.1.starts_with("revolt_test_"), "{}", mongo.1);
            mongo.db().drop().await.expect("drop the test database");
        }
        if let Err(error) = outcome {
            std::panic::resume_unwind(error.into_panic());
        }
    }

    /// The block switched on with the fleet cap at `cap`
    fn block_with_fleet_cap(cap: u64) -> E2eeAttachmentFeatures {
        let mut block = switched_on();
        block.e2ee_egress_bytes_per_day = cap;
        assert!(block.is_enabled(), "{}", block.startup_report());
        block
    }

    /// A 100-byte `Uploaded` row of `MEMBER`'s `DEVICE` in `CHANNEL`, put
    /// through the driver; its uploader may fetch it. `bytes` are stored at
    /// its path when given, else the row has no object.
    async fn fleet_row(db: &Database, chunked: bool, bytes: Option<&[u8]>) -> ProtectedChannelBlob {
        let mut row = blob_row(
            &ulid::Ulid::new().to_string(),
            CHANNEL,
            ProtectedBlobState::Reserved,
        );
        row.chunked = chunked;
        // A chunked reservation carries its idle limit
        row.reserved_until = chunked.then(|| at(NOW_SECS + 7_200));
        db.insert_protected_blob_reserved(&row, 10_000, 100)
            .await
            .unwrap();
        db.mark_protected_blob_uploaded(&row.id).await.unwrap();

        if let Some(bytes) = bytes {
            assert_eq!(bytes.len() as i64, row.size);
            let body = futures::stream::iter(vec![Ok::<Vec<u8>, Error>(bytes.to_vec())]);
            upload_raw_stream_to_s3(&row.bucket_id, &row.path, body, bytes.len() as u64, 100)
                .await
                .unwrap();
        }

        let row = db.fetch_protected_blob(CHANNEL, &row.id).await.unwrap();
        assert_eq!(row.state, ProtectedBlobState::Uploaded);
        assert_eq!(row.chunked, chunked);
        assert_eq!(object_exists(&row).await, bytes.is_some());
        row
    }

    /// `MEMBER`'s fetch from `DEVICE` at `now_secs`
    async fn member_fetch(
        db: &Database,
        blob_id: &str,
        head: bool,
        range: Option<&str>,
        now_secs: i64,
        settings: &Settings,
    ) -> Result<Response> {
        fetch(
            db,
            &user(MEMBER),
            &session(SESSION, MEMBER),
            CHANNEL,
            blob_id,
            head,
            range,
            at(now_secs),
            settings,
        )
        .await
    }

    #[track_caller]
    fn retry_after_of<T>(result: Result<T>) -> u64 {
        match kind(result) {
            ErrorType::InSlowmode { retry_after } => retry_after,
            other => panic!("expected InSlowmode, got {other:?}"),
        }
    }

    async fn fleet_bytes(db: &Database, day: i32) -> i64 {
        db.fetch_e2ee_day_bytes(E2eeDayScope::Fleet, None, day)
            .await
            .unwrap()
    }

    /// Put the fleet counter of `day` at exactly `total`
    async fn fill_fleet(db: &Database, day: i32, total: i64) {
        let held = fleet_bytes(db, day).await;
        assert!(held < total, "setup: the counter is already at {held}");
        db.add_e2ee_day_bytes(E2eeDayScope::Fleet, None, day, total - held, None)
            .await
            .unwrap();
        assert_eq!(fleet_bytes(db, day).await, total);
    }

    /// Every E2EE day counter of the database, of any scope and any day
    async fn day_counters(db: &Database) -> usize {
        match db {
            Database::Reference(reference) => reference.e2ee_day_counters.lock().await.len(),
            Database::MongoDb(mongo) => mongo
                .find::<Document>("e2ee_day_counters", doc! {})
                .await
                .unwrap()
                .len(),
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
    /// `expected`: a metered stream may add its last bytes from a task of
    /// its own
    async fn fleet_settles_at(db: &Database, day: i32, expected: i64) {
        let settled = tokio::time::timeout(StdDuration::from_secs(2), async {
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

    /// Gate 7 (OD-R5-13): with the fleet counter at its cap a chunked
    /// channel file is a 429 until the next UTC midnight, before the store,
    /// and nothing is charged. The cap is the default one when the block is
    /// off. HEAD, 416 and the access 404 are answered as before.
    #[tokio::test]
    async fn channel_chunked_fetch_429_at_fleet_cap() {
        with_seeded_db(|db| async move {
            const CAP: i64 = 1_000;
            let on = override_block(block_with_fleet_cap(CAP as u64));
            assert_eq!(release_day(&at(NOW_SECS)), TODAY);
            let plain = settings();
            let data: Vec<u8> = (0..100u8).collect();
            let chunked = fleet_row(&db, true, Some(&data)).await;
            let missing = fleet_row(&db, true, None).await;
            let one_shot = fleet_row(&db, false, Some(&data)).await;

            // Under the cap: served, and the fleet total holds what was sent
            let response = member_fetch(&db, &chunked.id, false, None, NOW_SECS, &plain)
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(body_of(response).await, data);
            fleet_settles_at(&db, TODAY, 100).await;
            assert_eq!(channel_egress(&db).await, 100);

            // At the cap: refused whatever is asked for, and before the
            // store (a row with no object gets the 429, not the store's 404)
            fill_fleet(&db, TODAY, CAP).await;
            forget_store_reads();
            for (what, id) in [("stored", &chunked.id), ("no object", &missing.id)] {
                for range in [None, Some("bytes=0-0")] {
                    let refusal = refused(
                        member_fetch(&db, id, false, range, NOW_SECS, &plain).await,
                    );
                    match &refusal.error_type {
                        ErrorType::InSlowmode { retry_after } => {
                            assert_eq!(*retry_after, TO_MIDNIGHT, "{what} {range:?}")
                        }
                        other => panic!("{what} {range:?}: {other:?}"),
                    }
                    assert_eq!(wire(refusal).await.0, 429, "{what} {range:?}");
                }
            }
            let last_second = NOW_SECS + TO_MIDNIGHT as i64 - 1;
            assert_eq!(
                retry_after_of(
                    member_fetch(&db, &chunked.id, false, None, last_second, &plain).await
                ),
                1
            );
            assert!(store_reads().is_empty(), "{:?}", store_reads());
            assert_eq!(fleet_bytes(&db, TODAY).await, CAP);
            assert_eq!(channel_egress(&db).await, 100);

            // HEAD and 416 serve nothing and are not held to the cap
            let response = member_fetch(&db, &chunked.id, true, None, NOW_SECS, &plain)
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            assert!(body_of(response).await.is_empty());
            let response =
                member_fetch(&db, &chunked.id, false, Some("bytes=100-"), NOW_SECS, &plain)
                    .await
                    .unwrap();
            assert_eq!(response.status(), 416);

            // The access decision comes first: no 429 for a caller without it
            let outsider = refused(
                fetch(
                    &db,
                    &user(OUTSIDER),
                    &session(OUTSIDER_SESSION, OUTSIDER),
                    CHANNEL,
                    &chunked.id,
                    false,
                    None,
                    at(NOW_SECS),
                    &plain,
                )
                .await,
            );
            assert_eq!(wire(outsider).await, wire(not_found()).await);
            let unknown = ulid::Ulid::new().to_string();
            let miss = refused(member_fetch(&db, &unknown, false, None, NOW_SECS, &plain).await);
            assert_eq!(wire(miss).await, wire(not_found()).await);
            assert_eq!(fleet_bytes(&db, TODAY).await, CAP);
            assert_eq!(channel_egress(&db).await, 100);

            // A one-shot file is not held to the cap
            let response = member_fetch(&db, &one_shot.id, false, None, NOW_SECS, &plain)
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(body_of(response).await, data);
            assert_eq!(fleet_bytes(&db, TODAY).await, CAP + 100);

            // The next UTC day starts from zero
            let tomorrow = NOW_SECS + TO_MIDNIGHT as i64;
            assert_eq!(release_day(&at(tomorrow)), TOMORROW);
            let response =
                member_fetch(&db, &chunked.id, false, Some("bytes=0-9"), tomorrow, &plain)
                    .await
                    .unwrap();
            assert_eq!(response.status(), 206);
            assert_eq!(body_of(response).await, data[..10].to_vec());
            fleet_settles_at(&db, TOMORROW, 10).await;
            assert_eq!(fleet_bytes(&db, TODAY).await, CAP + 100);

            // Block off: a chunked file is still counted, and held to the
            // default cap
            drop(on);
            let off = E2eeAttachmentFeatures::default();
            let default_cap = i64::try_from(off.e2ee_egress_bytes_per_day).unwrap();
            assert!(!off.is_enabled() && default_cap > CAP + 110);
            let _off = override_block(off);
            let response =
                member_fetch(&db, &chunked.id, false, Some("bytes=0-9"), NOW_SECS, &plain)
                    .await
                    .unwrap();
            assert_eq!(response.status(), 206);
            assert_eq!(body_of(response).await, data[..10].to_vec());
            fleet_settles_at(&db, TODAY, CAP + 110).await;
            fill_fleet(&db, TODAY, default_cap).await;
            assert_eq!(
                retry_after_of(
                    member_fetch(&db, &chunked.id, false, Some("bytes=0-0"), NOW_SECS, &plain)
                        .await
                ),
                TO_MIDNIGHT
            );
            assert_eq!(fleet_bytes(&db, TODAY).await, default_cap);

            for row in [&chunked, &one_shot] {
                let _ = delete_from_s3(&row.bucket_id, &row.path).await;
            }
        })
        .await;
    }

    /// Gate 7: a one-shot channel file is served with the fleet counter
    /// past its cap, and each fetch adds the length of its response
    #[tokio::test]
    async fn channel_one_shot_serves_past_fleet_cap_and_counts() {
        with_seeded_db(|db| async move {
            const CAP: i64 = 1_000;
            let _block = override_block(block_with_fleet_cap(CAP as u64));
            let plain = settings();
            let data: Vec<u8> = (0..100u8).collect();
            let one_shot = fleet_row(&db, false, Some(&data)).await;
            let past = CAP + 5;
            fill_fleet(&db, TODAY, past).await;

            let response = member_fetch(&db, &one_shot.id, false, None, NOW_SECS, &plain)
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(
                header_of(&response, header::CONTENT_LENGTH).as_deref(),
                Some("100")
            );
            assert_eq!(body_of(response).await, data);
            assert_eq!(fleet_bytes(&db, TODAY).await, past + 100);
            assert_eq!(channel_egress(&db).await, 100);

            // A range adds its own length
            let response =
                member_fetch(&db, &one_shot.id, false, Some("bytes=10-19"), NOW_SECS, &plain)
                    .await
                    .unwrap();
            assert_eq!(response.status(), 206);
            assert_eq!(body_of(response).await, data[10..=19].to_vec());
            assert_eq!(fleet_bytes(&db, TODAY).await, past + 110);
            assert_eq!(channel_egress(&db).await, 110);

            // HEAD and 416 serve nothing and add nothing
            let response = member_fetch(&db, &one_shot.id, true, None, NOW_SECS, &plain)
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            assert!(body_of(response).await.is_empty());
            let response =
                member_fetch(&db, &one_shot.id, false, Some("bytes=100-"), NOW_SECS, &plain)
                    .await
                    .unwrap();
            assert_eq!(response.status(), 416);
            assert_eq!(fleet_bytes(&db, TODAY).await, past + 110);

            // The fleet's is the only day counter a channel fetch writes
            assert_eq!(day_counters(&db).await, 1);

            let _ = delete_from_s3(&one_shot.bucket_id, &one_shot.path).await;
        })
        .await;
    }

    /// Dark: with `[features.e2ee_attachments]` absent, off or invalid a
    /// one-shot channel fetch answers as before and no day counter document
    /// exists afterwards
    #[tokio::test]
    async fn channel_fetch_flag_off_writes_no_fleet_counter() {
        with_seeded_db(|db| async move {
            let plain = settings();
            let data: Vec<u8> = (0..100u8).collect();
            let one_shot = fleet_row(&db, false, Some(&data)).await;

            let mut switched_off = switched_on();
            switched_off.enabled = false;
            let mut invalid = switched_on();
            invalid.default_budget_bytes = 1;
            assert!(!invalid.is_enabled() && invalid.has_faults());

            let mut charged = 0;
            for (case, block) in [
                ("absent", E2eeAttachmentFeatures::default()),
                ("off", switched_off),
                ("invalid", invalid),
            ] {
                assert!(!block.is_enabled(), "{case}");
                let _block = override_block(block);

                let response = member_fetch(&db, &one_shot.id, false, None, NOW_SECS, &plain)
                    .await
                    .unwrap();
                assert_eq!(response.status(), 200, "{case}");
                assert_eq!(body_of(response).await, data, "{case}");
                let response = member_fetch(
                    &db,
                    &one_shot.id,
                    false,
                    Some("bytes=10-19"),
                    NOW_SECS,
                    &plain,
                )
                .await
                .unwrap();
                assert_eq!(response.status(), 206, "{case}");
                assert_eq!(body_of(response).await, data[10..=19].to_vec(), "{case}");
                let response = member_fetch(&db, &one_shot.id, true, None, NOW_SECS, &plain)
                    .await
                    .unwrap();
                assert_eq!(response.status(), 200, "{case}");
                let response = member_fetch(
                    &db,
                    &one_shot.id,
                    false,
                    Some("bytes=100-"),
                    NOW_SECS,
                    &plain,
                )
                .await
                .unwrap();
                assert_eq!(response.status(), 416, "{case}");

                // The channel's own budget is charged as before
                charged += 110;
                assert_eq!(channel_egress(&db).await, charged, "{case}");
                // No counter document of any scope or day
                assert_eq!(day_counters(&db).await, 0, "{case}");
                assert_no_fleet_counter(&db, TODAY).await;
            }

            // The same fetch with the block on is counted: the reads above
            // look where a counter would be
            let _on = override_block(switched_on());
            let response =
                member_fetch(&db, &one_shot.id, false, Some("bytes=0-9"), NOW_SECS, &plain)
                    .await
                    .unwrap();
            assert_eq!(response.status(), 206);
            assert_eq!(fleet_bytes(&db, TODAY).await, 10);
            assert_eq!(day_counters(&db).await, 1);

            let _ = delete_from_s3(&one_shot.bucket_id, &one_shot.path).await;
        })
        .await;
    }

    /// D9: a fetch the channel refuses, a row without its object, a HEAD, a
    /// 416 and an access miss never reach the fleet counter, for a one-shot
    /// and for a chunked file alike
    #[tokio::test]
    async fn channel_refusal_never_charges_fleet() {
        with_seeded_db(|db| async move {
            let _block = override_block(switched_on());
            let plain = settings();
            let data: Vec<u8> = (0..100u8).collect();
            let one_shot = fleet_row(&db, false, Some(&data)).await;
            let chunked = fleet_row(&db, true, Some(&data)).await;
            let one_shot_missing = fleet_row(&db, false, None).await;
            let chunked_missing = fleet_row(&db, true, None).await;
            let stored = [("one-shot", &one_shot), ("chunked", &chunked)];
            let missing = [
                ("one-shot", &one_shot_missing),
                ("chunked", &chunked_missing),
            ];

            // 50 bytes are left of the channel's 10 000; the rows are 100 long
            charge_channel_egress(&db, CHANNEL, MEMBER, 9_950, NOW_SECS, 10_000, 100)
                .await
                .unwrap();
            for (what, row) in stored {
                for range in [None, Some("bytes=0-50")] {
                    assert_eq!(
                        retry_after_of(
                            member_fetch(&db, &row.id, false, range, NOW_SECS, &plain).await
                        ),
                        TO_MIDNIGHT,
                        "{what} {range:?}"
                    );
                }
            }

            // The member's own share refuses the same way
            let shared = Settings {
                egress_bytes_per_day: 1_000_000,
                egress_user_share_pct: 1,
                ..settings()
            };
            for (what, row) in stored {
                assert_eq!(
                    retry_after_of(
                        member_fetch(&db, &row.id, false, None, NOW_SECS, &shared).await
                    ),
                    TO_MIDNIGHT,
                    "{what}"
                );
            }

            // Ten bytes fit the budget: these go past both checks and are
            // refused at the store
            for (what, row) in missing {
                let miss = refused(
                    member_fetch(&db, &row.id, false, Some("bytes=0-9"), NOW_SECS, &plain)
                        .await,
                );
                assert_eq!(wire(miss).await, wire(not_found()).await, "{what}");
            }

            // HEAD, 416 and a caller without access
            for (what, row) in stored {
                let response = member_fetch(&db, &row.id, true, None, NOW_SECS, &plain)
                    .await
                    .unwrap();
                assert_eq!(response.status(), 200, "{what}");
                let response =
                    member_fetch(&db, &row.id, false, Some("bytes=100-"), NOW_SECS, &plain)
                        .await
                        .unwrap();
                assert_eq!(response.status(), 416, "{what}");
                let outsider = refused(
                    fetch(
                        &db,
                        &user(OUTSIDER),
                        &session(OUTSIDER_SESSION, OUTSIDER),
                        CHANNEL,
                        &row.id,
                        false,
                        Some("bytes=0-9"),
                        at(NOW_SECS),
                        &plain,
                    )
                    .await,
                );
                assert_eq!(wire(outsider).await, wire(not_found()).await, "{what}");
            }

            assert_eq!(channel_egress(&db).await, 9_950);
            assert_eq!(day_counters(&db).await, 0);
            assert_no_fleet_counter(&db, TODAY).await;

            // What is served is counted: the reads above look at a live
            // counter
            let response =
                member_fetch(&db, &one_shot.id, false, Some("bytes=0-9"), NOW_SECS, &plain)
                    .await
                    .unwrap();
            assert_eq!(body_of(response).await, data[..10].to_vec());
            assert_eq!(fleet_bytes(&db, TODAY).await, 10);
            let response =
                member_fetch(&db, &chunked.id, false, Some("bytes=0-9"), NOW_SECS, &plain)
                    .await
                    .unwrap();
            assert_eq!(body_of(response).await, data[..10].to_vec());
            fleet_settles_at(&db, TODAY, 20).await;
            assert_eq!(channel_egress(&db).await, 9_970);

            for row in [&one_shot, &chunked] {
                let _ = delete_from_s3(&row.bucket_id, &row.path).await;
            }
        })
        .await;
    }

    // -----------------------------------------------------------------
    // Download links (slice 3b). On the driver `TEST_DB` names, except
    // where a test edits rows no driver method writes (`world`). The link
    // routes run at `NOW_SECS`; a test that expects a link puts the store
    // on that clock with `override_store_date`.
    // -----------------------------------------------------------------

    const LINK_KEY_ID: &str = "link-test-key-id";
    const LINK_SECRET: &str = "link-test-secret-never-in-a-link";

    /// The block switched on with direct downloads for everyone and their
    /// credential
    fn direct_block() -> E2eeAttachmentFeatures {
        let mut block = switched_on();
        block.download_transfer = TransferMode::Direct;
        block.direct_audience = DirectAudience::Everyone;
        block.chunked_bucket = TEST_BUCKET.to_string();
        block.download_signing_key_id = LINK_KEY_ID.to_string();
        block.download_signing_secret = LINK_SECRET.to_string();
        assert!(block.signing_faults().is_empty());
        assert!(block.is_enabled(), "{}", block.startup_report());
        block
    }

    /// `settings` with a budget no test range reaches
    fn settings_roomy() -> Settings {
        Settings {
            egress_bytes_per_day: 1 << 40,
            ..settings()
        }
    }

    /// The bytes of the 100-byte rows below
    fn link_data() -> Vec<u8> {
        (0..100u8).collect()
    }

    /// A link request at `NOW_SECS`
    #[allow(clippy::too_many_arguments)]
    async fn link_as(
        db: &Database,
        user_id: &str,
        session_id: &str,
        channel_id: &str,
        blob_id: &str,
        start: u64,
        end: u64,
        settings: &Settings,
    ) -> Result<ProtectedBlobLinkResponse> {
        link(
            db,
            &user(user_id),
            &session(session_id, user_id),
            channel_id,
            blob_id,
            start,
            end,
            at(NOW_SECS),
            settings,
        )
        .await
    }

    /// `MEMBER`'s link request from `DEVICE` for a blob of `CHANNEL`
    async fn member_link(
        db: &Database,
        blob_id: &str,
        start: u64,
        end: u64,
        settings: &Settings,
    ) -> Result<ProtectedBlobLinkResponse> {
        link_as(db, MEMBER, SESSION, CHANNEL, blob_id, start, end, settings).await
    }

    impl World {
        async fn link(
            &self,
            blob_id: &str,
            start: u64,
            end: u64,
            settings: &Settings,
        ) -> Result<ProtectedBlobLinkResponse> {
            link(
                &self.db,
                &self.user,
                &self.session,
                CHANNEL,
                blob_id,
                start,
                end,
                at(NOW_SECS),
                settings,
            )
            .await
        }
    }

    /// The link the route must answer for `start..=end` of `blob`: signed
    /// with the test credential for `TEST_BUCKET` at `signed_secs`
    async fn expected_url(
        blob: &ProtectedChannelBlob,
        start: u64,
        end: u64,
        ttl_secs: u32,
        signed_secs: i64,
    ) -> String {
        let s3 = config().await.files.s3;
        let signer = LinkSigner::new(s3.endpoint, s3.region, LINK_KEY_ID, LINK_SECRET);
        let op = LinkOp::Get {
            start,
            end_inclusive: end,
        };
        let signed_at =
            std::time::UNIX_EPOCH + StdDuration::from_secs(u64::try_from(signed_secs).unwrap());
        sign_e2ee_link(
            &signer,
            TEST_BUCKET,
            LinkRoute::Channel(&blob.channel_id),
            &blob.id,
            &blob.path,
            op,
            ttl_secs,
            signed_at,
        )
        .unwrap()
        .expose()
        .to_string()
    }

    async fn direct_bytes(db: &Database, day: i32) -> i64 {
        db.fetch_e2ee_day_bytes(E2eeDayScope::Direct, None, day)
            .await
            .unwrap()
    }

    /// What a link answers while links are off, as a client receives it
    async fn direct_off() -> (u16, serde_json::Value) {
        wire(direct_disabled()).await
    }

    #[track_caller]
    fn assert_direct_disabled(error: &Error, what: &str) {
        match &error.error_type {
            ErrorType::FeatureDisabled { feature } => assert_eq!(feature, "e2ee_direct", "{what}"),
            other => panic!("{what}: {other:?}"),
        }
    }

    /// A chunked `Attached` row of `CHANNEL` that says `size` bytes and has
    /// no object, for `World::put_row`
    fn sized_row(size: u64) -> ProtectedChannelBlob {
        let mut row = blob_row(
            &ulid::Ulid::new().to_string(),
            CHANNEL,
            ProtectedBlobState::Attached,
        );
        row.chunked = true;
        row.size = i64::try_from(size).unwrap();
        row
    }

    /// Gate 4: the key a channel link is signed for is the key the row is
    /// stored at
    #[test]
    fn signer_path_equals_database_path() {
        for channel_id in [CHANNEL, OTHER_CHANNEL] {
            let id = ulid::Ulid::new().to_string();
            assert_eq!(
                canonical_e2ee_path(&LinkRoute::Channel(channel_id), &id),
                Some(ProtectedChannelBlob::object_path(channel_id, &id))
            );
            let row = blob_row(&id, channel_id, ProtectedBlobState::Attached);
            assert_eq!(
                canonical_e2ee_path(&LinkRoute::Channel(&row.channel_id), &row.id).as_deref(),
                Some(row.path.as_str())
            );
            // The DM key of the same id is another key
            assert_ne!(
                canonical_e2ee_path(&LinkRoute::Dm, &id).as_deref(),
                Some(row.path.as_str())
            );
        }
    }

    /// The answer is never cached and holds the link and its lifetime only
    #[tokio::test]
    async fn link_answer_is_never_cached() {
        let response = link_response(ProtectedBlobLinkResponse {
            url: "https://store.example/bucket/key?X-Amz-Signature=0".to_string(),
            expires_in: 60,
        });
        assert_eq!(response.status(), 200);
        assert_eq!(
            header_of(&response, header::CACHE_CONTROL).as_deref(),
            Some("private, no-store")
        );
        let body: serde_json::Value = serde_json::from_slice(&body_of(response).await).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "url": "https://store.example/bucket/key?X-Amz-Signature=0",
                "expires_in": 60,
            })
        );
    }

    /// Gate 1, mutation 2: a link is charged the length of the range it is
    /// signed for, to the channel and to the direct counter, and no byte of
    /// it passes through this process
    #[tokio::test]
    async fn link_charges_by_signed_range() {
        with_seeded_db(|db| async move {
            let _block = override_block(direct_block());
            let _date = override_store_date(Some(NOW_SECS));
            let plain = settings();
            let data = link_data();
            let chunked = fleet_row(&db, true, Some(&data)).await;
            forget_store_reads();

            // The last 90 bytes: 90 signed, 90 charged
            let answer = member_link(&db, &chunked.id, 10, 99, &plain).await.unwrap();
            assert_eq!(answer.expires_in, 60);
            assert_eq!(
                answer.url,
                expected_url(&chunked, 10, 99, 60, NOW_SECS).await
            );
            // The comparison tells one range from another
            assert_ne!(
                answer.url,
                expected_url(&chunked, 0, 99, 60, NOW_SECS).await
            );
            assert!(
                answer
                    .url
                    .contains(&format!("/{TEST_BUCKET}/e2ee_pc/{CHANNEL}/{}?", chunked.id)),
                "not path-style at the row's key"
            );
            assert!(answer.url.contains("X-Amz-Expires=60"));
            assert!(!answer.url.contains(LINK_SECRET));
            assert_eq!(channel_egress(&db).await, 90);
            assert_eq!(direct_bytes(&db, TODAY).await, 90);

            // The whole object
            let answer = member_link(&db, &chunked.id, 0, 99, &plain).await.unwrap();
            assert_eq!(
                answer.url,
                expected_url(&chunked, 0, 99, 60, NOW_SECS).await
            );
            assert_eq!(channel_egress(&db).await, 190);
            assert_eq!(direct_bytes(&db, TODAY).await, 190);

            // Nothing was streamed and the fleet was not counted
            assert!(store_reads().is_empty(), "{:?}", store_reads());
            assert_no_fleet_counter(&db, TODAY).await;

            // The fetch of the same range is charged alike, streams its
            // bytes and counts them to the fleet, not to the direct counter
            let response = member_fetch(
                &db,
                &chunked.id,
                false,
                Some("bytes=10-99"),
                NOW_SECS,
                &plain,
            )
            .await
            .unwrap();
            assert_eq!(body_of(response).await, data[10..].to_vec());
            assert_eq!(store_reads(), vec![90]);
            assert_eq!(channel_egress(&db).await, 280);
            fleet_settles_at(&db, TODAY, 90).await;
            assert_eq!(direct_bytes(&db, TODAY).await, 190);

            let _ = delete_from_s3(&chunked.bucket_id, &chunked.path).await;
        })
        .await;
    }

    /// Gate 1, mutation 1 (channel kind): a device that left the group, a
    /// released seat and a session bound to no device get from the link what
    /// they get from the fetch, and nothing is charged
    #[tokio::test]
    async fn link_released_device_404() {
        ensure_bucket().await;
        let world = world().await;
        let _block = override_block(direct_block());
        let _date = override_store_date(Some(NOW_SECS));
        let plain = settings();
        let data = link_data();
        let chunked = fleet_row(&world.db, true, Some(&data)).await;
        let miss = wire(not_found()).await;

        // Seated, with the device in the group: a link
        world.link(&chunked.id, 0, 99, &plain).await.unwrap();
        assert_eq!(world.egress().await, 100);
        assert_eq!(direct_bytes(&world.db, TODAY).await, 100);

        // The device is no longer in the group
        reference!(world.db)
            .mls_groups
            .lock()
            .await
            .insert(GROUP.to_string(), group(&[(OWNER, OTHER_DEVICE)]));
        let refusal = refused(world.link(&chunked.id, 0, 99, &plain).await);
        assert_eq!(wire(refusal).await, miss);
        let fetched = refused(world.fetch(&chunked.id, false, None).await);
        assert_eq!(wire(fetched).await, miss);

        // Back in the group: a link again, so the refusals below are the
        // seat's and the session's
        reference!(world.db)
            .mls_groups
            .lock()
            .await
            .insert(GROUP.to_string(), group(&[(MEMBER, DEVICE)]));
        world.link(&chunked.id, 0, 99, &plain).await.unwrap();
        assert_eq!(world.egress().await, 200);

        // A session bound to no device
        let web = session(WEB_SESSION, MEMBER);
        let refusal = refused(
            link(
                &world.db,
                &world.user,
                &web,
                CHANNEL,
                &chunked.id,
                0,
                99,
                at(NOW_SECS),
                &plain,
            )
            .await,
        );
        let fetched = refused(
            world
                .fetch_as(&world.user, &web, &chunked.id, None, &plain)
                .await,
        );
        assert!(
            matches!(refusal.error_type, ErrorType::NotAuthenticated),
            "{refusal:?}"
        );
        assert_eq!(wire(refusal).await, wire(fetched).await);

        // The seat is released
        reference!(world.db)
            .channel_seats
            .lock()
            .await
            .get_mut(&ChannelSeat::composite_id(CHANNEL, MEMBER))
            .unwrap()
            .released_at = Some(Timestamp::now_utc());
        let refusal = refused(world.link(&chunked.id, 0, 99, &plain).await);
        assert_eq!(wire(refusal).await, miss);
        let fetched = refused(world.fetch(&chunked.id, false, None).await);
        assert_eq!(wire(fetched).await, miss);

        // No refusal charged anything
        assert_eq!(world.egress().await, 200);
        assert_eq!(world.user_egress(MEMBER).await, 200);
        assert_eq!(direct_bytes(&world.db, TODAY).await, 200);

        let _ = delete_from_s3(&chunked.bucket_id, &chunked.path).await;
    }

    /// Gate 1: a caller without access, a row the caller may not see, an
    /// unknown row or channel and a one-shot row are the one 404 of the
    /// fetch route, before the store, the counters and the signer
    #[tokio::test]
    async fn link_outsider_and_one_shot_404() {
        with_seeded_db(|db| async move {
            let _block = override_block(direct_block());
            let _date = override_store_date(Some(NOW_SECS));
            let plain = settings();
            let data = link_data();
            let chunked = fleet_row(&db, true, Some(&data)).await;
            let one_shot = fleet_row(&db, false, Some(&data)).await;
            let unknown = ulid::Ulid::new().to_string();
            let miss = wire(not_found()).await;

            // No membership; and a seated member the `Uploaded` row is not
            // visible to
            for (who, user_id, session_id) in [
                ("outsider", OUTSIDER, OUTSIDER_SESSION),
                ("another member", SECOND, SECOND_SESSION),
            ] {
                let refusal = refused(
                    link_as(
                        &db,
                        user_id,
                        session_id,
                        CHANNEL,
                        &chunked.id,
                        0,
                        99,
                        &plain,
                    )
                    .await,
                );
                assert_eq!(wire(refusal).await, miss, "{who}");
            }

            // Ids that name nothing, and ids no link could be signed for:
            // the signer is never reached, so none of them is its 500
            for (channel_id, blob_id) in [
                (CHANNEL, unknown.as_str()),
                (UNKNOWN_CHANNEL, chunked.id.as_str()),
                (CHANNEL, "not-a-ulid"),
                ("not-a-ulid", chunked.id.as_str()),
                (CHANNEL, "../e2ee_chunked/x"),
            ] {
                let refusal = refused(
                    link_as(&db, MEMBER, SESSION, channel_id, blob_id, 0, 99, &plain).await,
                );
                assert_eq!(wire(refusal).await, miss, "{channel_id} {blob_id}");
            }

            // A one-shot row has no links
            let refusal = refused(member_link(&db, &one_shot.id, 0, 99, &plain).await);
            assert_eq!(wire(refusal).await, miss);

            assert_eq!(channel_egress(&db).await, 0);
            assert_eq!(day_counters(&db).await, 0);

            // The member's own chunked row gets a link, and it is counted:
            // the reads above look where a charge would be
            member_link(&db, &chunked.id, 0, 99, &plain).await.unwrap();
            assert_eq!(channel_egress(&db).await, 100);
            assert_eq!(day_counters(&db).await, 1);
            assert_eq!(direct_bytes(&db, TODAY).await, 100);

            for row in [&chunked, &one_shot] {
                let _ = delete_from_s3(&row.bucket_id, &row.path).await;
            }
        })
        .await;
    }

    /// Gate 4, mutation 11: a one-shot channel file is served by the fetch
    /// route and has no link, whatever range is asked
    #[tokio::test]
    async fn channel_link_one_shot_404() {
        with_seeded_db(|db| async move {
            let _block = override_block(direct_block());
            let _date = override_store_date(Some(NOW_SECS));
            let plain = settings();
            let data = link_data();
            let one_shot = fleet_row(&db, false, Some(&data)).await;
            let miss = wire(not_found()).await;

            // The caller is admitted to this row: the fetch serves it
            let response = member_fetch(&db, &one_shot.id, false, None, NOW_SECS, &plain)
                .await
                .unwrap();
            assert_eq!(body_of(response).await, data);
            assert_eq!(channel_egress(&db).await, 100);

            for (start, end) in [(0, 99), (10, 99), (0, 0), (5, 4)] {
                let refusal = refused(member_link(&db, &one_shot.id, start, end, &plain).await);
                assert_eq!(wire(refusal).await, miss, "{start}-{end}");
            }
            assert_eq!(channel_egress(&db).await, 100);
            assert_eq!(direct_bytes(&db, TODAY).await, 0);

            let _ = delete_from_s3(&one_shot.bucket_id, &one_shot.path).await;
        })
        .await;
    }

    /// Gate 1, mutation 3 (channel kind): a link is held to the channel's
    /// budget and to the member's share of it by its own charge; over either
    /// it is the fetch's 429 and nothing moves
    #[tokio::test]
    async fn link_429_at_budget_and_member_share() {
        with_seeded_db(|db| async move {
            let _block = override_block(direct_block());
            let _date = override_store_date(Some(NOW_SECS));
            let plain = settings();
            let data = link_data();
            let chunked = fleet_row(&db, true, Some(&data)).await;

            // 150 bytes are left of the channel's 10 000
            charge_channel_egress(&db, CHANNEL, SECOND, 9_850, NOW_SECS, 10_000, 100)
                .await
                .unwrap();
            member_link(&db, &chunked.id, 0, 99, &plain).await.unwrap();
            assert_eq!(channel_egress(&db).await, 9_950);
            assert_eq!(direct_bytes(&db, TODAY).await, 100);

            // 50 are left: a link of 100 is refused whole
            let refusal = refused(member_link(&db, &chunked.id, 0, 99, &plain).await);
            match &refusal.error_type {
                ErrorType::InSlowmode { retry_after } => assert_eq!(*retry_after, TO_MIDNIGHT),
                other => panic!("{other:?}"),
            }
            assert_eq!(wire(refusal).await.0, 429);
            assert_eq!(channel_egress(&db).await, 9_950);
            assert_eq!(direct_bytes(&db, TODAY).await, 100);

            // What is left still gets a link
            member_link(&db, &chunked.id, 50, 99, &plain).await.unwrap();
            assert_eq!(channel_egress(&db).await, 10_000);
            assert_eq!(direct_bytes(&db, TODAY).await, 150);

            // The member's own share (1 % of 1 000 000) refuses the same
            // way, the channel's budget far from spent
            let shared = Settings {
                egress_bytes_per_day: 1_000_000,
                egress_user_share_pct: 1,
                ..settings()
            };
            charge_channel_egress(&db, CHANNEL, MEMBER, 9_800, NOW_SECS, 1_000_000, 1)
                .await
                .unwrap();
            assert_eq!(channel_egress(&db).await, 19_800);
            assert_eq!(
                retry_after_of(member_link(&db, &chunked.id, 0, 99, &shared).await),
                TO_MIDNIGHT
            );
            assert_eq!(channel_egress(&db).await, 19_800);
            assert_eq!(direct_bytes(&db, TODAY).await, 150);
            member_link(&db, &chunked.id, 50, 99, &shared)
                .await
                .unwrap();
            assert_eq!(channel_egress(&db).await, 19_850);
            assert_eq!(direct_bytes(&db, TODAY).await, 200);

            let _ = delete_from_s3(&chunked.bucket_id, &chunked.path).await;
        })
        .await;
    }

    /// Gate 1: a row without its object is the access 404, and nothing is
    /// charged or counted
    #[tokio::test]
    async fn link_missing_object_404_uncharged() {
        with_seeded_db(|db| async move {
            let _block = override_block(direct_block());
            let _date = override_store_date(Some(NOW_SECS));
            let plain = settings();
            let data = link_data();
            let missing = fleet_row(&db, true, None).await;
            let stored = fleet_row(&db, true, Some(&data)).await;

            stage_race(|_db| async {});
            for (start, end) in [(0, 99), (10, 99)] {
                let refusal = refused(member_link(&db, &missing.id, start, end, &plain).await);
                assert!(
                    matches!(refusal.error_type, ErrorType::NotFound),
                    "{refusal:?}"
                );
                assert_eq!(wire(refusal).await, wire(not_found()).await);
            }
            // Refused before the charge
            assert!(race_pending());
            assert_eq!(channel_egress(&db).await, 0);
            assert_eq!(day_counters(&db).await, 0);

            // A row with its object goes on to the charge
            member_link(&db, &stored.id, 0, 99, &plain).await.unwrap();
            assert!(!race_pending());
            assert_eq!(channel_egress(&db).await, 100);
            assert_eq!(day_counters(&db).await, 1);

            let _ = delete_from_s3(&stored.bucket_id, &stored.path).await;
        })
        .await;
    }

    /// Gate 1 (channel kind): the charge decides, not the check before it.
    /// A link whose budget is spent between the two is the 429, is not
    /// counted and is not signed.
    #[tokio::test]
    async fn link_budget_spent_between_check_and_charge_429() {
        with_seeded_db(|db| async move {
            let _block = override_block(direct_block());
            let _date = override_store_date(Some(NOW_SECS));
            let plain = settings();
            let data = link_data();
            let chunked = fleet_row(&db, true, Some(&data)).await;

            // Nothing racing: a link
            member_link(&db, &chunked.id, 0, 99, &plain).await.unwrap();
            assert_eq!(channel_egress(&db).await, 100);
            assert_eq!(direct_bytes(&db, TODAY).await, 100);

            // Another member takes all but 50 bytes of the day after this
            // link's check
            stage_race(|db| async move {
                charge_channel_egress(&db, CHANNEL, SECOND, 9_850, NOW_SECS, 10_000, 100)
                    .await
                    .unwrap();
            });
            let refusal = refused(member_link(&db, &chunked.id, 0, 99, &plain).await);
            assert!(!race_pending(), "the link never reached its charge");
            match &refusal.error_type {
                ErrorType::InSlowmode { retry_after } => assert_eq!(*retry_after, TO_MIDNIGHT),
                other => panic!("{other:?}"),
            }
            assert_eq!(channel_egress(&db).await, 9_950);
            assert_eq!(direct_bytes(&db, TODAY).await, 100);

            // The next one is refused by the check, before the store
            stage_race(|_db| async {});
            assert_eq!(
                retry_after_of(member_link(&db, &chunked.id, 0, 99, &plain).await),
                TO_MIDNIGHT
            );
            assert!(race_pending());
            forget_race();
            assert_eq!(channel_egress(&db).await, 9_950);

            let _ = delete_from_s3(&chunked.bucket_id, &chunked.path).await;
        })
        .await;
    }

    /// Gate 2, mutation 4: a range that is reversed, runs past the object or
    /// is longer than 32 MiB is a 400 that read nothing and charged nothing.
    /// The body has no open range.
    #[tokio::test]
    async fn link_refuses_open_long_or_outside_range_uncharged() {
        const SIZE: u64 = 64 * 1024 * 1024;

        for (start, end, size) in [
            (5, 4, SIZE),
            (0, SIZE, SIZE),
            (SIZE, SIZE, SIZE),
            (SIZE - 1, SIZE, SIZE),
            (0, u64::MAX, SIZE),
            (u64::MAX, u64::MAX, SIZE),
            (0, LINK_MAX_RANGE, SIZE),
            (0, SIZE - 1, SIZE),
            (0, 0, 0),
        ] {
            assert!(
                matches!(
                    kind(link_range_len(start, end, size)),
                    ErrorType::InvalidOperation
                ),
                "{start}-{end} of {size}"
            );
        }
        assert_eq!(
            link_range_len(0, LINK_MAX_RANGE - 1, SIZE).unwrap(),
            LINK_MAX_RANGE
        );
        assert_eq!(
            link_range_len(SIZE - LINK_MAX_RANGE, SIZE - 1, SIZE).unwrap(),
            LINK_MAX_RANGE
        );
        assert_eq!(LINK_MAX_RANGE, 32 * 1024 * 1024);

        // Both ends are required, as numbers
        for body in [
            r#"{"start":0}"#,
            r#"{"end":5}"#,
            r#"{}"#,
            r#"{"start":-1,"end":5}"#,
            r#"{"start":"0","end":5}"#,
            r#"{"start":0,"end":null}"#,
        ] {
            assert!(
                serde_json::from_str::<ProtectedBlobLinkPayload>(body).is_err(),
                "{body}"
            );
        }
        let body: ProtectedBlobLinkPayload =
            serde_json::from_str(r#"{"start":3,"end":5}"#).unwrap();
        assert_eq!((body.start, body.end), (3, 5));

        // Through the route: the row says 64 MiB and has no object
        ensure_bucket().await;
        let world = world().await;
        let _block = override_block(direct_block());
        let _date = override_store_date(Some(NOW_SECS));
        let plain = settings();
        let roomy = settings_roomy();
        let row = sized_row(SIZE);
        world.put_row(row.clone()).await;

        for (start, end) in [
            (5, 4),
            (0, SIZE),
            (SIZE, SIZE),
            (SIZE - 1, SIZE),
            (0, u64::MAX),
            (0, LINK_MAX_RANGE),
            (0, SIZE - 1),
        ] {
            // Refused before the budget is asked: the 400, never the 429 of
            // a budget of 10 000
            for settings in [&plain, &roomy] {
                let refusal = refused(world.link(&row.id, start, end, settings).await);
                assert!(
                    matches!(refusal.error_type, ErrorType::InvalidOperation),
                    "{start}-{end}: {refusal:?}"
                );
                assert_eq!(wire(refusal).await.0, 400, "{start}-{end}");
            }
        }
        assert_eq!(world.egress().await, 0);
        assert_eq!(day_counters(&world.db).await, 0);

        // 32 MiB exactly passes the rule: it goes on to the budget, and
        // with room there to the store, which has no object
        for (start, end) in [(0, LINK_MAX_RANGE - 1), (SIZE - LINK_MAX_RANGE, SIZE - 1)] {
            assert!(
                matches!(
                    kind(world.link(&row.id, start, end, &plain).await),
                    ErrorType::InSlowmode { .. }
                ),
                "{start}-{end}"
            );
            assert!(
                matches!(
                    kind(world.link(&row.id, start, end, &roomy).await),
                    ErrorType::NotFound
                ),
                "{start}-{end}"
            );
        }
        assert_eq!(world.egress().await, 0);
    }

    /// Gate 2, mutation 4: a range under 1 MiB is a 400 that read nothing
    /// and charged nothing, unless it runs to the end of the object
    #[tokio::test]
    async fn link_refuses_sub_minimum_range_uncharged() {
        const SIZE: u64 = 64 * 1024 * 1024;

        for (start, end, size) in [
            (0, 0, SIZE),
            (0, LINK_MIN_RANGE - 2, SIZE),
            (7, LINK_MIN_RANGE + 5, SIZE),
            // Less than 1 MiB is left, and the range stops short of the end
            (SIZE - 100, SIZE - 2, SIZE),
            (SIZE - LINK_MIN_RANGE, SIZE - 2, SIZE),
            (0, 50, 100),
            (99, 98, 100),
        ] {
            assert!(
                matches!(
                    kind(link_range_len(start, end, size)),
                    ErrorType::InvalidOperation
                ),
                "{start}-{end} of {size}"
            );
        }
        for (start, end, size, length) in [
            (0, LINK_MIN_RANGE - 1, SIZE, LINK_MIN_RANGE),
            (7, LINK_MIN_RANGE + 6, SIZE, LINK_MIN_RANGE),
            (SIZE - 100, SIZE - 1, SIZE, 100),
            (SIZE - 1, SIZE - 1, SIZE, 1),
            (0, 99, 100, 100),
            (10, 99, 100, 90),
            (99, 99, 100, 1),
        ] {
            assert_eq!(
                link_range_len(start, end, size).unwrap(),
                length,
                "{start}-{end} of {size}"
            );
        }
        assert_eq!(LINK_MIN_RANGE, 1024 * 1024);

        // Through the route: the row says 64 MiB and has no object
        ensure_bucket().await;
        let world = world().await;
        let _block = override_block(direct_block());
        let _date = override_store_date(Some(NOW_SECS));
        let plain = settings();
        let roomy = settings_roomy();
        let row = sized_row(SIZE);
        world.put_row(row.clone()).await;

        for (start, end) in [(0, 0), (0, LINK_MIN_RANGE - 2), (SIZE - 100, SIZE - 2)] {
            for settings in [&plain, &roomy] {
                let refusal = refused(world.link(&row.id, start, end, settings).await);
                assert!(
                    matches!(refusal.error_type, ErrorType::InvalidOperation),
                    "{start}-{end}: {refusal:?}"
                );
                assert_eq!(wire(refusal).await.0, 400, "{start}-{end}");
            }
        }
        assert_eq!(world.egress().await, 0);
        assert_eq!(day_counters(&world.db).await, 0);

        // 1 MiB exactly, and a shorter tail, pass the rule and reach the
        // store, which has no object
        for (start, end) in [(0, LINK_MIN_RANGE - 1), (SIZE - 100, SIZE - 1)] {
            assert!(
                matches!(
                    kind(world.link(&row.id, start, end, &roomy).await),
                    ErrorType::NotFound
                ),
                "{start}-{end}"
            );
        }
        assert_eq!(world.egress().await, 0);
    }

    /// Gate 3, mutation 5: a link is signed with the fleet counter absent,
    /// under its cap and at its cap alike, and never creates it, adds to it
    /// or claims its alert
    #[tokio::test]
    async fn link_never_reads_or_writes_fleet() {
        with_seeded_db(|db| async move {
            const CAP: i64 = 1_000;
            let mut block = direct_block();
            block.e2ee_egress_bytes_per_day = CAP as u64;
            assert!(block.is_enabled(), "{}", block.startup_report());
            let _block = override_block(block);
            let _date = override_store_date(Some(NOW_SECS));
            let plain = settings();
            let data = link_data();
            let chunked = fleet_row(&db, true, Some(&data)).await;

            // No fleet counter: the link does not create one. The direct
            // counter is the only day counter it writes.
            member_link(&db, &chunked.id, 0, 99, &plain).await.unwrap();
            assert_no_fleet_counter(&db, TODAY).await;
            assert_eq!(day_counters(&db).await, 1);
            assert_eq!(direct_bytes(&db, TODAY).await, 100);

            // The fleet counter at its cap: links are signed all the same,
            // the counter does not move and its cap alert stays unclaimed
            fill_fleet(&db, TODAY, CAP).await;
            for total in [200, 300] {
                member_link(&db, &chunked.id, 0, 99, &plain).await.unwrap();
                assert_eq!(direct_bytes(&db, TODAY).await, total);
            }
            assert_eq!(fleet_bytes(&db, TODAY).await, CAP);
            assert_eq!(channel_egress(&db).await, 300);
            assert!(
                db.claim_e2ee_fleet_alert(TODAY, true, 0).await.unwrap(),
                "a link claimed the fleet's cap alert"
            );

            // The fetch of the same blob at the same cap is refused and
            // does claim the alert: the reads above look at a live counter
            let tomorrow = NOW_SECS + TO_MIDNIGHT as i64;
            fill_fleet(&db, TOMORROW, CAP).await;
            assert_eq!(
                retry_after_of(member_fetch(&db, &chunked.id, false, None, tomorrow, &plain).await),
                86_400
            );
            assert!(
                !db.claim_e2ee_fleet_alert(TOMORROW, true, 0).await.unwrap(),
                "the fetch did not claim the fleet's cap alert"
            );

            let _ = delete_from_s3(&chunked.bucket_id, &chunked.path).await;
        })
        .await;
    }

    /// Gate 3, mutation 5: with direct downloads on, the fetch route still
    /// asks the fleet counter for a chunked blob and still counts what it
    /// streams
    #[tokio::test]
    async fn proxied_get_still_checks_fleet() {
        with_seeded_db(|db| async move {
            const CAP: i64 = 1_000;
            let mut block = direct_block();
            block.e2ee_egress_bytes_per_day = CAP as u64;
            assert!(block.is_enabled(), "{}", block.startup_report());
            let _block = override_block(block);
            let _date = override_store_date(Some(NOW_SECS));
            let plain = settings();
            let data = link_data();
            let chunked = fleet_row(&db, true, Some(&data)).await;
            let one_shot = fleet_row(&db, false, Some(&data)).await;

            // Under the cap: served, and counted to the fleet
            let response = member_fetch(&db, &chunked.id, false, None, NOW_SECS, &plain)
                .await
                .unwrap();
            assert_eq!(body_of(response).await, data);
            fleet_settles_at(&db, TODAY, 100).await;
            assert_eq!(channel_egress(&db).await, 100);

            // At the cap: the 429 until midnight, before the store and the
            // charge, and the cap alert is claimed
            fill_fleet(&db, TODAY, CAP).await;
            forget_store_reads();
            for range in [None, Some("bytes=0-0")] {
                let refusal =
                    refused(member_fetch(&db, &chunked.id, false, range, NOW_SECS, &plain).await);
                match &refusal.error_type {
                    ErrorType::InSlowmode { retry_after } => {
                        assert_eq!(*retry_after, TO_MIDNIGHT, "{range:?}")
                    }
                    other => panic!("{range:?}: {other:?}"),
                }
                assert_eq!(wire(refusal).await.0, 429, "{range:?}");
            }
            assert!(store_reads().is_empty(), "{:?}", store_reads());
            assert_eq!(channel_egress(&db).await, 100);
            assert_eq!(fleet_bytes(&db, TODAY).await, CAP);
            assert!(!db.claim_e2ee_fleet_alert(TODAY, true, 0).await.unwrap());

            // A one-shot blob is not held to the cap, and a link is not
            // either: the refusal above is the fetch route's own
            let response = member_fetch(&db, &one_shot.id, false, None, NOW_SECS, &plain)
                .await
                .unwrap();
            assert_eq!(body_of(response).await, data);
            assert_eq!(fleet_bytes(&db, TODAY).await, CAP + 100);
            member_link(&db, &chunked.id, 0, 99, &plain).await.unwrap();
            assert_eq!(fleet_bytes(&db, TODAY).await, CAP + 100);
            assert_eq!(channel_egress(&db).await, 300);

            for row in [&chunked, &one_shot] {
                let _ = delete_from_s3(&row.bucket_id, &row.path).await;
            }
        })
        .await;
    }

    /// A 100-byte chunked `Uploaded` row of `MEMBER`'s `DEVICE` in
    /// `OTHER_CHANNEL` holding `bytes`, put through the driver
    async fn other_channel_row(db: &Database, bytes: &[u8]) -> ProtectedChannelBlob {
        let mut row = blob_row(
            &ulid::Ulid::new().to_string(),
            OTHER_CHANNEL,
            ProtectedBlobState::Reserved,
        );
        row.chunked = true;
        row.reserved_until = Some(at(NOW_SECS + 7_200));
        db.insert_protected_blob_reserved(&row, 10_000, 100)
            .await
            .unwrap();
        db.mark_protected_blob_uploaded(&row.id).await.unwrap();

        assert_eq!(bytes.len() as i64, row.size);
        let body = futures::stream::iter(vec![Ok::<Vec<u8>, Error>(bytes.to_vec())]);
        upload_raw_stream_to_s3(&row.bucket_id, &row.path, body, bytes.len() as u64, 100)
            .await
            .unwrap();

        db.fetch_protected_blob(OTHER_CHANNEL, &row.id)
            .await
            .unwrap()
    }

    /// Gate 4: a member of two channels gets a link to a blob only under
    /// the channel it belongs to, and each link names that channel's key
    #[tokio::test]
    async fn channel_link_never_signs_another_channel() {
        with_seeded_db(|db| async move {
            seed_other_channel(&db).await;
            let _block = override_block(direct_block());
            let _date = override_store_date(Some(NOW_SECS));
            let plain = settings();
            let data = link_data();
            let here = fleet_row(&db, true, Some(&data)).await;
            let there = other_channel_row(&db, &data).await;
            let miss = wire(not_found()).await;

            // Each blob asked for under the other channel
            for (channel_id, blob_id) in [(OTHER_CHANNEL, &here.id), (CHANNEL, &there.id)] {
                let refusal = refused(
                    link_as(&db, MEMBER, SESSION, channel_id, blob_id, 0, 99, &plain).await,
                );
                assert_eq!(wire(refusal).await, miss, "{channel_id}");
            }
            assert_eq!(day_counters(&db).await, 0);

            // Under its own channel each gets a link, to its own key
            let own = member_link(&db, &here.id, 0, 99, &plain).await.unwrap();
            assert_eq!(own.url, expected_url(&here, 0, 99, 60, NOW_SECS).await);
            assert!(own
                .url
                .contains(&format!("/e2ee_pc/{CHANNEL}/{}?", here.id)));
            assert!(!own.url.contains(OTHER_CHANNEL) && !own.url.contains(&there.id));

            let other = link_as(
                &db,
                MEMBER,
                SESSION,
                OTHER_CHANNEL,
                &there.id,
                0,
                99,
                &plain,
            )
            .await
            .unwrap();
            assert_eq!(other.url, expected_url(&there, 0, 99, 60, NOW_SECS).await);
            assert!(other
                .url
                .contains(&format!("/e2ee_pc/{OTHER_CHANNEL}/{}?", there.id)));
            assert!(!other.url.contains(CHANNEL) && !other.url.contains(&here.id));

            // Charged to the channel of the path only
            assert_eq!(channel_egress(&db).await, 100);
            assert_eq!(direct_bytes(&db, TODAY).await, 200);

            for row in [&here, &there] {
                let _ = delete_from_s3(&row.bucket_id, &row.path).await;
            }
        })
        .await;
    }

    /// Gate 4: for an admitted caller, a row in another bucket than the one
    /// links are signed for, or stored at another key than its own, is
    /// `InvalidOperation`, so the client keeps direct on for its other
    /// files: the fetch route serves it, nothing is charged, and the signer
    /// is not asked. A caller without access still gets the 404.
    #[tokio::test]
    async fn row_in_other_bucket_is_invalid_operation() {
        ensure_bucket().await;
        let world = world().await;
        let _block = override_block(direct_block());
        let _date = override_store_date(Some(NOW_SECS));
        let plain = settings();
        let data = link_data();
        let no_link = wire(create_error!(InvalidOperation)).await;
        assert_eq!(no_link.0, 400);

        // The row is in the test bucket; links are signed for another one
        let elsewhere = Settings {
            chunked_bucket_id: "autumn-chunked-elsewhere".to_string(),
            ..settings()
        };
        let stored = fleet_row(&world.db, true, Some(&data)).await;
        let refusal = refused(world.link(&stored.id, 0, 99, &elsewhere).await);
        assert_eq!(wire(refusal).await, no_link, "other bucket");

        // Only a caller in the audience learns even that
        {
            let _block = override_block(for_listed(direct_block(), &[SECOND]));
            let refusal = refused(world.link(&stored.id, 0, 99, &elsewhere).await);
            assert_direct_disabled(&refusal, "other bucket, not listed");
        }
        let _block = override_block(direct_block());

        // The row's own word for its bucket is never what a link is signed
        // for: a row that names the other bucket is refused under the
        // settings that sign for the test bucket
        let mut foreign = sized_row(100);
        foreign.bucket_id = "autumn-chunked-elsewhere".to_string();
        world.put_row(foreign.clone()).await;
        let refusal = refused(world.link(&foreign.id, 0, 99, &plain).await);
        assert_eq!(wire(refusal).await, no_link, "row names another bucket");

        // Stored at another channel's key, at the DM key and at the legacy
        // one-shot key
        let id = ulid::Ulid::new().to_string();
        for path in [
            ProtectedChannelBlob::object_path(OTHER_CHANNEL, &id),
            format!("e2ee_chunked/{id}"),
            format!("e2ee_{id}"),
            format!("e2ee_pc/{CHANNEL}/{id}/x"),
        ] {
            let mut row = sized_row(100);
            row.id = id.clone();
            row.path = path.clone();
            world.put_row(row).await;
            let refusal = refused(world.link(&id, 0, 99, &plain).await);
            assert_eq!(wire(refusal).await, no_link, "{path}");
        }

        // Not an oracle: a seated member the `Uploaded` row is not visible
        // to gets the 404 as ever
        let (second, second_session) = world.seat_second().await;
        let refusal = refused(
            link(
                &world.db,
                &second,
                &second_session,
                CHANNEL,
                &stored.id,
                0,
                99,
                at(NOW_SECS),
                &elsewhere,
            )
            .await,
        );
        assert_eq!(wire(refusal).await, wire(not_found()).await);

        assert_eq!(world.egress().await, 0);
        assert_eq!(day_counters(&world.db).await, 0);

        // The fetch route serves the row whatever bucket links are for, and
        // under the settings that sign for its bucket it gets a link
        let response = world
            .fetch_as(&world.user, &world.session, &stored.id, None, &elsewhere)
            .await
            .unwrap();
        assert_eq!(body_of(response).await, data);
        assert_eq!(world.egress().await, 100);
        world.link(&stored.id, 0, 99, &plain).await.unwrap();
        assert_eq!(world.egress().await, 200);

        let _ = delete_from_s3(&stored.bucket_id, &stored.path).await;
    }

    /// Gate 5, mutation 10: with the block absent, off, invalid or at
    /// `proxied`, every caller gets `FeatureDisabled` whatever is asked for:
    /// the gate comes before every lookup. The kind's own flags come first.
    #[tokio::test]
    async fn link_gated_off_is_feature_disabled_before_lookup() {
        with_seeded_db(|db| async move {
            let _date = override_store_date(Some(NOW_SECS));
            let plain = settings();
            let data = link_data();
            let chunked = fleet_row(&db, true, Some(&data)).await;
            let unknown = ulid::Ulid::new().to_string();
            let off = direct_off().await;

            let mut switched_off = direct_block();
            switched_off.enabled = false;
            let mut invalid = direct_block();
            invalid.default_budget_bytes = 1;
            assert!(!invalid.is_enabled() && invalid.has_faults());
            let mut upload_only = direct_block();
            upload_only.download_transfer = TransferMode::Proxied;
            upload_only.upload_transfer = TransferMode::Direct;
            upload_only.upload_signing_key_id = LINK_KEY_ID.to_string();
            upload_only.upload_signing_secret = LINK_SECRET.to_string();
            assert!(upload_only.is_enabled() && upload_only.signing_faults().is_empty());

            // (who, user, session, channel, blob)
            let callers = [
                ("member", MEMBER, SESSION, CHANNEL, chunked.id.as_str()),
                (
                    "outsider",
                    OUTSIDER,
                    OUTSIDER_SESSION,
                    CHANNEL,
                    chunked.id.as_str(),
                ),
                ("unknown blob", MEMBER, SESSION, CHANNEL, unknown.as_str()),
                (
                    "unknown channel",
                    MEMBER,
                    SESSION,
                    UNKNOWN_CHANNEL,
                    chunked.id.as_str(),
                ),
                (
                    "no device",
                    MEMBER,
                    WEB_SESSION,
                    CHANNEL,
                    chunked.id.as_str(),
                ),
            ];

            for (case, block) in [
                ("absent", E2eeAttachmentFeatures::default()),
                ("off", switched_off),
                ("invalid", invalid),
                ("proxied", switched_on()),
                ("direct uploads only", upload_only),
            ] {
                let _block = override_block(block);
                for (who, user_id, session_id, channel_id, blob_id) in callers {
                    // A range no link is signed for is not looked at either
                    for (start, end) in [(0, 99), (5, 4)] {
                        let refusal = refused(
                            link_as(
                                &db, user_id, session_id, channel_id, blob_id, start, end, &plain,
                            )
                            .await,
                        );
                        assert_direct_disabled(&refusal, &format!("{case}, {who}"));
                        assert_eq!(wire(refusal).await, off, "{case}, {who}");
                    }
                }
            }
            assert_eq!(off.0, 400);
            assert_eq!(channel_egress(&db).await, 0);
            assert_eq!(day_counters(&db).await, 0);

            // The kind's own flags answer first, with direct downloads on
            let _block = override_block(direct_block());
            let no_e2ee = Settings {
                e2ee_enabled: false,
                ..settings()
            };
            let no_files = settings_off();
            for (settings, feature) in [(&no_e2ee, "e2ee"), (&no_files, "protected_attachments")] {
                for (who, user_id, session_id, channel_id, blob_id) in callers {
                    let refusal = refused(
                        link_as(
                            &db, user_id, session_id, channel_id, blob_id, 0, 99, settings,
                        )
                        .await,
                    );
                    match &refusal.error_type {
                        ErrorType::FeatureDisabled { feature: named } => {
                            assert_eq!(named, feature, "{who}")
                        }
                        other => panic!("{feature}, {who}: {other:?}"),
                    }
                }
            }
            assert_eq!(day_counters(&db).await, 0);

            // With every gate open the lookups run: the member gets a link
            // and every other caller its own answer
            member_link(&db, &chunked.id, 0, 99, &plain).await.unwrap();
            for (who, user_id, session_id, channel_id, blob_id) in &callers[1..4] {
                let refusal = refused(
                    link_as(&db, user_id, session_id, channel_id, blob_id, 0, 99, &plain).await,
                );
                assert_eq!(wire(refusal).await, wire(not_found()).await, "{who}");
            }
            let (_, user_id, session_id, channel_id, blob_id) = callers[4];
            assert!(matches!(
                kind(link_as(&db, user_id, session_id, channel_id, blob_id, 0, 99, &plain).await),
                ErrorType::NotAuthenticated
            ));

            let _ = delete_from_s3(&chunked.bucket_id, &chunked.path).await;
        })
        .await;
    }

    /// A caller outside the audience is told that links are off before
    /// anything is looked up: the answer is the same for a file they may
    /// fetch, one in another bucket, one that does not exist, a channel
    /// that does not, and without a device. Nothing is charged and the fetch
    /// route serves them. An empty list is nobody, `everyone` is every
    /// caller, the developer list lets nobody in, and a block that is off
    /// beats both.
    #[tokio::test]
    async fn link_is_for_the_audience_only() {
        with_seeded_db(|db| async move {
            let _date = override_store_date(Some(NOW_SECS));
            let plain = settings();
            let elsewhere = Settings {
                chunked_bucket_id: "autumn-chunked-elsewhere".to_string(),
                ..settings()
            };
            let data = link_data();
            let chunked = fleet_row(&db, true, Some(&data)).await;
            let unknown = ulid::Ulid::new().to_string();
            let off = direct_off().await;

            let mut developer = for_listed(direct_block(), &[SECOND]);
            developer.developer_user_ids = vec![MEMBER.to_string()];
            let mut listed_off = for_listed(direct_block(), &[MEMBER]);
            listed_off.enabled = false;
            let mut everyone_off = direct_block();
            everyone_off.enabled = false;

            for (case, block) in [
                (
                    "others listed",
                    for_listed(direct_block(), &[SECOND, OUTSIDER]),
                ),
                ("empty list", for_listed(direct_block(), &[])),
                ("a developer, not listed", developer),
                ("listed, block off", listed_off),
                ("everyone, block off", everyone_off),
            ] {
                assert!(!block.has_faults(), "{case}: {}", block.startup_report());
                let _block = override_block(block);
                for (who, session_id, channel_id, blob_id, settings) in [
                    ("member", SESSION, CHANNEL, &chunked.id, &plain),
                    ("another bucket", SESSION, CHANNEL, &chunked.id, &elsewhere),
                    ("unknown blob", SESSION, CHANNEL, &unknown, &plain),
                    (
                        "unknown channel",
                        SESSION,
                        UNKNOWN_CHANNEL,
                        &chunked.id,
                        &plain,
                    ),
                    ("no device", WEB_SESSION, CHANNEL, &chunked.id, &plain),
                ] {
                    for (start, end) in [(0, 99), (5, 4)] {
                        let refusal = refused(
                            link_as(
                                &db, MEMBER, session_id, channel_id, blob_id, start, end, settings,
                            )
                            .await,
                        );
                        assert_eq!(wire(refusal).await, off, "{case}, {who}");
                    }
                }
            }
            assert_eq!(channel_egress(&db).await, 0);
            assert_eq!(day_counters(&db).await, 0);

            // Not listed: the fetch route serves the member. An outsider
            // who is listed gets the one 404.
            {
                let _block = override_block(for_listed(direct_block(), &[OUTSIDER]));
                let response = member_fetch(&db, &chunked.id, false, None, NOW_SECS, &plain)
                    .await
                    .unwrap();
                assert_eq!(body_of(response).await, data);
                let refusal = refused(
                    link_as(
                        &db,
                        OUTSIDER,
                        OUTSIDER_SESSION,
                        CHANNEL,
                        &chunked.id,
                        0,
                        99,
                        &plain,
                    )
                    .await,
                );
                assert_eq!(wire(refusal).await, wire(not_found()).await);
            }
            assert_eq!(channel_egress(&db).await, 100);
            assert_eq!(direct_bytes(&db, TODAY).await, 0);

            // Listed, then everyone whatever the list holds: a link
            let mut everyone = for_listed(direct_block(), &[SECOND]);
            everyone.direct_audience = DirectAudience::Everyone;
            for (block, linked) in [
                (for_listed(direct_block(), &[SECOND, MEMBER]), 100),
                (everyone, 200),
            ] {
                let _block = override_block(block);
                member_link(&db, &chunked.id, 0, 99, &plain).await.unwrap();
                assert_eq!(direct_bytes(&db, TODAY).await, linked);
                assert_eq!(channel_egress(&db).await, 100 + linked);
            }

            let _ = delete_from_s3(&chunked.bucket_id, &chunked.path).await;
        })
        .await;
    }

    /// Gate 5: with the block absent, off or at `proxied` the fetch route
    /// serves chunked and one-shot files and charges them as before, the
    /// link route is off, and no direct counter is written
    #[tokio::test]
    async fn flag_off_matrix_unchanged() {
        with_seeded_db(|db| async move {
            let plain = settings();
            let data = link_data();
            let chunked = fleet_row(&db, true, Some(&data)).await;
            let one_shot = fleet_row(&db, false, Some(&data)).await;
            let off = direct_off().await;

            let mut switched_off = switched_on();
            switched_off.enabled = false;

            let mut charged = 0;
            let mut streamed = 0;
            for (case, block) in [
                ("absent", E2eeAttachmentFeatures::default()),
                ("off", switched_off),
                ("proxied", switched_on()),
            ] {
                // A one-shot fetch is counted to the fleet only while the
                // block is on
                let counted = block.is_enabled();
                let _block = override_block(block);

                for row in [&chunked, &one_shot] {
                    let response = member_fetch(&db, &row.id, false, None, NOW_SECS, &plain)
                        .await
                        .unwrap();
                    assert_eq!(response.status(), 200, "{case}");
                    assert_eq!(body_of(response).await, data, "{case}");
                    let response =
                        member_fetch(&db, &row.id, false, Some("bytes=10-19"), NOW_SECS, &plain)
                            .await
                            .unwrap();
                    assert_eq!(response.status(), 206, "{case}");
                    assert_eq!(body_of(response).await, data[10..=19].to_vec(), "{case}");
                    let response = member_fetch(&db, &row.id, true, None, NOW_SECS, &plain)
                        .await
                        .unwrap();
                    assert_eq!(response.status(), 200, "{case}");
                    let response =
                        member_fetch(&db, &row.id, false, Some("bytes=100-"), NOW_SECS, &plain)
                            .await
                            .unwrap();
                    assert_eq!(response.status(), 416, "{case}");

                    let refusal = refused(member_link(&db, &row.id, 0, 99, &plain).await);
                    assert_eq!(wire(refusal).await, off, "{case}");
                }

                charged += 220;
                streamed += if counted { 220 } else { 110 };
                assert_eq!(channel_egress(&db).await, charged, "{case}");
                fleet_settles_at(&db, TODAY, streamed).await;
                assert_eq!(direct_bytes(&db, TODAY).await, 0, "{case}");
            }

            // With direct downloads on, the fetch route answers the same and
            // the link route is live: the reads above look at a live counter
            let _block = override_block(direct_block());
            let _date = override_store_date(Some(NOW_SECS));
            let response = member_fetch(
                &db,
                &chunked.id,
                false,
                Some("bytes=10-19"),
                NOW_SECS,
                &plain,
            )
            .await
            .unwrap();
            assert_eq!(response.status(), 206);
            assert_eq!(body_of(response).await, data[10..=19].to_vec());
            member_link(&db, &chunked.id, 0, 99, &plain).await.unwrap();
            assert_eq!(channel_egress(&db).await, charged + 110);
            assert_eq!(direct_bytes(&db, TODAY).await, 100);

            for row in [&chunked, &one_shot] {
                let _ = delete_from_s3(&row.bucket_id, &row.path).await;
            }
        })
        .await;
    }

    /// Gate 5 (10.2): `direct` without the download signing credential
    /// reads as the feature being off on this route: no link is signed with
    /// an empty key, for any caller
    #[tokio::test]
    async fn channel_link_direct_without_signing_credentials_is_feature_off() {
        with_seeded_db(|db| async move {
            let _date = override_store_date(Some(NOW_SECS));
            let plain = settings();
            let data = link_data();
            let chunked = fleet_row(&db, true, Some(&data)).await;
            let off = direct_off().await;

            let mut no_credential = direct_block();
            no_credential.download_signing_key_id = String::new();
            no_credential.download_signing_secret = String::new();
            let mut no_secret = direct_block();
            no_secret.download_signing_secret = String::new();
            let mut no_key_id = direct_block();
            no_key_id.download_signing_key_id = String::new();

            for (case, block) in [
                ("neither", no_credential),
                ("no secret", no_secret),
                ("no key id", no_key_id),
            ] {
                // The shared rules pass: only autumn's own rule refuses
                assert!(block.validate().is_ok(), "{case}");
                assert!(!block.signing_faults().is_empty(), "{case}");
                let _block = override_block(block);

                for (who, user_id, session_id) in [
                    ("member", MEMBER, SESSION),
                    ("outsider", OUTSIDER, OUTSIDER_SESSION),
                ] {
                    let refusal = refused(
                        link_as(
                            &db,
                            user_id,
                            session_id,
                            CHANNEL,
                            &chunked.id,
                            0,
                            99,
                            &plain,
                        )
                        .await,
                    );
                    assert_direct_disabled(&refusal, &format!("{case}, {who}"));
                    assert_eq!(wire(refusal).await, off, "{case}, {who}");
                }
            }
            assert_eq!(channel_egress(&db).await, 0);
            assert_eq!(day_counters(&db).await, 0);

            // With the credential the same request gets a link
            let _block = override_block(direct_block());
            member_link(&db, &chunked.id, 0, 99, &plain).await.unwrap();
            assert_eq!(channel_egress(&db).await, 100);

            let _ = delete_from_s3(&chunked.bucket_id, &chunked.path).await;
        })
        .await;
    }

    /// Gate 12, mutation 22: a store clock more than 30 s from this one, or
    /// a store answer without a `Date`, is a 500 that charged nothing and
    /// counted nothing. Within 30 s the link is signed at the store's time.
    #[tokio::test]
    async fn link_clock_skew_500_uncharged() {
        with_seeded_db(|db| async move {
            let _block = override_block(direct_block());
            let plain = settings();
            let data = link_data();
            let chunked = fleet_row(&db, true, Some(&data)).await;
            let fault = (500, serde_json::json!({ "type": "InternalError" }));

            for (case, store_date) in [
                ("ahead", Some(NOW_SECS + 31)),
                ("behind", Some(NOW_SECS - 31)),
                ("far off", Some(0)),
                ("no Date", None),
            ] {
                let _date = override_store_date(store_date);
                stage_race(|_db| async {});
                let refusal = refused(member_link(&db, &chunked.id, 0, 99, &plain).await);
                assert_eq!(wire(refusal).await, fault, "{case}");
                // Refused before the charge
                assert!(race_pending(), "{case}");
                forget_race();
                assert_eq!(channel_egress(&db).await, 0, "{case}");
                assert_eq!(day_counters(&db).await, 0, "{case}");
            }

            // Within 30 s: charged, and signed on the store's clock
            for (store_date, total) in [(NOW_SECS + 30, 100), (NOW_SECS - 30, 200), (NOW_SECS, 300)]
            {
                let _date = override_store_date(Some(store_date));
                let answer = member_link(&db, &chunked.id, 0, 99, &plain).await.unwrap();
                assert_eq!(
                    answer.url,
                    expected_url(&chunked, 0, 99, 60, store_date).await,
                    "{store_date}"
                );
                assert_eq!(channel_egress(&db).await, total);
                assert_eq!(direct_bytes(&db, TODAY).await, total);
            }
            assert_ne!(
                expected_url(&chunked, 0, 99, 60, NOW_SECS).await,
                expected_url(&chunked, 0, 99, 60, NOW_SECS + 30).await
            );

            // Each link is judged by its own answer, not by the last good one
            let _date = override_store_date(Some(NOW_SECS + 31));
            let refusal = refused(member_link(&db, &chunked.id, 0, 99, &plain).await);
            assert_eq!(wire(refusal).await, fault);
            assert_eq!(channel_egress(&db).await, 300);
            assert_eq!(direct_bytes(&db, TODAY).await, 300);

            let _ = delete_from_s3(&chunked.bucket_id, &chunked.path).await;
        })
        .await;
    }

    /// The store's `Date` is compared with this process's clock as read when
    /// the answer arrived, not with the clock the request started on
    #[tokio::test]
    async fn link_reads_the_clock_after_the_head() {
        with_seeded_db(|db| async move {
            let _block = override_block(direct_block());
            let plain = settings();
            let data = link_data();
            let chunked = fleet_row(&db, true, Some(&data)).await;
            // The store answers 40 s after the request's clock
            let _date = override_store_date(Some(NOW_SECS + 40));

            // Read with no delay, that is 40 s of skew
            assert!(matches!(
                kind(member_link(&db, &chunked.id, 0, 99, &plain).await),
                ErrorType::InternalError
            ));
            assert_eq!(channel_egress(&db).await, 0);

            // The answer took 40 s to arrive: the two clocks agree. The
            // charge is still made on the request's clock.
            let delay = delay_head(40);
            let answer = member_link(&db, &chunked.id, 0, 99, &plain).await.unwrap();
            assert_eq!(
                answer.url,
                expected_url(&chunked, 0, 99, 60, NOW_SECS + 40).await
            );
            assert_eq!(channel_egress(&db).await, 100);
            assert_eq!(direct_bytes(&db, TODAY).await, 100);
            drop(delay);

            let _ = delete_from_s3(&chunked.bucket_id, &chunked.path).await;
        })
        .await;
    }

    /// 10.1, mutation 25: the fetch route notes the store's clock and
    /// serves whatever it says; the same clock refuses a link
    #[tokio::test]
    async fn proxied_get_ignores_clock_skew() {
        with_seeded_db(|db| async move {
            let _block = override_block(direct_block());
            let plain = settings();
            let data = link_data();
            let chunked = fleet_row(&db, true, Some(&data)).await;
            let one_shot = fleet_row(&db, false, Some(&data)).await;

            let mut charged = 0;
            for store_date in [
                Some(NOW_SECS + 3_600),
                Some(NOW_SECS - 3_600),
                Some(0),
                None,
            ] {
                let _date = override_store_date(store_date);
                for row in [&chunked, &one_shot] {
                    let response = member_fetch(&db, &row.id, false, None, NOW_SECS, &plain)
                        .await
                        .unwrap();
                    assert_eq!(response.status(), 200, "{store_date:?}");
                    assert_eq!(body_of(response).await, data, "{store_date:?}");
                    let response =
                        member_fetch(&db, &row.id, false, Some("bytes=10-19"), NOW_SECS, &plain)
                            .await
                            .unwrap();
                    assert_eq!(response.status(), 206, "{store_date:?}");
                    assert_eq!(body_of(response).await, data[10..=19].to_vec());
                    charged += 110;
                }
                assert_eq!(channel_egress(&db).await, charged, "{store_date:?}");

                // The same answer refuses a link, and charges nothing
                assert!(
                    matches!(
                        kind(member_link(&db, &chunked.id, 0, 99, &plain).await),
                        ErrorType::InternalError
                    ),
                    "{store_date:?}"
                );
                assert_eq!(channel_egress(&db).await, charged, "{store_date:?}");
            }
            assert_eq!(direct_bytes(&db, TODAY).await, 0);

            for row in [&chunked, &one_shot] {
                let _ = delete_from_s3(&row.bucket_id, &row.path).await;
            }
        })
        .await;
    }

    /// 10.1, mutation 25: the fetch route opens the object before it
    /// charges. An object that does not open is a 500 that charged nothing,
    /// for a one-shot and for a chunked file alike.
    #[tokio::test]
    async fn proxied_get_store_fault_on_open_uncharged() {
        ensure_bucket().await;
        let world = world().await;
        let _block = override_block(switched_on());
        let fault = (500, serde_json::json!({ "type": "InternalError" }));

        let mut charged = 0;
        let mut streamed = 0;
        for chunked in [false, true] {
            // The row says 100 bytes and the object holds 10: it is there,
            // but the store refuses a range past its end
            let id = ulid::Ulid::new().to_string();
            let mut row = blob_row(&id, CHANNEL, ProtectedBlobState::Attached);
            row.chunked = chunked;
            let body = futures::stream::iter(vec![Ok::<Vec<u8>, Error>(vec![7u8; 10])]);
            upload_raw_stream_to_s3(&row.bucket_id, &row.path, body, 10, 100)
                .await
                .unwrap();
            assert!(object_exists(&row).await);
            world.put_row(row.clone()).await;

            stage_race(|_db| async {});
            let refusal = refused(world.fetch(&id, false, Some("bytes=50-59")).await);
            assert_eq!(wire(refusal).await, fault, "chunked={chunked}");
            // The fetch stopped at the open, before the charge
            assert!(race_pending(), "chunked={chunked}");
            assert_eq!(world.egress().await, charged, "chunked={chunked}");
            assert_eq!(
                world.user_egress(MEMBER).await,
                charged,
                "chunked={chunked}"
            );
            assert_eq!(fleet_bytes(&world.db, TODAY).await, streamed);

            // The bytes it does hold are served and charged, past the same
            // point
            let response = world.fetch(&id, false, Some("bytes=0-9")).await.unwrap();
            assert_eq!(response.status(), 206);
            assert_eq!(body_of(response).await, vec![7u8; 10]);
            assert!(!race_pending(), "chunked={chunked}");
            charged += 10;
            streamed += 10;
            assert_eq!(world.egress().await, charged, "chunked={chunked}");
            fleet_settles_at(&world.db, TODAY, streamed).await;

            let _ = delete_from_s3(&row.bucket_id, &row.path).await;
        }
    }

    /// 10.4: a one-shot upload is stored in the default bucket whatever the
    /// bucket of chunked objects is
    #[tokio::test]
    async fn create_uses_chunked_bucket_one_shot_keeps_default() {
        ensure_bucket().await;
        let world = world().await;
        let elsewhere = Settings {
            chunked_bucket_id: "autumn-chunked-elsewhere".to_string(),
            ..settings()
        };
        assert_ne!(elsewhere.chunked_bucket_id, elsewhere.bucket_id);
        let data = [5u8; 50];

        let id = upload(
            &world.db,
            &world.user,
            &world.session,
            CHANNEL,
            Some("50"),
            multipart(BLOB_FIELD_NAME, &data).await,
            &elsewhere,
        )
        .await
        .unwrap();

        let row = world.row(&id).await.expect("the row");
        assert!(!row.chunked);
        assert_eq!(row.bucket_id, TEST_BUCKET);
        assert_eq!(row.bucket_id, elsewhere.bucket_id);
        assert!(object_exists(&row).await);

        // And it is served from there
        let response = world
            .fetch_as(&world.user, &world.session, &id, None, &elsewhere)
            .await
            .unwrap();
        assert_eq!(body_of(response).await, data.to_vec());

        let _ = delete_from_s3(&row.bucket_id, &row.path).await;
    }

    // -----------------------------------------------------------------
    // One pool for a whole Protected server, on the driver `TEST_DB` names
    // -----------------------------------------------------------------

    /// An upload of `bytes` through the route, declared at its own length
    async fn upload_to(
        db: &Database,
        user_id: &str,
        session_id: &str,
        channel_id: &str,
        bytes: &[u8],
        settings: &Settings,
    ) -> Result<String> {
        upload(
            db,
            &user(user_id),
            &session(session_id, user_id),
            channel_id,
            Some(&bytes.len().to_string()),
            multipart(BLOB_FIELD_NAME, bytes).await,
            settings,
        )
        .await
    }

    /// A fetch of a whole blob, or of one range, at `NOW_SECS`
    async fn fetch_from(
        db: &Database,
        user_id: &str,
        session_id: &str,
        channel_id: &str,
        blob_id: &str,
        range: Option<&str>,
        settings: &Settings,
    ) -> Result<Response> {
        fetch(
            db,
            &user(user_id),
            &session(session_id, user_id),
            channel_id,
            blob_id,
            false,
            range,
            at(NOW_SECS),
            settings,
        )
        .await
    }

    /// Room for 10 000 bytes, 8 000 of them one uploader's
    fn settings_shared() -> Settings {
        Settings {
            storage_max_share_pct: 80,
            ..settings()
        }
    }

    /// One-shot uploads into two channels of a Protected server fill one
    /// pool: neither the whole nor one uploader's share is counted anew in
    /// the second channel, a failed upload gives its bytes back to it, and
    /// the refusal for a full pool holds the uploader's own numbers only.
    ///
    /// Control: `pool: None` on the row `upload` reserves: the pool stays
    /// empty, and the second channel has room of its own.
    #[tokio::test]
    async fn uploads_into_two_channels_fill_one_server_pool() {
        with_seeded_db(|db| async move {
            seed_other_channel(&db).await;
            protect_seeded_server(&db).await;
            let shared = settings_shared();
            let mut stored = Vec::new();

            let first = upload_to(&db, MEMBER, SESSION, CHANNEL, &[1; 6_000], &shared)
                .await
                .unwrap();
            stored.push((CHANNEL, first));
            assert_eq!(pool_storage(&db).await, (6_000, 0));

            // The pool is full for this one. The refusal says what the
            // uploader has here (nothing) and may have, not the 6 000 that
            // others stored in a channel they may not see
            let full = upload_to(
                &db,
                SECOND,
                SECOND_SESSION,
                OTHER_CHANNEL,
                &[2; 5_000],
                &shared,
            )
            .await;
            match kind(full) {
                ErrorType::ProtectedStorageFull { used, allowance } => {
                    assert_eq!((used, allowance), (0, 8_000))
                }
                other => panic!("{other:?}"),
            }

            // It has room for these, the uploader's share has not
            let share = upload_to(&db, MEMBER, SESSION, OTHER_CHANNEL, &[1; 3_000], &shared).await;
            match kind(share) {
                ErrorType::ProtectedStorageShareFull { used, max_share } => {
                    assert_eq!((used, max_share), (6_000, 8_000))
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(pool_storage(&db).await, (6_000, 0));

            // A body shorter than declared
            let short = upload(
                &db,
                &user(SECOND),
                &session(SECOND_SESSION, SECOND),
                OTHER_CHANNEL,
                Some("4000"),
                multipart(BLOB_FIELD_NAME, &[2; 10]).await,
                &shared,
            )
            .await;
            assert!(matches!(kind(short), ErrorType::ProtectedBlobInvalid));
            assert_eq!(pool_storage(&db).await, (6_000, 0));

            // What is left, to the byte
            let last = upload_to(
                &db,
                SECOND,
                SECOND_SESSION,
                OTHER_CHANNEL,
                &[2; 4_000],
                &shared,
            )
            .await
            .unwrap();
            stored.push((OTHER_CHANNEL, last));
            assert_eq!(pool_storage(&db).await, (10_000, 0));

            for (channel_id, id) in &stored {
                let row = db.fetch_protected_blob(channel_id, id).await.unwrap();
                assert_eq!(row.pool, Some(BlobPool::Server), "{channel_id}");
                assert_eq!(row.server_id, SERVER);
                // Nothing beside it is counted for the channel alone
                let own = db.fetch_protected_storage(channel_id).await.unwrap();
                assert_eq!((own.used, own.reserved), (0, 0), "{channel_id}");
                let _ = delete_from_s3(&row.bucket_id, &row.path).await;
            }
        })
        .await;
    }

    /// The same uploads in an ordinary server: every protected channel keeps
    /// its own room, and a refusal names the channel's totals as before.
    ///
    /// Control: `PoolKey::Server` whatever the server is: the second upload
    /// is refused.
    #[tokio::test]
    async fn an_ordinary_servers_channels_keep_their_own_room() {
        with_seeded_db(|db| async move {
            seed_other_channel(&db).await;
            let shared = settings_shared();

            let first = upload_to(&db, MEMBER, SESSION, CHANNEL, &[1; 6_000], &shared)
                .await
                .unwrap();
            let second = upload_to(
                &db,
                SECOND,
                SECOND_SESSION,
                OTHER_CHANNEL,
                &[2; 5_000],
                &shared,
            )
            .await
            .unwrap();
            let full = upload_to(&db, SECOND, SECOND_SESSION, CHANNEL, &[2; 5_000], &shared).await;
            match kind(full) {
                ErrorType::ProtectedStorageFull { used, allowance } => {
                    assert_eq!((used, allowance), (6_000, 10_000))
                }
                other => panic!("{other:?}"),
            }

            for (channel_id, id, size) in [(CHANNEL, first, 6_000), (OTHER_CHANNEL, second, 5_000)]
            {
                let row = db.fetch_protected_blob(channel_id, &id).await.unwrap();
                assert_eq!(row.pool, None, "{channel_id}");
                let own = db.fetch_protected_storage(channel_id).await.unwrap();
                assert_eq!((own.used, own.reserved), (size, 0), "{channel_id}");
                let _ = delete_from_s3(&row.bucket_id, &row.path).await;
            }
            assert_eq!(pool_storage(&db).await, (0, 0));
        })
        .await;
    }

    /// Fetches from two channels of a Protected server share one daily
    /// budget, and one member's share of it, also for files stored before
    /// the server had a pool.
    ///
    /// Controls: the charge keyed by `blob.channel_id`: the third fetch is
    /// served. The check keyed so: the file without an object answers its
    /// 404, from the store, instead of the 429. Either keyed by the row's own
    /// `pool` (`PoolKey::of_blob`): the same, since these rows name none.
    #[tokio::test]
    async fn fetches_from_two_channels_share_the_servers_budget() {
        with_seeded_db(|db| async move {
            seed_other_channel(&db).await;
            let data = link_data();
            let here = fleet_row(&db, true, Some(&data)).await;
            let there = other_channel_row(&db, &data).await;
            let missing = fleet_row(&db, true, None).await;
            assert_eq!((&here.pool, &there.pool), (&None, &None));
            db.claim_protected_blobs(
                OTHER_CHANNEL,
                MEMBER,
                DEVICE,
                "01MESSAGE",
                std::slice::from_ref(&there.id),
            )
            .await
            .unwrap();
            protect_seeded_server(&db).await;

            // 1 000 a day, a quarter of it for each member
            let shared = Settings {
                egress_bytes_per_day: 1_000,
                egress_user_share_pct: 25,
                ..settings()
            };
            let mine = |channel_id: &'static str, id: String, range: Option<&'static str>| {
                let (db, shared) = (&db, &shared);
                async move { fetch_from(db, MEMBER, SESSION, channel_id, &id, range, shared).await }
            };

            for (channel_id, row) in [(CHANNEL, &here), (OTHER_CHANNEL, &there)] {
                let response = mine(channel_id, row.id.clone(), None).await.unwrap();
                assert_eq!(body_of(response).await, data, "{channel_id}");
            }
            assert_eq!(pool_egress(&db).await, 200);

            // 50 are left of the member's 250, whichever channel is asked,
            // and the answer comes before the store's
            for (channel_id, row) in [
                (CHANNEL, &here),
                (OTHER_CHANNEL, &there),
                (CHANNEL, &missing),
            ] {
                assert_eq!(
                    retry_after_of(mine(channel_id, row.id.clone(), None).await),
                    TO_MIDNIGHT,
                    "{channel_id}"
                );
            }
            assert_eq!(pool_egress(&db).await, 200);
            let response = mine(OTHER_CHANNEL, there.id.clone(), Some("bytes=50-99"))
                .await
                .unwrap();
            assert_eq!(body_of(response).await, data[50..].to_vec());
            assert_eq!(pool_egress(&db).await, 250);

            // Another member has their own share, until the server's budget
            // is used up
            let theirs = || {
                fetch_from(
                    &db,
                    SECOND,
                    SECOND_SESSION,
                    OTHER_CHANNEL,
                    &there.id,
                    None,
                    &shared,
                )
            };
            assert_eq!(body_of(theirs().await.unwrap()).await, data);
            assert_eq!(pool_egress(&db).await, 350);
            charge_pool_egress(&db, &server_pool(), OWNER, 600, NOW_SECS, 1_000, 100)
                .await
                .unwrap();
            assert_eq!(retry_after_of(theirs().await), TO_MIDNIGHT);
            assert_eq!(pool_egress(&db).await, 950);

            // Nothing was counted for a channel alone
            assert_eq!(channel_egress(&db).await, 0);

            for row in [&here, &there] {
                let _ = delete_from_s3(&row.bucket_id, &row.path).await;
            }
        })
        .await;
    }

    /// Download links for files in two channels of a Protected server are
    /// charged to the one budget as well, before they are signed.
    ///
    /// Control: the charge in `link` keyed by `blob.channel_id`: the pool
    /// counts nothing and the third link is signed.
    #[tokio::test]
    async fn links_for_two_channels_share_the_servers_budget() {
        with_seeded_db(|db| async move {
            seed_other_channel(&db).await;
            let _block = override_block(direct_block());
            let _date = override_store_date(Some(NOW_SECS));
            let data = link_data();
            let here = fleet_row(&db, true, Some(&data)).await;
            let there = other_channel_row(&db, &data).await;
            protect_seeded_server(&db).await;
            let shared = Settings {
                egress_bytes_per_day: 1_000,
                egress_user_share_pct: 25,
                ..settings()
            };

            let mut charged = 0;
            for (channel_id, row) in [(CHANNEL, &here), (OTHER_CHANNEL, &there)] {
                let answer = link_as(&db, MEMBER, SESSION, channel_id, &row.id, 0, 99, &shared)
                    .await
                    .unwrap();
                assert_eq!(answer.url, expected_url(row, 0, 99, 60, NOW_SECS).await);
                charged += 100;
                assert_eq!(pool_egress(&db).await, charged, "{channel_id}");
            }
            for (channel_id, row) in [(CHANNEL, &here), (OTHER_CHANNEL, &there)] {
                let refused =
                    link_as(&db, MEMBER, SESSION, channel_id, &row.id, 0, 99, &shared).await;
                assert_eq!(retry_after_of(refused), TO_MIDNIGHT, "{channel_id}");
            }
            assert_eq!(pool_egress(&db).await, 200);
            assert_eq!(direct_bytes(&db, TODAY).await, 200);
            assert_eq!(channel_egress(&db).await, 0);

            for row in [&here, &there] {
                let _ = delete_from_s3(&row.bucket_id, &row.path).await;
            }
        })
        .await;
    }

    /// A server that cannot be read is never taken for an ordinary one: an
    /// upload and a download refuse, and nothing is reserved or counted. The
    /// row that does not decode is Mongo's alone; there a debug build stops
    /// in the read itself, so either way of failing is taken.
    ///
    /// Control: `live_access` reading the server with `.ok()` and using the
    /// channel's own pool without one: the upload reserves.
    #[tokio::test]
    async fn an_unreadable_server_refuses_uploads_and_downloads() {
        with_seeded_db(|db| async move {
            let row = fleet_row(&db, true, None).await;
            let held = db.fetch_protected_storage(CHANNEL).await.unwrap();

            if let Database::MongoDb(mongo) = &db {
                let servers = mongo.col::<Document>("servers");
                servers
                    .update_one(doc! { "_id": SERVER }, doc! { "$set": { "channels": 5 } })
                    .await
                    .unwrap();
                let (up, down) = (db.clone(), db.clone());
                let blob_id = row.id.clone();
                let uploaded = tokio::spawn(async move {
                    upload_to(&up, MEMBER, SESSION, CHANNEL, &[1; 100], &settings()).await
                })
                .await;
                assert!(!matches!(uploaded, Ok(Ok(_))), "uploaded");
                let fetched = tokio::spawn(async move {
                    member_fetch(&down, &blob_id, false, None, NOW_SECS, &settings()).await
                })
                .await;
                assert!(!matches!(
                    fetched.map(|answer| answer.map(|_| ())),
                    Ok(Ok(()))
                ));
                servers.delete_one(doc! { "_id": SERVER }).await.unwrap();
            }
            if let Database::Reference(reference) = &db {
                reference.servers.lock().await.remove(SERVER);
            }

            // Gone altogether: the access 404
            let plain = settings();
            let gone = upload_to(&db, MEMBER, SESSION, CHANNEL, &[1; 100], &plain).await;
            assert_eq!(wire(refused(gone)).await, wire(not_found()).await);
            let gone = member_fetch(&db, &row.id, false, None, NOW_SECS, &plain).await;
            assert_eq!(wire(refused(gone)).await, wire(not_found()).await);

            let after = db.fetch_protected_storage(CHANNEL).await.unwrap();
            assert_eq!((after.used, after.reserved), (held.used, held.reserved));
            assert_eq!(pool_storage(&db).await, (0, 0));
            assert_eq!(channel_egress(&db).await + pool_egress(&db).await, 0);
        })
        .await;
    }
}
