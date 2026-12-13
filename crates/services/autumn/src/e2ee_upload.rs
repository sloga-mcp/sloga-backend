//! Chunked E2EE DM attachments (phase 4 slice 2; design §5.1 to §5.4, §4.2):
//! the `E2ee` session kind and `GET /e2ee/upload/limits`.
//!
//! A file above the one-shot cap goes up in parts through the chunked
//! machinery of `upload.rs`, stored RAW: every part is a byte slice of the
//! client's AE2A ciphertext, which the server never decrypts, sniffs, dedupes
//! or wraps again (§5.3). Complete assembles the parts in place and mints an
//! `E2EEBlob` whose id is the session id; `GET /e2ee/:blob_id` serves it in
//! strict ranges and never marks it (F13).
//!
//! Every route needs a device-bound session and sits behind the `e2ee` kill
//! switch. With `[features.e2ee_attachments]` off or invalid every route
//! answers the one 404, except abort (m7: a session opened while it was on
//! can always be ended) and limits, which answers the client's fallback cap.
//! A session is found by owner AND device AND kind, and every miss is the
//! same 404 (I5, I9, F14). The create payload carries no name and no type:
//! they ride inside the envelope (I4).
//!
//! Slice 3 (OD4, HOLD-LOOP): create and complete hold the uploader to the
//! tier's storage budget, counted over open sessions and unacked chunked
//! blobs, and a self-abort past the day's free ones is charged to that budget
//! for the rest of the UTC day.

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use revolt_config::{
    ae2a_ciphertext_len, config, E2eeAttachmentFeatures, E2EE_FREE_DM_SELF_ABORTS_PER_DAY,
    E2EE_ONE_SHOT_PLAINTEXT_BOUNDARY, E2EE_STREAMED_PLAINTEXT_CEILING,
};
use revolt_database::{
    iso8601_timestamp::{Duration, Timestamp},
    release_day, Database, E2EEBlob, E2EEBlobRecipient, E2eeDayScope, Session, UploadSession,
    UploadSessionKind, UploadSessionState, User,
};
use revolt_result::{create_error, Result};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::e2ee::{
    require_bound_device_id, require_e2ee_enabled, require_recipients_sendable,
    validate_recipients, BlobRecipient, BlobUploadResponse,
};
use crate::upload::{
    assemble_once, complete_budget_open, fetch_device_owned_session, store_raw_part,
    CreateUploadResponse, MAX_ACTIVE_SESSIONS_PER_USER,
};

/// The m1 floor: a chunked upload must declare more ciphertext than the
/// largest one-shot file, `ae2a(90 MB)` = 90_001_388 bytes. Anything at or
/// under it goes through the one-shot route.
pub const E2EE_CHUNKED_FLOOR: i64 = ae2a_ciphertext_len(E2EE_ONE_SHOT_PLAINTEXT_BOUNDARY) as i64;

/// What `GET /e2ee/upload/limits` answers while the block is off or invalid:
/// today's DM picker cap, the value a client also falls back to when the
/// limits fetch fails (contract OQ-3)
pub const E2EE_LIMITS_FALLBACK_BYTES: u64 = 20_000_000;

/// The most parts one multipart upload may have (S3 and R2)
pub const MAX_UPLOAD_PARTS: i64 = 10_000;

/// `E2EE_CHUNKED_FLOOR`, or what a test put in its place
fn chunked_floor() -> i64 {
    #[cfg(test)]
    if let Some((_, floor)) = tests::sizes_override() {
        return floor;
    }

    E2EE_CHUNKED_FLOOR
}

/// The part size a new session freezes: `CHUNK_SIZE`, or what a test put in
/// its place (never under S3's 5 MiB part minimum)
fn chunk_size() -> i64 {
    #[cfg(test)]
    if let Some((chunk, _)) = tests::sizes_override() {
        return chunk;
    }

    revolt_files::CHUNK_SIZE as i64
}

/// `[features.e2ee_attachments]` as this process loaded it, or what a test
/// put in its place. Read the tier only after `is_enabled()`.
pub(crate) async fn e2ee_attachments() -> E2eeAttachmentFeatures {
    #[cfg(test)]
    if let Some(block) = tests::block_override() {
        return block;
    }

    config().await.features.e2ee_attachments.clone()
}

/// A `FileTooLarge` refusal; `usize` holds every limit on the 64-bit targets.
/// `max` is a CIPHERTEXT length, in the units `total_size` declares: the
/// tier's ciphertext cap (`tier.max_ciphertext`), the fan-out share per
/// device or the part-count ceiling. Never the plaintext `max_bytes` the
/// limits route answers.
fn too_large(max: u64) -> revolt_result::Error {
    create_error!(FileTooLarge {
        max: usize::try_from(max).unwrap_or(usize::MAX)
    })
}

/// A recipient device declared at create
#[derive(Deserialize, Debug, ToSchema)]
pub struct E2eeRecipient {
    pub user_id: String,
    pub device_id: String,
}

/// Request body for `create`. No file name and no type: both are E2EE
/// metadata and travel only inside the envelope.
#[derive(Deserialize, Debug, ToSchema)]
pub struct E2eeCreateUploadPayload {
    /// Declared ciphertext length in bytes (AE2A), above the one-shot cap
    pub total_size: i64,
    /// Devices that may fetch the blob, 1 to 128, no duplicates
    pub recipients: Vec<E2eeRecipient>,
}

/// Status of a chunked DM upload, the client's resume source of truth
#[derive(Serialize, Debug, ToSchema)]
pub struct E2eeUploadSessionStatus {
    pub state: &'static str,
    /// Required size of every part except the last
    pub chunk_size: i64,
    /// Declared ciphertext length
    pub total_size: i64,
    pub total_parts: i64,
    /// Part numbers already recorded (upload the rest)
    pub parts: Vec<i32>,
    pub expires_at: String,
    /// The blob, once `Completed`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob_id: Option<String>,
}

impl E2eeUploadSessionStatus {
    /// The status of `session`; a completed session holds the blob id in
    /// its `file_id`
    fn of(session: &UploadSession) -> Self {
        let mut parts: Vec<i32> = session
            .parts
            .keys()
            .filter_map(|key| key.parse().ok())
            .collect();
        parts.sort_unstable();

        E2eeUploadSessionStatus {
            state: session.state.as_variant_str(),
            chunk_size: session.chunk_size,
            total_size: session.total_size,
            total_parts: session.total_parts(),
            parts,
            expires_at: session.expires_at.format().to_string(),
            blob_id: (session.state == UploadSessionState::Completed)
                .then(|| session.file_id.clone())
                .flatten(),
        }
    }
}

/// The caller's own send limit
#[derive(Serialize, Debug, ToSchema)]
pub struct E2eeUploadLimits {
    /// Largest plaintext of one DM file, in bytes
    pub max_bytes: u64,
}

/// What every route but abort and limits checks before any lookup: the
/// `e2ee` kill switch, then the block (off or invalid: the one 404), then
/// the device bound to this session
async fn gate(
    db: &Database,
    user: &User,
    session: &Session,
) -> Result<(E2eeAttachmentFeatures, String)> {
    require_e2ee_enabled().await?;
    let block = e2ee_attachments().await;
    if !block.is_enabled() {
        return Err(create_error!(NotFound));
    }
    let device_id = require_bound_device_id(db, user, session).await?;
    Ok((block, device_id))
}

/// The caller's own `E2ee` session: its uploader, on the device it is bound
/// to, of the DM kind. Every miss is the same 404, a protected session of
/// the same user and device included (I9).
async fn dm_session(
    db: &Database,
    id: &str,
    user: &User,
    device_id: &str,
) -> Result<UploadSession> {
    let upload = fetch_device_owned_session(db, id, &user.id, device_id).await?;
    if !matches!(upload.kind, UploadSessionKind::E2ee { .. }) {
        return Err(create_error!(NotFound));
    }
    Ok(upload)
}

/// Drop a session's multipart upload now. Best effort: the orphan sweep is
/// the backstop.
async fn abort_store_upload(upload: &UploadSession) {
    if let Err(error) =
        revolt_files::abort_multipart_in_s3(&upload.bucket_id, &upload.path, &upload.s3_upload_id)
            .await
    {
        tracing::warn!(
            "could not abort the multipart upload of e2ee session {} (the sweep will): {error:?}",
            upload.id
        );
    }
}

/// m2: the caller's tier NOW must still cover the declared length (a
/// developer taken off the list mid-upload). On refusal the upload ends at
/// once, the session aborted and its parts dropped, and the answer is
/// `FileTooLarge`, not the 404 that sends a client back to create.
async fn refuse_over_tier(
    db: &Database,
    upload: &UploadSession,
    block: &E2eeAttachmentFeatures,
    user_id: &str,
) -> Result<()> {
    let tier = block.tier_for(user_id);
    let declared = u64::try_from(upload.total_size).unwrap_or(u64::MAX);
    if declared <= tier.max_ciphertext {
        return Ok(());
    }

    end_upload(db, upload, None).await?;
    Err(too_large(tier.max_ciphertext))
}

/// OD4: the ciphertext bytes `user_id` holds in DM storage, open sessions
/// plus unacked chunked blobs. The sessions are read first and their ids
/// are left out of the blob sum: a completing session and the blob it mints
/// share one id, so the pair counts once, also when the session completes
/// between the two reads. An expired session counts until the reaper takes
/// it, as its parts stay in the store until then.
async fn od4_held(db: &Database, user_id: &str) -> Result<u64> {
    let open = db.fetch_open_e2ee_session_sizes_for_user(user_id).await?;
    let mut open_ids = Vec::with_capacity(open.len());
    let mut open_bytes = 0_u64;
    for (id, size) in open {
        let size = u64::try_from(size)
            .map_err(|_| create_error!(InternalError))?;
        open_bytes = open_bytes.saturating_add(size);
        open_ids.push(id);
    }

    let unacked = db
        .sum_unacked_chunked_e2ee_blob_bytes(user_id, &open_ids)
        .await?;
    let unacked = u64::try_from(unacked)
        .map_err(|_| create_error!(InternalError))?;
    Ok(open_bytes.saturating_add(unacked))
}

/// What create holds against the budget: `od4_held` plus the bytes of the
/// self-aborts charged to `user_id` on `day` (HOLD-LOOP)
async fn od4_used_at_create(db: &Database, user_id: &str, day: i32) -> Result<u64> {
    let held = od4_held(db, user_id).await?;
    let charged = db
        .fetch_e2ee_day_bytes(E2eeDayScope::SelfAbort, Some(user_id), day)
        .await?;
    let charged = u64::try_from(charged)
        .map_err(|_| create_error!(InternalError))?;
    Ok(held.saturating_add(charged))
}

/// HOLD-LOOP: count a self-abort against its uploader's UTC day. Past the
/// free ones the declared bytes go to the day's `SelfAbort` counter, which
/// create reads as used budget. A failed charge never fails the abort.
async fn charge_self_abort(db: &Database, upload: &UploadSession, now: Timestamp) {
    let day = release_day(&now);
    if let Err(error) = db
        .charge_e2ee_self_abort(
            &upload.uploader_id,
            day,
            upload.total_size,
            E2EE_FREE_DM_SELF_ABORTS_PER_DAY,
        )
        .await
    {
        tracing::error!(
            "E2EE_SELF_ABORT_CHARGE_FAILED session={} day={day}: {error:?}",
            upload.id
        );
    }
}

/// End an upload: flip the session `Aborted`, count it as the uploader's
/// own abort when `self_abort_at` names the moment, then drop its multipart
/// upload. `false`, with nothing done, unless this call flipped the
/// session: a repeat is not counted twice.
///
/// Runs in its own task: a client that goes away cannot stop it half way,
/// which would leave the parts stored with the session no longer counted.
async fn end_upload(
    db: &Database,
    upload: &UploadSession,
    self_abort_at: Option<Timestamp>,
) -> Result<bool> {
    let steps = end_upload_steps(db.clone(), upload.clone(), self_abort_at);
    match tokio::spawn(steps).await {
        Ok(result) => result,
        Err(error) => {
            tracing::error!("ending an e2ee upload session failed: {error}");
            Err(create_error!(InternalError))
        }
    }
}

/// The steps of `end_upload`, in the order given there
async fn end_upload_steps(
    db: Database,
    upload: UploadSession,
    self_abort_at: Option<Timestamp>,
) -> Result<bool> {
    if !db.set_upload_session_aborted(&upload.id).await? {
        return Ok(false);
    }

    #[cfg(test)]
    tests::after_flip().await;

    // Before the store call, so a slow store cannot delay the count
    if let Some(now) = self_abort_at {
        charge_self_abort(&db, &upload, now).await;
    }
    abort_store_upload(&upload).await;
    Ok(true)
}

/// Store a new session and hold it to the budget once more (D14): two
/// creates that both passed the first check cannot both stay. The second
/// read counts this session; over `budget`, or unreadable, the session ends
/// here. That is not a self-abort: nothing is charged.
///
/// Runs in its own task, so a client that goes away after the insert
/// cannot skip the second read.
async fn open_session(db: &Database, upload: &UploadSession, budget: u64, day: i32) -> Result<()> {
    let task = tokio::spawn(open_session_steps(db.clone(), upload.clone(), budget, day));
    match task.await {
        Ok(result) => result,
        Err(error) => {
            tracing::error!("opening an e2ee upload session failed: {error}");
            Err(create_error!(InternalError))
        }
    }
}

/// The steps of `open_session`
async fn open_session_steps(
    db: Database,
    upload: UploadSession,
    budget: u64,
    day: i32,
) -> Result<()> {
    #[cfg(test)]
    tests::racing_create(&db).await;

    if let Err(error) = db.insert_upload_session(&upload).await {
        // Nothing points at the multipart upload yet
        abort_store_upload(&upload).await;
        return Err(error);
    }

    match od4_used_at_create(&db, &upload.uploader_id, day).await {
        Ok(held) if held <= budget => Ok(()),
        refused => {
            if db.set_upload_session_aborted(&upload.id).await? {
                abort_store_upload(&upload).await;
            }
            Err(match refused {
                // The room without this session, as the first check answers
                Ok(held) => {
                    let declared = u64::try_from(upload.total_size).unwrap_or(u64::MAX);
                    too_large(budget.saturating_sub(held.saturating_sub(declared)))
                }
                Err(error) => error,
            })
        }
    }
}

/// Begin a chunked E2EE DM upload
///
/// Checks, in order: the `e2ee` flag, the `e2ee_attachments` block (404
/// while off), no bot, a device-bound session, the recipients (1 to 128,
/// well-formed, unique), `SendMessage` to every other recipient user, the
/// floor, the caller's tier, the fan-out cap, the open-session cap and the
/// storage budget (OD4).
///
/// A `FileTooLarge` answer's `max` is in CIPHERTEXT bytes: the tier's
/// ciphertext cap, the fan-out share per recipient device, or the room left
/// in the storage budget (0 when there is none). It is not the plaintext
/// `max_bytes` that `/e2ee/upload/limits` answers.
#[utoipa::path(
    post,
    path = "/e2ee/upload/create",
    responses(
        (status = 200, description = "Session created", body = CreateUploadResponse)
    ),
    request_body(content_type = "application/json", content = E2eeCreateUploadPayload),
    security(("session_token" = []))
)]
pub async fn create_e2ee_upload(
    State(db): State<Database>,
    user: User,
    session: Session,
    Json(payload): Json<E2eeCreateUploadPayload>,
) -> Result<Json<CreateUploadResponse>> {
    create_e2ee_upload_at(&db, &user, &session, payload, Timestamp::now_utc())
        .await
        .map(Json)
}

/// `create_e2ee_upload` at `now`. `now` names the UTC day of the self-abort
/// counter; the session's own clock is `UploadSession::new_e2ee`'s.
async fn create_e2ee_upload_at(
    db: &Database,
    user: &User,
    session: &Session,
    payload: E2eeCreateUploadPayload,
    now: Timestamp,
) -> Result<CreateUploadResponse> {
    require_e2ee_enabled().await?;
    let block = e2ee_attachments().await;
    if !block.is_enabled() {
        return Err(create_error!(NotFound));
    }
    if user.bot.is_some() {
        return Err(create_error!(IsBot));
    }
    let device_id = require_bound_device_id(db, user, session).await?;

    let recipients: Vec<BlobRecipient> = payload
        .recipients
        .into_iter()
        .map(|recipient| BlobRecipient {
            user_id: recipient.user_id,
            device_id: recipient.device_id,
        })
        .collect();
    validate_recipients(&recipients)?;
    require_recipients_sendable(
        db,
        user,
        recipients
            .iter()
            .map(|recipient| recipient.user_id.as_str()),
    )
    .await?;

    // m1: at or under the one-shot cap, the one-shot route is the only route
    if payload.total_size <= chunked_floor() {
        return Err(create_error!(FileTooSmall));
    }
    let declared = payload.total_size as u64;

    // §4.1 item 3: the caller's tier, never a client claim. `max` is the
    // tier's CIPHERTEXT cap, as `declared` is ciphertext.
    let tier = block.tier_for(&user.id);
    if declared > tier.max_ciphertext {
        return Err(too_large(tier.max_ciphertext));
    }

    // M5: every recipient device may pull the whole file
    let devices = recipients.len() as u64;
    if u128::from(declared) * u128::from(devices) > u128::from(tier.fanout_bytes) {
        return Err(too_large(tier.fanout_bytes / devices));
    }

    let chunk_size = chunk_size();
    if (payload.total_size + chunk_size - 1) / chunk_size > MAX_UPLOAD_PARTS {
        return Err(too_large((chunk_size * MAX_UPLOAD_PARTS) as u64));
    }

    // One cap for every kind (§4.2.2)
    let active = db.count_active_upload_sessions_for_user(&user.id).await?;
    if active >= MAX_ACTIVE_SESSIONS_PER_USER {
        return Err(create_error!(TooManyUploadSessions {
            max: MAX_ACTIVE_SESSIONS_PER_USER as usize
        }));
    }

    // OD4: open sessions, unacked chunked blobs and the day's charged
    // self-aborts against the tier's storage budget. `max` is the room left.
    let day = release_day(&now);
    let used = od4_used_at_create(db, &user.id, day).await?;
    if used.saturating_add(declared) > tier.budget_bytes {
        return Err(too_large(tier.budget_bytes.saturating_sub(used)));
    }

    let mut upload = UploadSession::new_e2ee(
        user.id.clone(),
        UploadSessionKind::E2ee {
            sender_device_id: device_id,
            recipients: recipients
                .into_iter()
                .map(|recipient| E2EEBlobRecipient {
                    user_id: recipient.user_id,
                    device_id: recipient.device_id,
                    fetched: false,
                    served: 0,
                })
                .collect(),
        },
        payload.total_size,
        chunk_size,
        config().await.files.s3.default_bucket.clone(),
        Duration::hours(i64::from(tier.session_ttl_hours)),
    );
    upload.s3_upload_id =
        revolt_files::create_multipart_in_s3(&upload.bucket_id, &upload.path).await?;

    open_session(db, &upload, tier.budget_bytes, day).await?;

    Ok(CreateUploadResponse {
        chunk_size,
        total_parts: upload.total_parts(),
        expires_at: upload.expires_at.format().to_string(),
        session_id: upload.id,
    })
}

/// Fetch the caller's own send limit
///
/// Tier-resolved; it never names the tier. Answers 20_000_000 while
/// `[features.e2ee_attachments]` is off or invalid.
#[utoipa::path(
    get,
    path = "/e2ee/upload/limits",
    responses(
        (status = 200, description = "The caller's limit", body = E2eeUploadLimits)
    ),
    security(("session_token" = []))
)]
pub async fn e2ee_upload_limits(
    State(db): State<Database>,
    user: User,
    session: Session,
) -> Result<Response> {
    require_e2ee_enabled().await?;
    require_bound_device_id(&db, &user, &session).await?;

    let block = e2ee_attachments().await;
    let max_bytes = if block.is_enabled() {
        block
            .tier_for(&user.id)
            .max_bytes
            .min(E2EE_STREAMED_PLAINTEXT_CEILING)
    } else {
        E2EE_LIMITS_FALLBACK_BYTES
    };

    Ok((
        // m3: per caller, so never stored on shared infrastructure
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(E2eeUploadLimits { max_bytes }),
    )
        .into_response())
}

/// Fetch a chunked DM upload's status
#[utoipa::path(
    get,
    path = "/e2ee/upload/{session_id}",
    responses(
        (status = 200, description = "Session status", body = E2eeUploadSessionStatus)
    ),
    params(("session_id" = String, Path, description = "Upload session")),
    security(("session_token" = []))
)]
pub async fn get_e2ee_upload(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path(session_id): Path<String>,
) -> Result<Json<E2eeUploadSessionStatus>> {
    let (_, device_id) = gate(&db, &user, &session).await?;
    let upload = dm_session(&db, &session_id, &user, &device_id).await?;
    Ok(Json(E2eeUploadSessionStatus::of(&upload)))
}

/// Upload one part of a chunked DM upload (raw ciphertext bytes)
///
/// Idempotent for IDENTICAL bytes; different bytes for a recorded part are
/// refused 409 (I7).
#[utoipa::path(
    put,
    path = "/e2ee/upload/{session_id}/part/{part_number}",
    responses((status = 200, description = "Part stored")),
    params(
        ("session_id" = String, Path, description = "Upload session"),
        ("part_number" = i32, Path, description = "1-based part number")
    ),
    request_body(content_type = "application/octet-stream", content = Vec<u8>),
    security(("session_token" = []))
)]
pub async fn upload_e2ee_part(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path((session_id, part_number)): Path<(String, i32)>,
    body: Bytes,
) -> Result<()> {
    let (block, device_id) = gate(&db, &user, &session).await?;
    let upload = dm_session(&db, &session_id, &user, &device_id).await?;

    match upload.state {
        UploadSessionState::Pending => {}
        UploadSessionState::Aborted => return Err(create_error!(NotFound)),
        _ => return Err(create_error!(UploadSessionConflict)),
    }

    // M4: no part may start inside the complete budget
    if !complete_budget_open(&upload, Timestamp::now_utc(), block.complete_budget_secs) {
        return Err(create_error!(NotFound));
    }

    refuse_over_tier(&db, &upload, &block, &user.id).await?;
    store_raw_part(&db, &upload, part_number, &body).await
}

/// The blob id of a `Completed` session
fn completed_blob(upload: &UploadSession) -> Result<BlobUploadResponse> {
    upload
        .file_id
        .clone()
        .map(|id| BlobUploadResponse { id })
        .ok_or_else(|| create_error!(InternalError))
}

/// Whether a `Completing` session may still be re-entered at `now`: until
/// half the grace past its expiry, never after. The reaper takes it at
/// `expires_at + grace`; a re-entry that late could still be minting the
/// blob row when the reaper deletes the object under it.
fn completing_reentry_open(upload: &UploadSession, now: Timestamp, grace_secs: u32) -> bool {
    match upload
        .expires_at
        .checked_add(Duration::seconds(i64::from(grace_secs / 2)))
    {
        Some(deadline) => now <= deadline,
        None => false,
    }
}

/// Drive a `Completing` DM session to `Completed` from any starting point: a
/// fresh CAS, or a retry after a crash or a lost response. Every step is
/// safe to repeat: the store assembles once, and the blob id is the session
/// id, so a chunked row at the session's path is the one an earlier attempt
/// minted. Past half the grace after expiry the session is the reaper's,
/// and the answer is the 404 that sends the client back to create.
async fn resolve_completing(
    db: &Database,
    upload: &UploadSession,
    block: &E2eeAttachmentFeatures,
    now: Timestamp,
) -> Result<BlobUploadResponse> {
    let UploadSessionKind::E2ee {
        sender_device_id,
        recipients,
    } = &upload.kind
    else {
        return Err(create_error!(InternalError));
    };

    // Keep clear of the reaper (a fresh CAS is always inside this: M4)
    if !completing_reentry_open(upload, now, block.effective_complete_grace_secs()) {
        return Err(create_error!(NotFound));
    }

    assemble_once(upload).await?;

    // M4: retention from the sender's tier at this moment
    let tier = block.tier_for(&upload.uploader_id);
    let expires_at = now
        .checked_add(Duration::hours(i64::from(tier.retention_hours)))
        .ok_or_else(|| create_error!(InternalError))?;

    let blob = E2EEBlob {
        id: upload.id.clone(),
        uploader_user_id: upload.uploader_id.clone(),
        uploader_device_id: sender_device_id.clone(),
        size: upload.total_size,
        bucket_id: upload.bucket_id.clone(),
        // Raw at rest: no server key and no nonce (F17)
        iv: String::new(),
        key_id: None,
        path: Some(upload.path.clone()),
        chunked: true,
        expires_at: Some(expires_at),
        recipients: recipients
            .iter()
            .map(|recipient| E2EEBlobRecipient {
                fetched: false,
                ..recipient.clone()
            })
            .collect(),
    };

    if let Err(error) = db.insert_e2ee_blob(&blob).await {
        match db.fetch_e2ee_blob(&upload.id).await {
            Ok(existing) if existing.chunked && existing.object_path() == upload.path => {}
            _ => return Err(error),
        }
    }

    db.set_upload_session_completed(&upload.id, &upload.id)
        .await?;
    Ok(BlobUploadResponse {
        id: upload.id.clone(),
    })
}

/// Assemble a chunked DM upload and mint its blob
///
/// Idempotent: a retry after a lost response returns the same blob id, and
/// a `Completing` session is re-entered.
#[utoipa::path(
    post,
    path = "/e2ee/upload/{session_id}/complete",
    responses(
        (status = 200, description = "Upload complete", body = BlobUploadResponse)
    ),
    params(("session_id" = String, Path, description = "Upload session")),
    security(("session_token" = []))
)]
pub async fn complete_e2ee_upload(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path(session_id): Path<String>,
) -> Result<Json<BlobUploadResponse>> {
    complete_e2ee_upload_at(&db, &user, &session, &session_id, Timestamp::now_utc())
        .await
        .map(Json)
}

/// `complete_e2ee_upload` with one clock read, `now`, for M4, the re-entry
/// line and the retention stamp
async fn complete_e2ee_upload_at(
    db: &Database,
    user: &User,
    session: &Session,
    session_id: &str,
    now: Timestamp,
) -> Result<BlobUploadResponse> {
    let (block, device_id) = gate(db, user, session).await?;
    let upload = dm_session(db, session_id, user, &device_id).await?;

    match upload.state {
        UploadSessionState::Completed => return completed_blob(&upload),
        UploadSessionState::Aborted => return Err(create_error!(NotFound)),
        UploadSessionState::Completing => {
            return resolve_completing(db, &upload, &block, now).await;
        }
        UploadSessionState::Pending => {}
    }

    // M4: a fresh complete must finish before the session expires
    if !complete_budget_open(&upload, now, block.complete_budget_secs) {
        return Err(create_error!(NotFound));
    }

    if !upload.is_part_set_complete() {
        return Err(create_error!(UploadIncomplete));
    }

    // §4.1 item 3: the tier the caller has now
    refuse_over_tier(db, &upload, &block, &user.id).await?;

    // A block that landed mid-upload is not bypassed by an older session
    let UploadSessionKind::E2ee { recipients, .. } = &upload.kind else {
        return Err(create_error!(NotFound));
    };
    require_recipients_sendable(
        db,
        user,
        recipients
            .iter()
            .map(|recipient| recipient.user_id.as_str()),
    )
    .await?;

    // OD4 again, at the budget the caller has now, this session counted.
    // Self-abort bytes are a create-time charge and are not read here. Over
    // budget the upload ends as a tier refusal does; not a self-abort.
    let tier = block.tier_for(&user.id);
    let held = od4_held(db, &user.id).await?;
    if held > tier.budget_bytes {
        end_upload(db, &upload, None).await?;
        return Err(too_large(tier.budget_bytes));
    }

    // The composite slot holds the session id: ciphertext is never deduped
    let Some(upload) = db
        .begin_upload_session_complete(&upload.id, &upload.id)
        .await?
    else {
        // In-flight PUTs, or a racing complete won: join it or say so
        let upload = dm_session(db, session_id, user, &device_id).await?;
        return match upload.state {
            UploadSessionState::Completed => completed_blob(&upload),
            UploadSessionState::Completing => resolve_completing(db, &upload, &block, now).await,
            _ => Err(create_error!(UploadSessionConflict)),
        };
    };

    resolve_completing(db, &upload, &block, now).await
}

/// Cancel a chunked DM upload
///
/// Unlike the plaintext abort, the parts are dropped at once: parking up to
/// a tier's worth of ciphertext until the session expires buys nothing.
/// Answers with `[features.e2ee_attachments]` off (m7). The first three
/// self-aborts of a UTC day are free; each later one is charged, at the
/// session's declared size, to the storage budget create checks until that
/// day ends.
#[utoipa::path(
    delete,
    path = "/e2ee/upload/{session_id}",
    responses((status = 204, description = "Upload aborted")),
    params(("session_id" = String, Path, description = "Upload session")),
    security(("session_token" = []))
)]
pub async fn abort_e2ee_upload(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path(session_id): Path<String>,
) -> Result<StatusCode> {
    abort_e2ee_upload_at(&db, &user, &session, &session_id, Timestamp::now_utc()).await
}

/// `abort_e2ee_upload` at `now`, which names the UTC day a self-abort is
/// counted in
async fn abort_e2ee_upload_at(
    db: &Database,
    user: &User,
    session: &Session,
    session_id: &str,
    now: Timestamp,
) -> Result<StatusCode> {
    require_e2ee_enabled().await?;
    let device_id = require_bound_device_id(db, user, session).await?;
    let upload = dm_session(db, session_id, user, &device_id).await?;

    // Only the call that flipped the session counts: a repeat is not charged
    if end_upload(db, &upload, Some(now)).await? {
        return Ok(StatusCode::NO_CONTENT);
    }

    match upload.state {
        // Aborting an aborted session is idempotent success
        UploadSessionState::Aborted => Ok(StatusCode::NO_CONTENT),
        // Completing cannot be cancelled; Completed is too late
        _ => Err(create_error!(UploadSessionConflict)),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::{Cell, RefCell};
    use std::net::SocketAddr;

    use axum::middleware::from_fn_with_state;
    use revolt_database::UploadPartRecord;
    use revolt_ratelimits::axum as ratelimiter;
    use revolt_result::ErrorType;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::api::Tag;
    use crate::e2ee::tests::{
        assert_not_found, delete, device, ensure_bucket, fetch, fetch_response, fetched_by,
        object_exists, pseudo_random, session, sign_in, user, with_db, ALICE, BOB, MALLORY,
        TEST_BUCKET,
    };
    use crate::{ratelimits::AutumnRatelimits, AppState};

    thread_local! {
        /// What `e2ee_attachments()` returns on this thread instead of the
        /// config. A tokio test serves and calls on one thread, so it never
        /// reaches another test.
        static BLOCK: RefCell<Option<E2eeAttachmentFeatures>> = RefCell::new(None);
        /// `(chunk size, floor)` in place of the real ones on this thread
        static SIZES: Cell<Option<(i64, i64)>> = Cell::new(None);
        /// A session row the next create on this thread finds inserted
        /// between its budget check and its own insert: the racing create
        /// that passed the same check
        static RACER: RefCell<Option<UploadSession>> = RefCell::new(None);
        /// Where the next `end_upload` on this thread stops right after its
        /// flip: it sends on the first half, then waits for the second
        static AFTER_FLIP: RefCell<Option<FlipGate>> = RefCell::new(None);
    }

    type FlipGate = (
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    );

    /// Called by `end_upload_steps` right after the flip (`#[cfg(test)]`
    /// only). Fires once per staged gate.
    pub(super) async fn after_flip() {
        let gate = AFTER_FLIP.with(|slot| slot.borrow_mut().take());
        if let Some((reached, resume)) = gate {
            let _ = reached.send(());
            let _ = resume.await;
        }
    }

    /// Called by create between its budget check and its insert
    /// (`#[cfg(test)]` only). Fires once per staged row.
    pub(super) async fn racing_create(db: &Database) {
        let racer = RACER.with(|slot| slot.borrow_mut().take());
        if let Some(racer) = racer {
            db.insert_upload_session(&racer).await.unwrap();
        }
    }

    /// Called by `e2ee_attachments` (`#[cfg(test)]` only)
    pub(super) fn block_override() -> Option<E2eeAttachmentFeatures> {
        BLOCK.with(|block| block.borrow().clone())
    }

    /// Called by `chunk_size` and `chunked_floor` (`#[cfg(test)]` only)
    pub(super) fn sizes_override() -> Option<(i64, i64)> {
        SIZES.with(Cell::get)
    }

    /// Puts the config's block back when dropped
    pub(crate) struct BlockOverride(());

    impl Drop for BlockOverride {
        fn drop(&mut self) {
            BLOCK.with(|block| *block.borrow_mut() = None);
        }
    }

    /// Run this thread's routes under `block` until the guard is dropped
    pub(crate) fn override_block(block: E2eeAttachmentFeatures) -> BlockOverride {
        BLOCK.with(|slot| *slot.borrow_mut() = Some(block));
        BlockOverride(())
    }

    /// Puts the real part size and floor back when dropped
    pub(crate) struct SizesOverride(());

    impl Drop for SizesOverride {
        fn drop(&mut self) {
            SIZES.with(|sizes| sizes.set(None));
        }
    }

    /// Small parts and a low floor on this thread, so a handler test moves
    /// megabytes instead of three 32 MiB parts (contract §6, test cost)
    pub(crate) fn override_sizes(chunk: i64, floor: i64) -> SizesOverride {
        assert!(chunk >= 5 * 1024 * 1024, "S3 refuses parts under 5 MiB");
        SIZES.with(|sizes| sizes.set(Some((chunk, floor))));
        SizesOverride(())
    }

    /// On the developer tier in `switched_on()`
    pub(crate) const DEVELOPER: &str = "01DDDDDDDDDDDDDDDDDDDDDDDD";

    /// The block switched on with its defaults, `DEVELOPER` on the developer
    /// tier
    pub(crate) fn switched_on() -> E2eeAttachmentFeatures {
        let mut block = E2eeAttachmentFeatures::default();
        block.enabled = true;
        block.developer_user_ids = vec![DEVELOPER.to_string()];
        assert!(block.is_enabled(), "{}", block.startup_report());
        block
    }

    /// Switched on, but one m1 rule fails: the block reads off
    fn invalid() -> E2eeAttachmentFeatures {
        let mut block = switched_on();
        block.default_budget_bytes = 1;
        assert!(!block.is_enabled() && block.has_faults());
        block
    }

    type Caller = (User, Session);

    #[track_caller]
    fn error_of<T: std::fmt::Debug>(result: Result<T>) -> ErrorType {
        match result {
            Ok(value) => panic!("expected an error, got {value:?}"),
            Err(error) => error.error_type,
        }
    }

    fn recipients(to: &[(&str, String)]) -> Vec<E2eeRecipient> {
        to.iter()
            .map(|(user_id, device_id)| E2eeRecipient {
                user_id: user_id.to_string(),
                device_id: device_id.clone(),
            })
            .collect()
    }

    async fn create(
        db: &Database,
        (user, session): &Caller,
        total_size: i64,
        to: &[(&str, String)],
    ) -> Result<CreateUploadResponse> {
        create_e2ee_upload(
            State(db.clone()),
            user.clone(),
            session.clone(),
            Json(E2eeCreateUploadPayload {
                total_size,
                recipients: recipients(to),
            }),
        )
        .await
        .map(|json| json.0)
    }

    async fn status(
        db: &Database,
        (user, session): &Caller,
        id: &str,
    ) -> Result<E2eeUploadSessionStatus> {
        get_e2ee_upload(
            State(db.clone()),
            user.clone(),
            session.clone(),
            Path(id.to_string()),
        )
        .await
        .map(|json| json.0)
    }

    async fn put(
        db: &Database,
        (user, session): &Caller,
        id: &str,
        part_number: i32,
        bytes: &[u8],
    ) -> Result<()> {
        upload_e2ee_part(
            State(db.clone()),
            user.clone(),
            session.clone(),
            Path((id.to_string(), part_number)),
            Bytes::copy_from_slice(bytes),
        )
        .await
    }

    async fn complete(db: &Database, (user, session): &Caller, id: &str) -> Result<String> {
        complete_e2ee_upload(
            State(db.clone()),
            user.clone(),
            session.clone(),
            Path(id.to_string()),
        )
        .await
        .map(|json| json.0.id)
    }

    async fn abort(db: &Database, (user, session): &Caller, id: &str) -> Result<StatusCode> {
        abort_e2ee_upload(
            State(db.clone()),
            user.clone(),
            session.clone(),
            Path(id.to_string()),
        )
        .await
    }

    /// `(max_bytes, Cache-Control)`; the body holds nothing else
    async fn limits(db: &Database, (user, session): &Caller) -> Result<(u64, Option<String>)> {
        let response = e2ee_upload_limits(State(db.clone()), user.clone(), session.clone()).await?;
        let cache = response
            .headers()
            .get(header::CACHE_CONTROL)
            .map(|value| value.to_str().unwrap().to_string());
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 1, "{json}");
        Ok((json["max_bytes"].as_u64().unwrap(), cache))
    }

    /// A DM kind bound to `device_id`, with one recipient device of `owner`
    fn dm_kind(owner: &str, device_id: &str) -> UploadSessionKind {
        UploadSessionKind::E2ee {
            sender_device_id: device_id.to_string(),
            recipients: vec![E2EEBlobRecipient {
                user_id: owner.to_string(),
                device_id: device(2),
                fetched: false,
                served: 0,
            }],
        }
    }

    fn protected_kind(device_id: &str) -> UploadSessionKind {
        UploadSessionKind::ProtectedChannel {
            channel_id: "01J9Z3K4M5N6P7Q8R9S0T1V2W3".to_string(),
            server_id: "01J9Z3K4M5N6P7Q8R9S0T1V2SV".to_string(),
            blob_id: ulid::Ulid::new().to_string(),
            sender_device_id: device_id.to_string(),
        }
    }

    /// A `Pending` session row of `kind`, with nothing in the store
    fn row(owner: &str, kind: UploadSessionKind, total_size: i64) -> UploadSession {
        let mut row = UploadSession::new_e2ee(
            owner.to_string(),
            kind,
            total_size,
            revolt_files::CHUNK_SIZE as i64,
            TEST_BUCKET.to_string(),
            Duration::hours(48),
        );
        row.s3_upload_id = format!("no-such-upload-{}", row.id);
        row
    }

    fn attachment_row(owner: &str) -> UploadSession {
        UploadSession::new(
            owner.to_string(),
            "attachments".to_string(),
            "f.bin".to_string(),
            "application/octet-stream".to_string(),
            revolt_files::CHUNK_SIZE as i64 + 1,
            revolt_files::CHUNK_SIZE as i64,
            TEST_BUCKET.to_string(),
            "no-such-upload".to_string(),
            "bm9uY2U3Nzc=".to_string(),
        )
    }

    /// Every part recorded (fake etags and hashes), as `complete` sees it
    fn record_all_parts(row: &mut UploadSession) {
        for part_number in 1..=row.total_parts() as i32 {
            row.parts.insert(
                UploadSession::part_key(part_number),
                UploadPartRecord {
                    size: row.expected_part_size(part_number).unwrap(),
                    etag: format!("etag-{part_number}"),
                    sha256: format!("{part_number:064x}"),
                },
            );
        }
        assert!(row.is_part_set_complete());
    }

    /// Upload ids the store lists at exactly `upload`'s path. The dev MinIO
    /// lists by exact key only (lane C), which is all this needs.
    async fn multipart_ids(upload: &UploadSession) -> Vec<String> {
        revolt_files::list_multipart_uploads_in_s3(&upload.bucket_id, &upload.path)
            .await
            .unwrap()
            .into_iter()
            .filter(|listed| listed.key == upload.path)
            .map(|listed| listed.upload_id)
            .collect()
    }

    // -----------------------------------------------------------------
    // I9 and ownership
    // -----------------------------------------------------------------

    /// Every plaintext route answers a session of another kind with the 404
    /// of someone else's session and leaves it as it was
    async fn attachments_surface_refuses(db: &Database, foreign: UploadSession) {
        let owner = user(&foreign.uploader_id);
        db.insert_upload_session(&foreign).await.unwrap();
        let id = foreign.id.clone();

        assert_not_found(
            crate::upload::get_upload_session(
                State(db.clone()),
                owner.clone(),
                Path((Tag::attachments, id.clone())),
            )
            .await,
        );
        assert_not_found(
            crate::upload::upload_part(
                State(db.clone()),
                owner.clone(),
                Path((Tag::attachments, id.clone(), 1)),
                Bytes::from_static(b"part"),
            )
            .await,
        );
        assert_not_found(
            crate::upload::complete_upload(
                State(db.clone()),
                owner.clone(),
                Path((Tag::attachments, id.clone())),
            )
            .await,
        );
        assert_not_found(
            crate::upload::abort_upload(
                State(db.clone()),
                owner.clone(),
                Path((Tag::attachments, id.clone())),
            )
            .await,
        );

        let stored = db.fetch_upload_session(&id).await.unwrap();
        assert_eq!(stored.state, UploadSessionState::Pending);
        assert!(stored.parts.is_empty() && stored.in_flight.is_empty());
        assert_eq!(stored.file_id, None);

        // Control: the same owner's plaintext session is served there
        let plain = attachment_row(&foreign.uploader_id);
        db.insert_upload_session(&plain).await.unwrap();
        let served = crate::upload::get_upload_session(
            State(db.clone()),
            owner,
            Path((Tag::attachments, plain.id.clone())),
        )
        .await
        .unwrap();
        assert_eq!(served.0.state, "Pending");
    }

    /// Every DM route that looks a session up answers the one 404
    async fn dm_surface_refuses(db: &Database, caller: &Caller, id: &str) {
        assert_not_found(status(db, caller, id).await);
        assert_not_found(put(db, caller, id, 1, b"part").await);
        assert_not_found(complete(db, caller, id).await);
        assert_not_found(abort(db, caller, id).await);
    }

    #[tokio::test]
    async fn i9_e2ee_session_via_attachments_surface_404() {
        with_db(true, |db| async move {
            let dm = row(ALICE, dm_kind(ALICE, &device(1)), 100_000_000);
            attachments_surface_refuses(&db, dm).await;
        })
        .await;
    }

    #[tokio::test]
    async fn i9_protected_session_via_attachments_surface_404() {
        with_db(true, |db| async move {
            let protected = row(ALICE, protected_kind(&device(1)), 100_000_000);
            attachments_surface_refuses(&db, protected).await;
        })
        .await;
    }

    #[tokio::test]
    async fn i9_attachment_session_via_e2ee_surface_404() {
        with_db(true, |db| async move {
            let _block = override_block(switched_on());
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let plain = attachment_row(ALICE);
            db.insert_upload_session(&plain).await.unwrap();

            dm_surface_refuses(&db, &alice, &plain.id).await;
            let stored = db.fetch_upload_session(&plain.id).await.unwrap();
            assert_eq!(stored.state, UploadSessionState::Pending);
            assert!(stored.parts.is_empty());

            // Control: the caller's own DM session is served
            let own = row(ALICE, dm_kind(ALICE, &device(1)), 100_000_000);
            db.insert_upload_session(&own).await.unwrap();
            assert_eq!(status(&db, &alice, &own.id).await.unwrap().state, "Pending");
        })
        .await;
    }

    /// A protected session of the same user AND device: ownership alone
    /// would accept it, the kind assert does not
    #[tokio::test]
    async fn i9_protected_session_via_e2ee_surface_404() {
        with_db(true, |db| async move {
            let _block = override_block(switched_on());
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let mut protected = row(ALICE, protected_kind(&device(1)), 100_000_000);
            record_all_parts(&mut protected);
            assert!(protected.is_owned_by_device(ALICE, &device(1)));
            db.insert_upload_session(&protected).await.unwrap();

            dm_surface_refuses(&db, &alice, &protected.id).await;
            let stored = db.fetch_upload_session(&protected.id).await.unwrap();
            assert_eq!(stored.state, UploadSessionState::Pending);
            assert_eq!(stored.file_id, None);

            let own = row(ALICE, dm_kind(ALICE, &device(1)), 100_000_000);
            db.insert_upload_session(&own).await.unwrap();
            assert_eq!(status(&db, &alice, &own.id).await.unwrap().state, "Pending");
        })
        .await;
    }

    /// Only the creating device holds the ciphertext: the owner's other
    /// device gets the 404 of a stranger's session, and so does another
    /// user's device with the same id (F14)
    #[tokio::test]
    async fn sibling_device_gets_404() {
        with_db(true, |db| async move {
            let _block = override_block(switched_on());
            let owner = sign_in(&db, ALICE, &device(1)).await;
            let sibling = sign_in(&db, ALICE, &device(2)).await;
            let mallory = sign_in(&db, MALLORY, &device(1)).await;

            let mut own = row(ALICE, dm_kind(ALICE, &device(1)), 100_000_000);
            record_all_parts(&mut own);
            db.insert_upload_session(&own).await.unwrap();

            for caller in [&sibling, &mallory] {
                dm_surface_refuses(&db, caller, &own.id).await;
            }
            dm_surface_refuses(&db, &owner, &ulid::Ulid::new().to_string()).await;

            let stored = db.fetch_upload_session(&own.id).await.unwrap();
            assert_eq!(stored.state, UploadSessionState::Pending);
            assert_eq!(
                status(&db, &owner, &own.id).await.unwrap().parts,
                vec![1, 2, 3]
            );
        })
        .await;
    }

    // -----------------------------------------------------------------
    // m1, tiers, fan-out
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn m1_floor_refuses_one_shot_sized_declared_length() {
        assert_eq!(E2EE_CHUNKED_FLOOR, 90_001_388);
        with_db(true, |db| async move {
            ensure_bucket().await;
            let _block = override_block(switched_on());
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let to = [(ALICE, device(2))];

            for total_size in [E2EE_CHUNKED_FLOOR, 20_971_852, 1, 0, -1, i64::MIN] {
                assert!(
                    matches!(
                        error_of(create(&db, &alice, total_size, &to).await),
                        ErrorType::FileTooSmall
                    ),
                    "{total_size}"
                );
            }
            assert_eq!(
                db.count_active_upload_sessions_for_user(ALICE)
                    .await
                    .unwrap(),
                0
            );

            // One byte over: a session of three 32 MiB parts at its own path
            let created = create(&db, &alice, E2EE_CHUNKED_FLOOR + 1, &to)
                .await
                .unwrap();
            assert_eq!((created.chunk_size, created.total_parts), (33_554_432, 3));
            let stored = db.fetch_upload_session(&created.session_id).await.unwrap();
            assert_eq!(stored.path, format!("e2ee_chunked/{}", created.session_id));
            assert_eq!(stored.tag, "e2ee");
            assert!(
                matches!(
                    &stored.kind,
                    UploadSessionKind::E2ee { sender_device_id, recipients }
                        if *sender_device_id == device(1)
                            && recipients.len() == 1
                            && !recipients[0].fetched
                ),
                "{:?}",
                stored.kind
            );
            assert_eq!(
                multipart_ids(&stored).await,
                vec![stored.s3_upload_id.clone()]
            );

            assert_eq!(
                abort(&db, &alice, &created.session_id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert!(multipart_ids(&stored).await.is_empty());
        })
        .await;
    }

    #[tokio::test]
    async fn tier_default_refused_above_5gb() {
        with_db(true, |db| async move {
            ensure_bucket().await;
            let _block = override_block(switched_on());
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let to = [(ALICE, device(2))];

            assert!(matches!(
                error_of(create(&db, &alice, 5_000_076_317, &to).await),
                ErrorType::FileTooLarge { max: 5_000_076_316 }
            ));

            let created = create(&db, &alice, 5_000_076_316, &to).await.unwrap();
            assert_eq!(created.total_parts, 150);
            let stored = db.fetch_upload_session(&created.session_id).await.unwrap();
            assert_eq!(
                stored.expires_at.duration_since(stored.created_at),
                Duration::hours(48)
            );

            abort(&db, &alice, &created.session_id).await.unwrap();
            assert!(multipart_ids(&stored).await.is_empty());
        })
        .await;
    }

    #[tokio::test]
    async fn tier_developer_accepted_to_100gb() {
        with_db(true, |db| async move {
            ensure_bucket().await;
            let _block = override_block(switched_on());
            let developer = sign_in(&db, DEVELOPER, &device(1)).await;
            let alice = sign_in(&db, ALICE, &device(1)).await;

            assert!(matches!(
                error_of(create(&db, &developer, 100_001_525_901, &[(DEVELOPER, device(2))]).await),
                ErrorType::FileTooLarge {
                    max: 100_001_525_900
                }
            ));

            // The same length from the default tier is refused
            assert!(matches!(
                error_of(create(&db, &alice, 100_001_525_900, &[(ALICE, device(2))]).await),
                ErrorType::FileTooLarge { max: 5_000_076_316 }
            ));

            let created = create(&db, &developer, 100_001_525_900, &[(DEVELOPER, device(2))])
                .await
                .unwrap();
            assert_eq!(created.total_parts, 2_981);
            let stored = db.fetch_upload_session(&created.session_id).await.unwrap();
            assert_eq!(
                stored.expires_at.duration_since(stored.created_at),
                Duration::hours(144)
            );

            abort(&db, &developer, &created.session_id).await.unwrap();
            assert!(multipart_ids(&stored).await.is_empty());
        })
        .await;
    }

    /// m2: a developer taken off the list mid-upload is stopped at the next
    /// part and at complete; the session ends, it is not left to retry
    #[tokio::test]
    async fn tier_removed_mid_upload_refused_at_part_and_complete() {
        with_db(true, |db| async move {
            let listed = override_block(switched_on());
            let developer = sign_in(&db, DEVELOPER, &device(1)).await;

            let at_part = row(DEVELOPER, dm_kind(DEVELOPER, &device(1)), 6_000_000_000);
            db.insert_upload_session(&at_part).await.unwrap();
            let mut at_complete = row(DEVELOPER, dm_kind(DEVELOPER, &device(1)), 6_000_000_000);
            record_all_parts(&mut at_complete);
            db.insert_upload_session(&at_complete).await.unwrap();

            // Control: on the list, the part gets past the tier to its size
            assert!(matches!(
                error_of(put(&db, &developer, &at_part.id, 1, b"short").await),
                ErrorType::InvalidOperation
            ));

            drop(listed);
            let mut removed = switched_on();
            removed.developer_user_ids.clear();
            let _removed = override_block(removed);

            assert!(matches!(
                error_of(put(&db, &developer, &at_part.id, 1, b"short").await),
                ErrorType::FileTooLarge { max: 5_000_076_316 }
            ));
            assert!(matches!(
                error_of(complete(&db, &developer, &at_complete.id).await),
                ErrorType::FileTooLarge { max: 5_000_076_316 }
            ));

            for id in [&at_part.id, &at_complete.id] {
                let stored = db.fetch_upload_session(id).await.unwrap();
                assert_eq!(stored.state, UploadSessionState::Aborted);
                assert_eq!(stored.file_id, None);
            }
            assert_not_found(db.fetch_e2ee_blob(&at_complete.id).await);

            // Ended: the next PUT is the 404 of an aborted session
            assert_not_found(put(&db, &developer, &at_part.id, 1, b"short").await);
        })
        .await;
    }

    /// M5: recipient devices times the declared length stays under the
    /// tier's fan-out cap
    #[tokio::test]
    async fn fanout_cap_refused_at_create() {
        with_db(true, |db| async move {
            ensure_bucket().await;
            let _block = override_block(switched_on());
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let devices = |count: u32| -> Vec<(&'static str, String)> {
                (100..100 + count).map(|n| (ALICE, device(n))).collect()
            };

            // 40 x 5_000_076_316 is over 200 GB; the answer is the per-device share
            assert!(matches!(
                error_of(create(&db, &alice, 5_000_076_316, &devices(40)).await),
                ErrorType::FileTooLarge { max: 5_000_000_000 }
            ));
            assert_eq!(
                db.count_active_upload_sessions_for_user(ALICE)
                    .await
                    .unwrap(),
                0
            );

            // 39 devices fit
            let created = create(&db, &alice, 5_000_076_316, &devices(39))
                .await
                .unwrap();
            let stored = db.fetch_upload_session(&created.session_id).await.unwrap();
            abort(&db, &alice, &created.session_id).await.unwrap();
            assert!(multipart_ids(&stored).await.is_empty());
        })
        .await;
    }

    // -----------------------------------------------------------------
    // M4
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn m4_part_and_complete_refused_inside_budget() {
        // The boundary: open at exactly `budget` before expiry, closed after
        let mut probe = row(ALICE, dm_kind(ALICE, &device(1)), 100_000_000);
        let expires = Timestamp::now_utc() + Duration::hours(1);
        probe.expires_at = expires;
        assert!(complete_budget_open(
            &probe,
            expires - Duration::seconds(900),
            900
        ));
        assert!(!complete_budget_open(
            &probe,
            expires - Duration::seconds(899),
            900
        ));

        with_db(true, |db| async move {
            let block = switched_on();
            let budget = Duration::seconds(i64::from(block.complete_budget_secs));
            let _block = override_block(block);
            let alice = sign_in(&db, ALICE, &device(1)).await;

            let mut closing = row(ALICE, dm_kind(ALICE, &device(1)), 100_000_000);
            record_all_parts(&mut closing);
            closing.expires_at = Timestamp::now_utc() + budget - Duration::seconds(60);
            db.insert_upload_session(&closing).await.unwrap();

            assert_not_found(put(&db, &alice, &closing.id, 1, b"short").await);
            assert_not_found(complete(&db, &alice, &closing.id).await);
            let stored = db.fetch_upload_session(&closing.id).await.unwrap();
            assert_eq!(
                stored.state,
                UploadSessionState::Pending,
                "refused, not aborted"
            );

            // Control: a minute outside the budget, both get past M4
            let mut open = row(ALICE, dm_kind(ALICE, &device(1)), 100_000_000);
            open.expires_at = Timestamp::now_utc() + budget + Duration::seconds(60);
            db.insert_upload_session(&open).await.unwrap();
            assert!(matches!(
                error_of(put(&db, &alice, &open.id, 1, b"short").await),
                ErrorType::InvalidOperation
            ));
            assert!(matches!(
                error_of(complete(&db, &alice, &open.id).await),
                ErrorType::UploadIncomplete
            ));
        })
        .await;
    }

    /// A `Completing` session is re-entered whatever the clock says: its
    /// assembly may already be done, and the blob row is idempotent
    #[tokio::test]
    async fn m4_completing_reentry_allowed_after_budget() {
        with_db(true, |db| async move {
            let _block = override_block(switched_on());
            let alice = sign_in(&db, ALICE, &device(1)).await;

            for minted_before in [false, true] {
                let bytes = pseudo_random(64, 3);
                let mut upload = row(ALICE, dm_kind(ALICE, &device(1)), bytes.len() as i64);
                record_all_parts(&mut upload);
                upload.state = UploadSessionState::Completing;
                upload.composite_hash = Some(upload.id.clone());
                upload.expires_at = Timestamp::now_utc() + Duration::seconds(60);

                // The crashed attempt assembled the object, and maybe minted
                crate::e2ee::tests::put_raw_object(&upload.path, &bytes).await;
                db.insert_upload_session(&upload).await.unwrap();
                if minted_before {
                    let mut early = E2EEBlob {
                        id: upload.id.clone(),
                        uploader_user_id: ALICE.to_string(),
                        uploader_device_id: device(1),
                        size: bytes.len() as i64,
                        bucket_id: TEST_BUCKET.to_string(),
                        iv: String::new(),
                        key_id: None,
                        path: Some(upload.path.clone()),
                        chunked: true,
                        expires_at: None,
                        recipients: vec![],
                    };
                    early.expires_at = Some(Timestamp::now_utc() + Duration::hours(48));
                    db.insert_e2ee_blob(&early).await.unwrap();
                }

                let id = complete(&db, &alice, &upload.id).await.unwrap();
                assert_eq!(id, upload.id, "the blob id is the session id");

                let blob = db.fetch_e2ee_blob(&id).await.unwrap();
                assert!(blob.chunked);
                assert_eq!(blob.object_path(), upload.path);
                assert_eq!(blob.size, bytes.len() as i64);
                assert_eq!(blob.iv, "");
                assert_eq!(blob.key_id, None);
                if !minted_before {
                    assert_eq!(blob.uploader_device_id, device(1));
                    assert_eq!(blob.recipients.len(), 1);
                    assert_eq!(
                        (
                            blob.recipients[0].user_id.as_str(),
                            blob.recipients[0].device_id.clone(),
                            blob.recipients[0].fetched
                        ),
                        (ALICE, device(2), false)
                    );
                    let retention = blob
                        .expires_at
                        .unwrap()
                        .duration_since(Timestamp::now_utc());
                    assert!(
                        retention > Duration::hours(47) && retention <= Duration::hours(48),
                        "{retention:?}"
                    );
                }

                let stored = db.fetch_upload_session(&upload.id).await.unwrap();
                assert_eq!(stored.state, UploadSessionState::Completed);
                assert_eq!(stored.file_id.as_deref(), Some(id.as_str()));

                // A lost response: the retry answers the same id
                assert_eq!(complete(&db, &alice, &upload.id).await.unwrap(), id);

                let _ = revolt_files::delete_from_s3(TEST_BUCKET, &upload.path).await;
                db.delete_e2ee_blob(&id).await.unwrap();
            }
        })
        .await;
    }

    /// A `Completing` re-entry past half the grace after expiry is the 404:
    /// the reaper takes the session at `expires_at + grace`, and a retry
    /// must never race it. Nothing is minted and the session is left to the
    /// reaper. A minute inside the line, the same re-entry completes.
    #[tokio::test]
    async fn dm_completing_reentry_refused_near_grace() {
        // The boundary: open at exactly half the grace past expiry
        let mut probe = row(ALICE, dm_kind(ALICE, &device(1)), 100_000_000);
        let expires = Timestamp::now_utc() - Duration::hours(1);
        probe.expires_at = expires;
        assert!(completing_reentry_open(
            &probe,
            expires + Duration::seconds(1_800),
            3_600
        ));
        assert!(!completing_reentry_open(
            &probe,
            expires + Duration::seconds(1_801),
            3_600
        ));

        with_db(true, |db| async move {
            let block = switched_on();
            let half_grace =
                Duration::seconds(i64::from(block.effective_complete_grace_secs() / 2));
            let _block = override_block(block);
            let alice = sign_in(&db, ALICE, &device(1)).await;

            let completing = |expires_at: Timestamp, len: usize| {
                let mut upload = row(ALICE, dm_kind(ALICE, &device(1)), len as i64);
                record_all_parts(&mut upload);
                upload.state = UploadSessionState::Completing;
                upload.composite_hash = Some(upload.id.clone());
                upload.expires_at = expires_at;
                upload
            };

            // Past the line. The crashed attempt assembled the object, so
            // only the clock refuses.
            let bytes = pseudo_random(64, 5);
            let late = completing(
                Timestamp::now_utc() - half_grace - Duration::seconds(60),
                bytes.len(),
            );
            crate::e2ee::tests::put_raw_object(&late.path, &bytes).await;
            db.insert_upload_session(&late).await.unwrap();

            assert_not_found(complete(&db, &alice, &late.id).await);
            assert_eq!(
                db.fetch_upload_session(&late.id).await.unwrap().state,
                UploadSessionState::Completing,
                "left to the reaper"
            );
            assert!(
                db.fetch_e2ee_blob(&late.id).await.is_err(),
                "no blob row minted"
            );

            // Control: a minute inside the line, the re-entry completes
            let inside = completing(
                Timestamp::now_utc() - half_grace + Duration::seconds(60),
                bytes.len(),
            );
            crate::e2ee::tests::put_raw_object(&inside.path, &bytes).await;
            db.insert_upload_session(&inside).await.unwrap();

            let id = complete(&db, &alice, &inside.id).await.unwrap();
            assert_eq!(id, inside.id);
            assert_eq!(
                db.fetch_upload_session(&inside.id).await.unwrap().state,
                UploadSessionState::Completed
            );

            for path in [&late.path, &inside.path] {
                let _ = revolt_files::delete_from_s3(TEST_BUCKET, path).await;
            }
            db.delete_e2ee_blob(&id).await.unwrap();
        })
        .await;
    }

    // -----------------------------------------------------------------
    // The whole life of a chunked DM upload, against the dev MinIO
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn chunked_dm_upload_end_to_end() {
        const PART: i64 = 5 * 1024 * 1024;
        with_db(true, |db| async move {
            ensure_bucket().await;
            let _block = override_block(switched_on());
            let _sizes = override_sizes(PART, PART + 1);
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let reader = sign_in(&db, ALICE, &device(2)).await;

            let total = 2 * PART as usize + 1000;
            let bytes = pseudo_random(total, 21);
            let part =
                |n: usize| &bytes[(n - 1) * PART as usize..usize::min(n * PART as usize, total)];

            let created = create(&db, &alice, total as i64, &[(ALICE, device(2))])
                .await
                .unwrap();
            assert_eq!((created.chunk_size, created.total_parts), (PART, 3));
            let id = created.session_id.clone();

            // Out of order, then the size check and I7's two re-PUTs
            put(&db, &alice, &id, 3, part(3)).await.unwrap();
            put(&db, &alice, &id, 1, part(1)).await.unwrap();
            assert!(matches!(
                error_of(put(&db, &alice, &id, 2, &part(2)[..10]).await),
                ErrorType::InvalidOperation
            ));
            put(&db, &alice, &id, 3, part(3)).await.unwrap();
            let mut divergent = part(3).to_vec();
            divergent[0] ^= 1;
            assert!(matches!(
                error_of(put(&db, &alice, &id, 3, &divergent).await),
                ErrorType::UploadSessionConflict
            ));
            assert!(matches!(
                error_of(complete(&db, &alice, &id).await),
                ErrorType::UploadIncomplete
            ));

            put(&db, &alice, &id, 2, part(2)).await.unwrap();
            let pending = status(&db, &alice, &id).await.unwrap();
            assert_eq!(pending.parts, vec![1, 2, 3]);
            assert_eq!((pending.state, pending.blob_id), ("Pending", None));

            let blob_id = complete(&db, &alice, &id).await.unwrap();
            assert_eq!(blob_id, id);
            assert_eq!(complete(&db, &alice, &id).await.unwrap(), blob_id);
            let done = status(&db, &alice, &id).await.unwrap();
            assert_eq!(
                (done.state, done.blob_id.as_deref()),
                ("Completed", Some(blob_id.as_str()))
            );

            let blob = db.fetch_e2ee_blob(&blob_id).await.unwrap();
            assert!(blob.chunked);
            assert_eq!(blob.object_path(), format!("e2ee_chunked/{id}"));
            assert_eq!(blob.size, total as i64);
            assert_eq!((blob.iv.as_str(), blob.key_id.as_deref()), ("", None));
            assert_eq!(blob.uploader_device_id, device(1));

            // The object is the client's bytes exactly: no server layer
            assert!(fetch(&db, &reader, &blob_id).await.unwrap() == bytes);
            let (start, end) = (PART as usize - 10, PART as usize + 9);
            let ranged = fetch_response(
                &db,
                &reader,
                &blob_id,
                Some(&format!("bytes={start}-{end}")),
            )
            .await
            .unwrap();
            assert_eq!(ranged.status(), StatusCode::PARTIAL_CONTENT);
            let body = axum::body::to_bytes(ranged.into_body(), usize::MAX)
                .await
                .unwrap();
            assert!(body[..] == bytes[start..=end], "a range across parts");
            assert!(fetched_by(&db, &blob).await.is_empty());

            // After completion a part is a conflict, not a restart
            assert!(matches!(
                error_of(put(&db, &alice, &id, 1, part(1)).await),
                ErrorType::UploadSessionConflict
            ));

            // The uploader's DELETE leaves nothing behind
            assert_eq!(
                delete(&db, &alice, &blob_id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert!(!object_exists(&blob).await);
        })
        .await;
    }

    // -----------------------------------------------------------------
    // Flag, limits, abort
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn flag_off_every_new_route_404() {
        with_db(true, |db| async move {
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let mut upload = row(ALICE, dm_kind(ALICE, &device(1)), 100_000_000);
            record_all_parts(&mut upload);
            db.insert_upload_session(&upload).await.unwrap();
            let to = [(ALICE, device(2))];

            for block in [E2eeAttachmentFeatures::default(), invalid()] {
                let _block = override_block(block);
                assert_not_found(create(&db, &alice, 100_000_000, &to).await);
                assert_not_found(status(&db, &alice, &upload.id).await);
                assert_not_found(put(&db, &alice, &upload.id, 1, b"part").await);
                assert_not_found(complete(&db, &alice, &upload.id).await);
                assert_eq!(
                    limits(&db, &alice).await.unwrap().0,
                    E2EE_LIMITS_FALLBACK_BYTES
                );
            }

            assert_eq!(
                db.count_active_upload_sessions_for_user(ALICE)
                    .await
                    .unwrap(),
                1
            );
            let stored = db.fetch_upload_session(&upload.id).await.unwrap();
            assert_eq!(stored.state, UploadSessionState::Pending);

            // Control: switched on, the same session is served
            let _block = override_block(switched_on());
            assert_eq!(
                status(&db, &alice, &upload.id).await.unwrap().state,
                "Pending"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn limits_answers_20mb_when_off_and_tier_when_on() {
        with_db(true, |db| async move {
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let developer = sign_in(&db, DEVELOPER, &device(1)).await;
            let private = Some("private, no-store".to_string());

            for block in [E2eeAttachmentFeatures::default(), invalid()] {
                let _block = override_block(block);
                for caller in [&alice, &developer] {
                    assert_eq!(
                        limits(&db, caller).await.unwrap(),
                        (20_000_000, private.clone())
                    );
                }
            }

            let _block = override_block(switched_on());
            assert_eq!(
                limits(&db, &alice).await.unwrap(),
                (5_000_000_000, private.clone())
            );
            assert_eq!(
                limits(&db, &developer).await.unwrap(),
                (100_000_000_000, private.clone())
            );

            // A web session has no device: refused before any answer
            let web = (alice.0.clone(), session(ALICE, "web"));
            assert!(matches!(
                error_of(limits(&db, &web).await),
                ErrorType::NotAuthenticated
            ));
        })
        .await;
    }

    #[tokio::test]
    async fn m7_abort_answers_with_flag_off() {
        with_db(true, |db| async move {
            ensure_bucket().await;
            let alice = sign_in(&db, ALICE, &device(1)).await;

            let on = override_block(switched_on());
            let created = create(&db, &alice, E2EE_CHUNKED_FLOOR + 1, &[(ALICE, device(2))])
                .await
                .unwrap();
            let stored = db.fetch_upload_session(&created.session_id).await.unwrap();
            assert_eq!(
                multipart_ids(&stored).await,
                vec![stored.s3_upload_id.clone()]
            );
            drop(on);

            let _off = override_block(E2eeAttachmentFeatures::default());
            assert_eq!(
                abort(&db, &alice, &stored.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            let aborted = db.fetch_upload_session(&stored.id).await.unwrap();
            assert_eq!(aborted.state, UploadSessionState::Aborted);
            assert!(
                multipart_ids(&stored).await.is_empty(),
                "the parts are dropped at once"
            );
            assert_eq!(
                abort(&db, &alice, &stored.id).await.unwrap(),
                StatusCode::NO_CONTENT
            );

            // A PUT that raced the abort holds the session as it was: the
            // abort's 404, not a conflict or a 500 (contract §7)
            let part = vec![0u8; stored.expected_part_size(1).unwrap() as usize];
            assert_not_found(store_raw_part(&db, &stored, 1, &Bytes::from(part)).await);
        })
        .await;
    }

    // -----------------------------------------------------------------
    // Slice 3: the storage budget (OD4) and self-aborts (HOLD-LOOP)
    // -----------------------------------------------------------------

    /// `ae2a(5 GB)`: the largest default-tier file, half the default budget
    const MAX: i64 = 5_000_076_316;
    /// 100 MiB, above the chunked floor
    const SMALL: i64 = 104_857_600;

    /// 00:00 UTC of a day far enough ahead that no counter of it expires
    /// while a test runs
    fn day_start() -> Timestamp {
        Timestamp::UNIX_EPOCH + Duration::days(23_000)
    }

    async fn create_at(
        db: &Database,
        (user, session): &Caller,
        total_size: i64,
        to: &[(&str, String)],
        now: Timestamp,
    ) -> Result<CreateUploadResponse> {
        create_e2ee_upload_at(
            db,
            user,
            session,
            E2eeCreateUploadPayload {
                total_size,
                recipients: recipients(to),
            },
            now,
        )
        .await
    }

    async fn abort_at(
        db: &Database,
        (user, session): &Caller,
        id: &str,
        now: Timestamp,
    ) -> Result<StatusCode> {
        abort_e2ee_upload_at(db, user, session, id, now).await
    }

    /// The bytes of `user_id`'s charged self-aborts on the UTC day of `now`
    async fn self_abort_bytes(db: &Database, user_id: &str, now: Timestamp) -> i64 {
        db.fetch_e2ee_day_bytes(E2eeDayScope::SelfAbort, Some(user_id), release_day(&now))
            .await
            .unwrap()
    }

    /// The sizes of `user_id`'s open DM sessions
    async fn open_sizes(db: &Database, user_id: &str) -> Vec<i64> {
        db.fetch_open_e2ee_session_sizes_for_user(user_id)
            .await
            .unwrap()
            .into_iter()
            .map(|(_, size)| size)
            .collect()
    }

    /// End a session the way the reaper does: no self-abort is counted
    async fn reap(db: &Database, id: &str) {
        let stored = db.fetch_upload_session(id).await.unwrap();
        assert!(db.set_upload_session_aborted(id).await.unwrap());
        abort_store_upload(&stored).await;
    }

    /// An unacked chunked blob row of `uploader`. No object: the budget
    /// reads the rows only.
    fn chunked_row(uploader: &str, id: &str, size: i64, to: &[(&str, u32)]) -> E2EEBlob {
        E2EEBlob {
            id: id.to_string(),
            uploader_user_id: uploader.to_string(),
            uploader_device_id: device(1),
            size,
            bucket_id: TEST_BUCKET.to_string(),
            iv: String::new(),
            key_id: None,
            path: Some(format!("e2ee_chunked/{id}")),
            chunked: true,
            expires_at: None,
            recipients: to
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

    fn new_id() -> String {
        ulid::Ulid::new().to_string()
    }

    /// The DM kind's free self-aborts per UTC day
    const FREE: i64 = E2EE_FREE_DM_SELF_ABORTS_PER_DAY;

    /// Create and abort a `SMALL` upload `count` times on the day of `now`,
    /// each of them one of the day's free self-aborts
    async fn free_aborts(db: &Database, caller: &Caller, now: Timestamp, count: i64) {
        let to = [(caller.0.id.as_str(), device(2))];
        for _ in 0..count {
            let created = create_at(db, caller, SMALL, &to, now).await.unwrap();
            abort_at(db, caller, &created.session_id, now)
                .await
                .unwrap();
            assert_eq!(self_abort_bytes(db, &caller.0.id, now).await, 0);
        }
    }

    #[track_caller]
    fn assert_no_room<T: std::fmt::Debug>(result: Result<T>) {
        assert!(matches!(
            error_of(result),
            ErrorType::FileTooLarge { max: 0 }
        ));
    }

    /// The budget counts open sessions AND unacked blobs, the caller's own
    /// only, and a refusal answers the room left
    #[tokio::test]
    async fn od4_create_refused_over_budget_counts_both_stages() {
        const ROOM: i64 = 100_000_000;
        with_db(true, |db| async move {
            ensure_bucket().await;
            let block = switched_on();
            assert_eq!(block.tier_for(ALICE).budget_bytes, 2 * MAX as u64);
            let _block = override_block(block);
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let to = [(ALICE, device(2))];
            let now = day_start();

            // What someone else holds is not Alice's
            let theirs = row(MALLORY, dm_kind(MALLORY, &device(1)), MAX);
            db.insert_upload_session(&theirs).await.unwrap();
            db.insert_e2ee_blob(&chunked_row(MALLORY, &new_id(), MAX, &[(ALICE, 2)]))
                .await
                .unwrap();

            // One open session and one unacked blob leave ROOM
            let open = row(ALICE, dm_kind(ALICE, &device(1)), MAX);
            db.insert_upload_session(&open).await.unwrap();
            let unacked = chunked_row(ALICE, &new_id(), MAX - ROOM, &[(BOB, 1)]);
            db.insert_e2ee_blob(&unacked).await.unwrap();

            assert!(matches!(
                error_of(create_at(&db, &alice, ROOM + 1, &to, now).await),
                ErrorType::FileTooLarge { max: 100_000_000 }
            ));
            assert_eq!(open_sizes(&db, ALICE).await, vec![MAX], "nothing opened");

            let fits = create_at(&db, &alice, ROOM, &to, now).await.unwrap();
            assert_no_room(create_at(&db, &alice, E2EE_CHUNKED_FLOOR + 1, &to, now).await);
            reap(&db, &fits.session_id).await;

            // Sessions alone fill it
            assert!(db.delete_e2ee_blob(&unacked.id).await.unwrap());
            let second = create_at(&db, &alice, MAX, &to, now).await.unwrap();
            assert_no_room(create_at(&db, &alice, E2EE_CHUNKED_FLOOR + 1, &to, now).await);

            // Blobs alone fill it
            reap(&db, &second.session_id).await;
            reap(&db, &open.id).await;
            assert!(open_sizes(&db, ALICE).await.is_empty());
            for _ in 0..2 {
                db.insert_e2ee_blob(&chunked_row(ALICE, &new_id(), MAX, &[(BOB, 1)]))
                    .await
                    .unwrap();
            }
            assert_no_room(create_at(&db, &alice, E2EE_CHUNKED_FLOOR + 1, &to, now).await);
            assert!(open_sizes(&db, ALICE).await.is_empty());

            // No refusal was a self-abort
            assert_eq!(self_abort_bytes(&db, ALICE, now).await, 0);
        })
        .await;
    }

    /// A blob holds its bytes until its last recipient device acks; then
    /// the row is gone and the budget is free
    #[tokio::test]
    async fn od4_ack_frees_budget() {
        with_db(true, |db| async move {
            ensure_bucket().await;
            let _block = override_block(switched_on());
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let to = [(ALICE, device(2))];
            let now = day_start();

            let shared = chunked_row(ALICE, &new_id(), MAX, &[(BOB, 1), (BOB, 2)]);
            db.insert_e2ee_blob(&shared).await.unwrap();
            db.insert_e2ee_blob(&chunked_row(ALICE, &new_id(), MAX, &[(BOB, 1)]))
                .await
                .unwrap();
            assert_no_room(create_at(&db, &alice, E2EE_CHUNKED_FLOOR + 1, &to, now).await);

            // One of two devices acks: the row stays, and so do its bytes
            let marked = db
                .mark_e2ee_blob_fetched(&shared.id, BOB, &device(1))
                .await
                .unwrap();
            assert!(!marked.fully_fetched());
            assert_no_room(create_at(&db, &alice, E2EE_CHUNKED_FLOOR + 1, &to, now).await);

            // The last ack: the route removes the row once every device is done
            let marked = db
                .mark_e2ee_blob_fetched(&shared.id, BOB, &device(2))
                .await
                .unwrap();
            assert!(marked.fully_fetched());
            assert!(db.delete_e2ee_blob(&shared.id).await.unwrap());

            let created = create_at(&db, &alice, MAX, &to, now).await.unwrap();
            assert_eq!(open_sizes(&db, ALICE).await, vec![MAX]);
            reap(&db, &created.session_id).await;
        })
        .await;
    }

    /// Two creates that both pass the check: the one that inserts second
    /// finds itself over budget and ends, uncharged. The racer is staged at
    /// the hook between check and insert, so no scheduling is involved.
    #[tokio::test]
    async fn od4_racing_creates_never_stay_over_budget() {
        with_db(true, |db| async move {
            ensure_bucket().await;
            let _block = override_block(switched_on());
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let to = [(ALICE, device(2))];
            let now = day_start();

            let held = row(ALICE, dm_kind(ALICE, &device(1)), MAX);
            db.insert_upload_session(&held).await.unwrap();

            // Control: with no racer the same create fits and stays
            let alone = create_at(&db, &alice, MAX, &to, now).await.unwrap();
            assert_eq!(open_sizes(&db, ALICE).await, vec![MAX, MAX]);
            reap(&db, &alone.session_id).await;

            // The racer passed the same check and inserts first
            let racer = row(ALICE, dm_kind(ALICE, &device(1)), MAX);
            RACER.with(|slot| *slot.borrow_mut() = Some(racer.clone()));
            assert_no_room(create_at(&db, &alice, MAX, &to, now).await);
            assert!(RACER.with(|slot| slot.borrow().is_none()), "the hook ran");

            // The loser is ended; what stays is inside the budget
            assert_eq!(open_sizes(&db, ALICE).await, vec![MAX, MAX]);
            assert_eq!(
                db.count_active_upload_sessions_for_user(ALICE)
                    .await
                    .unwrap(),
                2
            );
            assert!(od4_held(&db, ALICE).await.unwrap() <= 2 * MAX as u64);
            for id in [&held.id, &racer.id] {
                assert_eq!(
                    db.fetch_upload_session(id).await.unwrap().state,
                    UploadSessionState::Pending
                );
            }

            // Not a self-abort: all of the day's free ones are still there,
            // and the one after them is the first charged
            assert_eq!(self_abort_bytes(&db, ALICE, now).await, 0);
            abort_at(&db, &alice, &held.id, now).await.unwrap();
            assert_eq!(self_abort_bytes(&db, ALICE, now).await, 0);
            free_aborts(&db, &alice, now, FREE - 1).await;
            abort_at(&db, &alice, &racer.id, now).await.unwrap();
            assert_eq!(self_abort_bytes(&db, ALICE, now).await, MAX);
        })
        .await;
    }

    /// Complete reads the budget again at the tier the caller has now. Over
    /// it, the session ends there and the answer is the budget.
    #[tokio::test]
    async fn od4_complete_rechecks_budget() {
        with_db(true, |db| async move {
            let listed = override_block(switched_on());
            let developer = sign_in(&db, DEVELOPER, &device(1)).await;
            let alice = sign_in(&db, ALICE, &device(1)).await;

            let ready = |owner: &str| {
                let mut upload = row(owner, dm_kind(owner, &device(1)), MAX);
                record_all_parts(&mut upload);
                upload
            };

            // Three default-sized uploads fit a developer's budget
            let uploads = [ready(DEVELOPER), ready(DEVELOPER), ready(DEVELOPER)];
            for upload in &uploads {
                db.insert_upload_session(upload).await.unwrap();
            }

            drop(listed);
            let mut removed = switched_on();
            removed.developer_user_ids.clear();
            let _removed = override_block(removed);

            // Off the list they are over the default budget
            assert!(matches!(
                error_of(complete(&db, &developer, &uploads[0].id).await),
                ErrorType::FileTooLarge {
                    max: 10_000_152_632
                }
            ));
            let stored = db.fetch_upload_session(&uploads[0].id).await.unwrap();
            assert_eq!(stored.state, UploadSessionState::Aborted);
            assert_eq!(stored.file_id, None);
            assert_not_found(db.fetch_e2ee_blob(&uploads[0].id).await);
            assert_not_found(complete(&db, &developer, &uploads[0].id).await);
            assert_eq!(
                self_abort_bytes(&db, DEVELOPER, Timestamp::now_utc()).await,
                0
            );

            // Control: the two left fill the budget exactly, so the next
            // complete gets past it to the store (which has no such upload)
            let outcome = complete(&db, &developer, &uploads[1].id).await;
            assert!(
                !matches!(
                    &outcome,
                    Err(error) if matches!(error.error_type, ErrorType::FileTooLarge { .. })
                ),
                "{outcome:?}"
            );
            assert_eq!(
                db.fetch_upload_session(&uploads[1].id).await.unwrap().state,
                UploadSessionState::Completing
            );

            // Unacked blobs count at complete as they do at create
            let last = ready(ALICE);
            db.insert_upload_session(&last).await.unwrap();
            for _ in 0..2 {
                db.insert_e2ee_blob(&chunked_row(ALICE, &new_id(), MAX, &[(BOB, 1)]))
                    .await
                    .unwrap();
            }
            assert!(matches!(
                error_of(complete(&db, &alice, &last.id).await),
                ErrorType::FileTooLarge {
                    max: 10_000_152_632
                }
            ));
            assert_eq!(
                db.fetch_upload_session(&last.id).await.unwrap().state,
                UploadSessionState::Aborted
            );
        })
        .await;
    }

    /// Between minting the blob and stamping the session `Completed` both
    /// rows exist under one id: the budget counts the pair once
    #[tokio::test]
    async fn od4_completing_session_with_its_blob_counts_once() {
        with_db(true, |db| async move {
            ensure_bucket().await;
            let _block = override_block(switched_on());
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let to = [(ALICE, device(2))];
            let now = day_start();

            let mut completing = row(ALICE, dm_kind(ALICE, &device(1)), MAX);
            completing.state = UploadSessionState::Completing;
            completing.composite_hash = Some(completing.id.clone());
            db.insert_upload_session(&completing).await.unwrap();
            db.insert_e2ee_blob(&chunked_row(ALICE, &completing.id, MAX, &[(BOB, 1)]))
                .await
                .unwrap();
            assert_eq!(od4_held(&db, ALICE).await.unwrap(), MAX as u64);

            // Exactly one more file of the same size fits, at create
            let created = create_at(&db, &alice, MAX, &to, now).await.unwrap();
            assert_no_room(create_at(&db, &alice, E2EE_CHUNKED_FLOOR + 1, &to, now).await);
            reap(&db, &created.session_id).await;

            // Stamped: the session leaves the open list and the blob counts
            db.set_upload_session_completed(&completing.id, &completing.id)
                .await
                .unwrap();
            assert_eq!(od4_held(&db, ALICE).await.unwrap(), MAX as u64);
            let created = create_at(&db, &alice, MAX, &to, now).await.unwrap();
            reap(&db, &created.session_id).await;

            // And at complete: a second pair in flight beside a ready upload
            // is over budget only if counted twice
            assert!(db.delete_e2ee_blob(&completing.id).await.unwrap());
            let mut second = row(ALICE, dm_kind(ALICE, &device(1)), MAX);
            second.state = UploadSessionState::Completing;
            second.composite_hash = Some(second.id.clone());
            db.insert_upload_session(&second).await.unwrap();
            db.insert_e2ee_blob(&chunked_row(ALICE, &second.id, MAX, &[(BOB, 1)]))
                .await
                .unwrap();
            let mut ready = row(ALICE, dm_kind(ALICE, &device(1)), MAX);
            record_all_parts(&mut ready);
            db.insert_upload_session(&ready).await.unwrap();

            let outcome = complete(&db, &alice, &ready.id).await;
            assert!(
                !matches!(
                    &outcome,
                    Err(error) if matches!(error.error_type, ErrorType::FileTooLarge { .. })
                ),
                "{outcome:?}"
            );
            assert_eq!(
                db.fetch_upload_session(&ready.id).await.unwrap().state,
                UploadSessionState::Completing
            );
        })
        .await;
    }

    /// Create then abort, every 1 h 59 min of one UTC day, at the largest
    /// size: the free aborts cost nothing and each later one is charged, so
    /// the loop gets `FREE + ceil(budget / size)` creates and is then
    /// refused until midnight. Nothing is held after any step.
    #[tokio::test]
    async fn dm_hold_loop_24h_cannot_pin_budget() {
        with_db(true, |db| async move {
            ensure_bucket().await;
            let block = switched_on();
            let budget = i64::try_from(block.tier_for(ALICE).budget_bytes).unwrap();
            let charged = (budget + MAX - 1) / MAX;
            let allowed = FREE + charged;
            assert!(allowed < 13, "the loop must outlast the allowance");
            let _block = override_block(block);
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let to = [(ALICE, device(2))];
            let midnight = day_start();

            let mut created_at_step = Vec::new();
            for step in 0..13_i64 {
                let now = midnight + Duration::minutes(119 * step);
                assert_eq!(release_day(&now), release_day(&midnight));

                match create_at(&db, &alice, MAX, &to, now).await {
                    Ok(created) => {
                        created_at_step.push(step);
                        assert_eq!(
                            abort_at(&db, &alice, &created.session_id, now)
                                .await
                                .unwrap(),
                            StatusCode::NO_CONTENT
                        );
                    }
                    Err(error) => assert!(
                        matches!(error.error_type, ErrorType::FileTooLarge { max: 0 }),
                        "step {step}: {error:?}"
                    ),
                }
                assert!(open_sizes(&db, ALICE).await.is_empty(), "step {step}");
            }

            // The free ones, then one per file the budget holds
            assert_eq!(created_at_step, (0..allowed).collect::<Vec<i64>>());
            assert_eq!(self_abort_bytes(&db, ALICE, midnight).await, charged * MAX);
            // The smallest chunked file is refused as well
            let late = midnight + Duration::hours(23);
            assert_no_room(create_at(&db, &alice, E2EE_CHUNKED_FLOOR + 1, &to, late).await);

            // Past midnight the day starts fresh
            let tomorrow = midnight + Duration::hours(24) + Duration::minutes(1);
            assert_ne!(release_day(&tomorrow), release_day(&midnight));
            assert_eq!(self_abort_bytes(&db, ALICE, tomorrow).await, 0);
            let created = create_at(&db, &alice, MAX, &to, tomorrow).await.unwrap();
            abort_at(&db, &alice, &created.session_id, tomorrow)
                .await
                .unwrap();
            assert_eq!(self_abort_bytes(&db, ALICE, tomorrow).await, 0);
        })
        .await;
    }

    /// The honest edges. With one largest file delivered and unacked (room
    /// for exactly one more), `FREE` cancels of a largest file in a day cost
    /// nothing; the cancel after them is the one that fills the budget. And
    /// of five 100 MiB cancels in a day only those past `FREE` are charged,
    /// and a create after every one succeeds.
    #[tokio::test]
    async fn dm_honest_aborts_are_never_refused() {
        with_db(true, |db| async move {
            ensure_bucket().await;
            let _block = override_block(switched_on());
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let to = [(ALICE, device(2))];
            let today = day_start();

            // A delivered file still unacked: room for one more, no slack
            db.insert_e2ee_blob(&chunked_row(ALICE, &new_id(), MAX, &[(BOB, 1)]))
                .await
                .unwrap();

            for _ in 0..FREE {
                let created = create_at(&db, &alice, MAX, &to, today).await.unwrap();
                abort_at(&db, &alice, &created.session_id, today)
                    .await
                    .unwrap();
                assert_eq!(self_abort_bytes(&db, ALICE, today).await, 0);
            }

            // The create after the last free cancel still fits; cancelling
            // it too is charged, and that fills the budget for the day
            let over = create_at(&db, &alice, MAX, &to, today).await.unwrap();
            abort_at(&db, &alice, &over.session_id, today)
                .await
                .unwrap();
            assert_eq!(self_abort_bytes(&db, ALICE, today).await, MAX);
            assert_no_room(create_at(&db, &alice, E2EE_CHUNKED_FLOOR + 1, &to, today).await);

            // Another day: five small aborts, a create after each
            let later = today + Duration::hours(48);
            for _ in 0..5 {
                let created = create_at(&db, &alice, SMALL, &to, later).await.unwrap();
                assert_eq!(
                    abort_at(&db, &alice, &created.session_id, later)
                        .await
                        .unwrap(),
                    StatusCode::NO_CONTENT
                );
            }
            let after = create_at(&db, &alice, SMALL, &to, later).await.unwrap();
            reap(&db, &after.session_id).await;
            assert_eq!(
                self_abort_bytes(&db, ALICE, later).await,
                (5 - FREE).max(0) * SMALL
            );
            assert_eq!(self_abort_bytes(&db, ALICE, today).await, MAX);
        })
        .await;
    }

    /// Only the abort that flips the session is counted: a repeat, a
    /// stranger's attempt and a refused abort change nothing
    #[tokio::test]
    async fn dm_self_abort_charged_once_per_session() {
        with_db(true, |db| async move {
            ensure_bucket().await;
            let _block = override_block(switched_on());
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let mallory = sign_in(&db, MALLORY, &device(1)).await;
            let to = [(ALICE, device(2))];
            let now = day_start();

            free_aborts(&db, &alice, now, FREE - 1).await;
            let mut ids = Vec::new();
            for extra in 0..3 {
                let created = create_at(&db, &alice, SMALL + extra, &to, now)
                    .await
                    .unwrap();
                ids.push(created.session_id);
            }

            // The day's last free one, and a repeat of it
            for _ in 0..3 {
                assert_eq!(
                    abort_at(&db, &alice, &ids[0], now).await.unwrap(),
                    StatusCode::NO_CONTENT
                );
                assert_eq!(self_abort_bytes(&db, ALICE, now).await, 0);
            }

            // A stranger's abort is the 404 and counts for nobody
            assert_not_found(abort_at(&db, &mallory, &ids[1], now).await);
            assert_eq!(
                db.fetch_upload_session(&ids[1]).await.unwrap().state,
                UploadSessionState::Pending
            );

            // The second is charged its declared size, once
            for _ in 0..3 {
                assert_eq!(
                    abort_at(&db, &alice, &ids[1], now).await.unwrap(),
                    StatusCode::NO_CONTENT
                );
                assert_eq!(self_abort_bytes(&db, ALICE, now).await, SMALL + 1);
            }

            // A completing session cannot be aborted and is not counted
            let mut completing = row(ALICE, dm_kind(ALICE, &device(1)), SMALL);
            completing.state = UploadSessionState::Completing;
            completing.composite_hash = Some(completing.id.clone());
            db.insert_upload_session(&completing).await.unwrap();
            assert!(matches!(
                error_of(abort_at(&db, &alice, &completing.id, now).await),
                ErrorType::UploadSessionConflict
            ));
            assert_eq!(self_abort_bytes(&db, ALICE, now).await, SMALL + 1);

            assert_eq!(
                abort_at(&db, &alice, &ids[2], now).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert_eq!(
                self_abort_bytes(&db, ALICE, now).await,
                (SMALL + 1) + (SMALL + 2)
            );
            assert_eq!(self_abort_bytes(&db, MALLORY, now).await, 0);
        })
        .await;
    }

    /// m7 holds with the charge in place: abort answers and counts with the
    /// block off or invalid, and answers when the charge itself fails
    #[tokio::test]
    async fn dm_abort_answers_when_charge_fails_or_flag_off() {
        with_db(true, |db| async move {
            ensure_bucket().await;
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let to = [(ALICE, device(2))];
            let now = day_start();

            let on = override_block(switched_on());
            free_aborts(&db, &alice, now, FREE - 1).await;
            let mut ids = Vec::new();
            for extra in 0..3 {
                let created = create_at(&db, &alice, SMALL + extra, &to, now)
                    .await
                    .unwrap();
                ids.push(created.session_id);
            }
            drop(on);

            {
                let _off = override_block(E2eeAttachmentFeatures::default());
                for id in &ids[..2] {
                    assert_eq!(
                        abort_at(&db, &alice, id, now).await.unwrap(),
                        StatusCode::NO_CONTENT
                    );
                }
                assert_eq!(self_abort_bytes(&db, ALICE, now).await, SMALL + 1);
            }
            {
                let _invalid = override_block(invalid());
                assert_eq!(
                    abort_at(&db, &alice, &ids[2], now).await.unwrap(),
                    StatusCode::NO_CONTENT
                );
                assert_eq!(
                    self_abort_bytes(&db, ALICE, now).await,
                    (SMALL + 1) + (SMALL + 2)
                );
            }

            // A row whose declared size no counter accepts: the charge fails
            let _on = override_block(switched_on());
            let mut broken = row(ALICE, dm_kind(ALICE, &device(1)), SMALL);
            broken.total_size = -1;
            db.insert_upload_session(&broken).await.unwrap();
            assert!(
                db.charge_e2ee_self_abort(ALICE, release_day(&now), broken.total_size, 1)
                    .await
                    .is_err(),
                "setup: this charge is refused"
            );

            assert_eq!(
                abort_at(&db, &alice, &broken.id, now).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert_eq!(
                db.fetch_upload_session(&broken.id).await.unwrap().state,
                UploadSessionState::Aborted
            );
            assert_eq!(
                self_abort_bytes(&db, ALICE, now).await,
                (SMALL + 1) + (SMALL + 2)
            );
        })
        .await;
    }

    /// A client that goes away right after the flip stops nothing: the
    /// self-abort is still counted, once, and the parts are still dropped
    #[tokio::test]
    async fn dm_abort_survives_a_dropped_request() {
        with_db(true, |db| async move {
            ensure_bucket().await;
            let _block = override_block(switched_on());
            let alice = sign_in(&db, ALICE, &device(1)).await;
            let to = [(ALICE, device(2))];
            let now = day_start();
            let size = SMALL + 7;

            // The free ones are spent, so this abort's charge shows
            free_aborts(&db, &alice, now, FREE).await;
            let created = create_at(&db, &alice, size, &to, now).await.unwrap();
            let stored = db.fetch_upload_session(&created.session_id).await.unwrap();
            assert_eq!(
                multipart_ids(&stored).await,
                vec![stored.s3_upload_id.clone()]
            );

            // Run the request until its session is flipped, then drop it
            let (reached, at_flip) = tokio::sync::oneshot::channel();
            let (resume, resumed) = tokio::sync::oneshot::channel();
            AFTER_FLIP.with(|slot| *slot.borrow_mut() = Some((reached, resumed)));
            {
                let request = abort_at(&db, &alice, &stored.id, now);
                tokio::pin!(request);
                tokio::select! {
                    biased;
                    answer = &mut request => panic!("answered before the flip: {answer:?}"),
                    signal = at_flip => signal.expect("the flip hook ran"),
                }
            }

            // The client is gone with the session flipped and nothing else done
            assert_eq!(
                db.fetch_upload_session(&stored.id).await.unwrap().state,
                UploadSessionState::Aborted
            );
            assert!(open_sizes(&db, ALICE).await.is_empty());
            assert_eq!(self_abort_bytes(&db, ALICE, now).await, 0);
            assert_eq!(
                multipart_ids(&stored).await,
                vec![stored.s3_upload_id.clone()]
            );

            // The rest still happens, with nobody waiting for the answer
            let _ = resume.send(());
            let finished = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while self_abort_bytes(&db, ALICE, now).await == 0
                    || !multipart_ids(&stored).await.is_empty()
                {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            assert!(
                finished.is_ok(),
                "the count and the store abort must outlive the request"
            );
            assert_eq!(self_abort_bytes(&db, ALICE, now).await, size);

            // Counted once: the retry answers and adds nothing
            assert_eq!(
                abort_at(&db, &alice, &stored.id, now).await.unwrap(),
                StatusCode::NO_CONTENT
            );
            assert_eq!(self_abort_bytes(&db, ALICE, now).await, size);
        })
        .await;
    }

    // -----------------------------------------------------------------
    // Wiring, over HTTP through the real router and rate limiter
    // -----------------------------------------------------------------

    async fn serve(db: Database) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let state = AppState {
            database: db,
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
        (address, server)
    }

    /// One HTTP/1.1 request with a body: (status, lowercased head, body)
    async fn send(
        address: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, String, String) {
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: autumn.test\r\nConnection: close\r\n\
             Content-Length: {}\r\n",
            body.len()
        );
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        request.push_str(body);

        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();

        let (head, body) = raw.split_once("\r\n\r\n").expect("a response head");
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, head.to_lowercase(), body.to_string())
    }

    /// A signed-in device whose token the router accepts
    async fn signed_in(db: &Database, user_id: &str, n: u32) -> Caller {
        let caller = sign_in(db, user_id, &device(n)).await;
        db.insert_user(&caller.0).await.unwrap();
        db.save_session(&caller.1).await.unwrap();
        caller
    }

    /// matchit: the literal `limits` and `create` segments win over
    /// `:session_id`, which still takes every other id, and the one-shot
    /// `/e2ee/:blob_id` keeps the single segments
    #[allow(clippy::disallowed_methods)]
    #[tokio::test]
    async fn router_resolves_limits_before_session() {
        with_db(true, |db| async move {
            let _block = override_block(switched_on());
            let alice = signed_in(&db, ALICE, 1).await;
            let upload = row(ALICE, dm_kind(ALICE, &device(1)), 100_000_000);
            db.insert_upload_session(&upload).await.unwrap();
            let (address, server) = serve(db.clone()).await;
            let token = [("X-Session-Token", alice.1.token.as_str())];

            let (code, head, body) = send(address, "GET", "/e2ee/upload/limits", &token, "").await;
            assert_eq!(code, 200, "{head}");
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&body).unwrap(),
                serde_json::json!({ "max_bytes": 5_000_000_000u64 })
            );
            assert!(head.contains("cache-control: private, no-store"), "{head}");
            // m3: metered in the shared session bucket
            assert!(head.contains("x-ratelimit-limit: 20"), "{head}");

            let path = format!("/e2ee/upload/{}", upload.id);
            let (code, _, body) = send(address, "GET", &path, &token, "").await;
            assert_eq!(code, 200, "{body}");
            assert!(body.contains("\"state\":\"Pending\""), "{body}");

            let (code, ..) = send(address, "GET", "/e2ee/upload/create", &token, "").await;
            assert_eq!(code, 405, "a GET on create is not a status lookup");
            let (code, ..) = send(address, "POST", "/e2ee/upload/limits", &token, "").await;
            assert_eq!(code, 405);

            let missing = format!("/e2ee/{}", ulid::Ulid::new());
            let (code, ..) = send(address, "GET", &missing, &token, "").await;
            assert_eq!(code, 404);

            server.abort();
        })
        .await;
    }

    /// A block with a bad value loads, reads off and says so; autumn builds
    /// its router and serves the new routes as switched off. Reads the real
    /// config, so it needs a process of its own (nextest).
    #[allow(clippy::disallowed_methods)]
    #[tokio::test]
    async fn autumn_starts_with_bad_block() {
        std::env::set_var("REVOLT__FEATURES__E2EE_ATTACHMENTS__ENABLED", "maybe");
        with_db(true, |db| async move {
            assert!(
                block_override().is_none(),
                "this test reads the real config"
            );
            let config = config().await;
            let block = &config.features.e2ee_attachments;
            assert!(block.has_faults() && !block.is_enabled());
            let report = block.startup_report();
            assert!(
                report.contains("FEATURE OFF")
                    && report.contains("features.e2ee_attachments.enabled"),
                "{report}"
            );

            let alice = signed_in(&db, ALICE, 1).await;
            let (address, server) = serve(db.clone()).await;
            let token = ("X-Session-Token", alice.1.token.as_str());

            let (code, _, body) = send(address, "GET", "/e2ee/upload/limits", &[token], "").await;
            assert_eq!(code, 200, "{body}");
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&body).unwrap(),
                serde_json::json!({ "max_bytes": 20_000_000 })
            );

            let payload = serde_json::json!({
                "total_size": 100_000_000,
                "recipients": [{ "user_id": ALICE, "device_id": device(2) }],
            })
            .to_string();
            let (code, _, body) = send(
                address,
                "POST",
                "/e2ee/upload/create",
                &[token, ("Content-Type", "application/json")],
                &payload,
            )
            .await;
            assert_eq!(code, 404, "{body}");
            assert_eq!(
                db.count_active_upload_sessions_for_user(ALICE)
                    .await
                    .unwrap(),
                0
            );

            server.abort();
        })
        .await;
    }

    // -----------------------------------------------------------------
    // Pure tripwires
    // -----------------------------------------------------------------

    /// m4: the ceiling literals and their part counts at the real part size
    #[test]
    fn ceiling_tripwires_256g_7630_parts() {
        assert_eq!(E2EE_STREAMED_PLAINTEXT_CEILING, 256_000_000_000);
        let chunk = revolt_files::CHUNK_SIZE as u64;
        assert_eq!(chunk, 33_554_432);
        for (plaintext, ciphertext, parts) in [
            (256_000_000_000u64, 256_003_906_268u64, 7_630u64),
            (100_000_000_000, 100_001_525_900, 2_981),
            (5_000_000_000, 5_000_076_316, 150),
        ] {
            assert_eq!(ae2a_ciphertext_len(plaintext), ciphertext);
            assert_eq!(ciphertext.div_ceil(chunk), parts);
            assert!(parts as i64 <= MAX_UPLOAD_PARTS);
        }

        // The largest tier a config may set: a session of it fits the parts
        let mut block = switched_on();
        block.developer_max_bytes = E2EE_STREAMED_PLAINTEXT_CEILING;
        block.developer_budget_bytes = 2 * ae2a_ciphertext_len(E2EE_STREAMED_PLAINTEXT_CEILING);
        assert!(block.is_enabled(), "{}", block.startup_report());
        assert_eq!(block.tier_for(DEVELOPER).max_ciphertext, 256_003_906_268);
    }

    #[test]
    fn part_body_limit_under_95mb() {
        // One part plus slack, far under the CDN's 100 MB wall and the
        // client's 95 MB line
        assert!(crate::upload::PART_BODY_LIMIT >= revolt_files::CHUNK_SIZE);
        assert!(crate::upload::PART_BODY_LIMIT < 95_000_000);
        assert_eq!(crate::upload::SESSION_CREATE_BODY_LIMIT, 64 * 1024);
    }
}
