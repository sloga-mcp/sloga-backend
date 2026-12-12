//! Chunked/resumable uploads: S3 multipart driven across separate HTTP
//! requests via a persisted `UploadSession`.
//!
//! Every chunk stays under Cloudflare's ~100 MB edge body cap (the entire
//! reason this exists), autumn never holds more than one chunk in RAM, and a
//! dropped connection resumes from the recorded part set instead of zero.
//! See docs/chunked-uploads-implementation-plan.md.
//!
//! Ciphertext is the segmented STREAM format (`FileHash.format_version = 2`):
//! part boundaries align with 1 MiB AEAD segments, making each part's
//! encryption a pure function of `(server key, nonce prefix, part index)` —
//! out-of-order-safe, restart-safe, deterministic. The flip side: a re-PUT
//! with DIFFERENT bytes is AES-GCM nonce reuse and is rejected by content
//! hash, never overwritten.

use std::io::Write;

use axum::{
    body::Bytes,
    extract::{Path, State},
    Json,
};
use base64::{prelude::BASE64_STANDARD, Engine};
use revolt_config::{config, report_internal_error};
use revolt_database::{
    iso8601_timestamp::{Duration, Timestamp},
    Database, FileHash, Metadata, UploadPartRecord, UploadSession, UploadSessionKind,
    UploadSessionState, User, UPLOAD_PART_CLAIM_TTL_MINUTES,
};
use revolt_result::{create_error, ErrorType, Result};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use utoipa::ToSchema;

use crate::api::{upload_blocked, Tag, UploadResponse};

/// Per-user cap on concurrently open (`Pending`/`Completing`) sessions of
/// every kind — a resource guard against parking unbounded un-completed
/// parts in S3
pub(crate) const MAX_ACTIVE_SESSIONS_PER_USER: u64 = 5;

/// Bytes of part 1 kept for the magic-byte mime sniff at `complete`
const HEAD_SNIFF_SIZE: usize = 8 * 1024;

/// Slack over the chunk size for the part route's body limit
pub const PART_BODY_LIMIT: usize = revolt_files::CHUNK_SIZE + 64 * 1024;

/// Body limit of every session `create` route: a JSON payload, never a file
pub const SESSION_CREATE_BODY_LIMIT: usize = 64 * 1024;

/// Request body for `create`
#[derive(Deserialize, Debug, ToSchema)]
pub struct CreateUploadPayload {
    /// Filename to mint the `File` with
    pub filename: String,
    /// Total plaintext size in bytes
    pub total_size: i64,
    /// Declared content type (fallback if magic-byte sniffing fails)
    #[serde(default)]
    pub content_type: Option<String>,
}

/// Successful `create` response
#[derive(Serialize, Debug, ToSchema)]
pub struct CreateUploadResponse {
    /// Session id for all subsequent requests
    pub session_id: String,
    /// Required plaintext size of every part except the last
    pub chunk_size: i64,
    /// Number of parts the declared size divides into
    pub total_parts: i64,
    /// When the session (and its parts) will be reaped
    pub expires_at: String,
}

/// Session status, the client's resume source of truth
#[derive(Serialize, Debug, ToSchema)]
pub struct UploadSessionStatus {
    pub state: &'static str,
    pub chunk_size: i64,
    pub total_size: i64,
    pub total_parts: i64,
    /// Part numbers already recorded (upload the rest)
    pub parts: Vec<i32>,
    pub expires_at: String,
    /// Minted file id, once `Completed`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_id: Option<String>,
}

fn assert_attachments_tag(tag: &Tag) -> Result<()> {
    // Every other tag REQUIRES the image pipeline (validation, thumbnails,
    // strip) that chunked uploads deliberately skip — an opaque multi-GB
    // "icon" must not exist
    if matches!(tag, Tag::attachments) {
        Ok(())
    } else {
        Err(create_error!(FileTypeNotAllowed))
    }
}

/// Fetch a plaintext session and check the caller owns it. NotFound for a
/// missing row, someone else's row and a session of another kind alike —
/// existence of other users' sessions is not disclosed, and an E2EE or
/// protected session is never driven through the plaintext machinery
/// (I9: it would seal ciphertext under a server key and mint a `File`).
async fn fetch_owned_session(db: &Database, id: &str, user: &User) -> Result<UploadSession> {
    let session = db.fetch_upload_session(id).await?;
    if session.uploader_id != user.id || session.kind != UploadSessionKind::Attachment {
        return Err(create_error!(NotFound));
    }
    Ok(session)
}

/// Fetch a session the caller's DEVICE owns: its uploader, created from the
/// device bound to this session. NotFound for every miss, including the
/// owner's other devices (F14) and any `Attachment` session. The caller
/// asserts the kind it serves.
pub(crate) async fn fetch_device_owned_session(
    db: &Database,
    id: &str,
    user_id: &str,
    device_id: &str,
) -> Result<UploadSession> {
    let session = db.fetch_upload_session(id).await?;
    if !session.is_owned_by_device(user_id, device_id) {
        return Err(create_error!(NotFound));
    }
    Ok(session)
}

/// M4: whether a part or a fresh complete may still start, i.e. `now` is
/// at least `budget_secs` before the session expires. A `Completing`
/// re-entry is not subject to it.
pub(crate) fn complete_budget_open(
    session: &UploadSession,
    now: Timestamp,
    budget_secs: u32,
) -> bool {
    match session
        .expires_at
        .checked_sub(Duration::seconds(i64::from(budget_secs)))
    {
        Some(deadline) => now <= deadline,
        None => false,
    }
}

/// Assemble a session's multipart upload in place, unless an earlier
/// attempt already did (a crash between the S3 complete and the DB writes):
/// a completed MPU is never driven again
pub(crate) async fn assemble_once(session: &UploadSession) -> Result<()> {
    if !revolt_files::object_exists_in_s3(&session.bucket_id, &session.path).await? {
        revolt_files::complete_multipart_in_s3(
            &session.bucket_id,
            &session.path,
            &session.s3_upload_id,
            &session.completed_part_list(),
        )
        .await?;
    }
    Ok(())
}

/// Begin a chunked upload
#[utoipa::path(
    post,
    path = "/{tag}/upload/create",
    responses(
        (status = 200, description = "Session created", body = CreateUploadResponse)
    ),
    params(("tag" = Tag, Path, description = "Tag to upload to (attachments only)")),
    request_body(content_type = "application/json", content = CreateUploadPayload),
    security(("session_token" = []), ("bot_token" = []))
)]
pub async fn create_upload(
    State(db): State<Database>,
    user: User,
    Path(tag): Path<Tag>,
    Json(payload): Json<CreateUploadPayload>,
) -> Result<Json<CreateUploadResponse>> {
    let keyring = revolt_files::FileKeyring::global().await;
    create_upload_under(&db, user, tag, payload, &keyring).await
}

/// [`create_upload`] under an explicit keyring (the process-wide one in
/// production; tests pass their own instead of mutating the global)
async fn create_upload_under(
    db: &Database,
    user: User,
    tag: Tag,
    payload: CreateUploadPayload,
    keyring: &revolt_files::FileKeyring,
) -> Result<Json<CreateUploadResponse>> {
    let config = config().await;
    assert_attachments_tag(&tag)?;

    let chunk_size = revolt_files::CHUNK_SIZE as i64;

    // Floor: below one chunk, single-POST works and MUST be used — it is the
    // path with virus scanning, EXIF stripping and validation. The chunked
    // pipeline exemption exists only where the CDN wall makes single-POST
    // physically impossible.
    if payload.total_size <= chunk_size {
        return Err(create_error!(FileTooSmall));
    }

    let limits = user.limits().await;
    let tag_str: &'static str = tag.clone().into();
    let size_limit = *limits.file_upload_size_limit.get(tag_str).expect("size limit");
    if payload.total_size > size_limit as i64 {
        return Err(create_error!(FileTooLarge { max: size_limit }));
    }

    // 150 parts at 5 GB; S3's ceiling is 10,000
    if (payload.total_size + chunk_size - 1) / chunk_size > 10_000 {
        return Err(create_error!(FileTooLarge { max: size_limit }));
    }

    // Resource guard, enforced again here after the ratelimiter: open
    // sessions can each hold gigabytes of un-completed parts
    let active = db.count_active_upload_sessions_for_user(&user.id).await?;
    if active >= MAX_ACTIVE_SESSIONS_PER_USER {
        return Err(create_error!(TooManyUploadSessions {
            max: MAX_ACTIVE_SESSIONS_PER_USER as usize
        }));
    }

    let prefix = revolt_files::SegmentedStreamCipher::generate_prefix();
    let mut session = UploadSession::new(
        user.id.clone(),
        tag_str.to_owned(),
        payload.filename,
        payload
            .content_type
            .unwrap_or_else(|| "application/octet-stream".to_owned()),
        payload.total_size,
        chunk_size,
        config.files.s3.default_bucket.clone(),
        String::new(), // upload id assigned below, once S3 knows the key
        BASE64_STANDARD.encode(prefix),
    );

    // Frozen for the session's whole life: every part and the assembled
    // object stay under the key that was primary at create, even if the
    // primary rotates mid-upload (None = "legacy", never Some("legacy"))
    session.key_id = keyring.primary_id().map(str::to_string);

    session.s3_upload_id =
        revolt_files::create_multipart_in_s3(&session.bucket_id, &session.path).await?;

    db.insert_upload_session(&session).await?;

    Ok(Json(CreateUploadResponse {
        chunk_size,
        total_parts: session.total_parts(),
        expires_at: session.expires_at.format().to_string(),
        session_id: session.id,
    }))
}

/// Upload one part (raw bytes)
///
/// Idempotent for IDENTICAL bytes: re-uploading a recorded part with the
/// same content hash succeeds without re-storing. DIFFERENT bytes for a
/// recorded part are rejected 409 — the only way onward is abort + recreate.
#[utoipa::path(
    put,
    path = "/{tag}/upload/{session_id}/part/{part_number}",
    responses((status = 200, description = "Part stored")),
    params(
        ("tag" = Tag, Path, description = "Tag uploaded to"),
        ("session_id" = String, Path, description = "Upload session"),
        ("part_number" = i32, Path, description = "1-based part number")
    ),
    request_body(content_type = "application/octet-stream", content = Vec<u8>),
    security(("session_token" = []), ("bot_token" = []))
)]
pub async fn upload_part(
    State(db): State<Database>,
    user: User,
    Path((tag, session_id, part_number)): Path<(Tag, String, i32)>,
    body: Bytes,
) -> Result<()> {
    assert_attachments_tag(&tag)?;
    let session = fetch_owned_session(&db, &session_id, &user).await?;

    if !matches!(session.state, UploadSessionState::Pending) {
        return Err(create_error!(UploadSessionConflict));
    }

    // A changed CHUNK_SIZE constant must not corrupt an in-flight session's
    // part->segment mapping; such a session can only be aborted
    if session.chunk_size != revolt_files::CHUNK_SIZE as i64 {
        return Err(create_error!(UploadSessionConflict));
    }

    put_part(&db, &session, part_number, &body, PartStore::Sealed).await
}

/// Store one part of an E2EE-kind session (DM or protected channel) RAW:
/// the body is a byte slice of the client's ciphertext and is never sealed,
/// sniffed or kept (no head is recorded). Idempotent for identical bytes;
/// different bytes for a recorded part are a 409 (I7). A session aborted
/// underneath the PUT, by the owner or the sweep, answers 404 like any
/// other aborted session.
///
/// The caller has found the session by owner, device and kind, and applied
/// its own gates (flag, M4, tier); this checks the state again.
pub(crate) async fn store_raw_part(
    db: &Database,
    session: &UploadSession,
    part_number: i32,
    body: &Bytes,
) -> Result<()> {
    // Never store a plaintext session's bytes unsealed
    if session.kind == UploadSessionKind::Attachment {
        return Err(create_error!(InternalError));
    }

    match session.state {
        UploadSessionState::Pending => {}
        UploadSessionState::Aborted => return Err(create_error!(NotFound)),
        _ => return Err(create_error!(UploadSessionConflict)),
    }

    put_part(db, session, part_number, body, PartStore::Raw).await
}

/// How a part's bytes reach the store
#[derive(Clone, Copy, PartialEq, Eq)]
enum PartStore {
    /// Plaintext, sealed under the session's frozen server key
    Sealed,
    /// Client ciphertext, stored exactly as sent
    Raw,
}

/// Whether the session went away under a PUT: aborted, or already reaped
async fn aborted_underneath(db: &Database, id: &str) -> bool {
    match db.fetch_upload_session(id).await {
        Ok(session) => session.state == UploadSessionState::Aborted,
        Err(error) => matches!(error.error_type, ErrorType::NotFound),
    }
}

/// The part mechanics both stores share: the size rule, the hash rule for
/// a recorded part, the per-index claim, then the store and the record
async fn put_part(
    db: &Database,
    session: &UploadSession,
    part_number: i32,
    body: &Bytes,
    store: PartStore,
) -> Result<()> {
    let Some(expected_size) = session.expected_part_size(part_number) else {
        return Err(create_error!(InvalidOperation));
    };
    if body.len() as i64 != expected_size {
        return Err(create_error!(InvalidOperation));
    }

    let sha256 = {
        let mut hasher = sha2::Sha256::new();
        hasher.update(body);
        format!("{:02x}", hasher.finalize())
    };

    let part_key = UploadSession::part_key(part_number);

    // Fast path for retries of an already-recorded part: identical bytes are
    // success (the identical S3 part is already there); divergent bytes are
    // nonce reuse and can NEVER be accepted
    if let Some(recorded) = session.parts.get(&part_key) {
        return if recorded.sha256 == sha256 {
            Ok(())
        } else {
            Err(create_error!(UploadSessionConflict))
        };
    }

    // Politeness lock: one in-flight PUT per index. A stale claim (crashed
    // PUT) is stealable after the TTL.
    let now = Timestamp::now_utc();
    let claimed = db
        .try_claim_upload_part(
            &session.id,
            &part_key,
            now,
            now - Duration::minutes(UPLOAD_PART_CLAIM_TTL_MINUTES),
        )
        .await?;
    let Some(claimed) = claimed else {
        // An E2EE client reads 404 as "start over", 409 as "retry"
        if store == PartStore::Raw && aborted_underneath(db, &session.id).await {
            return Err(create_error!(NotFound));
        }
        return Err(create_error!(UploadSessionConflict));
    };

    // Re-check the record under the claim (a racing PUT may have recorded
    // between our fetch and the claim)
    if let Some(recorded) = claimed.parts.get(&part_key) {
        let identical = recorded.sha256 == sha256;
        db.release_upload_part_claim(&claimed.id, &part_key).await?;
        return if identical {
            Ok(())
        } else {
            Err(create_error!(UploadSessionConflict))
        };
    }

    let result = match store {
        PartStore::Sealed => {
            let keyring = revolt_files::FileKeyring::global().await;
            store_part(
                db,
                &claimed,
                part_number,
                &part_key,
                &sha256,
                body,
                &keyring,
            )
            .await
        }
        PartStore::Raw => store_raw(db, &claimed, part_number, &part_key, &sha256, body).await,
    };

    if let Err(error) = result {
        // Best-effort: a leaked claim ages out via the TTL anyway
        let _ = db.release_upload_part_claim(&claimed.id, &part_key).await;

        // An abort that raced this PUT dropped the multipart upload, so the
        // store answered NoSuchUpload (contract §7): that is the abort's 404
        if store == PartStore::Raw && aborted_underneath(db, &claimed.id).await {
            return Err(create_error!(NotFound));
        }
        return Err(error);
    }

    Ok(())
}

/// Store one claimed raw part and record it
async fn store_raw(
    db: &Database,
    session: &UploadSession,
    part_number: i32,
    part_key: &str,
    sha256: &str,
    body: &Bytes,
) -> Result<()> {
    let etag = revolt_files::upload_part_to_s3(
        &session.bucket_id,
        &session.path,
        &session.s3_upload_id,
        part_number,
        body.to_vec(),
    )
    .await?;

    let recorded = db
        .record_upload_part(
            &session.id,
            part_key,
            &UploadPartRecord {
                size: body.len() as i64,
                etag,
                sha256: sha256.to_owned(),
            },
            None,
        )
        .await?;

    // The session left `Pending` while we were writing to S3
    if !recorded {
        return Err(create_error!(UploadSessionConflict));
    }

    Ok(())
}

/// Encrypt, store to S3 and record one claimed part
async fn store_part(
    db: &Database,
    session: &UploadSession,
    part_number: i32,
    part_key: &str,
    sha256: &str,
    body: &Bytes,
    keyring: &revolt_files::FileKeyring,
) -> Result<()> {
    let cipher = session_cipher(keyring, session)?;
    let is_final_part = part_number as i64 == session.total_parts();
    let ciphertext =
        report_internal_error!(cipher.encrypt_part(part_number as u32, is_final_part, body))?;

    let etag = revolt_files::upload_part_to_s3(
        &session.bucket_id,
        &session.path,
        &session.s3_upload_id,
        part_number,
        ciphertext,
    )
    .await?;

    let head_b64 = (part_number == 1)
        .then(|| BASE64_STANDARD.encode(&body[..usize::min(HEAD_SNIFF_SIZE, body.len())]));

    let recorded = db
        .record_upload_part(
            &session.id,
            part_key,
            &UploadPartRecord {
                size: body.len() as i64,
                etag,
                sha256: sha256.to_owned(),
            },
            head_b64.as_deref(),
        )
        .await?;

    // The session left `Pending` while we were writing to S3 (abort or a
    // raced complete) — the part was NOT recorded; surface the conflict
    if !recorded {
        return Err(create_error!(UploadSessionConflict));
    }

    Ok(())
}

/// The cipher a session's parts are sealed under: its own nonce prefix and
/// the key frozen into it at create (`None` = "legacy"), never whatever is
/// primary now. A key id the keyring no longer holds is an internal error,
/// not a fallback to another key.
fn session_cipher(
    keyring: &revolt_files::FileKeyring,
    session: &UploadSession,
) -> Result<revolt_files::SegmentedStreamCipher> {
    let prefix_bytes = report_internal_error!(BASE64_STANDARD.decode(&session.nonce_prefix))?;
    let mut prefix = [0u8; revolt_files::STREAM_NONCE_PREFIX_SIZE];
    if prefix_bytes.len() != prefix.len() {
        return Err(create_error!(InternalError));
    }
    prefix.copy_from_slice(&prefix_bytes);

    let cipher = report_internal_error!(keyring.cipher(session.key_id.as_deref()))?;
    Ok(revolt_files::SegmentedStreamCipher::from_cipher(
        cipher, prefix,
    ))
}

/// Fetch session status (resume source of truth)
#[utoipa::path(
    get,
    path = "/{tag}/upload/{session_id}",
    responses(
        (status = 200, description = "Session status", body = UploadSessionStatus)
    ),
    params(
        ("tag" = Tag, Path, description = "Tag uploaded to"),
        ("session_id" = String, Path, description = "Upload session")
    ),
    security(("session_token" = []), ("bot_token" = []))
)]
pub async fn get_upload_session(
    State(db): State<Database>,
    user: User,
    Path((tag, session_id)): Path<(Tag, String)>,
) -> Result<Json<UploadSessionStatus>> {
    assert_attachments_tag(&tag)?;
    let session = fetch_owned_session(&db, &session_id, &user).await?;

    let mut parts: Vec<i32> = session
        .parts
        .keys()
        .filter_map(|key| key.parse().ok())
        .collect();
    parts.sort_unstable();

    Ok(Json(UploadSessionStatus {
        state: session.state.as_variant_str(),
        chunk_size: session.chunk_size,
        total_size: session.total_size,
        total_parts: session.total_parts(),
        parts,
        expires_at: session.expires_at.format().to_string(),
        file_id: session.file_id,
    }))
}

/// Assemble the upload and mint the claim-once `File`
///
/// Idempotent: retrying after a lost response returns the same file id.
/// Re-entrant while `Completing`: a crash mid-complete is resolved by the
/// retry via the persisted composite hash (see `resolve_completing`).
#[utoipa::path(
    post,
    path = "/{tag}/upload/{session_id}/complete",
    responses(
        (status = 200, description = "Upload complete", body = UploadResponse)
    ),
    params(
        ("tag" = Tag, Path, description = "Tag uploaded to"),
        ("session_id" = String, Path, description = "Upload session")
    ),
    security(("session_token" = []), ("bot_token" = []))
)]
pub async fn complete_upload(
    State(db): State<Database>,
    user: User,
    Path((tag, session_id)): Path<(Tag, String)>,
) -> Result<Json<UploadResponse>> {
    assert_attachments_tag(&tag)?;
    let session = fetch_owned_session(&db, &session_id, &user).await?;

    match session.state {
        // Lost-response retry: hand back the already-minted id
        UploadSessionState::Completed => {
            let id = session.file_id.clone().ok_or_else(|| create_error!(InternalError))?;
            return Ok(Json(UploadResponse { id }));
        }
        UploadSessionState::Aborted => return Err(create_error!(NotFound)),
        UploadSessionState::Completing => {
            // Crash-recovery re-entry — composite already persisted
            return resolve_completing(&db, session, &user).await.map(Json);
        }
        UploadSessionState::Pending => {}
    }

    if !session.is_part_set_complete() {
        return Err(create_error!(UploadIncomplete));
    }

    let composite = composite_hash(&session)?;

    // Take It Down re-upload block, while the session is still Pending: it
    // ends Aborted and the session sweep drops its parts
    if chunked_upload_blocked(&db, &composite).await? {
        db.set_upload_session_aborted(&session.id).await?;
        tracing::info!("chunked upload refused by the re-upload block");
        return Err(create_error!(FileTypeNotAllowed));
    }

    let Some(session) = db.begin_upload_session_complete(&session.id, &composite).await? else {
        // CAS refused: in-flight PUTs, or someone else's complete won. Look
        // again and either join the winner or report the conflict.
        let session = fetch_owned_session(&db, &session_id, &user).await?;
        return match session.state {
            UploadSessionState::Completed => {
                let id = session.file_id.clone().ok_or_else(|| create_error!(InternalError))?;
                Ok(Json(UploadResponse { id }))
            }
            UploadSessionState::Completing => resolve_completing(&db, session, &user).await.map(Json),
            _ => Err(create_error!(UploadSessionConflict)),
        };
    };

    resolve_completing(&db, session, &user).await.map(Json)
}

/// The composite dedupe hash: a domain-separated digest over the layout and
/// every part's plaintext sha256, computable from the recorded part set
/// alone (no sequential whole-file hash state to persist)
fn composite_hash(session: &UploadSession) -> Result<String> {
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"sloga-chunked-v2");
    hasher.update(session.chunk_size.to_le_bytes());
    hasher.update(session.total_size.to_le_bytes());
    for part_number in 1..=session.total_parts() {
        let record = session
            .parts
            .get(&UploadSession::part_key(part_number as i32))
            .ok_or_else(|| create_error!(UploadIncomplete))?;
        hasher.update(record.sha256.as_bytes());
    }
    Ok(format!("{:02x}", hasher.finalize()))
}

/// Whether a chunked upload's composite hash is on the re-upload block list.
/// The minted file's `hash` and its hash row's `processed_hash` are both the
/// composite, so a block recorded under any of the three kinds applies.
async fn chunked_upload_blocked(db: &Database, composite: &str) -> Result<bool> {
    upload_blocked(
        db,
        &[
            ("chunk", composite),
            ("orig", composite),
            ("proc", composite),
        ],
    )
    .await
}

/// Drive a `Completing` session to `Completed`, from any starting point:
/// a fresh CAS, an owner retry after a crash, or a retry after a lost
/// response. Every step is safe to repeat.
async fn resolve_completing(
    db: &Database,
    session: UploadSession,
    user: &User,
) -> Result<UploadResponse> {
    let config = config().await;
    let composite = session
        .composite_hash
        .clone()
        .ok_or_else(|| create_error!(InternalError))?;

    // Checked again on every re-entry (a crash retry, or the loser of a
    // racing complete), before the dedupe reuse or any mint. The session
    // stays Completing; the sweep resolves it at expiry.
    if chunked_upload_blocked(db, &composite).await? {
        tracing::info!("chunked upload refused by the re-upload block");
        return Err(create_error!(FileTypeNotAllowed));
    }

    // Plain hit/miss dedupe — deliberately NOT the single-POST path's
    // stale-video reprocessing branch: every v2 chunked video legitimately
    // has `Metadata::File`, and "reprocessing" it would delete a live hash
    // row out from under its object
    if let Ok(existing) = db.fetch_attachment_hash(&composite).await {
        if !existing.iv.is_empty() {
            // The just-uploaded parts are redundant; drop them (a missing
            // upload — lifecycle already reaped it — is success)
            revolt_files::abort_multipart_in_s3(
                &session.bucket_id,
                &session.path,
                &session.s3_upload_id,
            )
            .await?;
            return mint_file(db, &session, &existing, user).await;
        }
    }

    // Assemble in S3 unless a previous attempt already did (crash between
    // S3-complete and the DB writes) — never re-drive a completed MPU
    assemble_once(&session).await?;

    // Sniff the mime from part 1's magic bytes; opaque store, no pipeline
    let mime_type = sniff_mime(&session);
    if config.files.blocked_mime_types.iter().any(|m| m == &mime_type) {
        return Err(create_error!(FileTypeNotAllowed));
    }

    let file_hash = FileHash {
        id: composite.clone(),
        processed_hash: composite.clone(),
        created_at: Timestamp::now_utc(),
        bucket_id: session.bucket_id.clone(),
        path: session.path.clone(),
        iv: session.nonce_prefix.clone(),
        format_version: Some(2),
        key_id: session.key_id.clone(),
        metadata: Metadata::File,
        content_type: mime_type,
        size: session.total_size as isize,
    };

    if let Err(insert_error) = db.insert_attachment_hash(&file_hash).await {
        // Two identical uploads completing concurrently: the loser adopts
        // the winner's row and drops its own (now redundant) object
        if let Ok(existing) = db.fetch_attachment_hash(&composite).await {
            if !existing.iv.is_empty() {
                revolt_files::delete_from_s3(&session.bucket_id, &session.path).await?;
                return mint_file(db, &session, &existing, user).await;
            }
        }
        return Err(insert_error);
    }

    mint_file(db, &session, &file_hash, user).await
}

/// Mint the claim-once `File` (`used_for = None` — the message send claims
/// it via the existing attachment path, untouched) and finalize the session
async fn mint_file(
    db: &Database,
    session: &UploadSession,
    hash: &FileHash,
    user: &User,
) -> Result<UploadResponse> {
    let id = nanoid::nanoid!(42);
    db.insert_attachment(&hash.into_file(
        id.clone(),
        session.tag.clone(),
        session.filename.clone(),
        user.id.clone(),
    ))
    .await?;

    db.set_upload_session_completed(&session.id, &id).await?;
    Ok(UploadResponse { id })
}

/// Magic-byte sniff over the stored head of part 1, falling back to the
/// declared type
fn sniff_mime(session: &UploadSession) -> String {
    if let Ok(head) = BASE64_STANDARD.decode(&session.head_b64) {
        if !head.is_empty() {
            if let Ok(mut file) = tempfile::NamedTempFile::new() {
                if file.write_all(&head).is_ok() {
                    let sniffed =
                        crate::mime_type::determine_mime_type(&mut file, &session.filename);
                    // The sniffer's last resort is octet-stream; prefer the
                    // declared type over that
                    if sniffed != "application/octet-stream" {
                        return sniffed.to_owned();
                    }
                }
            }
        }
    }
    session.declared_content_type.clone()
}

/// Cancel an upload
///
/// Flips the session to `Aborted` (killing further PUTs instantly); the
/// cleanup sweep performs the S3 abort with its retry semantics — doing the
/// abort here would lose the retry row if it failed, and an in-flight PUT
/// racing it could resurrect parts.
#[utoipa::path(
    delete,
    path = "/{tag}/upload/{session_id}",
    responses((status = 200, description = "Upload aborted")),
    params(
        ("tag" = Tag, Path, description = "Tag uploaded to"),
        ("session_id" = String, Path, description = "Upload session")
    ),
    security(("session_token" = []), ("bot_token" = []))
)]
pub async fn abort_upload(
    State(db): State<Database>,
    user: User,
    Path((tag, session_id)): Path<(Tag, String)>,
) -> Result<()> {
    assert_attachments_tag(&tag)?;
    let session = fetch_owned_session(&db, &session_id, &user).await?;

    if db.set_upload_session_aborted(&session.id).await? {
        return Ok(());
    }

    match session.state {
        // Aborting an aborted session is idempotent success
        UploadSessionState::Aborted => Ok(()),
        // Completing cannot be cancelled (the object may already exist);
        // Completed is too late
        _ => Err(create_error!(UploadSessionConflict)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Path, State};
    use revolt_database::{Database, UploadSession};

    /// All tests share one scratch bucket so the cached global config (first
    /// loader wins) is consistent; objects are small and the bucket is not
    /// the prod one
    async fn test_env() {
        std::env::set_var("REVOLT__FILES__S3__DEFAULT_BUCKET", "autumn-upload-tests");

        // Prove the override actually reached the config: config-rs reuses the
        // key separator ("__") as the prefix separator when none is set, so the
        // prefix is REVOLT__. A single underscore is dropped silently and the
        // test would quietly run against the dev bucket instead.
        //
        // The global config is built once per process, so this only holds if
        // nothing has read it yet - i.e. under , which gives
        // each test its own process. Under a plain  an earlier test
        // in the same binary can win the race and trip this assertion.
        assert_eq!(
            revolt_config::config().await.files.s3.default_bucket,
            "autumn-upload-tests",
            "S3 default_bucket override never reached the config"
        );
    }

    fn db() -> Database {
        Database::Reference(Default::default())
    }

    fn test_user() -> User {
        User {
            // limits() parses the id as a ULID, so it must be a real one
            id: ulid::Ulid::new().to_string(),
            ..Default::default()
        }
    }

    async fn ensure_bucket() {
        use revolt_files::{EncryptionKey, FileStorageRepository, S3Storage};
        let storage = S3Storage::from_config(EncryptionKey::from_config().await).await;
        // Already-exists is fine
        let _ = storage.create_bucket("autumn-upload-tests").await;
    }

    fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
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

    /// Test key (shared with the keyring's own tests); plays the "legacy" key
    const LEGACY_TEST_KEY: &str = "XkbJ8gBzrouQ+15Ri23xCC81+aZE26Z6+gXzglFxOD4=";
    /// Test key (shared with the keyring's own tests); plays the rotated key "k1"
    const K1_TEST_KEY: &str = "qyqLB76aivuQnmIBwO3QETAvkmxMRdlN/+nA+niIIbQ=";

    /// The rotated layout: primary "k1", the old key kept as "legacy"
    fn rotated_keyring() -> revolt_files::FileKeyring {
        let decrypt_keys: std::collections::HashMap<String, String> = [(
            revolt_files::LEGACY_KEY_ID.to_string(),
            LEGACY_TEST_KEY.to_string(),
        )]
        .into_iter()
        .collect();
        revolt_files::FileKeyring::from_parts(K1_TEST_KEY, "k1", &decrypt_keys, false)
            .expect("the rotated test keyring is valid")
    }

    /// A keyring holding `key_b64` and nothing else, as the "legacy" primary
    fn single_key_keyring(key_b64: &str) -> revolt_files::FileKeyring {
        revolt_files::FileKeyring::from_parts(
            key_b64,
            revolt_files::LEGACY_KEY_ID,
            &Default::default(),
            false,
        )
        .expect("the single-key test keyring is valid")
    }

    /// Open sealed segments (starting at `first_segment`) under the session's
    /// nonce prefix with ONLY `key_b64` available; None if they do not open
    fn open_with_only(
        key_b64: &str,
        session: &UploadSession,
        first_segment: u32,
        includes_final_segment: bool,
        ciphertext: &[u8],
    ) -> Option<Vec<u8>> {
        let prefix: [u8; revolt_files::STREAM_NONCE_PREFIX_SIZE] = BASE64_STANDARD
            .decode(&session.nonce_prefix)
            .unwrap()
            .try_into()
            .unwrap();
        revolt_files::SegmentedStreamCipher::from_cipher(
            single_key_keyring(key_b64).primary_cipher(),
            prefix,
        )
        .decrypt_segments(first_segment, includes_final_segment, ciphertext)
        .ok()
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        format!("{:02x}", sha2::Sha256::digest(bytes))
    }

    #[tokio::test]
    async fn create_rejects_small_files_wrong_tags_and_caps_sessions() {
        test_env().await;
        ensure_bucket().await;
        let db = db();
        let user = test_user();

        // Floor: single-POST territory must use single-POST (that path has
        // the scan/strip pipeline)
        let result = create_upload(
            State(db.clone()),
            user.clone(),
            Path(Tag::attachments),
            Json(CreateUploadPayload {
                filename: "small.bin".into(),
                total_size: revolt_files::CHUNK_SIZE as i64,
                content_type: None,
            }),
        )
        .await;
        assert!(result.is_err(), "at-or-below one chunk must be rejected");

        // Non-attachment tags are image-pipeline territory
        let result = create_upload(
            State(db.clone()),
            user.clone(),
            Path(Tag::icons),
            Json(CreateUploadPayload {
                filename: "icon.png".into(),
                total_size: revolt_files::CHUNK_SIZE as i64 + 1,
                content_type: None,
            }),
        )
        .await;
        assert!(result.is_err(), "non-attachments tags must be rejected");

        // Per-user cap on open sessions
        for _ in 0..MAX_ACTIVE_SESSIONS_PER_USER {
            let session = UploadSession::new(
                user.id.clone(),
                "attachments".into(),
                "f.bin".into(),
                "application/octet-stream".into(),
                revolt_files::CHUNK_SIZE as i64 + 1,
                revolt_files::CHUNK_SIZE as i64,
                "autumn-upload-tests".into(),
                "fake-upload-id".into(),
                "bm9uY2U3Nzc=".into(),
            );
            db.insert_upload_session(&session).await.unwrap();
        }
        let result = create_upload(
            State(db.clone()),
            user.clone(),
            Path(Tag::attachments),
            Json(CreateUploadPayload {
                filename: "big.bin".into(),
                total_size: revolt_files::CHUNK_SIZE as i64 + 1,
                content_type: None,
            }),
        )
        .await;
        assert!(result.is_err(), "6th open session must be rejected");
    }

    /// The full life of a chunked upload, exercised through the real
    /// handlers against live MinIO: out-of-order parts, idempotent and
    /// divergent re-PUTs, complete, complete-retry idempotency, dedupe of a
    /// second identical upload, and abort of a pending session.
    #[tokio::test]
    async fn chunked_upload_end_to_end() {
        test_env().await;
        ensure_bucket().await;
        let db = db();
        let user = test_user();

        let tail = 1000usize;
        let total = revolt_files::CHUNK_SIZE + tail;
        let part_1 = pseudo_random(revolt_files::CHUNK_SIZE, 7);
        let part_2 = pseudo_random(tail, 8);

        let created = create_upload(
            State(db.clone()),
            user.clone(),
            Path(Tag::attachments),
            Json(CreateUploadPayload {
                filename: "movie.bin".into(),
                total_size: total as i64,
                content_type: Some("application/x-test".into()),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(created.total_parts, 2);
        let sid = created.session_id.clone();

        // Out of order: the tail goes up first
        upload_part(
            State(db.clone()),
            user.clone(),
            Path((Tag::attachments, sid.clone(), 2)),
            Bytes::from(part_2.clone()),
        )
        .await
        .unwrap();

        // Wrong-size part is rejected
        assert!(upload_part(
            State(db.clone()),
            user.clone(),
            Path((Tag::attachments, sid.clone(), 1)),
            Bytes::from(vec![0u8; 5]),
        )
        .await
        .is_err());

        // Someone else's session is invisible
        assert!(upload_part(
            State(db.clone()),
            test_user(),
            Path((Tag::attachments, sid.clone(), 1)),
            Bytes::from(part_1.clone()),
        )
        .await
        .is_err());

        upload_part(
            State(db.clone()),
            user.clone(),
            Path((Tag::attachments, sid.clone(), 1)),
            Bytes::from(part_1.clone()),
        )
        .await
        .unwrap();

        // Identical re-PUT is idempotent success (no re-store)
        upload_part(
            State(db.clone()),
            user.clone(),
            Path((Tag::attachments, sid.clone(), 2)),
            Bytes::from(part_2.clone()),
        )
        .await
        .unwrap();

        // Divergent re-PUT is nonce reuse — MUST be rejected
        let mut divergent = part_2.clone();
        divergent[0] ^= 1;
        assert!(upload_part(
            State(db.clone()),
            user.clone(),
            Path((Tag::attachments, sid.clone(), 2)),
            Bytes::from(divergent),
        )
        .await
        .is_err());

        // Status shows both parts recorded
        let status = get_upload_session(
            State(db.clone()),
            user.clone(),
            Path((Tag::attachments, sid.clone())),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(status.parts, vec![1, 2]);
        assert_eq!(status.state, "Pending");

        let completed = complete_upload(
            State(db.clone()),
            user.clone(),
            Path((Tag::attachments, sid.clone())),
        )
        .await
        .unwrap()
        .0;

        // Retry returns the same id (lost-response idempotency)
        let retried = complete_upload(
            State(db.clone()),
            user.clone(),
            Path((Tag::attachments, sid.clone())),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(completed.id, retried.id);

        // The minted File is claim-once and points at a v2 hash
        let file = db
            .fetch_attachment("attachments", &completed.id)
            .await
            .unwrap();
        assert!(file.used_for.is_none());
        assert_eq!(file.size as usize, total);
        let hash = file.as_hash(&db).await.unwrap();
        assert_eq!(hash.format_version, Some(2));
        assert!(!hash.iv.is_empty());
        assert_eq!(hash.size as usize, total);

        // The hash carries the key the session froze from the process-wide
        // primary at create
        assert_eq!(
            hash.key_id.as_deref(),
            revolt_files::FileKeyring::global().await.primary_id()
        );

        // The assembled object really exists
        assert!(
            revolt_files::object_exists_in_s3(&hash.bucket_id, &hash.path)
                .await
                .unwrap()
        );

        // ...and streams back byte-identical through the v2 download path
        let mut expect = part_1.clone();
        expect.extend_from_slice(&part_2);
        let response = crate::download::serve_v2(&hash, None).await.unwrap();
        assert_eq!(response.status(), 200);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body.len(), total);
        assert!(body[..] == expect[..], "full stream must round-trip");

        // Range crossing the part boundary (also crosses segments)
        let start = revolt_files::CHUNK_SIZE - 100;
        let end = revolt_files::CHUNK_SIZE + 99;
        let response = crate::download::serve_v2(&hash, Some(&format!("bytes={start}-{end}")))
            .await
            .unwrap();
        assert_eq!(response.status(), 206);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(body[..] == expect[start..=end], "range must round-trip");

        // Suffix range (video players use these)
        let response = crate::download::serve_v2(&hash, Some("bytes=-100"))
            .await
            .unwrap();
        assert_eq!(response.status(), 206);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(body[..] == expect[total - 100..], "suffix range must round-trip");

        // Out-of-bounds start is 416
        let response = crate::download::serve_v2(&hash, Some(&format!("bytes={total}-")))
            .await
            .unwrap();
        assert_eq!(response.status(), 416);

        // Second identical upload dedupes onto the same hash and drops its
        // own parts
        let created_2 = create_upload(
            State(db.clone()),
            user.clone(),
            Path(Tag::attachments),
            Json(CreateUploadPayload {
                filename: "movie-again.bin".into(),
                total_size: total as i64,
                content_type: Some("application/x-test".into()),
            }),
        )
        .await
        .unwrap()
        .0;
        let sid_2 = created_2.session_id.clone();
        for (n, bytes) in [(1, part_1.clone()), (2, part_2.clone())] {
            upload_part(
                State(db.clone()),
                user.clone(),
                Path((Tag::attachments, sid_2.clone(), n)),
                Bytes::from(bytes),
            )
            .await
            .unwrap();
        }
        let completed_2 = complete_upload(
            State(db.clone()),
            user.clone(),
            Path((Tag::attachments, sid_2.clone())),
        )
        .await
        .unwrap()
        .0;
        assert_ne!(completed.id, completed_2.id, "files are distinct");
        let file_2 = db
            .fetch_attachment("attachments", &completed_2.id)
            .await
            .unwrap();
        assert_eq!(file.hash, file_2.hash, "content dedupes to one hash");
        let session_2 = db.fetch_upload_session(&sid_2).await.unwrap();
        assert!(
            !revolt_files::object_exists_in_s3("autumn-upload-tests", &session_2.path)
                .await
                .unwrap(),
            "dedupe hit must not assemble a second object"
        );

        // Abort of a fresh pending session flips state; PUTs then bounce
        let created_3 = create_upload(
            State(db.clone()),
            user.clone(),
            Path(Tag::attachments),
            Json(CreateUploadPayload {
                filename: "cancelled.bin".into(),
                total_size: total as i64,
                content_type: None,
            }),
        )
        .await
        .unwrap()
        .0;
        abort_upload(
            State(db.clone()),
            user.clone(),
            Path((Tag::attachments, created_3.session_id.clone())),
        )
        .await
        .unwrap();
        assert!(upload_part(
            State(db.clone()),
            user.clone(),
            Path((Tag::attachments, created_3.session_id.clone(), 1)),
            Bytes::from(part_1.clone()),
        )
        .await
        .is_err());
    }

    /// The part cipher follows the key frozen into the session, not the
    /// current primary. Under a keyring whose primary is now "k1", a session
    /// frozen to "k1" seals under k1 only, and a session opened before the
    /// rotation (no key id) still seals under the legacy key only. The
    /// control: a keyring without k1 refuses a "k1" session instead of
    /// falling back to another key.
    #[test]
    fn session_cipher_uses_the_frozen_key_not_the_primary() {
        let rotated = rotated_keyring();
        let mut session = UploadSession::new(
            "uploader".into(),
            "attachments".into(),
            "f.bin".into(),
            "application/octet-stream".into(),
            revolt_files::CHUNK_SIZE as i64 + 1000,
            revolt_files::CHUNK_SIZE as i64,
            "autumn-upload-tests".into(),
            "fake-upload-id".into(),
            BASE64_STANDARD.encode(revolt_files::SegmentedStreamCipher::generate_prefix()),
        );

        // Part 2 of 2 is the 1000-byte tail: the final segment, after part 1's
        let tail = pseudo_random(1000, 11);
        let tail_segment = (revolt_files::CHUNK_SIZE / revolt_files::STREAM_SEGMENT_SIZE) as u32;
        let seal = |session: &UploadSession| {
            session_cipher(&rotated, session)
                .unwrap()
                .encrypt_part(2, true, &tail)
                .unwrap()
        };

        session.key_id = Some("k1".to_string());
        let sealed = seal(&session);
        assert_eq!(
            open_with_only(K1_TEST_KEY, &session, tail_segment, true, &sealed),
            Some(tail.clone())
        );
        assert_eq!(
            open_with_only(LEGACY_TEST_KEY, &session, tail_segment, true, &sealed),
            None,
            "a k1 session's part must not open with the legacy key"
        );

        session.key_id = None;
        let sealed = seal(&session);
        assert_eq!(
            open_with_only(LEGACY_TEST_KEY, &session, tail_segment, true, &sealed),
            Some(tail.clone())
        );
        assert_eq!(
            open_with_only(K1_TEST_KEY, &session, tail_segment, true, &sealed),
            None,
            "a session opened before the rotation must stay on the legacy key"
        );

        // Control: the key the session was frozen to is not in the keyring
        session.key_id = Some("k1".to_string());
        let refused = session_cipher(&single_key_keyring(LEGACY_TEST_KEY), &session);
        let Err(error) = refused else {
            panic!("an unknown key id must be refused, never replaced by another key");
        };
        assert!(matches!(
            error.error_type,
            revolt_result::ErrorType::InternalError
        ));
    }

    /// A session with both parts recorded (fake etags and part hashes,
    /// distinct per `seed`), as `complete` sees it. Nothing is in S3.
    fn recorded_session(user: &User, seed: u64) -> UploadSession {
        let chunk_size = revolt_files::CHUNK_SIZE as i64;
        let tail = 1000i64;
        let mut session = UploadSession::new(
            user.id.clone(),
            "attachments".into(),
            "blocked.bin".into(),
            "application/octet-stream".into(),
            chunk_size + tail,
            chunk_size,
            "autumn-upload-tests".into(),
            "fake-upload-id".into(),
            "bm9uY2U3Nzc=".into(),
        );
        for (part_number, size) in [(1, chunk_size), (2, tail)] {
            session.parts.insert(
                UploadSession::part_key(part_number),
                UploadPartRecord {
                    size,
                    etag: format!("etag-{part_number}"),
                    sha256: sha256_hex(format!("{seed}-{part_number}").as_bytes()),
                },
            );
        }
        assert!(session.is_part_set_complete(), "setup: every part recorded");
        session
    }

    async fn block(db: &Database, kind: &str, hash: &str) {
        db.insert_upload_hash_block(&revolt_database::UploadHashBlock {
            id: revolt_database::upload_hash_block_key(kind, hash),
            request_id: "01TD0000000000000000000008".to_string(),
            created_at: Timestamp::now_utc(),
            also_request_ids: vec![],
        })
        .await
        .unwrap();
    }

    fn assert_refused(result: Result<Json<UploadResponse>>, case: &str) {
        match result {
            Err(error) => assert!(
                matches!(
                    error.error_type,
                    revolt_result::ErrorType::FileTypeNotAllowed
                ),
                "{case}: expected FileTypeNotAllowed, got {error:?}"
            ),
            Ok(response) => panic!("{case}: a blocked upload minted {}", response.0.id),
        }
    }

    /// Take It Down re-upload block on chunked uploads: a Pending session
    /// whose composite is blocked (under any of the three kinds) is refused
    /// before the complete CAS, ends Aborted, and mints nothing. Its retry is
    /// a NotFound, never a file. No S3 work happens before the refusal.
    #[tokio::test]
    async fn a_blocked_composite_is_refused_and_the_session_aborted() {
        test_env().await;
        let db = db();
        let user = test_user();

        for (seed, kind) in [(41, "chunk"), (42, "orig"), (43, "proc")] {
            let session = recorded_session(&user, seed);
            let composite = composite_hash(&session).unwrap();
            db.insert_upload_session(&session).await.unwrap();
            block(&db, kind, &composite).await;

            let result = complete_upload(
                State(db.clone()),
                user.clone(),
                Path((Tag::attachments, session.id.clone())),
            )
            .await;
            assert_refused(result, kind);

            let stored = db.fetch_upload_session(&session.id).await.unwrap();
            assert_eq!(stored.state, UploadSessionState::Aborted, "{kind}");
            assert!(stored.file_id.is_none(), "{kind}");
            assert!(
                db.fetch_attachment_hash(&composite).await.is_err(),
                "{kind}: no hash row"
            );

            let retry = complete_upload(
                State(db.clone()),
                user.clone(),
                Path((Tag::attachments, session.id.clone())),
            )
            .await;
            assert!(retry.is_err(), "{kind}: an aborted session never mints");
        }
    }

    /// The same block on re-entry: a session already `Completing` (a crash
    /// retry) is refused before the dedupe reuse or a mint, even when a live
    /// hash row for the composite exists to be reused.
    #[tokio::test]
    async fn a_blocked_composite_is_refused_on_completing_reentry() {
        test_env().await;
        let db = db();
        let user = test_user();

        let mut session = recorded_session(&user, 44);
        let composite = composite_hash(&session).unwrap();
        session.state = UploadSessionState::Completing;
        session.composite_hash = Some(composite.clone());
        db.insert_upload_session(&session).await.unwrap();

        // A live row the dedupe branch would otherwise mint onto
        db.insert_attachment_hash(&FileHash {
            id: composite.clone(),
            processed_hash: composite.clone(),
            created_at: Timestamp::now_utc(),
            bucket_id: "autumn-upload-tests".to_string(),
            path: "chunked/someone-else".to_string(),
            iv: "bm9uY2U3Nzc=".to_string(),
            format_version: Some(2),
            key_id: None,
            metadata: Metadata::File,
            content_type: "application/octet-stream".to_string(),
            size: session.total_size as isize,
        })
        .await
        .unwrap();
        block(&db, "chunk", &composite).await;

        let result = complete_upload(
            State(db.clone()),
            user.clone(),
            Path((Tag::attachments, session.id.clone())),
        )
        .await;
        assert_refused(result, "completing re-entry");

        let stored = db.fetch_upload_session(&session.id).await.unwrap();
        assert_eq!(stored.state, UploadSessionState::Completing);
        assert!(stored.file_id.is_none());
        assert!(
            db.fetch_attachments_by_hashes(&[composite])
                .await
                .unwrap()
                .is_empty(),
            "no file was minted onto the stored row"
        );
    }

    /// A session created under a rotated primary is stored with key id "k1";
    /// its parts are sealed under k1 (S3 holds ciphertext that opens with k1
    /// alone and NOT with the legacy key), and it completes to a hash that
    /// carries "k1" at the session's own `chunked/` path. The control: the
    /// same create under a legacy-only keyring stores no key id at all.
    #[tokio::test]
    async fn rotated_primary_is_frozen_into_the_session() {
        test_env().await;
        ensure_bucket().await;
        let db = db();
        let user = test_user();

        let tail = 1000usize;
        let total = revolt_files::CHUNK_SIZE + tail;
        let payload = || CreateUploadPayload {
            filename: "rotated.bin".into(),
            total_size: total as i64,
            content_type: None,
        };

        // Control: a legacy primary freezes nothing (absent, never "legacy")
        let created = create_upload_under(
            &db,
            user.clone(),
            Tag::attachments,
            payload(),
            &single_key_keyring(LEGACY_TEST_KEY),
        )
        .await
        .unwrap()
        .0;
        let session = db.fetch_upload_session(&created.session_id).await.unwrap();
        assert_eq!(session.key_id, None);

        let rotated = rotated_keyring();
        let created = create_upload_under(&db, user.clone(), Tag::attachments, payload(), &rotated)
            .await
            .unwrap()
            .0;
        let session = db.fetch_upload_session(&created.session_id).await.unwrap();
        assert_eq!(
            session.key_id.as_deref(),
            Some("k1"),
            "the session must be stored frozen to the rotated primary"
        );

        // Seeds distinct from the other tests' content
        let part_1 = pseudo_random(revolt_files::CHUNK_SIZE, 31);
        let part_2 = pseudo_random(tail, 32);
        for (part_number, bytes) in [(1, &part_1), (2, &part_2)] {
            store_part(
                &db,
                &session,
                part_number,
                &UploadSession::part_key(part_number),
                &sha256_hex(bytes),
                &Bytes::from(bytes.clone()),
                &rotated,
            )
            .await
            .unwrap();
        }

        let completed = complete_upload(
            State(db.clone()),
            user.clone(),
            Path((Tag::attachments, created.session_id.clone())),
        )
        .await
        .unwrap()
        .0;
        let file = db
            .fetch_attachment("attachments", &completed.id)
            .await
            .unwrap();
        let hash = file.as_hash(&db).await.unwrap();
        assert_eq!(
            hash.key_id.as_deref(),
            Some("k1"),
            "the object keeps the session's key"
        );
        assert_eq!(hash.path, format!("chunked/{}", created.session_id));
        assert_eq!(hash.iv, session.nonce_prefix);

        // Read back what S3 really stores: part 1's first segment and the
        // final segment (part 2). Single segments only; decrypting 32 MiB in a
        // debug build is slow.
        let layout = session_cipher(&rotated, &session).unwrap();
        let segment = revolt_files::STREAM_SEGMENT_SIZE;
        for (start, end, plaintext) in [
            (0, segment - 1, &part_1[..segment]),
            (revolt_files::CHUNK_SIZE, total - 1, &part_2[..]),
        ] {
            let (ct_start, ct_end, first_segment, includes_final, _) = layout
                .plaintext_range_to_ciphertext(start as u64, end as u64, total as u64)
                .unwrap();
            let sealed =
                revolt_files::fetch_range_from_s3(&hash.bucket_id, &hash.path, ct_start, ct_end)
                    .await
                    .unwrap()
                    .collect()
                    .await
                    .unwrap()
                    .into_bytes();
            // assert! rather than assert_eq!: a mismatch would print a MiB
            let opened = open_with_only(
                K1_TEST_KEY,
                &session,
                first_segment,
                includes_final,
                &sealed,
            );
            assert!(
                opened.as_deref() == Some(plaintext),
                "a k1 part must open with k1 alone"
            );
            assert!(
                open_with_only(
                    LEGACY_TEST_KEY,
                    &session,
                    first_segment,
                    includes_final,
                    &sealed
                )
                .is_none(),
                "a k1 part must not open with the legacy key"
            );
        }

        // Best-effort tidy-up of the scratch bucket
        let _ = revolt_files::delete_from_s3(&hash.bucket_id, &hash.path).await;
    }
}
