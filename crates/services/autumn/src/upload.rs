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

use std::collections::HashSet;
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

/// What the store's part listing says about a session's recorded parts
#[allow(dead_code)] // 3b: lane R removes
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ListingVerdict {
    /// A whole listing, and it is exactly the recorded parts
    Match,
    /// A whole listing that is not the recorded parts
    Mismatch,
    /// No listing: the store knows no such upload (aborted, or assembled)
    Gone,
    /// No listing: the store failed
    Unavailable,
}

/// Compare a raw-kind session's recorded parts with what the store holds
/// for its multipart upload. `Match` needs a whole listing with as many
/// parts as the record and, part by part, the recorded size and ETag (both
/// sides through `normalize_etag`). Called on a fresh `Pending` row whose
/// part set the caller has found complete.
///
/// An upload the store does not know is `Gone` and a store failure is
/// `Unavailable`; on either the caller reads the session again before it
/// answers. An error means the call should not have been made: a plaintext
/// session (its records hold plaintext sizes over sealed parts), or a part
/// set that is not complete.
#[allow(dead_code)] // 3b: lane R removes
pub(crate) async fn compare_listing(session: &UploadSession) -> Result<ListingVerdict> {
    if session.kind == UploadSessionKind::Attachment {
        return Err(create_error!(InternalError));
    }

    // Before any listing, a forced one included
    let part_set_complete = session.is_part_set_complete();
    if !part_set_complete {
        return Err(create_error!(InternalError));
    }

    #[cfg(test)]
    if let Some(verdict) = tests::listing_fault() {
        return Ok(verdict);
    }

    let listed = revolt_files::list_all_parts_in_s3(
        &session.bucket_id,
        &session.path,
        &session.s3_upload_id,
    )
    .await;
    match listed {
        Ok(revolt_files::ListedParts::Parts(parts)) => Ok(listing_verdict(session, &parts)),
        Ok(revolt_files::ListedParts::NoSuchUpload) => Ok(ListingVerdict::Gone),
        // A store error was reported where it was raised
        Err(_) => Ok(ListingVerdict::Unavailable),
    }
}

/// A whole listing against the recorded parts
#[allow(dead_code)] // 3b: lane R removes
fn listing_verdict(session: &UploadSession, listed: &[revolt_files::S3Part]) -> ListingVerdict {
    if listed.len() != session.parts.len() {
        return ListingVerdict::Mismatch;
    }

    let mut seen = HashSet::with_capacity(listed.len());
    for part in listed {
        let Some(record) = session
            .parts
            .get(&UploadSession::part_key(part.part_number))
        else {
            return ListingVerdict::Mismatch;
        };
        let listed_once = seen.insert(part.part_number);
        let same_size = part.size == record.size;
        let listed_etag = revolt_files::normalize_etag(&part.raw_e_tag);
        let same_etag = listed_etag == revolt_files::normalize_etag(&record.etag);
        if !(listed_once && same_size && same_etag) {
            return ListingVerdict::Mismatch;
        }
    }

    ListingVerdict::Match
}

/// Size of the object at a session's path, `None` if there is none. Read
/// after `assemble_once`, on every entry, against the declared total.
#[allow(dead_code)] // 3b: lane R removes
pub(crate) async fn stored_size(session: &UploadSession) -> Result<Option<u64>> {
    #[cfg(test)]
    if let Some(size) = tests::size_fault() {
        return Ok(size);
    }

    Ok(
        revolt_files::head_object_in_s3(&session.bucket_id, &session.path)
            .await?
            .map(|head| head.size),
    )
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

/// MD5 of a part body as lowercase hex: the form the session ops take, and
/// what the store lists as the part's ETag
fn md5_hex(body: &[u8]) -> String {
    format!("{:02x}", md5::Md5::digest(body))
}

/// The answer to a raw PUT whose claim or record was refused, from the
/// session as it is now. Gone or aborted is the abort's 404. While it is
/// `Pending`, the recorded-part rule: the same SHA-256 is success and
/// anything else a 409, a part held by a live claim or by an intent that
/// declared other hashes included. Any other state is a 409.
///
/// A recorded SHA-256 is what the PUT hashed, or what a direct commit's
/// client declared; either way it speaks for the uploader's own part only.
async fn refused_raw_answer(db: &Database, id: &str, part_key: &str, sha256: &str) -> Result<()> {
    let session = match db.fetch_upload_session(id).await {
        Ok(session) => session,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => {
            return Err(create_error!(NotFound));
        }
        Err(_) => return Err(create_error!(UploadSessionConflict)),
    };

    match session.state {
        UploadSessionState::Pending => {}
        UploadSessionState::Aborted => return Err(create_error!(NotFound)),
        _ => return Err(create_error!(UploadSessionConflict)),
    }

    match session.parts.get(part_key) {
        Some(recorded) if recorded.sha256 == sha256 => Ok(()),
        _ => Err(create_error!(UploadSessionConflict)),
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

    // A raw kind claims and records under the body's hashes: both are
    // refused while the part holds an intent that declared other ones. The
    // plaintext kind passes none; its sessions never hold an intent.
    let md5 = (store == PartStore::Raw).then(|| md5_hex(body));
    let hashes = md5.as_deref().map(|md5| (md5, sha256.as_str()));

    // Politeness lock: one in-flight PUT per index. A stale claim (crashed
    // PUT) is stealable after the TTL.
    let now = Timestamp::now_utc();
    let claimed = db
        .try_claim_upload_part(
            &session.id,
            &part_key,
            now,
            now - Duration::minutes(UPLOAD_PART_CLAIM_TTL_MINUTES),
            hashes,
        )
        .await?;
    let Some(claimed) = claimed else {
        // An E2EE client reads 404 as "start over", 409 as "retry"
        if store == PartStore::Raw {
            return refused_raw_answer(db, &session.id, &part_key, &sha256).await;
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

    #[cfg(test)]
    tests::after_claim().await;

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
            .map(|()| true)
        }
        PartStore::Raw => match hashes {
            Some((md5, sha256)) => {
                store_raw(db, &claimed, part_number, &part_key, md5, sha256, body).await
            }
            // Never a raw record without the body's hashes
            None => Err(create_error!(InternalError)),
        },
    };

    match result {
        Ok(true) => Ok(()),
        Ok(false) => {
            // A raw record refused, possibly with the session still
            // `Pending` (recorded meanwhile, or an intent with other
            // hashes). The claim goes either way: left behind it would
            // block the complete compare-and-set for good.
            let _released = db.release_upload_part_claim(&claimed.id, &part_key).await;
            refused_raw_answer(db, &claimed.id, &part_key, &sha256).await
        }
        Err(error) => {
            // Best-effort: a leaked claim ages out via the TTL anyway
            let _ = db.release_upload_part_claim(&claimed.id, &part_key).await;

            // An abort that raced this PUT dropped the multipart upload, so the
            // store answered NoSuchUpload (contract §7): that is the abort's 404
            if store == PartStore::Raw && aborted_underneath(db, &claimed.id).await {
                return Err(create_error!(NotFound));
            }
            Err(error)
        }
    }
}

/// Store one claimed raw part and record it under the body's hashes.
/// `false` when the record was refused: the session left `Pending`, the
/// part was recorded meanwhile, or it now holds an intent that declared
/// other hashes. The caller releases the claim and reads the session again.
async fn store_raw(
    db: &Database,
    session: &UploadSession,
    part_number: i32,
    part_key: &str,
    md5: &str,
    sha256: &str,
    body: &Bytes,
) -> Result<bool> {
    let etag = revolt_files::upload_part_to_s3(
        &session.bucket_id,
        &session.path,
        &session.s3_upload_id,
        part_number,
        body.to_vec(),
    )
    .await?;

    db.record_upload_part(
        &session.id,
        part_key,
        &UploadPartRecord {
            size: body.len() as i64,
            etag,
            sha256: sha256.to_owned(),
        },
        None,
        Some((md5, sha256)),
    )
    .await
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
            // Plaintext: the filter and update from before intents existed
            None,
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
pub(crate) mod tests {
    use super::*;
    use axum::extract::{Path, State};
    use revolt_database::{Database, UploadSession};

    use std::cell::{Cell, RefCell};

    thread_local! {
        /// What `compare_listing` answers on this thread instead of asking
        /// the store. A tokio test serves and calls on one thread, so it
        /// never reaches another test.
        static LISTING_FAULT: Cell<Option<ListingVerdict>> = Cell::new(None);
        /// What `stored_size` answers on this thread instead of asking the
        /// store
        static SIZE_FAULT: Cell<Option<Option<u64>>> = Cell::new(None);
        /// How many times `compare_listing` reached its listing on this
        /// thread, forced answers included
        static LISTINGS: Cell<usize> = Cell::new(0);
        /// Where the next PUT on this thread stops between its claim and
        /// its store write: it sends on the first half, then waits for the
        /// second
        static AFTER_CLAIM: RefCell<Option<ClaimGate>> = RefCell::new(None);
    }

    type ClaimGate = (
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    );

    /// A store answer to force on this thread
    #[derive(Clone, Copy, Debug)]
    pub(crate) enum StoreFault {
        /// `compare_listing` answers `Unavailable`
        Unavailable,
        /// `compare_listing` answers `Mismatch`
        Mismatch,
        /// `compare_listing` answers `Gone`
        Gone,
        /// `stored_size` answers this; `None` is no object at the path
        Size(Option<u64>),
    }

    /// Puts the real store answer back when dropped
    #[must_use]
    pub(crate) struct StoreFaultGuard {
        listing: bool,
    }

    impl Drop for StoreFaultGuard {
        fn drop(&mut self) {
            if self.listing {
                LISTING_FAULT.with(|slot| slot.set(None));
            } else {
                SIZE_FAULT.with(|slot| slot.set(None));
            }
        }
    }

    /// Force `fault` on this thread until the guard is dropped. A listing
    /// fault and a size fault can be held together.
    pub(crate) fn store_fault(fault: StoreFault) -> StoreFaultGuard {
        match fault {
            StoreFault::Unavailable => {
                LISTING_FAULT.with(|slot| slot.set(Some(ListingVerdict::Unavailable)));
                StoreFaultGuard { listing: true }
            }
            StoreFault::Mismatch => {
                LISTING_FAULT.with(|slot| slot.set(Some(ListingVerdict::Mismatch)));
                StoreFaultGuard { listing: true }
            }
            StoreFault::Gone => {
                LISTING_FAULT.with(|slot| slot.set(Some(ListingVerdict::Gone)));
                StoreFaultGuard { listing: true }
            }
            StoreFault::Size(size) => {
                SIZE_FAULT.with(|slot| slot.set(Some(size)));
                StoreFaultGuard { listing: false }
            }
        }
    }

    /// How many listings `compare_listing` has made on this thread
    pub(crate) fn listings() -> usize {
        LISTINGS.with(Cell::get)
    }

    /// Called by `compare_listing` (`#[cfg(test)]` only); counts the call
    pub(super) fn listing_fault() -> Option<ListingVerdict> {
        LISTINGS.with(|count| count.set(count.get() + 1));
        LISTING_FAULT.with(Cell::get)
    }

    /// Called by `stored_size` (`#[cfg(test)]` only)
    pub(super) fn size_fault() -> Option<Option<u64>> {
        SIZE_FAULT.with(Cell::get)
    }

    /// Stop the next PUT on this thread between its claim and its store
    /// write. The first half resolves when the PUT is there; sending on the
    /// second lets it go on.
    pub(crate) fn gate_after_claim() -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached, at_claim) = tokio::sync::oneshot::channel();
        let (resume, resumed) = tokio::sync::oneshot::channel();
        AFTER_CLAIM.with(|slot| *slot.borrow_mut() = Some((reached, resumed)));
        (at_claim, resume)
    }

    /// Called by `put_part` right after its claim (`#[cfg(test)]` only).
    /// Fires once per staged gate.
    pub(super) async fn after_claim() {
        let gate = AFTER_CLAIM.with(|slot| slot.borrow_mut().take());
        if let Some((reached, resume)) = gate {
            let _ = reached.send(());
            let _ = resume.await;
        }
    }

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

    // -----------------------------------------------------------------------
    // Phase 4 slice 3b: raw parts under intents, the listing compare, the
    // size read
    // -----------------------------------------------------------------------

    use crate::e2ee::tests::with_db;

    const RAW_BUCKET: &str = "autumn-upload-tests";

    /// A DM session row of `total` bytes in `chunk`-byte parts. Nothing is
    /// in the store and nothing is inserted.
    fn raw_row(total: i64, chunk: i64) -> UploadSession {
        UploadSession::new_e2ee(
            ulid::Ulid::new().to_string(),
            UploadSessionKind::E2ee {
                sender_device_id: "00000000000000000000000000000001".to_string(),
                recipients: Vec::new(),
            },
            total,
            chunk,
            RAW_BUCKET.to_string(),
            Duration::hours(48),
        )
    }

    /// `raw_row(100, 40)` with its three parts recorded. Nothing is in the
    /// store.
    fn recorded_row() -> UploadSession {
        let mut session = raw_row(100, 40);
        for (part_number, size) in [(1, 40), (2, 40), (3, 20)] {
            session.parts.insert(
                UploadSession::part_key(part_number),
                UploadPartRecord {
                    size,
                    etag: format!("etag-{part_number}"),
                    sha256: String::new(),
                },
            );
        }
        assert!(session.is_part_set_complete(), "setup: every part recorded");
        session
    }

    /// `raw_row` inserted, over a live multipart upload in the scratch
    /// bucket. The parts are far below the store's minimum, which only an
    /// assembly of more than one part would meet.
    async fn raw_session(db: &Database, total: i64, chunk: i64) -> UploadSession {
        ensure_bucket().await;
        let mut session = raw_row(total, chunk);
        session.s3_upload_id =
            revolt_files::create_multipart_in_s3(&session.bucket_id, &session.path)
                .await
                .unwrap();
        db.insert_upload_session(&session).await.unwrap();
        session
    }

    async fn stored_session(db: &Database, id: &str) -> UploadSession {
        db.fetch_upload_session(id).await.unwrap()
    }

    /// The proxied raw PUT as a route makes it: on the session as stored
    async fn put_raw(db: &Database, id: &str, part_number: i32, bytes: &[u8]) -> Result<()> {
        let session = stored_session(db, id).await;
        store_raw_part(db, &session, part_number, &Bytes::copy_from_slice(bytes)).await
    }

    /// `put_raw` of part 1 that drops a gate it never reached, so a test
    /// waiting on the gate fails instead of hanging
    async fn gated_put(db: &Database, id: &str, bytes: &[u8]) -> Result<()> {
        let answer = put_raw(db, id, 1, bytes).await;
        AFTER_CLAIM.with(|slot| slot.borrow_mut().take());
        answer
    }

    /// The cutoff a route passes: a claim younger than the TTL is live
    fn live_cutoff() -> Timestamp {
        Timestamp::now_utc() - Duration::minutes(UPLOAD_PART_CLAIM_TTL_MINUTES)
    }

    /// A cutoff every claim is older than, as once its TTL has run out
    fn stale_cutoff() -> Timestamp {
        Timestamp::now_utc() + Duration::hours(1)
    }

    /// Declare the hashes of `bytes` for a part, as its part link does
    async fn declare(
        db: &Database,
        id: &str,
        part_number: i32,
        bytes: &[u8],
        claim_cutoff: Timestamp,
    ) -> Option<UploadSession> {
        db.write_upload_part_intent(
            id,
            part_number,
            &md5_hex(bytes),
            &sha256_hex(bytes),
            Timestamp::now_utc(),
            claim_cutoff,
        )
        .await
        .unwrap()
    }

    #[track_caller]
    fn raw_error(result: Result<()>) -> ErrorType {
        match result {
            Ok(()) => panic!("expected an error, got success"),
            Err(error) => error.error_type,
        }
    }

    async fn stored_part(session: &UploadSession, part_number: i32) -> revolt_files::ListedPart {
        revolt_files::list_part_in_s3(
            &session.bucket_id,
            &session.path,
            &session.s3_upload_id,
            part_number,
        )
        .await
        .unwrap()
    }

    /// Best-effort tidy-up of the scratch bucket
    async fn drop_upload(session: &UploadSession) {
        let _ = revolt_files::abort_multipart_in_s3(
            &session.bucket_id,
            &session.path,
            &session.s3_upload_id,
        )
        .await;
    }

    #[test]
    fn md5_hex_is_lowercase_hex_of_the_digest() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    }

    /// The proxied PUT of a raw kind carries the body's MD5 and SHA-256 to
    /// the claim and to the record. Under an intent that declared other
    /// hashes the claim is refused before anything reaches the store, and a
    /// record whose claim predates the intent is refused too. The declared
    /// bytes go through and end the intent.
    #[tokio::test]
    async fn proxied_put_respects_intent_hash() {
        with_db(true, |db| async move {
            let session = raw_session(&db, 100, 40).await;
            let declared = pseudo_random(40, 51);
            let other = pseudo_random(40, 52);

            assert!(declare(&db, &session.id, 1, &declared, live_cutoff())
                .await
                .is_some());

            // Other bytes: a 409 from the claim, and no store write
            assert!(matches!(
                raw_error(put_raw(&db, &session.id, 1, &other).await),
                ErrorType::UploadSessionConflict
            ));
            assert_eq!(
                stored_part(&session, 1).await,
                revolt_files::ListedPart::Absent
            );
            let held = stored_session(&db, &session.id).await;
            assert!(held.parts.is_empty());
            assert!(held.in_flight.is_empty());
            assert_eq!(held.intents["1"].md5, md5_hex(&declared));

            // The record of such a PUT, had its claim come first
            let recorded = store_raw(
                &db,
                &held,
                1,
                "1",
                &md5_hex(&other),
                &sha256_hex(&other),
                &Bytes::from(other.clone()),
            )
            .await
            .unwrap();
            assert!(!recorded, "a record under other hashes must be refused");
            let held = stored_session(&db, &session.id).await;
            assert!(held.parts.is_empty());
            assert_eq!(held.intents["1"].sha256, sha256_hex(&declared));

            // The declared bytes are stored and recorded; the intent is gone
            put_raw(&db, &session.id, 1, &declared).await.unwrap();
            let done = stored_session(&db, &session.id).await;
            assert_eq!(done.parts["1"].sha256, sha256_hex(&declared));
            assert_eq!(done.parts["1"].size, 40);
            assert!(done.intents.is_empty());
            assert!(done.in_flight.is_empty());

            // The MD5 the claim and the record carried is the store's ETag
            let revolt_files::ListedPart::Found(part) = stored_part(&session, 1).await else {
                panic!("part 1 is stored");
            };
            assert_eq!(part.e_tag, md5_hex(&declared));
            assert_eq!(
                revolt_files::normalize_etag(&done.parts["1"].etag),
                md5_hex(&declared)
            );

            // A part without an intent takes any bytes, as before
            put_raw(&db, &session.id, 2, &other).await.unwrap();
            assert!(stored_session(&db, &session.id)
                .await
                .parts
                .contains_key("2"));

            drop_upload(&session).await;
        })
        .await;
    }

    /// The proxied record of a part removes its intent, which frees one of
    /// the four places a fifth part was refused for
    #[tokio::test]
    async fn proxied_record_clears_intent_and_frees_cap() {
        with_db(true, |db| async move {
            let session = raw_session(&db, 400, 40).await;
            let bodies: Vec<Vec<u8>> = (0..5u64).map(|n| pseudo_random(40, 61 + n)).collect();

            for (index, body) in bodies.iter().take(4).enumerate() {
                assert!(
                    declare(&db, &session.id, index as i32 + 1, body, live_cutoff())
                        .await
                        .is_some()
                );
            }
            assert!(
                declare(&db, &session.id, 5, &bodies[4], live_cutoff())
                    .await
                    .is_none(),
                "four parts hold an intent: the fifth is refused"
            );

            put_raw(&db, &session.id, 2, &bodies[1]).await.unwrap();
            let after = stored_session(&db, &session.id).await;
            assert!(after.parts.contains_key("2"));
            assert!(!after.intents.contains_key("2"));
            assert_eq!(after.open_intents(), vec![1, 3, 4]);

            assert!(declare(&db, &session.id, 5, &bodies[4], live_cutoff())
                .await
                .is_some());

            drop_upload(&session).await;
        })
        .await;
    }

    /// The plaintext part route passes no hashes: its claim and its record
    /// do not read an intent and do not remove one, and its record has no
    /// "not yet recorded" condition. No route writes an intent on a
    /// plaintext session; one is planted here to show nothing reads it.
    #[tokio::test]
    async fn plaintext_part_path_unchanged() {
        with_db(true, |db| async move {
            ensure_bucket().await;
            let user = test_user();
            let tail = pseudo_random(1000, 71);
            let keyring = revolt_files::FileKeyring::global().await;

            let mut session = UploadSession::new(
                user.id.clone(),
                "attachments".into(),
                "plain.bin".into(),
                "application/octet-stream".into(),
                revolt_files::CHUNK_SIZE as i64 + 1000,
                revolt_files::CHUNK_SIZE as i64,
                RAW_BUCKET.into(),
                String::new(),
                BASE64_STANDARD.encode(revolt_files::SegmentedStreamCipher::generate_prefix()),
            );
            session.key_id = keyring.primary_id().map(str::to_string);
            session.intents.insert(
                UploadSession::part_key(2),
                revolt_database::UploadPartIntent {
                    md5: "0".repeat(32),
                    sha256: "0".repeat(64),
                    // A whole millisecond, which both drivers store exactly
                    issued_at: Timestamp::UNIX_EPOCH + Duration::days(20_000),
                },
            );
            session.s3_upload_id =
                revolt_files::create_multipart_in_s3(&session.bucket_id, &session.path)
                    .await
                    .unwrap();
            db.insert_upload_session(&session).await.unwrap();

            // The tail part alone: sealing a whole chunk proves nothing more
            upload_part(
                State(db.clone()),
                user.clone(),
                Path((Tag::attachments, session.id.clone(), 2)),
                Bytes::from(tail.clone()),
            )
            .await
            .unwrap();

            let stored = stored_session(&db, &session.id).await;
            assert_eq!(stored.parts["2"].sha256, sha256_hex(&tail));
            assert_eq!(stored.parts["2"].size, 1000);
            assert!(stored.in_flight.is_empty());
            assert_eq!(stored.intents, session.intents);

            // The hash rule for a recorded part is the one it was
            upload_part(
                State(db.clone()),
                user.clone(),
                Path((Tag::attachments, session.id.clone(), 2)),
                Bytes::from(tail.clone()),
            )
            .await
            .unwrap();
            let mut divergent = tail.clone();
            divergent[0] ^= 1;
            assert!(matches!(
                raw_error(
                    upload_part(
                        State(db.clone()),
                        user.clone(),
                        Path((Tag::attachments, session.id.clone(), 2)),
                        Bytes::from(divergent),
                    )
                    .await
                ),
                ErrorType::UploadSessionConflict
            ));

            // The plaintext record writes over a recorded part (same bytes
            // here): the raw kinds' "unrecorded" condition is not on it
            store_part(
                &db,
                &stored,
                2,
                "2",
                &sha256_hex(&tail),
                &Bytes::from(tail.clone()),
                &keyring,
            )
            .await
            .unwrap();
            let again = stored_session(&db, &session.id).await;
            assert_eq!(again.parts["2"].sha256, sha256_hex(&tail));
            assert_eq!(again.intents, session.intents);

            drop_upload(&session).await;
        })
        .await;
    }

    /// While a proxied PUT holds its claim, no hashes can be declared for
    /// that part: not other ones, not its own. The PUT then records.
    #[tokio::test]
    async fn proxied_put_in_flight_blocks_other_hash_link() {
        with_db(true, |db| async move {
            let session = raw_session(&db, 100, 40).await;
            let body = pseudo_random(40, 81);
            let other = pseudo_random(40, 82);

            let (reached, resume) = gate_after_claim();
            let (answer, ()) = tokio::join!(gated_put(&db, &session.id, &body), async {
                reached.await.expect("the PUT reached its claim");

                for declared in [&other, &body] {
                    assert!(declare(&db, &session.id, 1, declared, live_cutoff())
                        .await
                        .is_none());
                }
                let held = stored_session(&db, &session.id).await;
                assert!(held.intents.is_empty());
                assert!(held.in_flight.contains_key("1"));

                // Another part is not held by that claim
                assert!(declare(&db, &session.id, 2, &other, live_cutoff())
                    .await
                    .is_some());

                resume.send(()).unwrap();
            });
            answer.unwrap();

            let done = stored_session(&db, &session.id).await;
            assert_eq!(done.parts["1"].sha256, sha256_hex(&body));
            assert!(done.in_flight.is_empty());
            assert_eq!(done.open_intents(), vec![2]);

            drop_upload(&session).await;
        })
        .await;
    }

    /// A raw record refused while the session is still `Pending` (its claim
    /// went stale and the part took an intent with other hashes) answers
    /// 409 and leaves no claim behind: one would block complete for good.
    #[tokio::test]
    async fn refused_raw_record_releases_claim() {
        with_db(true, |db| async move {
            let session = raw_session(&db, 100, 40).await;
            let body = pseudo_random(40, 83);
            let other = pseudo_random(40, 84);

            let (reached, resume) = gate_after_claim();
            let (answer, ()) = tokio::join!(gated_put(&db, &session.id, &body), async {
                reached.await.expect("the PUT reached its claim");
                assert!(declare(&db, &session.id, 1, &other, stale_cutoff())
                    .await
                    .is_some());
                resume.send(()).unwrap();
            });
            assert!(matches!(
                raw_error(answer),
                ErrorType::UploadSessionConflict
            ));

            let after = stored_session(&db, &session.id).await;
            assert_eq!(after.state, UploadSessionState::Pending);
            assert!(after.parts.is_empty());
            assert!(
                after.in_flight.is_empty(),
                "a refused record must release its claim"
            );
            assert_eq!(after.intents["1"].md5, md5_hex(&other));

            // The declared bytes still go through afterwards
            put_raw(&db, &session.id, 1, &other).await.unwrap();

            drop_upload(&session).await;
        })
        .await;
    }

    /// A raw record refused because the part was recorded underneath the
    /// PUT answers by that record: the same SHA-256 is success, another a
    /// 409, and the record is not written over. A session aborted
    /// underneath is the abort's 404.
    #[tokio::test]
    async fn refused_raw_record_answers_by_recorded_part() {
        with_db(true, |db| async move {
            let body = pseudo_random(40, 85);
            let other = pseudo_random(40, 86);

            // (what is committed underneath, the PUT's answer)
            for (committed, same) in [(&body, true), (&other, false)] {
                let session = raw_session(&db, 100, 40).await;
                let (reached, resume) = gate_after_claim();
                let (answer, ()) = tokio::join!(gated_put(&db, &session.id, &body), async {
                    reached.await.expect("the PUT reached its claim");
                    assert!(declare(&db, &session.id, 1, committed, stale_cutoff())
                        .await
                        .is_some());
                    assert!(db
                        .commit_upload_part(
                            &session.id,
                            1,
                            &md5_hex(committed),
                            &sha256_hex(committed),
                            &UploadPartRecord {
                                size: 40,
                                etag: "committed".to_string(),
                                sha256: sha256_hex(committed),
                            },
                        )
                        .await
                        .unwrap());
                    resume.send(()).unwrap();
                });
                if same {
                    answer.unwrap();
                } else {
                    assert!(matches!(
                        raw_error(answer),
                        ErrorType::UploadSessionConflict
                    ));
                }

                let after = stored_session(&db, &session.id).await;
                assert_eq!(after.parts["1"].etag, "committed");
                assert_eq!(after.parts["1"].sha256, sha256_hex(committed));
                assert!(after.in_flight.is_empty());
                assert!(after.intents.is_empty());
                drop_upload(&session).await;
            }

            let session = raw_session(&db, 100, 40).await;
            let (reached, resume) = gate_after_claim();
            let (answer, ()) = tokio::join!(gated_put(&db, &session.id, &body), async {
                reached.await.expect("the PUT reached its claim");
                assert!(db.set_upload_session_aborted(&session.id).await.unwrap());
                resume.send(()).unwrap();
            });
            assert!(matches!(raw_error(answer), ErrorType::NotFound));
            assert!(stored_session(&db, &session.id).await.parts.is_empty());
            drop_upload(&session).await;
        })
        .await;
    }

    /// A raw PUT whose claim is refused reads the session again: a part
    /// recorded meanwhile answers by its SHA-256, a live claim on an
    /// unrecorded part is the 409 it was, and a session that left `Pending`
    /// answers as it did (404 aborted, 409 otherwise).
    #[tokio::test]
    async fn refused_raw_claim_answers_by_recorded_part() {
        with_db(true, |db| async move {
            // The row as a PUT read it before anything below happened
            let session = raw_session(&db, 100, 40).await;
            let body = pseudo_random(40, 91);
            let other = pseudo_random(40, 92);

            put_raw(&db, &session.id, 1, &body).await.unwrap();
            // A second PUT of the recorded part, in flight
            for part_key in ["1", "2"] {
                assert!(db
                    .try_claim_upload_part(
                        &session.id,
                        part_key,
                        Timestamp::now_utc(),
                        live_cutoff(),
                        None,
                    )
                    .await
                    .unwrap()
                    .is_some());
            }

            store_raw_part(&db, &session, 1, &Bytes::from(body.clone()))
                .await
                .unwrap();
            assert!(matches!(
                raw_error(store_raw_part(&db, &session, 1, &Bytes::from(other.clone())).await),
                ErrorType::UploadSessionConflict
            ));
            assert!(matches!(
                raw_error(store_raw_part(&db, &session, 2, &Bytes::from(body.clone())).await),
                ErrorType::UploadSessionConflict
            ));
            assert_eq!(
                stored_part(&session, 2).await,
                revolt_files::ListedPart::Absent
            );

            // Aborted underneath: the abort's 404, recorded part or not
            assert!(db.set_upload_session_aborted(&session.id).await.unwrap());
            for part_number in [1, 2] {
                assert!(matches!(
                    raw_error(
                        store_raw_part(&db, &session, part_number, &Bytes::from(body.clone()))
                            .await
                    ),
                    ErrorType::NotFound
                ));
            }
            drop_upload(&session).await;

            // Completing underneath: a 409
            let session = raw_session(&db, 100, 40).await;
            assert!(db
                .begin_upload_session_complete(&session.id, &session.id)
                .await
                .unwrap()
                .is_some());
            assert!(matches!(
                raw_error(store_raw_part(&db, &session, 1, &Bytes::from(body.clone())).await),
                ErrorType::UploadSessionConflict
            ));
            drop_upload(&session).await;
        })
        .await;
    }

    fn listed(part_number: i32, size: i64, raw_e_tag: &str) -> revolt_files::S3Part {
        revolt_files::S3Part {
            part_number,
            size,
            e_tag: revolt_files::normalize_etag(raw_e_tag).to_owned(),
            raw_e_tag: raw_e_tag.to_owned(),
        }
    }

    /// The verdict over a listing, with no store: count, part numbers,
    /// sizes and ETags all have to be the record's; quotes do not count
    #[test]
    fn listing_verdict_needs_every_part_to_be_the_record() {
        let mut session = raw_row(100, 40);
        for (part_number, size, etag) in [(1, 40, "\"aa\""), (2, 40, "bb"), (3, 20, "\"cc\"")] {
            session.parts.insert(
                UploadSession::part_key(part_number),
                UploadPartRecord {
                    size,
                    etag: etag.to_string(),
                    sha256: String::new(),
                },
            );
        }

        let whole = vec![listed(1, 40, "aa"), listed(2, 40, "\"bb\""), listed(3, 20, "\"cc\"")];
        assert_eq!(listing_verdict(&session, &whole), ListingVerdict::Match);

        let cases: Vec<(&str, Vec<revolt_files::S3Part>)> = vec![
            ("nothing listed", vec![]),
            ("a part short", whole[..2].to_vec()),
            (
                "a part over",
                [whole.clone(), vec![listed(4, 20, "dd")]].concat(),
            ),
            (
                "another size",
                vec![whole[0].clone(), whole[1].clone(), listed(3, 21, "cc")],
            ),
            (
                "another etag",
                vec![whole[0].clone(), listed(2, 40, "bc"), whole[2].clone()],
            ),
            (
                "another hex case",
                vec![listed(1, 40, "AA"), whole[1].clone(), whole[2].clone()],
            ),
            (
                "a part listed twice",
                vec![whole[0].clone(), whole[0].clone(), whole[2].clone()],
            ),
            (
                "an unrecorded part number",
                vec![whole[0].clone(), whole[1].clone(), listed(4, 20, "cc")],
            ),
        ];
        for (case, listing) in cases {
            assert_eq!(
                listing_verdict(&session, &listing),
                ListingVerdict::Mismatch,
                "{case}"
            );
        }
    }

    /// `compare_listing` refuses a part set that is not complete, before
    /// any listing, a forced one included. The control: the forced answer
    /// does come back for a complete one.
    #[tokio::test]
    async fn compare_listing_refuses_an_incomplete_part_set() {
        let _fault = store_fault(StoreFault::Mismatch);
        let before = listings();

        assert_eq!(
            compare_listing(&recorded_row()).await.unwrap(),
            ListingVerdict::Mismatch
        );
        assert_eq!(listings(), before + 1);

        let mut short = recorded_row();
        short.parts.remove("2");
        let mut resized = recorded_row();
        resized.parts.get_mut("3").unwrap().size = 19;
        let mut over = recorded_row();
        let extra = over.parts["3"].clone();
        over.parts.insert("4".to_string(), extra);

        for (case, incomplete) in [
            ("nothing recorded", raw_row(100, 40)),
            ("a part short", short),
            ("a size that breaks the total", resized),
            ("a part over", over),
        ] {
            match compare_listing(&incomplete).await {
                Err(error) => assert!(
                    matches!(error.error_type, ErrorType::InternalError),
                    "{case}"
                ),
                Ok(verdict) => panic!("{case}: an incomplete part set was compared: {verdict:?}"),
            }
        }
        assert_eq!(listings(), before + 1, "a refused compare makes no listing");
    }

    /// A store error and an upload the store does not know are different
    /// answers: the listing of a bucket the store does not have fails
    /// (`Unavailable`), an aborted upload is `Gone`. The control: the same
    /// record matches while the upload is there.
    #[tokio::test]
    async fn compare_listing_tells_a_store_error_from_a_gone_upload() {
        with_db(true, |db| async move {
            let session = raw_session(&db, 100, 100).await;
            put_raw(&db, &session.id, 1, &pseudo_random(100, 121))
                .await
                .unwrap();
            let recorded = stored_session(&db, &session.id).await;
            assert_eq!(
                compare_listing(&recorded).await.unwrap(),
                ListingVerdict::Match
            );

            let mut elsewhere = recorded.clone();
            elsewhere.bucket_id = "autumn-upload-tests-no-such-bucket".to_string();
            assert_eq!(
                compare_listing(&elsewhere).await.unwrap(),
                ListingVerdict::Unavailable
            );
            // The failure was the store's: the upload is still there
            assert_eq!(
                compare_listing(&recorded).await.unwrap(),
                ListingVerdict::Match
            );

            revolt_files::abort_multipart_in_s3(
                &session.bucket_id,
                &session.path,
                &session.s3_upload_id,
            )
            .await
            .unwrap();
            assert_eq!(
                compare_listing(&recorded).await.unwrap(),
                ListingVerdict::Gone
            );
            assert_eq!(
                compare_listing(&elsewhere).await.unwrap(),
                ListingVerdict::Unavailable
            );
        })
        .await;
    }

    /// `compare_listing` against the real store: parts written through the
    /// proxied PUT match their records; another ETag, other bytes, another
    /// size and a part the record lacks are each a mismatch; a part set
    /// that is not complete is refused; an upload the store no longer knows
    /// is `Gone`, never a mismatch.
    #[tokio::test]
    async fn compare_listing_follows_the_store() {
        with_db(true, |db| async move {
            let session = raw_session(&db, 100, 40).await;
            let bodies = [
                pseudo_random(40, 101),
                pseudo_random(40, 102),
                pseudo_random(20, 103),
            ];
            for (index, body) in bodies.iter().enumerate() {
                put_raw(&db, &session.id, index as i32 + 1, body)
                    .await
                    .unwrap();
            }
            let recorded = stored_session(&db, &session.id).await;
            assert!(recorded.is_part_set_complete());

            let before = listings();
            assert_eq!(
                compare_listing(&recorded).await.unwrap(),
                ListingVerdict::Match
            );
            assert_eq!(listings(), before + 1);

            // The record in the other quoting matches all the same
            let mut requoted = recorded.clone();
            for record in requoted.parts.values_mut() {
                let bare = revolt_files::normalize_etag(&record.etag).to_owned();
                record.etag = if record.etag == bare {
                    format!("\"{bare}\"")
                } else {
                    bare
                };
            }
            assert_eq!(
                compare_listing(&requoted).await.unwrap(),
                ListingVerdict::Match
            );

            // A record that says another ETag
            let mut retagged = recorded.clone();
            retagged.parts.get_mut("2").unwrap().etag = md5_hex(b"other");
            assert_eq!(
                compare_listing(&retagged).await.unwrap(),
                ListingVerdict::Mismatch
            );

            // A part set that is not complete is refused, not compared: a
            // record over, a record short, a size that breaks the total
            let mut over = recorded.clone();
            over.parts
                .insert("4".to_string(), recorded.parts["3"].clone());
            let mut short = recorded.clone();
            short.parts.remove("3");
            let mut resized = recorded.clone();
            resized.parts.get_mut("3").unwrap().size = 21;
            let asked = listings();
            for incomplete in [&over, &short, &resized] {
                let Err(error) = compare_listing(incomplete).await else {
                    panic!("an incomplete part set was compared");
                };
                assert!(matches!(error.error_type, ErrorType::InternalError));
            }
            assert_eq!(listings(), asked, "a refused compare makes no listing");

            // Another size in the store, under a record that still adds up
            revolt_files::upload_part_to_s3(
                &session.bucket_id,
                &session.path,
                &session.s3_upload_id,
                3,
                pseudo_random(21, 106),
            )
            .await
            .unwrap();
            assert_eq!(
                compare_listing(&recorded).await.unwrap(),
                ListingVerdict::Mismatch
            );
            revolt_files::upload_part_to_s3(
                &session.bucket_id,
                &session.path,
                &session.s3_upload_id,
                3,
                bodies[2].clone(),
            )
            .await
            .unwrap();
            assert_eq!(
                compare_listing(&recorded).await.unwrap(),
                ListingVerdict::Match
            );

            // Other bytes of the same size written over part 2 in the store
            revolt_files::upload_part_to_s3(
                &session.bucket_id,
                &session.path,
                &session.s3_upload_id,
                2,
                pseudo_random(40, 104),
            )
            .await
            .unwrap();
            assert_eq!(
                compare_listing(&recorded).await.unwrap(),
                ListingVerdict::Mismatch
            );
            // The recorded bytes again: a match again
            revolt_files::upload_part_to_s3(
                &session.bucket_id,
                &session.path,
                &session.s3_upload_id,
                2,
                bodies[1].clone(),
            )
            .await
            .unwrap();
            assert_eq!(
                compare_listing(&recorded).await.unwrap(),
                ListingVerdict::Match
            );

            // A part in the store that the record does not have
            revolt_files::upload_part_to_s3(
                &session.bucket_id,
                &session.path,
                &session.s3_upload_id,
                4,
                pseudo_random(20, 107),
            )
            .await
            .unwrap();
            assert_eq!(
                compare_listing(&recorded).await.unwrap(),
                ListingVerdict::Mismatch
            );

            // The upload dropped (an abort): gone, and not a mismatch
            revolt_files::abort_multipart_in_s3(
                &session.bucket_id,
                &session.path,
                &session.s3_upload_id,
            )
            .await
            .unwrap();
            assert_eq!(
                compare_listing(&recorded).await.unwrap(),
                ListingVerdict::Gone
            );

            // A plaintext session is never compared
            let plaintext = recorded_session(&test_user(), 105);
            let Err(error) = compare_listing(&plaintext).await else {
                panic!("a plaintext session has no listing compare");
            };
            assert!(matches!(error.error_type, ErrorType::InternalError));
        })
        .await;
    }

    /// `stored_size` is the size of the assembled object, `None` before
    /// there is one. Once assembled the store no longer knows the upload,
    /// so a listing is `Gone`.
    #[tokio::test]
    async fn stored_size_reads_the_assembled_object() {
        with_db(true, |db| async move {
            let session = raw_session(&db, 100, 100).await;
            assert_eq!(stored_size(&session).await.unwrap(), None);

            put_raw(&db, &session.id, 1, &pseudo_random(100, 111))
                .await
                .unwrap();
            let recorded = stored_session(&db, &session.id).await;
            assert_eq!(stored_size(&recorded).await.unwrap(), None);
            assert_eq!(
                compare_listing(&recorded).await.unwrap(),
                ListingVerdict::Match
            );

            assemble_once(&recorded).await.unwrap();
            assert_eq!(stored_size(&recorded).await.unwrap(), Some(100));
            assert_eq!(
                compare_listing(&recorded).await.unwrap(),
                ListingVerdict::Gone
            );

            let _ = revolt_files::delete_from_s3(&recorded.bucket_id, &recorded.path).await;
            assert_eq!(stored_size(&recorded).await.unwrap(), None);
        })
        .await;
    }

    /// The fault hook forces a verdict or a size on this thread until its
    /// guard is dropped, and a forced listing is counted like a real one.
    /// Nothing here reaches the store.
    #[tokio::test]
    async fn store_fault_forces_a_verdict_or_a_size() {
        let session = recorded_row();
        let before = listings();

        {
            let _fault = store_fault(StoreFault::Unavailable);
            assert_eq!(
                compare_listing(&session).await.unwrap(),
                ListingVerdict::Unavailable
            );
        }
        assert!(LISTING_FAULT.with(Cell::get).is_none());

        {
            let _fault = store_fault(StoreFault::Gone);
            assert_eq!(
                compare_listing(&session).await.unwrap(),
                ListingVerdict::Gone
            );
        }
        assert!(LISTING_FAULT.with(Cell::get).is_none());

        {
            let _listing = store_fault(StoreFault::Mismatch);
            let _size = store_fault(StoreFault::Size(Some(7)));
            assert_eq!(
                compare_listing(&session).await.unwrap(),
                ListingVerdict::Mismatch
            );
            assert_eq!(stored_size(&session).await.unwrap(), Some(7));
        }
        assert!(LISTING_FAULT.with(Cell::get).is_none());
        assert!(SIZE_FAULT.with(Cell::get).is_none());
        assert_eq!(listings(), before + 3);

        {
            let _fault = store_fault(StoreFault::Size(None));
            assert_eq!(stored_size(&session).await.unwrap(), None);
            // A size fault forces no listing answer
            assert!(LISTING_FAULT.with(Cell::get).is_none());
        }
        assert!(SIZE_FAULT.with(Cell::get).is_none());
    }
}
