//! Chunked uploads of protected-channel files (Phase 4 slice 2; design
//! 7.7.17, contract 2.8).
//!
//! A file too large for the one-shot route (`protected_blobs.rs`) goes up as
//! a session of the `ProtectedChannel` kind: the full declared ciphertext is
//! reserved against the channel at create, the parts are stored raw (the
//! client already encrypted them) at the reserved row's path, and complete
//! assembles them there and marks the row `Uploaded`. The server sees
//! ciphertext and its length, nothing else: no name, no type, no key.
//!
//! Every route runs the protected file routes' own check order on the
//! channel in the path BEFORE the session is read, and every access,
//! ownership, kind or channel miss answers the same 404.
//!
//! The reservation lives while `reserved_until` is not past. Create and
//! every well-formed part move it to `min(now + idle window, expires +
//! grace)` (a part of the wrong index or size is not activity); complete
//! moves it to `now + complete budget + grace` BEFORE anything is assembled
//! or committed (N3), so the reconciler's idle pass, which takes a row only
//! through its own compare-and-set on the same field, can never take a row
//! a complete is working on, and a complete that lost the row answers 404
//! without leaving an object.
//!
//! Slice 3b: while `upload_transfer` says `direct`, a part of a caller in
//! the audience (`transfer_for`) may also go straight to the store. The
//! part link route records the part's declared hashes as an intent and
//! signs one UploadPart request for exactly those; the commit route reads
//! the stored part back and records it. A link is not activity and never
//! moves the reservation; a commit is and does.
//! Complete compares the store's part listing with the recorded parts
//! before it begins, and the assembled object's length with the declared
//! one before it commits the row.

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{prelude::BASE64_STANDARD, Engine};
use revolt_config::{
    ae2a_ciphertext_len, config, E2eeAttachmentFeatures, E2eeAttachmentTier, TransferMode,
    E2EE_FREE_SELF_ABORTS_PER_DAY, E2EE_ONE_SHOT_PLAINTEXT_BOUNDARY,
};
use revolt_database::{
    iso8601_timestamp::{Duration, Timestamp},
    protected_slot_allowance, release_day, Database, ProtectedBlobDeletedReason,
    ProtectedBlobState, ProtectedChannelBlob, Session, UploadPartRecord, UploadSession,
    UploadSessionKind, UploadSessionState, User, UPLOAD_PART_CLAIM_TTL_MINUTES,
};
use revolt_files::{LinkOp, LinkRoute, LinkSigner, ListedPart};
use revolt_result::{create_error, Error, ErrorType, Result};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    e2ee_egress::store_now,
    protected_blobs::{
        authorize, entitlement_allows_files, flag_gate, not_found, or_miss, refuse_if_resecuring,
        release_reservation, require_send_with_files, reservation_refusal, LiveAccess,
        ProtectedBlobUploadResponse, Settings,
    },
    upload::{
        assemble_once, compare_listing, complete_budget_open, fetch_device_owned_session,
        store_raw_part, stored_size, CreateUploadResponse, ListingVerdict,
        MAX_ACTIVE_SESSIONS_PER_USER,
    },
};

/// m1: a chunked upload must declare more than the ciphertext of the largest
/// one-shot file (90_001_388 bytes); anything up to that takes the one-shot
/// route
pub const CHUNKED_FLOOR: u64 = ae2a_ciphertext_len(E2EE_ONE_SHOT_PLAINTEXT_BOUNDARY);

/// Request body for `create`. No name and no type: both ride inside the
/// encrypted envelope.
#[derive(Deserialize, Debug, ToSchema)]
pub struct ProtectedCreateUploadPayload {
    /// Exact ciphertext length of the whole file in bytes
    pub total_size: i64,
}

/// Session status, the client's resume source of truth
#[derive(Serialize, Debug, ToSchema)]
pub struct ProtectedUploadSessionStatus {
    pub state: &'static str,
    pub chunk_size: i64,
    pub total_size: i64,
    pub total_parts: i64,
    /// Part numbers already recorded (upload the rest)
    pub parts: Vec<i32>,
    /// Part numbers a link was signed for and that are not recorded yet:
    /// ask for the same link again, or commit
    pub intents: Vec<u32>,
    pub expires_at: String,
    /// The blob id to list in the message's `blob_ids`, once `Completed`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob_id: Option<String>,
}

/// Request body for a part link: the hashes of the part the link is for.
/// The store refuses a PUT of any other bytes.
#[derive(Deserialize, Debug, ToSchema)]
pub struct ProtectedPartLinkPayload {
    /// MD5 of the part, standard base64
    pub md5: String,
    /// SHA-256 of the part, lowercase hex
    pub sha256: String,
}

/// Answer of a part link: the link and its lifetime, or `recorded` for a
/// part that is already stored with the same SHA-256. No `Debug`: the link
/// is a bearer credential until it expires.
#[derive(Serialize, ToSchema)]
pub struct ProtectedPartLinkResponse {
    /// PUT the part here with `Content-Length`, `Content-MD5` (base64) and
    /// `x-amz-content-sha256` (hex), and no other checksum header
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Seconds the link is good for
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u32>,
    /// The part is already recorded: nothing to send
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded: Option<bool>,
}

/// What the chunked routes read from the config
pub(crate) struct UploadSettings {
    /// The protected file routes' own settings: flags, bucket, quota
    pub(crate) files: Settings,
    /// Step 1c: `[features.e2ee_attachments]` switched on, loaded and valid
    pub(crate) chunked: bool,
    /// The block itself, for the tiers and the windows
    pub(crate) block: E2eeAttachmentFeatures,
    /// A declared length at or under this is refused (m1). `CHUNKED_FLOOR`;
    /// the tests use a smaller one so their uploads stay small.
    pub(crate) floor: u64,
    /// The store origin part links are signed for (`files.s3.endpoint`)
    pub(crate) endpoint: String,
    /// The store region part links are signed for (`files.s3.region`)
    pub(crate) region: String,
    /// Tier sizes (default, developer) in place of the block's, so the
    /// tests' uploads stay small: a block with tiers that small is not
    /// valid, and would read as off
    #[cfg(test)]
    pub(crate) test_max_bytes: Option<(u64, u64)>,
}

impl UploadSettings {
    async fn load() -> UploadSettings {
        let files = Settings::load().await;
        let config = config().await;
        UploadSettings::assemble(
            files,
            config.features.e2ee_attachments.clone(),
            config.files.s3.endpoint.clone(),
            config.files.s3.region.clone(),
        )
    }

    /// The settings over the block as the config holds it. The block is
    /// read through `for_autumn()`: a switch at `direct` without its
    /// signing credentials turns chunked uploads off (contract 10.2).
    fn assemble(
        files: Settings,
        block: E2eeAttachmentFeatures,
        endpoint: String,
        region: String,
    ) -> UploadSettings {
        let block = block.for_autumn();
        UploadSettings {
            files,
            chunked: block.is_enabled(),
            block,
            floor: CHUNKED_FLOOR,
            endpoint,
            region,
            #[cfg(test)]
            test_max_bytes: None,
        }
    }

    /// The caller's tier, read again on every step that checks it (m2)
    fn tier(&self, user_id: &str) -> E2eeAttachmentTier {
        #[cfg(test)]
        if let Some(sizes) = self.test_max_bytes {
            return tests::small_tier(&self.block, sizes, user_id);
        }

        self.block.tier_for(user_id)
    }
}

fn seconds(secs: u32) -> Duration {
    Duration::seconds(i64::from(secs))
}

/// Step 7: the declared ciphertext length, above the floor and within the
/// tier
fn declared_size(total_size: i64, floor: u64, tier: &E2eeAttachmentTier) -> Result<i64> {
    // A negative length is as short as a length can be
    let size = u64::try_from(total_size).unwrap_or(0);
    if size <= floor {
        return Err(create_error!(FileTooSmall));
    }
    if size > tier.max_ciphertext {
        return Err(too_large(tier));
    }

    Ok(total_size)
}

/// The tier refusal. `max` is the tier's CIPHERTEXT cap
/// (`tier.max_ciphertext`, the units `total_size` declares), never the
/// plaintext limit a client shows
fn too_large(tier: &E2eeAttachmentTier) -> Error {
    create_error!(FileTooLarge {
        max: usize::try_from(tier.max_ciphertext).unwrap_or(usize::MAX)
    })
}

/// m2: whether a session's declared length is over the caller's tier now
fn over_tier(total_size: i64, tier: &E2eeAttachmentTier) -> bool {
    u64::try_from(total_size).map_or(true, |size| size > tier.max_ciphertext)
}

/// OD-R5-12: the bytes an uploader's released chunked reservations may add
/// up to in one pool on one UTC day before the next create is refused
fn daily_release_cap(tier: &E2eeAttachmentTier) -> i64 {
    i64::try_from(tier.max_ciphertext).unwrap_or(i64::MAX)
}

/// N2, M3: where create and every part put `reserved_until`, the idle
/// window from now, cut to the session's expiry plus the grace
fn reservation_deadline(
    now: Timestamp,
    upload: &UploadSession,
    block: &E2eeAttachmentFeatures,
) -> Result<Timestamp> {
    let idle = now.checked_add(seconds(block.idle_window_secs));
    let last = upload
        .expires_at
        .checked_add(seconds(block.complete_grace_secs));
    match (idle, last) {
        (Some(idle), Some(last)) => Ok(if idle <= last { idle } else { last }),
        _ => Err(create_error!(InternalError)),
    }
}

/// N3, M4: where complete puts `reserved_until` before it assembles: the
/// budget and the grace from now, cut to the session's expiry plus the
/// grace. A fresh complete is refused after `expires_at - complete_budget`,
/// so the cut only ever shortens a late `Completing` re-entry.
fn completion_deadline(
    now: Timestamp,
    upload: &UploadSession,
    block: &E2eeAttachmentFeatures,
) -> Result<Timestamp> {
    let wanted = now
        .checked_add(seconds(block.complete_budget_secs))
        .and_then(|at| at.checked_add(seconds(block.complete_grace_secs)));
    let last = upload
        .expires_at
        .checked_add(seconds(block.complete_grace_secs));
    match (wanted, last) {
        (Some(wanted), Some(last)) => Ok(if wanted <= last { wanted } else { last }),
        _ => Err(create_error!(InternalError)),
    }
}

/// Whether a `Completing` session may still be re-entered at `now`: until
/// half the grace past its expiry, never after, as the DM kind's. The
/// reaper takes the session at `expires_at + grace`, and a re-entry that
/// late could still be assembling when its row is released and swept.
fn completing_reentry_open(upload: &UploadSession, now: Timestamp, grace_secs: u32) -> bool {
    match upload
        .expires_at
        .checked_add(Duration::seconds(i64::from(grace_secs / 2)))
    {
        Some(deadline) => now <= deadline,
        None => false,
    }
}

/// What a part link answers while uploads do not go direct for the caller,
/// or for a session the direct route cannot serve: the client uses the
/// proxied PUT
fn direct_off() -> Error {
    create_error!(FeatureDisabled {
        feature: "e2ee_direct".to_string()
    })
}

/// Whole seconds since the epoch, the clock links are signed on
fn unix_seconds(now: &Timestamp) -> i64 {
    now.duration_since(Timestamp::UNIX_EPOCH).whole_seconds()
}

/// A declared MD5, standard base64 of 16 bytes in its one canonical
/// spelling, as the lowercase hex the session holds and the store lists.
/// `None` for any other form.
fn md5_hex_of(md5_b64: &str) -> Option<String> {
    let digest = BASE64_STANDARD.decode(md5_b64).ok()?;
    if digest.len() != 16 || BASE64_STANDARD.encode(&digest) != md5_b64 {
        return None;
    }

    Some(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Whether a declared SHA-256 is 64 lowercase hex digits
fn is_sha256_hex(sha256: &str) -> bool {
    sha256.len() == 64
        && sha256
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// A session the calling device owns, bound to the channel in the path
struct OwnedUpload {
    access: LiveAccess,
    upload: UploadSession,
    /// The reserved row the session assembles into
    blob_id: String,
}

/// The front of every route but create: steps 1 and 1b, 1c unless
/// `check_chunked` is false (abort, m7), the caller's upload mode when
/// `transfer_gate` is set (the part link), 2 and 3 to 5 on the path's
/// channel, all before the session is read. Then the lookup: a session of
/// the calling device, of the `ProtectedChannel` kind, bound to the path's
/// channel (M2). Every miss of the lookup is the same 404 as an access miss.
#[allow(clippy::too_many_arguments)]
async fn owned_upload(
    db: &Database,
    user: &User,
    session: &Session,
    channel_id: &str,
    session_id: &str,
    settings: &UploadSettings,
    check_chunked: bool,
    transfer_gate: bool,
) -> Result<OwnedUpload> {
    // 1, 1b
    flag_gate(settings.files.e2ee_enabled, settings.files.attachments)?;

    // 1c (OQ-2: the one 404)
    if check_chunked && !settings.chunked {
        return Err(not_found());
    }

    // The part link only: uploads go direct for the caller, or the client is
    // told to use the proxied PUT. Before the device, the channel or the
    // session is read.
    if transfer_gate && settings.block.transfer_for(&user.id).upload != TransferMode::Direct {
        return Err(direct_off());
    }

    // 2 to 5
    let (device_id, access) = authorize(db, user, session, channel_id).await?;

    // The lookup
    let upload = or_miss(fetch_device_owned_session(db, session_id, &user.id, &device_id).await)?;
    let blob_id = match &upload.kind {
        UploadSessionKind::ProtectedChannel {
            channel_id: bound,
            blob_id,
            ..
        } if bound == access.channel.id() && upload.is_owned_by_device(&user.id, &device_id) => {
            blob_id.clone()
        }
        _ => return Err(not_found()),
    };

    Ok(OwnedUpload {
        access,
        upload,
        blob_id,
    })
}

/// Abort a session's multipart upload, best effort: the session sweep and
/// the orphan-multipart sweep abort what is left
async fn abort_multipart(upload: &UploadSession) {
    if let Err(error) =
        revolt_files::abort_multipart_in_s3(&upload.bucket_id, &upload.path, &upload.s3_upload_id)
            .await
    {
        tracing::warn!(
            "failed to abort the multipart upload of session {}: {error:?}",
            upload.id
        );
    }
}

/// Release a session's row `Deleted { Aborted }`, if it is still a
/// reservation: never an uploaded or attached file, and never a held row.
/// Not charged to the daily release counter (OQ-5).
async fn release_reserved_row(db: &Database, channel_id: &str, blob_id: &str) -> Result<()> {
    let row = match db.fetch_protected_blob(channel_id, blob_id).await {
        Ok(row) => row,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => return Ok(()),
        Err(error) => return Err(error),
    };
    if row.state != ProtectedBlobState::Reserved || row.held {
        return Ok(());
    }

    match db
        .mark_protected_blob_deleted(blob_id, ProtectedBlobDeletedReason::Aborted)
        .await
    {
        Ok(()) => Ok(()),
        // A claim or a hold landed first, or the row went: nothing of this
        // session's is left to release
        Err(error)
            if matches!(
                error.error_type,
                ErrorType::NotFound | ErrorType::ProtectedBlobInvalid
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// HOLD-LOOP: the uploader's own abort of a session's reserved row, counted
/// against the uploader's UTC day `day` in the row's pool. One driver
/// call, one transaction: the row goes `Deleted { Aborted }`, its bytes
/// leave `reserved` and the abort is counted together, so a reservation is
/// never given back uncounted. Past the day's free aborts the row's size
/// goes to the daily release counter create reads at step 7a.
///
/// `Ok` as well when nothing of the session's is left to release (the row
/// was released or taken by the idle pass already, or is held); that is
/// not counted. A row or a counter the driver cannot read changes nothing
/// and is `InternalError` here: the reservation is still held, so the
/// abort must not answer 204. Only the session's own device gets this far;
/// every other caller had the 404 before the session was read.
async fn self_abort_reserved_row(
    db: &Database,
    channel_id: &str,
    upload: &UploadSession,
    blob_id: &str,
    day: i32,
) -> Result<()> {
    match db
        .self_abort_chunked_protected_reservation(blob_id, day, E2EE_FREE_SELF_ABORTS_PER_DAY)
        .await
    {
        Ok(_) => Ok(()),
        Err(error) => {
            tracing::error!(
                "PROTECTED_SELF_ABORT_FAILED session={} blob={blob_id} channel={channel_id} \
                 day={day}: the reservation is still held: {error:?}",
                upload.id
            );
            Err(create_error!(InternalError))
        }
    }
}

/// What `give_up` does with the session's reserved row
#[derive(Clone, Copy, Debug)]
enum RowRelease {
    /// Nothing: the row is already lost (a part or a complete could not
    /// extend it), and the idle pass or the release that took it charges it
    Keep,
    /// Released uncharged: the server refused the upload (m4, OQ-5)
    Uncharged,
    /// Released as the uploader's own abort, counted against the UTC day
    /// `day` (HOLD-LOOP)
    SelfAbort { day: i32 },
}

/// Give an upload up: flip the session `Aborted` (no part records after
/// this), abort its multipart upload, then release its reserved row as
/// `release` says. A session already `Aborted` goes through the same steps
/// again, so a repeated abort finishes one that was cut short; a row
/// already released is not released or counted twice. `false`, with nothing
/// done, for a session that is completing or complete.
///
/// Runs in its own task: a client that goes away cannot stop it half way.
async fn give_up(
    db: &Database,
    upload: &UploadSession,
    blob_id: &str,
    release: RowRelease,
) -> Result<bool> {
    let task = tokio::spawn(give_up_steps(
        db.clone(),
        upload.clone(),
        blob_id.to_string(),
        release,
    ));

    match task.await {
        Ok(result) => result,
        Err(error) => {
            tracing::error!("giving up a protected upload failed: {error}");
            Err(create_error!(InternalError))
        }
    }
}

/// The steps of `give_up`, in the order given there
async fn give_up_steps(
    db: Database,
    upload: UploadSession,
    blob_id: String,
    release: RowRelease,
) -> Result<bool> {
    if !db.set_upload_session_aborted(&upload.id).await? {
        let current = or_miss(db.fetch_upload_session(&upload.id).await)?;
        if current.state != UploadSessionState::Aborted {
            return Ok(false);
        }
    }

    abort_multipart(&upload).await;

    if matches!(release, RowRelease::Keep) {
        return Ok(true);
    }
    let UploadSessionKind::ProtectedChannel { channel_id, .. } = &upload.kind else {
        return Err(create_error!(InternalError));
    };
    match release {
        RowRelease::Keep => {}
        RowRelease::Uncharged => release_reserved_row(&db, channel_id, &blob_id).await?,
        RowRelease::SelfAbort { day } => {
            self_abort_reserved_row(&db, channel_id, &upload, &blob_id, day).await?
        }
    }

    Ok(true)
}

/// End a `Pending` upload whose stored parts are not what was declared,
/// as the uploader's own abort counted against the UTC day `day`. The
/// session is flipped by a compare-and-set on `Pending`, and only the
/// request whose write flipped it aborts the multipart upload and releases
/// the row. `false`, with nothing done and nothing counted, when the
/// session was no longer `Pending`: the caller reads it again.
///
/// Runs in its own task, as `give_up` does.
async fn end_charged(
    db: &Database,
    upload: &UploadSession,
    blob_id: &str,
    day: i32,
) -> Result<bool> {
    let task = tokio::spawn(end_charged_steps(
        db.clone(),
        upload.clone(),
        blob_id.to_string(),
        day,
    ));

    match task.await {
        Ok(result) => result,
        Err(error) => {
            tracing::error!("ending a protected upload failed: {error}");
            Err(create_error!(InternalError))
        }
    }
}

/// The steps of `end_charged`, in the order given there
async fn end_charged_steps(
    db: Database,
    upload: UploadSession,
    blob_id: String,
    day: i32,
) -> Result<bool> {
    let flipped = db.set_upload_session_aborted(&upload.id).await?;
    if !flipped {
        return Ok(false);
    }

    abort_multipart(&upload).await;

    let UploadSessionKind::ProtectedChannel { channel_id, .. } = &upload.kind else {
        return Err(create_error!(InternalError));
    };
    self_abort_reserved_row(&db, channel_id, &upload, &blob_id, day).await?;

    Ok(true)
}

/// Steps 8 and 9 of create: reserve the row (pool and share, checked
/// atomically by the driver), open the multipart upload, store the
/// session. Any failure after the reservation gives it back.
async fn reserve_and_open(
    db: Database,
    blob: ProtectedChannelBlob,
    mut upload: UploadSession,
    allowance: i64,
    max_share_pct: u8,
) -> Result<UploadSession> {
    db.insert_protected_blob_reserved(&blob, allowance, max_share_pct)
        .await
        .map_err(reservation_refusal)?;

    match revolt_files::create_multipart_in_s3(&upload.bucket_id, &upload.path).await {
        Ok(upload_id) => upload.s3_upload_id = upload_id,
        Err(error) => {
            let _ = release_reservation(&db, &blob.id).await;
            return Err(error);
        }
    }
    if let Err(error) = db.insert_upload_session(&upload).await {
        abort_multipart(&upload).await;
        let _ = release_reservation(&db, &blob.id).await;
        return Err(error);
    }

    Ok(upload)
}

/// Create, behind its extractors
#[allow(clippy::too_many_arguments)]
async fn create(
    db: &Database,
    user: &User,
    session: &Session,
    channel_id: &str,
    total_size: i64,
    now: Timestamp,
    settings: &UploadSettings,
) -> Result<CreateUploadResponse> {
    // 1, 1b
    flag_gate(settings.files.e2ee_enabled, settings.files.attachments)?;

    // 1c (OQ-2: the one 404)
    if !settings.chunked {
        return Err(not_found());
    }

    // 2 to 5
    let (device_id, access) = authorize(db, user, session, channel_id).await?;

    // 5b
    require_send_with_files(db, user, &access.channel).await?;

    // 6, 6b
    let entitlement = db.fetch_channel_entitlement(access.channel.id()).await?;
    let entitlement = entitlement_allows_files(entitlement.as_ref())?;
    refuse_if_resecuring(&access.group)?;

    // 7. The floor (m1), then the tier
    let tier = settings.tier(&user.id);
    let size = declared_size(total_size, settings.floor, &tier)?;

    // 7a. A tier's worth of this uploader's reservations released in this
    // channel, or in its whole Protected server, today (OD-R5-12, OQ-5)
    let cap = daily_release_cap(&tier);
    let released = db
        .fetch_protected_pool_released_bytes(&access.pool, &user.id, release_day(&now))
        .await?;
    if released >= cap {
        return Err(create_error!(ProtectedStorageShareFull {
            used: released,
            max_share: cap
        }));
    }

    // 7b. The open-session cap, one for every kind
    if db.count_active_upload_sessions_for_user(&user.id).await? >= MAX_ACTIVE_SESSIONS_PER_USER {
        return Err(create_error!(TooManyUploadSessions {
            max: MAX_ACTIVE_SESSIONS_PER_USER as usize
        }));
    }

    // 8. The row to reserve, at the path the session assembles into
    let allowance =
        protected_slot_allowance(settings.files.storage_per_slot_bytes, entitlement.slot_cap)?;
    let channel_id = access.channel.id().to_string();
    let blob_id = ulid::Ulid::new().to_string();
    let upload = UploadSession::new_e2ee(
        user.id.clone(),
        UploadSessionKind::ProtectedChannel {
            channel_id: channel_id.clone(),
            server_id: access.server_id.clone(),
            blob_id: blob_id.clone(),
            sender_device_id: device_id.clone(),
        },
        size,
        revolt_files::CHUNK_SIZE as i64,
        // 3b: chunked objects go to the chunked bucket
        settings.files.chunked_bucket_id.clone(),
        Duration::hours(i64::from(tier.session_ttl_hours)),
    );
    let blob = ProtectedChannelBlob {
        id: blob_id.clone(),
        channel_id: channel_id.clone(),
        server_id: access.server_id.clone(),
        uploader_user_id: user.id.clone(),
        uploader_device_id: device_id,
        size,
        bucket_id: settings.files.chunked_bucket_id.clone(),
        path: ProtectedChannelBlob::object_path(&channel_id, &blob_id),
        chunked: true,
        state: ProtectedBlobState::Reserved,
        message_id: None,
        deleted_reason: None,
        held: false,
        reserved_until: Some(reservation_deadline(now, &upload, &settings.block)?),
        created_at: now,
        updated_at: now,
        pool: access.pool.blob_pool(),
    };
    if upload.path != blob.path {
        return Err(create_error!(InternalError));
    }

    // 8, 9. In their own task: a client that goes away cannot leave a
    // reservation behind without its session
    let task = tokio::spawn(reserve_and_open(
        db.clone(),
        blob,
        upload,
        allowance,
        settings.files.storage_max_share_pct,
    ));

    let upload = match task.await {
        Ok(result) => result?,
        Err(error) => {
            tracing::error!("protected upload {blob_id} create task failed: {error}");
            let _ = release_reservation(db, &blob_id).await;
            return Err(create_error!(InternalError));
        }
    };

    Ok(CreateUploadResponse {
        chunk_size: upload.chunk_size,
        total_parts: upload.total_parts(),
        expires_at: upload.expires_at.format().to_string(),
        session_id: upload.id,
    })
}

/// Status, behind its extractors
async fn status(
    db: &Database,
    user: &User,
    session: &Session,
    channel_id: &str,
    session_id: &str,
    settings: &UploadSettings,
) -> Result<ProtectedUploadSessionStatus> {
    let OwnedUpload { upload, .. } = owned_upload(
        db, user, session, channel_id, session_id, settings, true, false,
    )
    .await?;

    let mut parts: Vec<i32> = upload
        .parts
        .keys()
        .filter_map(|key| key.parse().ok())
        .collect();
    parts.sort_unstable();

    Ok(ProtectedUploadSessionStatus {
        state: upload.state.as_variant_str(),
        chunk_size: upload.chunk_size,
        total_size: upload.total_size,
        total_parts: upload.total_parts(),
        parts,
        // Numbers only: the declared hashes stay on the server
        intents: upload.open_intents(),
        expires_at: upload.expires_at.format().to_string(),
        blob_id: upload.file_id,
    })
}

/// What a part answers when the store refused it: a session given up
/// meanwhile (a racing abort; the store says NoSuchUpload) is the 404,
/// anything else is the store's own error
async fn part_failure(db: &Database, upload_id: &str, error: Error) -> Error {
    match db.fetch_upload_session(upload_id).await {
        Ok(current) if current.state == UploadSessionState::Aborted => not_found(),
        Err(read) if matches!(read.error_type, ErrorType::NotFound) => not_found(),
        _ => error,
    }
}

/// Part, behind its extractors
#[allow(clippy::too_many_arguments)]
async fn part(
    db: &Database,
    user: &User,
    session: &Session,
    channel_id: &str,
    session_id: &str,
    part_number: i32,
    body: &Bytes,
    now: Timestamp,
    settings: &UploadSettings,
) -> Result<()> {
    let OwnedUpload {
        upload, blob_id, ..
    } = owned_upload(
        db, user, session, channel_id, session_id, settings, true, false,
    )
    .await?;

    // Open for parts, and not inside the complete budget (M4)
    if upload.state != UploadSessionState::Pending
        || !complete_budget_open(&upload, now, settings.block.complete_budget_secs)
    {
        return Err(not_found());
    }

    // The index and the exact size before anything moves: a PUT the
    // session can never hold is not activity, so it never extends the
    // reservation (the store checks again)
    if upload.expected_part_size(part_number) != Some(body.len() as i64) {
        return Err(create_error!(InvalidOperation));
    }

    // M3: every part keeps the reservation alive. A row the idle pass (or
    // a release) took first is lost: the upload is given up.
    let until = reservation_deadline(now, &upload, &settings.block)?;
    if !db
        .extend_protected_blob_reservation(&blob_id, now, until)
        .await?
    {
        let _ = give_up(db, &upload, &blob_id, RowRelease::Keep).await;
        return Err(not_found());
    }

    // m2: the tier is read again; m4: a refusal gives the row back
    let tier = settings.tier(&user.id);
    if over_tier(upload.total_size, &tier) {
        let _ = give_up(db, &upload, &blob_id, RowRelease::Uncharged).await;
        return Err(too_large(&tier));
    }

    // Exact size, idempotent for identical bytes, stored raw
    if let Err(error) = store_raw_part(db, &upload, part_number, body).await {
        return Err(part_failure(db, &upload.id, error).await);
    }

    Ok(())
}

/// The credential part links are signed with: the upload signing key, never
/// the download one and never the store credential of the proxied routes
fn upload_signer(settings: &UploadSettings) -> LinkSigner {
    LinkSigner::new(
        settings.endpoint.as_str(),
        settings.region.as_str(),
        settings.block.upload_signing_key_id.as_str(),
        settings.block.upload_signing_secret.as_str(),
    )
}

/// The link answer for a part that is already recorded: nothing to send
/// when it was recorded with the declared SHA-256, a 409 otherwise
fn recorded_link_answer(
    recorded: &UploadPartRecord,
    sha256: &str,
) -> Result<ProtectedPartLinkResponse> {
    if recorded.sha256 == sha256 {
        Ok(ProtectedPartLinkResponse {
            url: None,
            expires_in: None,
            recorded: Some(true),
        })
    } else {
        Err(create_error!(UploadSessionConflict))
    }
}

/// Part link, behind its extractors (contract 2.7). The part's declared
/// hashes are held as an intent, and one UploadPart request for exactly
/// that part, length and those hashes is signed. A link is not activity:
/// the reservation does not move.
#[allow(clippy::too_many_arguments)]
async fn part_link(
    db: &Database,
    user: &User,
    session: &Session,
    channel_id: &str,
    session_id: &str,
    part_number: i32,
    payload: &ProtectedPartLinkPayload,
    now: Timestamp,
    settings: &UploadSettings,
) -> Result<ProtectedPartLinkResponse> {
    // 1, 2. The gates, the transfer switch among them, then the lookup
    let OwnedUpload {
        access,
        upload,
        blob_id,
    } = owned_upload(
        db, user, session, channel_id, session_id, settings, true, true,
    )
    .await?;
    let channel_id = access.channel.id();

    // 3. Open for parts, and not inside the complete budget (M4)
    if upload.state != UploadSessionState::Pending
        || !complete_budget_open(&upload, now, settings.block.complete_budget_secs)
    {
        return Err(not_found());
    }

    // 4. m2: the tier is read again; m4: a refusal gives the row back
    let tier = settings.tier(&user.id);
    if over_tier(upload.total_size, &tier) {
        let _ = give_up(db, &upload, &blob_id, RowRelease::Uncharged).await;
        return Err(too_large(&tier));
    }

    // 5. The index, then the forms of the declared hashes. The MD5 is
    // turned into the session's form here, once.
    let size = upload
        .expected_part_size(part_number)
        .and_then(|size| u64::try_from(size).ok())
        .ok_or_else(|| create_error!(InvalidOperation))?;
    let md5 = md5_hex_of(&payload.md5).ok_or_else(|| create_error!(InvalidOperation))?;
    if !is_sha256_hex(&payload.sha256) {
        return Err(create_error!(InvalidOperation));
    }

    // 6. The reservation is read, never extended. A row that is no longer
    // reserved is lost: the upload is given up.
    let reserved = match db.fetch_protected_blob(channel_id, &blob_id).await {
        Ok(row) => row.state == ProtectedBlobState::Reserved,
        Err(error) if matches!(error.error_type, ErrorType::NotFound) => false,
        Err(error) => return Err(error),
    };
    if !reserved {
        let _ = give_up(db, &upload, &blob_id, RowRelease::Keep).await;
        return Err(not_found());
    }

    // 7. Only objects in the chunked bucket are signed for
    if upload.bucket_id != settings.files.chunked_bucket_id {
        return Err(direct_off());
    }

    // 8. A recorded part needs no link
    let part_key = UploadSession::part_key(part_number);
    if let Some(recorded) = upload.parts.get(&part_key) {
        return recorded_link_answer(recorded, &payload.sha256);
    }

    // 9. The signing time first: a store clock too far off answers 500
    // before anything is written. Then the intent.
    let signed_at = store_now(unix_seconds(&now))?;
    let claim_cutoff = now
        .checked_sub(Duration::minutes(UPLOAD_PART_CLAIM_TTL_MINUTES))
        .ok_or_else(|| create_error!(InternalError))?;
    let declared = db
        .write_upload_part_intent(
            &upload.id,
            part_number,
            &md5,
            &payload.sha256,
            now,
            claim_cutoff,
        )
        .await?;
    if declared.is_none() {
        // Refused: recorded meanwhile, held by other hashes or by a live
        // PUT, the cap, or no longer open
        let current = or_miss(db.fetch_upload_session(&upload.id).await)?;
        if current.state != UploadSessionState::Pending {
            return Err(not_found());
        }
        return match current.parts.get(&part_key) {
            Some(recorded) => recorded_link_answer(recorded, &payload.sha256),
            None => Err(create_error!(UploadSessionConflict)),
        };
    }

    // 10. Signed for the chunked bucket and the session's own path
    let link = revolt_files::sign_e2ee_link(
        &upload_signer(settings),
        &settings.files.chunked_bucket_id,
        LinkRoute::Channel(channel_id),
        &blob_id,
        &upload.path,
        LinkOp::Part {
            upload_id: &upload.s3_upload_id,
            part_number,
            size,
            md5_b64: &payload.md5,
            sha256_hex: &payload.sha256,
        },
        settings.block.link_ttl_secs,
        signed_at,
    )?;

    Ok(ProtectedPartLinkResponse {
        url: Some(link.expose().to_string()),
        expires_in: Some(settings.block.link_ttl_secs),
        recorded: None,
    })
}

/// The commit answer for a part that is already recorded: success while
/// the store still holds the recorded part, a 409 when it holds another or
/// none, the abort's 404 when the multipart upload is gone
async fn recorded_commit_answer(
    upload: &UploadSession,
    part_number: i32,
    recorded: &UploadPartRecord,
) -> Result<()> {
    let listed = revolt_files::list_part_in_s3(
        &upload.bucket_id,
        &upload.path,
        &upload.s3_upload_id,
        part_number,
    )
    .await?;

    match listed {
        ListedPart::Found(part) => {
            let listed_etag = revolt_files::normalize_etag(&part.raw_e_tag);
            if listed_etag == revolt_files::normalize_etag(&recorded.etag) {
                Ok(())
            } else {
                Err(create_error!(UploadSessionConflict))
            }
        }
        ListedPart::Absent => Err(create_error!(UploadSessionConflict)),
        ListedPart::NoSuchUpload => Err(not_found()),
    }
}

/// Commit, behind its extractors (contract 2.7): record a part the client
/// sent straight to the store, after reading it back. Open while
/// `upload_transfer` says `proxied`, and to a caller who is not in the
/// audience any more, so a link issued before the change can still be
/// finished.
#[allow(clippy::too_many_arguments)]
async fn commit_part(
    db: &Database,
    user: &User,
    session: &Session,
    channel_id: &str,
    session_id: &str,
    part_number: i32,
    now: Timestamp,
    settings: &UploadSettings,
) -> Result<()> {
    // 1. The part route's gates and lookup, its state rule and M4, the tier
    let OwnedUpload {
        upload, blob_id, ..
    } = owned_upload(
        db, user, session, channel_id, session_id, settings, true, false,
    )
    .await?;
    if upload.state != UploadSessionState::Pending
        || !complete_budget_open(&upload, now, settings.block.complete_budget_secs)
    {
        return Err(not_found());
    }
    let tier = settings.tier(&user.id);
    if over_tier(upload.total_size, &tier) {
        let _ = give_up(db, &upload, &blob_id, RowRelease::Uncharged).await;
        return Err(too_large(&tier));
    }

    // 2. A repeat: answered from the store
    let part_key = UploadSession::part_key(part_number);
    if let Some(recorded) = upload.parts.get(&part_key) {
        // A repeat is not activity: the reservation stays where it is
        return recorded_commit_answer(&upload, part_number, recorded).await;
    }

    // 3. Only a part a link was signed for
    let Some(intent) = upload.intents.get(&part_key) else {
        return Err(create_error!(InvalidOperation));
    };

    #[cfg(test)]
    tests::before_commit_lists().await;

    // 4. What the store holds for the part
    let listed = revolt_files::list_part_in_s3(
        &upload.bucket_id,
        &upload.path,
        &upload.s3_upload_id,
        part_number,
    )
    .await?;
    let part = match listed {
        ListedPart::Found(part) => part,
        // Not sent yet: the intent stays, nothing is charged
        ListedPart::Absent => return Err(create_error!(UploadIncomplete)),
        // Aborted underneath, as the proxied PUT answers it
        ListedPart::NoSuchUpload => return Err(not_found()),
    };

    // 5. The stored part is the declared one, or the upload ends, charged
    let same_size = upload.expected_part_size(part_number) == Some(part.size);
    let listed_etag = revolt_files::normalize_etag(&part.raw_e_tag);
    let same_etag = listed_etag == revolt_files::normalize_etag(&intent.md5);
    let part_fits = same_size && same_etag;
    if !part_fits {
        tracing::warn!(
            "E2EE_COMMIT_PART_MISMATCH session={} blob={blob_id} part={part_number} \
             stored_size={} same_size={same_size} same_etag={same_etag}",
            upload.id,
            part.size
        );
        // Not flipped by this request: it ended or completed meanwhile,
        // and either way the answer is the 404
        end_charged(db, &upload, &blob_id, release_day(&now)).await?;
        return Err(not_found());
    }

    // 6. M3: a committed part keeps the reservation alive, as a proxied
    // part does. A row the idle pass (or a release) took first is lost.
    let until = reservation_deadline(now, &upload, &settings.block)?;
    if !db
        .extend_protected_blob_reservation(&blob_id, now, until)
        .await?
    {
        let _ = give_up(db, &upload, &blob_id, RowRelease::Keep).await;
        return Err(not_found());
    }

    #[cfg(test)]
    tests::before_commit_records().await;

    // 7. The record: the ETag exactly as the store listed it, the declared
    // SHA-256. It never replaces a record and clears the part's claim.
    let record = UploadPartRecord {
        size: part.size,
        etag: part.raw_e_tag.clone(),
        sha256: intent.sha256.clone(),
    };
    let committed = db
        .commit_upload_part(
            &upload.id,
            part_number,
            &intent.md5,
            &intent.sha256,
            &record,
        )
        .await?;
    if committed {
        return Ok(());
    }

    // Refused: recorded meanwhile (step 2 again), or no longer open
    let current = or_miss(db.fetch_upload_session(&upload.id).await)?;
    if current.state != UploadSessionState::Pending {
        return Err(not_found());
    }
    match current.parts.get(&part_key) {
        Some(recorded) => recorded_commit_answer(&current, part_number, recorded).await,
        None => Err(create_error!(UploadSessionConflict)),
    }
}

/// The blob id of a `Completed` session
fn completed_id(upload: &UploadSession) -> Result<String> {
    upload
        .file_id
        .clone()
        .ok_or_else(|| create_error!(InternalError))
}

/// Mark the session `Completed` with its blob id; the row is committed
async fn finish(db: &Database, upload: &UploadSession, blob_id: &str) -> Result<String> {
    db.set_upload_session_completed(&upload.id, blob_id).await?;
    Ok(blob_id.to_string())
}

/// Release a reservation whose assembled object is not the declared
/// length: the row goes `Deleted { Aborted }` and its bytes are charged to
/// the uploader's release counter for the day of `now`
async fn release_charged(db: &Database, blob_id: &str, now: Timestamp) -> Result<bool> {
    db.release_chunked_protected_reservation(
        blob_id,
        ProtectedBlobDeletedReason::Aborted,
        release_day(&now),
    )
    .await
}

/// The size check of a `Completing` session, after its assembly and on
/// every entry: the object at the path is exactly the declared length, or
/// the row is never committed.
///
/// No object at all is a 500 that changes nothing; a retry assembles again.
/// Another length is a 500 that releases the reservation, charged. The
/// object is not deleted here (arm (c) deletes it with its `Deleted` row)
/// and the session is not touched: it stays `Completing` for the reaper.
async fn refuse_wrong_size(
    db: &Database,
    upload: &UploadSession,
    blob_id: &str,
    now: Timestamp,
) -> Result<()> {
    let Some(stored) = stored_size(upload).await? else {
        tracing::error!(
            "E2EE_COMPLETE_OBJECT_MISSING session={} blob={blob_id}: no object at the \
             path after the assembly",
            upload.id
        );
        return Err(create_error!(InternalError));
    };

    let size_matches = u64::try_from(upload.total_size).is_ok_and(|declared| declared == stored);
    if size_matches {
        return Ok(());
    }

    tracing::error!(
        "E2EE_COMPLETE_SIZE_MISMATCH session={} blob={blob_id} declared={} stored={stored}",
        upload.id,
        upload.total_size
    );
    // The session stays `Completing`: no state write here
    let released = release_charged(db, blob_id, now).await;
    if !matches!(released, Ok(true)) {
        tracing::error!(
            "E2EE_COMPLETE_SIZE_MISMATCH session={} blob={blob_id}: the reservation was \
             not released: {released:?}",
            upload.id
        );
    }

    Err(create_error!(InternalError))
}

/// Step 8 of a `Completing` session whose row was extended: assemble once
/// (an object already at the path is a retry after a crash and is kept),
/// check the object's length, commit the row, finish the session
async fn commit(
    db: &Database,
    upload: &UploadSession,
    blob_id: &str,
    now: Timestamp,
) -> Result<String> {
    assemble_once(upload).await?;

    // 3b: never a row over an object of another length
    refuse_wrong_size(db, upload, blob_id, now).await?;

    if let Err(error) = db.mark_protected_blob_uploaded(blob_id).await {
        // The row was released meanwhile (the access pass or the owner's
        // release). Its object is the sweep's: a chunked `Deleted` row waits
        // a day before arm (c) deletes the object at its path, so an object
        // assembled after the release still finds its row there. The
        // session is the reaper's.
        return Err(match error.error_type {
            ErrorType::NotFound => {
                let channel_id = match &upload.kind {
                    UploadSessionKind::ProtectedChannel { channel_id, .. } => channel_id.as_str(),
                    _ => "",
                };
                tracing::warn!(
                    "PROTECTED_CHUNKED_ASSEMBLED_AFTER_RELEASE blob={blob_id} \
                     channel={channel_id}: the object was assembled after its row was \
                     released; arm (c) deletes it with the row"
                );
                not_found()
            }
            _ => error,
        });
    }

    finish(db, upload, blob_id).await
}

/// Re-entry of a `Completing` session (a retry after a crash or a lost
/// response, or the loser of a racing complete): step 6 onwards
async fn resume(
    db: &Database,
    channel_id: &str,
    upload: &UploadSession,
    blob_id: &str,
    now: Timestamp,
    settings: &UploadSettings,
) -> Result<String> {
    // Keep clear of the reaper and of arm (c); a fresh complete is always
    // inside this (M4)
    if !completing_reentry_open(upload, now, settings.block.effective_complete_grace_secs()) {
        return Err(not_found());
    }

    let row = or_miss(db.fetch_protected_blob(channel_id, blob_id).await)?;
    match row.state {
        // A crash after the commit: only the session is left
        ProtectedBlobState::Uploaded | ProtectedBlobState::Attached => {
            return finish(db, upload, blob_id).await
        }
        // Lost to the idle pass, the access pass or the owner. A Completing
        // session is not flipped; the reaper resolves it.
        ProtectedBlobState::Deleted => {
            abort_multipart(upload).await;
            return Err(not_found());
        }
        ProtectedBlobState::Reserved => {}
    }

    // 6 (N3)
    let until = completion_deadline(now, upload, &settings.block)?;
    if !db
        .extend_protected_blob_reservation(blob_id, now, until)
        .await?
    {
        // Lost, unless a racing complete committed it in the meantime
        let row = or_miss(db.fetch_protected_blob(channel_id, blob_id).await)?;
        if matches!(
            row.state,
            ProtectedBlobState::Uploaded | ProtectedBlobState::Attached
        ) {
            return finish(db, upload, blob_id).await;
        }
        abort_multipart(upload).await;
        return Err(not_found());
    }

    commit(db, upload, blob_id, now).await
}

/// What a complete answers once its listing compare could not go on with
/// the session it read: the session as it is now. A complete that won
/// meanwhile is joined, a session given up is the 404, and one still
/// `Pending` gets `still_pending`.
async fn rejoin(
    db: &Database,
    channel_id: &str,
    upload_id: &str,
    blob_id: &str,
    now: Timestamp,
    settings: &UploadSettings,
    still_pending: Error,
) -> Result<String> {
    let current = or_miss(db.fetch_upload_session(upload_id).await)?;
    match current.state {
        UploadSessionState::Completed => completed_id(&current),
        UploadSessionState::Completing => {
            resume(db, channel_id, &current, blob_id, now, settings).await
        }
        UploadSessionState::Aborted => Err(not_found()),
        UploadSessionState::Pending => Err(still_pending),
    }
}

/// Complete, behind its extractors
#[allow(clippy::too_many_arguments)]
async fn complete(
    db: &Database,
    user: &User,
    session: &Session,
    channel_id: &str,
    session_id: &str,
    now: Timestamp,
    settings: &UploadSettings,
) -> Result<String> {
    let OwnedUpload {
        access,
        upload,
        blob_id,
    } = owned_upload(
        db, user, session, channel_id, session_id, settings, true, false,
    )
    .await?;
    let channel_id = access.channel.id();

    // 5b, 6, 6b: a complete is part of a send with files
    require_send_with_files(db, user, &access.channel).await?;
    let entitlement = db.fetch_channel_entitlement(channel_id).await?;
    entitlement_allows_files(entitlement.as_ref())?;
    refuse_if_resecuring(&access.group)?;

    match upload.state {
        // A retry after a lost response
        UploadSessionState::Completed => return completed_id(&upload),
        UploadSessionState::Aborted => return Err(not_found()),
        UploadSessionState::Completing => {
            return resume(db, channel_id, &upload, &blob_id, now, settings).await
        }
        UploadSessionState::Pending => {}
    }

    // M4
    if !complete_budget_open(&upload, now, settings.block.complete_budget_secs) {
        return Err(not_found());
    }

    // Every part, at its exact size
    if !upload.is_part_set_complete() {
        return Err(create_error!(UploadIncomplete));
    }

    // m2: the tier is read again; m4: a refusal gives the row back
    let tier = settings.tier(&user.id);
    if over_tier(upload.total_size, &tier) {
        let _ = give_up(db, &upload, &blob_id, RowRelease::Uncharged).await;
        return Err(too_large(&tier));
    }
    let row = or_miss(db.fetch_protected_blob(channel_id, &blob_id).await)?;
    if row.size != upload.total_size {
        return Err(create_error!(InternalError));
    }

    #[cfg(test)]
    tests::before_listing_compare().await;

    // 3b: the store's parts are the recorded ones, compared while the
    // session is still `Pending` and its part set, read just above, is
    // complete. Never on a `Completing` re-entry.
    let verdict = compare_listing(&upload).await?;
    match verdict {
        ListingVerdict::Match => {}
        ListingVerdict::Mismatch => {
            // Provisional: only the request that flips the session ends
            // it, and only that one is charged
            let ended = end_charged(db, &upload, &blob_id, release_day(&now)).await?;
            if !ended {
                let retry = create_error!(UploadSessionConflict);
                return rejoin(db, channel_id, &upload.id, &blob_id, now, settings, retry).await;
            }
            tracing::warn!(
                "E2EE_COMPLETE_PARTS_MISMATCH session={} blob={blob_id} channel={channel_id}: \
                 the store's parts are not the recorded ones; the upload is ended",
                upload.id
            );
            return Err(not_found());
        }
        ListingVerdict::Gone => {
            // The store knows no such upload: assembled by a complete that
            // won, or aborted. Still `Pending` is the abort's 404, with
            // nothing ended and nothing charged.
            let gone = not_found();
            return rejoin(db, channel_id, &upload.id, &blob_id, now, settings, gone).await;
        }
        ListingVerdict::Unavailable => {
            // The store failed: nothing is ended or charged on a listing
            // that was never read
            let failed = create_error!(InternalError);
            return rejoin(db, channel_id, &upload.id, &blob_id, now, settings, failed).await;
        }
    }

    // 6 (N3): the reservation is extended BEFORE anything is assembled or
    // committed. From here the idle pass cannot take the row until
    // `until`; if it took it first, nothing is assembled.
    let until = completion_deadline(now, &upload, &settings.block)?;
    if !db
        .extend_protected_blob_reservation(&blob_id, now, until)
        .await?
    {
        let _ = give_up(db, &upload, &blob_id, RowRelease::Keep).await;
        return Err(not_found());
    }

    #[cfg(test)]
    tests::before_complete_begins().await;

    // 7. The composite slot holds the blob id
    let Some(completing) = db
        .begin_upload_session_complete(&upload.id, &blob_id)
        .await?
    else {
        // In-flight parts, or another complete won: join it or say so
        let current = or_miss(db.fetch_upload_session(&upload.id).await)?;
        return match current.state {
            UploadSessionState::Completed => completed_id(&current),
            UploadSessionState::Completing => {
                resume(db, channel_id, &current, &blob_id, now, settings).await
            }
            UploadSessionState::Aborted => Err(not_found()),
            UploadSessionState::Pending => Err(create_error!(UploadSessionConflict)),
        };
    };

    // 8
    commit(db, &completing, &blob_id, now).await
}

/// Abort, behind its extractors: steps 1, 1b, 2, 3 to 5 and the lookup,
/// never 1c (m7: an upload can always be given up). `now` names the UTC day
/// the abort is counted in (HOLD-LOOP).
///
/// When the release itself fails (a row or a counter the driver cannot
/// read) the answer is `InternalError`, not 204: the session is given up
/// but its reservation is still held, until a repeated abort or the idle
/// pass takes it. That answer is the owning device's alone.
#[allow(clippy::too_many_arguments)]
async fn abort(
    db: &Database,
    user: &User,
    session: &Session,
    channel_id: &str,
    session_id: &str,
    now: Timestamp,
    settings: &UploadSettings,
) -> Result<()> {
    let OwnedUpload {
        upload, blob_id, ..
    } = owned_upload(
        db, user, session, channel_id, session_id, settings, false, false,
    )
    .await?;

    // The uploader's own abort: counted, and charged past the day's free ones
    let release = RowRelease::SelfAbort {
        day: release_day(&now),
    };

    // A completing or complete upload is not cancelled
    if give_up(db, &upload, &blob_id, release).await? {
        Ok(())
    } else {
        Err(create_error!(UploadSessionConflict))
    }
}

/// Begin a chunked upload of a channel file
///
/// Reserves the full declared ciphertext against the channel and opens a
/// session for its parts. The caller must hold a seat in the channel, call
/// from a device in its text group and be allowed to send files there.
/// Nothing about the file is stored except its size.
///
/// A `FileTooLarge` answer's `max` is the tier's CIPHERTEXT cap, in the
/// units `total_size` declares, not a plaintext limit.
#[utoipa::path(
    post,
    path = "/protected/{channel_id}/uploads",
    responses(
        (status = 200, description = "Session created", body = CreateUploadResponse)
    ),
    params(("channel_id" = String, Path, description = "Protected channel")),
    request_body(content_type = "application/json", content = ProtectedCreateUploadPayload),
    security(("session_token" = []))
)]
pub async fn create_protected_upload(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path(channel_id): Path<String>,
    Json(payload): Json<ProtectedCreateUploadPayload>,
) -> Result<Json<CreateUploadResponse>> {
    let settings = UploadSettings::load().await;
    create(
        &db,
        &user,
        &session,
        &channel_id,
        payload.total_size,
        Timestamp::now_utc(),
        &settings,
    )
    .await
    .map(Json)
}

/// Fetch the status of a chunked upload of a channel file
#[utoipa::path(
    get,
    path = "/protected/{channel_id}/uploads/{session_id}",
    responses(
        (status = 200, description = "Session status", body = ProtectedUploadSessionStatus)
    ),
    params(
        ("channel_id" = String, Path, description = "Protected channel"),
        ("session_id" = String, Path, description = "Upload session")
    ),
    security(("session_token" = []))
)]
pub async fn get_protected_upload(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path((channel_id, session_id)): Path<(String, String)>,
) -> Result<Json<ProtectedUploadSessionStatus>> {
    let settings = UploadSettings::load().await;
    status(&db, &user, &session, &channel_id, &session_id, &settings)
        .await
        .map(Json)
}

/// Upload one part of a channel file (raw ciphertext)
///
/// Idempotent for identical bytes; different bytes for a recorded part are
/// refused.
#[utoipa::path(
    put,
    path = "/protected/{channel_id}/uploads/{session_id}/part/{part_number}",
    responses((status = 200, description = "Part stored")),
    params(
        ("channel_id" = String, Path, description = "Protected channel"),
        ("session_id" = String, Path, description = "Upload session"),
        ("part_number" = i32, Path, description = "1-based part number")
    ),
    request_body(content_type = "application/octet-stream", content = Vec<u8>),
    security(("session_token" = []))
)]
pub async fn upload_protected_part(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path((channel_id, session_id, part_number)): Path<(String, String, i32)>,
    body: Bytes,
) -> Result<()> {
    let settings = UploadSettings::load().await;
    part(
        &db,
        &user,
        &session,
        &channel_id,
        &session_id,
        part_number,
        &body,
        Timestamp::now_utc(),
        &settings,
    )
    .await
}

/// Ask for a link to send one part of a channel file straight to the store
///
/// Declares the part's hashes and answers a link that accepts exactly that
/// part: its length, its MD5 and its SHA-256. Send the part with one PUT to
/// the link, then commit it. A part that is already recorded with the same
/// SHA-256 answers `recorded` and no link. Asking again with the same
/// hashes answers a fresh link; other hashes for the same part are refused.
///
/// Answers `FeatureDisabled` while uploads do not go direct for the caller:
/// use the part route instead.
#[utoipa::path(
    post,
    path = "/protected/{channel_id}/uploads/{session_id}/part/{part_number}/link",
    responses(
        (status = 200, description = "A link, or `recorded`", body = ProtectedPartLinkResponse)
    ),
    params(
        ("channel_id" = String, Path, description = "Protected channel"),
        ("session_id" = String, Path, description = "Upload session"),
        ("part_number" = i32, Path, description = "1-based part number")
    ),
    request_body(content_type = "application/json", content = ProtectedPartLinkPayload),
    security(("session_token" = []))
)]
pub async fn link_protected_part(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path((channel_id, session_id, part_number)): Path<(String, String, i32)>,
    Json(payload): Json<ProtectedPartLinkPayload>,
) -> Result<Response> {
    let settings = UploadSettings::load().await;
    let answer = part_link(
        &db,
        &user,
        &session,
        &channel_id,
        &session_id,
        part_number,
        &payload,
        Timestamp::now_utc(),
        &settings,
    )
    .await?;

    Ok((
        // The link is a credential: never stored on shared infrastructure
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(answer),
    )
        .into_response())
}

/// Record one part of a channel file that was sent straight to the store
///
/// Reads the stored part back and records it when it is the part the link
/// was signed for. Idempotent. A part that is not at the store yet answers
/// `UploadIncomplete`; a stored part of another length or with other bytes
/// ends the upload.
#[utoipa::path(
    post,
    path = "/protected/{channel_id}/uploads/{session_id}/part/{part_number}/commit",
    responses((status = 200, description = "Part recorded")),
    params(
        ("channel_id" = String, Path, description = "Protected channel"),
        ("session_id" = String, Path, description = "Upload session"),
        ("part_number" = i32, Path, description = "1-based part number")
    ),
    security(("session_token" = []))
)]
pub async fn commit_protected_part(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path((channel_id, session_id, part_number)): Path<(String, String, i32)>,
) -> Result<Json<serde_json::Value>> {
    let settings = UploadSettings::load().await;
    commit_part(
        &db,
        &user,
        &session,
        &channel_id,
        &session_id,
        part_number,
        Timestamp::now_utc(),
        &settings,
    )
    .await?;

    Ok(Json(serde_json::json!({})))
}

/// Complete a chunked upload of a channel file
///
/// Assembles the parts at the reserved row's path and marks it uploaded.
/// Idempotent: a retry after a lost response returns the same blob id.
#[utoipa::path(
    post,
    path = "/protected/{channel_id}/uploads/{session_id}/complete",
    responses(
        (status = 200, description = "Upload complete", body = ProtectedBlobUploadResponse)
    ),
    params(
        ("channel_id" = String, Path, description = "Protected channel"),
        ("session_id" = String, Path, description = "Upload session")
    ),
    security(("session_token" = []))
)]
pub async fn complete_protected_upload(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path((channel_id, session_id)): Path<(String, String)>,
) -> Result<Json<ProtectedBlobUploadResponse>> {
    let settings = UploadSettings::load().await;
    let id = complete(
        &db,
        &user,
        &session,
        &channel_id,
        &session_id,
        Timestamp::now_utc(),
        &settings,
    )
    .await?;

    Ok(Json(ProtectedBlobUploadResponse { id }))
}

/// Cancel a chunked upload of a channel file
///
/// Gives the session up, drops its stored parts and releases its
/// reservation. Works with chunked uploads switched off.
///
/// The first cancel of a UTC day in a channel is free. Each later one
/// counts the upload's declared size against the caller's daily release
/// allowance in that channel, which can refuse their next upload there
/// until the next UTC day. The channels of a Protected server count as one.
#[utoipa::path(
    delete,
    path = "/protected/{channel_id}/uploads/{session_id}",
    responses((status = 204, description = "Upload aborted")),
    params(
        ("channel_id" = String, Path, description = "Protected channel"),
        ("session_id" = String, Path, description = "Upload session")
    ),
    security(("session_token" = []))
)]
pub async fn abort_protected_upload(
    State(db): State<Database>,
    user: User,
    session: Session,
    Path((channel_id, session_id)): Path<(String, String)>,
) -> Result<StatusCode> {
    let settings = UploadSettings::load().await;
    abort(
        &db,
        &user,
        &session,
        &channel_id,
        &session_id,
        Timestamp::now_utc(),
        &settings,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::protected_blobs::tests::{
        channel, ensure_bucket, entitlement, group, pending_removal, pool_storage,
        protect_seeded_server, seed, seed_other_channel, server_pool, session, signer_lost, user,
        wire, CHANNEL, DEVICE, MEMBER, OTHER_CHANNEL, OTHER_DEVICE, OUTSIDER, OUTSIDER_SESSION,
        OWNER, SECOND, SECOND_DEVICE, SECOND_SESSION, SERVER, SESSION, TEST_BUCKET,
        UNKNOWN_CHANNEL, WEB_SESSION,
    };
    use crate::{
        e2ee_egress::{note_store_clock, tests::{override_store_date, StoreDateOverride}},
        e2ee_upload::tests::for_listed,
        upload::tests::{listings, store_fault, StoreFault, StoreFaultGuard},
    };
    use revolt_config::DirectAudience;
    use revolt_database::{
        mongodb::bson::{doc, Document},
        BlobPool, BotInformation, Channel, ChannelEntitlementState, ChannelSeat, DatabaseInfo,
        MlsGroup, MlsGroupKind, ProtectedUploadRelease,
    };
    use revolt_permissions::{ChannelPermission, OverrideField};
    use sha2::Digest;
    use std::{
        cell::RefCell,
        future::Future,
        pin::Pin,
        sync::{Arc, Mutex},
        time::{Duration as StdDuration, SystemTime, UNIX_EPOCH},
    };

    // -----------------------------------------------------------------
    // Seams
    // -----------------------------------------------------------------

    /// Called by `UploadSettings::tier` (`#[cfg(test)]` only): the tier of
    /// `user_id` as `block` gives it, at other sizes
    pub(super) fn small_tier(
        block: &E2eeAttachmentFeatures,
        (default, developer): (u64, u64),
        user_id: &str,
    ) -> E2eeAttachmentTier {
        let mut small = block.clone();
        small.default_max_bytes = default;
        small.developer_max_bytes = developer;
        small.tier_for(user_id)
    }

    type Hook = Pin<Box<dyn Future<Output = ()> + Send>>;

    thread_local! {
        /// Run once by the next complete of this thread, between its
        /// extension (step 6) and its compare-and-set (step 7)
        static BEFORE_COMPLETE_BEGINS: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Called by `complete` (`#[cfg(test)]` only)
    pub(super) async fn before_complete_begins() {
        let hook = BEFORE_COMPLETE_BEGINS.with_borrow_mut(Option::take);
        if let Some(hook) = hook {
            hook.await;
        }
    }

    fn run_before_complete_begins(hook: impl Future<Output = ()> + Send + 'static) {
        BEFORE_COMPLETE_BEGINS.set(Some(Box::pin(hook)));
    }

    thread_local! {
        /// Run once by the next complete of this thread that reaches its
        /// listing compare, right before it (the session it read is
        /// `Pending`). A complete run by the hook itself finds it taken.
        static BEFORE_LISTING_COMPARE: RefCell<Option<Hook>> = const { RefCell::new(None) };
        /// Run once by the next commit of this thread, between its intent
        /// check (step 3) and its read of the stored part (step 4)
        static BEFORE_COMMIT_LISTS: RefCell<Option<Hook>> = const { RefCell::new(None) };
        /// Run once by the next commit of this thread, between its
        /// extension (step 6) and its record (step 7)
        static BEFORE_COMMIT_RECORDS: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Called by `complete` (`#[cfg(test)]` only)
    pub(super) async fn before_listing_compare() {
        let hook = BEFORE_LISTING_COMPARE.with_borrow_mut(Option::take);
        if let Some(hook) = hook {
            hook.await;
        }
    }

    fn run_before_listing_compare(hook: impl Future<Output = ()> + Send + 'static) {
        BEFORE_LISTING_COMPARE.set(Some(Box::pin(hook)));
    }

    /// Called by `commit_part` (`#[cfg(test)]` only)
    pub(super) async fn before_commit_lists() {
        let hook = BEFORE_COMMIT_LISTS.with_borrow_mut(Option::take);
        if let Some(hook) = hook {
            hook.await;
        }
    }

    fn run_before_commit_lists(hook: impl Future<Output = ()> + Send + 'static) {
        BEFORE_COMMIT_LISTS.set(Some(Box::pin(hook)));
    }

    /// Called by `commit_part` (`#[cfg(test)]` only)
    pub(super) async fn before_commit_records() {
        let hook = BEFORE_COMMIT_RECORDS.with_borrow_mut(Option::take);
        if let Some(hook) = hook {
            hook.await;
        }
    }

    fn run_before_commit_records(hook: impl Future<Output = ()> + Send + 'static) {
        BEFORE_COMMIT_RECORDS.set(Some(Box::pin(hook)));
    }

    /// The floor of the tests' uploads: one small part each
    const TEST_FLOOR: u64 = 64;
    /// `ae2a(1_000)`: the default tier's cap under `test_settings`
    const DEFAULT_CAP: i64 = 1_028;
    /// `ae2a(40_000_000)`: the developer tier's cap under `test_settings`
    const DEVELOPER_CAP: i64 = 40_000_636;
    /// A one-part upload
    const SMALL: i64 = 100;
    /// A size only the developer tier allows, still one part
    const OVER_DEFAULT: i64 = 2_000;
    const CHUNK: i64 = revolt_files::CHUNK_SIZE as i64;
    /// The shipped windows (`E2eeAttachmentFeatures::default`)
    const IDLE_SECS: i64 = 7_200;
    const BUDGET_SECS: i64 = 900;
    const GRACE_SECS: i64 = 3_600;

    /// The store origin and region the tests' links are signed for. No
    /// request is ever sent there.
    const TEST_ENDPOINT: &str = "https://store.example";
    const TEST_REGION: &str = "auto";
    /// The upload signing credential of `direct_settings`
    const TEST_KEY_ID: &str = "w3g-upload-key-id";
    const TEST_SECRET: &str = "w3g-upload-secret";

    fn files_settings() -> Settings {
        Settings {
            e2ee_enabled: true,
            attachments: true,
            bucket_id: TEST_BUCKET.to_string(),
            chunked_bucket_id: TEST_BUCKET.to_string(),
            storage_per_slot_bytes: 1_000_000_000,
            storage_max_share_pct: 100,
            egress_bytes_per_day: 10_000,
            egress_user_share_pct: 100,
        }
    }

    /// Chunked uploads on, the shipped windows, a 64-byte floor and small
    /// tiers: 1_000 bytes of plaintext by default, 40 MB for developers
    fn test_settings() -> UploadSettings {
        UploadSettings {
            files: files_settings(),
            chunked: true,
            block: enabled_block(),
            floor: TEST_FLOOR,
            endpoint: TEST_ENDPOINT.to_string(),
            region: TEST_REGION.to_string(),
            test_max_bytes: Some((1_000, 40_000_000)),
        }
    }

    /// `test_settings` with uploads switched to direct for everyone and an
    /// upload signing credential
    fn direct_settings() -> UploadSettings {
        let mut settings = test_settings();
        settings.block.upload_transfer = TransferMode::Direct;
        settings.block.direct_audience = DirectAudience::Everyone;
        settings.block.chunked_bucket = TEST_BUCKET.to_string();
        settings.block.upload_signing_key_id = TEST_KEY_ID.to_string();
        settings.block.upload_signing_secret = TEST_SECRET.to_string();
        assert!(settings.block.is_enabled() && settings.block.signing_faults().is_empty());
        settings
    }

    /// Run a test on the driver `TEST_DB` names, in a throwaway database
    /// seeded with both channels and dropped afterwards, even if the body
    /// panics. Every multipart upload a session names is aborted and every
    /// object a row names is deleted first. `DatabaseInfo::Test` refuses to
    /// connect at all when `TEST_DB` is unset.
    async fn with_db<F, Fut>(test: F)
    where
        F: FnOnce(Database) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        ensure_bucket().await;
        let db = DatabaseInfo::Test(format!("revolt_test_{}", ulid::Ulid::new().0))
            .connect()
            .await
            .expect("test database");
        seed(&db).await;
        seed_other_channel(&db).await;

        let outcome = tokio::spawn(test(db.clone())).await;

        clean_store(&db).await;
        if let Database::MongoDb(mongo) = &db {
            assert!(mongo.1.starts_with("revolt_test_"), "{}", mongo.1);
            mongo.db().drop().await.expect("drop the test database");
        }
        if let Err(error) = outcome {
            std::panic::resume_unwind(error.into_panic());
        }
    }

    /// Abort every multipart upload and delete every object the test left
    /// in the scratch bucket
    async fn clean_store(db: &Database) {
        let (sessions, rows): (Vec<UploadSession>, Vec<ProtectedChannelBlob>) = match db {
            Database::Reference(reference) => (
                reference
                    .upload_sessions
                    .lock()
                    .await
                    .values()
                    .cloned()
                    .collect(),
                reference
                    .protected_channel_blobs
                    .lock()
                    .await
                    .values()
                    .cloned()
                    .collect(),
            ),
            Database::MongoDb(mongo) => (
                mongo
                    .find("upload_sessions", doc! {})
                    .await
                    .unwrap_or_default(),
                mongo
                    .find("protected_channel_blobs", doc! {})
                    .await
                    .unwrap_or_default(),
            ),
        };

        for upload in sessions {
            if upload.bucket_id == TEST_BUCKET && !upload.s3_upload_id.is_empty() {
                let _ = revolt_files::abort_multipart_in_s3(
                    &upload.bucket_id,
                    &upload.path,
                    &upload.s3_upload_id,
                )
                .await;
            }
        }
        for row in rows {
            if row.bucket_id == TEST_BUCKET {
                let _ = revolt_files::delete_from_s3(&row.bucket_id, &row.path).await;
            }
        }
    }

    // -----------------------------------------------------------------
    // Callers and the routes
    // -----------------------------------------------------------------

    #[derive(Clone)]
    struct Caller {
        user: User,
        session: Session,
    }

    fn caller(user_id: &str, session_id: &str) -> Caller {
        Caller {
            user: user(user_id),
            session: session(session_id, user_id),
        }
    }

    /// `MEMBER` on `DEVICE`: seated in both channels, in both groups
    fn member() -> Caller {
        caller(MEMBER, SESSION)
    }

    /// `SECOND` on `SECOND_DEVICE`: seated in both channels, in both groups
    fn second() -> Caller {
        caller(SECOND, SECOND_SESSION)
    }

    /// A user with a bound device who is neither a member nor seated
    fn outsider() -> Caller {
        caller(OUTSIDER, OUTSIDER_SESSION)
    }

    /// `MEMBER` on a session bound to no device
    fn unbound() -> Caller {
        caller(MEMBER, WEB_SESSION)
    }

    /// `MEMBER` as a bot, on the bound session
    fn bot() -> Caller {
        let mut bot = member();
        bot.user.bot = Some(BotInformation {
            owner: OWNER.to_string(),
        });
        bot
    }

    /// `MEMBER` as staff, on the bound session
    fn staff() -> Caller {
        let mut staff = member();
        staff.user.privileged = true;
        staff
    }

    struct Case {
        db: Database,
        settings: UploadSettings,
    }

    impl Case {
        fn new(db: Database) -> Case {
            Case {
                db,
                settings: test_settings(),
            }
        }

        async fn create(
            &self,
            who: &Caller,
            channel_id: &str,
            size: i64,
            now: Timestamp,
        ) -> Result<CreateUploadResponse> {
            create(
                &self.db,
                &who.user,
                &who.session,
                channel_id,
                size,
                now,
                &self.settings,
            )
            .await
        }

        #[allow(clippy::too_many_arguments)]
        async fn part(
            &self,
            who: &Caller,
            channel_id: &str,
            session_id: &str,
            part_number: i32,
            body: &Bytes,
            now: Timestamp,
        ) -> Result<()> {
            part(
                &self.db,
                &who.user,
                &who.session,
                channel_id,
                session_id,
                part_number,
                body,
                now,
                &self.settings,
            )
            .await
        }

        async fn status(
            &self,
            who: &Caller,
            channel_id: &str,
            session_id: &str,
        ) -> Result<ProtectedUploadSessionStatus> {
            status(
                &self.db,
                &who.user,
                &who.session,
                channel_id,
                session_id,
                &self.settings,
            )
            .await
        }

        async fn complete(
            &self,
            who: &Caller,
            channel_id: &str,
            session_id: &str,
            now: Timestamp,
        ) -> Result<String> {
            complete(
                &self.db,
                &who.user,
                &who.session,
                channel_id,
                session_id,
                now,
                &self.settings,
            )
            .await
        }

        /// Ask for a link for a part with the hashes of `body`
        #[allow(clippy::too_many_arguments)]
        async fn link(
            &self,
            who: &Caller,
            channel_id: &str,
            session_id: &str,
            part_number: i32,
            body: &Bytes,
            now: Timestamp,
        ) -> Result<ProtectedPartLinkResponse> {
            part_link(
                &self.db,
                &who.user,
                &who.session,
                channel_id,
                session_id,
                part_number,
                &declared(body),
                now,
                &self.settings,
            )
            .await
        }

        async fn commit(
            &self,
            who: &Caller,
            channel_id: &str,
            session_id: &str,
            part_number: i32,
            now: Timestamp,
        ) -> Result<()> {
            commit_part(
                &self.db,
                &who.user,
                &who.session,
                channel_id,
                session_id,
                part_number,
                now,
                &self.settings,
            )
            .await
        }

        /// Abort on the clock's UTC day
        async fn abort(&self, who: &Caller, channel_id: &str, session_id: &str) -> Result<()> {
            self.abort_at(who, channel_id, session_id, Timestamp::now_utc())
                .await
        }

        /// Abort at `now`, which names the UTC day it is counted in
        async fn abort_at(
            &self,
            who: &Caller,
            channel_id: &str,
            session_id: &str,
            now: Timestamp,
        ) -> Result<()> {
            abort(
                &self.db,
                &who.user,
                &who.session,
                channel_id,
                session_id,
                now,
                &self.settings,
            )
            .await
        }

        /// A session `MEMBER` opened on `channel_id` for `size` bytes
        async fn open(&self, channel_id: &str, size: i64, now: Timestamp) -> UploadSession {
            let created = self.create(&member(), channel_id, size, now).await.unwrap();
            self.upload(&created.session_id).await
        }

        /// A one-part session of `MEMBER` on `CHANNEL` with its part stored
        async fn open_with_part(&self, size: i64, now: Timestamp, at: Timestamp) -> UploadSession {
            let upload = self.open(CHANNEL, size, now).await;
            self.part(&member(), CHANNEL, &upload.id, 1, &bytes(size, 1), at)
                .await
                .unwrap();
            self.upload(&upload.id).await
        }

        /// Uploads switched to direct (`direct_settings`)
        fn direct(db: Database) -> Case {
            Case {
                db,
                settings: direct_settings(),
            }
        }

        /// A session of `parts` parts of `MEMBER` on `CHANNEL`, on the
        /// developer tier: full 32 MiB parts and a small tail. Nothing is
        /// sent; a test declares the full parts and sends only the tail.
        async fn open_parts(&mut self, parts: i64, now: Timestamp) -> UploadSession {
            self.settings.test_max_bytes = Some((1_000, 400_000_000));
            self.settings.block.developer_user_ids = vec![MEMBER.to_string()];
            self.open(CHANNEL, (parts - 1) * CHUNK + SMALL, now).await
        }

        /// Part 1 of a one-part session the direct way: the link, the
        /// bytes straight to the store, the commit
        async fn direct_part(&self, upload: &UploadSession, body: &Bytes, at: Timestamp) {
            let me = member();
            let answer = self.link(&me, CHANNEL, &upload.id, 1, body, at).await;
            url_of(&answer.unwrap());
            put_direct(upload, 1, body).await;
            self.commit(&me, CHANNEL, &upload.id, 1, at).await.unwrap();
        }

        async fn upload(&self, id: &str) -> UploadSession {
            self.db.fetch_upload_session(id).await.unwrap()
        }

        async fn row(&self, upload: &UploadSession) -> ProtectedChannelBlob {
            let (channel_id, blob_id) = bound(upload);
            self.db
                .fetch_protected_blob(&channel_id, &blob_id)
                .await
                .unwrap()
        }

        /// `(used, reserved)` of `channel_id`
        async fn storage(&self, channel_id: &str) -> (i64, i64) {
            let storage = self.db.fetch_protected_storage(channel_id).await.unwrap();
            (storage.used, storage.reserved)
        }

        async fn released(&self, channel_id: &str, user_id: &str, day: i32) -> i64 {
            self.db
                .fetch_protected_upload_released_bytes(channel_id, user_id, day)
                .await
                .unwrap()
        }

        /// The chunked reservations `user_id` aborted in `channel_id` on
        /// `day`, charged or not
        async fn self_aborts(&self, channel_id: &str, user_id: &str, day: i32) -> i64 {
            self.db
                .fetch_protected_upload_self_aborts(channel_id, user_id, day)
                .await
                .unwrap()
        }

        async fn active(&self, user_id: &str) -> u64 {
            self.db
                .count_active_upload_sessions_for_user(user_id)
                .await
                .unwrap()
        }

        /// The live chunked reservations of `channel_id`
        async fn reservations(&self, channel_id: &str) -> Vec<ProtectedChannelBlob> {
            self.db
                .fetch_chunked_reservations_page(None, 1_000)
                .await
                .unwrap()
                .into_iter()
                .filter(|row| row.channel_id == channel_id)
                .collect()
        }
    }

    /// `(channel_id, blob_id)` a protected session is bound to
    fn bound(upload: &UploadSession) -> (String, String) {
        match &upload.kind {
            UploadSessionKind::ProtectedChannel {
                channel_id,
                blob_id,
                ..
            } => (channel_id.clone(), blob_id.clone()),
            other => panic!("{other:?}"),
        }
    }

    fn blob_of(upload: &UploadSession) -> String {
        bound(upload).1
    }

    fn bytes(len: i64, fill: u8) -> Bytes {
        Bytes::from(vec![fill; len as usize])
    }

    /// MD5 of `body`, lowercase hex: the session's form and the store's ETag
    fn md5_hex(body: &[u8]) -> String {
        format!("{:02x}", md5::Md5::digest(body))
    }

    /// SHA-256 of `body`, lowercase hex
    fn sha256_hex(body: &[u8]) -> String {
        format!("{:02x}", sha2::Sha256::digest(body))
    }

    /// The link request for a part with the bytes `body`
    fn declared(body: &[u8]) -> ProtectedPartLinkPayload {
        ProtectedPartLinkPayload {
            md5: BASE64_STANDARD.encode(md5::Md5::digest(body)),
            sha256: sha256_hex(body),
        }
    }

    /// The link of an answer that carries one
    fn url_of(answer: &ProtectedPartLinkResponse) -> &str {
        assert_eq!(answer.recorded, None);
        answer.url.as_deref().expect("a link")
    }

    /// Hold the store's clock on `now` for a test that signs: the offset
    /// this thread last saw, whatever an earlier test left, becomes none
    fn fixed_clock(now: &Timestamp) -> StoreDateOverride {
        let secs = unix_seconds(now);
        let held = override_store_date(Some(secs));
        note_store_clock(secs, None);
        held
    }

    /// `secs` on the clock links are signed at
    fn clock(secs: i64) -> SystemTime {
        UNIX_EPOCH + StdDuration::from_secs(u64::try_from(secs).unwrap())
    }

    /// The link the signer makes for part `part_number` of `upload` with
    /// the bytes `body`, signed at `at_secs` with the tests' credential
    fn expected_link(
        upload: &UploadSession,
        part_number: i32,
        body: &[u8],
        at_secs: i64,
    ) -> String {
        let (channel_id, blob_id) = bound(upload);
        let request = declared(body);
        revolt_files::sign_e2ee_link(
            &LinkSigner::new(TEST_ENDPOINT, TEST_REGION, TEST_KEY_ID, TEST_SECRET),
            TEST_BUCKET,
            LinkRoute::Channel(&channel_id),
            &blob_id,
            &upload.path,
            LinkOp::Part {
                upload_id: &upload.s3_upload_id,
                part_number,
                size: body.len() as u64,
                md5_b64: &request.md5,
                sha256_hex: &request.sha256,
            },
            60,
            clock(at_secs),
        )
        .unwrap()
        .expose()
        .to_string()
    }

    /// Send `body` straight to the store as part `part_number`, the way a
    /// client does with a link. The dev store refuses the signed PUT form,
    /// so the tests go through the SDK.
    async fn put_direct(upload: &UploadSession, part_number: i32, body: &Bytes) -> String {
        revolt_files::upload_part_to_s3(
            &upload.bucket_id,
            &upload.path,
            &upload.s3_upload_id,
            part_number,
            body.to_vec(),
        )
        .await
        .unwrap()
    }

    /// What the store holds for a part
    async fn stored_part(upload: &UploadSession, part_number: i32) -> ListedPart {
        revolt_files::list_part_in_s3(
            &upload.bucket_id,
            &upload.path,
            &upload.s3_upload_id,
            part_number,
        )
        .await
        .unwrap()
    }

    /// A plaintext session (no device, the `Attachment` kind) of `user_id`
    fn plaintext_session(user_id: &str) -> UploadSession {
        UploadSession::new(
            user_id.to_string(),
            "attachments".to_string(),
            "parked.bin".to_string(),
            "application/octet-stream".to_string(),
            SMALL,
            CHUNK,
            TEST_BUCKET.to_string(),
            String::new(),
            "bm9uY2U3Nzc=".to_string(),
        )
    }

    // -----------------------------------------------------------------
    // Time
    // -----------------------------------------------------------------

    /// At the precision both drivers store
    fn millis(at: &Timestamp) -> i64 {
        at.duration_since(Timestamp::UNIX_EPOCH)
            .whole_milliseconds() as i64
    }

    fn at_millis(ms: i64) -> Timestamp {
        Timestamp::UNIX_EPOCH
            .checked_add(Duration::milliseconds(ms))
            .unwrap()
    }

    /// The clock, cut to whole milliseconds
    fn now_ms() -> Timestamp {
        at_millis(millis(&Timestamp::now_utc()))
    }

    fn later(at: Timestamp, secs: i64) -> Timestamp {
        at_millis(millis(&at) + secs * 1_000)
    }

    fn later_ms(at: Timestamp, ms: i64) -> Timestamp {
        at_millis(millis(&at) + ms)
    }

    fn until_of(row: &ProtectedChannelBlob) -> i64 {
        millis(
            row.reserved_until
                .as_ref()
                .expect("a chunked row has reserved_until"),
        )
    }

    // -----------------------------------------------------------------
    // The store
    // -----------------------------------------------------------------

    /// Whether the session's multipart upload is still open. The dev store
    /// lists by exact key, which is what this asks.
    async fn multipart_open(upload: &UploadSession) -> bool {
        revolt_files::list_multipart_uploads_in_s3(&upload.bucket_id, &upload.path)
            .await
            .unwrap()
            .iter()
            .any(|open| open.upload_id == upload.s3_upload_id)
    }

    async fn object_at(upload: &UploadSession) -> bool {
        revolt_files::object_exists_in_s3(&upload.bucket_id, &upload.path)
            .await
            .unwrap()
    }

    // -----------------------------------------------------------------
    // Fixture edits, on either driver
    // -----------------------------------------------------------------

    async fn put_channel(db: &Database, replacement: Channel) {
        let id = replacement.id().to_string();
        match db {
            Database::Reference(reference) => {
                reference.channels.lock().await.insert(id, replacement);
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<Document>("channels")
                    .delete_one(doc! { "_id": &id })
                    .await
                    .unwrap();
                mongo.insert_one("channels", replacement).await.unwrap();
            }
        }
    }

    /// `CHANNEL` with `permissions` denied to everyone
    fn deny(permissions: i64) -> Channel {
        channel(
            CHANNEL,
            true,
            Some(OverrideField {
                a: 0,
                d: permissions,
            }),
        )
    }

    async fn put_group(db: &Database, replacement: MlsGroup) {
        let id = replacement.id.clone();
        match db {
            Database::Reference(reference) => {
                reference.mls_groups.lock().await.insert(id, replacement);
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<Document>("mls_groups")
                    .delete_one(doc! { "_id": &id })
                    .await
                    .unwrap();
                mongo.insert_one("mls_groups", replacement).await.unwrap();
            }
        }
    }

    /// The Text group of `CHANNEL` as seeded, with a lost signer and a
    /// pending removal as asked
    fn text_group(signer: bool, pending: bool) -> MlsGroup {
        let mut text_group = group(&[(MEMBER, DEVICE), (SECOND, SECOND_DEVICE)]);
        if signer {
            text_group.signer_lost = serde_json::from_value(signer_lost()).unwrap();
        }
        if pending {
            text_group.pending_removals = serde_json::from_value(pending_removal()).unwrap();
        }
        text_group
    }

    /// Seat `user_id` in `CHANNEL`, or take the seat away
    async fn set_seat(db: &Database, user_id: &str, seated: bool) {
        let id = ChannelSeat::composite_id(CHANNEL, user_id);
        let seat = ChannelSeat {
            id: id.clone(),
            channel_id: CHANNEL.to_string(),
            user_id: user_id.to_string(),
            seated_at: Timestamp::now_utc(),
            released_at: None,
            cooldown_until: None,
            release_cause: None,
            keys_received_at: None,
        };
        match db {
            Database::Reference(reference) => {
                let mut seats = reference.channel_seats.lock().await;
                seats.remove(&id);
                if seated {
                    seats.insert(id, seat);
                }
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<Document>("channel_seats")
                    .delete_one(doc! { "_id": &id })
                    .await
                    .unwrap();
                if seated {
                    mongo.insert_one("channel_seats", seat).await.unwrap();
                }
            }
        }
    }

    /// Replace the entitlement of `CHANNEL`
    async fn set_entitlement(db: &Database, state: ChannelEntitlementState, slot_cap: u32) {
        let mut granted = entitlement(state);
        granted.slot_cap = slot_cap;
        match db {
            Database::Reference(reference) => {
                let mut entitlements = reference.channel_entitlements.lock().await;
                entitlements.retain(|_, row| row.channel_id != CHANNEL);
                entitlements.insert(granted.id.clone(), granted);
            }
            Database::MongoDb(mongo) => {
                mongo
                    .col::<Document>("channel_entitlements")
                    .delete_many(doc! { "channel_id": CHANNEL })
                    .await
                    .unwrap();
                mongo
                    .insert_one("channel_entitlements", granted)
                    .await
                    .unwrap();
            }
        }
    }

    /// Charge `size` bytes to `MEMBER`'s release counter of `CHANNEL` for
    /// the day of `now`, the way the access pass does: a chunked row
    /// reserved, then released
    async fn charge_released(db: &Database, size: i64, now: Timestamp) {
        let id = ulid::Ulid::new().to_string();
        let row = ProtectedChannelBlob {
            id: id.clone(),
            channel_id: CHANNEL.to_string(),
            server_id: SERVER.to_string(),
            uploader_user_id: MEMBER.to_string(),
            uploader_device_id: DEVICE.to_string(),
            size,
            bucket_id: TEST_BUCKET.to_string(),
            path: ProtectedChannelBlob::object_path(CHANNEL, &id),
            chunked: true,
            state: ProtectedBlobState::Reserved,
            message_id: None,
            deleted_reason: None,
            held: false,
            reserved_until: Some(later(now, IDLE_SECS)),
            created_at: now,
            updated_at: now,
            pool: None,
        };
        db.insert_protected_blob_reserved(&row, 1_000_000_000, 100)
            .await
            .unwrap();
        assert!(db
            .release_chunked_protected_reservation(
                &id,
                ProtectedBlobDeletedReason::Aborted,
                release_day(&now)
            )
            .await
            .unwrap());
    }

    // -----------------------------------------------------------------
    // Answers
    // -----------------------------------------------------------------

    fn refusal<T>(result: Result<T>, what: &str) -> Error {
        match result {
            Ok(_) => panic!("{what}: passed"),
            Err(error) => error,
        }
    }

    fn error_of<T>(result: Result<T>, what: &str) -> ErrorType {
        refusal(result, what).error_type
    }

    fn not_found_wire() -> (u16, serde_json::Value) {
        (404, serde_json::json!({ "type": "NotFound" }))
    }

    /// The one 404, exactly as a client receives it
    async fn assert_not_found<T>(result: Result<T>, what: &str) {
        assert_eq!(
            wire(refusal(result, what)).await,
            not_found_wire(),
            "{what}"
        );
    }

    fn feature_disabled(error: ErrorType) -> String {
        match error {
            ErrorType::FeatureDisabled { feature } => feature,
            other => panic!("{other:?}"),
        }
    }

    fn missing_permission(error: ErrorType) -> String {
        match error {
            ErrorType::MissingPermission { permission } => permission,
            other => panic!("{other:?}"),
        }
    }

    fn resecuring(error: ErrorType) -> String {
        match error {
            ErrorType::ProtectedChannelResecuring { reason } => reason,
            other => panic!("{other:?}"),
        }
    }

    fn assert_not_authenticated<T>(result: Result<T>, what: &str) {
        let error = error_of(result, what);
        assert!(
            matches!(error, ErrorType::NotAuthenticated),
            "{what}: {error:?}"
        );
    }

    fn assert_too_large<T>(result: Result<T>, max: i64, what: &str) {
        match error_of(result, what) {
            ErrorType::FileTooLarge { max: answered } => {
                assert_eq!(answered, max as usize, "{what}")
            }
            other => panic!("{what}: {other:?}"),
        }
    }

    // -----------------------------------------------------------------
    // Pure decisions
    // -----------------------------------------------------------------

    /// The real values `UploadSettings::load` serves the routes; the tests
    /// replace them
    #[tokio::test]
    async fn upload_settings_come_from_the_config() {
        let loaded = UploadSettings::load().await;
        // 3b: the block as autumn reads it (contract 10.2)
        let block = config()
            .await
            .features
            .e2ee_attachments
            .clone()
            .for_autumn();
        let whole = config().await;
        assert_eq!(loaded.endpoint, whole.files.s3.endpoint);
        assert_eq!(loaded.region, whole.files.s3.region);

        assert_eq!(CHUNKED_FLOOR, 90_001_388);
        assert_eq!(loaded.floor, CHUNKED_FLOOR);
        assert_eq!(loaded.chunked, block.is_enabled());
        assert_eq!(loaded.block.idle_window_secs, block.idle_window_secs);
        assert_eq!(
            loaded.block.complete_budget_secs,
            block.complete_budget_secs
        );
        assert_eq!(loaded.block.complete_grace_secs, block.complete_grace_secs);
        assert_eq!(loaded.tier(MEMBER), block.tier_for(MEMBER));
    }

    #[test]
    fn size_tier_and_deadline_maths() {
        let shipped = E2eeAttachmentFeatures::default();
        let tier = shipped.tier_for(MEMBER);
        assert_eq!(tier.max_ciphertext, 5_000_076_316);
        assert_eq!(
            (
                shipped.idle_window_secs,
                shipped.complete_budget_secs,
                shipped.complete_grace_secs
            ),
            (IDLE_SECS as u32, BUDGET_SECS as u32, GRACE_SECS as u32)
        );

        // m1: the floor itself is refused, one byte more is not
        for size in [i64::MIN, -1, 0, 90_001_388] {
            assert!(
                matches!(
                    declared_size(size, CHUNKED_FLOOR, &tier).map_err(|error| error.error_type),
                    Err(ErrorType::FileTooSmall)
                ),
                "{size}"
            );
        }
        assert_eq!(
            declared_size(90_001_389, CHUNKED_FLOOR, &tier).unwrap(),
            90_001_389
        );
        assert_eq!(
            declared_size(5_000_076_316, CHUNKED_FLOOR, &tier).unwrap(),
            5_000_076_316
        );
        assert_too_large(
            declared_size(5_000_076_317, CHUNKED_FLOOR, &tier),
            5_000_076_316,
            "one byte over the default tier",
        );
        assert!(!over_tier(5_000_076_316, &tier));
        assert!(over_tier(5_000_076_317, &tier));
        assert!(over_tier(-1, &tier));
        assert_eq!(daily_release_cap(&tier), 5_000_076_316);

        let test_tiers = test_settings();
        assert_eq!(test_tiers.tier(MEMBER).max_ciphertext, DEFAULT_CAP as u64);
        let mut developer = test_settings();
        developer.block.developer_user_ids = vec![MEMBER.to_string()];
        assert_eq!(developer.tier(MEMBER).max_ciphertext, DEVELOPER_CAP as u64);
        assert_eq!(developer.tier(SECOND).max_ciphertext, DEFAULT_CAP as u64);

        // N2: two hours from now, cut to the session's expiry plus the grace
        let now = at_millis(1_795_964_645_000);
        let mut upload = UploadSession::new_e2ee(
            MEMBER.to_string(),
            UploadSessionKind::ProtectedChannel {
                channel_id: CHANNEL.to_string(),
                server_id: SERVER.to_string(),
                blob_id: "blob".to_string(),
                sender_device_id: DEVICE.to_string(),
            },
            SMALL,
            CHUNK,
            TEST_BUCKET.to_string(),
            Duration::hours(48),
        );
        upload.expires_at = later(now, 48 * 3_600);
        assert_eq!(
            reservation_deadline(now, &upload, &shipped).unwrap(),
            later(now, IDLE_SECS)
        );
        upload.expires_at = later(now, 1_800);
        assert_eq!(
            reservation_deadline(now, &upload, &shipped).unwrap(),
            later(now, 1_800 + GRACE_SECS)
        );

        // N3: the budget and the grace from now, cut to the session's
        // expiry plus the grace (a re-entry ten minutes after the expiry)
        upload.expires_at = later(now, 48 * 3_600);
        assert_eq!(
            completion_deadline(now, &upload, &shipped).unwrap(),
            later(now, BUDGET_SECS + GRACE_SECS)
        );
        upload.expires_at = later(now, -600);
        assert_eq!(
            completion_deadline(now, &upload, &shipped).unwrap(),
            later(now, -600 + GRACE_SECS)
        );

        // A re-entry is open until half the grace past the expiry
        let bound = later(upload.expires_at, GRACE_SECS / 2);
        assert!(completing_reentry_open(&upload, bound, GRACE_SECS as u32));
        assert!(!completing_reentry_open(
            &upload,
            later_ms(bound, 1),
            GRACE_SECS as u32
        ));
    }

    // -----------------------------------------------------------------
    // Check order
    // -----------------------------------------------------------------

    /// Every gate of create broken at once; each repair uncovers exactly
    /// the next refusal, in the contract's order, and no refusal writes
    /// anything
    #[tokio::test]
    async fn create_check_order_each_refusal_exact() {
        with_db(|db| async move {
            let mut case = Case::new(db);
            let now = now_ms();
            let today = release_day(&now);
            let me = member();

            // For 7a: a whole default tier released today
            charge_released(&case.db, DEFAULT_CAP, now).await;
            assert_eq!(case.released(CHANNEL, MEMBER, today).await, DEFAULT_CAP);
            // For 7b: five open sessions of the plaintext kind (one cap)
            let mut parked = vec![];
            for _ in 0..5 {
                let upload = plaintext_session(MEMBER);
                case.db.insert_upload_session(&upload).await.unwrap();
                parked.push(upload);
            }

            case.settings.files.e2ee_enabled = false;
            case.settings.files.attachments = false;
            case.settings.chunked = false;
            set_seat(&case.db, MEMBER, false).await;
            put_channel(
                &case.db,
                deny(ChannelPermission::SendMessage as i64 | ChannelPermission::UploadFiles as i64),
            )
            .await;
            set_entitlement(&case.db, ChannelEntitlementState::Frozen, 10).await;
            put_group(&case.db, text_group(true, true)).await;

            // 1 and 1b, even for an unbound session on an unknown channel
            let answer = case.create(&unbound(), UNKNOWN_CHANNEL, 0, now).await;
            assert_eq!(feature_disabled(error_of(answer, "1")), "e2ee");
            case.settings.files.e2ee_enabled = true;
            let answer = case.create(&unbound(), UNKNOWN_CHANNEL, 0, now).await;
            assert_eq!(
                feature_disabled(error_of(answer, "1b")),
                "protected_attachments"
            );
            case.settings.files.attachments = true;

            // 1c: the one 404, before the session is looked at
            let answer = case.create(&unbound(), UNKNOWN_CHANNEL, 0, now).await;
            assert_not_found(answer, "1c").await;
            case.settings.chunked = true;

            // 2: no bound device (an unbound session, a bot, no device at all)
            for (who, what) in [
                (unbound(), "unbound session"),
                (bot(), "bot"),
                (caller(OWNER, SESSION), "user without a device"),
            ] {
                assert_not_authenticated(case.create(&who, UNKNOWN_CHANNEL, 0, now).await, what);
            }

            // 3 to 5
            assert_not_found(case.create(&me, UNKNOWN_CHANNEL, SMALL, now).await, "3").await;
            assert_not_found(
                case.create(&outsider(), CHANNEL, SMALL, now).await,
                "4 member",
            )
            .await;
            assert_not_found(case.create(&me, CHANNEL, SMALL, now).await, "4 seat").await;
            set_seat(&case.db, MEMBER, true).await;

            // 5b: SendMessage, then UploadFiles
            let answer = case.create(&me, CHANNEL, SMALL, now).await;
            assert_eq!(missing_permission(error_of(answer, "5b")), "SendMessage");
            put_channel(&case.db, deny(ChannelPermission::UploadFiles as i64)).await;
            let answer = case.create(&me, CHANNEL, SMALL, now).await;
            assert_eq!(missing_permission(error_of(answer, "5b")), "UploadFiles");
            put_channel(&case.db, channel(CHANNEL, true, None)).await;

            // 6
            let answer = case.create(&me, CHANNEL, SMALL, now).await;
            assert!(matches!(error_of(answer, "6"), ErrorType::ProtTankFrozen));
            set_entitlement(&case.db, ChannelEntitlementState::Active, 10).await;

            // 6b: the lost signer, then the pending removal
            let answer = case.create(&me, CHANNEL, SMALL, now).await;
            assert_eq!(resecuring(error_of(answer, "6b")), "owner_device_lost");
            put_group(&case.db, text_group(false, true)).await;
            let answer = case.create(&me, CHANNEL, SMALL, now).await;
            assert_eq!(resecuring(error_of(answer, "6b")), "pending_removal");
            put_group(&case.db, text_group(false, false)).await;

            // 7: at or under the floor, then over the tier
            for size in [i64::MIN, -1, 0, 1, TEST_FLOOR as i64] {
                let answer = case.create(&me, CHANNEL, size, now).await;
                assert!(
                    matches!(error_of(answer, "7 floor"), ErrorType::FileTooSmall),
                    "{size}"
                );
            }
            assert_too_large(
                case.create(&me, CHANNEL, DEFAULT_CAP + 1, now).await,
                DEFAULT_CAP,
                "7 tier",
            );

            // 7a: a whole tier released today (OD-R5-12)
            match error_of(case.create(&me, CHANNEL, SMALL, now).await, "7a") {
                ErrorType::ProtectedStorageShareFull { used, max_share } => {
                    assert_eq!((used, max_share), (DEFAULT_CAP, DEFAULT_CAP))
                }
                other => panic!("{other:?}"),
            }
            // The developer tier's cap is larger
            case.settings.block.developer_user_ids = vec![MEMBER.to_string()];

            // 7b
            match error_of(case.create(&me, CHANNEL, SMALL, now).await, "7b") {
                ErrorType::TooManyUploadSessions { max } => assert_eq!(max, 5),
                other => panic!("{other:?}"),
            }
            case.db.delete_upload_session(&parked[0].id).await.unwrap();

            // 8: the pool, 10 slots of 10 bytes
            case.settings.files.storage_per_slot_bytes = 10;
            match error_of(case.create(&me, CHANNEL, SMALL + 1, now).await, "8") {
                ErrorType::ProtectedStorageFull { used, allowance } => {
                    assert_eq!((used, allowance), (0, 100))
                }
                other => panic!("{other:?}"),
            }

            // No refusal wrote anything
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
            assert!(case.reservations(CHANNEL).await.is_empty());
            assert_eq!(case.active(MEMBER).await, 4);

            // Everything repaired: the reservation, the upload, the session
            let created = case.create(&me, CHANNEL, SMALL, now).await.unwrap();
            assert_eq!(created.chunk_size, CHUNK);
            assert_eq!(created.total_parts, 1);
            let upload = case.upload(&created.session_id).await;
            assert_eq!(upload.state, UploadSessionState::Pending);
            assert_eq!(upload.uploader_id, MEMBER);
            assert_eq!(upload.tag, "protected");
            assert_eq!(upload.total_size, SMALL);
            assert_eq!(upload.bucket_id, TEST_BUCKET);
            let blob_id = blob_of(&upload);
            assert_eq!(
                upload.kind,
                UploadSessionKind::ProtectedChannel {
                    channel_id: CHANNEL.to_string(),
                    server_id: SERVER.to_string(),
                    blob_id: blob_id.clone(),
                    sender_device_id: DEVICE.to_string(),
                }
            );
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Reserved);
            assert!(row.chunked);
            assert_eq!(row.size, SMALL);
            assert_eq!(row.uploader_user_id, MEMBER);
            assert_eq!(row.uploader_device_id, DEVICE);
            assert_eq!(row.bucket_id, TEST_BUCKET);
            assert_eq!(row.path, format!("e2ee_pc/{CHANNEL}/{blob_id}"));
            assert_eq!(row.path, upload.path);
            assert_eq!(until_of(&row), millis(&later(now, IDLE_SECS)));
            assert_eq!(case.storage(CHANNEL).await, (0, SMALL));
            assert!(multipart_open(&upload).await);

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
            assert!(!multipart_open(&upload).await);
        })
        .await;
    }

    /// Part: flags, 1c, 2, 3 to 5, the lookup, then state and M4, the
    /// extension, the tier, and the store's own refusals. It does not run
    /// 5b, 6 or 6b: complete does.
    #[tokio::test]
    async fn part_check_order_each_refusal_exact() {
        with_db(|db| async move {
            let mut case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let me = member();
            let upload = case.open(CHANNEL, SMALL, now).await;
            let body = bytes(SMALL, 7);
            let until = until_of(&case.row(&upload).await);

            case.settings.files.e2ee_enabled = false;
            case.settings.files.attachments = false;
            case.settings.chunked = false;
            let answer = case
                .part(&unbound(), UNKNOWN_CHANNEL, "nothing", 1, &body, at)
                .await;
            assert_eq!(feature_disabled(error_of(answer, "1")), "e2ee");
            case.settings.files.e2ee_enabled = true;
            let answer = case
                .part(&unbound(), UNKNOWN_CHANNEL, "nothing", 1, &body, at)
                .await;
            assert_eq!(
                feature_disabled(error_of(answer, "1b")),
                "protected_attachments"
            );
            case.settings.files.attachments = true;
            // 1c, on the live session itself
            let answer = case.part(&me, CHANNEL, &upload.id, 1, &body, at).await;
            assert_not_found(answer, "1c").await;
            case.settings.chunked = true;

            // 2, before the channel or the session is read
            let answer = case
                .part(&unbound(), CHANNEL, &upload.id, 1, &body, at)
                .await;
            assert_not_authenticated(answer, "2");

            // 3 to 5, before the session is read
            let answer = case
                .part(&outsider(), CHANNEL, &upload.id, 1, &body, at)
                .await;
            assert_not_found(answer, "3 to 5").await;

            // The lookup: an unknown id, another member's caller, another
            // channel the caller is seated in (M2)
            let unknown = ulid::Ulid::new().to_string();
            let answer = case.part(&me, CHANNEL, &unknown, 1, &body, at).await;
            assert_not_found(answer, "unknown session").await;
            let answer = case
                .part(&second(), CHANNEL, &upload.id, 1, &body, at)
                .await;
            assert_not_found(answer, "another member").await;
            let answer = case
                .part(&me, OTHER_CHANNEL, &upload.id, 1, &body, at)
                .await;
            assert_not_found(answer, "another channel").await;

            // Nothing moved
            assert!(case.upload(&upload.id).await.parts.is_empty());
            assert_eq!(until_of(&case.row(&upload).await), until);

            // Parts are not held to 5b, 6 or 6b
            put_channel(
                &case.db,
                deny(ChannelPermission::SendMessage as i64 | ChannelPermission::UploadFiles as i64),
            )
            .await;
            set_entitlement(&case.db, ChannelEntitlementState::Frozen, 10).await;
            put_group(&case.db, text_group(true, true)).await;

            // M4: inside the complete budget, refused before the
            // reservation moves
            let late = later_ms(upload.expires_at, -(BUDGET_SECS - 1) * 1_000);
            let answer = case.part(&me, CHANNEL, &upload.id, 1, &body, late).await;
            assert_not_found(answer, "M4").await;
            assert_eq!(until_of(&case.row(&upload).await), until);
            assert_eq!(
                case.upload(&upload.id).await.state,
                UploadSessionState::Pending
            );

            // The index and the exact size, refused before the
            // reservation moves: an invalid PUT is not activity
            for (part_number, len) in [(0, SMALL), (2, SMALL), (1, SMALL - 1), (1, SMALL + 1)] {
                let answer = case
                    .part(&me, CHANNEL, &upload.id, part_number, &bytes(len, 7), at)
                    .await;
                assert!(
                    matches!(error_of(answer, "the store"), ErrorType::InvalidOperation),
                    "part {part_number} of {len} bytes"
                );
                assert_eq!(
                    until_of(&case.row(&upload).await),
                    until,
                    "part {part_number} of {len} bytes moved the reservation"
                );
            }
            assert!(case.upload(&upload.id).await.parts.is_empty());

            // Accepted while the channel is frozen; the same bytes again
            // are success, other bytes are not
            case.part(&me, CHANNEL, &upload.id, 1, &body, at)
                .await
                .unwrap();
            case.part(&me, CHANNEL, &upload.id, 1, &body, at)
                .await
                .unwrap();
            let answer = case
                .part(&me, CHANNEL, &upload.id, 1, &bytes(SMALL, 8), at)
                .await;
            assert!(matches!(
                error_of(answer, "other bytes"),
                ErrorType::UploadSessionConflict
            ));
            assert_eq!(case.upload(&upload.id).await.parts.len(), 1);

            put_channel(&case.db, channel(CHANNEL, true, None)).await;
            set_entitlement(&case.db, ChannelEntitlementState::Active, 10).await;
            put_group(&case.db, text_group(false, false)).await;

            // Not Pending: 404
            case.complete(&me, CHANNEL, &upload.id, at).await.unwrap();
            let answer = case.part(&me, CHANNEL, &upload.id, 1, &body, at).await;
            assert_not_found(answer, "complete").await;

            // The extension comes before the tier: an idle session over the
            // tier is the lost reservation's 404, and its row is left to
            // the idle pass
            case.settings.block.developer_user_ids = vec![MEMBER.to_string()];
            let idle = case.open(CHANNEL, OVER_DEFAULT, now).await;
            let over = case.open(CHANNEL, OVER_DEFAULT, now).await;
            case.settings.block.developer_user_ids = vec![];
            let answer = case
                .part(
                    &me,
                    CHANNEL,
                    &idle.id,
                    1,
                    &bytes(OVER_DEFAULT, 1),
                    later(now, IDLE_SECS + 1),
                )
                .await;
            assert_not_found(answer, "idle over the tier").await;
            assert_eq!(
                case.upload(&idle.id).await.state,
                UploadSessionState::Aborted
            );
            assert_eq!(case.row(&idle).await.state, ProtectedBlobState::Reserved);

            // The tier, last before the store
            assert_too_large(
                case.part(&me, CHANNEL, &over.id, 1, &bytes(OVER_DEFAULT, 1), at)
                    .await,
                DEFAULT_CAP,
                "tier",
            );
        })
        .await;
    }

    /// Complete: flags, 1c, 2, 3 to 5, the lookup, then 5b, 6, 6b, the
    /// state, M4, the part set, the tier
    #[tokio::test]
    async fn complete_check_order_each_refusal_exact() {
        with_db(|db| async move {
            let mut case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let me = member();
            let upload = case.open_with_part(SMALL, now, at).await;

            case.settings.files.e2ee_enabled = false;
            case.settings.files.attachments = false;
            case.settings.chunked = false;
            let answer = case
                .complete(&unbound(), UNKNOWN_CHANNEL, "nothing", at)
                .await;
            assert_eq!(feature_disabled(error_of(answer, "1")), "e2ee");
            case.settings.files.e2ee_enabled = true;
            let answer = case
                .complete(&unbound(), UNKNOWN_CHANNEL, "nothing", at)
                .await;
            assert_eq!(
                feature_disabled(error_of(answer, "1b")),
                "protected_attachments"
            );
            case.settings.files.attachments = true;
            assert_not_found(case.complete(&me, CHANNEL, &upload.id, at).await, "1c").await;
            case.settings.chunked = true;
            assert_not_authenticated(
                case.complete(&unbound(), CHANNEL, &upload.id, at).await,
                "2",
            );
            assert_not_found(
                case.complete(&outsider(), CHANNEL, &upload.id, at).await,
                "3 to 5",
            )
            .await;
            assert_not_found(
                case.complete(&second(), CHANNEL, &upload.id, at).await,
                "another member",
            )
            .await;
            assert_not_found(
                case.complete(&me, OTHER_CHANNEL, &upload.id, at).await,
                "another channel",
            )
            .await;

            // 5b, 6, 6b, in that order
            put_channel(
                &case.db,
                deny(ChannelPermission::SendMessage as i64 | ChannelPermission::UploadFiles as i64),
            )
            .await;
            set_entitlement(&case.db, ChannelEntitlementState::Frozen, 10).await;
            put_group(&case.db, text_group(true, true)).await;
            let answer = case.complete(&me, CHANNEL, &upload.id, at).await;
            assert_eq!(missing_permission(error_of(answer, "5b")), "SendMessage");
            put_channel(&case.db, deny(ChannelPermission::UploadFiles as i64)).await;
            let answer = case.complete(&me, CHANNEL, &upload.id, at).await;
            assert_eq!(missing_permission(error_of(answer, "5b")), "UploadFiles");
            put_channel(&case.db, channel(CHANNEL, true, None)).await;
            let answer = case.complete(&me, CHANNEL, &upload.id, at).await;
            assert!(matches!(error_of(answer, "6"), ErrorType::ProtTankFrozen));
            set_entitlement(&case.db, ChannelEntitlementState::Active, 10).await;
            let answer = case.complete(&me, CHANNEL, &upload.id, at).await;
            assert_eq!(resecuring(error_of(answer, "6b")), "owner_device_lost");
            put_group(&case.db, text_group(false, true)).await;
            let answer = case.complete(&me, CHANNEL, &upload.id, at).await;
            assert_eq!(resecuring(error_of(answer, "6b")), "pending_removal");
            put_group(&case.db, text_group(false, false)).await;

            // M4
            let late = later_ms(upload.expires_at, -(BUDGET_SECS - 1) * 1_000);
            assert_not_found(case.complete(&me, CHANNEL, &upload.id, late).await, "M4").await;
            assert_eq!(
                case.upload(&upload.id).await.state,
                UploadSessionState::Pending
            );

            // The part set, after M4 and before the tier: two parts
            // declared, only the last stored, over the default tier
            case.settings.block.developer_user_ids = vec![MEMBER.to_string()];
            let partial = case.open(CHANNEL, CHUNK + SMALL, now).await;
            case.part(&me, CHANNEL, &partial.id, 2, &bytes(SMALL, 2), at)
                .await
                .unwrap();
            let over = case.open_with_part(OVER_DEFAULT, now, at).await;
            case.settings.block.developer_user_ids = vec![];
            let late = later_ms(partial.expires_at, -(BUDGET_SECS - 1) * 1_000);
            assert_not_found(
                case.complete(&me, CHANNEL, &partial.id, late).await,
                "M4 before the part set",
            )
            .await;
            let answer = case.complete(&me, CHANNEL, &partial.id, at).await;
            assert!(matches!(
                error_of(answer, "part set"),
                ErrorType::UploadIncomplete
            ));

            // The tier
            assert_too_large(
                case.complete(&me, CHANNEL, &over.id, at).await,
                DEFAULT_CAP,
                "tier",
            );
            assert_eq!(
                case.upload(&over.id).await.state,
                UploadSessionState::Aborted
            );

            // Complete, and a retry
            let id = case.complete(&me, CHANNEL, &upload.id, at).await.unwrap();
            assert_eq!(id, blob_of(&upload));
            assert_eq!(
                case.complete(&me, CHANNEL, &upload.id, at).await.unwrap(),
                id
            );

            // Completed is answered after 5b, 6 and 6b as well
            set_entitlement(&case.db, ChannelEntitlementState::Frozen, 10).await;
            let answer = case.complete(&me, CHANNEL, &upload.id, at).await;
            assert!(matches!(
                error_of(answer, "6 when completed"),
                ErrorType::ProtTankFrozen
            ));
            set_entitlement(&case.db, ChannelEntitlementState::Active, 10).await;

            // Aborted: 404
            case.abort(&me, CHANNEL, &partial.id).await.unwrap();
            assert_not_found(
                case.complete(&me, CHANNEL, &partial.id, at).await,
                "aborted",
            )
            .await;
        })
        .await;
    }

    /// Every route answers the very same 404 for every miss of steps 3 to
    /// 5, before it reads the session, and changes nothing
    #[tokio::test]
    async fn steps_3_to_5_answer_one_404_on_every_route() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let upload = case.open(CHANNEL, SMALL, now).await;
            let until = until_of(&case.row(&upload).await);
            let body = bytes(SMALL, 3);
            let seated = || group(&[(MEMBER, DEVICE), (SECOND, SECOND_DEVICE)]);

            let mut answered = 0;
            for miss in [
                "unknown channel",
                "not protected",
                "no ViewChannel",
                "not a member",
                "staff",
                "no seat",
                "another device of the user",
                "no open group",
                "a Call group only",
            ] {
                let mut who = member();
                let mut channel_id = CHANNEL;
                match miss {
                    "unknown channel" => channel_id = UNKNOWN_CHANNEL,
                    "not protected" => put_channel(&case.db, channel(CHANNEL, false, None)).await,
                    "no ViewChannel" => {
                        put_channel(&case.db, deny(ChannelPermission::ViewChannel as i64)).await
                    }
                    "not a member" => who = outsider(),
                    "staff" => who = staff(),
                    "no seat" => set_seat(&case.db, MEMBER, false).await,
                    "another device of the user" => {
                        put_group(
                            &case.db,
                            group(&[(MEMBER, OTHER_DEVICE), (SECOND, SECOND_DEVICE)]),
                        )
                        .await
                    }
                    "no open group" => {
                        let mut closed = seated();
                        closed.open = false;
                        put_group(&case.db, closed).await
                    }
                    "a Call group only" => {
                        let mut call = seated();
                        call.kind = MlsGroupKind::Call;
                        put_group(&case.db, call).await
                    }
                    _ => unreachable!(),
                }

                let routes = [
                    (
                        "create",
                        refusal(case.create(&who, channel_id, SMALL, at).await, miss),
                    ),
                    (
                        "part",
                        refusal(
                            case.part(&who, channel_id, &upload.id, 1, &body, at).await,
                            miss,
                        ),
                    ),
                    (
                        "status",
                        refusal(case.status(&who, channel_id, &upload.id).await, miss),
                    ),
                    (
                        "complete",
                        refusal(case.complete(&who, channel_id, &upload.id, at).await, miss),
                    ),
                    (
                        "abort",
                        refusal(case.abort(&who, channel_id, &upload.id).await, miss),
                    ),
                ];
                for (route, error) in routes {
                    assert_eq!(wire(error).await, not_found_wire(), "{miss}: {route}");
                    answered += 1;
                }

                put_channel(&case.db, channel(CHANNEL, true, None)).await;
                set_seat(&case.db, MEMBER, true).await;
                put_group(&case.db, seated()).await;
            }
            assert_eq!(answered, 45);

            // The same answer as a session that does not exist
            let unknown = ulid::Ulid::new().to_string();
            assert_eq!(
                wire(refusal(
                    case.status(&member(), CHANNEL, &unknown).await,
                    "unknown"
                ))
                .await,
                not_found_wire()
            );

            // Nothing changed: the session, the row, the store, the counters
            let after = case.upload(&upload.id).await;
            assert_eq!(after.state, UploadSessionState::Pending);
            assert!(after.parts.is_empty());
            assert_eq!(until_of(&case.row(&upload).await), until);
            assert_eq!(case.storage(CHANNEL).await, (0, SMALL));
            assert_eq!(case.active(MEMBER).await, 1);
            assert!(multipart_open(&upload).await);

            // And the routes work again once the access is back
            case.part(&member(), CHANNEL, &upload.id, 1, &body, at)
                .await
                .unwrap();
            case.abort(&member(), CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    // -----------------------------------------------------------------
    // M2, I9
    // -----------------------------------------------------------------

    /// A session is bound to the channel it was created in: through
    /// another channel the caller is seated in, every route answers the
    /// unknown-session 404 and changes nothing
    #[tokio::test]
    async fn m2_cross_channel_session_404_on_part_status_complete_abort() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let me = member();
            let body = bytes(SMALL, 5);

            let upload = case.open(OTHER_CHANNEL, SMALL, now).await;
            let row = case.row(&upload).await;
            assert_eq!(row.channel_id, OTHER_CHANNEL);
            let until = until_of(&row);

            let unknown = ulid::Ulid::new().to_string();
            let miss = wire(refusal(
                case.status(&me, CHANNEL, &unknown).await,
                "unknown",
            ))
            .await;
            assert_eq!(miss, not_found_wire());

            let part = case.part(&me, CHANNEL, &upload.id, 1, &body, at).await;
            assert_eq!(wire(refusal(part, "part")).await, miss);
            let status = case.status(&me, CHANNEL, &upload.id).await;
            assert_eq!(wire(refusal(status, "status")).await, miss);
            let complete = case.complete(&me, CHANNEL, &upload.id, at).await;
            assert_eq!(wire(refusal(complete, "complete")).await, miss);
            let abort = case.abort(&me, CHANNEL, &upload.id).await;
            assert_eq!(wire(refusal(abort, "abort")).await, miss);

            // Nothing moved
            let after = case.upload(&upload.id).await;
            assert_eq!(after.state, UploadSessionState::Pending);
            assert!(after.parts.is_empty());
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Reserved);
            assert_eq!(until_of(&row), until);
            assert_eq!(case.storage(OTHER_CHANNEL).await, (0, SMALL));
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
            assert!(multipart_open(&upload).await);

            // A session of the same user on another device: 404 as well
            let mut sibling = UploadSession::new_e2ee(
                MEMBER.to_string(),
                UploadSessionKind::ProtectedChannel {
                    channel_id: CHANNEL.to_string(),
                    server_id: SERVER.to_string(),
                    blob_id: ulid::Ulid::new().to_string(),
                    sender_device_id: OTHER_DEVICE.to_string(),
                },
                SMALL,
                CHUNK,
                TEST_BUCKET.to_string(),
                Duration::hours(48),
            );
            sibling.s3_upload_id = "not-an-upload".to_string();
            case.db.insert_upload_session(&sibling).await.unwrap();
            let status = case.status(&me, CHANNEL, &sibling.id).await;
            assert_eq!(wire(refusal(status, "sibling device")).await, miss);

            // Through its own channel it is live
            let status = case.status(&me, OTHER_CHANNEL, &upload.id).await.unwrap();
            assert_eq!(status.state, "Pending");
            assert_eq!(status.blob_id, None);
            case.part(&me, OTHER_CHANNEL, &upload.id, 1, &body, at)
                .await
                .unwrap();
            let id = case
                .complete(&me, OTHER_CHANNEL, &upload.id, at)
                .await
                .unwrap();
            assert_eq!(id, blob_of(&upload));
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Uploaded);
            assert_eq!(row.channel_id, OTHER_CHANNEL);
            assert!(object_at(&upload).await);
            let status = case.status(&me, OTHER_CHANNEL, &upload.id).await.unwrap();
            assert_eq!(status.state, "Completed");
            assert_eq!(status.blob_id.as_deref(), Some(id.as_str()));

            // And the other way round
            let here = case.open(CHANNEL, SMALL, now).await;
            let status = case.status(&me, OTHER_CHANNEL, &here.id).await;
            assert_eq!(wire(refusal(status, "the other way")).await, miss);
            case.abort(&me, CHANNEL, &here.id).await.unwrap();
        })
        .await;
    }

    /// Every route but create on `upload`, which must answer 404 and stay
    /// as it was
    async fn assert_surface_refuses(case: &Case, upload: &UploadSession) {
        let me = member();
        let at = later(now_ms(), 60);
        let body = bytes(SMALL, 9);

        let part = case.part(&me, CHANNEL, &upload.id, 1, &body, at).await;
        assert_not_found(part, "part").await;
        let status = case.status(&me, CHANNEL, &upload.id).await;
        assert_not_found(status, "status").await;
        let complete = case.complete(&me, CHANNEL, &upload.id, at).await;
        assert_not_found(complete, "complete").await;
        let abort = case.abort(&me, CHANNEL, &upload.id).await;
        assert_not_found(abort, "abort").await;

        let after = case.upload(&upload.id).await;
        assert_eq!(after.state, UploadSessionState::Pending);
        assert!(after.parts.is_empty());
        assert_eq!(after.kind, upload.kind);
    }

    #[tokio::test]
    async fn i9_attachment_session_via_protected_surface_404() {
        with_db(|db| async move {
            let case = Case::new(db);
            let mut plain = plaintext_session(MEMBER);
            plain.s3_upload_id = "not-an-upload".to_string();
            case.db.insert_upload_session(&plain).await.unwrap();
            assert_surface_refuses(&case, &plain).await;
        })
        .await;
    }

    /// A DM session of the very same device: only the kind tells it apart
    #[tokio::test]
    async fn i9_e2ee_session_via_protected_surface_404() {
        with_db(|db| async move {
            let case = Case::new(db);
            let mut dm = UploadSession::new_e2ee(
                MEMBER.to_string(),
                UploadSessionKind::E2ee {
                    sender_device_id: DEVICE.to_string(),
                    recipients: vec![],
                },
                SMALL,
                CHUNK,
                TEST_BUCKET.to_string(),
                Duration::hours(48),
            );
            dm.s3_upload_id = "not-an-upload".to_string();
            assert!(dm.is_owned_by_device(MEMBER, DEVICE));
            case.db.insert_upload_session(&dm).await.unwrap();
            assert_surface_refuses(&case, &dm).await;
        })
        .await;
    }

    // -----------------------------------------------------------------
    // Quota
    // -----------------------------------------------------------------

    /// 10 slots of 100 bytes and a 60 % share: three 200-byte uploads per
    /// member, five in all
    fn racing_settings() -> UploadSettings {
        let mut settings = test_settings();
        settings.files.storage_per_slot_bytes = 100;
        settings.files.storage_max_share_pct = 60;
        settings
    }

    /// Two members race four creates each, in parallel, three rounds: the
    /// pool and each share hold every time, and exactly the creates that
    /// fit are let in
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn racing_creates_never_exceed_pool_or_share() {
        with_db(|db| async move {
            let case = Case::new(db);
            for round in 0..3 {
                let now = now_ms();
                let mut tasks = vec![];
                for who in [
                    member(),
                    second(),
                    member(),
                    second(),
                    member(),
                    second(),
                    member(),
                    second(),
                ] {
                    let db = case.db.clone();
                    tasks.push(tokio::spawn(async move {
                        let settings = racing_settings();
                        let created =
                            create(&db, &who.user, &who.session, CHANNEL, 200, now, &settings)
                                .await;
                        (who, created)
                    }));
                }

                let mut won = vec![];
                for task in tasks {
                    let (who, created) = task.await.unwrap();
                    match created {
                        Ok(created) => won.push((who, created.session_id)),
                        Err(error) => match error.error_type {
                            ErrorType::ProtectedStorageFull { allowance, .. } => {
                                assert_eq!(allowance, 1_000, "round {round}")
                            }
                            ErrorType::ProtectedStorageShareFull { used, max_share } => {
                                assert_eq!((used, max_share), (600, 600), "round {round}")
                            }
                            other => panic!("round {round}: {other:?}"),
                        },
                    }
                }

                assert_eq!(won.len(), 5, "round {round}");
                for user_id in [MEMBER, SECOND] {
                    let theirs = won.iter().filter(|(who, _)| who.user.id == user_id).count();
                    assert!((2..=3).contains(&theirs), "round {round}: {theirs}");
                    assert_eq!(case.active(user_id).await, theirs as u64);
                }
                assert_eq!(case.storage(CHANNEL).await, (0, 1_000), "round {round}");
                let rows = case.reservations(CHANNEL).await;
                assert_eq!(rows.len(), 5);
                assert!(rows.iter().all(|row| row.size == 200));
                for (_, session_id) in &won {
                    let upload = case.upload(session_id).await;
                    assert_eq!(upload.state, UploadSessionState::Pending);
                    assert!(multipart_open(&upload).await);
                }

                // Self-aborts past the day's first are charged: at most
                // 5 x 200 bytes per member before the last round, under
                // the 1_028 that would refuse its creates at step 7a
                for (who, session_id) in &won {
                    abort(
                        &case.db,
                        &who.user,
                        &who.session,
                        CHANNEL,
                        session_id,
                        now,
                        &racing_settings(),
                    )
                    .await
                    .unwrap();
                }
                assert_eq!(case.storage(CHANNEL).await, (0, 0), "round {round}");
            }
        })
        .await;
    }

    /// Abort releases the full reservation at once (the day's first one
    /// uncharged), drops the stored parts, and is idempotent; a complete
    /// upload is not cancelled
    #[tokio::test]
    async fn abort_releases_reservation() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let me = member();

            let upload = case.open_with_part(SMALL, now, at).await;
            assert_eq!(case.storage(CHANNEL).await, (0, SMALL));
            assert!(multipart_open(&upload).await);

            case.abort_at(&me, CHANNEL, &upload.id, now).await.unwrap();
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Deleted);
            assert_eq!(
                row.deleted_reason,
                Some(ProtectedBlobDeletedReason::Aborted)
            );
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
            assert_eq!(
                case.upload(&upload.id).await.state,
                UploadSessionState::Aborted
            );
            assert!(!multipart_open(&upload).await);
            assert!(!object_at(&upload).await);
            // The day's first self-abort is not charged (OQ-5, HOLD-LOOP)
            assert_eq!(case.released(CHANNEL, MEMBER, release_day(&now)).await, 0);
            assert_eq!(case.active(MEMBER).await, 0);

            // Again: the same answer, nothing more
            case.abort_at(&me, CHANNEL, &upload.id, now).await.unwrap();
            assert_eq!(case.released(CHANNEL, MEMBER, release_day(&now)).await, 0);
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
            let status = case.status(&me, CHANNEL, &upload.id).await.unwrap();
            assert_eq!(status.state, "Aborted");

            // No part and no complete after it
            let part = case
                .part(&me, CHANNEL, &upload.id, 1, &bytes(SMALL, 1), at)
                .await;
            assert_not_found(part, "part after abort").await;
            let complete = case.complete(&me, CHANNEL, &upload.id, at).await;
            assert_not_found(complete, "complete after abort").await;

            // A complete upload is not cancelled, and its file stays
            let done = case.open_with_part(SMALL, now, at).await;
            case.complete(&me, CHANNEL, &done.id, at).await.unwrap();
            let answer = case.abort(&me, CHANNEL, &done.id).await;
            assert!(matches!(
                error_of(answer, "abort after complete"),
                ErrorType::UploadSessionConflict
            ));
            assert_eq!(case.row(&done).await.state, ProtectedBlobState::Uploaded);
            assert_eq!(case.storage(CHANNEL).await, (SMALL, 0));
            assert!(object_at(&done).await);
        })
        .await;
    }

    /// Design 4.2.4: two 5 GB slots at a 50 % share allow 5_000_000_000,
    /// under the ciphertext of one 5 GB file, so that upload is refused by
    /// the share; a 4 GB one fits, once
    #[tokio::test]
    async fn share_cap_refuses_5gb_on_two_slot_pool() {
        with_db(|db| async move {
            let mut case = Case::new(db);
            let now = now_ms();
            let me = member();
            case.settings = UploadSettings {
                files: Settings {
                    storage_per_slot_bytes: 5_000_000_000,
                    storage_max_share_pct: 50,
                    ..files_settings()
                },
                chunked: true,
                block: E2eeAttachmentFeatures::default(),
                floor: CHUNKED_FLOOR,
                endpoint: TEST_ENDPOINT.to_string(),
                region: TEST_REGION.to_string(),
                test_max_bytes: None,
            };
            set_entitlement(&case.db, ChannelEntitlementState::Active, 2).await;
            assert_eq!(case.settings.tier(MEMBER).max_ciphertext, 5_000_076_316);

            let refused = refusal(case.create(&me, CHANNEL, 5_000_076_316, now).await, "5 GB");
            assert_eq!(
                wire(refused).await,
                (
                    409,
                    serde_json::json!({
                        "type": "ProtectedStorageShareFull",
                        "used": 0,
                        "max_share": 5_000_000_000_i64
                    })
                )
            );
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
            assert_eq!(case.active(MEMBER).await, 0);

            let first = case.create(&me, CHANNEL, 4_000_000_000, now).await.unwrap();
            assert_eq!(first.total_parts, 120);
            assert_eq!(case.storage(CHANNEL).await, (0, 4_000_000_000));
            match error_of(
                case.create(&me, CHANNEL, 4_000_000_000, now).await,
                "a second 4 GB",
            ) {
                ErrorType::ProtectedStorageShareFull { used, max_share } => {
                    assert_eq!((used, max_share), (4_000_000_000, 5_000_000_000))
                }
                other => panic!("{other:?}"),
            }

            case.abort(&me, CHANNEL, &first.session_id).await.unwrap();
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
        })
        .await;
    }

    /// OD-R5-12: once an uploader's released reservations in a channel
    /// reach a whole tier today, their next create there is refused before
    /// anything is reserved; other uploaders, channels and days are not
    #[tokio::test]
    async fn daily_release_cap_refuses_next_create() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let day = release_day(&now);
            let idle = later(now, IDLE_SECS + 1);
            let me = member();

            // A tier less one byte released by the idle pass: still allowed
            let first = case.open(CHANNEL, DEFAULT_CAP - 1, now).await;
            assert!(case
                .db
                .mark_idle_protected_reservation(&blob_of(&first), idle, day)
                .await
                .unwrap());
            case.abort(&me, CHANNEL, &first.id).await.unwrap();
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, DEFAULT_CAP - 1);

            let second_upload = case.open(CHANNEL, SMALL, now).await;
            assert!(case
                .db
                .mark_idle_protected_reservation(&blob_of(&second_upload), idle, day)
                .await
                .unwrap());
            case.abort(&me, CHANNEL, &second_upload.id).await.unwrap();
            let released = DEFAULT_CAP - 1 + SMALL;
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, released);

            // At or over the tier: refused, nothing written
            let refused = refusal(case.create(&me, CHANNEL, SMALL, now).await, "over the cap");
            assert_eq!(
                wire(refused).await,
                (
                    409,
                    serde_json::json!({
                        "type": "ProtectedStorageShareFull",
                        "used": released,
                        "max_share": DEFAULT_CAP
                    })
                )
            );
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
            assert_eq!(case.active(MEMBER).await, 0);

            // Per uploader, per channel, per UTC day
            let theirs = case.create(&second(), CHANNEL, SMALL, now).await.unwrap();
            case.abort(&second(), CHANNEL, &theirs.session_id)
                .await
                .unwrap();
            let elsewhere = case.create(&me, OTHER_CHANNEL, SMALL, now).await.unwrap();
            case.abort(&me, OTHER_CHANNEL, &elsewhere.session_id)
                .await
                .unwrap();
            let tomorrow = later(now, 86_400);
            let next_day = case.create(&me, CHANNEL, SMALL, tomorrow).await.unwrap();
            case.abort(&me, CHANNEL, &next_day.session_id)
                .await
                .unwrap();

            // None of these self-aborts was charged: each is the first of
            // its member, channel and day (the two above found their rows
            // already taken by the idle pass, which is not a self-abort)
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, released);
            assert_eq!(case.released(CHANNEL, SECOND, day).await, 0);
            assert_eq!(case.released(OTHER_CHANNEL, MEMBER, day).await, 0);
        })
        .await;
    }

    // -----------------------------------------------------------------
    // M3, M4, N2
    // -----------------------------------------------------------------

    /// Every part moves the reservation to two hours past the part
    #[tokio::test]
    async fn m3_part_moves_reserved_until() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let me = member();
            let body = bytes(SMALL, 4);
            let upload = case.open(CHANNEL, SMALL, now).await;
            assert_eq!(
                until_of(&case.row(&upload).await),
                millis(&later(now, IDLE_SECS))
            );

            let first = later(now, 1_800);
            case.part(&me, CHANNEL, &upload.id, 1, &body, first)
                .await
                .unwrap();
            assert_eq!(
                until_of(&case.row(&upload).await),
                millis(&later(first, IDLE_SECS))
            );

            // A retry of the same part keeps the upload alive as well
            let retry = later(first, 3_600);
            case.part(&me, CHANNEL, &upload.id, 1, &body, retry)
                .await
                .unwrap();
            assert_eq!(
                until_of(&case.row(&upload).await),
                millis(&later(retry, IDLE_SECS))
            );

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// A part after the idle window finds the row lost: 404, the session
    /// is given up and its multipart upload aborted. The row is the idle
    /// pass's, which charges the day.
    #[tokio::test]
    async fn m3_idle_row_refused_and_multipart_aborted() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let me = member();
            let body = bytes(SMALL, 6);
            let deadline = later(now, IDLE_SECS);

            // At the deadline itself the reservation is still live
            let edge = case.open(CHANNEL, SMALL, now).await;
            case.part(&me, CHANNEL, &edge.id, 1, &body, deadline)
                .await
                .unwrap();
            assert_eq!(
                until_of(&case.row(&edge).await),
                millis(&later(deadline, IDLE_SECS))
            );

            // One millisecond past it, it is not
            let upload = case.open(CHANNEL, SMALL, now).await;
            assert!(multipart_open(&upload).await);
            let idle = later_ms(deadline, 1);
            let answer = case.part(&me, CHANNEL, &upload.id, 1, &body, idle).await;
            assert_not_found(answer, "idle").await;
            assert_eq!(
                case.upload(&upload.id).await.state,
                UploadSessionState::Aborted
            );
            assert!(!multipart_open(&upload).await);
            assert!(!object_at(&upload).await);

            // The part did not release the row: the idle pass takes it
            let blob_id = blob_of(&upload);
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Reserved);
            assert!(case
                .db
                .fetch_idle_chunked_reservations(idle, None, 100)
                .await
                .unwrap()
                .iter()
                .any(|row| row.id == blob_id));
            assert_eq!(case.storage(CHANNEL).await, (0, 2 * SMALL));
            let day = release_day(&idle);
            assert!(case
                .db
                .mark_idle_protected_reservation(&blob_id, idle, day)
                .await
                .unwrap());
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, SMALL);
            assert_eq!(case.storage(CHANNEL).await, (0, SMALL));

            // The session stays given up
            let answer = case.part(&me, CHANNEL, &upload.id, 1, &body, now).await;
            assert_not_found(answer, "after").await;

            case.abort(&me, CHANNEL, &edge.id).await.unwrap();
        })
        .await;
    }

    /// A complete at the last moment M4 allows moves the reservation past
    /// the session's expiry, by the budget and the grace; one later is
    /// refused and moves nothing
    #[tokio::test]
    async fn m4_complete_near_expiry_extends_past_expiry() {
        with_db(|db| async move {
            let mut case = Case::new(db);
            // An idle window longer than the session: the row lives to the
            // session's expiry plus the grace
            case.settings.block.idle_window_secs = 400_000;
            let now = now_ms();
            let me = member();

            let upload = case.open_with_part(SMALL, now, later(now, 60)).await;
            assert_eq!(
                until_of(&case.row(&upload).await),
                millis(&upload.expires_at) + GRACE_SECS * 1_000
            );

            let last = later_ms(upload.expires_at, -(BUDGET_SECS + 1) * 1_000);
            let id = case.complete(&me, CHANNEL, &upload.id, last).await.unwrap();
            assert_eq!(id, blob_of(&upload));
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Uploaded);
            assert_eq!(
                until_of(&row),
                millis(&last) + (BUDGET_SECS + GRACE_SECS) * 1_000
            );
            assert!(until_of(&row) > millis(&upload.expires_at));
            assert!(object_at(&upload).await);

            let late_upload = case.open_with_part(SMALL, now, later(now, 60)).await;
            let until = until_of(&case.row(&late_upload).await);
            let late = later_ms(late_upload.expires_at, -(BUDGET_SECS - 1) * 1_000);
            let answer = case.complete(&me, CHANNEL, &late_upload.id, late).await;
            assert_not_found(answer, "inside the budget").await;
            assert_eq!(
                case.upload(&late_upload.id).await.state,
                UploadSessionState::Pending
            );
            assert_eq!(until_of(&case.row(&late_upload).await), until);
            assert!(!object_at(&late_upload).await);

            case.abort(&me, CHANNEL, &late_upload.id).await.unwrap();
        })
        .await;
    }

    /// N2: create reserves for two hours; arm (a)'s age listing never sees
    /// the row and the idle listing sees it only past the window. A short
    /// session ends the window at its expiry plus the grace.
    #[tokio::test]
    async fn n2_create_sets_two_hour_window() {
        with_db(|db| async move {
            let mut case = Case::new(db);
            let now = now_ms();
            let me = member();

            let upload = case.open(CHANNEL, SMALL, now).await;
            let blob_id = blob_of(&upload);
            let deadline = later(now, IDLE_SECS);
            assert_eq!(until_of(&case.row(&upload).await), millis(&deadline));
            assert_eq!(
                millis(&upload.expires_at) - millis(&upload.created_at),
                48 * 3_600 * 1_000
            );

            let listed = |rows: Vec<ProtectedChannelBlob>| rows.iter().any(|row| row.id == blob_id);
            assert!(!listed(
                case.db
                    .fetch_stale_protected_blobs(later(now, 7 * 3_600), None, 100)
                    .await
                    .unwrap()
            ));
            assert!(!listed(
                case.db
                    .fetch_idle_chunked_reservations(deadline, None, 100)
                    .await
                    .unwrap()
            ));
            assert!(listed(
                case.db
                    .fetch_idle_chunked_reservations(later_ms(deadline, 1), None, 100)
                    .await
                    .unwrap()
            ));

            // A one-hour session with a half-hour grace
            case.settings.block.default_session_ttl_hours = 1;
            case.settings.block.complete_grace_secs = 1_800;
            let short = case.open(CHANNEL, SMALL, now).await;
            let until = until_of(&case.row(&short).await);
            assert_eq!(until, millis(&short.expires_at) + 1_800 * 1_000);
            assert!(until < millis(&deadline));

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
            case.abort(&me, CHANNEL, &short.id).await.unwrap();
        })
        .await;
    }

    // -----------------------------------------------------------------
    // N3
    // -----------------------------------------------------------------

    /// Complete extends before it assembles or commits: an idle pass that
    /// runs between the two, one millisecond past the old deadline, can no
    /// longer take the row. A control on the same clock without the
    /// complete is taken. Then complete and the idle pass race, round after
    /// round: exactly one wins, and each outcome is whole.
    #[tokio::test]
    async fn n3_complete_wins_idle_boundary_race() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let me = member();
            let at = later(now, 60);
            // The last live instant of a row whose part came at `at`, and
            // the first instant the idle pass may take it
            let boundary = later(at, IDLE_SECS);
            let past = later_ms(boundary, 1);
            let day = release_day(&past);

            let upload = case.open_with_part(SMALL, now, at).await;
            assert_eq!(until_of(&case.row(&upload).await), millis(&boundary));

            let taken = Arc::new(Mutex::new(None));
            let (hook_db, hook_blob, hook_taken) =
                (case.db.clone(), blob_of(&upload), taken.clone());
            run_before_complete_begins(async move {
                let result = hook_db
                    .mark_idle_protected_reservation(&hook_blob, past, day)
                    .await
                    .unwrap();
                *hook_taken.lock().unwrap() = Some(result);
            });
            let id = case
                .complete(&me, CHANNEL, &upload.id, boundary)
                .await
                .unwrap();
            assert_eq!(
                *taken.lock().unwrap(),
                Some(false),
                "the idle pass took a row complete had extended"
            );
            assert_eq!(id, blob_of(&upload));
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Uploaded);
            assert_eq!(
                until_of(&row),
                millis(&boundary) + (BUDGET_SECS + GRACE_SECS) * 1_000
            );
            assert!(object_at(&upload).await);
            assert_eq!(
                case.upload(&upload.id).await.state,
                UploadSessionState::Completed
            );
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);

            // The control: the same row state, no complete, the same pass
            let control = case.open_with_part(SMALL, now, at).await;
            assert!(case
                .db
                .mark_idle_protected_reservation(&blob_of(&control), past, day)
                .await
                .unwrap());
            case.abort(&me, CHANNEL, &control.id).await.unwrap();

            // The race
            let (mut completed, mut idled) = (0, 0);
            for round in 0..8 {
                let racer = case.open_with_part(SMALL, now, at).await;
                let racer_blob = blob_of(&racer);
                let (answer, taken) = tokio::join!(
                    case.complete(&me, CHANNEL, &racer.id, boundary),
                    case.db
                        .mark_idle_protected_reservation(&racer_blob, past, day)
                );
                let taken = taken.unwrap();
                let row = case.row(&racer).await;
                let state = case.upload(&racer.id).await.state;
                match answer {
                    Ok(id) => {
                        assert!(!taken, "round {round}: both won");
                        assert_eq!(id, racer_blob);
                        assert_eq!(row.state, ProtectedBlobState::Uploaded);
                        assert_eq!(state, UploadSessionState::Completed);
                        assert!(object_at(&racer).await, "round {round}");
                        completed += 1;
                    }
                    Err(error) => {
                        assert!(taken, "round {round}: neither won: {error:?}");
                        assert_eq!(wire(error).await, not_found_wire());
                        assert_eq!(row.state, ProtectedBlobState::Deleted);
                        assert_eq!(row.deleted_reason, Some(ProtectedBlobDeletedReason::Orphan));
                        assert_eq!(state, UploadSessionState::Aborted);
                        assert!(!object_at(&racer).await, "round {round}");
                        assert!(!multipart_open(&racer).await, "round {round}");
                        idled += 1;
                    }
                }
            }
            assert_eq!(completed + idled, 8);
            println!("n3 race: complete won {completed}, the idle pass won {idled}");
        })
        .await;
    }

    /// The idle pass took the row first: complete answers 404, gives the
    /// session up and leaves no object and no multipart upload
    #[tokio::test]
    async fn n3_idle_mark_wins_complete_gets_404_and_no_object() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let me = member();
            let at = later(now, 60);
            let past = later_ms(at, IDLE_SECS * 1_000 + 1);
            let day = release_day(&past);

            let upload = case.open_with_part(SMALL, now, at).await;
            assert!(multipart_open(&upload).await);
            assert!(case
                .db
                .mark_idle_protected_reservation(&blob_of(&upload), past, day)
                .await
                .unwrap());
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Deleted);
            assert_eq!(row.deleted_reason, Some(ProtectedBlobDeletedReason::Orphan));
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, SMALL);

            let answer = case.complete(&me, CHANNEL, &upload.id, past).await;
            assert_not_found(answer, "lost row").await;
            assert_eq!(
                case.upload(&upload.id).await.state,
                UploadSessionState::Aborted
            );
            assert!(!multipart_open(&upload).await);
            assert!(!object_at(&upload).await);
            assert_eq!(case.row(&upload).await.state, ProtectedBlobState::Deleted);

            // A retry is the same 404
            let answer = case.complete(&me, CHANNEL, &upload.id, past).await;
            assert_not_found(answer, "retry").await;
            assert!(!object_at(&upload).await);
        })
        .await;
    }

    // -----------------------------------------------------------------
    // m4, m7, completion
    // -----------------------------------------------------------------

    /// A tier removed mid-upload: the part and the complete are refused,
    /// the session is given up and the row released `Aborted`, uncharged
    #[tokio::test]
    async fn m4_tier_refusal_marks_row_aborted() {
        with_db(|db| async move {
            let mut case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let me = member();
            let body = bytes(OVER_DEFAULT, 2);

            case.settings.block.developer_user_ids = vec![MEMBER.to_string()];
            let at_part = case.open(CHANNEL, OVER_DEFAULT, now).await;
            let at_complete = case.open_with_part(OVER_DEFAULT, now, at).await;
            assert_eq!(case.storage(CHANNEL).await, (0, 2 * OVER_DEFAULT));
            case.settings.block.developer_user_ids = vec![];

            assert_too_large(
                case.part(&me, CHANNEL, &at_part.id, 1, &body, at).await,
                DEFAULT_CAP,
                "part",
            );
            assert_too_large(
                case.complete(&me, CHANNEL, &at_complete.id, at).await,
                DEFAULT_CAP,
                "complete",
            );

            for upload in [&at_part, &at_complete] {
                let row = case.row(upload).await;
                assert_eq!(row.state, ProtectedBlobState::Deleted);
                assert_eq!(
                    row.deleted_reason,
                    Some(ProtectedBlobDeletedReason::Aborted)
                );
                assert_eq!(
                    case.upload(&upload.id).await.state,
                    UploadSessionState::Aborted
                );
                assert!(!multipart_open(upload).await);
                assert!(!object_at(upload).await);
            }
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
            assert_eq!(case.released(CHANNEL, MEMBER, release_day(&now)).await, 0);
            assert_eq!(case.active(MEMBER).await, 0);
        })
        .await;
    }

    /// m7: with chunked uploads switched off every route answers 404 but
    /// abort, which still releases. Steps 1 and 1b still apply to it.
    #[tokio::test]
    async fn m7_abort_with_flag_off_releases() {
        with_db(|db| async move {
            let mut case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let me = member();
            let upload = case.open_with_part(SMALL, now, at).await;

            case.settings.chunked = false;
            let part = case
                .part(&me, CHANNEL, &upload.id, 1, &bytes(SMALL, 1), at)
                .await;
            assert_not_found(part, "part").await;
            assert_not_found(case.status(&me, CHANNEL, &upload.id).await, "status").await;
            assert_not_found(
                case.complete(&me, CHANNEL, &upload.id, at).await,
                "complete",
            )
            .await;
            assert_not_found(case.create(&me, CHANNEL, SMALL, now).await, "create").await;

            case.settings.files.attachments = false;
            let answer = case.abort(&me, CHANNEL, &upload.id).await;
            assert_eq!(
                feature_disabled(error_of(answer, "1b")),
                "protected_attachments"
            );
            case.settings.files.attachments = true;
            case.settings.files.e2ee_enabled = false;
            let answer = case.abort(&me, CHANNEL, &upload.id).await;
            assert_eq!(feature_disabled(error_of(answer, "1")), "e2ee");
            case.settings.files.e2ee_enabled = true;
            assert_eq!(case.storage(CHANNEL).await, (0, SMALL));

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Deleted);
            assert_eq!(
                row.deleted_reason,
                Some(ProtectedBlobDeletedReason::Aborted)
            );
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
            assert_eq!(
                case.upload(&upload.id).await.state,
                UploadSessionState::Aborted
            );
            assert!(!multipart_open(&upload).await);
        })
        .await;
    }

    /// Complete is safe to repeat: after a lost response, and after a
    /// crash at each point of step 8
    #[tokio::test]
    async fn complete_is_idempotent_on_lost_response() {
        with_db(|db| async move {
            let mut case = Case::new(db);
            case.settings.block.developer_user_ids = vec![MEMBER.to_string()];
            let now = now_ms();
            let at = later(now, 60);
            let me = member();

            // Two parts, a full chunk and a tail
            let size = CHUNK + SMALL;
            let upload = case.open(CHANNEL, size, now).await;
            assert_eq!(upload.total_parts(), 2);
            case.part(&me, CHANNEL, &upload.id, 2, &bytes(SMALL, 2), at)
                .await
                .unwrap();
            case.part(&me, CHANNEL, &upload.id, 1, &bytes(CHUNK, 1), at)
                .await
                .unwrap();
            let id = case.complete(&me, CHANNEL, &upload.id, at).await.unwrap();
            assert_eq!(id, blob_of(&upload));
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Uploaded);
            assert_eq!(row.size, size);
            assert_eq!(case.storage(CHANNEL).await, (size, 0));
            assert!(object_at(&upload).await);

            // The response was lost: the same id, nothing counted twice
            let again = case.complete(&me, CHANNEL, &upload.id, later(at, 60)).await;
            assert_eq!(again.unwrap(), id);
            assert_eq!(case.storage(CHANNEL).await, (size, 0));
            let status = case.status(&me, CHANNEL, &upload.id).await.unwrap();
            assert_eq!(status.state, "Completed");
            assert_eq!(status.blob_id.as_deref(), Some(id.as_str()));
            assert_eq!(status.parts, vec![1, 2]);

            // A crash after the compare-and-set, before the store assembled
            let before_assembly = case.open_with_part(SMALL, now, at).await;
            let blob_id = blob_of(&before_assembly);
            assert!(case
                .db
                .begin_upload_session_complete(&before_assembly.id, &blob_id)
                .await
                .unwrap()
                .is_some());
            assert!(!object_at(&before_assembly).await);
            let resumed = case
                .complete(&me, CHANNEL, &before_assembly.id, at)
                .await
                .unwrap();
            assert_eq!(resumed, blob_id);
            assert!(object_at(&before_assembly).await);
            assert_eq!(
                case.row(&before_assembly).await.state,
                ProtectedBlobState::Uploaded
            );

            // A crash after the store assembled, before the commit
            let before_commit = case.open_with_part(SMALL, now, at).await;
            let blob_id = blob_of(&before_commit);
            let completing = case
                .db
                .begin_upload_session_complete(&before_commit.id, &blob_id)
                .await
                .unwrap()
                .unwrap();
            revolt_files::complete_multipart_in_s3(
                &completing.bucket_id,
                &completing.path,
                &completing.s3_upload_id,
                &completing.completed_part_list(),
            )
            .await
            .unwrap();
            assert_eq!(
                case.row(&before_commit).await.state,
                ProtectedBlobState::Reserved
            );
            let resumed = case
                .complete(&me, CHANNEL, &before_commit.id, at)
                .await
                .unwrap();
            assert_eq!(resumed, blob_id);
            assert_eq!(
                case.row(&before_commit).await.state,
                ProtectedBlobState::Uploaded
            );

            // A crash after the commit, before the session was marked
            let before_finish = case.open_with_part(SMALL, now, at).await;
            let blob_id = blob_of(&before_finish);
            let completing = case
                .db
                .begin_upload_session_complete(&before_finish.id, &blob_id)
                .await
                .unwrap()
                .unwrap();
            revolt_files::complete_multipart_in_s3(
                &completing.bucket_id,
                &completing.path,
                &completing.s3_upload_id,
                &completing.completed_part_list(),
            )
            .await
            .unwrap();
            case.db
                .mark_protected_blob_uploaded(&blob_id)
                .await
                .unwrap();
            let resumed = case
                .complete(&me, CHANNEL, &before_finish.id, at)
                .await
                .unwrap();
            assert_eq!(resumed, blob_id);
            assert_eq!(
                case.upload(&before_finish.id).await.state,
                UploadSessionState::Completed
            );

            // Every file counted once
            assert_eq!(case.storage(CHANNEL).await, (size + 3 * SMALL, 0));
        })
        .await;
    }

    /// Wave-3 audit item 1: a `Completing` re-entry is open until half the
    /// grace past the session's expiry, and no later. Past it: the one 404,
    /// nothing assembled, the row and its deadline untouched. At the bound
    /// it completes, and the reservation it extends ends at the session's
    /// expiry plus the grace, not at the budget and the grace from now.
    #[tokio::test]
    async fn protected_completing_reentry_refused_near_grace() {
        with_db(|db| async move {
            let mut case = Case::new(db);
            // An idle window longer than the session: the row lives to the
            // session's expiry plus the grace, so only the bound refuses
            case.settings.block.idle_window_secs = 400_000;
            let now = now_ms();
            let at = later(now, 60);
            let me = member();
            let grace = case.settings.block.effective_complete_grace_secs();
            assert_eq!(i64::from(grace), GRACE_SECS);
            let half_ms = GRACE_SECS / 2 * 1_000;

            // Two sessions that crashed after the compare-and-set, before
            // the store assembled
            let mut completing = Vec::new();
            for _ in 0..2 {
                let upload = case.open_with_part(SMALL, now, at).await;
                let blob_id = blob_of(&upload);
                assert!(case
                    .db
                    .begin_upload_session_complete(&upload.id, &blob_id)
                    .await
                    .unwrap()
                    .is_some());
                assert_eq!(
                    until_of(&case.row(&upload).await),
                    millis(&upload.expires_at) + GRACE_SECS * 1_000
                );
                completing.push(upload);
            }
            let (late, last) = (&completing[0], &completing[1]);

            // One millisecond past half the grace: refused, nothing moves
            let past = later_ms(late.expires_at, half_ms + 1);
            let until = until_of(&case.row(late).await);
            let answer = case.complete(&me, CHANNEL, &late.id, past).await;
            assert_not_found(answer, "past half the grace").await;
            assert!(!object_at(late).await);
            let row = case.row(late).await;
            assert_eq!(row.state, ProtectedBlobState::Reserved);
            assert_eq!(until_of(&row), until);
            assert_eq!(
                case.upload(&late.id).await.state,
                UploadSessionState::Completing
            );
            assert_eq!(case.storage(CHANNEL).await, (0, 2 * SMALL));

            // At the bound itself: completed, the deadline cut to the
            // session's expiry plus the grace
            let bound = later_ms(last.expires_at, half_ms);
            let id = case.complete(&me, CHANNEL, &last.id, bound).await.unwrap();
            assert_eq!(id, blob_of(last));
            let row = case.row(last).await;
            assert_eq!(row.state, ProtectedBlobState::Uploaded);
            assert_eq!(
                until_of(&row),
                millis(&last.expires_at) + GRACE_SECS * 1_000
            );
            assert!(until_of(&row) < millis(&bound) + (BUDGET_SECS + GRACE_SECS) * 1_000);
            assert!(object_at(last).await);
            assert_eq!(
                case.upload(&last.id).await.state,
                UploadSessionState::Completed
            );
        })
        .await;
    }

    // -----------------------------------------------------------------
    // Slice 3: self-aborts (HOLD-LOOP)
    // -----------------------------------------------------------------

    /// `ae2a(5 GB)`: the largest default-tier file, and that tier's daily
    /// release cap
    const MAX: i64 = 5_000_076_316;
    /// 100 MiB, above the shipped floor
    const HUNDRED_MIB: i64 = 104_857_600;

    /// 00:00 UTC of a day far enough ahead that no counter of it expires
    /// while a test runs. Only create and abort run on this clock: a
    /// session's expiry comes from the real one.
    fn day_start() -> Timestamp {
        at_millis(23_000 * 86_400_000)
    }

    /// The shipped tiers and floor over the seeded pool, 10 slots of 1 GB
    /// at a 100 % share: room for one largest file, not for two
    fn shipped_settings() -> UploadSettings {
        UploadSettings {
            files: files_settings(),
            chunked: true,
            block: E2eeAttachmentFeatures::default(),
            floor: CHUNKED_FLOOR,
            endpoint: TEST_ENDPOINT.to_string(),
            region: TEST_REGION.to_string(),
            test_max_bytes: None,
        }
    }

    /// The stated allowance: the creates one UTC day gives a
    /// create-then-abort loop of `size`, the free aborts plus the charged
    /// ones it takes to reach `cap`
    fn loop_allowance(cap: i64, size: i64) -> i64 {
        E2EE_FREE_SELF_ABORTS_PER_DAY + (cap + size - 1) / size
    }

    /// Create then abort, every 1 h 59 min of one UTC day: the first abort
    /// is free and each later one is charged, so a member gets 1 + ceil(cap
    /// / size) creates in a channel (2 at the largest size) and is then
    /// refused there until midnight. Nothing is reserved after any step,
    /// the other member and the other channel are not affected, and the
    /// next UTC day starts fresh.
    #[tokio::test]
    async fn pc_hold_loop_24h_cannot_pin_pool_or_share() {
        with_db(|db| async move {
            let mut case = Case::new(db);
            case.settings = shipped_settings();
            let cap = daily_release_cap(&case.settings.tier(MEMBER));
            assert_eq!(cap, MAX);
            let midnight = day_start();
            let day = release_day(&midnight);
            let (me, them) = (member(), second());

            for (who, size, allowed) in [(&me, MAX, 2_i64), (&them, 2_000_000_000_i64, 4_i64)] {
                assert_eq!(loop_allowance(cap, size), allowed);
                let user_id = who.user.id.as_str();
                let charged = (allowed - E2EE_FREE_SELF_ABORTS_PER_DAY) * size;

                let mut created_at_step = Vec::new();
                for step in 0..13_i64 {
                    let now = later(midnight, step * 119 * 60);
                    assert_eq!(release_day(&now), day);

                    match case.create(who, CHANNEL, size, now).await {
                        Ok(created) => {
                            created_at_step.push(step);
                            assert_eq!(case.storage(CHANNEL).await, (0, size), "step {step}");
                            case.abort_at(who, CHANNEL, &created.session_id, now)
                                .await
                                .unwrap();
                        }
                        Err(error) => match error.error_type {
                            ErrorType::ProtectedStorageShareFull { used, max_share } => {
                                assert_eq!((used, max_share), (charged, cap), "step {step}")
                            }
                            other => panic!("step {step}: {other:?}"),
                        },
                    }

                    // Nothing is held after any step, refused or not
                    assert_eq!(case.storage(CHANNEL).await, (0, 0), "step {step}");
                    assert!(case.reservations(CHANNEL).await.is_empty(), "step {step}");
                    assert_eq!(case.active(user_id).await, 0, "step {step}");
                }

                assert_eq!(created_at_step, (0..allowed).collect::<Vec<i64>>());
                assert_eq!(case.released(CHANNEL, user_id, day).await, charged);
                assert_eq!(case.self_aborts(CHANNEL, user_id, day).await, allowed);
            }

            // The smallest chunked file is refused as well, to the end of
            // the day
            let late = later(midnight, 23 * 3_600 + 59 * 60);
            assert_eq!(release_day(&late), day);
            let smallest = CHUNKED_FLOOR as i64 + 1;
            assert!(matches!(
                error_of(case.create(&me, CHANNEL, smallest, late).await, "late"),
                ErrorType::ProtectedStorageShareFull { .. }
            ));
            assert_eq!(case.storage(CHANNEL).await, (0, 0));

            // Per channel: the same member's largest file fits elsewhere
            let elsewhere = case.create(&me, OTHER_CHANNEL, MAX, late).await.unwrap();
            case.abort_at(&me, OTHER_CHANNEL, &elsewhere.session_id, late)
                .await
                .unwrap();
            assert_eq!(case.released(OTHER_CHANNEL, MEMBER, day).await, 0);
            assert_eq!(case.storage(OTHER_CHANNEL).await, (0, 0));

            // Past midnight the day starts fresh
            let tomorrow = later(midnight, 24 * 3_600 + 60);
            let next_day = release_day(&tomorrow);
            assert_ne!(next_day, day);
            assert_eq!(case.released(CHANNEL, MEMBER, next_day).await, 0);
            let created = case.create(&me, CHANNEL, MAX, tomorrow).await.unwrap();
            assert_eq!(case.storage(CHANNEL).await, (0, MAX));
            case.abort_at(&me, CHANNEL, &created.session_id, tomorrow)
                .await
                .unwrap();
            assert_eq!(case.released(CHANNEL, MEMBER, next_day).await, 0);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, next_day).await, 1);
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, MAX);
        })
        .await;
    }

    /// One self-abort of the largest file in a day costs nothing and the
    /// same file is reserved again at once; and of five 100 MiB self-aborts
    /// in a day the first is free and the create after each one succeeds
    #[tokio::test]
    async fn pc_honest_aborts_are_never_refused() {
        with_db(|db| async move {
            let mut case = Case::new(db);
            case.settings = shipped_settings();
            let me = member();
            let today = day_start();
            let day = release_day(&today);

            let first = case.create(&me, CHANNEL, MAX, today).await.unwrap();
            case.abort_at(&me, CHANNEL, &first.session_id, today)
                .await
                .unwrap();
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 1);
            assert_eq!(case.storage(CHANNEL).await, (0, 0));

            let again = case.open(CHANNEL, MAX, later(today, 60)).await;
            assert_eq!(case.storage(CHANNEL).await, (0, MAX));
            // Given back the way the server does it, which is no self-abort
            assert!(
                give_up(&case.db, &again, &blob_of(&again), RowRelease::Uncharged)
                    .await
                    .unwrap()
            );
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 1);

            // Another day: five small aborts, a create after each
            let another = later(today, 48 * 3_600);
            let another_day = release_day(&another);
            assert_ne!(another_day, day);
            for round in 0..5_i64 {
                let created = case
                    .create(&me, CHANNEL, HUNDRED_MIB, another)
                    .await
                    .unwrap();
                case.abort_at(&me, CHANNEL, &created.session_id, another)
                    .await
                    .unwrap();
                assert_eq!(
                    case.released(CHANNEL, MEMBER, another_day).await,
                    round * HUNDRED_MIB,
                    "round {round}"
                );
            }
            let after = case.open(CHANNEL, HUNDRED_MIB, another).await;
            assert_eq!(case.storage(CHANNEL).await, (0, HUNDRED_MIB));
            assert!(
                give_up(&case.db, &after, &blob_of(&after), RowRelease::Uncharged)
                    .await
                    .unwrap()
            );
            assert_eq!(
                case.released(CHANNEL, MEMBER, another_day).await,
                4 * HUNDRED_MIB
            );
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, another_day).await, 5);
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);
        })
        .await;
    }

    /// Only the abort that releases the row is counted: a repeat, another
    /// caller's attempt, a refused abort and a row the idle pass took
    /// change nothing. Counted with chunked uploads switched off as well
    /// (m7). On Mongo, a counter that cannot be read fails the abort
    /// closed: no 204, the reservation stays, and nobody else learns of it.
    #[tokio::test]
    async fn pc_self_abort_charged_once_per_session() {
        with_db(|db| async move {
            let mut case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let day = release_day(&now);
            let me = member();

            let mut uploads = Vec::new();
            for extra in 0..3 {
                uploads.push(case.open(CHANNEL, SMALL + extra, now).await);
            }
            let held = 3 * SMALL + 3;
            assert_eq!(case.storage(CHANNEL).await, (0, held));

            // The day's free one, and repeats of it
            for _ in 0..3 {
                case.abort_at(&me, CHANNEL, &uploads[0].id, now)
                    .await
                    .unwrap();
                assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);
                assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 1);
                assert_eq!(case.storage(CHANNEL).await, (0, held - SMALL));
            }

            // Another member's and a stranger's abort are the 404 and
            // count for nobody
            for who in [second(), outsider()] {
                let answer = case.abort_at(&who, CHANNEL, &uploads[1].id, now).await;
                assert_not_found(answer, "not the uploader").await;
            }
            assert_eq!(
                case.upload(&uploads[1].id).await.state,
                UploadSessionState::Pending
            );
            assert_eq!(
                case.row(&uploads[1]).await.state,
                ProtectedBlobState::Reserved
            );
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 1);
            assert_eq!(case.self_aborts(CHANNEL, SECOND, day).await, 0);

            // The second is charged its declared size, once
            for _ in 0..3 {
                case.abort_at(&me, CHANNEL, &uploads[1].id, now)
                    .await
                    .unwrap();
                assert_eq!(case.released(CHANNEL, MEMBER, day).await, SMALL + 1);
                assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 2);
                assert_eq!(case.storage(CHANNEL).await, (0, SMALL + 2));
            }

            // A complete upload is not cancelled and is not counted
            let done = case.open_with_part(SMALL, now, at).await;
            case.complete(&me, CHANNEL, &done.id, at).await.unwrap();
            let answer = case.abort_at(&me, CHANNEL, &done.id, now).await;
            assert!(matches!(
                error_of(answer, "abort after complete"),
                ErrorType::UploadSessionConflict
            ));
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, SMALL + 1);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 2);

            // A row the idle pass took: its charge, not a self-abort
            let idle = case.open(CHANNEL, SMALL, now).await;
            assert!(case
                .db
                .mark_idle_protected_reservation(&blob_of(&idle), later(now, IDLE_SECS + 1), day)
                .await
                .unwrap());
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 2 * SMALL + 1);
            case.abort_at(&me, CHANNEL, &idle.id, now).await.unwrap();
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 2 * SMALL + 1);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 2);

            // m7: with chunked uploads switched off the abort still
            // answers, and is still counted
            case.settings.chunked = false;
            case.abort_at(&me, CHANNEL, &uploads[2].id, now)
                .await
                .unwrap();
            case.settings.chunked = true;
            let released = 3 * SMALL + 3;
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, released);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 3);
            assert_eq!(case.storage(CHANNEL).await, (SMALL, 0));

            // Nothing of it reached another member, channel or day
            assert_eq!(case.released(CHANNEL, SECOND, day).await, 0);
            assert_eq!(case.released(OTHER_CHANNEL, MEMBER, day).await, 0);
            assert_eq!(case.self_aborts(OTHER_CHANNEL, MEMBER, day).await, 0);

            // The reference driver's counter is typed and cannot be
            // malformed; the stored one can
            if let Database::MongoDb(mongo) = &case.db {
                let stuck = case.open(CHANNEL, SMALL, now).await;
                let key = ProtectedUploadRelease::key(CHANNEL, MEMBER, day);
                let written = mongo
                    .col::<Document>("protected_upload_releases")
                    .update_one(
                        doc! { "_id": &key },
                        doc! { "$set": { "self_aborts": "three" } },
                    )
                    .await
                    .unwrap();
                assert_eq!(written.matched_count, 1, "setup: the counter exists");
                assert!(
                    case.db
                        .fetch_protected_upload_self_aborts(CHANNEL, MEMBER, day)
                        .await
                        .is_err(),
                    "setup: this counter is unreadable"
                );

                // Not a 204: the reservation was not released
                let answer = case.abort_at(&me, CHANNEL, &stuck.id, now).await;
                assert_eq!(
                    wire(refusal(answer, "unreadable counter")).await,
                    (500, serde_json::json!({ "type": "InternalError" }))
                );
                assert_eq!(
                    case.row(&stuck).await.state,
                    ProtectedBlobState::Reserved
                );
                assert_eq!(case.storage(CHANNEL).await, (SMALL, SMALL));
                assert_eq!(case.released(CHANNEL, MEMBER, day).await, released);
                assert_eq!(
                    case.upload(&stuck.id).await.state,
                    UploadSessionState::Aborted
                );

                // Everyone else still gets the one 404
                for who in [second(), outsider()] {
                    let answer = case.abort_at(&who, CHANNEL, &stuck.id, now).await;
                    assert_not_found(answer, "not the uploader, unreadable counter").await;
                }

                // Repaired: a repeat of the abort releases and counts it
                mongo
                    .col::<Document>("protected_upload_releases")
                    .update_one(
                        doc! { "_id": &key },
                        doc! { "$set": { "self_aborts": 3_i64 } },
                    )
                    .await
                    .unwrap();
                case.abort_at(&me, CHANNEL, &stuck.id, now).await.unwrap();
                let row = case.row(&stuck).await;
                assert_eq!(row.state, ProtectedBlobState::Deleted);
                assert_eq!(
                    row.deleted_reason,
                    Some(ProtectedBlobDeletedReason::Aborted)
                );
                assert_eq!(case.storage(CHANNEL).await, (SMALL, 0));
                assert_eq!(case.released(CHANNEL, MEMBER, day).await, released + SMALL);
                assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 4);
            }
        })
        .await;
    }

    /// With the day's free self-abort already spent, what the server gives
    /// up on its own stays uncharged and uncounted: a tier refusal at a
    /// part and at a complete, a create refused by the pool, a create that
    /// fails after its reservation, and a lost extension. A self-abort
    /// after them is charged.
    #[tokio::test]
    async fn pc_tier_refusal_and_create_failure_stay_uncharged() {
        with_db(|db| async move {
            let mut case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let day = release_day(&now);
            let me = member();

            let spent = case.open(CHANNEL, SMALL, now).await;
            case.abort_at(&me, CHANNEL, &spent.id, now).await.unwrap();
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 1);

            // m4: the tier removed mid-upload
            case.settings.block.developer_user_ids = vec![MEMBER.to_string()];
            let at_part = case.open(CHANNEL, OVER_DEFAULT, now).await;
            let at_complete = case.open_with_part(OVER_DEFAULT, now, at).await;
            assert_eq!(case.storage(CHANNEL).await, (0, 2 * OVER_DEFAULT));
            case.settings.block.developer_user_ids = vec![];
            let body = bytes(OVER_DEFAULT, 2);
            assert_too_large(
                case.part(&me, CHANNEL, &at_part.id, 1, &body, at).await,
                DEFAULT_CAP,
                "part",
            );
            assert_too_large(
                case.complete(&me, CHANNEL, &at_complete.id, at).await,
                DEFAULT_CAP,
                "complete",
            );
            for upload in [&at_part, &at_complete] {
                let row = case.row(upload).await;
                assert_eq!(row.state, ProtectedBlobState::Deleted);
                assert_eq!(
                    row.deleted_reason,
                    Some(ProtectedBlobDeletedReason::Aborted)
                );
            }
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 1);

            // The client's own abort of a session the server gave up finds
            // nothing left to release, and is not counted
            for upload in [&at_part, &at_complete] {
                case.abort_at(&me, CHANNEL, &upload.id, now).await.unwrap();
            }
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 1);

            // A create the pool refuses: 10 slots of 10 bytes
            case.settings.files.storage_per_slot_bytes = 10;
            let answer = case.create(&me, CHANNEL, SMALL + 1, now).await;
            assert!(matches!(
                error_of(answer, "pool"),
                ErrorType::ProtectedStorageFull { .. }
            ));
            case.settings.files.storage_per_slot_bytes = 1_000_000_000;

            // A create that fails after its reservation: the store has no
            // such bucket, so the row is given back (3b: a chunked upload
            // goes to the chunked bucket)
            case.settings.files.chunked_bucket_id = "p4s3-lane-i-no-such-bucket".to_string();
            let answer = case.create(&me, CHANNEL, SMALL, now).await;
            assert!(answer.is_err(), "a create into a missing bucket passed");
            case.settings.files.chunked_bucket_id = TEST_BUCKET.to_string();
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
            assert!(case.reservations(CHANNEL).await.is_empty());
            assert_eq!(case.active(MEMBER).await, 0);
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 1);

            // A lost extension gives the session up and leaves its row to
            // the idle pass
            let lost = case.open(CHANNEL, SMALL, now).await;
            let idle = later_ms(later(now, IDLE_SECS), 1);
            let answer = case
                .part(&me, CHANNEL, &lost.id, 1, &bytes(SMALL, 1), idle)
                .await;
            assert_not_found(answer, "lost extension").await;
            assert_eq!(
                case.upload(&lost.id).await.state,
                UploadSessionState::Aborted
            );
            assert_eq!(case.row(&lost).await.state, ProtectedBlobState::Reserved);
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 1);

            // None of it refuses the next create, and a self-abort now is
            // the day's second: charged
            let next = case.open(CHANNEL, SMALL + 1, now).await;
            case.abort_at(&me, CHANNEL, &next.id, now).await.unwrap();
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, SMALL + 1);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 2);
        })
        .await;
    }

    // -----------------------------------------------------------------
    // Slice 3b: settings (contract 10.2)
    // -----------------------------------------------------------------

    /// The shipped block with the master switch on
    fn enabled_block() -> E2eeAttachmentFeatures {
        let mut block = E2eeAttachmentFeatures::default();
        block.enabled = true;
        assert!(block.is_enabled(), "setup: the shipped block is valid");
        block
    }

    /// The settings the routes get for `block`, with the tests' floor
    fn assembled(block: E2eeAttachmentFeatures) -> UploadSettings {
        let mut settings = UploadSettings::assemble(
            files_settings(),
            block,
            TEST_ENDPOINT.to_string(),
            TEST_REGION.to_string(),
        );
        settings.floor = TEST_FLOOR;
        settings
    }

    async fn assert_internal<T>(result: Result<T>, what: &str) {
        assert_eq!(
            wire(refusal(result, what)).await,
            (500, serde_json::json!({ "type": "InternalError" })),
            "{what}"
        );
    }

    fn assert_conflict<T>(result: Result<T>, what: &str) {
        let error = error_of(result, what);
        assert!(
            matches!(error, ErrorType::UploadSessionConflict),
            "{what}: {error:?}"
        );
    }

    fn assert_invalid<T>(result: Result<T>, what: &str) {
        let error = error_of(result, what);
        assert!(
            matches!(error, ErrorType::InvalidOperation),
            "{what}: {error:?}"
        );
    }

    /// A switch at `direct` without its signing credential turns chunked
    /// uploads off in autumn, through the one seam of contract 10.2: every
    /// route but abort answers the feature-off 404 before any lookup.
    /// With the credential, or with both switches at `proxied` and no
    /// credential at all, they are on.
    #[tokio::test]
    async fn protected_direct_without_signing_credentials_is_feature_off() {
        // Both switches proxied: empty credentials are valid
        assert!(assembled(enabled_block()).chunked);

        let mut block = enabled_block();
        block.upload_transfer = TransferMode::Direct;
        block.direct_audience = DirectAudience::Everyone;
        block.chunked_bucket = TEST_BUCKET.to_string();
        block.upload_signing_key_id = TEST_KEY_ID.to_string();
        block.upload_signing_secret = TEST_SECRET.to_string();
        assert!(block.is_enabled(), "setup: a valid direct block");
        let direct = assembled(block.clone());
        assert!(direct.chunked);
        assert_eq!(direct.block.upload_transfer, TransferMode::Direct);

        // Either half of a credential missing, in either direction
        let mut no_secret = block.clone();
        no_secret.upload_signing_secret = String::new();
        let mut no_key_id = block.clone();
        no_key_id.upload_signing_key_id = String::new();
        let mut download = block.clone();
        download.download_transfer = TransferMode::Direct;
        for (what, faulty) in [
            ("no upload secret", no_secret.clone()),
            ("no upload key id", no_key_id),
            ("download direct, no download credential", download),
        ] {
            // The shared rules do not know of it: only autumn's reading does
            assert!(faulty.is_enabled(), "setup: {what}");
            assert!(!assembled(faulty).chunked, "{what}");
        }

        with_db(|db| async move {
            let mut case = Case::new(db);
            case.settings = assembled(block);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let body = bytes(SMALL, 1);

            // On: a session, and a link for its part
            let upload = case.open(CHANNEL, SMALL, now).await;
            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            url_of(&answer.unwrap());

            // The same block without the secret
            case.settings = assembled(no_secret);
            assert_not_found(case.create(&me, CHANNEL, SMALL, now).await, "create").await;
            let answer = case
                .link(&unbound(), UNKNOWN_CHANNEL, "nothing", 1, &body, at)
                .await;
            assert_not_found(answer, "link, before any lookup").await;
            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            assert_not_found(answer, "link").await;
            let answer = case.commit(&me, CHANNEL, &upload.id, 1, at).await;
            assert_not_found(answer, "commit").await;
            let answer = case.part(&me, CHANNEL, &upload.id, 1, &body, at).await;
            assert_not_found(answer, "part").await;
            assert_not_found(case.status(&me, CHANNEL, &upload.id).await, "status").await;
            let answer = case.complete(&me, CHANNEL, &upload.id, at).await;
            assert_not_found(answer, "complete").await;

            // Nothing moved
            let after = case.upload(&upload.id).await;
            assert_eq!(after.state, UploadSessionState::Pending);
            assert!(after.parts.is_empty());
            assert_eq!(after.open_intents(), vec![1]);

            // m7: an upload can still be given up
            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
        })
        .await;
    }

    /// A chunked upload is created in the chunked bucket, session and row
    /// alike; the bucket of the one-shot route is not used for it
    #[tokio::test]
    async fn create_uses_chunked_bucket_one_shot_keeps_default() {
        with_db(|db| async move {
            let mut case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let me = member();

            // The one-shot bucket is one no chunked upload could open in
            case.settings.files.bucket_id = "w3g-no-such-default-bucket".to_string();
            let upload = case.open(CHANNEL, SMALL, now).await;
            assert_eq!(upload.bucket_id, TEST_BUCKET);
            assert_eq!(case.row(&upload).await.bucket_id, TEST_BUCKET);
            assert!(multipart_open(&upload).await);
            assert_eq!(case.settings.files.bucket_id, "w3g-no-such-default-bucket");

            // The whole upload lives there
            case.part(&me, CHANNEL, &upload.id, 1, &bytes(SMALL, 1), at)
                .await
                .unwrap();
            case.complete(&me, CHANNEL, &upload.id, at).await.unwrap();
            assert!(object_at(&upload).await);
            assert_eq!(case.storage(CHANNEL).await, (SMALL, 0));

            // The control: the other way round there is no bucket to open in
            case.settings.files.bucket_id = TEST_BUCKET.to_string();
            case.settings.files.chunked_bucket_id = "w3g-no-such-chunked-bucket".to_string();
            let answer = case.create(&me, CHANNEL, SMALL, now).await;
            assert!(answer.is_err(), "a create into a missing bucket passed");
            assert_eq!(case.storage(CHANNEL).await, (SMALL, 0));
        })
        .await;
    }

    // -----------------------------------------------------------------
    // Slice 3b: the part link (contract 2.7)
    // -----------------------------------------------------------------

    /// The link is exactly what the signer makes for the declared part:
    /// path-style on the store origin, the chunked bucket and the session's
    /// own key, one UploadPart of that number, length, MD5 and SHA-256,
    /// signed with the upload credential at the request's time. The answer
    /// carries the link and its lifetime and nothing else, and the intent
    /// holds the hashes in the session's form.
    #[tokio::test]
    async fn part_link_signs_exact_length_md5_and_sha256() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let secs = unix_seconds(&now);
            let _clock = fixed_clock(&now);
            let me = member();
            let body = bytes(SMALL, 1);
            let upload = case.open(CHANNEL, SMALL, now).await;

            let answer = case
                .link(&me, CHANNEL, &upload.id, 1, &body, now)
                .await
                .unwrap();
            assert_eq!(answer.expires_in, Some(60));
            let url = url_of(&answer);
            assert_eq!(url, expected_link(&upload, 1, &body, secs));
            // Other bytes or another moment would be another link
            assert_ne!(url, expected_link(&upload, 1, &bytes(SMALL, 2), secs));
            assert_ne!(url, expected_link(&upload, 1, &body, secs + 1));

            let key =
                revolt_files::canonical_e2ee_path(&LinkRoute::Channel(CHANNEL), &blob_of(&upload))
                    .unwrap();
            assert_eq!(key, upload.path);
            let (object, query) = url.split_once('?').unwrap();
            assert_eq!(object, format!("{TEST_ENDPOINT}/{TEST_BUCKET}/{key}"));
            assert!(query.starts_with("partNumber=1&uploadId="), "{query}");
            assert!(query.contains("X-Amz-Expires=60"));
            assert!(query.contains(
                "X-Amz-SignedHeaders=content-length%3Bcontent-md5%3Bhost%3Bx-amz-content-sha256"
            ));
            assert!(query.contains(&format!("X-Amz-Credential={TEST_KEY_ID}%2F")));
            assert!(!query.to_ascii_lowercase().contains("x-amz-checksum"));
            assert!(!url.contains(TEST_SECRET));

            assert_eq!(
                serde_json::to_value(&answer).unwrap(),
                serde_json::json!({ "url": url, "expires_in": 60 })
            );

            // The intent, and nothing else: no part, nothing at the store
            let held = case.upload(&upload.id).await;
            assert_eq!(held.intents["1"].md5, md5_hex(&body));
            assert_eq!(held.intents["1"].sha256, sha256_hex(&body));
            assert!(held.parts.is_empty());
            assert!(held.in_flight.is_empty());
            assert_eq!(stored_part(&upload, 1).await, ListedPart::Absent);

            // The index and the forms of the hashes, refused with nothing
            // written
            let other = case.open(CHANNEL, SMALL, now).await;
            for part_number in [0, 2, -1] {
                let answer = case
                    .link(&me, CHANNEL, &other.id, part_number, &body, now)
                    .await;
                assert_invalid(answer, "no such part");
            }
            let good = declared(&body);
            for (md5, sha256, what) in [
                (md5_hex(&body), good.sha256.clone(), "MD5 as hex"),
                (String::new(), good.sha256.clone(), "no MD5"),
                (
                    good.md5.trim_end_matches('=').to_string(),
                    good.sha256.clone(),
                    "MD5 without padding",
                ),
                (
                    BASE64_STANDARD.encode(&body[..15]),
                    good.sha256.clone(),
                    "MD5 of 15 bytes",
                ),
                (
                    good.md5.clone(),
                    good.sha256.to_ascii_uppercase(),
                    "SHA-256 in upper case",
                ),
                (
                    good.md5.clone(),
                    good.sha256[..62].to_string(),
                    "a short SHA-256",
                ),
                (
                    good.md5.clone(),
                    BASE64_STANDARD.encode(sha2::Sha256::digest(&body)),
                    "SHA-256 as base64",
                ),
            ] {
                let answer = part_link(
                    &case.db,
                    &me.user,
                    &me.session,
                    CHANNEL,
                    &other.id,
                    1,
                    &ProtectedPartLinkPayload { md5, sha256 },
                    now,
                    &case.settings,
                )
                .await;
                assert_invalid(answer, what);
            }
            assert!(case.upload(&other.id).await.intents.is_empty());

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
            case.abort(&me, CHANNEL, &other.id).await.unwrap();
        })
        .await;
    }

    /// Gate 5: with the switch at `proxied` the part link is
    /// `FeatureDisabled` for every caller alike, before the caller, the
    /// channel or the session is read, and the kind's own gates still
    /// answer first. The same calls with the switch at `direct` do reach
    /// the lookup.
    #[tokio::test]
    async fn link_gated_off_is_feature_disabled_before_lookup() {
        with_db(|db| async move {
            let mut case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let body = bytes(SMALL, 1);
            let upload = case.open(CHANNEL, SMALL, now).await;
            let until = until_of(&case.row(&upload).await);

            // The control: at `direct` the caller and the channel are read
            let answer = case
                .link(&unbound(), UNKNOWN_CHANNEL, "nothing", 1, &body, at)
                .await;
            assert_not_authenticated(answer, "direct: the caller is read");
            let answer = case
                .link(&outsider(), CHANNEL, &upload.id, 1, &body, at)
                .await;
            assert_not_found(answer, "direct: the channel is read").await;

            case.settings.block.upload_transfer = TransferMode::Proxied;
            for (who, channel_id, session_id, what) in [
                (unbound(), UNKNOWN_CHANNEL, "nothing", "no device"),
                (outsider(), CHANNEL, upload.id.as_str(), "no access"),
                (second(), CHANNEL, upload.id.as_str(), "another member"),
                (
                    me.clone(),
                    OTHER_CHANNEL,
                    upload.id.as_str(),
                    "another channel",
                ),
                (me.clone(), CHANNEL, "nothing", "no such session"),
                (me.clone(), CHANNEL, upload.id.as_str(), "the owner"),
            ] {
                let answer = case.link(&who, channel_id, session_id, 1, &body, at).await;
                assert_eq!(
                    feature_disabled(error_of(answer, what)),
                    "e2ee_direct",
                    "{what}"
                );
            }

            // The kind's own gates answer before the switch
            case.settings.chunked = false;
            let answer = case
                .link(&unbound(), UNKNOWN_CHANNEL, "nothing", 1, &body, at)
                .await;
            assert_not_found(answer, "1c").await;
            case.settings.files.attachments = false;
            let answer = case
                .link(&unbound(), UNKNOWN_CHANNEL, "nothing", 1, &body, at)
                .await;
            assert_eq!(
                feature_disabled(error_of(answer, "1b")),
                "protected_attachments"
            );
            case.settings.files.e2ee_enabled = false;
            let answer = case
                .link(&unbound(), UNKNOWN_CHANNEL, "nothing", 1, &body, at)
                .await;
            assert_eq!(feature_disabled(error_of(answer, "1")), "e2ee");

            // No refusal wrote anything
            assert!(case.upload(&upload.id).await.intents.is_empty());
            assert_eq!(until_of(&case.row(&upload).await), until);

            // Back at `direct` the owner's link is answered
            case.settings = direct_settings();
            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            url_of(&answer.unwrap());
            assert_eq!(case.upload(&upload.id).await.open_intents(), vec![1]);

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// A caller outside the audience is told that uploads do not go direct
    /// before anything is looked up: the answer is the same for their own
    /// session, another channel, no such session, and without a device. An
    /// empty list is nobody, `everyone` is every caller, the developer list
    /// lets nobody in, and a block that is off beats both.
    #[tokio::test]
    async fn part_link_is_for_the_audience_only() {
        with_db(|db| async move {
            let mut case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let body = bytes(SMALL, 1);
            let upload = case.open(CHANNEL, SMALL, now).await;
            let until = until_of(&case.row(&upload).await);
            let everyone = case.settings.block.clone();
            // `MEMBER` on the web: a session bound to no device
            assert_eq!(unbound().user.id, MEMBER, "setup");

            let mut developer = for_listed(everyone.clone(), &[SECOND]);
            developer.developer_user_ids = vec![MEMBER.to_string()];
            let mut listed_off = for_listed(everyone.clone(), &[MEMBER]);
            listed_off.enabled = false;
            let mut everyone_off = everyone.clone();
            everyone_off.enabled = false;
            for (case_of, block) in [
                (
                    "others listed",
                    for_listed(everyone.clone(), &[SECOND, OUTSIDER]),
                ),
                ("empty list", for_listed(everyone.clone(), &[])),
                ("a developer, not listed", developer),
                // `chunked` stays on here, so the gate itself answers
                ("listed, block off", listed_off),
                ("everyone, block off", everyone_off),
            ] {
                assert!(!block.has_faults(), "{case_of}");
                case.settings.block = block;
                for (who, channel_id, session_id, what) in [
                    (&me, CHANNEL, upload.id.as_str(), "their own"),
                    (&me, OTHER_CHANNEL, upload.id.as_str(), "another channel"),
                    (&me, UNKNOWN_CHANNEL, upload.id.as_str(), "no such channel"),
                    (&me, CHANNEL, "nothing", "no such session"),
                    (&unbound(), CHANNEL, upload.id.as_str(), "no device"),
                ] {
                    // Nor is the part number looked at
                    for part_number in [1, 99] {
                        let answer = case
                            .link(who, channel_id, session_id, part_number, &body, at)
                            .await;
                        assert_eq!(
                            feature_disabled(error_of(answer, what)),
                            "e2ee_direct",
                            "{case_of}, {what}"
                        );
                    }
                }
            }
            assert!(case.upload(&upload.id).await.intents.is_empty());
            assert_eq!(until_of(&case.row(&upload).await), until);

            // Listed: the lookup decides. An outsider who is listed gets the
            // one 404, and a member who is not is told nothing.
            case.settings.block = for_listed(everyone.clone(), &[OUTSIDER, MEMBER]);
            let answer = case.link(&me, CHANNEL, "nothing", 1, &body, at).await;
            assert_not_found(answer, "listed, no such session").await;
            let answer = case
                .link(&outsider(), CHANNEL, &upload.id, 1, &body, at)
                .await;
            assert_not_found(answer, "listed, no access").await;
            let answer = case
                .link(&second(), CHANNEL, &upload.id, 1, &body, at)
                .await;
            assert_eq!(
                feature_disabled(error_of(answer, "not listed")),
                "e2ee_direct"
            );
            assert!(case.upload(&upload.id).await.intents.is_empty());
            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            url_of(&answer.unwrap());
            assert_eq!(case.upload(&upload.id).await.open_intents(), vec![1]);

            // Everyone, whatever the list holds
            case.settings.block = for_listed(everyone, &[SECOND]);
            case.settings.block.direct_audience = DirectAudience::Everyone;
            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            url_of(&answer.unwrap());

            // The proxied PUT is there for a caller who is not listed
            case.settings.block.direct_audience = DirectAudience::Listed;
            case.part(&me, CHANNEL, &upload.id, 1, &body, at)
                .await
                .unwrap();
            let id = case.complete(&me, CHANNEL, &upload.id, at).await.unwrap();
            assert_eq!(id, blob_of(&upload));
        })
        .await;
    }

    /// Link and commit on `upload` through `CHANNEL`, which must answer
    /// the unknown-session 404 and write nothing. The control: a protected
    /// session of the same caller in `CHANNEL` does get its link.
    async fn assert_link_and_commit_refuse(case: &Case, upload: &UploadSession) {
        let me = member();
        let now = now_ms();
        let at = later(now, 60);
        let body = bytes(SMALL, 9);

        let unknown = ulid::Ulid::new().to_string();
        let answer = case.link(&me, CHANNEL, &unknown, 1, &body, at).await;
        let miss = wire(refusal(answer, "unknown")).await;
        assert_eq!(miss, not_found_wire());

        let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
        assert_eq!(wire(refusal(answer, "link")).await, miss);
        let answer = case.commit(&me, CHANNEL, &upload.id, 1, at).await;
        assert_eq!(wire(refusal(answer, "commit")).await, miss);

        let after = case.upload(&upload.id).await;
        assert_eq!(after.state, UploadSessionState::Pending);
        assert!(after.parts.is_empty());
        assert!(after.intents.is_empty());
        assert_eq!(after.kind, upload.kind);

        let control = case.open(CHANNEL, SMALL, now).await;
        let answer = case.link(&me, CHANNEL, &control.id, 1, &body, at).await;
        url_of(&answer.unwrap());
        case.abort(&me, CHANNEL, &control.id).await.unwrap();
    }

    #[tokio::test]
    async fn plaintext_session_on_protected_link_or_commit_404() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let _clock = fixed_clock(&now_ms());
            let mut plain = plaintext_session(MEMBER);
            plain.s3_upload_id = "not-an-upload".to_string();
            case.db.insert_upload_session(&plain).await.unwrap();
            assert_link_and_commit_refuse(&case, &plain).await;
        })
        .await;
    }

    /// A DM session of the very same device: only the kind tells it apart
    #[tokio::test]
    async fn dm_session_on_protected_link_or_commit_404() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let _clock = fixed_clock(&now_ms());
            let mut dm = UploadSession::new_e2ee(
                MEMBER.to_string(),
                UploadSessionKind::E2ee {
                    sender_device_id: DEVICE.to_string(),
                    recipients: vec![],
                },
                SMALL,
                CHUNK,
                TEST_BUCKET.to_string(),
                Duration::hours(48),
            );
            dm.s3_upload_id = "not-an-upload".to_string();
            assert!(dm.is_owned_by_device(MEMBER, DEVICE));
            case.db.insert_upload_session(&dm).await.unwrap();
            assert_link_and_commit_refuse(&case, &dm).await;
        })
        .await;
    }

    /// A protected session of another channel the caller is seated in:
    /// the same 404 through this channel, and through its own channel a
    /// link for its own key
    #[tokio::test]
    async fn protected_session_of_another_channel_404() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let secs = unix_seconds(&now);
            let _clock = fixed_clock(&now);
            let me = member();
            let body = bytes(SMALL, 1);

            let upload = case.open(OTHER_CHANNEL, SMALL, now).await;
            let until = until_of(&case.row(&upload).await);
            put_direct(&upload, 1, &body).await;
            assert_link_and_commit_refuse(&case, &upload).await;
            assert_eq!(until_of(&case.row(&upload).await), until);
            assert_eq!(case.storage(CHANNEL).await, (0, 0));

            // Through its own channel
            let answer = case
                .link(&me, OTHER_CHANNEL, &upload.id, 1, &body, now)
                .await
                .unwrap();
            let url = url_of(&answer);
            assert_eq!(url, expected_link(&upload, 1, &body, secs));
            assert!(url.contains(&format!("/{TEST_BUCKET}/e2ee_pc/{OTHER_CHANNEL}/")));
            assert!(!url.contains(CHANNEL));
            case.commit(&me, OTHER_CHANNEL, &upload.id, 1, now)
                .await
                .unwrap();
            assert_eq!(case.upload(&upload.id).await.parts.len(), 1);

            case.abort(&me, OTHER_CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// A session that is not in the chunked bucket gets no link, only the
    /// word to use the proxied PUT, which still serves it
    #[tokio::test]
    async fn session_in_other_bucket_is_feature_disabled() {
        with_db(|db| async move {
            let mut case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let body = bytes(SMALL, 1);
            let upload = case.open(CHANNEL, SMALL, now).await;

            case.settings.files.chunked_bucket_id = "w3g-other-chunked-bucket".to_string();
            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            assert_eq!(
                feature_disabled(error_of(answer, "other bucket")),
                "e2ee_direct"
            );
            let held = case.upload(&upload.id).await;
            assert_eq!(held.state, UploadSessionState::Pending);
            assert!(held.intents.is_empty());

            // The control: in the chunked bucket the same call is answered
            case.settings.files.chunked_bucket_id = TEST_BUCKET.to_string();
            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            url_of(&answer.unwrap());
            assert_eq!(case.upload(&upload.id).await.open_intents(), vec![1]);

            // The proxied PUT does not care where the helper points
            case.settings.files.chunked_bucket_id = "w3g-other-chunked-bucket".to_string();
            case.part(&me, CHANNEL, &upload.id, 1, &body, at)
                .await
                .unwrap();
            assert_eq!(case.upload(&upload.id).await.parts.len(), 1);

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// A part already recorded with the declared SHA-256 answers
    /// `recorded` and no link; with another one, a 409. Neither writes an
    /// intent or moves the reservation.
    #[tokio::test]
    async fn part_link_recorded_same_hash_no_link() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            // `open_with_part` sends these bytes through the proxied PUT
            let body = bytes(SMALL, 1);
            let upload = case.open_with_part(SMALL, now, at).await;
            let until = until_of(&case.row(&upload).await);

            let answer = case
                .link(&me, CHANNEL, &upload.id, 1, &body, later(at, 600))
                .await
                .unwrap();
            assert_eq!(answer.recorded, Some(true));
            assert!(answer.url.is_none() && answer.expires_in.is_none());
            assert_eq!(
                serde_json::to_value(&answer).unwrap(),
                serde_json::json!({ "recorded": true })
            );

            let other = bytes(SMALL, 2);
            let answer = case
                .link(&me, CHANNEL, &upload.id, 1, &other, later(at, 600))
                .await;
            assert_conflict(answer, "recorded with another hash");

            let after = case.upload(&upload.id).await;
            assert!(after.intents.is_empty());
            assert_eq!(after.parts.len(), 1);
            assert_eq!(until_of(&case.row(&upload).await), until);

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// A part that holds an intent takes no link for other hashes
    #[tokio::test]
    async fn part_link_other_hash_409() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let me = member();
            let body = bytes(SMALL, 1);
            let upload = case.open(CHANNEL, SMALL, now).await;

            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, now).await;
            url_of(&answer.unwrap());
            for fill in [2, 3] {
                let answer = case
                    .link(&me, CHANNEL, &upload.id, 1, &bytes(SMALL, fill), now)
                    .await;
                assert_eq!(wire(refusal(answer, "other hashes")).await.0, 409);
            }
            let held = case.upload(&upload.id).await;
            assert_eq!(held.intents.len(), 1);
            assert_eq!(held.intents["1"].md5, md5_hex(&body));
            assert_eq!(held.intents["1"].sha256, sha256_hex(&body));

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// Two links for one part with different hashes, asked together:
    /// exactly one is signed, and the intent is the winner's
    #[tokio::test]
    async fn two_links_other_hashes_exactly_one_wins() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let me = member();
            let (one, other) = (bytes(SMALL, 1), bytes(SMALL, 2));
            let upload = case.open(CHANNEL, SMALL, now).await;

            let (first, second_answer) = tokio::join!(
                case.link(&me, CHANNEL, &upload.id, 1, &one, now),
                case.link(&me, CHANNEL, &upload.id, 1, &other, now)
            );
            let (won, winner, lost) = match (first, second_answer) {
                (Ok(won), Err(lost)) => (won, &one, lost),
                (Err(lost), Ok(won)) => (won, &other, lost),
                (Ok(_), Ok(_)) => panic!("both links were signed"),
                (Err(_), Err(_)) => panic!("neither link was signed"),
            };
            url_of(&won);
            assert!(matches!(lost.error_type, ErrorType::UploadSessionConflict));
            let held = case.upload(&upload.id).await;
            assert_eq!(held.intents.len(), 1);
            assert_eq!(held.intents["1"].md5, md5_hex(winner));
            assert_eq!(held.intents["1"].sha256, sha256_hex(winner));

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// The whole direct path of one part. The intent holds from the first
    /// link to the commit: other hashes are refused by the link and by the
    /// proxied PUT, the same hashes get a fresh link under the first issue
    /// time. The commit records the part with the ETag exactly as the store
    /// lists it and the declared SHA-256, and that record assembles.
    #[tokio::test]
    async fn intent_survives_until_commit() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let (body, other) = (bytes(SMALL, 1), bytes(SMALL, 2));
            let upload = case.open(CHANNEL, SMALL, now).await;

            let first = case
                .link(&me, CHANNEL, &upload.id, 1, &body, at)
                .await
                .unwrap();
            let issued = case.upload(&upload.id).await.intents["1"].clone();
            assert_eq!(issued.md5, md5_hex(&body));
            assert_eq!(issued.sha256, sha256_hex(&body));

            let answer = case
                .link(&me, CHANNEL, &upload.id, 1, &other, later(at, 60))
                .await;
            assert_conflict(answer, "a link for other hashes");
            let answer = case.part(&me, CHANNEL, &upload.id, 1, &other, at).await;
            assert_conflict(answer, "a proxied PUT of other bytes");
            assert_eq!(stored_part(&upload, 1).await, ListedPart::Absent);

            let again = case
                .link(&me, CHANNEL, &upload.id, 1, &body, later(at, 60))
                .await
                .unwrap();
            assert_ne!(url_of(&again), url_of(&first));
            let held = case.upload(&upload.id).await;
            assert_eq!(held.intents["1"].sha256, sha256_hex(&body));
            assert_eq!(
                millis(&held.intents["1"].issued_at),
                millis(&issued.issued_at)
            );
            assert!(held.parts.is_empty());
            assert!(held.in_flight.is_empty());

            // Sent and committed
            let sent = put_direct(&upload, 1, &body).await;
            case.commit(&me, CHANNEL, &upload.id, 1, at).await.unwrap();
            let done = case.upload(&upload.id).await;
            assert!(done.intents.is_empty());
            let record = &done.parts["1"];
            assert_eq!(record.size, SMALL);
            assert_eq!(record.sha256, sha256_hex(&body));
            let ListedPart::Found(listed) = stored_part(&upload, 1).await else {
                panic!("part 1 is stored");
            };
            assert_eq!(record.etag, listed.raw_e_tag);
            assert_eq!(revolt_files::normalize_etag(&record.etag), md5_hex(&body));
            assert_eq!(revolt_files::normalize_etag(&sent), md5_hex(&body));

            // A link for it now: nothing to send
            let answer = case
                .link(&me, CHANNEL, &upload.id, 1, &body, at)
                .await
                .unwrap();
            assert_eq!(answer.recorded, Some(true));
            assert!(answer.url.is_none());

            // The committed record assembles
            let id = case.complete(&me, CHANNEL, &upload.id, at).await.unwrap();
            assert_eq!(id, blob_of(&upload));
            assert_eq!(case.row(&upload).await.state, ProtectedBlobState::Uploaded);
            assert!(object_at(&upload).await);
        })
        .await;
    }

    /// Four parts may hold an intent at once. A fifth is a 409 until one
    /// of the four is committed; asking again for a part that holds one is
    /// not a fifth.
    #[tokio::test]
    async fn fifth_intent_is_409() {
        with_db(|db| async move {
            let mut case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let upload = case.open_parts(6, now).await;
            assert_eq!(upload.total_parts(), 6);
            // The hashes a part is declared with; only the tail is ever sent
            let of = |part_number: i32| bytes(SMALL, part_number as u8);

            for part_number in [3, 1, 6, 2] {
                let answer = case
                    .link(&me, CHANNEL, &upload.id, part_number, &of(part_number), at)
                    .await;
                url_of(&answer.unwrap());
            }
            assert_eq!(
                case.upload(&upload.id).await.open_intents(),
                vec![1, 2, 3, 6]
            );

            for part_number in [4, 5] {
                let answer = case
                    .link(&me, CHANNEL, &upload.id, part_number, &of(part_number), at)
                    .await;
                assert_eq!(
                    wire(refusal(answer, "a fifth intent")).await,
                    (409, serde_json::json!({ "type": "UploadSessionConflict" })),
                    "part {part_number}"
                );
            }
            let answer = case.link(&me, CHANNEL, &upload.id, 2, &of(2), at).await;
            url_of(&answer.unwrap());
            let held = case.upload(&upload.id).await;
            assert_eq!(held.open_intents(), vec![1, 2, 3, 6]);
            assert!(!held.intents.contains_key("4") && !held.intents.contains_key("5"));

            // The tail is committed: its place is free for one more
            put_direct(&upload, 6, &of(6)).await;
            case.commit(&me, CHANNEL, &upload.id, 6, at).await.unwrap();
            let answer = case.link(&me, CHANNEL, &upload.id, 4, &of(4), at).await;
            url_of(&answer.unwrap());
            let answer = case.link(&me, CHANNEL, &upload.id, 5, &of(5), at).await;
            assert_conflict(answer, "a fifth intent again");
            assert_eq!(
                case.upload(&upload.id).await.open_intents(),
                vec![1, 2, 3, 4]
            );

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// Status lists the parts that hold an intent and are not recorded,
    /// by number, in order, and never a declared hash
    #[tokio::test]
    async fn status_lists_open_intents() {
        with_db(|db| async move {
            let mut case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let upload = case.open_parts(3, now).await;
            let tail = bytes(SMALL, 3);
            let full = bytes(SMALL, 7);

            let status = case.status(&me, CHANNEL, &upload.id).await.unwrap();
            assert!(status.intents.is_empty() && status.parts.is_empty());

            for (part_number, body) in [(3, &tail), (1, &full)] {
                let answer = case
                    .link(&me, CHANNEL, &upload.id, part_number, body, at)
                    .await;
                url_of(&answer.unwrap());
            }
            let status = case.status(&me, CHANNEL, &upload.id).await.unwrap();
            assert_eq!(status.intents, vec![1, 3]);
            assert!(status.parts.is_empty());

            put_direct(&upload, 3, &tail).await;
            case.commit(&me, CHANNEL, &upload.id, 3, at).await.unwrap();
            let status = case.status(&me, CHANNEL, &upload.id).await.unwrap();
            assert_eq!(status.intents, vec![1]);
            assert_eq!(status.parts, vec![3]);

            let json = serde_json::to_value(&status).unwrap();
            assert_eq!(json["intents"], serde_json::json!([1]));
            let text = json.to_string();
            for secret in [md5_hex(&full), sha256_hex(&full), declared(&full).md5] {
                assert!(!text.contains(&secret), "status carries a declared hash");
            }

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// A proxied PUT that holds a live claim on the part refuses a link;
    /// once the claim is stale the link is answered
    #[tokio::test]
    async fn proxied_put_in_flight_blocks_other_hash_link() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let (put, other) = (bytes(SMALL, 1), bytes(SMALL, 2));
            let upload = case.open(CHANNEL, SMALL, now).await;

            // The claim of a proxied PUT of `put`, taken at `at`
            let (md5, sha256) = (md5_hex(&put), sha256_hex(&put));
            let claimed = case
                .db
                .try_claim_upload_part(
                    &upload.id,
                    "1",
                    at,
                    later(at, -600),
                    Some((md5.as_str(), sha256.as_str())),
                )
                .await
                .unwrap();
            assert!(claimed.is_some(), "setup: the PUT holds the part");

            for when in [at, later(at, 599)] {
                let answer = case.link(&me, CHANNEL, &upload.id, 1, &other, when).await;
                assert_conflict(answer, "a live claim");
            }
            assert!(case.upload(&upload.id).await.intents.is_empty());

            // The control: ten minutes and a second on, the claim is stale
            let answer = case
                .link(&me, CHANNEL, &upload.id, 1, &other, later(at, 601))
                .await;
            url_of(&answer.unwrap());
            assert_eq!(
                case.upload(&upload.id).await.intents["1"].sha256,
                sha256_hex(&other)
            );

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// A proxied PUT obeys the part's intent: other bytes are a 409 and
    /// store nothing, the declared bytes are recorded
    #[tokio::test]
    async fn proxied_put_respects_intent_hash() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let (body, other) = (bytes(SMALL, 1), bytes(SMALL, 2));
            let upload = case.open(CHANNEL, SMALL, now).await;
            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            url_of(&answer.unwrap());

            let answer = case.part(&me, CHANNEL, &upload.id, 1, &other, at).await;
            assert_eq!(wire(refusal(answer, "other bytes")).await.0, 409);
            let held = case.upload(&upload.id).await;
            assert!(held.parts.is_empty());
            assert!(held.in_flight.is_empty());
            assert_eq!(held.open_intents(), vec![1]);
            assert_eq!(stored_part(&upload, 1).await, ListedPart::Absent);

            case.part(&me, CHANNEL, &upload.id, 1, &body, at)
                .await
                .unwrap();
            let done = case.upload(&upload.id).await;
            assert_eq!(done.parts["1"].sha256, sha256_hex(&body));
            assert!(matches!(stored_part(&upload, 1).await, ListedPart::Found(_)));

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// A part recorded by the proxied PUT takes its intent with it, and
    /// the place under the cap is free again
    #[tokio::test]
    async fn proxied_record_clears_intent_and_frees_cap() {
        with_db(|db| async move {
            let mut case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let upload = case.open_parts(6, now).await;
            let of = |part_number: i32| bytes(SMALL, part_number as u8);

            for part_number in [1, 2, 3, 6] {
                let answer = case
                    .link(&me, CHANNEL, &upload.id, part_number, &of(part_number), at)
                    .await;
                url_of(&answer.unwrap());
            }
            let answer = case.link(&me, CHANNEL, &upload.id, 4, &of(4), at).await;
            assert_conflict(answer, "at the cap");

            // The tail goes through the proxied PUT
            case.part(&me, CHANNEL, &upload.id, 6, &of(6), at)
                .await
                .unwrap();
            let held = case.upload(&upload.id).await;
            assert!(held.parts.contains_key("6"));
            assert_eq!(held.open_intents(), vec![1, 2, 3]);

            let answer = case.link(&me, CHANNEL, &upload.id, 4, &of(4), at).await;
            url_of(&answer.unwrap());
            assert_eq!(
                case.upload(&upload.id).await.open_intents(),
                vec![1, 2, 3, 4]
            );

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// A link is not activity: the reservation stays where create put it,
    /// for a first link, a repeated one and one for a recorded part. The
    /// control: a proxied part at the same instant moves it.
    #[tokio::test]
    async fn link_does_not_extend_reservation() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let me = member();
            let body = bytes(SMALL, 1);
            let upload = case.open(CHANNEL, SMALL, now).await;
            let until = until_of(&case.row(&upload).await);
            assert_eq!(until, millis(&later(now, IDLE_SECS)));

            let at = later(now, 1_800);
            for when in [at, later(at, 60)] {
                let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, when).await;
                url_of(&answer.unwrap());
                assert_eq!(until_of(&case.row(&upload).await), until);
            }

            case.part(&me, CHANNEL, &upload.id, 1, &body, at)
                .await
                .unwrap();
            let moved = millis(&later(at, IDLE_SECS));
            assert_ne!(moved, until);
            assert_eq!(until_of(&case.row(&upload).await), moved);

            let answer = case
                .link(&me, CHANNEL, &upload.id, 1, &body, later(at, 3_600))
                .await
                .unwrap();
            assert_eq!(answer.recorded, Some(true));
            assert_eq!(until_of(&case.row(&upload).await), moved);

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// A link after the owner released the channel's reservations finds
    /// the row gone: the 404, the session given up and its multipart upload
    /// aborted, nothing written and nothing more charged
    #[tokio::test]
    async fn protected_link_after_owner_release_gives_up() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let day = release_day(&at);
            let me = member();
            let body = bytes(SMALL, 1);
            let upload = case.open(CHANNEL, SMALL, now).await;
            let kept = case.open(OTHER_CHANNEL, SMALL, now).await;

            let released = case
                .db
                .release_chunked_protected_reservations_for_channel(CHANNEL, day)
                .await
                .unwrap();
            assert_eq!(released, 1);
            assert_eq!(case.row(&upload).await.state, ProtectedBlobState::Deleted);
            let charged = case.released(CHANNEL, MEMBER, day).await;
            assert!(multipart_open(&upload).await);

            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            assert_not_found(answer, "released").await;
            let after = case.upload(&upload.id).await;
            assert_eq!(after.state, UploadSessionState::Aborted);
            assert!(after.intents.is_empty());
            assert!(!multipart_open(&upload).await);
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, charged);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 0);

            // The control: a row still reserved gets its link
            let answer = case.link(&me, OTHER_CHANNEL, &kept.id, 1, &body, at).await;
            url_of(&answer.unwrap());
            assert_eq!(
                case.upload(&kept.id).await.state,
                UploadSessionState::Pending
            );
            case.abort(&me, OTHER_CHANNEL, &kept.id).await.unwrap();
        })
        .await;
    }

    /// A part link is signed on the store's clock as it was last seen
    /// within ten minutes, else on the local one
    #[tokio::test]
    async fn part_link_uses_recent_store_offset() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let secs = unix_seconds(&now);
            let me = member();
            let body = bytes(SMALL, 1);
            let upload = case.open(CHANNEL, SMALL, now).await;

            // The store seen on the local clock
            note_store_clock(secs, Some(secs));
            let answer = case
                .link(&me, CHANNEL, &upload.id, 1, &body, now)
                .await
                .unwrap();
            assert_eq!(url_of(&answer), expected_link(&upload, 1, &body, secs));

            // The store was seen 12 s ahead
            note_store_clock(secs, Some(secs + 12));
            let answer = case
                .link(&me, CHANNEL, &upload.id, 1, &body, now)
                .await
                .unwrap();
            assert_eq!(url_of(&answer), expected_link(&upload, 1, &body, secs + 12));
            assert_ne!(url_of(&answer), expected_link(&upload, 1, &body, secs));

            // Ten minutes on that is too old to go by
            let answer = case
                .link(&me, CHANNEL, &upload.id, 1, &body, later(now, 600))
                .await
                .unwrap();
            assert_eq!(
                url_of(&answer),
                expected_link(&upload, 1, &body, secs + 600)
            );

            note_store_clock(secs, Some(secs));
            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// A store clock more than 30 s off is a 500 before anything is
    /// written. The control: at 30 s the same link is signed and its
    /// intent written.
    #[tokio::test]
    async fn part_link_clock_skew_500_writes_nothing() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let secs = unix_seconds(&now);
            let me = member();
            let body = bytes(SMALL, 1);
            let upload = case.open(CHANNEL, SMALL, now).await;
            let until = until_of(&case.row(&upload).await);

            for offset in [31, -31, 3_600] {
                note_store_clock(secs, Some(secs + offset));
                let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, now).await;
                assert_internal(answer, "skew").await;
                let held = case.upload(&upload.id).await;
                assert_eq!(held.state, UploadSessionState::Pending);
                assert!(held.intents.is_empty(), "offset {offset}");
            }
            assert_eq!(until_of(&case.row(&upload).await), until);
            assert_eq!(case.row(&upload).await.state, ProtectedBlobState::Reserved);

            note_store_clock(secs, Some(secs - 30));
            let answer = case
                .link(&me, CHANNEL, &upload.id, 1, &body, now)
                .await
                .unwrap();
            assert_eq!(url_of(&answer), expected_link(&upload, 1, &body, secs - 30));
            assert_eq!(case.upload(&upload.id).await.open_intents(), vec![1]);
            note_store_clock(secs, Some(secs));

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    // -----------------------------------------------------------------
    // Slice 3b: the commit (contract 2.7)
    // -----------------------------------------------------------------

    /// Commit is open while the switch says `proxied`, so a part sent with
    /// a link from before a switch back can be recorded. Every other gate
    /// of the part route applies, in its order.
    #[tokio::test]
    async fn commit_open_while_switch_proxied() {
        with_db(|db| async move {
            let mut case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let body = bytes(SMALL, 1);
            let upload = case.open(CHANNEL, SMALL, now).await;
            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            url_of(&answer.unwrap());
            put_direct(&upload, 1, &body).await;

            case.settings.block.upload_transfer = TransferMode::Proxied;
            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            assert_eq!(feature_disabled(error_of(answer, "link")), "e2ee_direct");

            case.settings.files.e2ee_enabled = false;
            case.settings.files.attachments = false;
            case.settings.chunked = false;
            let answer = case
                .commit(&unbound(), UNKNOWN_CHANNEL, "nothing", 1, at)
                .await;
            assert_eq!(feature_disabled(error_of(answer, "1")), "e2ee");
            case.settings.files.e2ee_enabled = true;
            let answer = case
                .commit(&unbound(), UNKNOWN_CHANNEL, "nothing", 1, at)
                .await;
            assert_eq!(
                feature_disabled(error_of(answer, "1b")),
                "protected_attachments"
            );
            case.settings.files.attachments = true;
            let answer = case.commit(&me, CHANNEL, &upload.id, 1, at).await;
            assert_not_found(answer, "1c").await;
            case.settings.chunked = true;
            let answer = case.commit(&unbound(), CHANNEL, &upload.id, 1, at).await;
            assert_not_authenticated(answer, "2");
            let answer = case.commit(&outsider(), CHANNEL, &upload.id, 1, at).await;
            assert_not_found(answer, "3 to 5").await;
            let answer = case.commit(&second(), CHANNEL, &upload.id, 1, at).await;
            assert_not_found(answer, "another member").await;
            let late = later_ms(upload.expires_at, -(BUDGET_SECS - 1) * 1_000);
            let answer = case.commit(&me, CHANNEL, &upload.id, 1, late).await;
            assert_not_found(answer, "M4").await;

            let held = case.upload(&upload.id).await;
            assert_eq!(held.state, UploadSessionState::Pending);
            assert!(held.parts.is_empty());
            assert_eq!(held.open_intents(), vec![1]);

            // Open
            case.commit(&me, CHANNEL, &upload.id, 1, at).await.unwrap();
            let done = case.upload(&upload.id).await;
            assert_eq!(done.parts["1"].size, SMALL);
            assert!(done.intents.is_empty());
            let id = case.complete(&me, CHANNEL, &upload.id, at).await.unwrap();
            assert_eq!(id, blob_of(&upload));
        })
        .await;
    }

    /// The same for a caller who is taken off the list: the commit asks who
    /// owns the session, not who may go direct. The part that was sent is
    /// recorded, and the upload completes.
    #[tokio::test]
    async fn commit_open_to_a_caller_off_the_list() {
        with_db(|db| async move {
            let mut case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let body = bytes(SMALL, 1);

            case.settings.block = for_listed(case.settings.block.clone(), &[MEMBER]);
            let upload = case.open(CHANNEL, SMALL, now).await;
            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            url_of(&answer.unwrap());
            put_direct(&upload, 1, &body).await;

            case.settings.block = for_listed(case.settings.block.clone(), &[SECOND]);
            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            assert_eq!(feature_disabled(error_of(answer, "link")), "e2ee_direct");
            // Being listed is no way into someone else's session
            let answer = case.commit(&second(), CHANNEL, &upload.id, 1, at).await;
            assert_not_found(answer, "another member").await;

            case.commit(&me, CHANNEL, &upload.id, 1, at).await.unwrap();
            let done = case.upload(&upload.id).await;
            assert_eq!(done.parts["1"].size, SMALL);
            assert!(done.intents.is_empty());
            let id = case.complete(&me, CHANNEL, &upload.id, at).await.unwrap();
            assert_eq!(id, blob_of(&upload));
        })
        .await;
    }

    /// The tier is read again at a link and at a commit: over it, the
    /// upload is given up and its row released uncharged, as at a part
    #[tokio::test]
    async fn link_and_commit_tier_refusal_releases_uncharged() {
        with_db(|db| async move {
            let mut case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let body = bytes(OVER_DEFAULT, 1);

            case.settings.block.developer_user_ids = vec![MEMBER.to_string()];
            let at_link = case.open(CHANNEL, OVER_DEFAULT, now).await;
            let at_commit = case.open(CHANNEL, OVER_DEFAULT, now).await;
            let answer = case.link(&me, CHANNEL, &at_commit.id, 1, &body, at).await;
            url_of(&answer.unwrap());
            put_direct(&at_commit, 1, &body).await;
            case.settings.block.developer_user_ids = vec![];

            assert_too_large(
                case.link(&me, CHANNEL, &at_link.id, 1, &body, at).await,
                DEFAULT_CAP,
                "link",
            );
            assert_too_large(
                case.commit(&me, CHANNEL, &at_commit.id, 1, at).await,
                DEFAULT_CAP,
                "commit",
            );
            for upload in [&at_link, &at_commit] {
                let row = case.row(upload).await;
                assert_eq!(row.state, ProtectedBlobState::Deleted);
                assert_eq!(
                    row.deleted_reason,
                    Some(ProtectedBlobDeletedReason::Aborted)
                );
                let after = case.upload(&upload.id).await;
                assert_eq!(after.state, UploadSessionState::Aborted);
                assert!(after.parts.is_empty());
                assert!(!multipart_open(upload).await);
            }
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
            let day = release_day(&at);
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 0);
        })
        .await;
    }

    /// A commit before the part reached the store: `UploadIncomplete`,
    /// with the intent kept and nothing ended, moved or charged. The
    /// control: once the part is there the same commit records it.
    #[tokio::test]
    async fn commit_missing_part_400() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let day = release_day(&at);
            let me = member();
            let body = bytes(SMALL, 1);
            let upload = case.open(CHANNEL, SMALL, now).await;
            let until = until_of(&case.row(&upload).await);
            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            url_of(&answer.unwrap());

            let answer = case.commit(&me, CHANNEL, &upload.id, 1, at).await;
            let refused = refusal(answer, "nothing sent");
            assert!(matches!(refused.error_type, ErrorType::UploadIncomplete));
            assert_eq!(wire(refused).await.0, 400);

            let held = case.upload(&upload.id).await;
            assert_eq!(held.state, UploadSessionState::Pending);
            assert!(held.parts.is_empty());
            assert_eq!(held.open_intents(), vec![1]);
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Reserved);
            assert_eq!(until_of(&row), until);
            assert!(multipart_open(&upload).await);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 0);

            put_direct(&upload, 1, &body).await;
            case.commit(&me, CHANNEL, &upload.id, 1, at).await.unwrap();
            assert_eq!(case.upload(&upload.id).await.parts.len(), 1);

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// A commit of a part no link was signed for, stored or not, and of a
    /// part number the session does not have: `InvalidOperation`, nothing
    /// recorded. The control: declared, the same stored part commits.
    #[tokio::test]
    async fn commit_without_intent_400() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let body = bytes(SMALL, 1);
            let upload = case.open(CHANNEL, SMALL, now).await;
            let until = until_of(&case.row(&upload).await);

            let answer = case.commit(&me, CHANNEL, &upload.id, 1, at).await;
            assert_invalid(answer, "no intent, nothing stored");
            put_direct(&upload, 1, &body).await;
            let answer = case.commit(&me, CHANNEL, &upload.id, 1, at).await;
            let refused = refusal(answer, "no intent, the part stored");
            assert!(matches!(refused.error_type, ErrorType::InvalidOperation));
            assert_eq!(wire(refused).await.0, 400);
            for part_number in [0, 2, -1] {
                let answer = case.commit(&me, CHANNEL, &upload.id, part_number, at).await;
                assert_invalid(answer, "no such part");
            }

            let held = case.upload(&upload.id).await;
            assert_eq!(held.state, UploadSessionState::Pending);
            assert!(held.parts.is_empty());
            assert_eq!(until_of(&case.row(&upload).await), until);

            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            url_of(&answer.unwrap());
            case.commit(&me, CHANNEL, &upload.id, 1, at).await.unwrap();
            assert_eq!(case.upload(&upload.id).await.parts.len(), 1);

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// A stored part that is not the declared one, by its bytes or by its
    /// length, ends the upload at the commit: the 404, the session aborted,
    /// its row released as the uploader's own abort. With the day's free
    /// abort spent, each ending is charged the declared size, once.
    #[tokio::test]
    async fn commit_wrong_size_or_etag_ends_upload_charged_404() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let day = release_day(&at);
            let me = member();

            let spent = case.open(CHANNEL, SMALL, now).await;
            case.abort_at(&me, CHANNEL, &spent.id, at).await.unwrap();
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 1);

            // Other bytes of the declared length
            let other_bytes = case.open(CHANNEL, SMALL, now).await;
            let answer = case
                .link(&me, CHANNEL, &other_bytes.id, 1, &bytes(SMALL, 1), at)
                .await;
            url_of(&answer.unwrap());
            put_direct(&other_bytes, 1, &bytes(SMALL, 9)).await;

            // A part one byte short
            let other_size = case.open(CHANNEL, SMALL + 1, now).await;
            let answer = case
                .link(&me, CHANNEL, &other_size.id, 1, &bytes(SMALL + 1, 1), at)
                .await;
            url_of(&answer.unwrap());
            put_direct(&other_size, 1, &bytes(SMALL, 1)).await;

            let mut charged = 0;
            for (upload, what) in [(&other_bytes, "other bytes"), (&other_size, "other length")] {
                let answer = case.commit(&me, CHANNEL, &upload.id, 1, at).await;
                assert_not_found(answer, what).await;
                charged += upload.total_size;

                let ended = case.upload(&upload.id).await;
                assert_eq!(ended.state, UploadSessionState::Aborted, "{what}");
                assert!(ended.parts.is_empty(), "{what}");
                let row = case.row(upload).await;
                assert_eq!(row.state, ProtectedBlobState::Deleted, "{what}");
                assert_eq!(
                    row.deleted_reason,
                    Some(ProtectedBlobDeletedReason::Aborted)
                );
                assert!(!multipart_open(upload).await, "{what}");
                assert_eq!(case.released(CHANNEL, MEMBER, day).await, charged, "{what}");
            }
            assert_eq!(charged, 2 * SMALL + 1);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 3);
            assert_eq!(case.storage(CHANNEL).await, (0, 0));

            // A repeat is the same 404 and charges nothing more
            let answer = case.commit(&me, CHANNEL, &other_bytes.id, 1, at).await;
            assert_not_found(answer, "repeat").await;
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, charged);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 3);
        })
        .await;
    }

    /// A commit is activity: it moves the reservation to two hours past
    /// itself, as a proxied part does
    #[tokio::test]
    async fn commit_extends_reservation() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let me = member();
            let body = bytes(SMALL, 1);
            let upload = case.open(CHANNEL, SMALL, now).await;
            let until = until_of(&case.row(&upload).await);

            let at = later(now, 1_800);
            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            url_of(&answer.unwrap());
            put_direct(&upload, 1, &body).await;
            assert_eq!(until_of(&case.row(&upload).await), until);

            case.commit(&me, CHANNEL, &upload.id, 1, at).await.unwrap();
            let moved = millis(&later(at, IDLE_SECS));
            assert_ne!(moved, until);
            assert_eq!(until_of(&case.row(&upload).await), moved);

            // Past the idle window the row is lost to a commit as to a part
            let idle = case.open(CHANNEL, SMALL, now).await;
            let answer = case.link(&me, CHANNEL, &idle.id, 1, &body, at).await;
            url_of(&answer.unwrap());
            put_direct(&idle, 1, &body).await;
            let past = later_ms(later(now, IDLE_SECS), 1);
            let answer = case.commit(&me, CHANNEL, &idle.id, 1, past).await;
            assert_not_found(answer, "idle").await;
            let after = case.upload(&idle.id).await;
            assert_eq!(after.state, UploadSessionState::Aborted);
            assert!(after.parts.is_empty());
            assert_eq!(case.row(&idle).await.state, ProtectedBlobState::Reserved);

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// A repeated commit of a recorded part answers from the store and
    /// moves nothing. The control: the first commit did move the
    /// reservation.
    #[tokio::test]
    async fn repeat_commit_never_extends() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let me = member();
            let body = bytes(SMALL, 1);
            let upload = case.open(CHANNEL, SMALL, now).await;
            let created = until_of(&case.row(&upload).await);

            let first = later(now, 1_800);
            case.direct_part(&upload, &body, first).await;
            let until = until_of(&case.row(&upload).await);
            assert_eq!(until, millis(&later(first, IDLE_SECS)));
            assert_ne!(until, created);
            let record = case.upload(&upload.id).await.parts["1"].clone();

            for when in [later(first, 60), later(first, 3_600)] {
                case.commit(&me, CHANNEL, &upload.id, 1, when)
                    .await
                    .unwrap();
                assert_eq!(until_of(&case.row(&upload).await), until);
            }
            assert_eq!(case.upload(&upload.id).await.parts["1"], record);

            case.abort(&me, CHANNEL, &upload.id).await.unwrap();
        })
        .await;
    }

    /// A repeated commit after the stored part was replaced: a 409, with
    /// nothing ended, rewritten or charged at the commit. The swapped part
    /// is then caught where the upload completes.
    #[tokio::test]
    async fn repeat_commit_changed_etag_409() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let day = release_day(&at);
            let me = member();
            let body = bytes(SMALL, 1);
            let upload = case.open(CHANNEL, SMALL, now).await;
            case.direct_part(&upload, &body, at).await;
            let record = case.upload(&upload.id).await.parts["1"].clone();

            // The control: unchanged, a repeat is success
            case.commit(&me, CHANNEL, &upload.id, 1, at).await.unwrap();

            put_direct(&upload, 1, &bytes(SMALL, 7)).await;
            let answer = case.commit(&me, CHANNEL, &upload.id, 1, at).await;
            assert_eq!(
                wire(refusal(answer, "replaced part")).await,
                (409, serde_json::json!({ "type": "UploadSessionConflict" }))
            );
            let held = case.upload(&upload.id).await;
            assert_eq!(held.state, UploadSessionState::Pending);
            assert_eq!(held.parts["1"], record);
            assert_eq!(case.row(&upload).await.state, ProtectedBlobState::Reserved);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 0);

            // Complete compares the listing and ends the upload
            let answer = case.complete(&me, CHANNEL, &upload.id, at).await;
            assert_not_found(answer, "complete").await;
            assert_eq!(
                case.upload(&upload.id).await.state,
                UploadSessionState::Aborted
            );
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 1);
            assert!(!object_at(&upload).await);
        })
        .await;
    }

    /// A record that landed between the commit's read of the store and its
    /// own write is never replaced: the commit answers from the record it
    /// finds. A proxied PUT of the same bytes that got there first makes
    /// the commit a success over the PUT's record.
    #[tokio::test]
    async fn commit_cannot_overwrite_a_proxied_record() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let body = bytes(SMALL, 1);

            // A record with a mark no commit would write
            let marked = case.open(CHANNEL, SMALL, now).await;
            let answer = case.link(&me, CHANNEL, &marked.id, 1, &body, at).await;
            url_of(&answer.unwrap());
            put_direct(&marked, 1, &body).await;
            let mark = UploadPartRecord {
                size: SMALL,
                etag: "recorded-by-the-proxied-put".to_string(),
                sha256: sha256_hex(&body),
            };
            let landed = Arc::new(Mutex::new(None));
            let (hook_db, hook_id, hook_mark, hook_landed) = (
                case.db.clone(),
                marked.id.clone(),
                mark.clone(),
                landed.clone(),
            );
            let (md5, sha256) = (md5_hex(&body), sha256_hex(&body));
            run_before_commit_records(async move {
                let recorded = hook_db
                    .record_upload_part(
                        &hook_id,
                        "1",
                        &hook_mark,
                        None,
                        Some((md5.as_str(), sha256.as_str())),
                    )
                    .await
                    .unwrap();
                *hook_landed.lock().unwrap() = Some(recorded);
            });
            let answer = case.commit(&me, CHANNEL, &marked.id, 1, at).await;
            assert_eq!(
                *landed.lock().unwrap(),
                Some(true),
                "setup: the proxied record landed"
            );
            // Answered by the record it found, which is not what the store holds
            assert_conflict(answer, "the record is another part");
            let held = case.upload(&marked.id).await;
            assert_eq!(held.parts["1"], mark);
            assert!(held.intents.is_empty());

            // A real proxied PUT of the same bytes
            let raced = case.open(CHANNEL, SMALL, now).await;
            let answer = case.link(&me, CHANNEL, &raced.id, 1, &body, at).await;
            url_of(&answer.unwrap());
            put_direct(&raced, 1, &body).await;
            let put = Arc::new(Mutex::new(None));
            let (hook_db, hook_id, hook_body, hook_put) =
                (case.db.clone(), raced.id.clone(), body.clone(), put.clone());
            run_before_commit_records(async move {
                let me = member();
                let settings = direct_settings();
                let put_ok = part(
                    &hook_db,
                    &me.user,
                    &me.session,
                    CHANNEL,
                    &hook_id,
                    1,
                    &hook_body,
                    at,
                    &settings,
                )
                .await
                .is_ok();
                let stored = hook_db.fetch_upload_session(&hook_id).await.unwrap();
                let record = stored.parts.get("1").cloned();
                *hook_put.lock().unwrap() = Some((put_ok, record));
            });
            case.commit(&me, CHANNEL, &raced.id, 1, at).await.unwrap();
            let (put_ok, put_record) = put.lock().unwrap().take().expect("the hook ran");
            assert!(put_ok, "setup: the proxied PUT recorded");
            let held = case.upload(&raced.id).await;
            assert_eq!(held.parts.get("1").cloned(), put_record);
            assert!(put_record.is_some());
            assert!(held.intents.is_empty());

            case.abort(&me, CHANNEL, &marked.id).await.unwrap();
            case.abort(&me, CHANNEL, &raced.id).await.unwrap();
        })
        .await;
    }

    /// A claim left on the part by a proxied PUT that died goes with the
    /// commit's record, so the complete can begin
    #[tokio::test]
    async fn commit_clears_stale_claim() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let body = bytes(SMALL, 1);
            let upload = case.open(CHANNEL, SMALL, now).await;

            // Claimed eleven minutes before, never recorded
            let claimed_at = later(at, -660);
            let stale = later(claimed_at, -600);
            let claimed = case
                .db
                .try_claim_upload_part(&upload.id, "1", claimed_at, stale, None)
                .await
                .unwrap();
            assert!(claimed.is_some(), "setup: the claim");

            let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
            url_of(&answer.unwrap());
            put_direct(&upload, 1, &body).await;
            // The control: the claim is still there before the commit
            assert!(case.upload(&upload.id).await.in_flight.contains_key("1"));

            case.commit(&me, CHANNEL, &upload.id, 1, at).await.unwrap();
            let done = case.upload(&upload.id).await;
            assert!(done.in_flight.is_empty());
            assert!(done.parts.contains_key("1"));

            let id = case.complete(&me, CHANNEL, &upload.id, at).await.unwrap();
            assert_eq!(id, blob_of(&upload));
        })
        .await;
    }

    /// An abort that lands while a commit is under way: the commit is the
    /// 404 and records nothing, whether the abort came before its read of
    /// the store or between its extension and its record. Only the abort
    /// itself is counted.
    #[tokio::test]
    async fn commit_racing_abort_404() {
        with_db(|db| async move {
            let case = Case::direct(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let day = release_day(&at);
            let me = member();
            let body = bytes(SMALL, 1);

            for (round, before_listing) in [(1_i64, true), (2, false)] {
                let upload = case.open(CHANNEL, SMALL, now).await;
                let answer = case.link(&me, CHANNEL, &upload.id, 1, &body, at).await;
                url_of(&answer.unwrap());
                put_direct(&upload, 1, &body).await;

                let aborted = Arc::new(Mutex::new(None));
                let (hook_db, hook_id, hook_aborted) =
                    (case.db.clone(), upload.id.clone(), aborted.clone());
                let racing_abort = async move {
                    let me = member();
                    let settings = direct_settings();
                    let answer = abort(
                        &hook_db,
                        &me.user,
                        &me.session,
                        CHANNEL,
                        &hook_id,
                        at,
                        &settings,
                    )
                    .await;
                    *hook_aborted.lock().unwrap() = Some(answer.is_ok());
                };
                if before_listing {
                    run_before_commit_lists(racing_abort);
                } else {
                    run_before_commit_records(racing_abort);
                }

                let answer = case.commit(&me, CHANNEL, &upload.id, 1, at).await;
                assert_eq!(
                    *aborted.lock().unwrap(),
                    Some(true),
                    "setup: the abort ran, round {round}"
                );
                assert_not_found(answer, "aborted underneath").await;
                let after = case.upload(&upload.id).await;
                assert_eq!(after.state, UploadSessionState::Aborted);
                assert!(after.parts.is_empty(), "round {round}");
                assert_eq!(case.row(&upload).await.state, ProtectedBlobState::Deleted);
                assert!(!multipart_open(&upload).await);
                assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, round);
            }
            // The day's first abort was free, the second charged: the
            // commits added nothing
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, SMALL);
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
        })
        .await;
    }

    // -----------------------------------------------------------------
    // Slice 3b: complete (contract 2.8, 10.7)
    // -----------------------------------------------------------------

    /// The store's parts are not the recorded ones while the session is
    /// `Pending`: the 404, the upload ended and its row released as the
    /// uploader's own abort. With the day's free abort spent it is charged
    /// the declared size, once. Runs with both switches at `proxied`: the
    /// compare does not ask them.
    #[tokio::test]
    async fn listing_mismatch_while_pending_is_charged_404() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let day = release_day(&at);
            let me = member();

            let spent = case.open(CHANNEL, SMALL, now).await;
            case.abort_at(&me, CHANNEL, &spent.id, at).await.unwrap();

            // The stored part replaced behind its record: the same length,
            // other bytes
            let upload = case.open_with_part(SMALL, now, at).await;
            put_direct(&upload, 1, &bytes(SMALL, 9)).await;
            let listed = listings();
            let answer = case.complete(&me, CHANNEL, &upload.id, at).await;
            assert_not_found(answer, "mismatch").await;
            assert_eq!(listings(), listed + 1);

            let ended = case.upload(&upload.id).await;
            assert_eq!(ended.state, UploadSessionState::Aborted);
            assert_eq!(ended.file_id, None);
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Deleted);
            assert_eq!(
                row.deleted_reason,
                Some(ProtectedBlobDeletedReason::Aborted)
            );
            assert!(!multipart_open(&upload).await);
            assert!(!object_at(&upload).await);
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, SMALL);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 2);
            assert_eq!(case.storage(CHANNEL).await, (0, 0));

            // A retry is the aborted session's 404, charged no more
            let answer = case.complete(&me, CHANNEL, &upload.id, at).await;
            assert_not_found(answer, "retry").await;
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, SMALL);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 2);

            // The forced verdict ends an upload the same way
            let forced = case.open_with_part(SMALL + 1, now, at).await;
            {
                let _fault = store_fault(StoreFault::Mismatch);
                let answer = case.complete(&me, CHANNEL, &forced.id, at).await;
                assert_not_found(answer, "forced mismatch").await;
            }
            assert_eq!(
                case.upload(&forced.id).await.state,
                UploadSessionState::Aborted
            );
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 2 * SMALL + 1);
        })
        .await;
    }

    /// The listing could not be read while the session is `Pending`: a
    /// 500 that ends nothing, charges nothing and moves nothing. The
    /// control: with the store answering, the same complete goes through.
    #[tokio::test]
    async fn listing_error_while_pending_500_uncharged() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let when = later(at, 600);
            let day = release_day(&when);
            let me = member();
            let upload = case.open_with_part(SMALL, now, at).await;
            let until = until_of(&case.row(&upload).await);

            {
                let _fault = store_fault(StoreFault::Unavailable);
                let listed = listings();
                let answer = case.complete(&me, CHANNEL, &upload.id, when).await;
                assert_internal(answer, "listing error").await;
                assert_eq!(listings(), listed + 1);
            }
            let held = case.upload(&upload.id).await;
            assert_eq!(held.state, UploadSessionState::Pending);
            assert_eq!(held.parts.len(), 1);
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Reserved);
            assert_eq!(until_of(&row), until);
            assert!(multipart_open(&upload).await);
            assert!(!object_at(&upload).await);
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 0);
            assert_eq!(case.storage(CHANNEL).await, (0, SMALL));

            let id = case.complete(&me, CHANNEL, &upload.id, when).await.unwrap();
            assert_eq!(id, blob_of(&upload));
            assert_eq!(case.row(&upload).await.state, ProtectedBlobState::Uploaded);
        })
        .await;
    }

    /// The store knows no such upload while the session still reads
    /// `Pending`: the abort's 404, with nothing ended, charged or written.
    /// The control: with the store answering, the same complete goes
    /// through.
    #[tokio::test]
    async fn listing_gone_while_pending_404_uncharged() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let day = release_day(&at);
            let me = member();
            let upload = case.open_with_part(SMALL, now, at).await;
            let until = until_of(&case.row(&upload).await);

            {
                let _fault = store_fault(StoreFault::Gone);
                let answer = case
                    .complete(&me, CHANNEL, &upload.id, later(at, 600))
                    .await;
                assert_not_found(answer, "gone").await;
            }
            let held = case.upload(&upload.id).await;
            assert_eq!(held.state, UploadSessionState::Pending);
            assert_eq!(held.parts.len(), 1);
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Reserved);
            assert_eq!(until_of(&row), until);
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 0);

            let id = case.complete(&me, CHANNEL, &upload.id, at).await.unwrap();
            assert_eq!(id, blob_of(&upload));
        })
        .await;
    }

    /// A complete of `upload` that, right before its listing compare, lets
    /// another complete of the same session run to its end and then finds
    /// `fault` forced on the store (none: the real store). Returns the
    /// answer of the complete that ran inside, and its own.
    async fn complete_behind_a_winner(
        case: &Case,
        upload: &UploadSession,
        fault: Option<StoreFault>,
        at: Timestamp,
    ) -> (Option<String>, Result<String>) {
        let winner = Arc::new(Mutex::new(None));
        let forced = Arc::new(Mutex::new(None::<StoreFaultGuard>));
        let (hook_db, hook_id, hook_winner, hook_forced) = (
            case.db.clone(),
            upload.id.clone(),
            winner.clone(),
            forced.clone(),
        );
        run_before_listing_compare(async move {
            let me = member();
            let settings = test_settings();
            let answer = complete(
                &hook_db,
                &me.user,
                &me.session,
                CHANNEL,
                &hook_id,
                at,
                &settings,
            )
            .await;
            *hook_winner.lock().unwrap() = answer.ok();
            if let Some(fault) = fault {
                *hook_forced.lock().unwrap() = Some(store_fault(fault));
            }
        });

        let answer = case.complete(&member(), CHANNEL, &upload.id, at).await;
        drop(forced.lock().unwrap().take());
        let won = winner.lock().unwrap().take();
        (won, answer)
    }

    /// A complete that read the session `Pending` and lost to another one
    /// joins it and answers the same id, whatever its own listing says:
    /// the store no longer knowing the upload (the real answer after an
    /// assembly), or a store error. Nothing is ended, charged or counted
    /// twice.
    #[tokio::test]
    async fn losing_complete_joins_never_errors() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let day = release_day(&at);

            let mut used = 0;
            for fault in [None, Some(StoreFault::Gone), Some(StoreFault::Unavailable)] {
                let upload = case.open_with_part(SMALL, now, at).await;
                let id = blob_of(&upload);
                let listed = listings();
                let (won, answer) = complete_behind_a_winner(&case, &upload, fault, at).await;
                assert_eq!(won, Some(id.clone()), "{fault:?}: setup: the winner");
                // Both read the session `Pending` and both compared
                assert_eq!(listings(), listed + 2, "{fault:?}");
                match answer {
                    Ok(joined) => assert_eq!(joined, id, "{fault:?}"),
                    Err(error) => panic!("{fault:?}: the loser was refused: {error:?}"),
                }

                used += SMALL;
                assert_eq!(case.row(&upload).await.state, ProtectedBlobState::Uploaded);
                assert_eq!(
                    case.upload(&upload.id).await.state,
                    UploadSessionState::Completed
                );
                assert!(object_at(&upload).await);
                assert_eq!(case.storage(CHANNEL).await, (used, 0), "{fault:?}");
            }
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 0);
        })
        .await;
    }

    /// A mismatch seen by a complete that had read the session `Pending`,
    /// after another complete assembled the object, ends nothing: the
    /// session is no longer `Pending`, so that request joins and answers
    /// the id. The control: the same forced mismatch on a session that is
    /// `Pending` does end it.
    #[tokio::test]
    async fn mismatch_from_joined_request_cannot_end_a_session_whose_object_exists() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let day = release_day(&at);
            let me = member();

            let upload = case.open_with_part(SMALL, now, at).await;
            let id = blob_of(&upload);
            let fault = Some(StoreFault::Mismatch);
            let (won, answer) = complete_behind_a_winner(&case, &upload, fault, at).await;
            assert_eq!(won, Some(id.clone()), "setup: the winner completed");
            match answer {
                Ok(joined) => assert_eq!(joined, id),
                Err(error) => panic!("the joined request was refused: {error:?}"),
            }
            assert_eq!(
                case.upload(&upload.id).await.state,
                UploadSessionState::Completed
            );
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Uploaded);
            assert!(object_at(&upload).await);
            assert_eq!(case.storage(CHANNEL).await, (SMALL, 0));
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 0);

            let pending = case.open_with_part(SMALL, now, at).await;
            {
                let _fault = store_fault(StoreFault::Mismatch);
                let answer = case.complete(&me, CHANNEL, &pending.id, at).await;
                assert_not_found(answer, "pending under the same fault").await;
            }
            assert_eq!(
                case.upload(&pending.id).await.state,
                UploadSessionState::Aborted
            );
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 1);
        })
        .await;
    }

    /// A re-entry on a `Completing` session, and a retry on a `Completed`
    /// one, make no listing: a forced mismatch is never read. The control:
    /// a complete of a `Pending` session does list.
    #[tokio::test]
    async fn completing_reentry_makes_no_listing() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let me = member();

            let fresh = case.open_with_part(SMALL, now, at).await;
            let listed = listings();
            case.complete(&me, CHANNEL, &fresh.id, at).await.unwrap();
            assert_eq!(listings(), listed + 1, "a Pending complete lists");

            // A crash after the compare-and-set
            let crashed = case.open_with_part(SMALL, now, at).await;
            let blob_id = blob_of(&crashed);
            assert!(case
                .db
                .begin_upload_session_complete(&crashed.id, &blob_id)
                .await
                .unwrap()
                .is_some());

            let _fault = store_fault(StoreFault::Mismatch);
            let listed = listings();
            let id = case.complete(&me, CHANNEL, &crashed.id, at).await.unwrap();
            assert_eq!(id, blob_id);
            assert_eq!(listings(), listed, "a Completing re-entry listed");
            let again = case.complete(&me, CHANNEL, &crashed.id, at).await.unwrap();
            assert_eq!(again, blob_id);
            assert_eq!(listings(), listed, "a Completed retry listed");
            assert_eq!(case.row(&crashed).await.state, ProtectedBlobState::Uploaded);
        })
        .await;
    }

    /// A fresh one-part upload of `MEMBER`, completed while the store
    /// reports `size` for the assembled object
    async fn complete_under_size(
        case: &Case,
        size: Option<u64>,
        now: Timestamp,
        at: Timestamp,
    ) -> (UploadSession, Result<String>) {
        let upload = case.open_with_part(SMALL, now, at).await;
        let _fault = store_fault(StoreFault::Size(size));
        let answer = case.complete(&member(), CHANNEL, &upload.id, at).await;
        (upload, answer)
    }

    /// An assembled object that is not the declared length is never
    /// committed: a 500, and the row does not become a file. The control:
    /// the same store, read for real, completes the next upload.
    #[tokio::test]
    async fn complete_refuses_wrong_object_size() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let me = member();

            for wrong in [SMALL as u64 + 1, SMALL as u64 - 1, 0] {
                let (upload, answer) = complete_under_size(&case, Some(wrong), now, at).await;
                assert_internal(answer, "wrong size").await;
                let row = case.row(&upload).await;
                assert_eq!(row.state, ProtectedBlobState::Deleted, "{wrong}");
                assert_eq!(case.upload(&upload.id).await.file_id, None, "{wrong}");
                assert_eq!(case.storage(CHANNEL).await, (0, 0), "{wrong}");
            }

            let control = case.open_with_part(SMALL, now, at).await;
            let id = case.complete(&me, CHANNEL, &control.id, at).await.unwrap();
            assert_eq!(id, blob_of(&control));
            assert_eq!(case.row(&control).await.state, ProtectedBlobState::Uploaded);
            assert_eq!(case.storage(CHANNEL).await, (SMALL, 0));
        })
        .await;
    }

    /// The object of a refused size is left where it is, with its row
    /// `Deleted`: arm (c) deletes the two together
    #[tokio::test]
    async fn protected_size_mismatch_never_deletes_object() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);

            let wrong = Some(SMALL as u64 + 1);
            let (upload, answer) = complete_under_size(&case, wrong, now, at).await;
            assert_internal(answer, "wrong size").await;
            assert!(object_at(&upload).await);
            assert!(!multipart_open(&upload).await);
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Deleted);
            assert_eq!(row.path, upload.path);
        })
        .await;
    }

    /// The reservation of a refused size is released by the charged
    /// release, on the day of the complete: `Deleted { Aborted }`, its
    /// bytes out of `reserved` and onto the uploader's release counter in
    /// full, though the day's free self-abort is unspent. It is not a
    /// self-abort.
    #[tokio::test]
    async fn protected_size_mismatch_uses_charged_release() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let day = release_day(&at);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 0);

            let wrong = Some(SMALL as u64 + 1);
            let (upload, answer) = complete_under_size(&case, wrong, now, at).await;
            assert_internal(answer, "wrong size").await;
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Deleted);
            assert_eq!(
                row.deleted_reason,
                Some(ProtectedBlobDeletedReason::Aborted)
            );
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, SMALL);
            assert_eq!(case.self_aborts(CHANNEL, MEMBER, day).await, 0);
        })
        .await;
    }

    /// A refused size leaves the session `Completing`, for the reaper: it
    /// is not ended and not put back to `Pending`. A retry finds the row
    /// released and answers 404, and the session is still `Completing`.
    #[tokio::test]
    async fn size_mismatch_leaves_session_completing() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let day = release_day(&at);
            let me = member();

            let wrong = Some(SMALL as u64 + 1);
            let (upload, answer) = complete_under_size(&case, wrong, now, at).await;
            assert_internal(answer, "wrong size").await;
            let after = case.upload(&upload.id).await;
            assert_eq!(after.state, UploadSessionState::Completing);
            assert_eq!(after.file_id, None);

            let answer = case.complete(&me, CHANNEL, &upload.id, at).await;
            assert_not_found(answer, "retry").await;
            assert_eq!(
                case.upload(&upload.id).await.state,
                UploadSessionState::Completing
            );
            // Released once
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, SMALL);

            // An abort does not cancel it either
            let answer = case.abort(&me, CHANNEL, &upload.id).await;
            assert_conflict(answer, "abort of a completing session");
        })
        .await;
    }

    /// A retry after a crash between the assembly and the commit checks
    /// the size as well. The control: the same crash with the store read
    /// for real completes.
    #[tokio::test]
    async fn complete_retry_after_crash_still_checks_size() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let me = member();

            let mut crashed = Vec::new();
            for _ in 0..2 {
                let upload = case.open_with_part(SMALL, now, at).await;
                let completing = case
                    .db
                    .begin_upload_session_complete(&upload.id, &blob_of(&upload))
                    .await
                    .unwrap()
                    .unwrap();
                revolt_files::complete_multipart_in_s3(
                    &completing.bucket_id,
                    &completing.path,
                    &completing.s3_upload_id,
                    &completing.completed_part_list(),
                )
                .await
                .unwrap();
                assert!(object_at(&upload).await);
                crashed.push(upload);
            }
            let (refused, control) = (&crashed[0], &crashed[1]);

            {
                let _fault = store_fault(StoreFault::Size(Some(SMALL as u64 + 1)));
                let answer = case.complete(&me, CHANNEL, &refused.id, at).await;
                assert_internal(answer, "wrong size on a retry").await;
            }
            assert_eq!(case.row(refused).await.state, ProtectedBlobState::Deleted);
            assert_eq!(
                case.upload(&refused.id).await.state,
                UploadSessionState::Completing
            );

            let id = case.complete(&me, CHANNEL, &control.id, at).await.unwrap();
            assert_eq!(id, blob_of(control));
            assert_eq!(case.row(control).await.state, ProtectedBlobState::Uploaded);
            assert_eq!(case.storage(CHANNEL).await, (SMALL, 0));
        })
        .await;
    }

    /// The loser of a racing complete, joining a session the winner has
    /// only just flipped, checks the size too and never marks the row
    /// uploaded over an object of another length
    #[tokio::test]
    async fn joined_request_on_size_mismatch_never_marks_uploaded() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let me = member();
            let upload = case.open_with_part(SMALL, now, at).await;

            // The winner's compare-and-set lands right before this one's
            let flipped = Arc::new(Mutex::new(None));
            let (hook_db, hook_id, hook_blob, hook_flipped) = (
                case.db.clone(),
                upload.id.clone(),
                blob_of(&upload),
                flipped.clone(),
            );
            run_before_complete_begins(async move {
                let begun = hook_db
                    .begin_upload_session_complete(&hook_id, &hook_blob)
                    .await
                    .unwrap();
                *hook_flipped.lock().unwrap() = Some(begun.is_some());
            });
            {
                let _fault = store_fault(StoreFault::Size(Some(SMALL as u64 - 1)));
                let answer = case.complete(&me, CHANNEL, &upload.id, at).await;
                assert_eq!(*flipped.lock().unwrap(), Some(true), "setup: the winner");
                assert_internal(answer, "joined, wrong size").await;
            }
            let row = case.row(&upload).await;
            assert_ne!(row.state, ProtectedBlobState::Uploaded);
            assert_eq!(row.state, ProtectedBlobState::Deleted);
            let after = case.upload(&upload.id).await;
            assert_eq!(after.state, UploadSessionState::Completing);
            assert_eq!(after.file_id, None);
            assert_eq!(case.storage(CHANNEL).await, (0, 0));
        })
        .await;
    }

    /// No object at the path after the assembly: a 500 that changes
    /// nothing. The row is neither committed nor released, and the control:
    /// a retry, with the store read for real, completes.
    #[tokio::test]
    async fn complete_missing_object_after_assembly_500_no_row() {
        with_db(|db| async move {
            let case = Case::new(db);
            let now = now_ms();
            let at = later(now, 60);
            let day = release_day(&at);
            let me = member();

            let (upload, answer) = complete_under_size(&case, None, now, at).await;
            assert_internal(answer, "no object").await;
            let row = case.row(&upload).await;
            assert_eq!(row.state, ProtectedBlobState::Reserved);
            let after = case.upload(&upload.id).await;
            assert_eq!(after.state, UploadSessionState::Completing);
            assert_eq!(after.file_id, None);
            assert_eq!(case.storage(CHANNEL).await, (0, SMALL));
            assert_eq!(case.released(CHANNEL, MEMBER, day).await, 0);

            let id = case.complete(&me, CHANNEL, &upload.id, at).await.unwrap();
            assert_eq!(id, blob_of(&upload));
            assert_eq!(case.row(&upload).await.state, ProtectedBlobState::Uploaded);
            assert_eq!(case.storage(CHANNEL).await, (SMALL, 0));
        })
        .await;
    }

    /// Gate 5, the flag-off matrix (contract 2.12, 10.4): what every
    /// chunked route of a protected channel answers under each state of the
    /// block and of the upload switch. Every refusal has its control further
    /// down: the same call on the same session, answered.
    #[tokio::test]
    async fn flag_off_matrix_unchanged() {
        with_db(|db| async move {
            let mut case = Case::new(db);
            let now = now_ms();
            let _clock = fixed_clock(&now);
            let at = later(now, 60);
            let me = member();
            let part = |fill: u8| bytes(SMALL, fill);

            // The states of the block
            let off = E2eeAttachmentFeatures::default();
            let mut invalid = enabled_block();
            invalid.link_ttl_secs = 1;
            let proxied = enabled_block();
            let mut download = enabled_block();
            download.download_transfer = TransferMode::Direct;
            download.direct_audience = DirectAudience::Everyone;
            download.chunked_bucket = TEST_BUCKET.to_string();
            download.download_signing_key_id = TEST_KEY_ID.to_string();
            download.download_signing_secret = TEST_SECRET.to_string();
            let mut direct = enabled_block();
            direct.upload_transfer = TransferMode::Direct;
            direct.direct_audience = DirectAudience::Everyone;
            direct.chunked_bucket = TEST_BUCKET.to_string();
            direct.upload_signing_key_id = TEST_KEY_ID.to_string();
            direct.upload_signing_secret = TEST_SECRET.to_string();
            let mut unsigned = direct.clone();
            unsigned.upload_signing_secret.clear();
            // Only autumn's reading turns that one off
            assert!(unsigned.is_enabled(), "setup: valid for crond");
            for (what, block, on) in [
                ("off", &off, false),
                ("invalid", &invalid, false),
                ("direct, unsigned", &unsigned, false),
                ("proxied", &proxied, true),
                ("direct download", &download, true),
                ("direct", &direct, true),
            ] {
                assert_eq!(assembled(block.clone()).chunked, on, "setup: {what}");
            }

            // `sent`: part 1 declared and in the store, not committed.
            // `plain`: nothing sent. `spare`: one to abort under each state.
            case.settings = assembled(direct.clone());
            let sent = case.open(CHANNEL, SMALL, now).await;
            let answer = case.link(&me, CHANNEL, &sent.id, 1, &part(1), at).await;
            url_of(&answer.unwrap());
            put_direct(&sent, 1, &part(1)).await;
            let plain = case.open(CHANNEL, SMALL, now).await;
            let mut spare = Vec::new();
            for _ in 0..3 {
                spare.push(case.open(CHANNEL, SMALL, now).await);
            }
            let until = until_of(&case.row(&sent).await);

            // No block, an invalid one, or a switch at `direct` without its
            // signing secret: every route but abort is the one 404
            for (what, block) in [
                ("off", off.clone()),
                ("invalid", invalid.clone()),
                ("direct, unsigned", unsigned.clone()),
            ] {
                case.settings = assembled(block);
                let answer = case.create(&me, CHANNEL, SMALL, now).await;
                assert_not_found(answer, what).await;
                let answer = case.status(&me, CHANNEL, &sent.id).await;
                assert_not_found(answer, what).await;
                let answer = case.part(&me, CHANNEL, &plain.id, 1, &part(2), at).await;
                assert_not_found(answer, what).await;
                let answer = case.complete(&me, CHANNEL, &sent.id, at).await;
                assert_not_found(answer, what).await;
                let answer = case.link(&me, CHANNEL, &plain.id, 1, &part(2), at).await;
                assert_not_found(answer, what).await;
                let answer = case.commit(&me, CHANNEL, &sent.id, 1, at).await;
                assert_not_found(answer, what).await;
            }
            let untouched = case.upload(&sent.id).await;
            assert_eq!(untouched.state, UploadSessionState::Pending);
            assert!(untouched.parts.is_empty());
            assert_eq!(untouched.open_intents(), vec![1]);
            let untouched = case.upload(&plain.id).await;
            assert_eq!(untouched.state, UploadSessionState::Pending);
            assert!(untouched.parts.is_empty() && untouched.intents.is_empty());
            assert_eq!(until_of(&case.row(&sent).await), until);
            assert_eq!(case.storage(CHANNEL).await, (0, 5 * SMALL));

            // Block on, both switches `proxied`: no part link, commit open,
            // the proxied routes as before
            case.settings = assembled(proxied);
            let answer = case.link(&me, CHANNEL, &plain.id, 1, &part(2), at).await;
            assert_eq!(
                feature_disabled(error_of(answer, "both proxied")),
                "e2ee_direct"
            );
            case.commit(&me, CHANNEL, &sent.id, 1, at).await.unwrap();
            case.part(&me, CHANNEL, &plain.id, 1, &part(2), at)
                .await
                .unwrap();
            let status = case.status(&me, CHANNEL, &sent.id).await.unwrap();
            assert_eq!(status.state, "Pending");
            assert_eq!(status.parts, vec![1]);
            assert!(status.intents.is_empty());
            let id = case.complete(&me, CHANNEL, &sent.id, at).await.unwrap();
            assert_eq!(id, blob_of(&sent));
            // Create is on again (`sent` no longer counts as active)
            let fresh = case.open(CHANNEL, SMALL, now).await;
            let answer = case.complete(&me, CHANNEL, &fresh.id, at).await;
            assert!(matches!(
                error_of(answer, "no part stored yet"),
                ErrorType::UploadIncomplete
            ));

            // Direct download alone: still no part link
            case.settings = assembled(download);
            let answer = case.link(&me, CHANNEL, &fresh.id, 1, &part(3), at).await;
            assert_eq!(
                feature_disabled(error_of(answer, "direct download")),
                "e2ee_direct"
            );
            let status = case.status(&me, CHANNEL, &fresh.id).await.unwrap();
            assert!(status.parts.is_empty() && status.intents.is_empty());

            // Direct upload: part links are live, the proxied PUT stays
            case.settings = assembled(direct);
            let answer = case.link(&me, CHANNEL, &fresh.id, 1, &part(3), at).await;
            url_of(&answer.unwrap());
            let status = case.status(&me, CHANNEL, &fresh.id).await.unwrap();
            assert_eq!(status.intents, vec![1]);
            case.part(&me, CHANNEL, &fresh.id, 1, &part(3), at)
                .await
                .unwrap();
            let status = case.status(&me, CHANNEL, &fresh.id).await.unwrap();
            assert_eq!(status.parts, vec![1]);
            assert!(status.intents.is_empty());
            case.commit(&me, CHANNEL, &fresh.id, 1, at).await.unwrap();
            let id = case.complete(&me, CHANNEL, &plain.id, at).await.unwrap();
            assert_eq!(id, blob_of(&plain));

            // m7: abort answers under every state
            spare.push(fresh);
            let states = [off, invalid, unsigned, enabled_block()];
            for (block, upload) in states.into_iter().zip(&spare) {
                case.settings = assembled(block);
                case.abort(&me, CHANNEL, &upload.id).await.unwrap();
                assert_eq!(
                    case.upload(&upload.id).await.state,
                    UploadSessionState::Aborted
                );
                assert!(!multipart_open(upload).await);
            }
            assert_eq!(case.storage(CHANNEL).await, (2 * SMALL, 0));
        })
        .await;
    }

    // -----------------------------------------------------------------
    // One pool for a whole Protected server
    // -----------------------------------------------------------------

    /// Chunked uploads into two channels of a Protected server, from create
    /// to complete, fill one pool of storage and count against one share,
    /// and an abort gives its bytes back to it. The refusal for a full pool
    /// holds the uploader's own numbers only.
    ///
    /// Control: `pool: None` on the row `create` reserves: the pool stays
    /// empty, and each channel has room of its own.
    #[tokio::test]
    async fn chunked_uploads_into_two_channels_fill_one_server_pool() {
        with_db(|db| async move {
            protect_seeded_server(&db).await;
            let mut case = Case::new(db);
            // 300 bytes over 10 slots, 240 of them one uploader's
            case.settings.files.storage_per_slot_bytes = 30;
            case.settings.files.storage_max_share_pct = 80;
            let now = now_ms();
            let me = member();

            let first = case.open(CHANNEL, SMALL, now).await;
            assert_eq!(pool_storage(&case.db).await, (0, SMALL));
            case.part(&me, CHANNEL, &first.id, 1, &bytes(SMALL, 1), now)
                .await
                .unwrap();
            case.complete(&me, CHANNEL, &first.id, now).await.unwrap();
            assert_eq!(pool_storage(&case.db).await, (SMALL, 0));

            let second_upload = case.open(OTHER_CHANNEL, SMALL, now).await;
            assert_eq!(pool_storage(&case.db).await, (SMALL, SMALL));

            // The member's share counts both channels
            for channel_id in [CHANNEL, OTHER_CHANNEL] {
                let refused = case.create(&me, channel_id, SMALL, now).await;
                match error_of(refused, channel_id) {
                    ErrorType::ProtectedStorageShareFull { used, max_share } => {
                        assert_eq!((used, max_share), (2 * SMALL, 240))
                    }
                    other => panic!("{channel_id}: {other:?}"),
                }
            }

            // Another uploader takes the rest, and is told of their own
            // bytes once it is full
            let theirs = case.create(&second(), CHANNEL, SMALL, now).await.unwrap();
            assert_eq!(pool_storage(&case.db).await, (SMALL, 2 * SMALL));
            let refused = case.create(&second(), OTHER_CHANNEL, SMALL, now).await;
            match error_of(refused, "full") {
                ErrorType::ProtectedStorageFull { used, allowance } => {
                    assert_eq!((used, allowance), (SMALL, 240))
                }
                other => panic!("{other:?}"),
            }

            for upload in [&first, &second_upload] {
                let row = case.row(upload).await;
                assert_eq!(row.pool, Some(BlobPool::Server));
                assert_eq!(case.storage(&row.channel_id).await, (0, 0));
            }
            case.abort(&second(), CHANNEL, &theirs.session_id)
                .await
                .unwrap();
            case.abort(&me, OTHER_CHANNEL, &second_upload.id)
                .await
                .unwrap();
            assert_eq!(pool_storage(&case.db).await, (SMALL, 0));
        })
        .await;
    }

    /// The daily release cap of a Protected server counts an uploader's
    /// releases in all its channels together, and refuses in every one of
    /// them; other uploaders are not affected.
    ///
    /// Control: step 7a reading `PoolKey::Channel`: the counter of either
    /// channel alone is empty and both creates open.
    #[tokio::test]
    async fn releases_in_two_channels_count_together() {
        with_db(|db| async move {
            protect_seeded_server(&db).await;
            let case = Case::new(db);
            let now = now_ms();
            let day = release_day(&now);
            let idle = later(now, IDLE_SECS + 1);
            let me = member();

            // Each under the cap, together over it
            for (channel_id, size) in [(CHANNEL, DEFAULT_CAP - 1), (OTHER_CHANNEL, SMALL)] {
                let upload = case.open(channel_id, size, now).await;
                assert!(case
                    .db
                    .mark_idle_protected_reservation(&blob_of(&upload), idle, day)
                    .await
                    .unwrap());
                case.abort(&me, channel_id, &upload.id).await.unwrap();
            }
            let released = DEFAULT_CAP - 1 + SMALL;
            assert_eq!(
                case.db
                    .fetch_protected_pool_released_bytes(&server_pool(), MEMBER, day)
                    .await
                    .unwrap(),
                released
            );

            for channel_id in [CHANNEL, OTHER_CHANNEL] {
                assert_eq!(case.released(channel_id, MEMBER, day).await, 0);
                let refused = case.create(&me, channel_id, SMALL, now).await;
                match error_of(refused, channel_id) {
                    ErrorType::ProtectedStorageShareFull { used, max_share } => {
                        assert_eq!((used, max_share), (released, DEFAULT_CAP))
                    }
                    other => panic!("{channel_id}: {other:?}"),
                }
            }
            assert_eq!(pool_storage(&case.db).await, (0, 0));

            let theirs = case.create(&second(), CHANNEL, SMALL, now).await.unwrap();
            case.abort(&second(), CHANNEL, &theirs.session_id)
                .await
                .unwrap();
        })
        .await;
    }
}
