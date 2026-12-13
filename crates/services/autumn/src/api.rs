use std::{
    fs::File,
    io::{Cursor, Read, Seek, SeekFrom, Write},
    time::Duration,
};

use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{header, Method},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use axum_typed_multipart::{FieldData, TryFromMultipart, TypedMultipart};
use lazy_static::lazy_static;
use revolt_config::{config, report_internal_error};
use revolt_database::{
    iso8601_timestamp::Timestamp, upload_hash_block_key, Database, FileHash, Metadata, User,
};
use revolt_files::{
    create_thumbnail, decode_image, delete_from_s3, fetch_from_s3, is_animated, upload_to_s3,
    FileKeyring, AUTHENTICATION_TAG_SIZE_BYTES, LEGACY_KEY_ID,
};
use revolt_result::{create_error, Error, Result, ToRevoltError};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use tempfile::NamedTempFile;
use tokio::time::Instant;
use tower_http::cors::{AllowHeaders, Any, CorsLayer};
use url_escape::encode_component;
use utoipa::ToSchema;

use crate::{
    exif::strip_metadata, metadata::generate_metadata, mime_type::determine_mime_type, AppState,
};

mod evidence;

/// Whether any `(kind, hash)` pair is on the Take It Down re-upload block
/// list (`kind` as in `upload_hash_block_key`). A failed lookup is an error,
/// so a database fault refuses the upload instead of letting it through.
pub(crate) async fn upload_blocked(db: &Database, hashes: &[(&str, &str)]) -> Result<bool> {
    for (kind, hash) in hashes {
        if db
            .is_hash_blocked(&upload_hash_block_key(kind, hash))
            .await?
        {
            return Ok(true);
        }
    }

    Ok(false)
}

/// Refuse an upload whose hash is blocked, with the error a blocked mime
/// type gets. Logs no hash and no user id.
pub(crate) async fn refuse_blocked_upload(db: &Database, hashes: &[(&str, &str)]) -> Result<()> {
    if upload_blocked(db, hashes).await? {
        tracing::info!("upload refused by the re-upload block");
        return Err(create_error!(FileTypeNotAllowed));
    }

    Ok(())
}

/// Compute the sha256 of a file by streaming it, without loading it into memory
fn hash_file(f: &mut File) -> std::io::Result<sha2::digest::Output<sha2::Sha256>> {
    f.seek(SeekFrom::Start(0))?;

    let mut hasher = sha2::Sha256::new();
    let mut chunk = vec![0u8; 64 * 1024];

    loop {
        let read = f.read(&mut chunk)?;
        if read == 0 {
            break;
        }

        hasher.update(&chunk[..read]);
    }

    Ok(hasher.finalize())
}

/// Build the API router
pub async fn router() -> Router<AppState> {
    let config = config().await;

    let cors = CorsLayer::new()
        // PUT/GET/DELETE are load-bearing for chunked uploads: without them
        // the browser preflight kills every part PUT, status GET and abort
        .allow_methods([Method::POST, Method::PUT, Method::GET, Method::DELETE])
        .allow_headers(AllowHeaders::mirror_request())
        .expose_headers(vec![
            "X-RateLimit-Limit".try_into().unwrap(),
            "X-RateLimit-Bucket".try_into().unwrap(),
            "X-RateLimit-Remaining".try_into().unwrap(),
            "X-RateLimit-Reset-After".try_into().unwrap(),
        ])
        .allow_origin(Any);

    Router::new()
        .route("/", get(root))
        // E2EE blob routes: static segments take precedence over the
        // parameterised tag routes below
        .route(
            "/e2ee",
            post(crate::e2ee::upload_blob)
                .options(options)
                .layer(DefaultBodyLimit::max(crate::e2ee::E2EE_BLOB_BODY_LIMIT)),
        )
        .route(
            "/e2ee/:blob_id",
            get(crate::e2ee::fetch_blob)
                .delete(crate::e2ee::delete_blob)
                .options(options),
        )
        // A recipient device's ack of a chunked blob. Blob ids are ULIDs,
        // never `upload`, so this cannot shadow the session routes below.
        .route(
            "/e2ee/:blob_id/ack",
            post(crate::e2ee::ack_blob).options(options),
        )
        // Chunked E2EE DM uploads. The literal `upload` segment wins over
        // `/e2ee/:blob_id`, and `create` and `limits` over `:session_id`
        // (session ids are ULIDs, never either word).
        .route(
            "/e2ee/upload/create",
            post(crate::e2ee_upload::create_e2ee_upload)
                .options(options)
                .layer(DefaultBodyLimit::max(
                    crate::upload::SESSION_CREATE_BODY_LIMIT,
                )),
        )
        .route(
            "/e2ee/upload/limits",
            get(crate::e2ee_upload::e2ee_upload_limits).options(options),
        )
        .route(
            "/e2ee/upload/:session_id",
            get(crate::e2ee_upload::get_e2ee_upload)
                .delete(crate::e2ee_upload::abort_e2ee_upload)
                .options(options),
        )
        .route(
            "/e2ee/upload/:session_id/part/:part_number",
            axum::routing::put(crate::e2ee_upload::upload_e2ee_part)
                .options(options)
                .layer(DefaultBodyLimit::max(crate::upload::PART_BODY_LIMIT)),
        )
        .route(
            "/e2ee/upload/:session_id/complete",
            post(crate::e2ee_upload::complete_e2ee_upload).options(options),
        )
        // Protected channel blobs: the literal `protected` and `blobs`
        // segments win over the tag routes below. The upload carries its own
        // body limit, one blob plus multipart slack.
        .route(
            "/protected/:channel_id/blobs",
            post(crate::protected_blobs::upload_protected_blob)
                .options(options)
                .layer(DefaultBodyLimit::max(
                    crate::protected_blobs::PROTECTED_BLOB_BODY_LIMIT,
                )),
        )
        .route(
            "/protected/:channel_id/blobs/:blob_id",
            get(crate::protected_blobs::fetch_protected_blob),
        )
        // Chunked protected channel uploads (lane E's handlers)
        .route(
            "/protected/:channel_id/uploads",
            post(crate::protected_upload::create_protected_upload)
                .options(options)
                .layer(DefaultBodyLimit::max(
                    crate::upload::SESSION_CREATE_BODY_LIMIT,
                )),
        )
        .route(
            "/protected/:channel_id/uploads/:session_id",
            get(crate::protected_upload::get_protected_upload)
                .delete(crate::protected_upload::abort_protected_upload)
                .options(options),
        )
        .route(
            "/protected/:channel_id/uploads/:session_id/part/:part_number",
            axum::routing::put(crate::protected_upload::upload_protected_part)
                .options(options)
                .layer(DefaultBodyLimit::max(crate::upload::PART_BODY_LIMIT)),
        )
        .route(
            "/protected/:channel_id/uploads/:session_id/complete",
            post(crate::protected_upload::complete_protected_upload).options(options),
        )
        // Take It Down evidence, reviewers only; static segments win over
        // the tag routes below
        .route("/takedown/evidence/:file_id", get(evidence::fetch_evidence))
        // Chunked/resumable uploads. The literal `upload` segment wins over
        // the `/:tag/:file_id` parameter route (axum static-over-param
        // precedence), and file ids are 42-char nanoids so `upload` can
        // never be a real file id.
        .route(
            "/:tag/upload/create",
            post(crate::upload::create_upload).options(options),
        )
        .route(
            "/:tag/upload/:session_id",
            get(crate::upload::get_upload_session)
                .delete(crate::upload::abort_upload)
                .options(options),
        )
        .route(
            "/:tag/upload/:session_id/part/:part_number",
            axum::routing::put(crate::upload::upload_part)
                .options(options)
                // One chunk + slack, NOT the multi-GB global limit — a
                // misbehaving client cannot stream an unbounded body here
                .layer(DefaultBodyLimit::max(crate::upload::PART_BODY_LIMIT)),
        )
        .route(
            "/:tag/upload/:session_id/complete",
            post(crate::upload::complete_upload).options(options),
        )
        .route(
            "/:tag",
            post(upload_file)
                .options(options)
                .layer(DefaultBodyLimit::max(
                    config.features.limits.global.body_limit_size,
                )),
        )
        .route("/:tag/:file_id", get(fetch_preview))
        .route("/:tag/:file_id/:file_name", get(fetch_file))
        .layer(cors)
}

lazy_static! {
    /// Short-lived file cache to allow us to populate different CDN regions without increasing bandwidth to S3 provider
    /// Uploads will also be stored here to prevent immediately queued downloads from doing the entire round-trip
    static ref S3_CACHE: moka::future::Cache<String, Result<Vec<u8>>> = moka::future::Cache::builder()
        .weigher(|_key, value: &Result<Vec<u8>>| -> u32 {
            std::mem::size_of::<Result<Vec<u8>>>() as u32 + if let Ok(vec) = value {
                vec.len().try_into().unwrap_or(u32::MAX)
            } else {
                std::mem::size_of::<Error>() as u32
            }
        })
        // TODO config
        // .max_capacity(1024 * 1024 * 1024) // Cache up to 1GiB in memory
        // .max_capacity(512 * 1024 * 1024) // Cache up to 512MiB in memory
        .max_capacity(2 * 1024 * 1024 * 1024) // Cache up to 2GiB in memory
        .time_to_live(Duration::from_secs(5 * 60)) // For up to 5 minutes
        .build();
}

/// Objects above this size are served without inserting into [`S3_CACHE`] —
/// a burst of large legacy fetches must not evict the whole cache. (v2
/// chunked objects never reach this path at all; they stream.)
const CACHE_INSERT_MAX_SIZE: isize = 16 * 1024 * 1024;

/// Retrieve hash information and file data by given hash (LEGACY formats
/// only — v2 objects are streamed by `download::serve_v2`, never buffered)
async fn retrieve_file_by_hash(hash: &FileHash) -> Result<Vec<u8>> {
    if let Some(data) = S3_CACHE.get(&hash.id).await {
        data
    } else {
        let data = fetch_from_s3(
            &hash.bucket_id,
            &hash.path,
            &hash.iv,
            hash.key_id.as_deref(),
        )
        .await;

        // Only successes are cached: a transient S3 or key error must not be
        // served back for the cache's whole lifetime
        if data.is_ok() && hash.size <= CACHE_INSERT_MAX_SIZE {
            S3_CACHE.insert(hash.id.to_owned(), data.clone()).await;
        }
        data
    }
}

/// Successful root response
#[derive(Serialize, Debug, ToSchema)]
pub struct RootResponse {
    autumn: &'static str,
    version: &'static str,
}

/// Capture crate version from Cargo
static CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Root response from service
#[utoipa::path(
    get,
    path = "/",
    responses(
        (status = 200, description = "Echo response", body = RootResponse)
    )
)]
async fn root() -> Json<RootResponse> {
    Json(RootResponse {
        autumn: "Hello, I am a file server!",
        version: CRATE_VERSION,
    })
}

/// Empty handler for OPTIONS routes
async fn options() {}

/// Available tags to upload to
#[derive(Clone, Deserialize, Debug, ToSchema, strum_macros::IntoStaticStr)]
#[allow(non_camel_case_types)]
pub enum Tag {
    attachments,
    avatars,
    backgrounds,
    icons,
    banners,
    emojis,
    stickers,
    soundboard,
}

/// Request body for upload
#[derive(ToSchema, TryFromMultipart)]
pub struct UploadPayload {
    #[schema(format = Binary)]
    #[allow(dead_code)]
    #[form_data(limit = "unlimited")] // handled by axum
    file: FieldData<NamedTempFile>,
}

/// Successful upload response
#[derive(Serialize, Debug, ToSchema)]
pub struct UploadResponse {
    /// ID to attach uploaded file to object
    pub id: String,
}

/// Upload a file
///
/// Available tags and restrictions:
///
/// | Tag | Size | Resolution | Type |
/// | :-: | --: | :-- | :-: |
/// | attachments | 20 MB | - | Any |
/// | avatars | 4 MB | 40 MP or 10,000px | Image |
/// | backgrounds | 6 MB | 40 MP or 10,000px | Image |
/// | icons | 2.5 MB | 40 MP or 10,000px | Image |
/// | banners | 6 MB | 40 MP or 10,000px | Image |
/// | emojis | 500 KB | 40 MP or 10,000px | Image |
#[utoipa::path(
    post,
    path = "/{tag}",
    responses(
        (status = 200, description = "Upload was successful", body = UploadResponse)
    ),
    params(
        ("tag" = Tag, Path, description = "Tag to upload to (e.g. attachments, icons, ...)")
    ),
    request_body(content_type = "multipart/form-data", content = UploadPayload),
    security(
        ("session_token" = []),
        ("bot_token" = [])
    )
)]
async fn upload_file(
    State(db): State<Database>,
    user: User,
    Path(tag): Path<Tag>,
    TypedMultipart(UploadPayload { mut file }): TypedMultipart<UploadPayload>,
) -> Result<Json<UploadResponse>> {
    // Fetch configuration
    let config = config().await;

    // Keep track of processing time
    let now = Instant::now();

    // Extract the filename, or give it a generic name
    let filename = file.metadata.file_name.unwrap_or("unnamed-file".to_owned());

    // Take note of original file size
    //
    // The multipart extractor has already streamed the body to a temp file on
    // disk, so the length comes from there. Everything up to the dedupe check
    // below works off disk too — an oversized, blocked or already-known upload
    // now bails out without ever allocating the file in memory.
    let original_file_size =
        report_internal_error!(file.contents.as_file().metadata())?.len() as usize;

    // Ensure the file is not empty
    if original_file_size < config.files.limit.min_file_size {
        return Err(create_error!(FileTooSmall));
    }

    // Get user's file upload limits
    let limits = user.limits().await;
    let size_limit = *limits
        .file_upload_size_limit
        .get(tag.clone().into())
        .expect("size limit");

    if original_file_size > size_limit {
        return Err(create_error!(FileTooLarge { max: size_limit }));
    }

    // Generate sha256 hash by streaming the file off disk
    let original_hash = report_internal_error!(hash_file(file.contents.as_file_mut()))?;

    // Take It Down re-upload block, before the dedupe below can reuse a
    // stored object
    let original_hex = format!("{original_hash:02x}");
    refuse_blocked_upload(&db, &[("orig", original_hex.as_str())]).await?;

    // Generate an ID for this file
    let id = if matches!(tag, Tag::emojis) {
        ulid::Ulid::new().to_string()
    } else {
        nanoid::nanoid!(42)
    };

    // Determine the mime type for the file
    let mime_type = determine_mime_type(&mut file.contents, &filename);

    // Check blocklist for mime type
    if config
        .files
        .blocked_mime_types
        .iter()
        .any(|m| m == mime_type)
    {
        return Err(create_error!(FileTypeNotAllowed));
    }

    // Determine metadata for the file
    let metadata = generate_metadata(&file.contents, mime_type);

    // Enforce per-tag content type:
    // - attachments accept anything
    // - soundboard accepts audio only (short voice-call clips)
    // - every other tag is image-only
    match tag {
        Tag::attachments => {}
        Tag::soundboard => {
            if !matches!(metadata, Metadata::Audio) {
                return Err(create_error!(FileTypeNotAllowed));
            }
        }
        _ => {
            if !matches!(metadata, Metadata::Image { .. }) {
                return Err(create_error!(FileTypeNotAllowed));
            }
        }
    }

    // Object a stale-video reprocess replaces, deleted once the new row is in
    let mut superseded_object: Option<(String, String)> = None;

    // Find an existing hash and use that if possible
    let file_hash_exists = if let Ok(file_hash) = db
        .fetch_attachment_hash(&format!("{original_hash:02x}"))
        .await
    {
        // Video hashes recorded before web transcoding existed (or while ffprobe
        // was unavailable) carry a stale `File` classification; reprocess the
        // upload and replace the record instead of inheriting it
        let stale_video = matches!(file_hash.metadata, Metadata::File)
            && file_hash.content_type.starts_with("video/");

        if !file_hash.iv.is_empty() && !stale_video {
            // The reused object is the processed one
            refuse_blocked_upload(&db, &[("proc", file_hash.processed_hash.as_str())]).await?;

            // The stored file may have been transcoded into a different container
            let filename = filename_for_mime(filename, mime_type, &file_hash.content_type);

            let tag: &'static str = tag.into();
            db.insert_attachment(&file_hash.into_file(
                id.clone(),
                tag.to_owned(),
                filename,
                user.id,
            ))
            .await?;

            return Ok(Json(UploadResponse { id }));
        }

        if stale_video {
            // The row is the only reference to its object, and the replacement
            // goes to a fresh path, so note the old one before the row goes
            superseded_object = Some((file_hash.bucket_id.clone(), file_hash.path.clone()));
            db.delete_attachment_hash(&file_hash.id).await?;
            false
        } else {
            true
        }
    } else {
        false
    };

    // Past the dedupe early-exit, so this upload is genuinely new: pull it into
    // memory for metadata stripping and the S3 upload, both of which need the
    // whole thing
    let mut buf = Vec::<u8>::with_capacity(original_file_size);
    report_internal_error!(file.contents.as_file_mut().seek(SeekFrom::Start(0)))?;
    report_internal_error!(file.contents.read_to_end(&mut buf))?;

    // Strip metadata; videos may also be remuxed/transcoded for inline playback,
    // changing their mime type and container
    let (buf, metadata, new_mime_type) =
        strip_metadata(file.contents, buf, metadata, mime_type).await?;
    let filename = filename_for_mime(filename, mime_type, &new_mime_type);
    let mime_type = new_mime_type;

    // Virus scan files if ClamAV is configured
    if matches!(metadata, Metadata::File)
        && (config.files.scan_mime_types.is_empty()
            || config.files.scan_mime_types.iter().any(|v| v == &mime_type))
        && crate::clamav::is_malware(&buf).await?
    {
        return Err(create_error!(InternalError));
    }

    // Print file information for debug purposes
    let new_file_size = buf.len() + AUTHENTICATION_TAG_SIZE_BYTES;
    let processed_hash = {
        let mut hasher = sha2::Sha256::new();
        hasher.update(&buf);
        hasher.finalize()
    };

    // Processing can turn a different original into blocked bytes; checked
    // before anything is stored
    let processed_hex = format!("{processed_hash:02x}");
    refuse_blocked_upload(&db, &[("proc", processed_hex.as_str())]).await?;

    let process_ratio = new_file_size as f32 / original_file_size as f32;
    let time_to_process = Instant::now() - now;

    tracing::info!("Received file {filename}\nOriginal hash: {original_hash:02x}\nOriginal size: {original_file_size} bytes\nMime type: {mime_type}\nMetadata: {metadata:?}\nProcessed file size: {new_file_size} bytes ({:.2}%).\nProcessed hash: {processed_hash:02x}\nProcessing took {time_to_process:?}", process_ratio * 100.0);

    // Create hash entry in database
    let file_hash = FileHash {
        id: format!("{original_hash:02x}"),
        processed_hash: format!("{processed_hash:02x}"),

        created_at: Timestamp::now_utc(),

        bucket_id: config.files.s3.default_bucket,
        path: format!("{original_hash:02x}"),
        iv: String::new(), // indicates file is not uploaded yet
        format_version: None, // legacy whole-file GCM format
        key_id: None,         // set with the real path and nonce below

        metadata,
        content_type: mime_type,
        size: new_file_size as isize,
    };

    // Add attachment hash if it doesn't exist
    if !file_hash_exists {
        db.insert_attachment_hash(&file_hash).await?;
    }

    // Upload the file to S3 under a fresh object key, then commit its path,
    // nonce and file key id to the database together
    let upload_start = Instant::now();
    let kid: Option<String> = FileKeyring::global().await.primary_id().map(str::to_string);
    let path = FileHash::new_object_path(kid.as_deref());
    let (iv, rkid) = upload_to_s3(&file_hash.bucket_id, &path, &buf).await?;

    // The object must be under the key its path and row will name
    if rkid != kid {
        tracing::error!(
            "file key mismatch uploading {}: expected {}, encrypted under {}",
            file_hash.id,
            kid.as_deref().unwrap_or(LEGACY_KEY_ID),
            rkid.as_deref().unwrap_or(LEGACY_KEY_ID)
        );
        discard_object(&file_hash.bucket_id, &path).await;
        return Err(create_error!(InternalError));
    }

    commit_storage(
        &db,
        &file_hash.bucket_id,
        &file_hash.id,
        &path,
        &iv,
        rkid.as_deref(),
        superseded_object,
    )
    .await?;

    // Debug information
    let time_to_upload = Instant::now() - upload_start;
    tracing::info!("Took {time_to_upload:?} to upload {new_file_size} bytes to S3.");

    // Finally, create the file and return its ID
    let tag: &'static str = tag.into();
    db.insert_attachment(&file_hash.into_file(id.clone(), tag.to_owned(), filename, user.id))
        .await?;

    Ok(Json(UploadResponse { id }))
}

/// Point the hash row at the object just uploaded to `bucket_id`/`path`, then
/// drop the object a stale-video reprocess replaced, if any.
///
/// If the row update fails, nothing references the new object, so it is
/// deleted and the error propagates; the superseded object is left alone. Once
/// the row is in, nothing references the superseded object, so it is deleted
/// (best effort) unless it is the very object the row now names.
async fn commit_storage(
    db: &Database,
    bucket_id: &str,
    file_hash_id: &str,
    path: &str,
    iv: &str,
    rkid: Option<&str>,
    superseded: Option<(String, String)>,
) -> Result<()> {
    if let Err(error) = db
        .set_attachment_hash_storage(file_hash_id, path, iv, rkid)
        .await
    {
        discard_object(bucket_id, path).await;
        return Err(error);
    }

    // Nothing points at the replaced object any more
    if let Some((old_bucket_id, old_path)) = superseded {
        if is_other_object(&old_bucket_id, &old_path, bucket_id, path) {
            discard_object(&old_bucket_id, &old_path).await;
        }
    }

    Ok(())
}

/// Best-effort removal of an object no hash row points at. A failure is
/// logged and never fails the request
async fn discard_object(bucket_id: &str, path: &str) {
    if let Err(error) = delete_from_s3(bucket_id, path).await {
        tracing::warn!("failed to delete unreferenced object {path} from {bucket_id}: {error:?}");
    }
}

/// Whether the old (bucket, path) names a different object from the new one,
/// so deleting it cannot touch the object the row now points at
fn is_other_object(old_bucket_id: &str, old_path: &str, bucket_id: &str, path: &str) -> bool {
    old_bucket_id != bucket_id || old_path != path
}

/// Rewrite a filename's extension when processing moved the file into a
/// different container (e.g. `clip.mkv` transcoded to mp4 becomes `clip.mp4`)
fn filename_for_mime(filename: String, old_mime: &str, new_mime: &str) -> String {
    if old_mime == new_mime {
        return filename;
    }

    let ext = match new_mime {
        "video/mp4" => "mp4",
        "video/webm" => "webm",
        _ => return filename,
    };

    match filename.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => format!("{stem}.{ext}"),
        _ => format!("{filename}.{ext}"),
    }
}

#[cfg(test)]
mod upload_tests {
    use std::io::Write;

    use super::{
        commit_storage, filename_for_mime, is_other_object, upload_blocked, upload_file, Tag,
        UploadPayload,
    };
    use axum::extract::{Path, State};
    use axum_typed_multipart::{FieldData, FieldMetadata, TypedMultipart};
    use revolt_database::{
        iso8601_timestamp::Timestamp, upload_hash_block_key, Database, FileHash, Metadata,
        UploadHashBlock, User,
    };
    use revolt_files::{
        delete_from_s3, fetch_from_s3, object_exists_in_s3, upload_to_s3, FileKeyring,
    };
    use sha2::Digest;

    /// The scratch bucket `upload.rs`'s S3-backed tests use; never the prod one
    const TEST_BUCKET: &str = "autumn-upload-tests";

    /// Point the cached global config at [`TEST_BUCKET`], and prove the
    /// override actually reached it (the same check as `upload.rs`). The
    /// prefix is REVOLT__ with a DOUBLE underscore; a single one is dropped
    /// silently and the test would run against the dev bucket. The config is
    /// built once per process, so this holds under nextest (one process per
    /// test).
    async fn test_env() {
        std::env::set_var("REVOLT__FILES__S3__DEFAULT_BUCKET", TEST_BUCKET);
        assert_eq!(
            revolt_config::config().await.files.s3.default_bucket,
            TEST_BUCKET,
            "S3 default_bucket override never reached the config"
        );
    }

    async fn ensure_bucket() {
        use revolt_files::{EncryptionKey, FileStorageRepository, S3Storage};
        let storage = S3Storage::from_config(EncryptionKey::from_config().await).await;
        // Already-exists is fine
        let _ = storage.create_bucket(TEST_BUCKET).await;
    }

    async fn exists(path: &str) -> bool {
        object_exists_in_s3(TEST_BUCKET, path).await.unwrap()
    }

    /// The placeholder row the handler inserts before its PUT (pin d): path
    /// is the hash id and the empty iv means "not uploaded yet"
    fn placeholder_row(id: &str) -> FileHash {
        FileHash {
            id: id.to_string(),
            processed_hash: id.to_string(),
            created_at: Timestamp::now_utc(),
            bucket_id: TEST_BUCKET.to_string(),
            path: id.to_string(),
            iv: String::new(),
            format_version: None,
            key_id: None,
            metadata: Metadata::File,
            content_type: "video/mp4".to_string(),
            size: 0,
        }
    }

    /// The state `commit_storage` sees on a stale-video reprocess
    struct Reprocessed {
        /// The hash id, which is also OLD: a legacy row's object path
        id: String,
        new_path: String,
        new_iv: String,
        new_kid: Option<String>,
        superseded: Option<(String, String)>,
    }

    /// A legacy stale-video row has its object at OLD (its hash-id path). The
    /// handler then notes OLD, drops the row, inserts the placeholder, and
    /// PUTs the replacement to a fresh rk/ path under the primary key (pin a)
    async fn stale_video_reprocessed(db: &Database) -> Reprocessed {
        let id = format!(
            "{:02x}",
            sha2::Sha256::digest(ulid::Ulid::new().to_string())
        );

        let (old_iv, old_kid) = upload_to_s3(TEST_BUCKET, &id, b"old video").await.unwrap();
        db.insert_attachment_hash(&FileHash {
            iv: old_iv,
            key_id: old_kid,
            ..placeholder_row(&id)
        })
        .await
        .unwrap();
        assert!(exists(&id).await, "setup: the old object is in place");

        let old = db.fetch_attachment_hash(&id).await.unwrap();
        let superseded = Some((old.bucket_id.clone(), old.path.clone()));
        db.delete_attachment_hash(&id).await.unwrap();
        db.insert_attachment_hash(&placeholder_row(&id))
            .await
            .unwrap();

        let kid = FileKeyring::global().await.primary_id().map(str::to_string);
        let new_path = FileHash::new_object_path(kid.as_deref());
        let (new_iv, new_kid) = upload_to_s3(TEST_BUCKET, &new_path, b"new video")
            .await
            .unwrap();
        assert_eq!(new_kid, kid, "setup: the new object is under the primary");
        assert_ne!(new_path, id, "setup: the replacement has its own path");

        Reprocessed {
            id,
            new_path,
            new_iv,
            new_kid,
            superseded,
        }
    }

    /// Pin (f): once the replacement row is committed, the superseded object
    /// is deleted and the new one, which the row now names, survives
    #[tokio::test]
    async fn stale_video_commit_deletes_the_superseded_object() {
        test_env().await;
        ensure_bucket().await;
        let db = Database::Reference(Default::default());

        let r = stale_video_reprocessed(&db).await;
        commit_storage(
            &db,
            TEST_BUCKET,
            &r.id,
            &r.new_path,
            &r.new_iv,
            r.new_kid.as_deref(),
            r.superseded,
        )
        .await
        .unwrap();

        let row = db.fetch_attachment_hash(&r.id).await.unwrap();
        assert_eq!(row.path, r.new_path, "the row points at the new object");
        assert_eq!(row.iv, r.new_iv);
        assert_eq!(row.key_id, r.new_kid);
        assert!(
            !exists(&r.id).await,
            "the superseded object must be deleted"
        );
        assert!(exists(&r.new_path).await, "the new object must survive");
        assert_eq!(
            fetch_from_s3(TEST_BUCKET, &row.path, &row.iv, row.key_id.as_deref())
                .await
                .unwrap(),
            b"new video",
            "the row decrypts to the replacement"
        );

        let _ = delete_from_s3(TEST_BUCKET, &r.new_path).await;
    }

    /// Control: with nothing superseded, the commit deletes nothing, and a
    /// superseded entry naming the new object itself never deletes it
    #[tokio::test]
    async fn commit_without_a_distinct_superseded_object_deletes_nothing() {
        test_env().await;
        ensure_bucket().await;
        let db = Database::Reference(Default::default());

        let r = stale_video_reprocessed(&db).await;
        commit_storage(
            &db,
            TEST_BUCKET,
            &r.id,
            &r.new_path,
            &r.new_iv,
            r.new_kid.as_deref(),
            None,
        )
        .await
        .unwrap();
        let row = db.fetch_attachment_hash(&r.id).await.unwrap();
        assert_eq!(row.path, r.new_path, "the row points at the new object");
        assert!(exists(&r.id).await, "nothing superseded, so OLD stays");
        assert!(exists(&r.new_path).await, "the new object survives");

        // Superseded == the object the row now names
        commit_storage(
            &db,
            TEST_BUCKET,
            &r.id,
            &r.new_path,
            &r.new_iv,
            r.new_kid.as_deref(),
            Some((TEST_BUCKET.to_string(), r.new_path.clone())),
        )
        .await
        .unwrap();
        assert!(
            exists(&r.new_path).await,
            "the object the row names is never deleted"
        );

        let _ = delete_from_s3(TEST_BUCKET, &r.id).await;
        let _ = delete_from_s3(TEST_BUCKET, &r.new_path).await;
    }

    /// Pin (e): a missing row is NotFound; the unreferenced new object is
    /// deleted and the error propagates, and a failed commit never deletes
    /// the superseded object
    #[tokio::test]
    async fn commit_to_a_missing_row_discards_the_new_object() {
        test_env().await;
        ensure_bucket().await;
        let db = Database::Reference(Default::default());

        let r = stale_video_reprocessed(&db).await;
        // The row goes before the commit lands (e.g. a concurrent delete)
        db.delete_attachment_hash(&r.id).await.unwrap();

        let error = commit_storage(
            &db,
            TEST_BUCKET,
            &r.id,
            &r.new_path,
            &r.new_iv,
            r.new_kid.as_deref(),
            r.superseded,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error.error_type, revolt_result::ErrorType::NotFound),
            "a missing row must be NotFound, got {error:?}"
        );
        assert!(
            !exists(&r.new_path).await,
            "the unreferenced new object must be deleted"
        );
        assert!(
            exists(&r.id).await,
            "a failed commit leaves the superseded object alone"
        );

        let _ = delete_from_s3(TEST_BUCKET, &r.id).await;
    }

    #[test]
    fn replaced_object_is_deleted_only_when_distinct() {
        // A legacy hash-id object replaced by a fresh rk/ path
        assert!(is_other_object("files", "abc123", "files", "rk/k1/01J0"));
        // Same path in a different bucket is a different object
        assert!(is_other_object("old", "rk/k1/01J0", "files", "rk/k1/01J0"));
        // The object the row now points at is never deleted
        assert!(!is_other_object("files", "rk/k1/01", "files", "rk/k1/01"));
    }

    #[test]
    fn filename_follows_container_change() {
        assert_eq!(
            filename_for_mime("clip.mkv".into(), "video/x-matroska", "video/mp4"),
            "clip.mp4"
        );
        assert_eq!(
            filename_for_mime("archive.tar.mkv".into(), "video/x-matroska", "video/mp4"),
            "archive.tar.mp4"
        );
        assert_eq!(
            filename_for_mime("noext".into(), "video/x-msvideo", "video/mp4"),
            "noext.mp4"
        );
        // Unchanged mime keeps the name untouched
        assert_eq!(
            filename_for_mime("clip.mp4".into(), "video/mp4", "video/mp4"),
            "clip.mp4"
        );
        // Non-video rewrites are ignored
        assert_eq!(
            filename_for_mime("photo.jpeg".into(), "image/jpeg", "image/jpeg"),
            "photo.jpeg"
        );
    }

    const BLOCK_REQUEST: &str = "01TD0000000000000000000009";

    async fn block(db: &Database, kind: &str, hash: &str) {
        db.insert_upload_hash_block(&UploadHashBlock {
            id: upload_hash_block_key(kind, hash),
            request_id: BLOCK_REQUEST.to_string(),
            created_at: Timestamp::now_utc(),
            also_request_ids: vec![],
        })
        .await
        .unwrap();
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        format!("{:02x}", sha2::Sha256::digest(bytes))
    }

    /// A stored, already-uploaded hash row, so a matching upload takes the
    /// dedupe reuse and never reaches S3
    async fn stored_row(db: &Database, bytes: &[u8], processed_hash: &str) {
        db.insert_attachment_hash(&FileHash {
            processed_hash: processed_hash.to_string(),
            path: format!("rk/k1/{}", sha256_hex(bytes)),
            iv: "iv".to_string(),
            key_id: Some("k1".to_string()),
            content_type: "text/plain".to_string(),
            ..placeholder_row(&sha256_hex(bytes))
        })
        .await
        .unwrap();
    }

    fn user() -> User {
        User {
            // limits() parses the id as a ULID
            id: ulid::Ulid::new().to_string(),
            ..Default::default()
        }
    }

    fn payload(bytes: &[u8]) -> TypedMultipart<UploadPayload> {
        let mut contents = tempfile::NamedTempFile::new().unwrap();
        contents.write_all(bytes).unwrap();
        TypedMultipart(UploadPayload {
            file: FieldData {
                metadata: FieldMetadata {
                    file_name: Some("note.txt".to_string()),
                    ..Default::default()
                },
                contents,
            },
        })
    }

    async fn upload(db: &Database, bytes: &[u8]) -> revolt_result::Result<String> {
        upload_file(
            State(db.clone()),
            user(),
            Path(Tag::attachments),
            payload(bytes),
        )
        .await
        .map(|response| response.0.id)
    }

    fn assert_refused(result: revolt_result::Result<String>, case: &str) {
        match result {
            Err(error) => assert!(
                matches!(
                    error.error_type,
                    revolt_result::ErrorType::FileTypeNotAllowed
                ),
                "{case}: expected FileTypeNotAllowed, got {error:?}"
            ),
            Ok(id) => panic!("{case}: a blocked upload was stored as {id}"),
        }
    }

    #[tokio::test]
    async fn upload_blocked_matches_kind_and_hash() {
        let db = Database::Reference(Default::default());
        block(&db, "orig", "aa").await;

        assert!(upload_blocked(&db, &[("orig", "aa")]).await.unwrap());
        assert!(upload_blocked(&db, &[("proc", "bb"), ("orig", "aa")])
            .await
            .unwrap());
        // Same hash under another kind is a different key
        assert!(!upload_blocked(&db, &[("proc", "aa")]).await.unwrap());
        assert!(!upload_blocked(&db, &[("chunk", "aa")]).await.unwrap());
        assert!(!upload_blocked(&db, &[]).await.unwrap());
    }

    /// Take It Down re-upload block on the single-POST path: a blocked
    /// original is refused before anything is written, and a dedupe hit whose
    /// stored processed hash is blocked is refused instead of reused. The
    /// control: an unblocked dedupe hit still goes through.
    #[tokio::test]
    async fn blocked_uploads_are_refused_before_any_write() {
        test_env().await;
        let db = Database::Reference(Default::default());

        // Blocked original, no row yet: no hash row is created
        let original = b"takedown re-upload block: original";
        block(&db, "orig", &sha256_hex(original)).await;
        assert_refused(upload(&db, original).await, "blocked original");
        assert!(
            db.fetch_attachment_hash(&sha256_hex(original))
                .await
                .is_err(),
            "a refused upload must not create a hash row"
        );

        // Blocked original with a stored row: the dedupe is never reached
        let stored = b"takedown re-upload block: stored original";
        stored_row(&db, stored, "processed-stored").await;
        block(&db, "orig", &sha256_hex(stored)).await;
        assert_refused(upload(&db, stored).await, "blocked original, stored");

        // Unblocked original whose stored processed bytes are blocked
        let reprocessed = b"takedown re-upload block: processed";
        stored_row(&db, reprocessed, "processed-blocked").await;
        block(&db, "proc", "processed-blocked").await;
        assert_refused(upload(&db, reprocessed).await, "blocked processed hash");

        for bytes in [&original[..], &stored[..], &reprocessed[..]] {
            assert!(
                db.fetch_attachments_by_hashes(&[sha256_hex(bytes)])
                    .await
                    .unwrap()
                    .is_empty(),
                "a refused upload must not mint a file"
            );
        }

        // Control: an unblocked dedupe hit is reused as before
        let allowed = b"takedown re-upload block: allowed";
        stored_row(&db, allowed, "processed-allowed").await;
        let id = upload(&db, allowed).await.expect("an unblocked upload");
        let file = db.fetch_attachment_by_id(&id).await.unwrap();
        assert_eq!(file.hash.as_deref(), Some(sha256_hex(allowed).as_str()));
    }
}

/// Header value used for cache control
pub static CACHE_CONTROL: &str = "public, max-age=604800, must-revalidate";

/// Fetch preview of file
///
/// This route will only return image content. <br>
/// For all other file types, please use the fetch route (you will receive a redirect if you try to use this route anyways!).
///
/// Depending on the given tag, the file will be re-processed to fit the criteria:
///
/// | Tag | Image Resolution <sup>†</sup> | Animations stripped by preview <sup>‡</sup> |
/// | :-: | --- | :-: |
/// | attachments | Up to 1280px on any axis | ❌ |
/// | avatars | Up to 128px on any axis | ✅ |
/// | backgrounds | Up to 1280x720px | ❌ |
/// | icons | Up to 128px on any axis | ✅ |
/// | banners | Up to 480px on any axis | ❌ |
/// | emojis | Up to 128px on any axis | ❌ |
///
/// <sup>†</sup> aspect ratio will always be preserved
///
/// <sup>‡</sup> to fetch animated variant, suffix `/{file_name}` or `/original` to the path
#[utoipa::path(
    get,
    path = "/{tag}/{file_id}",
    responses(
        (status = 200, description = "Generated preview", body = Vec<u8>)
    ),
    params(
        ("tag" = Tag, Path, description = "Tag to fetch from (e.g. attachments, icons, ...)"),
        ("file_id" = String, Path, description = "File identifier")
    ),
)]
async fn fetch_preview(
    State(db): State<Database>,
    Path((tag, file_id)): Path<(Tag, String)>,
) -> Result<Response> {
    let tag_str: &'static str = tag.clone().into();
    let file = db.fetch_attachment(tag_str, &file_id).await?;

    // Ignore deleted files
    if file.deleted.is_some_and(|v| v) {
        return Err(create_error!(NotFound));
    }

    // Ignore files that haven't been attached
    if file.used_for.is_none() {
        return Err(create_error!(NotFound));
    }

    let hash = file.as_hash(&db).await?;

    let mut data = None;

    // If animated is unset, check the file contents to see if it is animated and update the filehash
    let is_animated = match &hash.metadata {
        Metadata::Image {
            animated: Some(value),
            ..
        } => *value,
        Metadata::Image { animated: None, .. } => {
            let file_data = retrieve_file_by_hash(&hash).await?;

            let mut named_file = NamedTempFile::new().to_internal_error()?;
            named_file.write(&file_data).to_internal_error()?;

            data = Some(file_data);

            // If it fails for some reason, set it to not be animated
            let animated = is_animated(&named_file, &hash.content_type).unwrap_or(false);
            db.set_attachment_hash_animated(&hash.id, animated).await?;

            animated
        }
        _ => false,
    };

    // Serve the original (animated) file for non-images and for animated
    // images — except avatars, which keep a static thumbnail on the base URL
    // (the client fetches their animated variant explicitly). Animated *icons*
    // animate on the base URL so server icons play everywhere, including shells
    // that only ever request the base URL (e.g. the bundled desktop app).
    if !matches!(hash.metadata, Metadata::Image { .. })
        || (is_animated && !matches!(tag, Tag::avatars))
    {
        // Relative redirect so it survives a reverse-proxy path prefix (e.g.
        // Caddy serving Autumn under `/media`). An absolute `/{tag}/...`
        // Location loses the prefix and 404s to the SPA. Temporary so clients
        // that cached the old broken 308 recover.
        return Ok(
            Redirect::temporary(&format!("{file_id}/{}", encode_component(&file.filename)))
                .into_response(),
        );
    }

    // Original image data
    let data = if let Some(data) = data {
        data
    } else {
        retrieve_file_by_hash(&hash).await?
    };

    // Read image and create thumbnail
    let data = create_thumbnail(
        decode_image(&mut Cursor::new(data), &file.content_type)?,
        tag_str,
    )
    .await;

    Ok((
        [
            (header::CONTENT_TYPE, "image/webp"),
            (header::CONTENT_DISPOSITION, "inline"),
            (header::CACHE_CONTROL, CACHE_CONTROL),
        ],
        data,
    )
        .into_response())
}

/// Fetch original file
///
/// Content disposition header will be set to 'attachment' to prevent browser from rendering anything.
///
/// Using `original` as the file name parameter will redirect you to the original file.
#[utoipa::path(
    get,
    path = "/{tag}/{file_id}/{file_name}",
    responses(
        (status = 200, description = "Original file", body = Vec<u8>)
    ),
    params(
        ("tag" = Tag, Path, description = "Tag to fetch from (e.g. attachments, icons, ...)"),
        ("file_id" = String, Path, description = "File identifier"),
        ("file_name" = String, Path, description = "File name")
    ),
)]
async fn fetch_file(
    State(db): State<Database>,
    headers: axum::http::HeaderMap,
    Path((tag, file_id, file_name)): Path<(Tag, String, String)>,
) -> Result<Response> {
    let tag: &'static str = tag.clone().into();
    let file = db.fetch_attachment(tag, &file_id).await?;

    // Ignore deleted files
    if file.deleted.is_some_and(|v| v) {
        return Err(create_error!(NotFound));
    }

    // Ignore files that haven't been attached
    if file.used_for.is_none() {
        return Err(create_error!(NotFound));
    }

    // Ensure filename is correct
    if file_name != file.filename {
        if file_name == "original" {
            let safe_filename = encode_component(&file.filename);

            // Relative redirect (sibling of `original`) so it survives a
            // reverse-proxy path prefix (e.g. Caddy serving Autumn under
            // `/media`). An absolute `/{tag}/...` Location loses the prefix and
            // 404s to the SPA, which is why <img src=.../original> renders
            // blank. Temporary so clients that cached the old broken 308 recover.
            return Ok(Redirect::temporary(&safe_filename).into_response());
        }

        return Err(create_error!(NotFound));
    }

    let hash = file.as_hash(&db).await?;
    let range = headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok());

    match hash.format_version {
        // v2 segmented objects stream (multi-GB safe) with Range support
        Some(2) => crate::download::serve_v2(&hash, range).await,
        Some(other) => {
            tracing::error!("unknown FileHash format_version {other} for {}", hash.id);
            Err(create_error!(InternalError))
        }
        // Legacy whole-file objects: buffered exactly as before (bounded
        // ≤ ~100 MB by the historical upload wall), now with Range support
        None => {
            let data = retrieve_file_by_hash(&hash).await?;
            crate::download::serve_legacy_buffer(&hash, data, range)
        }
    }
}

#[cfg(test)]
mod router_tests {
    use std::{net::SocketAddr, panic::AssertUnwindSafe, time::Duration};

    use axum::{http::StatusCode, Router};
    use futures::FutureExt;
    use revolt_database::{
        Database, DatabaseInfo, ProtectedBlobDeletedReason, ProtectedBlobState,
        ProtectedChannelBlob,
    };
    use revolt_files::{delete_from_s3, object_exists_in_s3};
    use revolt_ratelimits::axum::RatelimitStorage;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpSocket, TcpStream},
    };

    use crate::{
        protected_blobs::{
            tests::{
                channel_egress, ensure_bucket, files_message, forget_store_reads,
                override_settings, override_settings_for_large_files, override_total_timeout,
                seed, store_reads, token, CHANNEL, MEMBER, OUTSIDER_SESSION, SECOND_SESSION,
                SESSION, TEST_BUCKET, UNKNOWN_CHANNEL,
            },
            MAX_PROTECTED_BLOB_SIZE, PROTECTED_BLOB_BODY_LIMIT, UPLOAD_IDLE_TIMEOUT,
        },
        ratelimits::AutumnRatelimits,
        AppState,
    };

    async fn serve() -> SocketAddr {
        serve_with(Database::Reference(Default::default())).await
    }

    /// Serve the real router on a loopback port
    async fn serve_with(database: Database) -> SocketAddr {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        serve_on(listener, database).await
    }

    /// Serve the real router on `listener`. Building it panics if two routes
    /// overlap, so every test here also covers that.
    async fn serve_on(listener: TcpListener, database: Database) -> SocketAddr {
        // The config is read once per process: under `cargo test` a test here
        // may be the one that reads it, and the S3 tests need this bucket
        std::env::set_var("REVOLT__FILES__S3__DEFAULT_BUCKET", TEST_BUCKET);

        let app: Router = super::router().await.with_state(AppState {
            database,
            ratelimit_storage: RatelimitStorage::new(AutumnRatelimits),
        });
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app.into_make_service()).await });
        address
    }

    /// Status of one request sent with no credentials and no body
    async fn status(address: SocketAddr, method: &str, path: &str) -> StatusCode {
        let exchange = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let request = format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            let _ = stream.read_to_end(&mut response).await;
            response
        };
        let response = tokio::time::timeout(Duration::from_secs(10), exchange)
            .await
            .expect("no response from the router");
        let text = String::from_utf8_lossy(&response);
        let code = text
            .split(' ')
            .nth(1)
            .unwrap_or_else(|| panic!("{method} {path}: no status line in {text:?}"));
        StatusCode::from_bytes(code.as_bytes()).unwrap()
    }

    /// Both protected blob paths reach their own handler: with no credentials
    /// the handler's first extractor answers 401. Without the routes the
    /// upload path falls to the tag routes (405) and the fetch path matches
    /// nothing (404).
    #[tokio::test]
    async fn protected_blob_routes_resolve() {
        let address = serve().await;

        assert_eq!(
            status(address, "POST", "/protected/01CHN/blobs").await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status(address, "GET", "/protected/01CHN/blobs/01BLOB").await,
            StatusCode::UNAUTHORIZED
        );
    }

    /// The literal segments win over `/:tag/:file_id/:file_name`: a method
    /// the protected paths do not take is refused there, never handed to the
    /// tag routes. The neighbouring E2EE blob route still resolves.
    #[tokio::test]
    async fn protected_blob_paths_do_not_fall_through() {
        let address = serve().await;

        assert_eq!(
            status(address, "GET", "/protected/01CHN/blobs").await,
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            status(address, "POST", "/protected/01CHN/blobs/01BLOB").await,
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            status(address, "GET", "/e2ee/01BLOB").await,
            StatusCode::UNAUTHORIZED
        );
    }

    /// The chunked blob ack reaches its own handler: with no credentials
    /// the handler's first extractor answers 401. Without the route the
    /// path falls to `/:tag/:file_id/:file_name`, which takes no POST
    /// (405). Its neighbours still resolve.
    #[tokio::test]
    async fn router_resolves_ack_route() {
        let address = serve().await;

        assert_eq!(
            status(address, "POST", "/e2ee/01BLOB/ack").await,
            StatusCode::UNAUTHORIZED
        );
        // The preflight a webview sends first
        assert_eq!(
            status(address, "OPTIONS", "/e2ee/01BLOB/ack").await,
            StatusCode::OK
        );
        // A method the ack does not take is refused on the ack path, never
        // handed to the blob or the tag routes
        for method in ["GET", "DELETE", "PUT"] {
            assert_eq!(
                status(address, method, "/e2ee/01BLOB/ack").await,
                StatusCode::METHOD_NOT_ALLOWED,
                "{method}"
            );
        }

        // The blob route and the chunked session routes are where they were
        for (method, path) in [
            ("GET", "/e2ee/01BLOB"),
            ("DELETE", "/e2ee/01BLOB"),
            ("GET", "/e2ee/upload/01SESSION"),
            ("DELETE", "/e2ee/upload/01SESSION"),
            ("POST", "/e2ee/upload/01SESSION/complete"),
        ] {
            assert_eq!(
                status(address, method, path).await,
                StatusCode::UNAUTHORIZED,
                "{method} {path}"
            );
        }
    }

    // -----------------------------------------------------------------
    // Protected channel files, over HTTP on a seeded channel. The settings
    // are this thread's override, so these run under cargo test and nextest
    // alike; the objects go to the scratch bucket.
    // -----------------------------------------------------------------

    const BOUNDARY: &str = "blobboundary";

    /// One response, as it came over the wire
    #[derive(Debug)]
    struct Reply {
        status: StatusCode,
        /// Names in lower case
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl Reply {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(header, _)| header == name)
                .map(|(_, value)| value.as_str())
        }

        /// Status and JSON body
        fn json(&self) -> (u16, serde_json::Value) {
            let body = serde_json::from_slice(&self.body).unwrap_or_else(|_| {
                panic!("not JSON: {:?}", String::from_utf8_lossy(&self.body))
            });
            (self.status.as_u16(), body)
        }

        /// What every answer of the fetch route carries
        #[track_caller]
        fn assert_blob_headers(&self) {
            for (name, value) in [
                ("content-type", "application/octet-stream"),
                ("content-disposition", "attachment"),
                ("x-content-type-options", "nosniff"),
                ("cache-control", "private, no-store"),
                ("accept-ranges", "bytes"),
            ] {
                assert_eq!(self.header(name), Some(value), "{name}");
            }
        }
    }

    /// Send one request and read the response to the end of the connection
    async fn send(
        address: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Reply {
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n\
             Content-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        let mut request = request.into_bytes();
        request.extend_from_slice(body);

        let exchange = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            // A refusal may come before the whole body is taken
            let _ = stream.write_all(&request).await;
            let mut response = Vec::new();
            let _ = stream.read_to_end(&mut response).await;
            response
        };
        let response = tokio::time::timeout(Duration::from_secs(60), exchange)
            .await
            .expect("no response from the router");

        let end = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap_or_else(|| panic!("{method} {path}: no response head in {response:?}"));
        let head = String::from_utf8(response[..end].to_vec()).unwrap();
        let mut lines = head.split("\r\n");
        let code = lines.next().unwrap().split(' ').nth(1).unwrap();
        let reply = Reply {
            status: StatusCode::from_bytes(code.as_bytes()).unwrap(),
            headers: lines
                .map(|line| {
                    let (name, value) = line.split_once(':').unwrap();
                    (name.to_lowercase(), value.trim().to_string())
                })
                .collect(),
            body: response[end + 4..].to_vec(),
        };
        // The body is the raw bytes, not chunks of them
        assert_eq!(reply.header("transfer-encoding"), None);
        reply
    }

    /// The `file` field, up to its first byte. `padding` spaces follow the
    /// boundary, where a multipart reader skips them.
    fn field_head(padding: usize) -> Vec<u8> {
        let mut head = format!("--{BOUNDARY}").into_bytes();
        head.resize(head.len() + padding, b' ');
        head.extend_from_slice(
            b"\r\nContent-Disposition: form-data; name=\"file\"; filename=\"blob\"\r\n\
              Content-Type: application/octet-stream\r\n\r\n",
        );
        head
    }

    fn multipart(bytes: &[u8]) -> Vec<u8> {
        let mut body = field_head(0);
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
        body
    }

    /// POST `body` to the upload route as the session `session_id`
    async fn upload(
        address: SocketAddr,
        session_id: &str,
        channel_id: &str,
        declared: Option<&str>,
        body: &[u8],
    ) -> Reply {
        let token = token(session_id);
        let content_type = format!("multipart/form-data; boundary={BOUNDARY}");
        let mut headers = vec![
            ("x-session-token", token.as_str()),
            ("content-type", content_type.as_str()),
        ];
        if let Some(declared) = declared {
            headers.push(("x-blob-length", declared));
        }

        let path = format!("/protected/{channel_id}/blobs");
        send(address, "POST", &path, &headers, body).await
    }

    /// Upload `bytes` as `MEMBER`, expecting `201 { id }`
    async fn uploaded(address: SocketAddr, bytes: &[u8]) -> String {
        let declared = bytes.len().to_string();
        let body = multipart(bytes);
        let reply = upload(address, SESSION, CHANNEL, Some(&declared), &body).await;

        let (status, json) = reply.json();
        assert_eq!(status, 201, "{json}");
        let id = json["id"].as_str().expect("an id").to_string();
        assert_eq!(json, serde_json::json!({ "id": id }));
        assert!(ulid::Ulid::from_string(&id).is_ok(), "{id}");
        id
    }

    /// GET or HEAD a blob of `CHANNEL` as the session `session_id`
    async fn fetch(
        address: SocketAddr,
        method: &str,
        session_id: &str,
        blob_id: &str,
        range: Option<&str>,
    ) -> Reply {
        let token = token(session_id);
        let mut headers = vec![("x-session-token", token.as_str())];
        if let Some(range) = range {
            headers.push(("range", range));
        }

        let path = format!("/protected/{CHANNEL}/blobs/{blob_id}");
        send(address, method, &path, &headers, b"").await
    }

    /// `(used, reserved)` of `CHANNEL`
    async fn storage(db: &Database) -> (i64, i64) {
        let storage = db.fetch_protected_storage(CHANNEL).await.unwrap();
        (storage.used, storage.reserved)
    }

    /// Delete the object of `blob_id`
    async fn discard(db: &Database, blob_id: &str) {
        let row = db.fetch_protected_blob(CHANNEL, blob_id).await.unwrap();
        let _ = delete_from_s3(&row.bucket_id, &row.path).await;
    }

    /// A seeded reference database behind the router
    async fn seeded() -> (Database, SocketAddr) {
        let db = Database::Reference(Default::default());
        seed(&db).await;
        let address = serve_with(db.clone()).await;
        ensure_bucket().await;
        (db, address)
    }

    #[tokio::test]
    async fn protected_blob_round_trip_over_http() {
        let _settings = override_settings(true);
        let (db, address) = seeded().await;
        let data: Vec<u8> = (0..200u8).collect();

        let id = uploaded(address, &data).await;
        let row = db.fetch_protected_blob(CHANNEL, &id).await.unwrap();
        assert_eq!(row.state, ProtectedBlobState::Uploaded);
        assert_eq!(row.uploader_user_id, MEMBER);
        assert_eq!(row.size, 200);
        assert_eq!(storage(&db).await, (200, 0));

        // Whole
        let reply = fetch(address, "GET", SESSION, &id, None).await;
        assert_eq!(reply.status, StatusCode::OK);
        reply.assert_blob_headers();
        assert_eq!(reply.header("content-length"), Some("200"));
        assert_eq!(reply.header("content-range"), None);
        assert_eq!(reply.body, data);
        assert_eq!(channel_egress(&db).await, 200);

        // HEAD: the same headers, no body, nothing charged
        let reply = fetch(address, "HEAD", SESSION, &id, None).await;
        assert_eq!(reply.status, StatusCode::OK);
        reply.assert_blob_headers();
        assert_eq!(reply.header("content-length"), Some("200"));
        assert!(reply.body.is_empty());
        assert_eq!(channel_egress(&db).await, 200);

        // A range
        let reply = fetch(address, "GET", SESSION, &id, Some("bytes=10-19")).await;
        assert_eq!(reply.status, StatusCode::PARTIAL_CONTENT);
        reply.assert_blob_headers();
        assert_eq!(reply.header("content-range"), Some("bytes 10-19/200"));
        assert_eq!(reply.header("content-length"), Some("10"));
        assert_eq!(reply.body, data[10..=19].to_vec());
        assert_eq!(channel_egress(&db).await, 210);

        // A range past the end
        let reply = fetch(address, "GET", SESSION, &id, Some("bytes=200-")).await;
        assert_eq!(reply.status, StatusCode::RANGE_NOT_SATISFIABLE);
        reply.assert_blob_headers();
        assert_eq!(reply.header("content-range"), Some("bytes */200"));
        assert!(reply.body.is_empty());
        assert_eq!(channel_egress(&db).await, 210);

        discard(&db, &id).await;
    }

    /// With the files flag off every caller gets the flag refusal on both
    /// routes, before any access check; the stored file is back with the flag
    #[tokio::test]
    async fn protected_blob_routes_follow_the_files_flag() {
        let _on = override_settings(true);
        let (db, address) = seeded().await;
        let id = uploaded(address, b"kept").await;

        let off = override_settings(false);
        let refusal = (
            400,
            serde_json::json!({ "type": "FeatureDisabled", "feature": "protected_attachments" }),
        );
        for session_id in [SESSION, OUTSIDER_SESSION] {
            let reply = upload(
                address,
                session_id,
                CHANNEL,
                Some("5"),
                &multipart(b"hello"),
            )
            .await;
            assert_eq!(reply.json(), refusal, "{session_id}");
            let reply = fetch(address, "GET", session_id, &id, None).await;
            assert_eq!(reply.json(), refusal, "{session_id}");
            let reply = fetch(address, "HEAD", session_id, &id, None).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{session_id}");
        }
        assert_eq!(storage(&db).await, (4, 0));
        assert_eq!(channel_egress(&db).await, 0);

        drop(off);
        let _on = override_settings(true);
        let reply = fetch(address, "GET", SESSION, &id, None).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.body, b"kept");

        discard(&db, &id).await;
    }

    /// A caller without access gets one answer on both routes: the very
    /// bytes a seated member gets for a file that does not exist
    #[tokio::test]
    async fn protected_blob_outsider_gets_the_one_404() {
        let _settings = override_settings(true);
        let (db, address) = seeded().await;
        let id = uploaded(address, b"secret").await;
        let missing = ulid::Ulid::new().to_string();
        let body = multipart(b"hello");

        let replies = [
            (
                "upload",
                upload(address, OUTSIDER_SESSION, CHANNEL, Some("5"), &body).await,
            ),
            (
                "upload, unknown channel",
                upload(address, OUTSIDER_SESSION, UNKNOWN_CHANNEL, Some("5"), &body).await,
            ),
            // The length is never looked at either
            (
                "upload, no length",
                upload(address, OUTSIDER_SESSION, CHANNEL, None, &body).await,
            ),
            (
                "fetch",
                fetch(address, "GET", OUTSIDER_SESSION, &id, None).await,
            ),
            (
                "fetch, missing file",
                fetch(address, "GET", OUTSIDER_SESSION, &missing, None).await,
            ),
            (
                "fetch, bad range",
                fetch(address, "GET", OUTSIDER_SESSION, &id, Some("bytes=9-5")).await,
            ),
            // A seated member: a file that does not exist, and one that is
            // still its uploader's only
            (
                "seated, missing file",
                fetch(address, "GET", SESSION, &missing, None).await,
            ),
            (
                "seated, not attached yet",
                fetch(address, "GET", SECOND_SESSION, &id, None).await,
            ),
        ];
        for (case, reply) in replies {
            assert_eq!(
                reply.json(),
                (404, serde_json::json!({ "type": "NotFound" })),
                "{case}"
            );
            assert_eq!(reply.body, br#"{"type":"NotFound"}"#, "{case}");
        }
        let reply = fetch(address, "HEAD", OUTSIDER_SESSION, &id, None).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND);

        // Nothing was reserved and nothing was charged
        assert_eq!(storage(&db).await, (6, 0));
        assert_eq!(channel_egress(&db).await, 0);

        discard(&db, &id).await;
    }

    #[tokio::test]
    async fn protected_blob_upload_needs_the_exact_length_header() {
        let _settings = override_settings(true);
        let (db, address) = seeded().await;
        let body = multipart(&[7u8; 50]);

        let invalid = serde_json::json!({ "type": "ProtectedBlobInvalid" });
        let over = (MAX_PROTECTED_BLOB_SIZE + 1).to_string();
        for (declared, status, json) in [
            (None, 400, invalid.clone()),
            (Some("fifty"), 400, invalid.clone()),
            (Some("-50"), 400, invalid.clone()),
            // One byte off either way: the body is read and given up
            (Some("49"), 400, invalid.clone()),
            (Some("51"), 400, invalid),
            (Some("0"), 422, serde_json::json!({ "type": "FileTooSmall" })),
            (
                Some(over.as_str()),
                422,
                serde_json::json!({ "type": "FileTooLarge", "max": MAX_PROTECTED_BLOB_SIZE }),
            ),
        ] {
            let reply = upload(address, SESSION, CHANNEL, declared, &body).await;
            assert_eq!(reply.json(), (status, json), "{declared:?}");
            assert_eq!(storage(&db).await, (0, 0), "{declared:?}");
        }

        // Control: the same body with its length is taken
        let reply = upload(address, SESSION, CHANNEL, Some("50"), &body).await;
        let (status, json) = reply.json();
        assert_eq!(status, 201, "{json}");
        assert_eq!(storage(&db).await, (50, 0));

        discard(&db, json["id"].as_str().unwrap()).await;
    }

    /// The route takes a body of exactly `PROTECTED_BLOB_BODY_LIMIT` bytes
    /// and not one more. The two bodies differ by one byte of padding in
    /// front of the same small file, so the limit alone can refuse. They end
    /// inside the closing delimiter, as soon as the file is known to be
    /// complete, so no byte past the limit is left for the server not to read.
    #[tokio::test]
    async fn protected_blob_upload_has_its_own_body_limit() {
        let _settings = override_settings(true);
        let (db, address) = seeded().await;

        let tail = format!("hello\r\n--{BOUNDARY}");
        let bare = field_head(0).len() + tail.len();
        let body_of_len = |len: usize| {
            let mut body = field_head(len - bare);
            body.extend_from_slice(tail.as_bytes());
            assert_eq!(body.len(), len);
            body
        };

        let over = body_of_len(PROTECTED_BLOB_BODY_LIMIT + 1);
        let reply = upload(address, SESSION, CHANNEL, Some("5"), &over).await;
        assert_eq!(
            reply.json(),
            (400, serde_json::json!({ "type": "ProtectedBlobInvalid" }))
        );
        assert_eq!(storage(&db).await, (0, 0));

        // Far over axum's default of 2 MB, so the route's own limit holds
        let exact = body_of_len(PROTECTED_BLOB_BODY_LIMIT);
        let reply = upload(address, SESSION, CHANNEL, Some("5"), &exact).await;
        let (status, json) = reply.json();
        assert_eq!(status, 201, "{json}");
        assert_eq!(storage(&db).await, (5, 0));

        discard(&db, json["id"].as_str().unwrap()).await;
    }

    /// Socket buffer asked for on both ends of a stalled fetch, so the
    /// kernel cannot take in a whole file by itself
    const SOCKET_BUFFER: u32 = 256 * 1024;

    /// The most a fetch may take from the store ahead of a client that does
    /// not read. What can be in between is the server's write buffer (about
    /// 400 KiB), one chunk of the store (about as much) and the two socket
    /// buffers (the kernel doubles them): under 2 MiB.
    const STALL_WINDOW: usize = 4 * 1024 * 1024;

    /// Ask for a blob of `CHANNEL` and read no further than the response
    /// head. Returns the open connection and what came over it so far.
    async fn stalled_fetch(address: SocketAddr, blob_id: &str) -> (TcpStream, Vec<u8>) {
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(SOCKET_BUFFER).unwrap();
        let mut stream = socket.connect(address).await.unwrap();
        let request = format!(
            "GET /protected/{CHANNEL}/blobs/{blob_id} HTTP/1.1\r\nHost: localhost\r\n\
             x-session-token: {}\r\nConnection: close\r\n\r\n",
            token(SESSION)
        );
        stream.write_all(request.as_bytes()).await.unwrap();

        let mut received = Vec::new();
        while !received.windows(4).any(|window| window == b"\r\n\r\n") {
            let mut piece = [0u8; 1024];
            let read = tokio::time::timeout(Duration::from_secs(60), stream.read(&mut piece))
                .await
                .expect("no response head")
                .unwrap();
            assert_ne!(read, 0, "closed inside the response head");
            received.extend_from_slice(&piece[..read]);
        }
        assert!(
            received.starts_with(b"HTTP/1.1 200 "),
            "{:?}",
            String::from_utf8_lossy(&received)
        );
        (stream, received)
    }

    /// The bytes each of `fetches` fetches has taken from the store, once
    /// all have taken some and none has taken more for a second
    async fn settled_store_reads(fetches: usize) -> Vec<usize> {
        let mut last = store_reads();
        let mut quiet = 0;
        for _ in 0..600 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let now = store_reads();
            let started = now.len() == fetches && now.iter().all(|read| *read > 0);
            quiet = if started && now == last { quiet + 1 } else { 0 };
            last = now;
            if quiet == 20 {
                return last;
            }
        }
        panic!("the fetches never settled: {last:?}");
    }

    /// Several fetches of a file of the largest size at once, none of whose
    /// clients reads: each takes a small window of the file from the store
    /// and waits there. A client that reads on gets the whole file, and the
    /// others still take no more.
    #[tokio::test]
    async fn concurrent_fetches_do_not_read_ahead_of_stalled_clients() {
        const FETCHES: usize = 8;

        let _settings = override_settings_for_large_files();
        let db = Database::Reference(Default::default());
        seed(&db).await;
        // An accepted connection has the send buffer of its listener
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_send_buffer_size(SOCKET_BUFFER).unwrap();
        socket.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let address = serve_on(socket.listen(64).unwrap(), db.clone()).await;
        ensure_bucket().await;

        let data: Vec<u8> = (0..MAX_PROTECTED_BLOB_SIZE)
            .map(|n| (n % 251) as u8)
            .collect();
        let id = uploaded(address, &data).await;

        forget_store_reads();
        let mut clients =
            futures::future::join_all((0..FETCHES).map(|_| stalled_fetch(address, &id))).await;
        let reads = settled_store_reads(FETCHES).await;
        eprintln!("taken from the store by stalled fetches: {reads:?}");
        for read in &reads {
            assert!(*read <= STALL_WINDOW, "{reads:?}");
        }

        // One client reads on
        let (mut stream, mut response) = clients.pop().unwrap();
        tokio::time::timeout(Duration::from_secs(60), stream.read_to_end(&mut response))
            .await
            .expect("the file never ended")
            .unwrap();
        let end = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap();
        // Not `assert_eq`, which would print both
        assert!(response[end + 4..] == data[..], "not the file");

        // The meter saw that fetch whole, and the others wait where they were
        let mut reads = settled_store_reads(FETCHES).await;
        reads.sort_unstable();
        assert_eq!(reads.pop(), Some(MAX_PROTECTED_BLOB_SIZE));
        for read in &reads {
            assert!(*read <= STALL_WINDOW, "{reads:?}");
        }

        drop(clients);
        discard(&db, &id).await;
    }

    /// Every blob row of a reference database
    async fn blob_rows(db: &Database) -> Vec<ProtectedChannelBlob> {
        match db {
            Database::Reference(reference) => reference
                .protected_channel_blobs
                .lock()
                .await
                .values()
                .cloned()
                .collect(),
            _ => panic!("a test of the reference database"),
        }
    }

    /// A client that sends a byte every 50 ms is never idle: the total
    /// deadline ends its upload. It is answered, nothing is left at the
    /// object's path, the reservation is released and the row is aborted.
    #[tokio::test]
    async fn trickled_upload_is_ended_by_the_total_deadline() {
        const DECLARED: usize = 5_000;
        let total = Duration::from_secs(2);
        // Longer than the deadline, too short for the body to be completed
        // and shorter than the idle limit
        let patience = Duration::from_secs(20);
        assert!(patience < UPLOAD_IDLE_TIMEOUT);

        let _settings = override_settings(true);
        let _total = override_total_timeout(total);
        let (db, address) = seeded().await;

        let mut request = format!(
            "POST /protected/{CHANNEL}/blobs HTTP/1.1\r\nHost: localhost\r\n\
             x-session-token: {}\r\nx-blob-length: {DECLARED}\r\n\
             Content-Type: multipart/form-data; boundary={BOUNDARY}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            token(SESSION),
            multipart(&[7u8; DECLARED]).len()
        )
        .into_bytes();
        request.extend_from_slice(&field_head(0));

        let started = tokio::time::Instant::now();
        let stream = TcpStream::connect(address).await.unwrap();
        let (mut reader, mut writer) = stream.into_split();
        writer.write_all(&request).await.unwrap();

        // Ends when the server has closed the connection
        let trickle = async {
            let mut sent = 0_usize;
            let mut held = false;
            while writer.write_all(&[7u8]).await.is_ok() {
                sent += 1;
                held |= storage(&db).await == (0, DECLARED as i64);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            (sent, held)
        };
        let answer = async {
            let mut response = Vec::new();
            let _ = reader.read_to_end(&mut response).await;
            response
        };
        let (response, (sent, held)) =
            tokio::time::timeout(patience, async { tokio::join!(answer, trickle) })
                .await
                .expect("the upload was not ended by its total deadline");
        let took = started.elapsed();

        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 400 "), "{text:?}");
        let (_, body) = text.split_once("\r\n\r\n").expect("a response head");
        let body: serde_json::Value = serde_json::from_str(body).expect("a JSON body");
        assert_eq!(body, serde_json::json!({ "type": "ProtectedBlobInvalid" }));
        assert!(took >= total, "{took:?}");
        // Some of the body came, far from all of it, with its bytes reserved
        assert!((2..DECLARED / 2).contains(&sent), "{sent}");
        assert!(held, "the reservation was never seen");

        // The row is given up and its bytes are released
        let rows = blob_rows(&db).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].size, DECLARED as i64);
        assert_eq!(rows[0].state, ProtectedBlobState::Deleted);
        assert_eq!(
            rows[0].deleted_reason,
            Some(ProtectedBlobDeletedReason::Aborted)
        );
        assert_eq!(storage(&db).await, (0, 0));
        // No object is left
        assert!(!object_exists_in_s3(&rows[0].bucket_id, &rows[0].path)
            .await
            .unwrap());
    }

    /// Drop the throwaway database of a smoke test
    async fn drop_test_database(db: &Database) {
        if let Database::MongoDb(mongo) = db {
            assert!(mongo.1.starts_with("revolt_test_"), "{}", mongo.1);
            mongo.db().drop().await.unwrap();
        }
    }

    /// Upload through the route, attach through `insert_message`, fetch as
    /// another seated member; on the driver `TEST_DB` names
    #[tokio::test]
    async fn protected_blob_upload_attach_fetch_smoke() {
        let _settings = override_settings(true);
        // A name `test_teardown` and the sweep script know as throwaway
        let name = format!("revolt_test_{:07}", ulid::Ulid::new().random() % 10_000_000);
        let db = DatabaseInfo::Test(name).connect().await.unwrap();

        let outcome = AssertUnwindSafe(upload_attach_fetch(db.clone()))
            .catch_unwind()
            .await;
        drop_test_database(&db).await;
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }

    async fn upload_attach_fetch(db: Database) {
        seed(&db).await;
        let address = serve_with(db.clone()).await;
        ensure_bucket().await;
        let data: Vec<u8> = (0..200u8).rev().collect();

        let id = uploaded(address, &data).await;
        assert_eq!(storage(&db).await, (200, 0));
        // Not attached: the uploading device's only
        let reply = fetch(address, "GET", SECOND_SESSION, &id, None).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND);

        let message = files_message(&[id.as_str()]);
        db.insert_message(&message).await.unwrap();
        let row = db.fetch_protected_blob(CHANNEL, &id).await.unwrap();
        assert_eq!(row.state, ProtectedBlobState::Attached);
        assert_eq!(row.message_id.as_deref(), Some(message.id.as_str()));
        assert_eq!(
            db.fetch_message(&message.id).await.unwrap().blob_ids,
            Some(vec![id.clone()])
        );
        // The bytes stay counted
        assert_eq!(storage(&db).await, (200, 0));
        assert_eq!(channel_egress(&db).await, 0);

        // Attached: every seated member's
        let reply = fetch(address, "GET", SECOND_SESSION, &id, None).await;
        assert_eq!(reply.status, StatusCode::OK);
        reply.assert_blob_headers();
        assert_eq!(reply.body, data);
        assert_eq!(channel_egress(&db).await, 200);
        let reply = fetch(address, "GET", SECOND_SESSION, &id, Some("bytes=-5")).await;
        assert_eq!(reply.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(reply.body, data[195..].to_vec());
        assert_eq!(channel_egress(&db).await, 205);

        // And nobody else's
        let reply = fetch(address, "GET", OUTSIDER_SESSION, &id, None).await;
        assert_eq!(
            reply.json(),
            (404, serde_json::json!({ "type": "NotFound" }))
        );
        assert_eq!(channel_egress(&db).await, 205);

        // A blob is attached once
        let again = db.insert_message(&files_message(&[id.as_str()])).await;
        assert!(
            matches!(
                again.as_ref().map_err(|error| &error.error_type),
                Err(revolt_result::ErrorType::ProtectedBlobInvalid)
            ),
            "{again:?}"
        );

        discard(&db, &id).await;
    }
}
