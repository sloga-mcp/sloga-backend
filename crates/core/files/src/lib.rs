mod implementation;
mod repositories;
mod sanitize;

pub use implementation::*;
pub use repositories::*;
pub use sanitize::{sanitize_image, ImageLimits, SanitizeError, SanitizedImage};

use std::io::{BufRead, Read, Seek};

use futures::{Stream, StreamExt};
use image::DynamicImage;
use revolt_config::{report_internal_error, Files, FilesLimit, FilesS3};
use revolt_result::{create_error, Result};

use tempfile::NamedTempFile;

pub const AUTHENTICATION_TAG_SIZE_BYTES: usize = 16;

/// Fetch a file from S3 (and decrypt it with the file key `key_id`, None = "legacy")
pub async fn fetch_from_s3(
    bucket_id: &str,
    path: &str,
    iv: &str,
    key_id: Option<&str>,
) -> Result<Vec<u8>> {
    let encryption = implementation::EncryptionKey::from_config().await;
    let storage = implementation::S3Storage::from_config(encryption).await;
    report_internal_error!(
        storage
            .fetch_and_decrypt_file(bucket_id, path, iv, key_id)
            .await
    )
}

/// Encrypt and upload a file to S3 under the primary file key
/// (returning its nonce/IV and the key id, None = "legacy")
pub async fn upload_to_s3(
    bucket_id: &str,
    path: &str,
    buf: &[u8],
) -> Result<(String, Option<String>)> {
    let encryption = implementation::EncryptionKey::from_config().await;
    let storage = implementation::S3Storage::from_config(encryption).await;
    report_internal_error!(storage.encrypt_and_upload_file(bucket_id, path, buf).await)
}

/// Delete a file from S3 by path
pub async fn delete_from_s3(bucket_id: &str, path: &str) -> Result<()> {
    let encryption = implementation::EncryptionKey::from_config().await;
    let storage = implementation::S3Storage::from_config(encryption).await;
    report_internal_error!(storage.delete_file(bucket_id, path).await)
}

async fn storage() -> S3Storage<EncryptionKey> {
    let encryption = implementation::EncryptionKey::from_config().await;
    implementation::S3Storage::from_config(encryption).await
}

/// Begin a multipart upload, returning the S3 upload id to persist
pub async fn create_multipart_in_s3(bucket_id: &str, path: &str) -> Result<String> {
    report_internal_error!(storage().await.create_multipart(bucket_id, path).await)
}

/// Upload one (already-encrypted) part of a multipart upload, returning its ETag
pub async fn upload_part_to_s3(
    bucket_id: &str,
    path: &str,
    upload_id: &str,
    part_number: i32,
    ciphertext: Vec<u8>,
) -> Result<String> {
    report_internal_error!(
        storage()
            .await
            .upload_part(bucket_id, path, upload_id, part_number, ciphertext)
            .await
    )
}

/// Assemble a multipart upload from recorded `(part_number, etag)` pairs
pub async fn complete_multipart_in_s3(
    bucket_id: &str,
    path: &str,
    upload_id: &str,
    parts: &[(i32, String)],
) -> Result<()> {
    report_internal_error!(
        storage()
            .await
            .complete_multipart(bucket_id, path, upload_id, parts)
            .await
    )
}

/// Abort a multipart upload (a missing upload counts as success)
pub async fn abort_multipart_in_s3(bucket_id: &str, path: &str, upload_id: &str) -> Result<()> {
    report_internal_error!(
        storage()
            .await
            .abort_multipart(bucket_id, path, upload_id)
            .await
    )
}

/// Whether an object exists at `path`
pub async fn object_exists_in_s3(bucket_id: &str, path: &str) -> Result<bool> {
    report_internal_error!(storage().await.object_exists(bucket_id, path).await)
}

/// What HeadObject says about an object
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadAnswer {
    /// Object size in bytes
    pub size: u64,
    /// The store's clock when it answered (the `Date` header), in whole
    /// seconds since the epoch, None if the store sent none
    pub store_date_unix: Option<i64>,
}

/// Size of the object at `path` and the store's clock, None if there is no object
pub async fn head_object_in_s3(bucket_id: &str, path: &str) -> Result<Option<HeadAnswer>> {
    report_internal_error!(storage().await.head_object(bucket_id, path).await)
}

/// One stored part of an in-progress multipart upload, as the store lists it
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Part {
    /// 1-based part number
    pub part_number: i32,
    /// Part size in bytes
    pub size: i64,
    /// The ETag through [`normalize_etag`]: the form to compare
    pub e_tag: String,
    /// The ETag exactly as the store listed it: the form to record, and to
    /// send at complete
    pub raw_e_tag: String,
}

/// Every stored part of a multipart upload, or that the store knows no such upload
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListedParts {
    /// The parts, in ascending part number order
    Parts(Vec<S3Part>),
    /// The upload was completed, aborted, or never existed
    NoSuchUpload,
}

/// An ETag without its quotes and without a weak `W/` prefix
///
/// For both sides of a compare, and nothing else: what is recorded and sent
/// to the store is the ETag as it came. Hex case is left alone.
pub fn normalize_etag(raw: &str) -> &str {
    let tag = raw.trim();
    let tag = tag.strip_prefix("W/").unwrap_or(tag);
    let tag = tag.strip_prefix('"').unwrap_or(tag);
    tag.strip_suffix('"').unwrap_or(tag)
}

/// What the store holds for one part number of a multipart upload
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListedPart {
    /// The part is stored
    Found(S3Part),
    /// The upload is there and holds no such part
    Absent,
    /// The upload was completed, aborted, or never existed
    NoSuchUpload,
}

impl ListedPart {
    /// The part, if it is stored
    pub fn found(self) -> Option<S3Part> {
        match self {
            ListedPart::Found(part) => Some(part),
            ListedPart::Absent | ListedPart::NoSuchUpload => None,
        }
    }
}

/// The stored part `part_number` of a multipart upload
///
/// One ListParts with marker `part_number - 1` and one part asked for. With
/// the part absent the store answers with the next higher part, which is not
/// returned.
///
/// MinIO lists nothing after a marker that is not itself a stored part, where
/// S3 lists by number. So for a part above 1, any answer but the part itself
/// is settled by the full paged listing (up to 10 more requests at 10,000
/// parts). The result is exact on both.
///
/// An upload the store does not know is `Ok(ListedPart::NoSuchUpload)`; every
/// other store failure is an `InternalError`.
pub async fn list_part_in_s3(
    bucket_id: &str,
    path: &str,
    upload_id: &str,
    part_number: i32,
) -> Result<ListedPart> {
    report_internal_error!(
        storage()
            .await
            .list_part(bucket_id, path, upload_id, part_number)
            .await
    )
}

/// List every stored part of a multipart upload
///
/// An upload the store does not know is `Ok(ListedParts::NoSuchUpload)`;
/// every other store failure is an `InternalError`.
pub async fn list_all_parts_in_s3(
    bucket_id: &str,
    path: &str,
    upload_id: &str,
) -> Result<ListedParts> {
    report_internal_error!(
        storage()
            .await
            .list_parts(bucket_id, path, upload_id, None)
            .await
    )
}

/// One object in a bucket listing
#[derive(Debug, Clone)]
pub struct S3ObjectInfo {
    /// Object key
    pub key: String,
    /// Object size in bytes
    pub size: i64,
    /// Last modified time in whole seconds since the epoch, None if the store omitted it
    pub last_modified_unix: Option<i64>,
}

/// List every object in a bucket (optionally under a key prefix)
pub async fn list_objects_in_s3(
    bucket_id: &str,
    prefix: Option<&str>,
) -> Result<Vec<S3ObjectInfo>> {
    report_internal_error!(storage().await.list_objects(bucket_id, prefix).await)
}

/// One in-progress multipart upload in a bucket listing
#[derive(Debug, Clone)]
pub struct S3MultipartUpload {
    /// Key the upload assembles into
    pub key: String,
    /// S3 upload id
    pub upload_id: String,
    /// When the upload was initiated, in whole seconds since the epoch, None
    /// if the store omitted it
    pub initiated_unix: Option<i64>,
}

/// Every prefix a multipart listing may take starts with this: the E2EE
/// keys (`e2ee_chunked/`, `e2ee_pc/`). An empty prefix (the whole bucket)
/// and the plaintext `chunked/` prefix are refused, so no caller can list
/// (and then sweep) the live plaintext uploads
pub const MULTIPART_LISTING_PREFIX: &str = "e2ee_";

/// Whether a multipart listing may run under `prefix`
pub fn multipart_listing_prefix_allowed(prefix: &str) -> bool {
    prefix.starts_with(MULTIPART_LISTING_PREFIX)
}

/// List every in-progress multipart upload under a key prefix
///
/// Refuses, with `InvalidOperation` and before any request, a prefix that
/// does not start with [`MULTIPART_LISTING_PREFIX`] (an empty one too).
///
/// MinIO matches `prefix` against whole keys only, so on the dev store a
/// directory-style prefix such as `e2ee_chunked/` lists nothing. R2 and S3
/// treat it as a true prefix.
pub async fn list_multipart_uploads_in_s3(
    bucket_id: &str,
    prefix: &str,
) -> Result<Vec<S3MultipartUpload>> {
    if !multipart_listing_prefix_allowed(prefix) {
        return Err(create_error!(InvalidOperation));
    }
    report_internal_error!(
        storage()
            .await
            .list_multipart_uploads(bucket_id, prefix)
            .await
    )
}

/// Stream an object's raw (still-encrypted) bytes
pub async fn fetch_stream_from_s3(
    bucket_id: &str,
    path: &str,
) -> Result<aws_sdk_s3::primitives::ByteStream> {
    report_internal_error!(storage().await.fetch_stream(bucket_id, path).await)
}

/// Stream an inclusive byte range of an object's raw bytes
pub async fn fetch_range_from_s3(
    bucket_id: &str,
    path: &str,
    start: u64,
    end_inclusive: u64,
) -> Result<aws_sdk_s3::primitives::ByteStream> {
    report_internal_error!(
        storage()
            .await
            .fetch_range(bucket_id, path, start, end_inclusive)
            .await
    )
}

/// Size of each part of a raw streamed upload
///
/// S3 requires every part except the last to be at least 5 MiB. One part,
/// plus the chunk being read, is the most a raw streamed upload holds at a time.
pub const RAW_STREAM_PART_SIZE: usize = 8 * 1024 * 1024;

/// The storage calls a raw streamed upload makes
#[async_trait::async_trait]
trait RawUploadTarget: Send + Sync {
    async fn create(&self, bucket_id: &str, path: &str) -> anyhow::Result<String>;

    async fn put_part(
        &self,
        bucket_id: &str,
        path: &str,
        upload_id: &str,
        part_number: i32,
        body: Vec<u8>,
    ) -> anyhow::Result<String>;

    async fn complete(
        &self,
        bucket_id: &str,
        path: &str,
        upload_id: &str,
        parts: &[(i32, String)],
    ) -> anyhow::Result<()>;

    async fn abort(&self, bucket_id: &str, path: &str, upload_id: &str) -> anyhow::Result<()>;

    async fn delete(&self, bucket_id: &str, path: &str) -> anyhow::Result<()>;
}

#[async_trait::async_trait]
impl RawUploadTarget for S3Storage<EncryptionKey> {
    async fn create(&self, bucket_id: &str, path: &str) -> anyhow::Result<String> {
        self.create_multipart(bucket_id, path).await
    }

    async fn put_part(
        &self,
        bucket_id: &str,
        path: &str,
        upload_id: &str,
        part_number: i32,
        body: Vec<u8>,
    ) -> anyhow::Result<String> {
        self.upload_part(bucket_id, path, upload_id, part_number, body)
            .await
    }

    async fn complete(
        &self,
        bucket_id: &str,
        path: &str,
        upload_id: &str,
        parts: &[(i32, String)],
    ) -> anyhow::Result<()> {
        self.complete_multipart(bucket_id, path, upload_id, parts)
            .await
    }

    async fn abort(&self, bucket_id: &str, path: &str, upload_id: &str) -> anyhow::Result<()> {
        self.abort_multipart(bucket_id, path, upload_id).await
    }

    async fn delete(&self, bucket_id: &str, path: &str) -> anyhow::Result<()> {
        self.delete_file(bucket_id, path).await
    }
}

/// Stream raw bytes into an object: no at-rest encryption, no whole-buffer read
///
/// The stream must yield exactly `declared_len` bytes, and `declared_len` must
/// be within `max_len`. Bytes are counted as they arrive, so nothing past
/// `declared_len` is buffered or sent on, and at most one part of
/// [`RAW_STREAM_PART_SIZE`] bytes is held at a time.
///
/// - `FileTooSmall`: `declared_len` is 0, or the stream ended early
/// - `FileTooLarge`: `declared_len` is over `max_len` (`max` = `max_len`), or
///   the stream ran past `declared_len` (`max` = `declared_len`)
/// - an `Err` from the stream is returned as it is
/// - `InternalError`: the store failed
///
/// The object only appears once every byte has arrived. On any failure the
/// upload is aborted, and the object is deleted if it may have been written,
/// so nothing is left at `path`. `path` must not name an existing object.
///
/// Nothing is opened on the store until the stream has yielded its first
/// non-empty chunk: a stream that ends, or fails, before any byte never
/// reaches the store.
///
/// The returned future must be driven to completion. Do not drop it, cancel
/// it, or wrap it in a timeout: the abort runs inside the future, so dropping
/// it mid-flight skips the abort and leaves the parts sent so far on the
/// store until its stale-upload expiry. To enforce a deadline, make `stream`
/// yield an `Err`, which takes the normal abort path.
pub async fn upload_raw_stream_to_s3<S, B>(
    bucket_id: &str,
    path: &str,
    stream: S,
    declared_len: u64,
    max_len: u64,
) -> Result<()>
where
    S: Stream<Item = Result<B>>,
    B: AsRef<[u8]>,
{
    upload_raw_stream(
        &storage().await,
        bucket_id,
        path,
        stream,
        declared_len,
        max_len,
        RAW_STREAM_PART_SIZE,
    )
    .await
}

async fn upload_raw_stream<T, S, B>(
    target: &T,
    bucket_id: &str,
    path: &str,
    stream: S,
    declared_len: u64,
    max_len: u64,
    part_size: usize,
) -> Result<()>
where
    T: RawUploadTarget,
    S: Stream<Item = Result<B>>,
    B: AsRef<[u8]>,
{
    if declared_len == 0 {
        return Err(create_error!(FileTooSmall));
    }

    if declared_len > max_len {
        return Err(create_error!(FileTooLarge {
            max: usize::try_from(max_len).unwrap_or(usize::MAX)
        }));
    }

    futures::pin_mut!(stream);

    // The upload is only opened once a byte has arrived, so a request that
    // declares a length and then sends nothing leaves nothing to abort
    let first = loop {
        match stream.next().await {
            Some(Ok(chunk)) if chunk.as_ref().is_empty() => continue,
            Some(Ok(chunk)) => break chunk,
            Some(Err(error)) => return Err(error),
            None => return Err(create_error!(FileTooSmall)),
        }
    };

    let upload_id = report_internal_error!(target.create(bucket_id, path).await)?;

    let first: Result<B> = Ok(first);
    let stream = futures::stream::once(futures::future::ready(first)).chain(stream);

    let parts = match send_raw_parts(
        target,
        bucket_id,
        path,
        &upload_id,
        stream,
        declared_len,
        part_size,
    )
    .await
    {
        Ok(parts) => parts,
        Err(error) => {
            // Nothing was assembled, so dropping the parts is enough
            abort_raw_upload(target, bucket_id, path, &upload_id).await;
            return Err(error);
        }
    };

    if let Err(error) =
        report_internal_error!(target.complete(bucket_id, path, &upload_id, &parts).await)
    {
        // The store may have assembled the object before the call failed
        abort_raw_upload(target, bucket_id, path, &upload_id).await;
        if let Err(delete_error) = target.delete(bucket_id, path).await {
            tracing::error!("failed to delete raw upload at {path} in {bucket_id}: {delete_error}");
        }

        return Err(error);
    }

    Ok(())
}

/// Read the stream into parts and send each one as it fills
async fn send_raw_parts<T, S, B>(
    target: &T,
    bucket_id: &str,
    path: &str,
    upload_id: &str,
    stream: S,
    declared_len: u64,
    part_size: usize,
) -> Result<Vec<(i32, String)>>
where
    T: RawUploadTarget,
    S: Stream<Item = Result<B>>,
    B: AsRef<[u8]>,
{
    futures::pin_mut!(stream);

    let mut parts: Vec<(i32, String)> = Vec::new();
    let mut part = Vec::with_capacity(raw_part_capacity(declared_len, part_size));
    let mut received: u64 = 0;
    let mut sent: u64 = 0;

    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let mut rest = chunk.as_ref();

        // Checked before the chunk is kept: this is the size cap, as
        // `declared_len` is already within `max_len`
        received = received.saturating_add(rest.len() as u64);
        if received > declared_len {
            return Err(create_error!(FileTooLarge {
                max: usize::try_from(declared_len).unwrap_or(usize::MAX)
            }));
        }

        while !rest.is_empty() {
            let take = usize::min(part_size - part.len(), rest.len());
            part.extend_from_slice(&rest[..take]);
            rest = &rest[take..];

            if part.len() == part_size {
                let body = std::mem::take(&mut part);
                send_raw_part(target, bucket_id, path, upload_id, &mut parts, body).await?;

                sent += part_size as u64;
                part = Vec::with_capacity(raw_part_capacity(declared_len - sent, part_size));
            }
        }
    }

    if received < declared_len {
        return Err(create_error!(FileTooSmall));
    }

    if !part.is_empty() {
        send_raw_part(target, bucket_id, path, upload_id, &mut parts, part).await?;
    }

    Ok(parts)
}

/// Send one part and record its `(part_number, etag)`
async fn send_raw_part<T: RawUploadTarget>(
    target: &T,
    bucket_id: &str,
    path: &str,
    upload_id: &str,
    parts: &mut Vec<(i32, String)>,
    body: Vec<u8>,
) -> Result<()> {
    // S3 part numbers are 1-based
    let part_number = parts.len() as i32 + 1;
    let e_tag = report_internal_error!(
        target
            .put_part(bucket_id, path, upload_id, part_number, body)
            .await
    )?;
    parts.push((part_number, e_tag));

    Ok(())
}

/// Abort a raw upload; a failure is logged, the caller keeps its own error
async fn abort_raw_upload<T: RawUploadTarget>(
    target: &T,
    bucket_id: &str,
    path: &str,
    upload_id: &str,
) {
    if let Err(abort_error) = target.abort(bucket_id, path, upload_id).await {
        tracing::error!("failed to abort raw upload at {path} in {bucket_id}: {abort_error}");
    }
}

/// Buffer size for the next part: never more than is still expected
fn raw_part_capacity(remaining: u64, part_size: usize) -> usize {
    usize::try_from(remaining).map_or(part_size, |remaining| remaining.min(part_size))
}

/// Idempotently apply the abort-incomplete-multipart lifecycle rule to a bucket
pub async fn ensure_bucket_lifecycle(bucket_id: &str) -> Result<()> {
    report_internal_error!(storage().await.ensure_bucket_lifecycle(bucket_id).await)
}

/// Determine size of image at temp file
pub fn image_size(f: &NamedTempFile) -> Option<(usize, usize)> {
    let media = MediaImpl::new(Files {
        blocked_mime_types: Default::default(),
        clamd_host: Default::default(),
        decrypt_keys: Default::default(),
        encryption_key: Default::default(),
        encryption_key_id: "legacy".to_string(),
        limit: FilesLimit {
            max_mega_pixels: 0,
            max_pixel_side: 0,
            min_file_size: 0,
            min_resolution: [0, 0],
        },
        preview: Default::default(),
        require_rotated_key: false,
        s3: FilesS3 {
            access_key_id: Default::default(),
            default_bucket: Default::default(),
            endpoint: Default::default(),
            path_style_buckets: Default::default(),
            region: Default::default(),
            secret_access_key: Default::default(),
        },
        scan_mime_types: Default::default(),
        webp_quality: Default::default(),
    });

    media.image_size(f)
}

/// Determine size of image with buffer
pub fn image_size_vec(v: &[u8], mime: &str) -> Option<(usize, usize)> {
    let media = MediaImpl::new(Files {
        blocked_mime_types: Default::default(),
        clamd_host: Default::default(),
        decrypt_keys: Default::default(),
        encryption_key: Default::default(),
        encryption_key_id: "legacy".to_string(),
        limit: FilesLimit {
            max_mega_pixels: 0,
            max_pixel_side: 0,
            min_file_size: 0,
            min_resolution: [0, 0],
        },
        preview: Default::default(),
        require_rotated_key: false,
        s3: FilesS3 {
            access_key_id: Default::default(),
            default_bucket: Default::default(),
            endpoint: Default::default(),
            path_style_buckets: Default::default(),
            region: Default::default(),
            secret_access_key: Default::default(),
        },
        scan_mime_types: Default::default(),
        webp_quality: Default::default(),
    });

    media.image_size_vec(v, mime)
}

/// Check whether an image file contains animation data
pub fn is_animated(f: &NamedTempFile, mime: &str) -> Option<bool> {
    let media = MediaImpl::new(Files {
        blocked_mime_types: Default::default(),
        clamd_host: Default::default(),
        decrypt_keys: Default::default(),
        encryption_key: Default::default(),
        encryption_key_id: "legacy".to_string(),
        limit: FilesLimit {
            max_mega_pixels: 0,
            max_pixel_side: 0,
            min_file_size: 0,
            min_resolution: [0, 0],
        },
        preview: Default::default(),
        require_rotated_key: false,
        s3: FilesS3 {
            access_key_id: Default::default(),
            default_bucket: Default::default(),
            endpoint: Default::default(),
            path_style_buckets: Default::default(),
            region: Default::default(),
            secret_access_key: Default::default(),
        },
        scan_mime_types: Default::default(),
        webp_quality: Default::default(),
    });

    media.is_animated(f, mime)
}

/// Determine size of video at temp file
pub fn video_size(f: &NamedTempFile) -> Option<(i64, i64)> {
    let media = MediaImpl::new(Files {
        blocked_mime_types: Default::default(),
        clamd_host: Default::default(),
        decrypt_keys: Default::default(),
        encryption_key: Default::default(),
        encryption_key_id: "legacy".to_string(),
        limit: FilesLimit {
            max_mega_pixels: 0,
            max_pixel_side: 0,
            min_file_size: 0,
            min_resolution: [0, 0],
        },
        preview: Default::default(),
        require_rotated_key: false,
        s3: FilesS3 {
            access_key_id: Default::default(),
            default_bucket: Default::default(),
            endpoint: Default::default(),
            path_style_buckets: Default::default(),
            region: Default::default(),
            secret_access_key: Default::default(),
        },
        scan_mime_types: Default::default(),
        webp_quality: Default::default(),
    });

    media.video_size(f)
}

/// Decode image from reader
pub fn decode_image<R: Read + BufRead + Seek>(reader: &mut R, mime: &str) -> Result<DynamicImage> {
    let media = MediaImpl::new(Files {
        blocked_mime_types: Default::default(),
        clamd_host: Default::default(),
        decrypt_keys: Default::default(),
        encryption_key: Default::default(),
        encryption_key_id: "legacy".to_string(),
        limit: FilesLimit {
            max_mega_pixels: 0,
            max_pixel_side: 0,
            min_file_size: 0,
            min_resolution: [0, 0],
        },
        preview: Default::default(),
        require_rotated_key: false,
        s3: FilesS3 {
            access_key_id: Default::default(),
            default_bucket: Default::default(),
            endpoint: Default::default(),
            path_style_buckets: Default::default(),
            region: Default::default(),
            secret_access_key: Default::default(),
        },
        scan_mime_types: Default::default(),
        webp_quality: Default::default(),
    });

    report_internal_error!(media.decode_image(reader, mime))
}

/// Check whether given reader has a valid image
pub fn is_valid_image<R: Read + BufRead + Seek>(reader: &mut R, mime: &str) -> bool {
    let media = MediaImpl::new(Files {
        blocked_mime_types: Default::default(),
        clamd_host: Default::default(),
        decrypt_keys: Default::default(),
        encryption_key: Default::default(),
        encryption_key_id: "legacy".to_string(),
        limit: FilesLimit {
            max_mega_pixels: 0,
            max_pixel_side: 0,
            min_file_size: 0,
            min_resolution: [0, 0],
        },
        preview: Default::default(),
        require_rotated_key: false,
        s3: FilesS3 {
            access_key_id: Default::default(),
            default_bucket: Default::default(),
            endpoint: Default::default(),
            path_style_buckets: Default::default(),
            region: Default::default(),
            secret_access_key: Default::default(),
        },
        scan_mime_types: Default::default(),
        webp_quality: Default::default(),
    });

    media.is_valid_image(reader, mime)
}

/// Create thumbnail from given image
pub async fn create_thumbnail(image: DynamicImage, tag: &str) -> Vec<u8> {
    let media = MediaImpl::from_config().await;
    media.create_thumbnail(image, tag)
}

#[cfg(test)]
mod raw_stream_tests {
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::sync::Mutex;

    use futures::executor::block_on;
    use futures::stream;
    use revolt_result::{Error, ErrorType};

    use super::*;

    const BUCKET: &str = "bucket";
    const PATH: &str = "e2ee_pc/channel/blob";

    /// In-memory stand-in for the store's multipart calls
    #[derive(Default)]
    struct MemoryTarget {
        state: Mutex<MemoryState>,
    }

    #[derive(Default)]
    struct MemoryState {
        open: HashMap<String, Vec<(i32, Vec<u8>)>>,
        objects: HashMap<String, Vec<u8>>,
        part_sizes: Vec<usize>,
        creates: usize,
        aborts: usize,
        deletes: usize,
        /// Refuse this part number
        fail_part: Option<i32>,
        /// Assemble the object, then report a failure
        fail_complete: bool,
    }

    #[async_trait::async_trait]
    impl RawUploadTarget for MemoryTarget {
        async fn create(&self, _bucket_id: &str, _path: &str) -> anyhow::Result<String> {
            let mut state = self.state.lock().unwrap();
            state.creates += 1;
            let upload_id = format!("upload-{}", state.creates);
            state.open.insert(upload_id.clone(), Vec::new());
            Ok(upload_id)
        }

        async fn put_part(
            &self,
            _bucket_id: &str,
            _path: &str,
            upload_id: &str,
            part_number: i32,
            body: Vec<u8>,
        ) -> anyhow::Result<String> {
            let mut state = self.state.lock().unwrap();
            if state.fail_part == Some(part_number) {
                anyhow::bail!("part {part_number} refused");
            }

            state.part_sizes.push(body.len());
            state
                .open
                .get_mut(upload_id)
                .ok_or_else(|| anyhow::anyhow!("no such upload"))?
                .push((part_number, body));
            Ok(format!("etag-{part_number}"))
        }

        async fn complete(
            &self,
            _bucket_id: &str,
            path: &str,
            upload_id: &str,
            parts: &[(i32, String)],
        ) -> anyhow::Result<()> {
            let mut state = self.state.lock().unwrap();
            let stored = state
                .open
                .remove(upload_id)
                .ok_or_else(|| anyhow::anyhow!("no such upload"))?;

            let mut object = Vec::new();
            for (part_number, e_tag) in parts {
                anyhow::ensure!(e_tag == &format!("etag-{part_number}"), "wrong etag");
                let (_, body) = stored
                    .iter()
                    .find(|(stored_number, _)| stored_number == part_number)
                    .ok_or_else(|| anyhow::anyhow!("no such part"))?;
                object.extend_from_slice(body);
            }
            anyhow::ensure!(parts.len() == stored.len(), "part count differs");

            state.objects.insert(path.to_owned(), object);
            if state.fail_complete {
                anyhow::bail!("complete timed out");
            }

            Ok(())
        }

        async fn abort(
            &self,
            _bucket_id: &str,
            _path: &str,
            upload_id: &str,
        ) -> anyhow::Result<()> {
            let mut state = self.state.lock().unwrap();
            state.aborts += 1;
            state.open.remove(upload_id);
            Ok(())
        }

        async fn delete(&self, _bucket_id: &str, path: &str) -> anyhow::Result<()> {
            let mut state = self.state.lock().unwrap();
            state.deletes += 1;
            state.objects.remove(path);
            Ok(())
        }
    }

    /// Run an upload with 4-byte parts; returns the result and how many
    /// chunks were pulled from the stream
    fn run(
        target: &MemoryTarget,
        chunks: Vec<Result<Vec<u8>>>,
        declared_len: u64,
        max_len: u64,
    ) -> (Result<()>, usize) {
        let pulled = Cell::new(0);
        let chunks = stream::iter(chunks).inspect(|_| pulled.set(pulled.get() + 1));
        let result = block_on(upload_raw_stream(
            target,
            BUCKET,
            PATH,
            chunks,
            declared_len,
            max_len,
            4,
        ));

        (result, pulled.get())
    }

    fn ok_chunks(chunks: &[&[u8]]) -> Vec<Result<Vec<u8>>> {
        chunks.iter().map(|chunk| Ok(chunk.to_vec())).collect()
    }

    fn error_type(result: Result<()>) -> ErrorType {
        result.expect_err("upload should be refused").error_type
    }

    /// Nothing stored and no upload left open
    fn assert_nothing_left(target: &MemoryTarget) {
        let state = target.state.lock().unwrap();
        assert!(state.objects.is_empty(), "an object was left behind");
        assert!(state.open.is_empty(), "an upload was left open");
    }

    /// No call of any kind reached the store
    fn assert_store_untouched(target: &MemoryTarget) {
        let state = target.state.lock().unwrap();
        assert_eq!(
            (state.creates, state.aborts, state.deletes),
            (0, 0, 0),
            "the store was called"
        );
        assert!(state.part_sizes.is_empty(), "a part was sent");
        assert!(state.open.is_empty(), "an upload was left open");
        assert!(state.objects.is_empty(), "an object was left behind");
    }

    #[test]
    fn exact_length_is_stored_part_by_part() {
        let target = MemoryTarget::default();
        let chunks = ok_chunks(&[b"a", b"", b"bcdefgh", b"ijk"]);

        let (result, pulled) = run(&target, chunks, 11, 11);
        result.unwrap();
        assert_eq!(pulled, 4);

        let state = target.state.lock().unwrap();
        assert_eq!(state.objects.get(PATH).unwrap(), b"abcdefghijk");
        assert_eq!(state.part_sizes, vec![4, 4, 3]);
        assert!(state.open.is_empty());
        assert_eq!((state.creates, state.aborts, state.deletes), (1, 0, 0));
    }

    #[test]
    fn whole_parts_send_no_empty_tail() {
        let target = MemoryTarget::default();

        let (result, _) = run(&target, ok_chunks(&[b"abcdefgh"]), 8, 100);
        result.unwrap();

        let state = target.state.lock().unwrap();
        assert_eq!(state.objects.get(PATH).unwrap(), b"abcdefgh");
        assert_eq!(state.part_sizes, vec![4, 4]);
    }

    #[test]
    fn overrun_stops_reading_and_leaves_nothing() {
        let target = MemoryTarget::default();
        // 4 + 3 = 7 bytes against a declared 6: refused at the second chunk
        let chunks = ok_chunks(&[b"abcd", b"efg", b"hijkl", b"mnopq"]);

        let (result, pulled) = run(&target, chunks, 6, 100);
        assert!(matches!(
            error_type(result),
            ErrorType::FileTooLarge { max: 6 }
        ));
        assert_eq!(pulled, 2, "kept reading past the overrun");

        assert_nothing_left(&target);
        let state = target.state.lock().unwrap();
        // The first part had gone out; the abort dropped it
        assert_eq!(state.part_sizes, vec![4]);
        assert_eq!((state.aborts, state.deletes), (1, 0));
    }

    #[test]
    fn declared_length_over_the_cap_never_reaches_the_store() {
        let target = MemoryTarget::default();

        let (result, pulled) = run(&target, ok_chunks(&[b"abcd"]), 101, 100);
        assert!(matches!(
            error_type(result),
            ErrorType::FileTooLarge { max: 100 }
        ));
        assert_eq!(pulled, 0);
        assert_eq!(target.state.lock().unwrap().creates, 0);
    }

    #[test]
    fn short_stream_is_refused_and_leaves_nothing() {
        let target = MemoryTarget::default();

        let (result, _) = run(&target, ok_chunks(&[b"abcd", b"efg"]), 10, 100);
        assert!(matches!(error_type(result), ErrorType::FileTooSmall));

        assert_nothing_left(&target);
        assert_eq!(target.state.lock().unwrap().aborts, 1);
    }

    #[test]
    fn empty_declared_length_never_reaches_the_store() {
        let target = MemoryTarget::default();

        let (result, pulled) = run(&target, ok_chunks(&[]), 0, 100);
        assert!(matches!(error_type(result), ErrorType::FileTooSmall));
        assert_eq!(pulled, 0);
        assert_eq!(target.state.lock().unwrap().creates, 0);
    }

    #[test]
    fn stream_error_is_returned_and_leaves_nothing() {
        let target = MemoryTarget::default();
        let failure: Error = create_error!(PayloadTooLarge);
        let chunks = vec![Ok(b"abcd".to_vec()), Err(failure), Ok(b"ef".to_vec())];

        let (result, pulled) = run(&target, chunks, 6, 100);
        assert!(matches!(error_type(result), ErrorType::PayloadTooLarge));
        assert_eq!(pulled, 2);

        assert_nothing_left(&target);
        assert_eq!(target.state.lock().unwrap().aborts, 1);
    }

    #[test]
    fn stream_that_ends_at_once_never_reaches_the_store() {
        let target = MemoryTarget::default();

        let (result, pulled) = run(&target, ok_chunks(&[]), 4, 100);
        assert!(matches!(error_type(result), ErrorType::FileTooSmall));
        assert_eq!(pulled, 0);

        assert_store_untouched(&target);
    }

    #[test]
    fn empty_chunks_alone_never_reach_the_store() {
        let target = MemoryTarget::default();

        let (result, pulled) = run(&target, ok_chunks(&[b"", b"", b""]), 4, 100);
        assert!(matches!(error_type(result), ErrorType::FileTooSmall));
        assert_eq!(pulled, 3);

        assert_store_untouched(&target);
    }

    #[test]
    fn stream_error_before_any_byte_never_reaches_the_store() {
        let target = MemoryTarget::default();
        let failure: Error = create_error!(PayloadTooLarge);
        let chunks = vec![Ok(Vec::new()), Err(failure), Ok(b"abcd".to_vec())];

        let (result, pulled) = run(&target, chunks, 4, 100);
        assert!(matches!(error_type(result), ErrorType::PayloadTooLarge));
        assert_eq!(pulled, 2, "kept reading past the error");

        assert_store_untouched(&target);
    }

    #[test]
    fn stream_error_after_some_bytes_aborts_exactly_once() {
        let target = MemoryTarget::default();
        let failure: Error = create_error!(PayloadTooLarge);
        // Two bytes: less than a part, so nothing has been sent when it fails
        let chunks = vec![Ok(b"ab".to_vec()), Err(failure), Ok(b"cdef".to_vec())];

        let (result, pulled) = run(&target, chunks, 6, 100);
        assert!(matches!(error_type(result), ErrorType::PayloadTooLarge));
        assert_eq!(pulled, 2);

        assert_nothing_left(&target);
        let state = target.state.lock().unwrap();
        assert!(state.part_sizes.is_empty());
        assert_eq!((state.creates, state.aborts, state.deletes), (1, 1, 0));
    }

    #[test]
    fn leading_empty_chunks_open_one_upload_and_store_every_byte() {
        let target = MemoryTarget::default();
        let chunks = ok_chunks(&[b"", b"", b"abcde", b"", b"f"]);

        let (result, pulled) = run(&target, chunks, 6, 6);
        result.unwrap();
        assert_eq!(pulled, 5);

        let state = target.state.lock().unwrap();
        assert_eq!(state.objects.get(PATH).unwrap(), b"abcdef");
        assert_eq!(state.part_sizes, vec![4, 2]);
        assert!(state.open.is_empty());
        assert_eq!((state.creates, state.aborts, state.deletes), (1, 0, 0));
    }

    #[test]
    fn failed_part_aborts_the_upload() {
        let target = MemoryTarget::default();
        target.state.lock().unwrap().fail_part = Some(2);

        let (result, _) = run(&target, ok_chunks(&[b"abcdefghij"]), 10, 100);
        assert!(matches!(error_type(result), ErrorType::InternalError));

        assert_nothing_left(&target);
        assert_eq!(target.state.lock().unwrap().aborts, 1);
    }

    #[test]
    fn failed_complete_deletes_an_object_that_landed() {
        let target = MemoryTarget::default();
        target.state.lock().unwrap().fail_complete = true;

        let (result, _) = run(&target, ok_chunks(&[b"abcdef"]), 6, 100);
        assert!(matches!(error_type(result), ErrorType::InternalError));

        assert_nothing_left(&target);
        let state = target.state.lock().unwrap();
        assert_eq!((state.aborts, state.deletes), (1, 1));
    }
}

/// Against the dev compose MinIO. MinIO matches a ListMultipartUploads prefix
/// against whole keys only, so every listing here names an exact key.
#[cfg(test)]
mod multipart_listing_tests {
    use std::collections::BTreeSet;
    use std::future::Future;
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    /// The scratch bucket the S3-backed tests use; never the prod one
    const TEST_BUCKET: &str = "autumn-upload-tests";

    /// The dev store's key (`compose.yml`)
    const DEV_KEY_ID: &str = "minioautumn";

    /// Refuse to run against anything but the local dev store
    async fn check_store() {
        let s3 = revolt_config::config().await.files.s3;
        let local = ["http://127.0.0.1:", "http://localhost:", "http://[::1]:"]
            .iter()
            .any(|origin| s3.endpoint.starts_with(origin));
        assert!(local, "endpoint {:?} is not local", s3.endpoint);
        assert_eq!(
            s3.access_key_id, DEV_KEY_ID,
            "the store key is not the dev one"
        );
    }

    async fn ensure_bucket() {
        // Already-exists is fine
        let _ = storage().await.create_bucket(TEST_BUCKET).await;
    }

    /// The uploads a test opened
    #[derive(Clone, Default)]
    struct Opened(Arc<Mutex<Vec<(String, String)>>>);

    impl Opened {
        async fn open(&self, key: &str) -> String {
            let upload_id = create_multipart_in_s3(TEST_BUCKET, key)
                .await
                .expect("create multipart upload");
            self.0
                .lock()
                .unwrap()
                .push((key.to_owned(), upload_id.clone()));
            upload_id
        }

        fn all(&self) -> Vec<(String, String)> {
            self.0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
        }
    }

    /// Run a test body with a fresh key root, then abort every upload it
    /// opened, even if the body panicked, and prove none is left
    async fn with_uploads<F, Fut>(test: F)
    where
        F: FnOnce(Opened, String) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        check_store().await;
        ensure_bucket().await;

        let opened = Opened::default();
        // Under `e2ee_`, so the listings go through the public guard
        let root = format!("e2ee_files-tests/{}", uuid::Uuid::new_v4());
        let outcome = tokio::spawn(test(opened.clone(), root)).await;

        let all = opened.all();
        for (key, upload_id) in &all {
            abort_multipart_in_s3(TEST_BUCKET, key, upload_id)
                .await
                .expect("abort a test upload");
        }

        if let Err(error) = outcome {
            std::panic::resume_unwind(error.into_panic());
        }

        let keys: BTreeSet<&str> = all.iter().map(|(key, _)| key.as_str()).collect();
        for key in keys {
            let left = list_multipart_uploads_in_s3(TEST_BUCKET, key)
                .await
                .expect("list after cleanup");
            assert!(left.is_empty(), "uploads left at {key}: {left:?}");
        }
    }

    fn ids(uploads: &[S3MultipartUpload]) -> BTreeSet<String> {
        uploads
            .iter()
            .map(|upload| upload.upload_id.clone())
            .collect()
    }

    fn now_unix() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs() as i64
    }

    /// No store needed: the guard answers before any request. The bucket
    /// is one the store would never list, so a guard that let a prefix
    /// through would fail here on the request instead of passing
    #[test]
    fn listing_refuses_any_prefix_outside_e2ee() {
        for refused in [
            "",
            "chunked/",
            "chunked/e2ee_x",
            "e2ee",
            "E2EE_chunked/",
            "/e2ee_pc/",
        ] {
            assert!(!multipart_listing_prefix_allowed(refused), "{refused:?}");
            let listed = futures::executor::block_on(list_multipart_uploads_in_s3(
                "no-such-bucket-guard-test",
                refused,
            ));
            let error = listed.expect_err(refused);
            assert!(
                matches!(error.error_type, revolt_result::ErrorType::InvalidOperation),
                "{refused:?}: {error:?}"
            );
        }
        for allowed in [
            "e2ee_chunked/",
            "e2ee_pc/",
            "e2ee_chunked/01ARZ3NDEKTSV4RRFFQ69G5FAV",
        ] {
            assert!(multipart_listing_prefix_allowed(allowed), "{allowed:?}");
        }
    }

    #[tokio::test]
    async fn lists_only_under_prefix() {
        with_uploads(|opened, root| async move {
            let key = format!("{root}/e2ee_chunked/x");
            let mut expected = BTreeSet::new();
            for _ in 0..3 {
                expected.insert(opened.open(&key).await);
            }
            // A sibling key and the same name under another prefix
            opened.open(&format!("{root}/e2ee_chunked/y")).await;
            opened.open(&format!("{root}/chunked/x")).await;

            let listed = list_multipart_uploads_in_s3(TEST_BUCKET, &key)
                .await
                .expect("list");
            assert_eq!(ids(&listed), expected);
            assert_eq!(listed.len(), expected.len(), "an upload was listed twice");
            assert!(listed.iter().all(|upload| upload.key == key));

            // One upload per page: three pages, each started from the
            // markers the last one returned
            let paged = storage()
                .await
                .list_multipart_uploads_paged(TEST_BUCKET, &key, Some(1))
                .await
                .expect("paged list");
            assert_eq!(ids(&paged), expected);
            assert_eq!(paged.len(), expected.len(), "an upload was listed twice");
        })
        .await;
    }

    #[tokio::test]
    async fn reports_initiated_time() {
        with_uploads(|opened, root| async move {
            let key = format!("{root}/e2ee_chunked/x");
            let before = now_unix();
            let upload_id = opened.open(&key).await;
            let after = now_unix();

            let listed = list_multipart_uploads_in_s3(TEST_BUCKET, &key)
                .await
                .expect("list");
            let upload = listed
                .iter()
                .find(|upload| upload.upload_id == upload_id)
                .expect("the upload is listed");

            let initiated = upload.initiated_unix.expect("an initiated time");
            // A minute of slack for the store's clock
            assert!(
                (before - 60..=after + 60).contains(&initiated),
                "initiated {initiated} is outside {before}..={after}"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn aborted_upload_disappears() {
        with_uploads(|opened, root| async move {
            let key = format!("{root}/e2ee_chunked/x");
            let aborted = opened.open(&key).await;
            let kept = opened.open(&key).await;

            let listed = list_multipart_uploads_in_s3(TEST_BUCKET, &key)
                .await
                .expect("list");
            assert_eq!(
                ids(&listed),
                BTreeSet::from([aborted.clone(), kept.clone()])
            );

            abort_multipart_in_s3(TEST_BUCKET, &key, &aborted)
                .await
                .expect("abort");

            let listed = list_multipart_uploads_in_s3(TEST_BUCKET, &key)
                .await
                .expect("list");
            assert_eq!(ids(&listed), BTreeSet::from([kept]));
        })
        .await;
    }
}
