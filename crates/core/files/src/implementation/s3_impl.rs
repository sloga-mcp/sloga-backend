use std::collections::HashSet;
use std::io::Write;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use aws_sdk_s3::{
    config::{
        interceptors::BeforeDeserializationInterceptorContextRef, ConfigBag, Credentials,
        Intercept, Region, RuntimeComponents,
    },
    error::{BoxError, SdkError},
    primitives::{ByteStream, DateTime, DateTimeFormat},
    types::{
        AbortIncompleteMultipartUpload, BucketLifecycleConfiguration, CompletedMultipartUpload,
        CompletedPart, ExpirationStatus, LifecycleRule, LifecycleRuleFilter, Part,
    },
    Client, Config,
};
use futures::{stream, StreamExt, TryStreamExt};
use revolt_config::FilesS3;

use crate::{EncryptionRepository, FileStorageRepository};

/// Days after initiation before the bucket lifecycle rule aborts an incomplete
/// multipart upload.
///
/// This is the *last-line* backstop behind the `UploadSession` TTL sweep —
/// it MUST stay strictly longer than the 48 h session TTL, or MinIO will abort
/// still-active resumable uploads out from under their sessions.
pub const LIFECYCLE_ABORT_DAYS: i32 = 3;

/// Objects at or below this size are sent as a single PUT
///
/// Multipart has a fixed round-trip cost (create + complete), so it only pays
/// off once there is enough data to overlap several parts.
const MULTIPART_THRESHOLD: usize = 16 * 1024 * 1024;

/// Size of each part in a multipart upload
///
/// S3 requires every part except the last to be at least 5 MiB.
const MULTIPART_PART_SIZE: usize = 16 * 1024 * 1024;

/// How many parts to keep in flight at once
const MULTIPART_CONCURRENCY: usize = 4;

/// Most ListObjectsV2 pages one listing may take before it gives up
///
/// At the default 1000 keys per page this is 100M objects; anything past it
/// is an endpoint that keeps handing back continuation tokens.
const MAX_LIST_PAGES: usize = 100_000;

/// Where the next ListMultipartUploads page starts: `(key-marker, upload-id-marker)`
type UploadMarker = (Option<String>, Option<String>);

/// The marker for the next ListMultipartUploads page, or `None` once the
/// listing is complete
///
/// An explicit `IsTruncated` of `false` is authoritative; otherwise a marker
/// means there is another page. MinIO leaves `NextKeyMarker` empty on a
/// truncated page and only fills `NextUploadIdMarker` (seen 2026-12-11), so
/// the key marker then falls back to the last key listed, which is what S3
/// defines `NextKeyMarker` to be. Fails on a truncated page with no marker,
/// or a marker already in `seen` (every marker this listing has followed,
/// so a cycle of any length fails, not only an immediate repeat). A marker
/// it returns is added to `seen`.
fn next_upload_marker(
    bucket_id: &str,
    is_truncated: Option<bool>,
    next_key_marker: Option<&str>,
    next_upload_id_marker: Option<&str>,
    last_listed_key: Option<&str>,
    seen: &mut HashSet<UploadMarker>,
) -> anyhow::Result<Option<UploadMarker>> {
    let present = |value: Option<&str>| value.filter(|value| !value.is_empty()).map(str::to_owned);

    let upload_id_marker = present(next_upload_id_marker);
    let key_marker = present(next_key_marker).or_else(|| {
        upload_id_marker
            .as_ref()
            .and_then(|_| present(last_listed_key))
    });

    let next = match (key_marker, upload_id_marker) {
        (None, None) => None,
        marker => Some(marker),
    };

    match (is_truncated, next) {
        (Some(false), _) | (None, None) => Ok(None),
        (Some(true), None) => anyhow::bail!(
            "failed to list multipart uploads in {bucket_id}: truncated page with no marker"
        ),
        (_, Some(next)) => {
            if !seen.insert(next.clone()) {
                anyhow::bail!("failed to list multipart uploads in {bucket_id}: marker repeated")
            }
            Ok(Some(next))
        }
    }
}

/// Most ListParts pages one listing may take before it gives up
///
/// An upload holds at most 10,000 parts, so this is every part on a page of
/// its own.
const MAX_PART_PAGES: usize = 10_001;

/// S3 part numbers run from 1 to this
const MAX_PART_NUMBER: i32 = 10_000;

/// The marker for the next ListParts page, or `None` once the listing is
/// complete
///
/// An explicit `IsTruncated` of `false` is authoritative (MinIO then sends a
/// `NextPartNumberMarker` of `0`, seen 2026-12-14); otherwise a marker means
/// there is another page. Fails on a truncated page with no marker, or a
/// marker already in `seen`. A marker it returns is added to `seen`.
fn next_part_marker(
    bucket_id: &str,
    is_truncated: Option<bool>,
    next_part_number_marker: Option<&str>,
    seen: &mut HashSet<String>,
) -> anyhow::Result<Option<String>> {
    let next = next_part_number_marker
        .filter(|marker| !marker.is_empty())
        .map(str::to_owned);

    match (is_truncated, next) {
        (Some(false), _) | (None, None) => Ok(None),
        (Some(true), None) => {
            anyhow::bail!("failed to list parts in {bucket_id}: truncated page with no marker")
        }
        (_, Some(next)) => {
            if !seen.insert(next.clone()) {
                anyhow::bail!("failed to list parts in {bucket_id}: marker repeated")
            }
            Ok(Some(next))
        }
    }
}

/// One listed part; fails if the store left out its number, size or ETag
fn listed_part(part: &Part, bucket_id: &str, path: &str) -> anyhow::Result<crate::S3Part> {
    let part_number = part
        .part_number()
        .with_context(|| format!("S3 listed a part with no number at {path} in {bucket_id}"))?;
    let size = part.size().with_context(|| {
        format!("S3 listed part {part_number} with no size at {path} in {bucket_id}")
    })?;
    let raw_e_tag = part.e_tag().with_context(|| {
        format!("S3 listed part {part_number} with no e_tag at {path} in {bucket_id}")
    })?;

    Ok(crate::S3Part {
        part_number,
        size,
        e_tag: crate::normalize_etag(raw_e_tag).to_owned(),
        raw_e_tag: raw_e_tag.to_owned(),
    })
}

/// Keeps the `Date` header of one answer; `HeadObjectOutput` has no field for it
#[derive(Debug)]
struct StoreDate(Arc<Mutex<Option<String>>>);

impl Intercept for StoreDate {
    fn name(&self) -> &'static str {
        "StoreDate"
    }

    fn read_before_deserialization(
        &self,
        context: &BeforeDeserializationInterceptorContextRef<'_>,
        _runtime_components: &RuntimeComponents,
        _cfg: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        if let Some(date) = context.response().headers().get("date") {
            if let Ok(mut slot) = self.0.lock() {
                *slot = Some(date.to_owned());
            }
        }

        Ok(())
    }
}

pub struct S3Storage<ER: EncryptionRepository> {
    client: Client,
    encryption: ER,
}

impl<ER: EncryptionRepository> S3Storage<ER> {
    pub async fn from_config(encryption: ER) -> S3Storage<ER> {
        S3Storage::new(encryption, revolt_config::config().await.files.s3)
    }

    pub fn new(encryption: ER, s3_config: FilesS3) -> S3Storage<ER> {
        let provider_name = "my-creds";
        let creds = Credentials::new(
            s3_config.access_key_id,
            s3_config.secret_access_key,
            None,
            None,
            provider_name,
        );

        let config = Config::builder()
            .region(Region::new(s3_config.region))
            .endpoint_url(s3_config.endpoint)
            .force_path_style(s3_config.path_style_buckets)
            .credentials_provider(creds)
            .build();

        S3Storage {
            client: Client::from_conf(config),
            encryption,
        }
    }

    /// Begin a multipart upload, returning the S3 upload id
    ///
    /// The returned id is what makes the three multipart phases usable across
    /// separate HTTP requests (chunked uploads persist it in an
    /// `UploadSession`); the in-process [`Self::multipart_upload`] path uses
    /// the same primitives within one call.
    pub async fn create_multipart(&self, bucket_id: &str, path: &str) -> anyhow::Result<String> {
        let created = self
            .client
            .create_multipart_upload()
            .bucket(bucket_id)
            .key(path)
            .send()
            .await
            .with_context(|| {
                format!("failed to create multipart upload at {path} in {bucket_id}")
            })?;

        created
            .upload_id()
            .map(str::to_owned)
            .with_context(|| format!("S3 returned no upload id for {path} in {bucket_id}"))
    }

    /// Upload one part of a multipart upload, returning its ETag
    ///
    /// Part numbers are 1-based. Mirrors the builder shape proven against
    /// MinIO on aws-sdk-s3 1.137 (etag + part_number only — no checksum
    /// fields).
    pub async fn upload_part(
        &self,
        bucket_id: &str,
        path: &str,
        upload_id: &str,
        part_number: i32,
        body: Vec<u8>,
    ) -> anyhow::Result<String> {
        let part = self
            .client
            .upload_part()
            .bucket(bucket_id)
            .key(path)
            .upload_id(upload_id)
            .part_number(part_number)
            .body(body.into())
            .send()
            .await
            .with_context(|| {
                format!("failed to upload part {part_number} at {path} in {bucket_id}")
            })?;

        // A missing ETag would otherwise surface as an opaque
        // `InvalidPart` from `complete_multipart_upload`
        part.e_tag()
            .map(str::to_owned)
            .with_context(|| {
                format!("S3 returned no e_tag for part {part_number} at {path} in {bucket_id}")
            })
    }

    /// Assemble a multipart upload from its recorded `(part_number, etag)`
    /// pairs (any order; sorted here — S3 requires ascending)
    pub async fn complete_multipart(
        &self,
        bucket_id: &str,
        path: &str,
        upload_id: &str,
        parts: &[(i32, String)],
    ) -> anyhow::Result<()> {
        let mut parts: Vec<CompletedPart> = parts
            .iter()
            .map(|(part_number, e_tag)| {
                CompletedPart::builder()
                    .e_tag(e_tag)
                    .part_number(*part_number)
                    .build()
            })
            .collect();
        parts.sort_by_key(|part| part.part_number());

        self.client
            .complete_multipart_upload()
            .bucket(bucket_id)
            .key(path)
            .upload_id(upload_id)
            .multipart_upload(
                CompletedMultipartUpload::builder()
                    .set_parts(Some(parts))
                    .build(),
            )
            .send()
            .await
            .with_context(|| {
                format!("failed to complete multipart upload at {path} in {bucket_id}")
            })?;

        Ok(())
    }

    /// Abort a multipart upload, dropping its stored parts
    ///
    /// A missing upload (already aborted by the lifecycle rule, or already
    /// completed) is success: the goal — no orphaned parts under this id —
    /// is met either way.
    pub async fn abort_multipart(
        &self,
        bucket_id: &str,
        path: &str,
        upload_id: &str,
    ) -> anyhow::Result<()> {
        match self
            .client
            .abort_multipart_upload()
            .bucket(bucket_id)
            .key(path)
            .upload_id(upload_id)
            .send()
            .await
        {
            Ok(_) => Ok(()),
            Err(SdkError::ServiceError(err))
                if err.raw().status().as_u16() == 404 =>
            {
                Ok(())
            }
            Err(err) => Err(err).with_context(|| {
                format!("failed to abort multipart upload at {path} in {bucket_id}")
            }),
        }
    }

    /// Whether an object exists at `path` (HeadObject)
    pub async fn object_exists(&self, bucket_id: &str, path: &str) -> anyhow::Result<bool> {
        match self
            .client
            .head_object()
            .bucket(bucket_id)
            .key(path)
            .send()
            .await
        {
            Ok(_) => Ok(true),
            Err(SdkError::ServiceError(err))
                if err.raw().status().as_u16() == 404 =>
            {
                Ok(false)
            }
            Err(err) => {
                Err(err).with_context(|| format!("failed to head object at {path} in {bucket_id}"))
            }
        }
    }

    /// Size of the object at `path` and the store's clock, or `None` if there
    /// is no object (HeadObject)
    ///
    /// The clock is the `Date` header of the answer, read by a per-call
    /// interceptor: `None` if the store sent none, or one that does not parse.
    pub async fn head_object(
        &self,
        bucket_id: &str,
        path: &str,
    ) -> anyhow::Result<Option<crate::HeadAnswer>> {
        let date = Arc::new(Mutex::new(None));
        let head = match self
            .client
            .head_object()
            .bucket(bucket_id)
            .key(path)
            .customize()
            .interceptor(StoreDate(date.clone()))
            .send()
            .await
        {
            Ok(head) => head,
            Err(SdkError::ServiceError(err)) if err.raw().status().as_u16() == 404 => {
                return Ok(None)
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed to head object at {path} in {bucket_id}"))
            }
        };

        let size = head
            .content_length()
            .and_then(|length| u64::try_from(length).ok())
            .with_context(|| format!("S3 returned no size for {path} in {bucket_id}"))?;

        let store_date = date.lock().ok().and_then(|slot| slot.clone());
        let store_date_unix = store_date
            .and_then(|date| DateTime::from_str(&date, DateTimeFormat::HttpDate).ok())
            .map(|date| date.secs());

        Ok(Some(crate::HeadAnswer {
            size,
            store_date_unix,
        }))
    }

    /// The stored part `part_number` of a multipart upload
    ///
    /// First one ListParts with marker `part_number - 1` and one part asked
    /// for. With the part absent the store answers with the next higher part,
    /// so that answer only counts when its number is `part_number`.
    ///
    /// S3 lists the parts numbered above the marker. MinIO lists nothing when
    /// the marker is not itself a stored part (seen 2026-12-14 on the dev
    /// store), so for a part above 1 any other answer is settled by the full
    /// paged listing. Part 1 needs none: marker 0 is answered by number.
    pub async fn list_part(
        &self,
        bucket_id: &str,
        path: &str,
        upload_id: &str,
        part_number: i32,
    ) -> anyhow::Result<crate::ListedPart> {
        anyhow::ensure!(
            (1..=MAX_PART_NUMBER).contains(&part_number),
            "refused to list part {part_number} at {path} in {bucket_id}: not a part number"
        );

        let page = match self
            .client
            .list_parts()
            .bucket(bucket_id)
            .key(path)
            .upload_id(upload_id)
            .part_number_marker((part_number - 1).to_string())
            .max_parts(1)
            .send()
            .await
        {
            Ok(page) => page,
            Err(SdkError::ServiceError(err)) if err.err().meta().code() == Some("NoSuchUpload") => {
                return Ok(crate::ListedPart::NoSuchUpload)
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to list part {part_number} at {path} in {bucket_id}")
                })
            }
        };

        let answered = match page.parts().first() {
            Some(part) if part.part_number() == Some(part_number) => {
                Some(listed_part(part, bucket_id, path)?)
            }
            _ => None,
        };
        if let Some(part) = answered {
            return Ok(crate::ListedPart::Found(part));
        }

        // Only a part above 1 can be hidden behind a marker the store does not hold
        if part_number == 1 {
            return Ok(crate::ListedPart::Absent);
        }

        Ok(
            match self.list_parts(bucket_id, path, upload_id, None).await? {
                crate::ListedParts::NoSuchUpload => crate::ListedPart::NoSuchUpload,
                crate::ListedParts::Parts(parts) => parts
                    .into_iter()
                    .find(|part| part.part_number == part_number)
                    .map_or(crate::ListedPart::Absent, crate::ListedPart::Found),
            },
        )
    }

    /// List every stored part of a multipart upload, following part number
    /// markers; `page_size` of `None` is the store's own (tests make it page)
    ///
    /// An upload the store does not know is `NoSuchUpload`, not an error.
    /// Fails rather than loops when an endpoint repeats a marker or exceeds
    /// [`MAX_PART_PAGES`], and fails if the parts do not come back in
    /// ascending order.
    pub async fn list_parts(
        &self,
        bucket_id: &str,
        path: &str,
        upload_id: &str,
        page_size: Option<i32>,
    ) -> anyhow::Result<crate::ListedParts> {
        let mut parts: Vec<crate::S3Part> = Vec::new();
        let mut marker: Option<String> = None;
        let mut seen: HashSet<String> = HashSet::new();

        for _ in 0..MAX_PART_PAGES {
            let page = match self
                .client
                .list_parts()
                .bucket(bucket_id)
                .key(path)
                .upload_id(upload_id)
                .set_part_number_marker(marker.take())
                .set_max_parts(page_size)
                .send()
                .await
            {
                Ok(page) => page,
                Err(SdkError::ServiceError(err))
                    if err.err().meta().code() == Some("NoSuchUpload") =>
                {
                    return Ok(crate::ListedParts::NoSuchUpload)
                }
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("failed to list parts at {path} in {bucket_id}"))
                }
            };

            for part in page.parts() {
                let part = listed_part(part, bucket_id, path)?;
                let ascending = parts
                    .last()
                    .is_none_or(|last| last.part_number < part.part_number);
                anyhow::ensure!(
                    ascending,
                    "failed to list parts at {path} in {bucket_id}: part {} is out of order",
                    part.part_number
                );
                parts.push(part);
            }

            match next_part_marker(
                bucket_id,
                page.is_truncated(),
                page.next_part_number_marker(),
                &mut seen,
            )? {
                None => return Ok(crate::ListedParts::Parts(parts)),
                Some(next) => marker = Some(next),
            }
        }

        anyhow::bail!("failed to list parts in {bucket_id}: exceeded {MAX_PART_PAGES} pages")
    }

    /// Stream an object's raw (still-encrypted) bytes
    pub async fn fetch_stream(&self, bucket_id: &str, path: &str) -> anyhow::Result<ByteStream> {
        let object = self
            .client
            .get_object()
            .bucket(bucket_id)
            .key(path)
            .send()
            .await
            .with_context(|| format!("failed to get object at {path} in {bucket_id}"))?;

        Ok(object.body)
    }

    /// Stream an inclusive byte range of an object's raw bytes
    pub async fn fetch_range(
        &self,
        bucket_id: &str,
        path: &str,
        start: u64,
        end_inclusive: u64,
    ) -> anyhow::Result<ByteStream> {
        let object = self
            .client
            .get_object()
            .bucket(bucket_id)
            .key(path)
            .range(format!("bytes={start}-{end_inclusive}"))
            .send()
            .await
            .with_context(|| {
                format!(
                    "failed to get range {start}-{end_inclusive} at {path} in {bucket_id}"
                )
            })?;

        Ok(object.body)
    }

    /// List every object in a bucket (optionally under a key prefix),
    /// following continuation tokens
    ///
    /// Plain ListObjectsV2: no `fetch_owner` and no metadata extras (R2
    /// rejects the metadata parameter). Fails rather than loops when an
    /// endpoint repeats a continuation token or exceeds [`MAX_LIST_PAGES`].
    pub async fn list_objects(
        &self,
        bucket_id: &str,
        prefix: Option<&str>,
    ) -> anyhow::Result<Vec<crate::S3ObjectInfo>> {
        let mut objects = Vec::new();
        let mut continuation_token: Option<String> = None;

        for _ in 0..MAX_LIST_PAGES {
            let sent_token = continuation_token.take();
            let page = self
                .client
                .list_objects_v2()
                .bucket(bucket_id)
                .set_prefix(prefix.map(str::to_owned))
                .set_continuation_token(sent_token.clone())
                .send()
                .await
                .with_context(|| format!("failed to list objects in {bucket_id}"))?;

            for object in page.contents() {
                let key = object
                    .key()
                    .with_context(|| format!("S3 listed an object with no key in {bucket_id}"))?;

                objects.push(crate::S3ObjectInfo {
                    key: key.to_owned(),
                    size: object.size().unwrap_or(0),
                    last_modified_unix: object.last_modified().map(|time| time.secs()),
                });
            }

            // An explicit `false` is authoritative; otherwise a token means
            // there is another page
            match (page.is_truncated(), page.next_continuation_token()) {
                (Some(false), _) | (None, None) => return Ok(objects),
                (Some(true), None) => anyhow::bail!(
                    "failed to list objects in {bucket_id}: truncated page with no continuation token"
                ),
                (_, Some(token)) if sent_token.as_deref() == Some(token) => anyhow::bail!(
                    "failed to list objects in {bucket_id}: continuation token repeated"
                ),
                (_, Some(token)) => continuation_token = Some(token.to_owned()),
            }
        }

        anyhow::bail!("failed to list objects in {bucket_id}: exceeded {MAX_LIST_PAGES} pages")
    }

    /// List every in-progress multipart upload under a key prefix,
    /// following key and upload id markers
    ///
    /// Fails rather than loops when an endpoint repeats a marker or exceeds
    /// [`MAX_LIST_PAGES`], and fails if the store hands back an upload whose
    /// key is not under `prefix`. Refuses, before any request, a `prefix`
    /// that does not start with [`crate::MULTIPART_LISTING_PREFIX`] (an
    /// empty one included).
    ///
    /// MinIO matches `prefix` against whole keys only (seen 2026-12-11 on the
    /// dev store): a directory-style prefix lists nothing there, while R2 and
    /// S3 treat it as a true prefix.
    pub async fn list_multipart_uploads(
        &self,
        bucket_id: &str,
        prefix: &str,
    ) -> anyhow::Result<Vec<crate::S3MultipartUpload>> {
        self.list_multipart_uploads_paged(bucket_id, prefix, None)
            .await
    }

    /// [`Self::list_multipart_uploads`] with an explicit page size, so tests
    /// can make the store page
    pub(crate) async fn list_multipart_uploads_paged(
        &self,
        bucket_id: &str,
        prefix: &str,
        page_size: Option<i32>,
    ) -> anyhow::Result<Vec<crate::S3MultipartUpload>> {
        anyhow::ensure!(
            crate::multipart_listing_prefix_allowed(prefix),
            "refused to list multipart uploads in {bucket_id}: {prefix:?} is not under {}",
            crate::MULTIPART_LISTING_PREFIX
        );

        let mut uploads = Vec::new();
        let mut marker: Option<UploadMarker> = None;
        let mut seen: HashSet<UploadMarker> = HashSet::new();

        for _ in 0..MAX_LIST_PAGES {
            let (key_marker, upload_id_marker) = marker.take().unwrap_or_default();
            let page = self
                .client
                .list_multipart_uploads()
                .bucket(bucket_id)
                .prefix(prefix)
                .set_key_marker(key_marker)
                .set_upload_id_marker(upload_id_marker)
                .set_max_uploads(page_size)
                .send()
                .await
                .with_context(|| format!("failed to list multipart uploads in {bucket_id}"))?;

            for upload in page.uploads() {
                let key = upload.key().with_context(|| {
                    format!("S3 listed a multipart upload with no key in {bucket_id}")
                })?;
                anyhow::ensure!(
                    key.starts_with(prefix),
                    "failed to list multipart uploads in {bucket_id}: {key} is not under {prefix}"
                );
                let upload_id = upload.upload_id().with_context(|| {
                    format!("S3 listed a multipart upload with no id at {key} in {bucket_id}")
                })?;

                uploads.push(crate::S3MultipartUpload {
                    key: key.to_owned(),
                    upload_id: upload_id.to_owned(),
                    initiated_unix: upload.initiated().map(|time| time.secs()),
                });
            }

            let last_key = page.uploads().last().and_then(|upload| upload.key());
            match next_upload_marker(
                bucket_id,
                page.is_truncated(),
                page.next_key_marker(),
                page.next_upload_id_marker(),
                last_key,
                &mut seen,
            )? {
                None => return Ok(uploads),
                Some(next) => marker = Some(next),
            }
        }

        anyhow::bail!(
            "failed to list multipart uploads in {bucket_id}: exceeded {MAX_LIST_PAGES} pages"
        )
    }

    /// Idempotently ensure incomplete multipart uploads get reaped
    /// server-side after [`LIFECYCLE_ABORT_DAYS`]
    ///
    /// Applied at service startup. Crashed chunked uploads orphan multipart
    /// state by design; the `UploadSession` sweep is the primary reaper and
    /// this is the backstop behind it.
    ///
    /// On AWS-compatible stores this is the `AbortIncompleteMultipartUpload`
    /// lifecycle rule. **MinIO does not support that rule** (rejects the XML
    /// as InvalidArgument — verified live 2026-07-26); its equivalent is the
    /// server-level `api stale_uploads_expiry` setting, which MUST be set
    /// longer than the 48 h session TTL:
    ///
    /// ```text
    /// mc admin config set <alias> api stale_uploads_expiry=72h
    /// ```
    ///
    /// (applied to prod 2026-07-26; the default 24 h would purge *live*
    /// day-2 resumable uploads). An InvalidArgument rejection here is
    /// therefore logged and treated as success.
    pub async fn ensure_bucket_lifecycle(&self, bucket_id: &str) -> anyhow::Result<()> {
        let rule = LifecycleRule::builder()
            .id("abort-incomplete-multipart-uploads")
            .status(ExpirationStatus::Enabled)
            .filter(LifecycleRuleFilter::builder().prefix("").build())
            .abort_incomplete_multipart_upload(
                AbortIncompleteMultipartUpload::builder()
                    .days_after_initiation(LIFECYCLE_ABORT_DAYS)
                    .build(),
            )
            .build()
            .context("failed to build lifecycle rule")?;

        let result = self
            .client
            .put_bucket_lifecycle_configuration()
            .bucket(bucket_id)
            .lifecycle_configuration(
                BucketLifecycleConfiguration::builder()
                    .rules(rule)
                    .build()
                    .context("failed to build lifecycle configuration")?,
            )
            .send()
            .await;

        match result {
            Ok(_) => Ok(()),
            Err(SdkError::ServiceError(err))
                if err.err().meta().code() == Some("InvalidArgument") =>
            {
                tracing::info!(
                    "{bucket_id}: store does not accept AbortIncompleteMultipartUpload \
                     lifecycle rules (MinIO); relying on its stale_uploads_expiry setting \
                     — ensure it is set to 72h"
                );
                Ok(())
            }
            Err(err) => Err(err)
                .with_context(|| format!("failed to apply lifecycle configuration to {bucket_id}")),
        }
    }

    /// Upload a buffer as a concurrent multipart upload
    ///
    /// The stored bytes are identical to those a single PUT would produce —
    /// multipart is invisible to `get_object` — so the on-S3 format is
    /// unchanged. Two caveats that are *not* about the bytes:
    ///
    /// - The object's ETag becomes `<md5-of-md5s>-<partcount>` rather than the
    ///   object MD5. Nothing reads ETags today; anything that starts to must not
    ///   treat them as a content hash, or it will be wrong for objects over
    ///   [`MULTIPART_THRESHOLD`] only.
    /// - Aborting is best-effort (see below), so the bucket needs an
    ///   `AbortIncompleteMultipartUpload` lifecycle rule to reap orphaned parts.
    async fn multipart_upload(
        &self,
        bucket_id: &str,
        path: &str,
        buf: &[u8],
    ) -> anyhow::Result<()> {
        let upload_id = self.create_multipart(bucket_id, path).await?;

        match self.upload_parts(bucket_id, path, &upload_id, buf).await {
            Ok(parts) => self.complete_multipart(bucket_id, path, &upload_id, &parts).await,
            Err(err) => {
                // Abandoned parts are billed until they are cleaned up, so make
                // a best effort to abort before surfacing the original failure.
                //
                // This cannot be airtight: dropping the part stream cancels
                // in-flight requests client-side, so a part already in flight
                // can land after the abort and survive it. The key is
                // deterministic, so retries of a failing upload accumulate
                // orphans under it — the bucket lifecycle rule is the backstop.
                if let Err(abort_err) = self.abort_multipart(bucket_id, path, &upload_id).await {
                    tracing::error!(
                        "failed to abort multipart upload at {path} in {bucket_id}: {abort_err}"
                    );
                }

                Err(err)
            }
        }
    }

    /// Upload every part of a multipart upload, a few at a time
    async fn upload_parts(
        &self,
        bucket_id: &str,
        path: &str,
        upload_id: &str,
        buf: &[u8],
    ) -> anyhow::Result<Vec<(i32, String)>> {
        // Indexed rather than `buf.chunks(..)`: a closure taking `&[u8]` binds a
        // fresh lifetime per call, which can't satisfy the higher-ranked bound
        // `buffer_unordered` needs. Taking a plain `usize` sidesteps that.
        let part_count = buf.len().div_ceil(MULTIPART_PART_SIZE);

        let uploads = (0..part_count).map(|index| {
            let start = index * MULTIPART_PART_SIZE;
            let end = usize::min(start + MULTIPART_PART_SIZE, buf.len());
            let chunk = buf[start..end].to_vec();

            async move {
                // S3 part numbers are 1-based
                let part_number = index as i32 + 1;
                let e_tag = self
                    .upload_part(bucket_id, path, upload_id, part_number, chunk)
                    .await?;

                Ok::<_, anyhow::Error>((part_number, e_tag))
            }
        });

        stream::iter(uploads)
            .buffer_unordered(MULTIPART_CONCURRENCY)
            .try_collect::<Vec<_>>()
            .await
    }
}

#[async_trait::async_trait]
impl<ER: EncryptionRepository> FileStorageRepository for S3Storage<ER> {
    async fn create_bucket(&self, bucket_id: &str) -> anyhow::Result<()> {
        self.client
            .create_bucket()
            .bucket(bucket_id)
            .send()
            .await
            .with_context(|| format!("failed to create bucket {bucket_id}"))?;

        Ok(())
    }

    async fn fetch_and_decrypt_file(
        &self,
        bucket_id: &str,
        path: &str,
        iv: &str,
        key_id: Option<&str>,
    ) -> anyhow::Result<Vec<u8>> {
        let mut object = self
            .client
            .get_object()
            .bucket(bucket_id)
            .key(path)
            .send()
            .await
            .with_context(|| format!("failed to get object at {path} in {bucket_id}"))?;

        let mut buf = vec![];
        while let Some(bytes) = object.body.next().await {
            let data = bytes?;
            buf.write_all(&data)?;
        }

        if iv.is_empty() {
            Ok(buf)
        } else {
            self.encryption.decrypt_buffer(buf, iv, key_id)
        }
    }

    async fn encrypt_and_upload_file(
        &self,
        bucket_id: &str,
        path: &str,
        buf: &[u8],
    ) -> anyhow::Result<(String, Option<String>)> {
        let (buf, iv, key_id) = self.encryption.encrypt_buffer(buf)?;

        if buf.len() > MULTIPART_THRESHOLD {
            self.multipart_upload(bucket_id, path, &buf).await?;
        } else {
            self.client
                .put_object()
                .bucket(bucket_id)
                .key(path)
                .body(buf.into())
                .send()
                .await
                .with_context(|| format!("failed to put object at {path} in {bucket_id}"))?;
        }

        Ok((iv, key_id))
    }

    async fn delete_file(&self, bucket_id: &str, path: &str) -> anyhow::Result<()> {
        self.client
            .delete_object()
            .bucket(bucket_id)
            .key(path)
            .send()
            .await
            .with_context(|| format!("failed to delete object at {path} in {bucket_id}"))?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker(key: &str, upload_id: &str) -> UploadMarker {
        (Some(key.to_owned()), Some(upload_id.to_owned()))
    }

    fn none_seen() -> HashSet<UploadMarker> {
        HashSet::new()
    }

    #[test]
    fn untruncated_page_ends_the_listing() {
        let next = next_upload_marker(
            "b",
            Some(false),
            Some("k"),
            Some("u"),
            Some("k"),
            &mut none_seen(),
        );
        assert_eq!(next.unwrap(), None);

        let next = next_upload_marker("b", None, None, None, Some("k"), &mut none_seen());
        assert_eq!(next.unwrap(), None);
    }

    #[test]
    fn truncated_page_follows_both_markers() {
        let mut seen = none_seen();
        let next = next_upload_marker("b", Some(true), Some("k"), Some("u"), Some("j"), &mut seen);
        assert_eq!(next.unwrap(), Some(marker("k", "u")));
        assert_eq!(seen, HashSet::from([marker("k", "u")]));
    }

    #[test]
    fn empty_next_key_marker_falls_back_to_the_last_key() {
        // MinIO's truncated page: NextKeyMarker empty, NextUploadIdMarker set
        let next = next_upload_marker(
            "b",
            Some(true),
            Some(""),
            Some("u"),
            Some("k"),
            &mut none_seen(),
        );
        assert_eq!(next.unwrap(), Some(marker("k", "u")));
    }

    #[test]
    fn truncated_page_with_no_marker_fails() {
        let next = next_upload_marker(
            "b",
            Some(true),
            Some(""),
            Some(""),
            Some("k"),
            &mut none_seen(),
        );
        assert!(next.is_err());

        let next = next_upload_marker("b", Some(true), None, None, None, &mut none_seen());
        assert!(next.is_err());
    }

    #[test]
    fn repeated_marker_fails() {
        let mut seen = HashSet::from([marker("k", "u")]);
        let mut after = |is_truncated, upload_id| {
            next_upload_marker(
                "b",
                Some(is_truncated),
                Some("k"),
                Some(upload_id),
                Some("k"),
                &mut seen,
            )
        };

        assert!(after(true, "u").is_err());

        // An untruncated page ends the listing whatever it repeats
        assert_eq!(after(false, "u").unwrap(), None);

        // A moved upload id marker is progress
        assert_eq!(after(true, "v").unwrap(), Some(marker("k", "v")));
    }

    /// A store that cycles A, B, A never repeats the marker it was just
    /// sent, so only a set of every marker followed catches it
    #[test]
    fn marker_cycle_fails() {
        let mut seen = none_seen();
        let mut page = |upload_id| {
            next_upload_marker(
                "b",
                Some(true),
                Some("k"),
                Some(upload_id),
                Some("k"),
                &mut seen,
            )
        };

        assert_eq!(page("a").unwrap(), Some(marker("k", "a")));
        assert_eq!(page("b").unwrap(), Some(marker("k", "b")));
        assert!(page("a").is_err(), "A, B, A is a loop");
    }

    fn no_part_markers() -> HashSet<String> {
        HashSet::new()
    }

    #[test]
    fn untruncated_part_page_ends_the_listing() {
        // MinIO's last page: IsTruncated false, NextPartNumberMarker 0
        let next = next_part_marker("b", Some(false), Some("0"), &mut no_part_markers());
        assert_eq!(next.unwrap(), None);

        let next = next_part_marker("b", Some(false), Some("7"), &mut no_part_markers());
        assert_eq!(next.unwrap(), None);

        let next = next_part_marker("b", None, None, &mut no_part_markers());
        assert_eq!(next.unwrap(), None);

        let next = next_part_marker("b", None, Some(""), &mut no_part_markers());
        assert_eq!(next.unwrap(), None);
    }

    #[test]
    fn truncated_part_page_follows_the_marker() {
        let mut seen = no_part_markers();
        let next = next_part_marker("b", Some(true), Some("1000"), &mut seen);
        assert_eq!(next.unwrap(), Some("1000".to_owned()));
        assert_eq!(seen, HashSet::from(["1000".to_owned()]));
    }

    #[test]
    fn truncated_part_page_with_no_marker_fails() {
        let next = next_part_marker("b", Some(true), None, &mut no_part_markers());
        assert!(next.is_err());

        let next = next_part_marker("b", Some(true), Some(""), &mut no_part_markers());
        assert!(next.is_err());
    }

    #[test]
    fn part_marker_cycle_fails() {
        let mut seen = no_part_markers();
        let mut page = |marker| next_part_marker("b", Some(true), Some(marker), &mut seen);

        assert_eq!(page("1").unwrap(), Some("1".to_owned()));
        assert_eq!(page("2").unwrap(), Some("2".to_owned()));
        assert!(page("1").is_err(), "1, 2, 1 is a loop");
        assert!(page("2").is_err(), "an immediate repeat is a loop");
    }
}
