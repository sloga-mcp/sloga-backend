use std::collections::HashMap;

use iso8601_timestamp::{Duration, Timestamp};

use crate::{E2EEBlobRecipient, ProtectedChannelBlob};

/// Object key prefix of a chunked DM (E2EE) upload. The orphan-multipart
/// sweep lists exactly this prefix and `e2ee_pc/`, never `chunked/`.
pub const E2EE_CHUNKED_PREFIX: &str = "e2ee_chunked/";

/// How long a session (and therefore its S3 multipart upload) may live.
///
/// The primary reaper is the crond sweep over `expires_at`; MinIO's
/// server-level `stale_uploads_expiry` (set to 72 h in prod) is the backstop
/// and MUST stay strictly longer than this, or the store aborts still-active
/// resumable uploads out from under their sessions.
pub const UPLOAD_SESSION_TTL_HOURS: i64 = 48;

/// How long a part-index claim may sit before another PUT may steal it.
///
/// Generous on purpose: it must exceed worst-case legitimate part processing
/// (a 32 MiB body read + encrypt + S3 PUT on a congested box). Divergent
/// re-uploads are rejected by content hash regardless, so this claim is only
/// a politeness lock against concurrent same-index uploads.
pub const UPLOAD_PART_CLAIM_TTL_MINUTES: i64 = 10;

/// How many parts of one session may hold an intent at once. A fifth
/// distinct part is refused until one of the four is recorded.
pub const UPLOAD_PART_INTENT_CAP: usize = 4;

auto_derived!(
    /// Lifecycle state of a chunked upload session.
    ///
    /// `Pending` accepts part PUTs. `Completing` means the composite hash is
    /// persisted and assembly is (or was) in progress — re-entered freely by
    /// the owner retrying `complete`, resolved by the sweep if orphaned.
    /// `Completed` and `Aborted` are terminal; `Completed` rows are kept
    /// until `expires_at` so a retried `complete` whose response was lost
    /// can return the same `file_id` instead of an error.
    pub enum UploadSessionState {
        Pending,
        Completing,
        Completed,
        Aborted,
    }

    /// What a chunked session uploads (Phase 4 slice 2, OD-R5-1). Stored
    /// externally tagged: `Attachment` is the string `"Attachment"`, the
    /// others a one-key document (`{ "E2ee": { .. } }`). A row written
    /// before the field existed reads `Attachment`, so the Mongo filter for
    /// the plaintext kind is `{"$or":[{"kind":{"$exists":false}},
    /// {"kind":"Attachment"}]}`.
    #[derive(Default)]
    pub enum UploadSessionKind {
        /// A plaintext attachment, encrypted at rest by the server
        #[default]
        Attachment,
        /// An E2EE DM attachment: ciphertext stored raw, minted as an
        /// `E2EEBlob` whose id is the session id. `recipients` are copied
        /// into the blob (each `fetched: false`).
        E2ee {
            sender_device_id: String,
            recipients: Vec<E2EEBlobRecipient>,
        },
        /// A protected-channel file: ciphertext stored raw at the reserved
        /// row's path, which complete marks `Uploaded`
        ProtectedChannel {
            channel_id: String,
            server_id: String,
            blob_id: String,
            sender_device_id: String,
        },
    }

    /// One recorded part of a chunked upload.
    pub struct UploadPartRecord {
        /// Plaintext size of the part as uploaded
        pub size: i64,
        /// ETag S3 returned for the encrypted part — required by
        /// `complete_multipart_upload`
        pub etag: String,
        /// SHA-256 of the part's PLAINTEXT, hex-encoded.
        ///
        /// Feeds the composite dedupe hash at `complete`, and rejects
        /// divergent re-uploads of an already-recorded part — accepting
        /// different bytes under the same part index would be AES-GCM nonce
        /// reuse (the segment nonces are a pure function of the index).
        pub sha256: String,
    }

    /// The hashes a raw-kind part was declared with when a direct link was
    /// signed for it. Held until the part is recorded: a declaration with
    /// other hashes is refused, and so is a proxied PUT of other bytes.
    pub struct UploadPartIntent {
        /// MD5 of the part body, lowercase hex
        pub md5: String,
        /// SHA-256 of the part body, lowercase hex
        pub sha256: String,
        /// When the first link for these hashes was issued
        pub issued_at: Timestamp,
    }

    /// A chunked/resumable upload in progress — the persisted state that
    /// lets S3's create/part/complete multipart phases span separate HTTP
    /// requests (and autumn restarts).
    ///
    /// All authoritative state lives here; autumn holds nothing in memory.
    /// A reconnecting client asks `GET /:tag/upload/:session_id` for the
    /// recorded part set and re-uploads whatever is missing.
    pub struct UploadSession {
        /// Unique Id — a ULID, so it doubles as the creation clock
        #[serde(rename = "_id")]
        pub id: String,
        /// User who opened the session; every route checks this
        pub uploader_id: String,
        /// What the session uploads; every surface serves only its own kind
        #[serde(default)]
        pub kind: UploadSessionKind,
        /// Target tag — `attachments` for the plaintext kind (other tags
        /// need the image pipeline that chunked uploads deliberately skip),
        /// `e2ee` / `protected` for the E2EE kinds
        pub tag: String,
        /// Client-declared filename, carried into the minted `File`
        pub filename: String,
        /// Client-declared content type — a fallback only; `complete`
        /// sniffs magic bytes from the head of part 1
        pub declared_content_type: String,
        /// Declared total plaintext size; every part's size is validated
        /// against it and `complete` verifies the recorded sum
        pub total_size: i64,
        /// Part size frozen at create (an input of the composite hash —
        /// a changed constant must not corrupt in-flight sessions)
        pub chunk_size: i64,
        /// Bucket the object is assembled in
        pub bucket_id: String,
        /// Final object key, frozen at create (`UploadSession::path_for`):
        /// `chunked/{id}`, `e2ee_chunked/{id}` or the protected row's
        /// `e2ee_pc/{channel}/{blob}` — the object is assembled in place;
        /// nothing is ever renamed
        pub path: String,
        /// S3 multipart upload id — the heart of the feature
        pub s3_upload_id: String,
        /// Base64 of the 7-byte STREAM nonce prefix; copied into
        /// `FileHash.iv` at complete
        pub nonce_prefix: String,
        /// Id of the server file key this session's parts are encrypted under,
        /// frozen at create; absent = "legacy". Every part and the final object use it.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub key_id: Option<String>,
        /// Recorded parts, keyed by STRINGIFIED part number ("1"..) — BSON
        /// rejects integer map keys, and atomic `$set {"parts.5": …}`
        /// updates produce string field names anyway
        pub parts: HashMap<String, UploadPartRecord>,
        /// In-flight part claims (politeness locks), same key scheme.
        /// A claim older than [`UPLOAD_PART_CLAIM_TTL_MINUTES`] is stealable.
        pub in_flight: HashMap<String, Timestamp>,
        /// Open part intents of a raw kind, same key scheme. Every raw-kind
        /// write that records a part removes its intent; a plaintext
        /// session never holds one. Absent on rows written before the field
        /// existed.
        #[serde(default)]
        pub intents: HashMap<String, UploadPartIntent>,
        /// Base64 of the first bytes of part 1, for the magic-byte mime
        /// sniff at complete (base64 rather than a byte array: BSON encodes
        /// `Vec<u8>` as an int32 array, ~5x the size)
        pub head_b64: String,
        /// Lifecycle state
        pub state: UploadSessionState,
        /// Composite dedupe hash, persisted by the `Pending -> Completing`
        /// CAS so a crashed `complete` can be resolved by anyone (owner
        /// retry or sweep) without re-reading parts
        #[serde(skip_serializing_if = "Option::is_none")]
        pub composite_hash: Option<String>,
        /// Minted file id, set on `Completed` — a retried `complete`
        /// returns this instead of failing
        #[serde(skip_serializing_if = "Option::is_none")]
        pub file_id: Option<String>,
        /// When the session was opened
        pub created_at: Timestamp,
        /// When the sweep may reap this session (terminal rows included —
        /// `Completed` rows are kept for complete-idempotency until then)
        pub expires_at: Timestamp,
    }
);

impl UploadSessionState {
    /// The serde-serialized variant name as stored in the `state` field —
    /// Mongo query filters MUST use this (`auto_derived!` external tagging
    /// stores unit variants as their bare name).
    pub fn as_variant_str(&self) -> &'static str {
        match self {
            UploadSessionState::Pending => "Pending",
            UploadSessionState::Completing => "Completing",
            UploadSessionState::Completed => "Completed",
            UploadSessionState::Aborted => "Aborted",
        }
    }
}

impl UploadSessionKind {
    /// The serde variant name, as stored: the whole `kind` value of an
    /// `Attachment` row, the one key of the others' document
    pub fn as_variant_str(&self) -> &'static str {
        match self {
            UploadSessionKind::Attachment => "Attachment",
            UploadSessionKind::E2ee { .. } => "E2ee",
            UploadSessionKind::ProtectedChannel { .. } => "ProtectedChannel",
        }
    }

    /// The uploading device an E2EE kind is bound to; `None` for
    /// `Attachment`
    pub fn sender_device_id(&self) -> Option<&str> {
        match self {
            UploadSessionKind::Attachment => None,
            UploadSessionKind::E2ee {
                sender_device_id, ..
            }
            | UploadSessionKind::ProtectedChannel {
                sender_device_id, ..
            } => Some(sender_device_id),
        }
    }
}

impl UploadSession {
    /// The frozen object key of a session of `kind` with id `id`
    pub fn path_for(kind: &UploadSessionKind, id: &str) -> String {
        match kind {
            UploadSessionKind::Attachment => format!("chunked/{id}"),
            UploadSessionKind::E2ee { .. } => format!("{E2EE_CHUNKED_PREFIX}{id}"),
            UploadSessionKind::ProtectedChannel {
                channel_id,
                blob_id,
                ..
            } => ProtectedChannelBlob::object_path(channel_id, blob_id),
        }
    }

    /// Open a `Pending` session of an E2EE kind. The parts are stored raw
    /// (the client already encrypted them), so `filename`,
    /// `declared_content_type`, `nonce_prefix` and `head_b64` are empty and
    /// `key_id` is `None`. The path comes from `path_for` and is frozen;
    /// `s3_upload_id` is empty until the caller has created the multipart
    /// upload at that path and sets it, before the insert. `ttl` is the
    /// uploader's tier TTL.
    ///
    /// Never panics on the clock: `expires_at` is a checked add, and a TTL
    /// that would overflow the timestamp range (or is negative) yields a
    /// session that is already expired, so every route refuses it and the
    /// reaper collects it (fail closed). The config caps every TTL at 8760
    /// hours, so a live caller never reaches that branch.
    ///
    /// # Panics
    /// On `UploadSessionKind::Attachment`, in every build: a plaintext
    /// session opened here would skip the server-side encryption
    pub fn new_e2ee(
        uploader_id: String,
        kind: UploadSessionKind,
        total_size: i64,
        chunk_size: i64,
        bucket_id: String,
        ttl: Duration,
    ) -> UploadSession {
        assert!(
            kind != UploadSessionKind::Attachment,
            "new_e2ee never opens an Attachment session"
        );
        let id = ulid::Ulid::new().to_string();
        let tag = match kind {
            UploadSessionKind::ProtectedChannel { .. } => "protected",
            _ => "e2ee",
        };
        let now = Timestamp::now_utc();
        let expires_at = match now.checked_add(ttl) {
            Some(expires_at) if expires_at >= now => expires_at,
            _ => now,
        };
        UploadSession {
            path: Self::path_for(&kind, &id),
            id,
            uploader_id,
            kind,
            tag: tag.to_string(),
            filename: String::new(),
            declared_content_type: String::new(),
            total_size,
            chunk_size,
            bucket_id,
            s3_upload_id: String::new(),
            nonce_prefix: String::new(),
            key_id: None,
            parts: HashMap::new(),
            in_flight: HashMap::new(),
            intents: HashMap::new(),
            head_b64: String::new(),
            state: UploadSessionState::Pending,
            composite_hash: None,
            file_id: None,
            created_at: now,
            expires_at,
        }
    }

    /// Whether `user_id` on `device_id` owns this session: its uploader
    /// AND the device its kind is bound to. Always false for `Attachment`,
    /// which no device owns (the plaintext routes check the uploader).
    pub fn is_owned_by_device(&self, user_id: &str, device_id: &str) -> bool {
        self.uploader_id == user_id && self.kind.sender_device_id() == Some(device_id)
    }

    /// Open a `Pending` session with `key_id: None` ("legacy"); callers that
    /// encrypt under a named file key set `session.key_id` after construction,
    /// before the session is inserted.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        uploader_id: String,
        tag: String,
        filename: String,
        declared_content_type: String,
        total_size: i64,
        chunk_size: i64,
        bucket_id: String,
        s3_upload_id: String,
        nonce_prefix: String,
    ) -> UploadSession {
        let id = ulid::Ulid::new().to_string();
        UploadSession {
            path: Self::path_for(&UploadSessionKind::Attachment, &id),
            id,
            uploader_id,
            kind: UploadSessionKind::Attachment,
            tag,
            filename,
            declared_content_type,
            total_size,
            chunk_size,
            bucket_id,
            s3_upload_id,
            nonce_prefix,
            key_id: None,
            parts: HashMap::new(),
            in_flight: HashMap::new(),
            intents: HashMap::new(),
            head_b64: String::new(),
            state: UploadSessionState::Pending,
            composite_hash: None,
            file_id: None,
            created_at: Timestamp::now_utc(),
            expires_at: Timestamp::now_utc() + Duration::hours(UPLOAD_SESSION_TTL_HOURS),
        }
    }

    /// The map key for a part number
    pub fn part_key(part_number: i32) -> String {
        part_number.to_string()
    }

    /// Total number of parts the declared size divides into
    pub fn total_parts(&self) -> i64 {
        // Manual ceil-div: `i64::div_ceil` is unstable on this toolchain
        (self.total_size + self.chunk_size - 1) / self.chunk_size
    }

    /// The exact plaintext size part `n` must have — full chunks except the
    /// tail. Divergence is rejected, not tolerated: the part->segment
    /// mapping depends on it.
    pub fn expected_part_size(&self, part_number: i32) -> Option<i64> {
        let total_parts = self.total_parts();
        let part_number = part_number as i64;
        if part_number < 1 || part_number > total_parts {
            return None;
        }
        Some(if part_number == total_parts {
            self.total_size - (total_parts - 1) * self.chunk_size
        } else {
            self.chunk_size
        })
    }

    /// Whether every part is recorded and the sizes sum to `total_size`
    pub fn is_part_set_complete(&self) -> bool {
        let total_parts = self.total_parts();
        if self.parts.len() as i64 != total_parts {
            return false;
        }
        let mut sum = 0i64;
        for part_number in 1..=total_parts {
            match self.parts.get(&Self::part_key(part_number as i32)) {
                Some(record) => sum += record.size,
                None => return false,
            }
        }
        sum == self.total_size
    }

    /// Recorded parts as `(part_number, etag)` ascending — the shape
    /// `complete_multipart_upload` wants
    pub fn completed_part_list(&self) -> Vec<(i32, String)> {
        let mut parts: Vec<(i32, String)> = self
            .parts
            .iter()
            .filter_map(|(key, record)| {
                key.parse::<i32>().ok().map(|n| (n, record.etag.clone()))
            })
            .collect();
        parts.sort_by_key(|(n, _)| *n);
        parts
    }

    /// Part numbers that hold an intent and are not recorded, ascending
    pub fn open_intents(&self) -> Vec<u32> {
        let mut open: Vec<u32> = self
            .intents
            .keys()
            .filter(|key| !self.parts.contains_key(*key))
            .filter_map(|key| key.parse::<u32>().ok())
            .collect();
        open.sort_unstable();
        open
    }

    /// Non-terminal — counts against the per-user open-session cap
    pub fn is_active(&self) -> bool {
        matches!(
            self.state,
            UploadSessionState::Pending | UploadSessionState::Completing
        )
    }
}

#[cfg(test)]
mod tests {
    use iso8601_timestamp::Duration;

    use super::{UploadSession, UploadSessionKind, UploadSessionState};

    fn dm_kind() -> UploadSessionKind {
        UploadSessionKind::E2ee {
            sender_device_id: "device".to_owned(),
            recipients: Vec::new(),
        }
    }

    fn open(ttl: Duration) -> UploadSession {
        UploadSession::new_e2ee(
            "user".to_owned(),
            dm_kind(),
            100_000_000,
            33_554_432,
            "attachments".to_owned(),
            ttl,
        )
    }

    #[test]
    fn new_e2ee_ttl_overflow_is_expired_not_a_panic() {
        // A normal TTL lands exactly ttl after creation
        let session = open(Duration::hours(48));
        assert_eq!(session.expires_at, session.created_at + Duration::hours(48));
        assert_eq!(session.state, UploadSessionState::Pending);

        // Past the timestamp range, or negative: already expired, no panic
        for ttl in [Duration::MAX, Duration::MIN, Duration::hours(-1)] {
            let session = open(ttl);
            assert_eq!(session.expires_at, session.created_at, "{ttl:?}");
        }
    }

    #[test]
    #[should_panic(expected = "new_e2ee never opens an Attachment session")]
    fn new_e2ee_refuses_attachment_kind_in_every_build() {
        UploadSession::new_e2ee(
            "user".to_owned(),
            UploadSessionKind::Attachment,
            100_000_000,
            33_554_432,
            "attachments".to_owned(),
            Duration::hours(48),
        );
    }
}
