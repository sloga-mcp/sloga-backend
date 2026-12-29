use std::collections::BTreeSet;
use std::future::Future;

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use iso8601_timestamp::Timestamp;
use revolt_result::Result;

use crate::{
    events::client::EventV1, Database, MlsJoinIntent, MlsMemberDevice, MlsRemovedReason,
    PROTECTED_SCOPE_TEXT_GROUP,
};

/// Current (and minimum accepted) E2EE protocol version.
///
/// Version 1 = Olm (vodozemac) with classical X25519 handshake. Bumped when a
/// post-quantum capable handshake ships; servers reject anything below the
/// floor rather than silently accommodating it.
pub const E2EE_PROTOCOL_VERSION: i32 = 1;

/// Length of a device id: 128 bits as lowercase hex.
pub const E2EE_DEVICE_ID_LENGTH: usize = 32;

/// Signature scheme note (amends design §9a "signed bundle format"):
///
/// A fetching client receives the identity, the fallback key and AT MOST ONE
/// one-time key — never the full one-time key batch — so a single signature
/// over the whole batch would be unverifiable by recipients. Instead every
/// independently-served unit carries its own Ed25519 signature (Matrix-style):
///
/// - the identity is self-signed (`E2EE_SIGN_CONTEXT_IDENTITY`),
/// - the fallback key is signed (`E2EE_SIGN_CONTEXT_FALLBACK`),
/// - each one-time key is signed (`E2EE_SIGN_CONTEXT_ONE_TIME`).
///
/// All payloads are domain-separated (a fallback key cannot be replayed as a
/// one-time key or vice versa) and carry `protocol_version` and `device_id`
/// INSIDE the signed payload, so the server cannot strip protocol capability
/// or graft keys onto another device. Keys and signatures are unpadded
/// standard base64 (vodozemac's encoding). These canonical payload builders
/// are the single source of truth for what clients must sign.
pub const E2EE_SIGN_CONTEXT_IDENTITY: &str = "acutest:e2ee:identity";
pub const E2EE_SIGN_CONTEXT_FALLBACK: &str = "acutest:e2ee:fallback";
pub const E2EE_SIGN_CONTEXT_ONE_TIME: &str = "acutest:e2ee:one-time";

/// Signature context of a device's advertised feature bits
/// ([`E2EEIdentity::features_payload`]).
pub const E2EE_SIGN_CONTEXT_FEATURES: &str = "sloga:e2ee:features:v1";

auto_derived!(
    /// A signed Curve25519 public key (fallback or one-time)
    pub struct E2EESignedKey {
        /// Key id, unique per device (vodozemac key id encoding)
        pub key_id: String,
        /// Curve25519 public key, unpadded standard base64
        pub key: String,
        /// Ed25519 signature by the device identity key over the canonical
        /// payload for this key's context
        pub signature: String,
    }
);

auto_derived!(
    /// E2EE device identity
    ///
    /// One row per (user_id, device_id). This is the complete accepted
    /// server-side metadata set for a device — nothing else about a device
    /// is stored (design invariant: the accepted-metadata set is what is
    /// listed here and nothing more).
    pub struct E2EEIdentity {
        /// Composite id: `{user_id}:{device_id}`
        #[serde(rename = "_id")]
        pub id: String,
        /// User this device belongs to (always taken from the authenticated
        /// session, never from a payload)
        pub user_id: String,
        /// Random 128-bit device id, lowercase hex, generated in the client's
        /// native layer (deliberately NOT a ULID: must not leak creation time)
        pub device_id: String,
        /// Protocol version this device speaks (inside the signed payload)
        pub protocol_version: i32,
        /// Ed25519 (signing) identity key, unpadded standard base64
        pub ed25519_key: String,
        /// Curve25519 (Diffie-Hellman) identity key, unpadded standard base64
        pub curve25519_key: String,
        /// Ed25519 self-signature over the canonical identity payload
        pub signature: String,
        /// Current fallback key (Olm's stand-in for a signed prekey); served
        /// when one-time keys are exhausted so a bundle is always available
        pub fallback_key: E2EESignedKey,
        /// Previous fallback key, retained after rotation so in-flight prekey
        /// messages remain decryptable (rotation itself lands in slice 2)
        #[serde(skip_serializing_if = "Option::is_none")]
        pub previous_fallback_key: Option<E2EESignedKey>,
        /// When this device first published keys
        pub created_at: Timestamp,
        /// Last time this device published keys or proved a device claim
        pub last_seen_at: Timestamp,
        /// Session that most recently published keys or proved possession of
        /// this device's identity key
        pub last_session_id: String,
        /// Features this device advertised in its last publish, as a bit set
        /// (unknown bits are kept). A publish without them resets this to 0
        #[serde(default, skip_serializing_if = "crate::if_zero_u32")]
        pub features: u32,
        /// Ed25519 signature by the device identity key over
        /// [`E2EEIdentity::features_payload`]; none when `features` is 0
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub features_signature: Option<String>,
    }
);

auto_derived!(
    /// Tombstone of an E2EE device explicitly removed from its account
    /// (multi-device plan D8)
    ///
    /// Written ONLY by the removal route (`DELETE /e2ee/keys/{device}`),
    /// never by [`E2EEIdentity::revoke_device`] itself, so a device revoked
    /// with its session (logout) can still re-enroll the same id. A
    /// tombstoned id is refused on first publication and on device claim.
    /// Removed by the account-deletion cascade only.
    pub struct E2EERemovedDevice {
        /// Composite id: `{user_id}:{device_id}`
        #[serde(rename = "_id")]
        pub id: String,
        /// User the device belonged to
        pub user_id: String,
        /// The removed device id
        pub device_id: String,
        /// When the device was first removed (a repeated upsert keeps it)
        pub removed_at: Timestamp,
    }
);

impl E2EERemovedDevice {
    /// Composite row id for a tombstone
    pub fn composite_id(user_id: &str, device_id: &str) -> String {
        format!("{user_id}:{device_id}")
    }

    /// Tombstone for (user, device), stamped `removed_at`
    pub fn new(user_id: &str, device_id: &str, removed_at: Timestamp) -> Self {
        E2EERemovedDevice {
            id: Self::composite_id(user_id, device_id),
            user_id: user_id.to_string(),
            device_id: device_id.to_string(),
            removed_at,
        }
    }
}

auto_derived!(
    /// A one-time prekey awaiting consumption
    pub struct E2EEOneTimeKey {
        /// Composite id: `{user_id}:{device_id}:{key_id}`
        #[serde(rename = "_id")]
        pub id: String,
        /// User this key belongs to
        pub user_id: String,
        /// Device this key belongs to
        pub device_id: String,
        /// Key id, unique per device
        pub key_id: String,
        /// Curve25519 public key, unpadded standard base64
        pub key: String,
        /// Ed25519 signature by the device identity key
        pub signature: String,
    }
);

auto_derived!(
    /// What an envelope's ciphertext contains — routing-opaque, but clients
    /// dispatch on it and size caps differ per type (media-E2EE plan §2.2.4).
    /// MLS envelope types are only ever minted SERVER-SIDE by the `/mls`
    /// commit fan-out; the client envelope-submission route is olm-only.
    #[derive(Copy, Default)]
    #[serde(rename_all = "snake_case")]
    pub enum E2EEContentType {
        /// An Olm message (text E2EE, the slice-1..5 default)
        #[default]
        Olm,
        /// An MLS commit (opaque MLS PrivateMessage), fanned out per member
        /// device on epoch arbitration
        MlsCommit,
        /// An MLS Welcome, delivered to a newly added device
        MlsWelcome,
        /// An MLS application message (opaque MLS PrivateMessage) — the
        /// media-E2EE §3.4 downgrade ctl-announce, fanned out to the roster
        /// minus the sender. Never advances an epoch; no per-group ordering
        MlsCtl,
    }
);

auto_derived!(
    /// What an envelope was accepted for
    #[derive(Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum EnvelopeScope {
        /// The text side of protected channels
        Text,
        /// A scope this build does not know. The row still reads, and counts
        /// as an ordinary envelope
        #[serde(other)]
        Unknown,
    }

    /// An encrypted envelope awaiting delivery
    ///
    /// Deleted on acknowledged delivery; swept by TTL for dead devices. The
    /// fields below are the complete accepted server-side metadata for an
    /// E2EE message.
    pub struct E2EEEnvelope {
        /// ULID, server-generated: delivery ordering + client dedup key
        #[serde(rename = "_id")]
        pub id: String,
        /// Recipient user
        pub recipient_user_id: String,
        /// Recipient device
        pub recipient_device_id: String,
        /// Sender user — ALWAYS stamped server-side from the authenticated
        /// session (recipients treat the ratchet identity as the real
        /// authenticator; this field is routing metadata)
        pub sender_user_id: String,
        /// Sender device — asserted by the sender, verified to be a
        /// registered device of the authenticated sender
        pub sender_device_id: String,
        /// Protocol version of the payload
        pub protocol_version: i32,
        /// Per-session sequence number assigned by the sender; lets the
        /// recipient detect TTL-created gaps ("messages were lost", not
        /// silence)
        pub sequence: u64,
        /// Opaque ciphertext, unpadded standard base64. The server never
        /// interprets this. Inner structure (e.g. Olm message type) is
        /// client-defined.
        pub ciphertext: String,
        /// Server-stamped submission time
        pub timestamp: Timestamp,
        /// What the ciphertext contains (routing-opaque; clients dispatch on
        /// it, and per-type size caps apply — media-E2EE plan §2.2.4).
        /// Defaults to `olm` so pre-slice-6 rows deserialize unchanged.
        #[serde(default)]
        pub content_type: E2EEContentType,
        /// MLS group this envelope belongs to (mls_* content only) — opaque
        /// to routing; clients order commits per group by `epoch`
        #[serde(skip_serializing_if = "Option::is_none")]
        pub group_id: Option<String>,
        /// MLS epoch this envelope establishes (mls_commit/mls_welcome only)
        #[serde(skip_serializing_if = "Option::is_none")]
        pub epoch: Option<i64>,
        /// Text `mls_commit` only: the committing device, copied from the
        /// stored commit row (protected channels design §3.12.3 step 6,
        /// §8.1). Every declaration field is absent on Call commits,
        /// Welcomes and ctl envelopes, so those rows keep their earlier
        /// shape, and rows queued before the fields existed still
        /// deserialize
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub committer: Option<MlsMemberDevice>,
        /// Text `mls_commit` only: devices the commit added
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub added: Vec<MlsMemberDevice>,
        /// Text `mls_commit` only: devices the commit removed
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub removed: Vec<MlsMemberDevice>,
        /// Text `mls_commit` only: the commit row's `rejoin_intents`, in
        /// wire form
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub rejoin_intents: Vec<MlsEnvelopeRejoinIntent>,
        /// Text `mls_commit` only: the commit row's advisory
        /// `removed_reasons` (B48; never read for admission)
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub removed_reasons: Vec<MlsRemovedReason>,
        /// Submitted through `POST /e2ee/messages/control` (a receipt or a
        /// delete). Set from the route the sender used, never from the
        /// request body, and relayed to the recipient as a hint only: the
        /// server sent no push and counted no referral activity for it.
        /// Storage, acknowledgement, expiry and per-device delivery are those
        /// of any other envelope. Absent on every other row, so their stored
        /// and delivered shape is unchanged, and rows queued before the field
        /// existed read as false
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub control: bool,
        /// What the envelope was accepted for. Kept on the server: it is not
        /// part of what a recipient is sent
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<EnvelopeScope>,
    }
);

auto_derived!(
    /// A rejoin intent declared on a queued Text `mls_commit` envelope
    /// (protected channels design §8.1), in the wire form of native
    /// `wire::MlsJoinRequest`. The stored intent row has no channel id, so
    /// the channel of the commit's group is filled in when the envelope is
    /// built; `_id` and `created_at` are not carried.
    pub struct MlsEnvelopeRejoinIntent {
        /// Group the intent targets
        pub group_id: String,
        /// Channel of that group
        pub channel_id: String,
        /// Joining user
        pub user_id: String,
        /// Joining device
        pub device_id: String,
        /// KeyPackage reference the joiner nominated
        pub key_package_ref: String,
        /// Join-intent signature
        pub signature: String,
        /// Text join payload only (design §3.13): the signed generation
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub generation: Option<u32>,
        /// Text join payload only (design §3.13): the signed issue time (ms)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issued_at: Option<i64>,
    }
);

/// The two mailboxes of a device. Each has its own limits, so a full one
/// never keeps anything out of the other
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum E2EEMailbox {
    /// Private messages and calls: every envelope but the text ones, rows
    /// stored before `scope` existed and scopes this build does not know
    /// included
    Ordinary,
    /// The text side of protected channels
    Text,
}

impl E2EEEnvelope {
    /// The mailbox the envelope counts toward
    pub fn mailbox(&self) -> E2EEMailbox {
        match self.scope {
            Some(EnvelopeScope::Text) => E2EEMailbox::Text,
            Some(EnvelopeScope::Unknown) | None => E2EEMailbox::Ordinary,
        }
    }
}

impl MlsEnvelopeRejoinIntent {
    /// Wire form of a stored join intent; `channel_id` is the channel of the
    /// commit's group
    pub fn from_join_intent(intent: &MlsJoinIntent, channel_id: &str) -> Self {
        MlsEnvelopeRejoinIntent {
            group_id: intent.group_id.clone(),
            channel_id: channel_id.to_string(),
            user_id: intent.user_id.clone(),
            device_id: intent.device_id.clone(),
            key_package_ref: intent.key_package_ref.clone(),
            signature: intent.signature.clone(),
            generation: intent.generation,
            issued_at: intent.issued_at,
        }
    }
}

/// Ciphertext blobs above this size expire 24 hours after upload; smaller
/// blobs follow the 30-day envelope TTL (slice 3.5, blob lifecycle).
pub const E2EE_LARGE_BLOB_SIZE: isize = 10 * 1024 * 1024;

/// Maximum recipient devices per blob (mirrors the envelope fan-out cap)
pub const E2EE_MAX_BLOB_RECIPIENTS: usize = 128;

auto_derived!(
    /// A recipient device of an encrypted attachment blob
    pub struct E2EEBlobRecipient {
        /// Recipient user
        pub user_id: String,
        /// Recipient device
        pub device_id: String,
        /// Whether this device has fetched the blob
        pub fetched: bool,
        /// Chunked blobs only: ciphertext bytes charged to this device
        /// (F15). Absent on rows written before the field existed.
        #[serde(default)]
        pub served: i64,
    }
);

/// A device may be served a chunked blob's ciphertext this many times over
/// (F15): the cap is `size * E2EE_SERVED_FACTOR`
pub const E2EE_SERVED_FACTOR: i64 = 4;

/// Upper size bound of the one-shot large sweep. No one-shot blob is larger,
/// so the 24-hour tier never ranges over a chunked blob's size (F5).
pub const E2EE_ONE_SHOT_SWEEP_MAX: i64 = 91_000_000;

auto_derived!(
    /// An end-to-end encrypted attachment blob in TRANSIT storage
    ///
    /// The server stores an opaque ciphertext (encrypted client-side with a
    /// per-file key that travels INSIDE the message envelope ciphertext) plus
    /// the minimum routing metadata below — mirroring the envelope queue:
    /// blobs are transit storage, not history. Deleted once every declared
    /// recipient device has fetched it, with a size-tiered TTL backstop
    /// (see `E2EE_LARGE_BLOB_SIZE`) swept by crond.
    ///
    /// The recipient set is declared by the uploader at upload time; the
    /// server would learn the same set from the message envelopes anyway, so
    /// this adds nothing to the accepted metadata set.
    pub struct E2EEBlob {
        /// ULID, server-generated — creation time drives the TTL sweep
        #[serde(rename = "_id")]
        pub id: String,
        /// Uploading user (always from the authenticated session)
        pub uploader_user_id: String,
        /// Uploading device (the session's device-bound identity)
        pub uploader_device_id: String,
        /// Ciphertext size in bytes. Stored as a BSON Int64; a row written
        /// while this was an `isize` reads back unchanged on 64-bit hosts.
        pub size: i64,
        /// S3 bucket holding the ciphertext
        pub bucket_id: String,
        /// At-rest encryption nonce from the S3 upload layer. Empty for a
        /// chunked blob, which is stored raw; never branch on it, branch
        /// on `chunked`.
        pub iv: String,
        /// Id of the server file key the at-rest layer used; absent = "legacy"
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub key_id: Option<String>,
        /// Object key, frozen when the blob is minted. Absent on one-shot
        /// blobs, which live at `s3_path(id)`. Every storage access goes
        /// through `object_path()`.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub path: Option<String>,
        /// Assembled from a chunked upload session (Phase 4). Its id is the
        /// session id and its `path` the session's.
        #[serde(default)]
        pub chunked: bool,
        /// When a chunked blob expires, stamped at complete. Absent on
        /// one-shot blobs, which keep the size-tiered sweep.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub expires_at: Option<Timestamp>,
        /// Devices that may fetch this blob, with per-device fetch tracking
        pub recipients: Vec<E2EEBlobRecipient>,
    }
);

impl E2EEBlob {
    /// S3 object path for a blob id (prefixed so blob objects can never
    /// collide with content-hash file paths in the same bucket). Only the
    /// one-shot upload and the `object_path` fallback use it.
    pub fn s3_path(id: &str) -> String {
        format!("e2ee_{id}")
    }

    /// Where this blob's object is stored: the stored `path`, else the
    /// legacy `e2ee_{id}`
    pub fn object_path(&self) -> String {
        self.path.clone().unwrap_or_else(|| Self::s3_path(&self.id))
    }

    /// Whether every declared recipient device has fetched this blob
    pub fn fully_fetched(&self) -> bool {
        self.recipients.iter().all(|recipient| recipient.fetched)
    }

    /// Whether the given (user, device) may fetch this blob
    pub fn authorizes_fetch(&self, user_id: &str, device_id: &str) -> bool {
        self.recipients
            .iter()
            .any(|recipient| recipient.user_id == user_id && recipient.device_id == device_id)
    }

    /// Whether the given (user, device) may fetch this chunked blob: a
    /// declared recipient device that has not released it yet
    pub fn authorizes_chunked_fetch(&self, user_id: &str, device_id: &str) -> bool {
        self.recipients.iter().any(|recipient| {
            recipient.user_id == user_id && recipient.device_id == device_id && !recipient.fetched
        })
    }

    /// Ciphertext bytes charged to the given (user, device) so far; None
    /// when it is not a declared recipient device
    pub fn served_by(&self, user_id: &str, device_id: &str) -> Option<i64> {
        self.recipients
            .iter()
            .find(|recipient| recipient.user_id == user_id && recipient.device_id == device_id)
            .map(|recipient| recipient.served)
    }

    /// The most ciphertext bytes one device may be served of this blob
    pub fn served_cap(&self) -> i64 {
        self.size.saturating_mul(E2EE_SERVED_FACTOR)
    }
}

auto_derived!(
    /// What a daily E2EE attachment counter counts
    #[derive(Copy)]
    pub enum E2eeDayScope {
        /// Every E2EE attachment byte served (OD-R5-13); no user
        Fleet,
        /// Chunked bytes served of one sender's blobs
        Sender,
        /// Chunked bytes one recipient re-downloaded
        Recipient,
        /// One user's self-aborted chunked DM uploads
        SelfAbort,
        /// Chunked bytes signed into direct download links; no user. It
        /// only alerts and never refuses.
        Direct,
    }
);

auto_derived!(
    /// One scope's bytes for one UTC day
    ///
    /// Read and written only by `_id`. The Mongo driver stores `expires_at`
    /// as a BSON date (the TTL index reads it) and never reads or writes
    /// this struct with a typed call; the Reference driver stores it as is.
    pub struct E2eeDayCounter {
        /// `E2eeDayCounter::key`
        #[serde(rename = "_id")]
        pub id: String,
        /// What is counted
        pub scope: E2eeDayScope,
        /// The user counted; absent on the fleet and direct counters
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub user_id: Option<String>,
        /// UTC day as `yyyymmdd`
        pub day: i32,
        /// Bytes counted that day
        pub bytes: i64,
        /// `SelfAbort` only: self-aborts that day, charged or free
        #[serde(default)]
        pub count: i64,
        /// `Fleet` and `Direct` only: the half mark alert was claimed
        #[serde(default)]
        pub half_alerted: bool,
        /// `Fleet` and `Direct` only: the full mark alert was claimed
        #[serde(default)]
        pub full_alerted: bool,
        /// End of the day plus two days
        pub expires_at: Timestamp,
    }
);

impl E2eeDayCounter {
    /// The id of a counter: `fleet:{day}`, `direct:{day}`, or `s:`
    /// (sender), `r:` (recipient) or `a:` (self-abort) followed by
    /// `{len}:{user_id}:{day}`. The prefix keeps the scopes apart and the
    /// length keeps two different (user, day) apart. The fleet and direct
    /// counters have no user; a missing user elsewhere is keyed as the
    /// empty id.
    pub fn key(scope: &E2eeDayScope, user_id: Option<&str>, day: i32) -> String {
        let prefix = match scope {
            E2eeDayScope::Fleet => return format!("fleet:{day}"),
            E2eeDayScope::Direct => return format!("direct:{day}"),
            E2eeDayScope::Sender => "s",
            E2eeDayScope::Recipient => "r",
            E2eeDayScope::SelfAbort => "a",
        };
        let user_id = user_id.unwrap_or_default();
        format!("{prefix}:{}:{user_id}:{day}", user_id.len())
    }
}

auto_derived!(
    /// Outcome of charging a chunked blob's bytes to one recipient device
    pub enum E2eeServedCharge {
        /// Charged; `served_before` is the device's total before this add
        Charged { served_before: i64 },
        /// The add would pass the cap; nothing changed
        OverCap,
        /// No such blob, not a declared recipient device, or a device that
        /// released the blob; nothing changed
        NotRecipient,
    }
);

/// Maximum decoded ciphertext size of a key-backup blob (design §4.4). Fits
/// a MongoDB document with comfortable headroom; S3 offload is the escape
/// hatch if this is ever raised.
pub const E2EE_MAX_BACKUP_SIZE: usize = 8 * 1024 * 1024;

/// Maximum size of a backup blob header (the plaintext, server-visible AAD).
pub const E2EE_MAX_BACKUP_HEADER_SIZE: usize = 1024;

/// Accepted Argon2id memory-cost bounds (KiB) for a backup header. The
/// restoring client runs Argon2id on these params BEFORE the AEAD check, so
/// an unbounded header is a resource-exhaustion DoS (design §4.1 M1). The
/// server range-checks as defense in depth; the client clamps authoritatively.
pub const E2EE_BACKUP_KDF_M_MIN_KIB: u64 = 8 * 1024; // 8 MiB
pub const E2EE_BACKUP_KDF_M_MAX_KIB: u64 = 512 * 1024; // 512 MiB
/// Accepted Argon2id time-cost (iterations) bounds.
pub const E2EE_BACKUP_KDF_T_MIN: u64 = 1;
pub const E2EE_BACKUP_KDF_T_MAX: u64 = 10;
/// Accepted Argon2id parallelism bounds.
pub const E2EE_BACKUP_KDF_P_MIN: u64 = 1;
pub const E2EE_BACKUP_KDF_P_MAX: u64 = 4;

auto_derived!(
    /// A key-backup blob for one (user, device) — the recovery-code-encrypted
    /// identity + history export (slice 5.5, design §4/§5).
    ///
    /// The server stores an OPAQUE `header` (plaintext AAD: KDF salt/params +
    /// user/device/generation binding) and an OPAQUE `ciphertext`
    /// (XChaCha20-Poly1305 under a key the server never sees). It parses the
    /// header ONLY to range-check KDF params and to cross-check the
    /// header-bound `generation` against the row (`validate_header`); it can
    /// never read the backed-up keys or history. This is the feature's first
    /// deliberate key-egress artifact; its confidentiality rests entirely on
    /// the client-side recovery code.
    pub struct E2EEBackup {
        /// Composite id: `{user_id}:{device_id}`
        #[serde(rename = "_id")]
        pub id: String,
        /// Owning user (always from the authenticated session)
        pub user_id: String,
        /// Device this backup belongs to
        pub device_id: String,
        /// Opaque canonical header bytes (JSON): KDF params, salt, nonce,
        /// user_id, device_id, generation, created_at. AAD of the ciphertext.
        pub header: String,
        /// Opaque ciphertext, standard base64 (≤ `E2EE_MAX_BACKUP_SIZE` decoded)
        pub ciphertext: String,
        /// Monotonic generation — must strictly increase on every upsert;
        /// never resets, even across recovery-code rotation (design §4.5).
        pub generation: i64,
        /// When this device's backup was first created
        pub created_at: Timestamp,
        /// When it was last refreshed
        pub updated_at: Timestamp,
    }
);

impl E2EEBackup {
    /// Composite row id for a backup
    pub fn composite_id(user_id: &str, device_id: &str) -> String {
        format!("{user_id}:{device_id}")
    }

    /// Parse and validate a backup header for a PUT (design §5, M1 + M2).
    ///
    /// Fails closed on: oversized/unparseable header; wrong KDF alg;
    /// out-of-range KDF params (DoS guard); a header `generation`/`user_id`/
    /// `device_id` that disagrees with the request. The header's own bound
    /// copies of user/device/generation must match the authenticated request
    /// so the two deliberately-duplicated copies (header vs column) can never
    /// diverge — a compromised webview cannot poison the column while the
    /// AAD-bound header says otherwise.
    pub fn validate_header(
        header: &str,
        expected_user_id: &str,
        expected_device_id: &str,
        body_generation: i64,
    ) -> Result<()> {
        if header.len() > E2EE_MAX_BACKUP_HEADER_SIZE {
            return Err(create_error!(FailedValidation {
                error: "backup header too large".to_string()
            }));
        }

        let parsed: serde_json::Value = serde_json::from_str(header).map_err(|_| {
            create_error!(FailedValidation {
                error: "backup header is not valid JSON".to_string()
            })
        })?;

        let bad = |what: &str| {
            create_error!(FailedValidation {
                error: format!("backup header: {what}")
            })
        };

        if parsed.get("v").and_then(|v| v.as_u64()) != Some(1) {
            return Err(bad("unsupported version"));
        }

        let kdf = parsed.get("kdf").ok_or_else(|| bad("missing kdf"))?;
        if kdf.get("alg").and_then(|v| v.as_str()) != Some("argon2id") {
            return Err(bad("unsupported kdf alg"));
        }

        let m_kib = kdf.get("m_kib").and_then(|v| v.as_u64());
        let t = kdf.get("t").and_then(|v| v.as_u64());
        let p = kdf.get("p").and_then(|v| v.as_u64());
        match (m_kib, t, p) {
            (Some(m), Some(t), Some(p))
                if (E2EE_BACKUP_KDF_M_MIN_KIB..=E2EE_BACKUP_KDF_M_MAX_KIB).contains(&m)
                    && (E2EE_BACKUP_KDF_T_MIN..=E2EE_BACKUP_KDF_T_MAX).contains(&t)
                    && (E2EE_BACKUP_KDF_P_MIN..=E2EE_BACKUP_KDF_P_MAX).contains(&p) => {}
            _ => return Err(bad("kdf params out of range")),
        }

        // The header's bound copies MUST match the authenticated request
        if parsed.get("user_id").and_then(|v| v.as_str()) != Some(expected_user_id) {
            return Err(bad("user_id mismatch"));
        }
        if parsed.get("device_id").and_then(|v| v.as_str()) != Some(expected_device_id) {
            return Err(bad("device_id mismatch"));
        }

        // M2: header generation must equal the body generation (the two
        // copies can never diverge). serde_json numbers are i64-representable
        // here (client emits a small counter).
        let header_generation = parsed
            .get("generation")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| bad("missing generation"))?;
        if header_generation != body_generation {
            return Err(bad("generation mismatch"));
        }

        Ok(())
    }
}

/// Decode an unpadded standard base64 field of an exact byte length
fn decode_exact(value: &str, length: usize) -> Option<Vec<u8>> {
    STANDARD_NO_PAD
        .decode(value)
        .ok()
        .filter(|bytes| bytes.len() == length)
}

/// Validate a client-supplied device id: exactly 128 bits of lowercase hex
pub fn is_valid_device_id(device_id: &str) -> bool {
    device_id.len() == E2EE_DEVICE_ID_LENGTH
        && device_id
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

/// Canonical signed payload for a Curve25519 key in a given context
fn signed_key_payload(
    context: &str,
    protocol_version: i32,
    device_id: &str,
    key_id: &str,
    key: &str,
) -> String {
    format!("{context}\nprotocol_version:{protocol_version}\ndevice_id:{device_id}\nkey_id:{key_id}\nkey:{key}")
}

/// Verify an Ed25519 signature over a canonical payload
fn verify_signature(verifying_key: &VerifyingKey, payload: &str, signature: &str) -> bool {
    let Some(bytes) = decode_exact(signature, 64) else {
        return false;
    };

    let signature = Signature::from_slice(&bytes).expect("64 bytes checked above");
    verifying_key
        .verify_strict(payload.as_bytes(), &signature)
        .is_ok()
}

impl E2EEIdentity {
    /// Composite row id for a device
    pub fn composite_id(user_id: &str, device_id: &str) -> String {
        format!("{user_id}:{device_id}")
    }

    /// Canonical payload covered by the identity self-signature
    pub fn signed_payload(
        protocol_version: i32,
        device_id: &str,
        ed25519_key: &str,
        curve25519_key: &str,
    ) -> String {
        format!("{E2EE_SIGN_CONTEXT_IDENTITY}\nprotocol_version:{protocol_version}\ndevice_id:{device_id}\ned25519:{ed25519_key}\ncurve25519:{curve25519_key}")
    }

    /// Canonical payload covered by the features signature (no trailing
    /// newline, both numbers in decimal). Mirrored byte for byte in the
    /// native core
    pub fn features_payload(
        protocol_version: i32,
        device_id: &str,
        ed25519_key: &str,
        features: u32,
    ) -> String {
        format!("{E2EE_SIGN_CONTEXT_FEATURES}\n{protocol_version}\n{device_id}\n{ed25519_key}\n{features}")
    }

    /// Parse and structurally validate this identity's Ed25519 key
    pub fn verifying_key(&self) -> Option<VerifyingKey> {
        let bytes = decode_exact(&self.ed25519_key, 32)?;
        VerifyingKey::from_bytes(&bytes.try_into().expect("32 bytes checked above")).ok()
    }

    /// Verify the identity self-signature, every signed key attached to
    /// this identity and the features signature (required unless
    /// `features` is 0). Fails closed: any structural or signature failure
    /// is a rejection.
    pub fn verify(&self) -> Result<()> {
        let Some(verifying_key) = self.verifying_key() else {
            return Err(create_error!(FailedValidation {
                error: "invalid Ed25519 identity key".to_string()
            }));
        };

        if decode_exact(&self.curve25519_key, 32).is_none() {
            return Err(create_error!(FailedValidation {
                error: "invalid Curve25519 identity key".to_string()
            }));
        }

        let payload = Self::signed_payload(
            self.protocol_version,
            &self.device_id,
            &self.ed25519_key,
            &self.curve25519_key,
        );

        if !verify_signature(&verifying_key, &payload, &self.signature) {
            return Err(create_error!(FailedValidation {
                error: "invalid identity signature".to_string()
            }));
        }

        self.fallback_key.verify(
            &verifying_key,
            E2EE_SIGN_CONTEXT_FALLBACK,
            self.protocol_version,
            &self.device_id,
        )?;

        if let Some(previous) = &self.previous_fallback_key {
            previous.verify(
                &verifying_key,
                E2EE_SIGN_CONTEXT_FALLBACK,
                self.protocol_version,
                &self.device_id,
            )?;
        }

        if self.features != 0 {
            let payload = Self::features_payload(
                self.protocol_version,
                &self.device_id,
                &self.ed25519_key,
                self.features,
            );

            let verified = self
                .features_signature
                .as_deref()
                .is_some_and(|signature| verify_signature(&verifying_key, &payload, signature));

            if !verified {
                return Err(create_error!(FailedValidation {
                    error: "invalid features signature".to_string()
                }));
            }
        }

        Ok(())
    }

    /// Verify an Ed25519 signature by this device's identity key over an
    /// arbitrary canonical payload. Used by the MLS delivery service (media
    /// E2EE): credential binding at KeyPackage publish and join-intent
    /// signatures — the canonical builders live in `models/mls/model.rs`.
    pub fn verify_payload(&self, payload: &str, signature: &str) -> bool {
        let Some(verifying_key) = self.verifying_key() else {
            return false;
        };

        verify_signature(&verifying_key, payload, signature)
    }

    /// Verify a signed device-claim challenge: proof of possession of this
    /// device's Ed25519 identity key by a connecting session. The nonce is
    /// server-generated; the session id is bound into the payload so a
    /// captured proof cannot be replayed on another connection.
    pub fn verify_claim(&self, nonce: &str, session_id: &str, signature: &str) -> bool {
        let Some(verifying_key) = self.verifying_key() else {
            return false;
        };

        let payload = Self::claim_payload(&self.device_id, session_id, nonce);
        verify_signature(&verifying_key, &payload, signature)
    }

    /// Canonical payload for a device-claim proof
    pub fn claim_payload(device_id: &str, session_id: &str, nonce: &str) -> String {
        format!("acutest:e2ee:device-claim\ndevice_id:{device_id}\nsession_id:{session_id}\nnonce:{nonce}")
    }

    /// Verify a device-split proof (multi-device D5): THIS device's (the
    /// old, shared device's) Ed25519 identity key signed the move to
    /// `new_device_id` with identity key `new_ed25519`, from `session_id`.
    /// The session is bound into the payload so a captured proof cannot be
    /// replayed from another session. `proof` is unpadded standard base64
    /// of the 64-byte signature, like every other signature here; a padded
    /// one is refused.
    pub fn verify_split_proof(
        &self,
        new_device_id: &str,
        new_ed25519: &str,
        session_id: &str,
        proof: &str,
    ) -> bool {
        let Some(verifying_key) = self.verifying_key() else {
            return false;
        };

        let payload = Self::split_payload(&self.device_id, new_device_id, new_ed25519, session_id);
        verify_signature(&verifying_key, &payload, proof)
    }

    /// Canonical payload for a device-split proof (no trailing newline)
    pub fn split_payload(
        old_device_id: &str,
        new_device_id: &str,
        new_ed25519: &str,
        session_id: &str,
    ) -> String {
        format!("acutest:e2ee:device-split\nold:{old_device_id}\nnew:{new_device_id}\nnew_ed25519:{new_ed25519}\nsession:{session_id}")
    }

    /// Require that the calling session is bound to THIS device (design §8,
    /// assumption int-H3: web session tokens are refused on E2EE routes).
    ///
    /// A session becomes device-bound in exactly two ways: the MFA-gated
    /// first key publish from that session, or a bonfire device-claim proof
    /// (an Ed25519 signature over a session-bound nonce that only the
    /// holder of the device identity key can produce). Web sessions have no
    /// key material, so they can never satisfy this check — a stolen web
    /// token cannot act as an E2EE device. Defense in depth on top of key
    /// absence; the client's native layer remains the real boundary.
    pub fn assert_bound_session(&self, session_id: &str) -> Result<()> {
        if self.last_session_id != session_id {
            return Err(create_error!(NotAuthenticated));
        }

        Ok(())
    }

    /// Require that the calling session is bound to ANY of the user's
    /// registered devices (see [`Self::assert_bound_session`]). Gates E2EE
    /// routes that act as "an E2EE-capable device of this user" without
    /// naming a specific device (bundle fetch, peer device listing).
    pub async fn require_device_bound_session(
        db: &Database,
        user_id: &str,
        session_id: &str,
    ) -> Result<()> {
        for identity in db.fetch_e2ee_identities(user_id).await? {
            if identity.last_session_id == session_id {
                return Ok(());
            }
        }

        Err(create_error!(NotAuthenticated))
    }

    /// Unbind a device from `session_id`, and only from it (multi-device
    /// D5): one filtered update sets `last_session_id` to `""` iff the row
    /// is still bound to `session_id`, so it cannot clobber a twin install
    /// that re-bound the device in the meantime. Returns whether a row was
    /// unbound. The row itself stays; an empty `session_id` unbinds nothing.
    ///
    /// A `""`-bound row is still revoked by "log out other sessions"
    /// (`Account::delete_all_sessions`), on purpose (plan D5).
    pub async fn unbind_session_if(
        db: &Database,
        user_id: &str,
        device_id: &str,
        session_id: &str,
    ) -> Result<bool> {
        if session_id.is_empty() {
            return Ok(false);
        }

        db.unbind_e2ee_identity_session_if(user_id, device_id, session_id)
            .await
    }

    /// Broadcast a device-list change to the account's other devices (private
    /// topic) and to DM peers (each direct-message channel topic) — device
    /// changes are loud, both add and remove
    ///
    /// `E2EEDeviceCreate.split_from` is for the account's own devices only
    /// (multi-device D5): the twin re-claims on it. Peers get the same
    /// event without it, so they learn of a new device and nothing about
    /// which of the user's devices it left.
    pub async fn broadcast_device_change(db: &Database, user_id: &str, event: EventV1) {
        let peer_event = match &event {
            EventV1::E2EEDeviceCreate {
                user_id,
                device_id,
                split_from: Some(_),
            } => EventV1::E2EEDeviceCreate {
                user_id: user_id.clone(),
                device_id: device_id.clone(),
                split_from: None,
            },
            _ => event.clone(),
        };

        event.private(user_id.to_string()).await;

        if let Ok(channels) = db.find_direct_messages(user_id).await {
            for channel in channels {
                peer_event.clone().p(channel.id().to_string()).await;
            }
        }
    }

    /// Write the account's stored device flag (`User.has_devices`) from
    /// its current device list and return it: true while at least one
    /// device identity is published. A plain store write with no event;
    /// the flag is server-side only.
    ///
    /// Called after a first publication and after every revocation that
    /// removed a device (see [`Self::revoke_device`]).
    pub async fn sync_has_devices(db: &Database, user_id: &str) -> Result<bool> {
        let has_devices = !db.fetch_e2ee_identities(user_id).await?.is_empty();
        db.update_user(
            user_id,
            &crate::PartialUser {
                has_devices: Some(has_devices),
                ..Default::default()
            },
            vec![],
        )
        .await?;

        Ok(has_devices)
    }

    /// Revoke a device: delete its identity, one-time keys and queued
    /// envelopes, then notify. Idempotent; returns whether the device existed.
    ///
    /// While `[features.protected_channels] formats_v2` is on, the delete
    /// sits between two pending passes (6.3 "Device revocation", S2-D17a,
    /// #219): every open Text group holding the device queues it for
    /// removal (or gets `signer_lost` if it signed the channel's list,
    /// S2-D15), and each channel written gets `ProtectedChannelChanged`.
    /// A failed pending pass fails the revocation closed. With the flag
    /// off this is the S1 revocation.
    ///
    /// Wired into: `DELETE /e2ee/keys/{device}`, session revocation/logout
    /// (`Session::delete`), every sign-out-everywhere path
    /// (`Account::delete_all_sessions`, behind `Account::disable`) and the
    /// same-session predecessor sweep (key publish, bonfire device claim).
    ///
    /// Never writes an [`E2EERemovedDevice`] tombstone: only the removal
    /// route does, so a device revoked with its session can re-enroll.
    ///
    /// A revoked device leaves any call it is in (its `user:device` seat
    /// and screen legs, best-effort, after the broadcast).
    pub async fn revoke_device(db: &Database, user_id: &str, device_id: &str) -> Result<bool> {
        Self::revoke_device_inner(db, user_id, device_id, true).await
    }

    /// [`Self::revoke_device`], with the call-seat eviction only when
    /// `evict`. Only the same-session predecessor sweep passes `false`.
    async fn revoke_device_inner(
        db: &Database,
        user_id: &str,
        device_id: &str,
        evict: bool,
    ) -> Result<bool> {
        let formats_v2 = revolt_config::config()
            .await
            .features
            .protected_channels
            .formats_v2;

        Self::revoke_device_publishing(db, user_id, device_id, formats_v2, evict, |topic, event| {
            event.p(topic)
        })
        .await
    }

    /// [`Self::revoke_device`] with the flag and the publish of the
    /// `ProtectedChannelChanged` events passed in (`publish(topic, event)`;
    /// the topic is the channel id: viewers only, 7.5). The channels the
    /// passes wrote are announced even when a later step fails: a repeat
    /// pass returns only new writes, so a retry would never announce them.
    pub(crate) async fn revoke_device_publishing<F, Fut>(
        db: &Database,
        user_id: &str,
        device_id: &str,
        formats_v2: bool,
        evict: bool,
        mut publish: F,
    ) -> Result<bool>
    where
        F: FnMut(String, EventV1) -> Fut,
        Fut: Future<Output = ()>,
    {
        let mut changed = BTreeSet::new();
        let result = async {
            if formats_v2 {
                // (1) Before the delete: a failure leaves the device intact
                Self::pending_device_pass(db, user_id, device_id, &mut changed).await?;
            }
            Self::delete_revoked_device(db, user_id, device_id, formats_v2, evict, &mut changed)
                .await
        }
        .await;

        for channel_id in changed {
            publish(
                channel_id.clone(),
                EventV1::ProtectedChannelChanged {
                    id: channel_id,
                    scope: vec![PROTECTED_SCOPE_TEXT_GROUP.to_string()],
                },
            )
            .await;
        }

        result
    }

    /// One pending pass of a revocation: `add_pending_device_removal`
    /// (both drivers, one claimed transaction), collecting the channels it
    /// wrote into `changed`
    pub(crate) async fn pending_device_pass(
        db: &Database,
        user_id: &str,
        device_id: &str,
        changed: &mut BTreeSet<String>,
    ) -> Result<()> {
        changed.extend(
            db.add_pending_device_removal(user_id, device_id, Timestamp::now_utc())
                .await?,
        );
        Ok(())
    }

    /// The S1 revocation (delete, KeyPackages, `E2EEDeviceDelete`; the
    /// stored device flag is re-synced right after a delete that removed
    /// a row, best-effort) with,
    /// while `formats_v2` is on, the second pending pass between the
    /// KeyPackage delete and the broadcast: it catches a Text commit that
    /// added the device after the first pass. If that pass fails the device
    /// is already gone; the broadcast still runs (a retry finds nothing to
    /// delete and would never send it) and the error is returned. A device
    /// this call removed then leaves any call it is in when `evict`.
    pub(crate) async fn delete_revoked_device(
        db: &Database,
        user_id: &str,
        device_id: &str,
        formats_v2: bool,
        #[cfg_attr(not(feature = "voice"), allow(unused_variables))] evict: bool,
        changed: &mut BTreeSet<String>,
    ) -> Result<bool> {
        let existed = db.delete_e2ee_device(user_id, device_id).await?;

        // The account's stored device flag follows the removal. Best-effort:
        // the device is already gone, so a failed write never fails the
        // revocation
        if existed {
            if let Err(error) = Self::sync_has_devices(db, user_id).await {
                revolt_config::capture_error(&error);
            }
        }

        // A revoked device's MLS KeyPackages must leave the directory with
        // it — a claim against a dead device would brick the joiner's
        // Welcome (media E2EE, slice 6)
        db.delete_mls_key_packages(user_id, device_id).await?;

        let second_pass = if formats_v2 {
            Self::pending_device_pass(db, user_id, device_id, changed).await
        } else {
            Ok(())
        };

        if existed {
            Self::broadcast_device_change(
                db,
                user_id,
                EventV1::E2EEDeviceDelete {
                    user_id: user_id.to_string(),
                    device_id: device_id.to_string(),
                },
            )
            .await;
        }

        // Only a device this call removed; without the `voice` feature
        // the binary has no voice client and revocation stops here
        #[cfg(feature = "voice")]
        if existed && evict {
            let voice_client = crate::voice::VoiceClient::from_revolt_config().await;
            crate::voice::evict_revoked_device(&voice_client, user_id, device_id).await;
        }

        second_pass.map(|()| existed)
    }

    /// Revoke every device bound to a given session (session revoked, token
    /// invalidated or user logged out — the device dies with its session)
    pub async fn revoke_devices_for_session(
        db: &Database,
        user_id: &str,
        session_id: &str,
    ) -> Result<()> {
        for identity in db.fetch_e2ee_identities(user_id).await? {
            if identity.last_session_id == session_id {
                Self::revoke_device(db, user_id, &identity.device_id).await?;
            }
        }

        Ok(())
    }

    /// Same-session predecessor sweep (device-lifecycle fixes design §2,
    /// rev 2): one session = one client install = one native store, so any
    /// OTHER identity row still bound to `session_id` is a provably wiped
    /// predecessor — its private keys were destroyed when this install
    /// minted the device it is now proving/publishing. Revoke them: loud
    /// (the existing E2EEDeviceDelete broadcast), best-effort (a failure
    /// leaves the status quo ante — callers never fail the publish/claim
    /// on it), and recurring (runs on first publication AND on every
    /// accepted device claim, so a crash between insert and sweep
    /// self-heals on the next connect).
    ///
    /// Named assumption (reviewer, rev 2): "one session = one install" is
    /// not server-enforced. A COPIED session token that enables E2EE on a
    /// second install revokes the first install's device — loud and
    /// recoverable; token sharing is outside the supported model.
    ///
    /// `also_keep` is never swept either: a split publication passes its
    /// `split_from` (multi-device D5), the device a twin install still
    /// uses. The publication unbinds it first, so the sweep would not
    /// match it anyway; the explicit exclusion keeps it safe from a
    /// binding that changed in between. A device claim passes `None`.
    pub async fn revoke_same_session_predecessors(
        db: &Database,
        user_id: &str,
        session_id: &str,
        keep_device_id: &str,
        also_keep: Option<&str>,
    ) {
        let Ok(identities) = db.fetch_e2ee_identities(user_id).await else {
            // Best-effort: an unreadable listing = no sweep this cycle
            return;
        };

        for identity in identities {
            if identity.device_id != keep_device_id
                && also_keep != Some(identity.device_id.as_str())
                && identity.last_session_id == session_id
            {
                // Best-effort per row; the broadcast inside revoke_device
                // keeps every successful removal loud. A predecessor is
                // this same install under its old id, possibly still
                // seated in a call, so its seat stays
                let _ = Self::revoke_device_inner(db, user_id, &identity.device_id, false).await;
            }
        }
    }
}

impl E2EESignedKey {
    /// Verify this key's signature in the given context
    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        context: &str,
        protocol_version: i32,
        device_id: &str,
    ) -> Result<()> {
        if decode_exact(&self.key, 32).is_none() {
            return Err(create_error!(FailedValidation {
                error: "invalid Curve25519 key".to_string()
            }));
        }

        let payload =
            signed_key_payload(context, protocol_version, device_id, &self.key_id, &self.key);

        if !verify_signature(verifying_key, &payload, &self.signature) {
            return Err(create_error!(FailedValidation {
                error: "invalid key signature".to_string()
            }));
        }

        Ok(())
    }
}

#[cfg(test)]
mod envelope_shape_tests {
    use iso8601_timestamp::Timestamp;

    use revolt_models::v0;

    use super::{E2EEContentType, E2EEEnvelope, EnvelopeScope, MlsEnvelopeRejoinIntent};
    use crate::{MlsJoinIntent, MlsMemberDevice, MlsRemovalReason, MlsRemovedReason};

    /// A queued Call `mls_commit` row exactly as `996641f1` serialized it
    const CALL_COMMIT_ROW_AT_996641F1: &str = r#"{"_id":"01JA0000000000000000000ENV","recipient_user_id":"01JA00000000000000000USERB","recipient_device_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","sender_user_id":"01JA00000000000000000USERA","sender_device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","protocol_version":1,"sequence":0,"ciphertext":"Y29tbWl0","timestamp":"1970-01-01T00:00:00.000Z","content_type":"mls_commit","group_id":"0000000000000000000000000000000000000000000000000000000000000001","epoch":4}"#;

    /// The BSON keys of that row at `996641f1`, in order
    const CALL_COMMIT_ROW_KEYS_AT_996641F1: [&str; 12] = [
        "_id",
        "recipient_user_id",
        "recipient_device_id",
        "sender_user_id",
        "sender_device_id",
        "protocol_version",
        "sequence",
        "ciphertext",
        "timestamp",
        "content_type",
        "group_id",
        "epoch",
    ];

    fn call_commit_row() -> E2EEEnvelope {
        E2EEEnvelope {
            id: "01JA0000000000000000000ENV".to_string(),
            recipient_user_id: "01JA00000000000000000USERB".to_string(),
            recipient_device_id: "b".repeat(32),
            sender_user_id: "01JA00000000000000000USERA".to_string(),
            sender_device_id: "a".repeat(32),
            protocol_version: 1,
            sequence: 0,
            ciphertext: "Y29tbWl0".to_string(),
            timestamp: Timestamp::UNIX_EPOCH,
            content_type: E2EEContentType::MlsCommit,
            group_id: Some(format!("{}1", "0".repeat(63))),
            epoch: Some(4),
            committer: None,
            added: vec![],
            removed: vec![],
            rejoin_intents: vec![],
            removed_reasons: vec![],
            control: false,
            scope: None,
        }
    }

    fn device(user_id: &str, fill: &str) -> MlsMemberDevice {
        MlsMemberDevice {
            user_id: user_id.to_string(),
            device_id: fill.repeat(32),
        }
    }

    fn join_intent() -> MlsJoinIntent {
        MlsJoinIntent {
            id: MlsJoinIntent::composite_id(
                &format!("{}1", "0".repeat(63)),
                "01JA00000000000000000USERB",
                &"b".repeat(32),
            ),
            group_id: format!("{}1", "0".repeat(63)),
            user_id: "01JA00000000000000000USERB".to_string(),
            device_id: "b".repeat(32),
            key_package_ref: "a3ByZWY".to_string(),
            signature: "c2ln".to_string(),
            created_at: Timestamp::UNIX_EPOCH,
            generation: None,
            issued_at: None,
            protocol: None,
        }
    }

    fn text_commit_row() -> E2EEEnvelope {
        E2EEEnvelope {
            committer: Some(device("01JA00000000000000000USERA", "a")),
            added: vec![device("01JA00000000000000000USERC", "c")],
            removed: vec![device("01JA00000000000000000USERB", "b")],
            rejoin_intents: vec![MlsEnvelopeRejoinIntent::from_join_intent(
                &join_intent(),
                "01JA0000000000000000CHANNEL",
            )],
            removed_reasons: vec![MlsRemovedReason {
                user_id: "01JA00000000000000000USERB".to_string(),
                device_id: "b".repeat(32),
                reason: MlsRemovalReason::Rejoin,
            }],
            ..call_commit_row()
        }
    }

    /// Decision 1: a Call row is stored exactly as before
    #[test]
    fn call_commit_row_serializes_like_996641f1() {
        let row = call_commit_row();
        assert_eq!(
            serde_json::to_string(&row).unwrap(),
            CALL_COMMIT_ROW_AT_996641F1
        );

        let document = bson::to_document(&row).unwrap();
        let keys: Vec<&str> = document.keys().map(String::as_str).collect();
        assert_eq!(keys, CALL_COMMIT_ROW_KEYS_AT_996641F1);
        assert_eq!(bson::from_document::<E2EEEnvelope>(document).unwrap(), row);
    }

    /// [A#14] A row queued before the declarations existed still
    /// deserializes, from JSON and from a BSON document without the keys
    #[test]
    fn row_queued_before_declarations_still_deserializes() {
        let parsed: E2EEEnvelope = serde_json::from_str(CALL_COMMIT_ROW_AT_996641F1)
            .expect("a row without declaration keys must deserialize");
        assert_eq!(parsed, call_commit_row());

        let mut document = bson::to_document(&text_commit_row()).unwrap();
        for key in [
            "committer",
            "added",
            "removed",
            "rejoin_intents",
            "removed_reasons",
        ] {
            assert!(document.remove(key).is_some(), "{key} was not stored");
        }
        assert_eq!(
            bson::from_document::<E2EEEnvelope>(document).unwrap(),
            call_commit_row()
        );
    }

    /// Decision 7: a Text commit row stores every declaration and delivers
    /// it on the v0 envelope, `rejoin_intents` in wire form
    #[test]
    fn text_commit_row_carries_the_declarations() {
        let row = text_commit_row();
        let document = bson::to_document(&row).unwrap();
        assert_eq!(bson::from_document::<E2EEEnvelope>(document).unwrap(), row);

        let delivered: v0::E2EEMessage = row.into();
        assert_eq!(
            delivered.committer,
            Some(v0::MlsMemberDevice {
                user_id: "01JA00000000000000000USERA".to_string(),
                device_id: "a".repeat(32),
            })
        );
        assert_eq!(delivered.added.len(), 1);
        assert_eq!(delivered.added[0].user_id, "01JA00000000000000000USERC");
        assert_eq!(delivered.removed.len(), 1);
        assert_eq!(delivered.removed[0].user_id, "01JA00000000000000000USERB");
        assert_eq!(
            delivered.rejoin_intents,
            vec![join_intent().into_rejoin_intent_info("01JA0000000000000000CHANNEL")]
        );
        assert_eq!(
            delivered.removed_reasons,
            vec![v0::MlsRemovedReasonInfo {
                user_id: "01JA00000000000000000USERB".to_string(),
                device_id: "b".repeat(32),
                reason: v0::MlsRemovalReason::Rejoin,
            }]
        );
    }

    /// A Call row delivers the 996641f1 envelope (no declaration keys)
    #[test]
    fn call_commit_row_delivers_no_declarations() {
        let delivered: v0::E2EEMessage = call_commit_row().into();
        let value = serde_json::to_value(&delivered).unwrap();
        for key in [
            "committer",
            "added",
            "removed",
            "rejoin_intents",
            "removed_reasons",
        ] {
            assert!(value.get(key).is_none(), "{key} on a Call envelope");
        }
    }

    /// An olm row as `POST /e2ee/messages` queued it before `control`
    /// existed
    const OLM_ROW_BEFORE_CONTROL: &str = r#"{"_id":"01JA0000000000000000000ENV","recipient_user_id":"01JA00000000000000000USERB","recipient_device_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","sender_user_id":"01JA00000000000000000USERA","sender_device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","protocol_version":1,"sequence":7,"ciphertext":"b2xt","timestamp":"1970-01-01T00:00:00.000Z","content_type":"olm"}"#;

    fn olm_row() -> E2EEEnvelope {
        E2EEEnvelope {
            sequence: 7,
            ciphertext: "b2xt".to_string(),
            content_type: E2EEContentType::Olm,
            group_id: None,
            epoch: None,
            ..call_commit_row()
        }
    }

    /// Slice 3: a row queued before the control flag reads as an ordinary
    /// envelope, a false flag is never written (so an ordinary row keeps the
    /// shape it had), and a control row keeps its flag through JSON, BSON and
    /// the v0 envelope that the drain and the live event deliver.
    ///
    /// Control: drop `skip_serializing_if` (the false flag is written) or
    /// `default` (the old row fails to parse).
    #[test]
    fn control_flag_is_absent_unless_set_and_old_rows_read_false() {
        let old: E2EEEnvelope =
            serde_json::from_str(OLM_ROW_BEFORE_CONTROL).expect("an old row must deserialize");
        assert!(!old.control);
        assert_eq!(old, olm_row());

        let document = bson::to_document(&olm_row()).unwrap();
        assert!(!document.contains_key("control"), "{document}");
        assert!(
            !bson::from_document::<E2EEEnvelope>(document)
                .unwrap()
                .control
        );
        assert_eq!(
            serde_json::to_string(&olm_row()).unwrap(),
            OLM_ROW_BEFORE_CONTROL
        );

        let control = E2EEEnvelope {
            control: true,
            ..olm_row()
        };
        let document = bson::to_document(&control).unwrap();
        assert!(
            matches!(document.get_bool("control"), Ok(true)),
            "{document}"
        );
        assert_eq!(
            bson::from_document::<E2EEEnvelope>(document).unwrap(),
            control
        );
        let json = serde_json::to_value(&control).unwrap();
        assert_eq!(json["control"], serde_json::json!(true));
        assert_eq!(
            serde_json::from_value::<E2EEEnvelope>(json).unwrap(),
            control
        );

        let delivered: v0::E2EEMessage = control.into();
        assert!(delivered.control);
        let delivered: v0::E2EEMessage = olm_row().into();
        assert!(!delivered.control);
    }

    /// `scope` is additive on the stored row, and what a recipient is sent
    /// is the same with and without it
    #[test]
    fn scope_is_stored_when_set_and_never_delivered() {
        let old: E2EEEnvelope =
            serde_json::from_str(OLM_ROW_BEFORE_CONTROL).expect("an old row must deserialize");
        assert_eq!(old.scope, None);
        assert_eq!(serde_json::to_string(&old).unwrap(), OLM_ROW_BEFORE_CONTROL);

        let text = E2EEEnvelope {
            scope: Some(EnvelopeScope::Text),
            ..olm_row()
        };
        let document = bson::to_document(&text).unwrap();
        assert_eq!(document.get_str("scope").unwrap(), "text");
        assert_eq!(
            bson::from_document::<E2EEEnvelope>(document).unwrap(),
            text
        );

        // Control: the `serde(other)` removed, and the row stops decoding
        let mut later = bson::to_document(&text).unwrap();
        later.insert("scope", "a_later_one");
        let later: E2EEEnvelope = bson::from_document(later).expect("still reads");
        assert_eq!(later.scope, Some(EnvelopeScope::Unknown));

        let delivered = |row: E2EEEnvelope| {
            serde_json::to_string(&v0::E2EEMessage::from(row)).expect("serializes")
        };
        assert_eq!(delivered(text), delivered(olm_row()));
    }
}

impl E2EEOneTimeKey {
    /// Composite row id for a one-time key
    pub fn composite_id(user_id: &str, device_id: &str, key_id: &str) -> String {
        format!("{user_id}:{device_id}:{key_id}")
    }

    /// Verify this key's signature against the owning device's identity
    pub fn verify(&self, identity: &E2EEIdentity) -> Result<()> {
        let Some(verifying_key) = identity.verifying_key() else {
            return Err(create_error!(FailedValidation {
                error: "invalid Ed25519 identity key".to_string()
            }));
        };

        if decode_exact(&self.key, 32).is_none() {
            return Err(create_error!(FailedValidation {
                error: "invalid Curve25519 key".to_string()
            }));
        }

        let payload = signed_key_payload(
            E2EE_SIGN_CONTEXT_ONE_TIME,
            identity.protocol_version,
            &self.device_id,
            &self.key_id,
            &self.key,
        );

        if !verify_signature(&verifying_key, &payload, &self.signature) {
            return Err(create_error!(FailedValidation {
                error: "invalid one-time key signature".to_string()
            }));
        }

        Ok(())
    }
}

#[cfg(test)]
mod multi_device_tests {
    use iso8601_timestamp::Timestamp;

    use super::super::tests::make_device;
    use super::{E2EEIdentity, E2EERemovedDevice};
    use crate::Database;

    /// The stored tombstone for (user, device), read past the trait (which
    /// deliberately has no fetch)
    async fn stored_tombstone(db: &Database, user_id: &str, device_id: &str) -> Option<E2EERemovedDevice> {
        let id = E2EERemovedDevice::composite_id(user_id, device_id);
        match db {
            Database::Reference(reference) => {
                reference.e2ee_removed_devices.lock().await.get(&id).cloned()
            }
            #[cfg(feature = "mongodb")]
            Database::MongoDb(mongo) => mongo
                .col::<E2EERemovedDevice>("e2ee_removed_devices")
                .find_one(bson::doc! { "_id": &id })
                .await
                .expect("find_one"),
        }
    }

    /// Multi-device D5: unbinding matches only while the row is bound to
    /// the given session, keeps the row (bound to `""`), and never undoes a
    /// binding another session made in the meantime
    #[tokio::test]
    async fn unbind_session_if_only_unbinds_its_own_binding() {
        database_test!(|db| async move {
            let device = make_device("user_unbind");
            let device_id = device.identity.device_id.clone();
            let mut identity = device.identity.clone();
            identity.last_session_id = "S1".to_string();
            db.insert_e2ee_identity(&identity).await.unwrap();
            let seen = db
                .fetch_e2ee_identity("user_unbind", &device_id)
                .await
                .unwrap()
                .last_seen_at;

            // Another session, another user, another device: no match
            assert!(!E2EEIdentity::unbind_session_if(&db, "user_unbind", &device_id, "S2")
                .await
                .unwrap());
            assert!(!E2EEIdentity::unbind_session_if(&db, "user_other", &device_id, "S1")
                .await
                .unwrap());
            assert!(!E2EEIdentity::unbind_session_if(&db, "user_unbind", &"f".repeat(32), "S1")
                .await
                .unwrap());
            assert_eq!(
                db.fetch_e2ee_identity("user_unbind", &device_id)
                    .await
                    .unwrap()
                    .last_session_id,
                "S1",
                "a non-matching unbind must leave the binding alone"
            );

            // The bound session: unbound, row kept, last_seen_at untouched
            assert!(E2EEIdentity::unbind_session_if(&db, "user_unbind", &device_id, "S1")
                .await
                .unwrap());
            let row = db
                .fetch_e2ee_identity("user_unbind", &device_id)
                .await
                .expect("an unbound row stays");
            assert_eq!(row.last_session_id, "");
            assert_eq!(row.last_seen_at, seen);

            // Once unbound, the same call no longer matches, and an empty
            // session id never unbinds anything
            assert!(!E2EEIdentity::unbind_session_if(&db, "user_unbind", &device_id, "S1")
                .await
                .unwrap());
            assert!(!E2EEIdentity::unbind_session_if(&db, "user_unbind", &device_id, "")
                .await
                .unwrap());

            // A twin re-binds the device (S_twin) after the caller last
            // read it as S1: the caller's unbind for S1 must not undo it
            db.update_e2ee_identity_session("user_unbind", &device_id, "S_twin", Timestamp::now_utc())
                .await
                .unwrap();
            assert!(!db
                .unbind_e2ee_identity_session_if("user_unbind", &device_id, "S1")
                .await
                .unwrap());
            assert_eq!(
                db.fetch_e2ee_identity("user_unbind", &device_id)
                    .await
                    .unwrap()
                    .last_session_id,
                "S_twin",
                "an unbind for a stale session clobbered the twin's binding"
            );
        });
    }

    /// Multi-device D8: a tombstone upsert is idempotent (one row, the
    /// first `removed_at` kept), scoped to (user, device), and removed for
    /// one user only by the cascade op
    #[tokio::test]
    async fn removed_device_tombstones_are_idempotent_and_scoped() {
        database_test!(|db| async move {
            let (a, b) = ("a".repeat(32), "b".repeat(32));
            assert!(!db.is_e2ee_device_removed("user_tomb", &a).await.unwrap());

            let first = E2EERemovedDevice::new("user_tomb", &a, Timestamp::UNIX_EPOCH);
            db.upsert_e2ee_removed_device(&first).await.unwrap();
            db.upsert_e2ee_removed_device(&E2EERemovedDevice::new(
                "user_tomb",
                &a,
                Timestamp::now_utc(),
            ))
            .await
            .unwrap();

            assert!(db.is_e2ee_device_removed("user_tomb", &a).await.unwrap());
            assert!(!db.is_e2ee_device_removed("user_tomb", &b).await.unwrap());
            assert!(!db.is_e2ee_device_removed("user_tomb_other", &a).await.unwrap());
            assert_eq!(
                stored_tombstone(&db, "user_tomb", &a).await,
                Some(first),
                "a repeated upsert must keep the first tombstone as it is"
            );

            db.upsert_e2ee_removed_device(&E2EERemovedDevice::new(
                "user_tomb_other",
                &a,
                Timestamp::UNIX_EPOCH,
            ))
            .await
            .unwrap();

            // One row for the repeated upsert, and the other user's survives
            assert_eq!(
                db.delete_all_e2ee_removed_devices("user_tomb").await.unwrap(),
                1
            );
            assert!(!db.is_e2ee_device_removed("user_tomb", &a).await.unwrap());
            assert!(db.is_e2ee_device_removed("user_tomb_other", &a).await.unwrap());
            assert_eq!(
                db.delete_all_e2ee_removed_devices("user_tomb").await.unwrap(),
                0
            );
        });
    }

    /// Multi-device D5 (audit MINOR-6b): the predecessor sweep spares the
    /// kept device and `also_keep`, even while both are still bound to the
    /// sweeping session, and revokes every other row bound to it
    #[tokio::test]
    async fn predecessor_sweep_spares_also_keep() {
        database_test!(|db| async move {
            let user = "user_sweep";
            let [kept, split_from, predecessor, elsewhere] = std::array::from_fn(|n| {
                let mut identity = make_device(user).identity;
                identity.last_session_id = if n == 3 { "S2" } else { "S1" }.to_string();
                identity
            });
            for identity in [&kept, &split_from, &predecessor, &elsewhere] {
                db.insert_e2ee_identity(identity).await.unwrap();
            }

            E2EEIdentity::revoke_same_session_predecessors(
                &db,
                user,
                "S1",
                &kept.device_id,
                Some(&split_from.device_id),
            )
            .await;

            for (identity, survives) in [
                (&kept, true),
                (&split_from, true),
                (&predecessor, false),
                (&elsewhere, true),
            ] {
                assert_eq!(
                    db.fetch_e2ee_identity(user, &identity.device_id).await.is_ok(),
                    survives,
                    "device {} (bound to {})",
                    identity.device_id,
                    identity.last_session_id
                );
            }

            // Without `also_keep` the same row is an ordinary predecessor
            E2EEIdentity::revoke_same_session_predecessors(&db, user, "S1", &kept.device_id, None)
                .await;
            assert!(db.fetch_e2ee_identity(user, &split_from.device_id).await.is_err());
            assert!(db.fetch_e2ee_identity(user, &kept.device_id).await.is_ok());
        });
    }

    /// Multi-device D8: revocation alone (the session-delete path) never
    /// writes a tombstone, so the same install can re-enroll the id
    #[tokio::test]
    async fn revoke_device_writes_no_tombstone() {
        database_test!(|db| async move {
            let device = make_device("user_revoke");
            db.insert_e2ee_identity(&device.identity).await.unwrap();

            assert!(E2EEIdentity::revoke_device(&db, "user_revoke", &device.identity.device_id)
                .await
                .unwrap());
            assert!(!db
                .is_e2ee_device_removed("user_revoke", &device.identity.device_id)
                .await
                .unwrap());

            // And the id can be published again
            db.insert_e2ee_identity(&device.identity)
                .await
                .expect("a revoked (not removed) id re-enrolls");
        });
    }
}

#[cfg(test)]
mod device_flag_tests {
    use super::super::tests::make_device;
    use super::E2EEIdentity;
    use crate::{Database, User};

    async fn insert_user(db: &Database, id: &str, has_devices: bool) {
        db.insert_user(&User {
            id: id.to_string(),
            username: format!("Flag{id}"),
            discriminator: "1001".to_string(),
            has_devices,
            ..Default::default()
        })
        .await
        .unwrap();
    }

    async fn stored_flag(db: &Database, id: &str) -> bool {
        db.fetch_user(id).await.unwrap().has_devices
    }

    /// A publication followed by the sync stores `true` and returns it.
    /// Mutations: the sync not writing, or writing a constant `false`.
    #[tokio::test]
    async fn sync_after_a_publication_stores_true() {
        database_test!(|db| async move {
            let user = "user_flag_publish";
            insert_user(&db, user, false).await;
            assert!(!stored_flag(&db, user).await, "the control: no flag yet");

            db.insert_e2ee_identity(&make_device(user).identity)
                .await
                .unwrap();
            assert!(E2EEIdentity::sync_has_devices(&db, user).await.unwrap());
            assert!(stored_flag(&db, user).await, "the flag was not stored");
        });
    }

    /// A sync on an account with no device writes `false` over a stale
    /// `true`, and another account's device does not count. Mutations: the
    /// sync skipping the write when the list is empty, or reading devices
    /// across accounts.
    #[tokio::test]
    async fn sync_without_devices_stores_false() {
        database_test!(|db| async move {
            let user = "user_flag_none";
            insert_user(&db, user, true).await;
            db.insert_e2ee_identity(&make_device("user_flag_someone_else").identity)
                .await
                .unwrap();
            assert!(stored_flag(&db, user).await, "the control: a stale flag");

            assert!(!E2EEIdentity::sync_has_devices(&db, user).await.unwrap());
            assert!(!stored_flag(&db, user).await, "the stale flag survived");
        });
    }

    /// Revoking the account's last device clears the stored flag.
    /// Mutation: the sync call removed from `delete_revoked_device`.
    #[tokio::test]
    async fn revoking_the_last_device_clears_the_flag() {
        database_test!(|db| async move {
            let user = "user_flag_last";
            insert_user(&db, user, false).await;
            let device = make_device(user).identity;
            db.insert_e2ee_identity(&device).await.unwrap();
            assert!(E2EEIdentity::sync_has_devices(&db, user).await.unwrap());
            assert!(stored_flag(&db, user).await, "the control: flag set");

            assert!(E2EEIdentity::revoke_device(&db, user, &device.device_id)
                .await
                .unwrap());
            assert!(
                !stored_flag(&db, user).await,
                "the flag outlived the last device"
            );
        });
    }

    /// Revoking one of two devices keeps the stored flag. Mutation: the
    /// revocation writing `false` instead of syncing from the device list.
    #[tokio::test]
    async fn revoking_one_of_two_devices_keeps_the_flag() {
        database_test!(|db| async move {
            let user = "user_flag_two";
            insert_user(&db, user, false).await;
            let (gone, kept) = (make_device(user).identity, make_device(user).identity);
            db.insert_e2ee_identity(&gone).await.unwrap();
            db.insert_e2ee_identity(&kept).await.unwrap();
            assert!(E2EEIdentity::sync_has_devices(&db, user).await.unwrap());

            assert!(E2EEIdentity::revoke_device(&db, user, &gone.device_id)
                .await
                .unwrap());
            assert!(stored_flag(&db, user).await, "a device remains");
            assert!(db.fetch_e2ee_identity(user, &kept.device_id).await.is_ok());
        });
    }

    /// A failed flag write never fails the revocation: the device is gone
    /// and the call answers that it existed. The reference store fails the
    /// write for an account with no user row (Mongo test builds panic on a
    /// failed write instead, see the match). Mutation: the sync error
    /// propagated (`?`) instead of captured.
    #[tokio::test]
    async fn a_failed_flag_write_never_fails_the_revocation() {
        database_test!(|db| async move {
            let user = "user_flag_failing";
            let device = make_device(user).identity;
            db.insert_e2ee_identity(&device).await.unwrap();

            match &db {
                // No user row: the reference store answers the write NotFound
                Database::Reference(_) => {
                    assert!(
                        E2EEIdentity::sync_has_devices(&db, user).await.is_err(),
                        "the control: the write fails without a user row"
                    );
                }
                // The Mongo driver's `query!` unwraps a failed write in debug
                // builds (release builds return the error), so a failed flag
                // write is only observable on the reference store in tests
                #[cfg(feature = "mongodb")]
                Database::MongoDb(_) => return,
            }

            assert!(E2EEIdentity::revoke_device(&db, user, &device.device_id)
                .await
                .expect("a failed flag write must not fail the revocation"));
            assert!(db
                .fetch_e2ee_identity(user, &device.device_id)
                .await
                .is_err());
        });
    }
}

#[cfg(test)]
mod revoke_eviction_wiring_tests {
    /// The body of `async fn fn_name` in this file: comment lines dropped,
    /// and whitespace kept only between two identifier characters, so the
    /// needles below do not depend on line breaks or a trailing comma
    fn fn_body(fn_name: &str) -> String {
        const SOURCE: &str = include_str!("model.rs");
        // A generic fn (`revoke_device_publishing<F, Fut>(`) is found too
        let headers = [format!("async fn {fn_name}("), format!("async fn {fn_name}<")];
        let found: Vec<usize> = headers
            .iter()
            .flat_map(|header| SOURCE.match_indices(header.as_str()).map(|(at, _)| at))
            .collect();
        assert_eq!(found.len(), 1, "exactly one `async fn {fn_name}`");
        let at = found[0];
        let open = at + SOURCE[at..].find('{').expect("a body");
        let mut depth = 0usize;
        let mut close = None;
        for (i, ch) in SOURCE[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let text = SOURCE[open..=close.expect("a closed body")]
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join(" ");

        let ident = |ch: char| ch.is_alphanumeric() || ch == '_';
        let chars: Vec<char> = text.chars().collect();
        let mut body = String::new();
        for (i, &ch) in chars.iter().enumerate() {
            if !ch.is_whitespace() {
                body.push(ch);
                continue;
            }
            let before = body.chars().last();
            let after = chars[i + 1..].iter().copied().find(|c| !c.is_whitespace());
            if before.is_some_and(ident) && after.is_some_and(ident) {
                body.push(' ');
            }
        }
        body.replace(",)", ")")
    }

    /// Every public revocation evicts: `revoke_device` is the evicting
    /// inner call and nothing else, and the session path goes through it
    #[test]
    fn public_revocation_takes_the_evicting_path() {
        assert_eq!(
            fn_body("revoke_device"),
            "{Self::revoke_device_inner(db,user_id,device_id,true).await}"
        );
        let session = fn_body("revoke_devices_for_session");
        assert!(
            session.contains("Self::revoke_device(db,user_id,&identity.device_id).await?;"),
            "{session}"
        );
    }

    /// The same-session predecessor sweep keeps the seat: it reaches the
    /// inner revocation with `false`, and never the public one
    #[test]
    fn predecessor_sweep_takes_the_non_evicting_path() {
        let sweep = fn_body("revoke_same_session_predecessors");
        assert_eq!(
            sweep
                .matches("Self::revoke_device_inner(db,user_id,&identity.device_id,false).await;")
                .count(),
            1,
            "{sweep}"
        );
        assert_eq!(sweep.matches("revoke_device_inner(").count(), 1, "{sweep}");
        assert_eq!(sweep.matches("revoke_device(").count(), 0, "{sweep}");
    }

    /// In the revocation body (`delete_revoked_device`, which the inner
    /// revocation reaches through `revoke_device_publishing` since protected
    /// channels S2) the eviction follows the broadcast, runs only for a
    /// device this call removed and only when asked, and sits behind the
    /// `voice` feature; the inner revocation threads `evict` through
    #[test]
    fn eviction_follows_the_broadcast_and_is_gated() {
        assert!(
            fn_body("revoke_device_inner").contains(
                "Self::revoke_device_publishing(db,user_id,device_id,formats_v2,evict,"
            ),
            "{}",
            fn_body("revoke_device_inner")
        );
        assert!(
            fn_body("revoke_device_publishing").contains(
                "Self::delete_revoked_device(db,user_id,device_id,formats_v2,evict,&mut changed).await"
            ),
            "{}",
            fn_body("revoke_device_publishing")
        );
        let inner = fn_body("delete_revoked_device");
        let evict = "#[cfg(feature=\"voice\")]if existed&&evict{\
                     let voice_client=crate::voice::VoiceClient::from_revolt_config().await;\
                     crate::voice::evict_revoked_device(&voice_client,user_id,device_id).await;}";
        assert_eq!(inner.matches(evict).count(), 1, "{inner}");
        assert_eq!(inner.matches("evict_revoked_device(").count(), 1, "{inner}");

        let broadcast = inner
            .find("if existed{Self::broadcast_device_change(")
            .expect("the broadcast");
        let eviction = inner.find(evict).expect("the eviction");
        let done = inner.find("second_pass.map(|()|existed)").expect("the result");
        assert!(broadcast < eviction && eviction < done, "{inner}");
    }

    /// The stored device flag is re-synced right after the delete, only
    /// for a device this call removed, with its error captured and never
    /// returned, and before the KeyPackage delete. Mutations: the hook
    /// removed, moved, ungated, or its error propagated with `?`.
    #[test]
    fn revocation_resyncs_the_device_flag_after_the_delete() {
        let inner = fn_body("delete_revoked_device");
        let hook = "let existed=db.delete_e2ee_device(user_id,device_id).await?;\
                    if existed{if let Err(error)=Self::sync_has_devices(db,user_id).await{\
                    revolt_config::capture_error(&error);}}\
                    db.delete_mls_key_packages(user_id,device_id).await?;";
        assert_eq!(inner.matches(hook).count(), 1, "{inner}");
        assert_eq!(inner.matches("sync_has_devices(").count(), 1, "{inner}");
    }

    /// The sync is a plain store write: no event, no `User::update`.
    /// Mutation: the write routed through `User::update` or a publish.
    #[test]
    fn device_flag_sync_writes_without_an_event() {
        let sync = fn_body("sync_has_devices");
        assert!(
            sync.contains(
                "db.update_user(user_id,&crate::PartialUser{has_devices:Some(has_devices),\
                 ..Default::default()},vec![]).await?;"
            ),
            "{sync}"
        );
        assert_eq!(sync.matches(".update").count(), 1, "{sync}");
        for publish in ["EventV1", ".p(", ".private(", "broadcast_device_change"] {
            assert!(!sync.contains(publish), "{publish} in {sync}");
        }
    }
}
