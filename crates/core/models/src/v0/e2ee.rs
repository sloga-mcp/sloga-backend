use super::{MlsMemberDevice, MlsRejoinIntentInfo, MlsRemovedReasonInfo};

auto_derived!(
    /// What an E2EE envelope's ciphertext contains. MLS types are only ever
    /// minted server-side by the `/mls` commit fan-out; client envelope
    /// submission is olm-only.
    #[derive(Copy, Default)]
    #[serde(rename_all = "snake_case")]
    pub enum E2EEContentType {
        /// An Olm message (text E2EE)
        #[default]
        Olm,
        /// An MLS commit (opaque MLS PrivateMessage)
        MlsCommit,
        /// An MLS Welcome for a newly added device
        MlsWelcome,
        /// An MLS application message (opaque MLS PrivateMessage) — the
        /// media-E2EE §3.4 downgrade ctl-announce. Never advances an epoch
        MlsCtl,
    }

    /// A signed Curve25519 public key (fallback or one-time)
    ///
    /// The signature is Ed25519 by the owning device's identity key over the
    /// canonical domain-separated payload; `protocol_version` and `device_id`
    /// are inside the signed payload. Clients MUST verify before use.
    pub struct E2EESignedKey {
        /// Key id, unique per device
        pub key_id: String,
        /// Curve25519 public key, unpadded standard base64
        pub key: String,
        /// Ed25519 signature over the canonical payload
        pub signature: String,
    }

    /// Data to publish an E2EE key bundle for the current device
    pub struct DataPublishE2EEKeys {
        /// Device id: 128-bit lowercase hex, generated in the native layer
        pub device_id: String,
        /// Protocol version this device speaks
        pub protocol_version: i32,
        /// Ed25519 (signing) identity key, unpadded standard base64
        pub ed25519_key: String,
        /// Curve25519 (Diffie-Hellman) identity key, unpadded standard base64
        pub curve25519_key: String,
        /// Ed25519 self-signature over the canonical identity payload
        pub signature: String,
        /// Current fallback key
        pub fallback_key: E2EESignedKey,
        /// One-time keys to add
        #[serde(default)]
        pub one_time_keys: Vec<E2EESignedKey>,
        /// Replace ALL of this device's stored one-time keys with the batch
        /// in this request (key-backup restore, slice 5.5 §6.3). Honored only
        /// on a device-bound republish AND only with a non-empty batch, so a
        /// compromised webview cannot strip a live device's keys. Defaults to
        /// additive replenishment.
        #[serde(default)]
        pub replace_one_time_keys: bool,
        /// First publication only: the device this one is split from (an
        /// install that shared `split_from` with another install becomes a
        /// separate device). Must be one of the caller's own devices
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub split_from: Option<String>,
        /// Ed25519 signature by `split_from`'s identity key over the
        /// canonical split payload (old id, new id, new Ed25519 key, session)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub split_proof: Option<String>,
        /// Features this device can honor, as a bit set (bits are assigned
        /// by the client core; the server stores unknown bits as they are).
        /// Every publish sets the stored value: one without it resets it
        /// to 0
        #[serde(default)]
        pub features: u32,
        /// Ed25519 signature by the device identity key over the canonical
        /// features payload. Required unless `features` is 0, ignored when
        /// it is
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub features_signature: Option<String>,
    }

    /// Response to revoking one of the current user's E2EE devices
    pub struct ResponseRevokeE2EEDevice {
        /// The caller's E2EE devices left after this revocation, counted
        /// server side after the delete (the client clears the
        /// account-wide `e2ee_enabled` flag only at 0)
        pub remaining_devices: u32,
    }

    /// Response to publishing keys
    pub struct ResponsePublishE2EEKeys {
        /// One-time keys remaining on the server for this device (drives
        /// client replenishment)
        pub one_time_key_count: u64,
    }

    /// A device's identity within a fetched key bundle
    pub struct E2EEDeviceKeys {
        /// Device id
        pub device_id: String,
        /// Protocol version
        pub protocol_version: i32,
        /// Ed25519 identity key
        pub ed25519_key: String,
        /// Curve25519 identity key
        pub curve25519_key: String,
        /// Ed25519 self-signature over the canonical identity payload
        pub signature: String,
        /// One-time key, consumed atomically by this fetch; absent at
        /// exhaustion (use the fallback key — a registered device ALWAYS
        /// yields a usable bundle)
        #[serde(skip_serializing_if = "Option::is_none")]
        pub one_time_key: Option<E2EESignedKey>,
        /// Fallback key, served when one-time keys are exhausted
        pub fallback_key: E2EESignedKey,
        /// One-time keys remaining on the server after this fetch
        pub one_time_keys_remaining: u64,
        /// Features this device can honor (0 when absent). Clients MUST
        /// verify `features_signature` before use
        #[serde(default, skip_serializing_if = "crate::if_zero_u32")]
        pub features: u32,
        /// Ed25519 signature over the canonical features payload
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub features_signature: Option<String>,
    }

    /// Key bundle for a user: one entry per registered device
    pub struct E2EEKeyBundle {
        /// User id these bundles belong to
        pub user_id: String,
        /// Per-device bundles
        pub devices: Vec<E2EEDeviceKeys>,
    }

    /// Listing of a user's E2EE devices (nothing consumed by this call).
    ///
    /// Used for device-list reconciliation on connect. The timestamp and
    /// key-count fields are only present when listing one's own devices.
    pub struct E2EEDeviceInfo {
        /// Device id
        pub device_id: String,
        /// Protocol version
        pub protocol_version: i32,
        /// Ed25519 identity key (lets clients detect key substitution
        /// without consuming a one-time key)
        pub ed25519_key: String,
        /// Curve25519 identity key — together with `signature` lets clients
        /// verify the full identity binding without consuming a one-time key
        pub curve25519_key: String,
        /// Ed25519 self-signature over the canonical identity payload
        pub signature: String,
        /// When the device first published keys (own devices only)
        #[serde(skip_serializing_if = "Option::is_none")]
        pub created_at: Option<String>,
        /// Last time the device published keys or proved a device claim
        /// (own devices only)
        #[serde(skip_serializing_if = "Option::is_none")]
        pub last_seen_at: Option<String>,
        /// One-time keys remaining (own devices only; drives replenishment)
        #[serde(skip_serializing_if = "Option::is_none")]
        pub one_time_key_count: Option<u64>,
        /// Current fallback key (own devices only; clone detection compares
        /// it with this install's own fallback history)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fallback_key: Option<E2EESignedKey>,
        /// Previous fallback key, if one was retained (own devices only)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub previous_fallback_key: Option<E2EESignedKey>,
        /// The session this device is bound to (own devices only; protected
        /// channels design §7.2, S2-D38)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub session_id: Option<String>,
        /// That session's name (own devices only)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub session_name: Option<String>,
        /// Features this device can honor (0 when absent; for peers too).
        /// Clients MUST verify `features_signature` before use
        #[serde(default, skip_serializing_if = "crate::if_zero_u32")]
        pub features: u32,
        /// Ed25519 signature over the canonical features payload
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub features_signature: Option<String>,
    }

    /// An encrypted envelope submitted for relay
    pub struct DataE2EEEnvelope {
        /// Recipient user
        pub recipient_user_id: String,
        /// Recipient device
        pub recipient_device_id: String,
        /// Per-session sequence number (lets recipients detect TTL losses)
        pub sequence: u64,
        /// Opaque ciphertext, unpadded standard base64
        pub ciphertext: String,
    }

    /// Data to submit E2EE envelopes (fan-out: one per recipient device)
    pub struct DataSendE2EEMessages {
        /// Sending device id (must be a registered device of the sender)
        pub device_id: String,
        /// Protocol version of the payloads
        pub protocol_version: i32,
        /// Envelopes to relay
        pub envelopes: Vec<DataE2EEEnvelope>,
        /// Direct message this send is a text message in. Set by apps on
        /// direct-message TEXT only, never on control messages.
        ///
        /// The mark it sets is an input to the server's plain-write check
        /// only: an app's own encrypted state for a conversation never
        /// comes from the mark list, and a missing mark never means plain
        /// text is allowed. A plain `POST /channels/{id}/messages` from a
        /// session bound to one of the author's devices ends the mark, so
        /// apps send plain text there only after the person chose plain
        /// text
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mark_dm: Option<String>,
    }

    /// Delivery status for one submitted envelope
    #[serde(tag = "status")]
    pub enum E2EEDeliveryStatus {
        /// Queued for delivery
        Queued {
            /// Server-assigned envelope id (ULID)
            id: String,
        },
        /// Recipient device is not registered (revoked or never existed);
        /// senders should tear down sessions to this device
        UnknownDevice,
        /// Recipient device's queue is full
        QueueFull,
    }

    /// Per-device delivery result
    pub struct E2EEDeliveryReceipt {
        /// Recipient user
        pub recipient_user_id: String,
        /// Recipient device
        pub recipient_device_id: String,
        /// Outcome for this envelope
        #[serde(flatten)]
        pub status: E2EEDeliveryStatus,
    }

    /// Response to submitting envelopes
    pub struct ResponseSendE2EEMessages {
        /// One receipt per submitted envelope, in submission order
        pub receipts: Vec<E2EEDeliveryReceipt>,
    }

    /// Direct messages the current user is in that carry the encrypted mark
    pub struct ResponseE2EEDmMarks {
        /// Direct message channel ids
        pub channels: Vec<String>,
    }

    /// Data to store the next statement of the current user's device ledger
    /// (`PUT /e2ee/device_ledger`)
    pub struct DataPutE2EEDeviceLedger {
        /// Statement body, the exact text that was signed
        pub body: String,
        /// Signature over the body, unpadded base64
        pub signature: String,
    }

    /// The newest stored statement of the current user's device ledger.
    /// Answer to storing a statement: with 200 when the request was
    /// accepted, with 409 when it was refused because the stored ledger
    /// does not continue the way the request expected.
    ///
    /// `root` and `hash` are always written, as `null` when the user has no
    /// ledger, so "no ledger" never looks like a missing field
    pub struct ResponseE2EEDeviceLedgerHead {
        /// Hash of the first statement, 64 lowercase hex characters; `null`
        /// when the user has no ledger
        pub root: Option<String>,
        /// Sequence number of the newest stored statement; 0 when the user
        /// has no ledger
        pub seq: u32,
        /// Hash of the newest stored statement, 64 lowercase hex characters;
        /// `null` when the user has no ledger
        pub hash: Option<String>,
        /// True when the statement in the request was already stored, so
        /// the request wrote nothing
        pub unchanged: bool,
    }

    /// One statement of a device ledger
    pub struct E2EEDeviceLedgerStatementInfo {
        /// Sequence number, starting at 1
        pub seq: u32,
        /// Statement body, the exact text that was signed
        pub body: String,
        /// Signature over the body, unpadded base64
        pub signature: String,
    }

    /// Device ledger of one user (`GET /e2ee/device_ledger/<user>`).
    ///
    /// `root` and `hash` are always written, as `null` when the user has no
    /// ledger, so "no ledger" never looks like a missing field
    pub struct ResponseE2EEDeviceLedger {
        /// User this ledger belongs to
        pub user_id: String,
        /// Hash of the first statement, 64 lowercase hex characters; `null`
        /// when the user has no ledger
        pub root: Option<String>,
        /// Sequence number of the newest stored statement, which may be
        /// later than the last one in `statements`; 0 when the user has no
        /// ledger
        pub seq: u32,
        /// Hash of the newest stored statement, 64 lowercase hex characters;
        /// `null` when the user has no ledger
        pub hash: Option<String>,
        /// Statements, oldest first; empty when the user has no ledger
        pub statements: Vec<E2EEDeviceLedgerStatementInfo>,
        /// True when more statements exist after the ones in this answer
        pub more: bool,
    }

    /// One ledger wanted by a request for several
    pub struct DataE2EEDeviceLedgerTarget {
        /// User whose ledger is wanted
        pub user_id: String,
        /// Sequence number to read from; absent means 0
        #[serde(default)]
        pub from: u32,
    }

    /// Data to read the device ledgers of several users
    /// (`POST /e2ee/device_ledgers/fetch`)
    pub struct DataFetchE2EEDeviceLedgers {
        /// Channel the request is made for; absent means none
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub channel_id: Option<String>,
        /// Ledgers wanted. Required: a body without it does not parse
        pub targets: Vec<DataE2EEDeviceLedgerTarget>,
    }

    /// What a request for several ledgers found for one of its targets
    #[serde(tag = "type")]
    pub enum E2EEDeviceLedgerResult {
        /// The user has a ledger
        Ledger {
            /// User this ledger belongs to
            user_id: String,
            /// Hash of the first statement, 64 lowercase hex characters
            root: String,
            /// Sequence number of the newest stored statement, which may be
            /// later than the last one in `statements`
            seq: u32,
            /// Hash of the newest stored statement, 64 lowercase hex
            /// characters
            hash: String,
            /// Statements, oldest first
            statements: Vec<E2EEDeviceLedgerStatementInfo>,
            /// True when more statements exist after the ones in this
            /// result
            more: bool,
        },
        /// The user has no ledger
        NoLedger {
            /// User that was asked for
            user_id: String,
        },
        /// No ledger is given to the caller for this user
        NotFound {
            /// User that was asked for
            user_id: String,
        },
    }

    /// Answer to a request for the device ledgers of several users
    pub struct ResponseFetchE2EEDeviceLedgers {
        /// One result per target, in the order of the request
        pub results: Vec<E2EEDeviceLedgerResult>,
    }

    /// Data to upload (upsert) this device's key-backup blob (slice 5.5 §5).
    pub struct DataPutE2EEBackup {
        /// Device this backup belongs to (must be a bound device of the
        /// authenticated session)
        pub device_id: String,
        /// Opaque canonical header (KDF params, salt, nonce, user_id,
        /// device_id, generation, created_at). Server-visible AAD; the server
        /// parses it ONLY to range-check KDF params and cross-check the
        /// generation.
        pub header: String,
        /// Opaque ciphertext, standard base64 (≤ 8 MiB decoded)
        pub ciphertext: String,
        /// Monotonic generation; must strictly exceed the stored generation
        /// AND equal the header's bound generation.
        pub generation: i64,
    }

    /// Response to uploading a key backup
    pub struct ResponsePutE2EEBackup {
        /// The generation now stored server-side (echoed for the caller's
        /// optimistic bookkeeping; a hostile webview can fake this, so it is
        /// not a durability proof — design §4.5)
        pub generation: i64,
    }

    /// One device's key-backup blob returned on the restore path (§5, §6.1)
    pub struct E2EEBackup {
        /// Device this backup belongs to
        pub device_id: String,
        /// Opaque header (the restoring client derives per-blob from this)
        pub header: String,
        /// Opaque ciphertext, standard base64
        pub ciphertext: String,
        /// Stored generation
        pub generation: i64,
        /// When it was last refreshed (ISO8601)
        pub updated_at: String,
    }

    /// Response to fetching key backups (restore): all of the user's device
    /// blobs; the native layer tries the entered recovery code against each.
    pub struct ResponseFetchE2EEBackups {
        /// One entry per device that has a backup (possibly empty)
        pub backups: Vec<E2EEBackup>,
    }

    /// Metadata for one device's backup (status card / nag — no key material)
    pub struct E2EEBackupStatus {
        /// Device this backup belongs to
        pub device_id: String,
        /// Stored generation
        pub generation: i64,
        /// When it was last refreshed (ISO8601)
        pub updated_at: String,
        /// Approximate ciphertext size in bytes
        pub size: u64,
    }

    /// Response to fetching backup status (metadata only)
    pub struct ResponseE2EEBackupStatus {
        /// One entry per device that has a backup (possibly empty)
        pub backups: Vec<E2EEBackupStatus>,
    }

    /// An encrypted envelope delivered to a device
    pub struct E2EEMessage {
        /// Envelope id (ULID): delivery ordering + client dedup key
        pub id: String,
        /// Recipient user
        pub recipient_user_id: String,
        /// Recipient device
        pub recipient_device_id: String,
        /// Sender user (server-stamped from the sender's session; treat the
        /// ratchet identity as the real authenticator)
        pub sender_user_id: String,
        /// Sender device
        pub sender_device_id: String,
        /// Protocol version
        pub protocol_version: i32,
        /// Per-session sequence number
        pub sequence: u64,
        /// Opaque ciphertext
        pub ciphertext: String,
        /// What the ciphertext contains (clients dispatch on this; defaults
        /// to `olm` so pre-slice-6 servers/rows interop unchanged)
        #[serde(default)]
        pub content_type: E2EEContentType,
        /// MLS group this envelope belongs to (mls_* content only)
        #[serde(skip_serializing_if = "Option::is_none")]
        pub group_id: Option<String>,
        /// MLS epoch this envelope establishes (mls_* content only)
        #[serde(skip_serializing_if = "Option::is_none")]
        pub epoch: Option<i64>,
        /// Text `mls_commit` only: the committing device as the server
        /// recorded it (protected channels design §3.12.3 step 6, §8.1).
        /// Every declaration field is absent on Call commits, Welcomes and
        /// ctl envelopes, which keep their earlier shape
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub committer: Option<MlsMemberDevice>,
        /// Text `mls_commit` only: devices the commit added
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub added: Vec<MlsMemberDevice>,
        /// Text `mls_commit` only: devices the commit removed
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub removed: Vec<MlsMemberDevice>,
        /// Text `mls_commit` only: the signed join intents that justified a
        /// rejoin-case Remove in the commit
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub rejoin_intents: Vec<MlsRejoinIntentInfo>,
        /// Text `mls_commit` only: the server's advisory reason for each
        /// removed device (absent = empty)
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub removed_reasons: Vec<MlsRemovedReasonInfo>,
        /// The sender posted this envelope to `POST /e2ee/messages/control`
        /// (a receipt or a delete), so the server sent no push for it.
        /// Unauthenticated routing metadata, like the sender fields: the
        /// ciphertext alone says what the envelope is. Absent (false) on
        /// every other envelope
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub control: bool,
    }
);

#[cfg(test)]
mod tests {
    use super::{
        E2EEContentType, E2EEDeviceInfo, E2EEMessage, MlsMemberDevice, MlsRejoinIntentInfo,
        MlsRemovedReasonInfo,
    };
    use crate::v0::MlsRemovalReason;

    /// A Call `mls_commit` envelope exactly as `996641f1` serialized it
    const CALL_COMMIT_AT_996641F1: &str = r#"{"id":"01JA0000000000000000000ENV","recipient_user_id":"01JA00000000000000000USERB","recipient_device_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","sender_user_id":"01JA00000000000000000USERA","sender_device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","protocol_version":1,"sequence":0,"ciphertext":"Y29tbWl0","content_type":"mls_commit","group_id":"0000000000000000000000000000000000000000000000000000000000000001","epoch":4}"#;

    fn call_commit() -> E2EEMessage {
        E2EEMessage {
            id: "01JA0000000000000000000ENV".to_string(),
            recipient_user_id: "01JA00000000000000000USERB".to_string(),
            recipient_device_id: "b".repeat(32),
            sender_user_id: "01JA00000000000000000USERA".to_string(),
            sender_device_id: "a".repeat(32),
            protocol_version: 1,
            sequence: 0,
            ciphertext: "Y29tbWl0".to_string(),
            content_type: E2EEContentType::MlsCommit,
            group_id: Some(format!("{}1", "0".repeat(63))),
            epoch: Some(4),
            committer: None,
            added: vec![],
            removed: vec![],
            rejoin_intents: vec![],
            removed_reasons: vec![],
            control: false,
        }
    }

    fn device(user_id: &str, fill: &str) -> MlsMemberDevice {
        MlsMemberDevice {
            user_id: user_id.to_string(),
            device_id: fill.repeat(32),
        }
    }

    /// Decision 1: the Call path stays byte-identical
    #[test]
    fn call_commit_envelope_serializes_like_996641f1() {
        assert_eq!(
            serde_json::to_string(&call_commit()).unwrap(),
            CALL_COMMIT_AT_996641F1
        );
        assert_eq!(
            serde_json::from_str::<E2EEMessage>(CALL_COMMIT_AT_996641F1).unwrap(),
            call_commit()
        );
    }

    /// [A#14] An envelope written before the declarations existed (no
    /// `committer`, `added`, `removed` or `rejoin_intents` key) still parses
    #[test]
    fn envelope_without_declarations_still_deserializes() {
        let parsed: E2EEMessage = serde_json::from_str(CALL_COMMIT_AT_996641F1)
            .expect("an envelope without declaration keys must deserialize");
        assert_eq!(parsed.committer, None);
        assert!(parsed.added.is_empty());
        assert!(parsed.removed.is_empty());
        assert!(parsed.rejoin_intents.is_empty());
        assert!(parsed.removed_reasons.is_empty());
    }

    /// Decision 7: a Text commit carries every declaration, in wire form
    #[test]
    fn text_commit_envelope_carries_the_declarations() {
        let intent = MlsRejoinIntentInfo {
            group_id: format!("{}1", "0".repeat(63)),
            channel_id: "01JA0000000000000000CHANNEL".to_string(),
            user_id: "01JA00000000000000000USERB".to_string(),
            device_id: "b".repeat(32),
            key_package_ref: "a3ByZWY".to_string(),
            signature: "c2ln".to_string(),
            generation: None,
            issued_at: None,
        };
        let text = E2EEMessage {
            committer: Some(device("01JA00000000000000000USERA", "a")),
            added: vec![device("01JA00000000000000000USERC", "c")],
            removed: vec![device("01JA00000000000000000USERB", "b")],
            rejoin_intents: vec![intent],
            removed_reasons: vec![MlsRemovedReasonInfo {
                user_id: "01JA00000000000000000USERB".to_string(),
                device_id: "b".repeat(32),
                reason: MlsRemovalReason::Rejoin,
            }],
            ..call_commit()
        };

        let value = serde_json::to_value(&text).unwrap();
        assert_eq!(
            value["committer"],
            serde_json::json!({ "user_id": "01JA00000000000000000USERA", "device_id": "a".repeat(32) })
        );
        assert_eq!(
            value["added"],
            serde_json::json!([{ "user_id": "01JA00000000000000000USERC", "device_id": "c".repeat(32) }])
        );
        assert_eq!(
            value["removed"],
            serde_json::json!([{ "user_id": "01JA00000000000000000USERB", "device_id": "b".repeat(32) }])
        );
        assert_eq!(
            value["rejoin_intents"],
            serde_json::json!([{
                "group_id": format!("{}1", "0".repeat(63)),
                "channel_id": "01JA0000000000000000CHANNEL",
                "user_id": "01JA00000000000000000USERB",
                "device_id": "b".repeat(32),
                "key_package_ref": "a3ByZWY",
                "signature": "c2ln"
            }])
        );
        assert_eq!(
            value["removed_reasons"],
            serde_json::json!([{
                "user_id": "01JA00000000000000000USERB",
                "device_id": "b".repeat(32),
                "reason": "rejoin"
            }])
        );
        assert_eq!(serde_json::from_value::<E2EEMessage>(value).unwrap(), text);
    }

    /// S2 (design §3.13): a rejoin intent signed over the Text join payload
    /// carries its `generation` and `issued_at` on the envelope too
    #[test]
    fn text_commit_envelope_carries_text_join_fields() {
        let intent = MlsRejoinIntentInfo {
            group_id: format!("{}1", "0".repeat(63)),
            channel_id: "01JA0000000000000000CHANNEL".to_string(),
            user_id: "01JA00000000000000000USERB".to_string(),
            device_id: "b".repeat(32),
            key_package_ref: "a3ByZWY".to_string(),
            signature: "c2ln".to_string(),
            generation: Some(65535),
            issued_at: Some(1_760_000_000_000),
        };
        let text = E2EEMessage {
            rejoin_intents: vec![intent],
            ..call_commit()
        };
        let value = serde_json::to_value(&text).unwrap();
        assert_eq!(value["rejoin_intents"][0]["generation"], 65535);
        assert_eq!(
            value["rejoin_intents"][0]["issued_at"],
            1_760_000_000_000i64
        );
        assert_eq!(serde_json::from_value::<E2EEMessage>(value).unwrap(), text);
    }

    /// Slice 3: `control` rides only when set, under exactly that key, and an
    /// envelope from before it existed reads as false.
    ///
    /// Control: drop `skip_serializing_if` (every envelope gains
    /// `"control":false`) or `default` (an old envelope fails to parse).
    #[test]
    fn control_flag_rides_only_when_set() {
        let old: E2EEMessage = serde_json::from_str(CALL_COMMIT_AT_996641F1).unwrap();
        assert!(!old.control);
        assert!(serde_json::to_value(&old).unwrap().get("control").is_none());

        let control = E2EEMessage {
            control: true,
            ..call_commit()
        };
        let value = serde_json::to_value(&control).unwrap();
        assert_eq!(value["control"], serde_json::json!(true));
        assert_eq!(
            serde_json::from_value::<E2EEMessage>(value).unwrap(),
            control
        );
    }

    /// An own-device listing entry exactly as the S1 route serialized it
    const OWN_DEVICE_AT_B6643748: &str = r#"{"device_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","protocol_version":1,"ed25519_key":"ZWQ","curve25519_key":"Y3Y","signature":"c2ln","created_at":"2026-10-01T12:00:00.000Z","last_seen_at":"2026-10-02T12:00:00.000Z","one_time_key_count":50}"#;

    /// S2-D38: `session_id` and `session_name` are absent when unset (so the
    /// S1 shape and every other user's entries are unchanged), an S1 entry
    /// still decodes, and both travel under exactly these keys
    #[test]
    fn device_info_session_fields_are_optional() {
        let parsed: E2EEDeviceInfo = serde_json::from_str(OWN_DEVICE_AT_B6643748).unwrap();
        assert_eq!(parsed.session_id, None);
        assert_eq!(parsed.session_name, None);
        assert_eq!(
            serde_json::to_string(&parsed).unwrap(),
            OWN_DEVICE_AT_B6643748
        );

        let named = E2EEDeviceInfo {
            session_id: Some("01JA0000000000000000SESSION".to_string()),
            session_name: Some("Desktop".to_string()),
            ..parsed
        };
        let value = serde_json::to_value(&named).unwrap();
        assert_eq!(value["session_id"], "01JA0000000000000000SESSION");
        assert_eq!(value["session_name"], "Desktop");
        assert_eq!(
            serde_json::from_value::<E2EEDeviceInfo>(value).unwrap(),
            named
        );
    }

    fn signed_key(key_id: &str) -> super::E2EESignedKey {
        super::E2EESignedKey {
            key_id: key_id.to_string(),
            key: "a2V5".to_string(),
            signature: "c2ln".to_string(),
        }
    }

    /// Multi-device D5: a publish body from an older client (no split keys)
    /// parses with both absent, and a body without them serializes without
    /// them; a split publication carries both under their own names
    #[test]
    fn publish_split_fields_are_optional_and_named() {
        let old = serde_json::json!({
            "device_id": "a".repeat(32),
            "protocol_version": 1,
            "ed25519_key": "ZWQ",
            "curve25519_key": "Y3Vy",
            "signature": "c2ln",
            "fallback_key": { "key_id": "f0", "key": "a2V5", "signature": "c2ln" }
        });
        let parsed: super::DataPublishE2EEKeys =
            serde_json::from_value(old).expect("a publish body without split keys parses");
        assert_eq!(parsed.split_from, None);
        assert_eq!(parsed.split_proof, None);

        let value = serde_json::to_value(&parsed).unwrap();
        for key in ["split_from", "split_proof"] {
            assert!(value.get(key).is_none(), "{key} on a non-split body: {value}");
        }

        let split = super::DataPublishE2EEKeys {
            split_from: Some("b".repeat(32)),
            split_proof: Some("cHJvb2Y".to_string()),
            ..parsed
        };
        let value = serde_json::to_value(&split).unwrap();
        assert_eq!(value["split_from"], serde_json::json!("b".repeat(32)));
        assert_eq!(value["split_proof"], serde_json::json!("cHJvb2Y"));
        assert_eq!(
            serde_json::from_value::<super::DataPublishE2EEKeys>(value).unwrap(),
            split
        );
    }

    /// Multi-device D6: the own-listing fields are absent (not `null`) when
    /// unset, so the peer listing keeps its earlier shape
    #[test]
    fn device_info_own_listing_fields_are_absent_when_unset() {
        let peer = super::E2EEDeviceInfo {
            device_id: "a".repeat(32),
            protocol_version: 1,
            ed25519_key: "ZWQ".to_string(),
            curve25519_key: "Y3Vy".to_string(),
            signature: "c2ln".to_string(),
            created_at: None,
            last_seen_at: None,
            one_time_key_count: None,
            fallback_key: None,
            previous_fallback_key: None,
            session_id: None,
            session_name: None,
            features: 0,
            features_signature: None,
        };
        let value = serde_json::to_value(&peer).unwrap();
        assert_eq!(
            value.as_object().unwrap().len(),
            5,
            "a peer entry carries only the identity: {value}"
        );

        let own = super::E2EEDeviceInfo {
            fallback_key: Some(signed_key("f1")),
            previous_fallback_key: Some(signed_key("f0")),
            session_name: Some("Desktop".to_string()),
            ..peer
        };
        let value = serde_json::to_value(&own).unwrap();
        assert_eq!(value["fallback_key"]["key_id"], "f1");
        assert_eq!(value["previous_fallback_key"]["key_id"], "f0");
        assert_eq!(value["session_name"], "Desktop");
        assert_eq!(
            serde_json::from_value::<super::E2EEDeviceInfo>(value).unwrap(),
            own
        );
    }

    /// Device features: a publish body without them parses as 0 and none;
    /// both travel under exactly these keys
    #[test]
    fn publish_features_are_optional_and_named() {
        let old = serde_json::json!({
            "device_id": "a".repeat(32),
            "protocol_version": 1,
            "ed25519_key": "ZWQ",
            "curve25519_key": "Y3Vy",
            "signature": "c2ln",
            "fallback_key": { "key_id": "f0", "key": "a2V5", "signature": "c2ln" }
        });
        let parsed: super::DataPublishE2EEKeys =
            serde_json::from_value(old).expect("a publish body without features parses");
        assert_eq!(parsed.features, 0);
        assert_eq!(parsed.features_signature, None);
        let value = serde_json::to_value(&parsed).unwrap();
        assert!(value.get("features_signature").is_none(), "{value}");

        let with = super::DataPublishE2EEKeys {
            features: u32::MAX,
            features_signature: Some("c2ln".to_string()),
            ..parsed
        };
        let value = serde_json::to_value(&with).unwrap();
        assert_eq!(value["features"], serde_json::json!(4_294_967_295u64));
        assert_eq!(value["features_signature"], "c2ln");
        assert_eq!(
            serde_json::from_value::<super::DataPublishE2EEKeys>(value).unwrap(),
            with
        );
    }

    /// Device features in a bundle and a listing: absent (not 0 or `null`)
    /// when unset, and an entry without them parses as 0 and none
    #[test]
    fn device_features_are_absent_when_unset() {
        let listed: E2EEDeviceInfo = serde_json::from_str(OWN_DEVICE_AT_B6643748).unwrap();
        assert_eq!(listed.features, 0);
        assert_eq!(listed.features_signature, None);
        // `device_info_session_fields_are_optional` pins that it
        // serializes back without either key

        let bundle = serde_json::json!({
            "device_id": "a".repeat(32),
            "protocol_version": 1,
            "ed25519_key": "ZWQ",
            "curve25519_key": "Y3Vy",
            "signature": "c2ln",
            "fallback_key": { "key_id": "f0", "key": "a2V5", "signature": "c2ln" },
            "one_time_keys_remaining": 0
        });
        let fetched: super::E2EEDeviceKeys = serde_json::from_value(bundle.clone()).unwrap();
        assert_eq!(fetched.features, 0);
        assert_eq!(fetched.features_signature, None);
        assert_eq!(serde_json::to_value(&fetched).unwrap(), bundle);

        let listed = E2EEDeviceInfo {
            features: 3,
            features_signature: Some("c2ln".to_string()),
            ..listed
        };
        let fetched = super::E2EEDeviceKeys {
            features: 3,
            features_signature: Some("c2ln".to_string()),
            ..fetched
        };
        for value in [
            serde_json::to_value(&listed).unwrap(),
            serde_json::to_value(&fetched).unwrap(),
        ] {
            assert_eq!(value["features"], 3);
            assert_eq!(value["features_signature"], "c2ln");
        }
    }

    /// Multi-device D7: the revoke response names its one field
    #[test]
    fn revoke_response_carries_remaining_devices() {
        let value = serde_json::to_value(super::ResponseRevokeE2EEDevice {
            remaining_devices: 2,
        })
        .unwrap();
        assert_eq!(value, serde_json::json!({ "remaining_devices": 2 }));
    }

    /// A send body from an older app (no `mark_dm`) parses with it absent
    /// and serializes back byte for byte; a marked send carries it under
    /// exactly this key
    #[test]
    fn send_mark_dm_is_optional_and_named() {
        let old = serde_json::json!({
            "device_id": "a".repeat(32),
            "protocol_version": 1,
            "envelopes": [{
                "recipient_user_id": "01JA00000000000000000USERB",
                "recipient_device_id": "b".repeat(32),
                "sequence": 1,
                "ciphertext": "Y2lwaGVy"
            }]
        });
        let parsed: super::DataSendE2EEMessages =
            serde_json::from_value(old.clone()).expect("a send body without mark_dm parses");
        assert_eq!(parsed.mark_dm, None);
        assert_eq!(serde_json::to_value(&parsed).unwrap(), old);

        let marked = super::DataSendE2EEMessages {
            mark_dm: Some("01JA00000000000000000000DM".to_string()),
            ..parsed
        };
        let value = serde_json::to_value(&marked).unwrap();
        assert_eq!(value["mark_dm"], "01JA00000000000000000000DM");
        assert_eq!(
            serde_json::from_value::<super::DataSendE2EEMessages>(value).unwrap(),
            marked
        );
    }

    /// The mark listing names its one field
    #[test]
    fn dm_marks_response_carries_channels() {
        let value = serde_json::to_value(super::ResponseE2EEDmMarks {
            channels: vec!["01JA00000000000000000000DM".to_string()],
        })
        .unwrap();
        assert_eq!(
            value,
            serde_json::json!({ "channels": ["01JA00000000000000000000DM"] })
        );
    }

    fn ledger_statement(seq: u32) -> super::E2EEDeviceLedgerStatementInfo {
        super::E2EEDeviceLedgerStatementInfo {
            seq,
            body: format!("b{seq}"),
            signature: format!("s{seq}"),
        }
    }

    /// A statement to store is a body and a signature under exactly these
    /// keys
    #[test]
    fn device_ledger_put_body_parses_from_body_and_signature() {
        let parsed: super::DataPutE2EEDeviceLedger =
            serde_json::from_str(r#"{"body":"b","signature":"s"}"#)
                .expect("a body and a signature parse");
        assert_eq!(
            parsed,
            super::DataPutE2EEDeviceLedger {
                body: "b".to_string(),
                signature: "s".to_string(),
            }
        );
    }

    /// The head answer always carries its four keys: `root` and `hash` are
    /// `null` (not absent) without a ledger, and `unchanged` is written when
    /// false
    #[test]
    fn device_ledger_head_always_writes_all_four_keys() {
        let empty = super::ResponseE2EEDeviceLedgerHead {
            root: None,
            seq: 0,
            hash: None,
            unchanged: false,
        };
        assert_eq!(
            serde_json::to_string(&empty).unwrap(),
            r#"{"root":null,"seq":0,"hash":null,"unchanged":false}"#
        );

        let root = "a".repeat(64);
        let hash = "b".repeat(64);
        let filled = super::ResponseE2EEDeviceLedgerHead {
            root: Some(root.clone()),
            seq: 3,
            hash: Some(hash.clone()),
            unchanged: true,
        };
        let text = serde_json::to_string(&filled).unwrap();
        assert_eq!(
            text,
            format!(r#"{{"root":"{root}","seq":3,"hash":"{hash}","unchanged":true}}"#)
        );
        assert_eq!(
            serde_json::from_str::<super::ResponseE2EEDeviceLedgerHead>(&text).unwrap(),
            filled
        );
    }

    /// The single-ledger answer for a user without a ledger writes every
    /// key, with `root` and `hash` as `null`; with a ledger, a statement
    /// carries exactly `seq`, `body` and `signature`
    #[test]
    fn device_ledger_answer_always_writes_root_and_hash() {
        let empty = super::ResponseE2EEDeviceLedger {
            user_id: "U".to_string(),
            root: None,
            seq: 0,
            hash: None,
            statements: vec![],
            more: false,
        };
        assert_eq!(
            serde_json::to_string(&empty).unwrap(),
            r#"{"user_id":"U","root":null,"seq":0,"hash":null,"statements":[],"more":false}"#
        );

        let root = "a".repeat(64);
        let hash = "b".repeat(64);
        let filled = super::ResponseE2EEDeviceLedger {
            user_id: "U".to_string(),
            root: Some(root.clone()),
            seq: 2,
            hash: Some(hash.clone()),
            statements: vec![ledger_statement(1)],
            more: true,
        };
        let text = serde_json::to_string(&filled).unwrap();
        assert_eq!(
            text,
            format!(
                r#"{{"user_id":"U","root":"{root}","seq":2,"hash":"{hash}","statements":[{{"seq":1,"body":"b1","signature":"s1"}}],"more":true}}"#
            )
        );

        let value = serde_json::to_value(&filled).unwrap();
        let mut keys: Vec<&str> = value["statements"][0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["body", "seq", "signature"]);
        assert_eq!(
            serde_json::from_value::<super::ResponseE2EEDeviceLedger>(value).unwrap(),
            filled
        );
    }

    /// A request for several ledgers parses with only a user id per target
    /// (`channel_id` none, `from` 0) and with every key given
    #[test]
    fn device_ledger_fetch_request_defaults_channel_and_from() {
        let short: super::DataFetchE2EEDeviceLedgers =
            serde_json::from_str(r#"{"targets":[{"user_id":"U"}]}"#)
                .expect("a request with only a user id per target parses");
        assert_eq!(
            short,
            super::DataFetchE2EEDeviceLedgers {
                channel_id: None,
                targets: vec![super::DataE2EEDeviceLedgerTarget {
                    user_id: "U".to_string(),
                    from: 0,
                }],
            }
        );

        let full: super::DataFetchE2EEDeviceLedgers = serde_json::from_str(
            r#"{"channel_id":"C","targets":[{"user_id":"U","from":4},{"user_id":"V"}]}"#,
        )
        .expect("a request with every key parses");
        assert_eq!(
            full,
            super::DataFetchE2EEDeviceLedgers {
                channel_id: Some("C".to_string()),
                targets: vec![
                    super::DataE2EEDeviceLedgerTarget {
                        user_id: "U".to_string(),
                        from: 4,
                    },
                    super::DataE2EEDeviceLedgerTarget {
                        user_id: "V".to_string(),
                        from: 0,
                    },
                ],
            }
        );
    }

    /// A request for several ledgers without `targets` does not parse
    #[test]
    fn device_ledger_fetch_request_requires_targets() {
        for body in ["{}", r#"{"channel_id":"C"}"#] {
            assert!(
                serde_json::from_str::<super::DataFetchE2EEDeviceLedgers>(body).is_err(),
                "a request without targets parsed: {body}"
            );
        }
    }

    /// Each result variant is tagged by `type` with its own name, carries
    /// exactly its fields, and parses back
    #[test]
    fn device_ledger_result_variants_are_tagged_by_type() {
        let root = "a".repeat(64);
        let hash = "b".repeat(64);
        let cases = [
            (
                super::E2EEDeviceLedgerResult::Ledger {
                    user_id: "U".to_string(),
                    root: root.clone(),
                    seq: 2,
                    hash: hash.clone(),
                    statements: vec![ledger_statement(2)],
                    more: false,
                },
                format!(
                    r#"{{"type":"Ledger","user_id":"U","root":"{root}","seq":2,"hash":"{hash}","statements":[{{"seq":2,"body":"b2","signature":"s2"}}],"more":false}}"#
                ),
            ),
            (
                super::E2EEDeviceLedgerResult::NoLedger {
                    user_id: "U".to_string(),
                },
                r#"{"type":"NoLedger","user_id":"U"}"#.to_string(),
            ),
            (
                super::E2EEDeviceLedgerResult::NotFound {
                    user_id: "U".to_string(),
                },
                r#"{"type":"NotFound","user_id":"U"}"#.to_string(),
            ),
        ];

        for (result, text) in cases {
            assert_eq!(serde_json::to_string(&result).unwrap(), text);
            assert_eq!(
                serde_json::from_str::<super::E2EEDeviceLedgerResult>(&text).unwrap(),
                result
            );
        }
    }

    /// The answer for several ledgers lists its results in the order they
    /// were given, and parses back in that order
    #[test]
    fn device_ledger_fetch_answer_keeps_the_order_of_results() {
        let answer = super::ResponseFetchE2EEDeviceLedgers {
            results: vec![
                super::E2EEDeviceLedgerResult::NotFound {
                    user_id: "V".to_string(),
                },
                super::E2EEDeviceLedgerResult::Ledger {
                    user_id: "W".to_string(),
                    root: "a".repeat(64),
                    seq: 1,
                    hash: "a".repeat(64),
                    statements: vec![ledger_statement(1)],
                    more: false,
                },
                super::E2EEDeviceLedgerResult::NoLedger {
                    user_id: "U".to_string(),
                },
            ],
        };

        let value = serde_json::to_value(&answer).unwrap();
        let order: Vec<(&str, &str)> = value["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|result| {
                (
                    result["type"].as_str().unwrap(),
                    result["user_id"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            order,
            [("NotFound", "V"), ("Ledger", "W"), ("NoLedger", "U")]
        );
        assert_eq!(
            value.as_object().unwrap().len(),
            1,
            "the answer carries only its results: {value}"
        );
        assert_eq!(
            serde_json::from_value::<super::ResponseFetchE2EEDeviceLedgers>(value).unwrap(),
            answer
        );
    }
}
