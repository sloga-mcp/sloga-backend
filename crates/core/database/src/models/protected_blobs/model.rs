use iso8601_timestamp::Timestamp;

use crate::{ChannelEntitlement, Server};

auto_derived!(
    /// Lifecycle of a protected-channel blob (S3 plan 2.2).
    /// `Reserved`, `Uploaded` and `Attached` are live: their bytes count
    /// against the channel's allowance and the uploader's share.
    pub enum ProtectedBlobState {
        /// Quota reserved, the object is being written
        Reserved,
        /// The object is stored, not yet bound to a message
        Uploaded,
        /// Bound to `message_id`
        Attached,
        /// Waiting for the sweep to delete the object, then the row
        Deleted,
    }

    /// Why a blob went to `Deleted`
    pub enum ProtectedBlobDeletedReason {
        /// Never attached in time (reconciler arm (a))
        Orphan,
        /// Its message is gone
        MessageGone,
        /// Its channel (or server) was deleted
        ChannelDeleted,
        /// The channel's protected content was purged (S5)
        Purged,
        /// Pruned to fit the allowance (only if the owner keeps that rule, D-2)
        StorageLimit,
        /// The upload failed or was abandoned before `Uploaded`
        Aborted,
        /// Marked by the crond reconciler's anti-join (arm (b)): its message,
        /// channel or entitlement was not found. Swept only after a day.
        Reconciled,
    }

    /// The shared allowance a blob's bytes count against
    #[derive(Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum BlobPool {
        /// The one pool of the blob's server
        Server,
        /// A pool this build does not know. The row still reads, and counts
        /// as the server's
        #[serde(other)]
        Unknown,
    }

    /// One encrypted file stored for a protected channel
    /// (`protected_channel_blobs`). The server only ever sees ciphertext;
    /// name, type and key ride inside the message envelope.
    pub struct ProtectedChannelBlob {
        /// Blob id (ULID, minted by the server)
        #[serde(rename = "_id")]
        pub id: String,
        /// Channel the blob belongs to
        pub channel_id: String,
        /// Server of the channel, set at reservation, so the sweep can
        /// honour a server legal hold after the channel is gone
        pub server_id: String,
        /// Uploading user
        pub uploader_user_id: String,
        /// Uploading E2EE device
        pub uploader_device_id: String,
        /// Ciphertext length in bytes
        pub size: i64,
        /// Storage bucket
        pub bucket_id: String,
        /// Object key; every storage access goes through this stored value
        pub path: String,
        /// Uploaded through the chunked machinery (S3c)
        #[serde(default)]
        pub chunked: bool,
        /// Lifecycle state
        pub state: ProtectedBlobState,
        /// The message this blob is attached to
        #[serde(skip_serializing_if = "Option::is_none")]
        pub message_id: Option<String>,
        /// Why the blob was deleted
        #[serde(skip_serializing_if = "Option::is_none")]
        pub deleted_reason: Option<ProtectedBlobDeletedReason>,
        /// Legal hold (set by S9 only). Every delete, sweep and reconciler
        /// method skips held rows.
        #[serde(default)]
        pub held: bool,
        /// Chunked rows only: until when the reservation counts as live.
        /// Set at create, moved forward by every part and by complete; a
        /// `Reserved` chunked row past it is idle and released by the
        /// reconciler's idle pass. Always set on a chunked row and never
        /// on a one-shot one; old rows read `None`.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub reserved_until: Option<Timestamp>,
        /// When the row was created
        pub created_at: Timestamp,
        /// Last state change
        pub updated_at: Timestamp,
        /// Set at reservation and never changed: the pool the bytes count
        /// against, so a release credits the right counter even when the
        /// channel's other rows are gone. Absent = the channel's own
        /// allowance
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pool: Option<BlobPool>,
    }

    /// Cached storage counters of one protected channel
    /// (`protected_channel_storage`). The blob rows are the truth; the
    /// recount heals this document with a compare-and-set on `version`,
    /// which every reserve and release bumps.
    pub struct ProtectedChannelStorage {
        /// Channel id
        #[serde(rename = "_id")]
        pub id: String,
        /// Bytes of `Uploaded` and `Attached` blobs
        #[serde(default)]
        pub used: i64,
        /// Bytes of `Reserved` blobs
        #[serde(default)]
        pub reserved: i64,
        /// Bought extra storage (S5b follow-up); the reservation adds it to
        /// the allowance its caller passes
        #[serde(default)]
        pub extra_bytes: i64,
        /// Bumped by every write
        #[serde(default)]
        pub version: i64,
    }

    /// Ciphertext bytes served from one protected channel on one UTC day
    /// (`protected_channel_egress`), against the channel's daily budget.
    ///
    /// The same collection also holds one counter per user, channel and
    /// day, against that user's share of the budget. Mongo keys those by
    /// an embedded document, `_id: { channel_id, user_id, day }`, never a
    /// string, and adds a `user_id` field; the Reference driver keeps them
    /// in the same map under `ProtectedChannelEgress::user_key`.
    pub struct ProtectedChannelEgress {
        /// `<channel_id>:<yyyymmdd>` (`ProtectedChannelEgress::key`)
        #[serde(rename = "_id")]
        pub id: String,
        /// Channel id
        pub channel_id: String,
        /// UTC day as `yyyymmdd`
        pub day: i32,
        /// Bytes served that day
        pub bytes: i64,
        /// End of the day plus two days. The Mongo driver stores it as a
        /// BSON date, which the TTL index needs; it never writes this
        /// struct with a typed insert (that would store Int64 milliseconds
        /// and the document would never expire).
        pub expires_at: Timestamp,
    }

    /// Ciphertext bytes of one uploader's chunked reservations in one
    /// channel released on one UTC day (`protected_upload_releases`): by
    /// the idle pass, the session reaper, the access pass and the owner's
    /// release. Read by the chunked create, which refuses an uploader who
    /// released a whole tier's worth today (OD-R5-12). The uploader's own
    /// aborts are counted here too (`self_aborts`); one past the day's free
    /// allowance is charged to `bytes` like any other release.
    pub struct ProtectedUploadRelease {
        /// `ProtectedUploadRelease::key(channel_id, user_id, day)`
        #[serde(rename = "_id")]
        pub id: String,
        /// Channel id
        pub channel_id: String,
        /// Uploader
        pub user_id: String,
        /// UTC day as `yyyymmdd`
        pub day: i32,
        /// Bytes released that day
        pub bytes: i64,
        /// Chunked reservations the uploader aborted that day, charged or
        /// not. A counter written before the field existed reads 0.
        #[serde(default)]
        pub self_aborts: i64,
        /// End of the day plus two days. As for the egress counters, the
        /// Mongo driver stores a BSON date (the TTL index reads it) and
        /// never writes this struct with a typed insert.
        pub expires_at: Timestamp,
    }
);

/// Whose shared limits a file counts against: storage, one uploader's
/// share, and the daily downloads and upload releases. A channel's own, or
/// those of its whole Protected server, so that ten channels don't get ten
/// times the limits
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PoolKey {
    /// The channel with this id
    Channel(String),
    /// The Protected server with this id
    Server(String),
}

impl PoolKey {
    /// Where the bytes of a stored file are counted, for moving or releasing
    /// them and for nothing else. Read from its own row, never from the
    /// channel's entitlement: deleting a channel removes that first.
    ///
    /// A file of a Protected server that a release from before pools wrote
    /// names no pool and is its channel's here until it is given one, so
    /// what a person may upload or download is decided by `of_channel`.
    ///
    /// A pool this build does not know counts as the server's, as in every
    /// sum over the server's files: its bytes are never missing there
    pub fn of_blob(blob: &ProtectedChannelBlob) -> PoolKey {
        match blob.pool {
            Some(BlobPool::Server) | Some(BlobPool::Unknown) => {
                PoolKey::Server(blob.server_id.clone())
            }
            None => PoolKey::Channel(blob.channel_id.clone()),
        }
    }

    /// Whose limits apply in a channel of `server`: for a reservation, a
    /// download, the daily cap on releases and the storage meter. It asks
    /// the server and not the channel's entitlement, so it answers the same
    /// once that is gone
    pub fn of_channel(server: &Server, channel_id: &str) -> PoolKey {
        if server.protected_mode {
            PoolKey::Server(server.id.clone())
        } else {
            PoolKey::Channel(channel_id.to_string())
        }
    }

    /// `of_channel` from the channel's entitlement, while it has one
    pub fn of_entitlement(entitlement: &ChannelEntitlement) -> PoolKey {
        if entitlement.server_scope {
            PoolKey::Server(entitlement.server_id.clone())
        } else {
            PoolKey::Channel(entitlement.channel_id.clone())
        }
    }

    /// The channel's or server's id
    pub fn id(&self) -> &str {
        match self {
            PoolKey::Channel(id) | PoolKey::Server(id) => id,
        }
    }

    /// The `pool` a new file's row carries for this pool
    pub fn blob_pool(&self) -> Option<BlobPool> {
        match self {
            PoolKey::Channel(_) => None,
            PoolKey::Server(_) => Some(BlobPool::Server),
        }
    }

    /// The name this pool has in the daily release counters and in the log:
    /// the channel's id, or `server:` and the server's
    pub fn counter_id(&self) -> String {
        match self {
            PoolKey::Channel(id) => id.clone(),
            PoolKey::Server(id) => format!("server:{id}"),
        }
    }
}

impl ProtectedBlobState {
    /// Whether the blob's bytes count against the allowance
    pub fn is_live(&self) -> bool {
        !matches!(self, ProtectedBlobState::Deleted)
    }
}

impl ProtectedChannelBlob {
    /// The object key of a channel blob. Under the `e2ee_` prefix that the
    /// file re-key job keeps and never re-keys.
    pub fn object_path(channel_id: &str, blob_id: &str) -> String {
        format!("e2ee_pc/{channel_id}/{blob_id}")
    }
}

impl ProtectedChannelStorage {
    /// The counters of a channel with no storage document yet
    pub fn empty(channel_id: &str) -> ProtectedChannelStorage {
        ProtectedChannelStorage {
            id: channel_id.to_string(),
            used: 0,
            reserved: 0,
            extra_bytes: 0,
            version: 0,
        }
    }
}

impl ProtectedChannelEgress {
    /// The document id of `channel_id` on `day`
    pub fn key(channel_id: &str, day: i32) -> String {
        format!("{channel_id}:{day}")
    }

    /// The Reference map key of `user_id`'s counter in `channel_id` on
    /// `day`. It ends in `#` where every `key` ends in a digit of the
    /// day, so it is never a channel's key, and both ids carry their
    /// length, so two different (channel, user, day) never share one.
    pub fn user_key(channel_id: &str, user_id: &str, day: i32) -> String {
        format!(
            "u:{}:{channel_id}:{}:{user_id}:{day}#",
            channel_id.len(),
            user_id.len()
        )
    }
}

/// The UTC day of `now` as `yyyymmdd` (2026-11-28 is `20261128`): the `day`
/// every release counter and daily cap is keyed by. The one shared helper;
/// callers never compute the day themselves (contract §7)
pub fn release_day(now: &Timestamp) -> i32 {
    // `Timestamp` is UTC, so its calendar date is the UTC day
    now.year() * 10_000 + i32::from(u8::from(now.month())) * 100 + i32::from(now.day())
}

impl ProtectedUploadRelease {
    /// The id of `user_id`'s release counter in `channel_id` on `day`.
    /// Both ids carry their length, as in `ProtectedChannelEgress::user_key`,
    /// so two different (channel, user, day) never share one.
    pub fn key(channel_id: &str, user_id: &str, day: i32) -> String {
        format!(
            "r:{}:{channel_id}:{}:{user_id}:{day}",
            channel_id.len(),
            user_id.len()
        )
    }
}
