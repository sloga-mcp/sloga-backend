// Every time in these records is unix milliseconds.

auto_derived!(
    #[derive(Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum TvServerState {
        Pending,
        Active,
        /// Switched off by staff
        Suspended,
        /// Unlinked; the row stays until the server has cleaned up
        Deleting,
    }

    #[derive(Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum TvNoticeKind {
        SignedOutEverywhere,
        PasswordChanged,
        NewKeyWaiting,
        NetworkChanged,
    }

    /// Something the owner should know about; one per kind, newest wins
    pub struct TvNotice {
        pub kind: TvNoticeKind,
        pub at: i64,
    }

    /// Last outside check of a server's address
    pub struct TvProbe {
        pub ip: String,
        pub port: i32,
        pub ok: bool,
        pub checked_at: i64,
        /// Failed checks in a row
        pub failures: i32,
        pub next_at: i64,
    }

    /// A media server linked to an account (collection `tv_servers`)
    pub struct TvServer {
        #[serde(rename = "_id")]
        pub id: String,
        pub owner_id: String,
        pub name: String,
        /// Host name label, unique across all servers
        pub label: String,
        /// Hash of the credential the server signs in with, unique
        pub credential_hash: String,
        /// SPKI DER, base64
        pub public_key: String,
        /// SHA-256 of the public key, hex
        pub key_fingerprint: String,
        pub state: TvServerState,
        /// Version of the settings the server should have applied
        pub desired_version: i64,
        /// Digest of those settings
        pub desired_digest: String,
        /// Newest version the server says it applied; never above
        /// `desired_version`
        pub acked_version: i64,
        /// Port chosen for this server besides the common ones
        pub high_port: i32,
        /// Port the server opened
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub port: Option<i32>,
        /// Version of the software on the server
        pub version: String,
        pub created_at: i64,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub last_seen: Option<i64>,
        /// Address the last check-in came from
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub desired_ip: Option<String>,
        /// Address published for the host name
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub applied_ip: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub probe: Option<TvProbe>,
        /// When a worker claimed the address work of this server
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub dns_claimed_at: Option<i64>,
        #[serde(default)]
        pub notices: Vec<TvNotice>,
    }

    /// Primary key of a share
    #[derive(Hash)]
    pub struct TvShareKey {
        pub server: String,
        pub user: String,
    }

    #[derive(Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum TvShareState {
        Pending,
        Accepted,
        /// Access ended; the row stays until the server has removed the viewer
        Removed,
    }

    /// A server shared with a user (collection `tv_shares`)
    pub struct TvShare {
        #[serde(rename = "_id")]
        pub id: TvShareKey,
        /// New for every invite
        pub grant_id: String,
        pub state: TvShareState,
        #[serde(default)]
        pub libraries: Vec<String>,
        pub created_at: i64,
        /// The server may still hold a viewer from this or an earlier grant
        #[serde(default)]
        pub owes_removal: bool,
        /// Settings version that no longer lists the viewer
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub removed_in: Option<i64>,
    }

    #[derive(Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum TvRequestKind {
        ApproveCode,
        ListSessions,
    }

    #[derive(Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum TvRequestOutcome {
        Approved,
        Mismatch,
        Expired,
        Failed,
    }

    /// One signed-in device, as the server reports it
    pub struct TvSessionInfo {
        pub grant_id: String,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub device_id: Option<String>,
        pub device_name: String,
        pub last_seen: i64,
    }

    /// A question for a server to answer at its next check-in (collection
    /// `tv_requests`)
    pub struct TvRequest {
        #[serde(rename = "_id")]
        pub id: String,
        pub server_id: String,
        pub kind: TvRequestKind,
        pub user_id: String,
        pub grant_id: String,
        pub device_id: String,
        pub device_name: String,
        pub code: String,
        pub secret_hash: String,
        /// Absent until the server answers
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub outcome: Option<TvRequestOutcome>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub sessions: Option<Vec<TvSessionInfo>>,
        pub created_at: i64,
        pub expires_at: i64,
    }

    #[derive(Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum TvPairingKind {
        Server,
        Tv,
    }

    #[derive(Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum TvPairingState {
        Waiting,
        Approved,
        Denied,
    }

    /// A TV or a server waiting to be linked by code (collection
    /// `tv_pairings`)
    pub struct TvPairing {
        #[serde(rename = "_id")]
        pub id: String,
        pub kind: TvPairingKind,
        pub state: TvPairingState,
        /// Unique; `used:<id>` once the pairing is decided
        pub code_hash: String,
        pub poll_secret_hash: String,
        pub device_name: String,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub country: Option<String>,
        pub ip_hash: String,
        /// The key of a server that is being linked
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub public_key: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub approved_by: Option<String>,
        pub created_at: i64,
        pub expires_at: i64,
    }

    #[derive(Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum TvDeviceKind {
        Tv,
        App,
    }

    /// A TV or app that may sign in to servers (collection `tv_devices`).
    ///
    /// `credential_hash` and `session_id` are unique where present, so they
    /// have to be absent from the stored row when `None`.
    pub struct TvDevice {
        #[serde(rename = "_id")]
        pub id: String,
        pub user_id: String,
        pub kind: TvDeviceKind,
        /// Set for a TV
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub credential_hash: Option<String>,
        /// Set for an app
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub session_id: Option<String>,
        pub name: String,
        pub created_at: i64,
        pub last_seen: i64,
    }

    #[derive(Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum TvCertState {
        /// A new key waits for the owner's decision
        WaitingOwner,
        Queued,
        Issued,
        Failed,
    }

    /// The certificate of a server (collection `tv_certificates`); never
    /// holds a private key
    pub struct TvCertificate {
        /// Server id
        #[serde(rename = "_id")]
        pub id: String,
        pub host: String,
        pub state: TvCertState,
        /// Signing request, DER, base64
        pub csr: String,
        pub key_fingerprint: String,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub pending_csr: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub pending_key: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub pending_fingerprint: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub chain_pem: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub serial: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub not_after: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub renew_at: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub issued_at: Option<i64>,
        /// When the first issue was counted against the weekly allowance
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub counted_at: Option<i64>,
        pub attempts: i32,
        pub next_attempt_at: i64,
        /// When a worker claimed this certificate
        #[serde(skip_serializing_if = "Option::is_none", default)]
        pub claimed_at: Option<i64>,
    }
);

/// What one check-in of a server records
#[derive(Debug, Clone)]
pub struct TvCheckInRecord {
    pub now: i64,
    pub version: String,
    /// `None` keeps the address already stored
    pub observed_ip: Option<String>,
    /// `None` means no port is open
    pub port: Option<i32>,
    pub applied_version: i64,
}
