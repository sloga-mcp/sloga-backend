use revolt_models::v0;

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

    /// What a server says is wrong with it
    #[derive(Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum TvHomeProblem {
        /// The media server on that computer does not answer
        MediaServerDown,
        /// The last settings could not be applied
        ApplyFailed,
    }

    /// Something the owner should know about; one per kind, newest wins
    pub struct TvNotice {
        pub kind: TvNoticeKind,
        pub at: i64,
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
        ListLibraries,
    }

    #[derive(Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum TvLibraryKind {
        Films,
        Shows,
        Music,
        Other,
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

    #[derive(Copy)]
    #[serde(rename_all = "snake_case")]
    pub enum TvDeviceKind {
        Tv,
        App,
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
);

// The rows below hold codes, hashes, addresses, key requests or library names.
// `Debug` is written by hand for them and never prints one.

/// Least time between two certificate orders for the same server
pub const TV_ORDER_SPACING_MS: i64 = 10 * 60 * 1000;

/// How many credentials of earlier computers a server remembers
pub const TV_REPLACED_KEPT: usize = 20;

const REDACTED: &str = "<redacted>";

/// Says whether there is a value, not which
fn redacted<T>(value: &Option<T>) -> Option<&'static str> {
    value.as_ref().map(|_| REDACTED)
}

/// Last outside check of a server's address
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq)]
pub struct TvProbe {
    pub ip: String,
    pub port: i32,
    pub ok: bool,
    pub checked_at: i64,
    /// Failed checks in a row
    pub failures: i32,
    pub next_at: i64,
}

impl std::fmt::Debug for TvProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured in full, so a new field has to be placed here on purpose
        let TvProbe {
            ip: _,
            port,
            ok,
            checked_at,
            failures,
            next_at,
        } = self;

        f.debug_struct("TvProbe")
            .field("ip", &REDACTED)
            .field("port", port)
            .field("ok", ok)
            .field("checked_at", checked_at)
            .field("failures", failures)
            .field("next_at", next_at)
            .finish()
    }
}

/// A media server linked to an account (collection `tv_servers`)
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq)]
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
    /// What the last check-in said is wrong with the server
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub problem: Option<TvHomeProblem>,
    /// When `high_port` was last replaced
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub high_port_changed_at: Option<i64>,
    /// When another computer took the server over, until the owner has seen it
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub replaced_at: Option<i64>,
    /// Hashes of the credentials of earlier computers, newest last, at most
    /// `TV_REPLACED_KEPT`. None of them can sign in again.
    #[serde(default)]
    pub replaced_credentials: Vec<String>,
}

impl TvServer {
    /// Whether an unlinked server has acknowledged that everyone has to go.
    ///
    /// The digest is empty until such an answer was made. A version that was
    /// acknowledged before that says nothing about it.
    pub fn clean_up_confirmed(&self) -> bool {
        self.state == TvServerState::Deleting
            && !self.desired_digest.is_empty()
            && self.acked_version >= self.desired_version
    }
}

impl std::fmt::Debug for TvServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured in full, so a new field has to be placed here on purpose
        let TvServer {
            id,
            owner_id,
            name,
            label,
            credential_hash: _,
            public_key,
            key_fingerprint,
            state,
            desired_version,
            desired_digest,
            acked_version,
            high_port,
            port,
            version,
            created_at,
            last_seen,
            desired_ip,
            applied_ip,
            probe,
            dns_claimed_at,
            notices,
            problem,
            high_port_changed_at,
            replaced_at,
            replaced_credentials: _,
        } = self;

        f.debug_struct("TvServer")
            .field("id", id)
            .field("owner_id", owner_id)
            .field("name", name)
            .field("label", label)
            .field("credential_hash", &REDACTED)
            .field("public_key", public_key)
            .field("key_fingerprint", key_fingerprint)
            .field("state", state)
            .field("desired_version", desired_version)
            .field("desired_digest", desired_digest)
            .field("acked_version", acked_version)
            .field("high_port", high_port)
            .field("port", port)
            .field("version", version)
            .field("created_at", created_at)
            .field("last_seen", last_seen)
            .field("desired_ip", &redacted(desired_ip))
            .field("applied_ip", &redacted(applied_ip))
            .field("probe", probe)
            .field("dns_claimed_at", dns_claimed_at)
            .field("notices", notices)
            .field("problem", problem)
            .field("high_port_changed_at", high_port_changed_at)
            .field("replaced_at", replaced_at)
            .field("replaced_credentials", &REDACTED)
            .finish()
    }
}

/// The computer that takes a server over
#[derive(Clone)]
pub struct TvComputerChange {
    pub now: i64,
    /// Hash of the credential it signs in with
    pub credential_hash: String,
    /// SPKI DER, base64
    pub public_key: String,
    /// SHA-256 of the public key, hex
    pub key_fingerprint: String,
}

impl std::fmt::Debug for TvComputerChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured in full, so a new field has to be placed here on purpose
        let TvComputerChange {
            now,
            credential_hash: _,
            public_key,
            key_fingerprint,
        } = self;

        f.debug_struct("TvComputerChange")
            .field("now", now)
            .field("credential_hash", &REDACTED)
            .field("public_key", public_key)
            .field("key_fingerprint", key_fingerprint)
            .finish()
    }
}

/// What one check-in of a server records
#[derive(Clone)]
pub struct TvCheckInRecord {
    pub now: i64,
    pub version: String,
    /// `None` keeps the address already stored
    pub observed_ip: Option<String>,
    /// `None` means no port is open
    pub port: Option<i32>,
    pub applied_version: i64,
    /// Whether the server asks for the next outside check to come soon
    pub check_now: bool,
    /// `None` means nothing is wrong
    pub problem: Option<TvHomeProblem>,
}

impl std::fmt::Debug for TvCheckInRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured in full, so a new field has to be placed here on purpose
        let TvCheckInRecord {
            now,
            version,
            observed_ip,
            port,
            applied_version,
            check_now,
            problem,
        } = self;

        f.debug_struct("TvCheckInRecord")
            .field("now", now)
            .field("version", version)
            .field("observed_ip", &redacted(observed_ip))
            .field("port", port)
            .field("applied_version", applied_version)
            .field("check_now", check_now)
            .field("problem", problem)
            .finish()
    }
}

/// One library of a server, as the server names it
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq)]
pub struct TvLibrary {
    /// Id the server gave the library; stays when it is renamed
    pub id: String,
    pub name: String,
    pub kind: TvLibraryKind,
}

impl std::fmt::Debug for TvLibrary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured in full, so a new field has to be placed here on purpose
        let TvLibrary { id, name: _, kind } = self;

        f.debug_struct("TvLibrary")
            .field("id", id)
            .field("name", &REDACTED)
            .field("kind", kind)
            .finish()
    }
}

/// A question for a server to answer at its next check-in (collection
/// `tv_requests`)
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq)]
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
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub libraries: Option<Vec<TvLibrary>>,
    pub created_at: i64,
    pub expires_at: i64,
}

impl std::fmt::Debug for TvRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured in full, so a new field has to be placed here on purpose
        let TvRequest {
            id,
            server_id,
            kind,
            user_id,
            grant_id,
            device_id,
            device_name,
            code: _,
            secret_hash: _,
            outcome,
            sessions,
            libraries,
            created_at,
            expires_at,
        } = self;

        f.debug_struct("TvRequest")
            .field("id", id)
            .field("server_id", server_id)
            .field("kind", kind)
            .field("user_id", user_id)
            .field("grant_id", grant_id)
            .field("device_id", device_id)
            .field("device_name", device_name)
            .field("code", &REDACTED)
            .field("secret_hash", &REDACTED)
            .field("outcome", outcome)
            .field("sessions", sessions)
            .field("libraries", libraries)
            .field("created_at", created_at)
            .field("expires_at", expires_at)
            .finish()
    }
}

/// The server a new computer was approved to take over
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq)]
pub struct TvReplaces {
    pub server_id: String,
    /// The credential the server had when that was approved. The approval is
    /// worth nothing once the server has another one.
    pub credential_hash: String,
}

impl std::fmt::Debug for TvReplaces {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured in full, so a new field has to be placed here on purpose
        let TvReplaces {
            server_id,
            credential_hash: _,
        } = self;

        f.debug_struct("TvReplaces")
            .field("server_id", server_id)
            .field("credential_hash", &REDACTED)
            .finish()
    }
}

/// A TV or a server waiting to be linked by code (collection
/// `tv_pairings`)
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq)]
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
    /// The session the approval came from. The approval ends with it.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub approved_session: Option<String>,
    /// Set when the approval is for taking over a server, not for a new one
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub replaces: Option<TvReplaces>,
    pub created_at: i64,
    pub expires_at: i64,
}

impl std::fmt::Debug for TvPairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured in full, so a new field has to be placed here on purpose
        let TvPairing {
            id,
            kind,
            state,
            code_hash: _,
            poll_secret_hash: _,
            device_name,
            country,
            ip_hash: _,
            public_key,
            name,
            approved_by,
            approved_session,
            replaces,
            created_at,
            expires_at,
        } = self;

        f.debug_struct("TvPairing")
            .field("id", id)
            .field("kind", kind)
            .field("state", state)
            .field("code_hash", &REDACTED)
            .field("poll_secret_hash", &REDACTED)
            .field("device_name", device_name)
            .field("country", country)
            .field("ip_hash", &REDACTED)
            .field("public_key", public_key)
            .field("name", name)
            .field("approved_by", approved_by)
            .field("approved_session", approved_session)
            .field("replaces", replaces)
            .field("created_at", created_at)
            .field("expires_at", expires_at)
            .finish()
    }
}

/// A TV or app that may sign in to servers (collection `tv_devices`).
///
/// `credential_hash` and `session_id` are unique where present, so they
/// have to be absent from the stored row when `None`.
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq)]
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

impl std::fmt::Debug for TvDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured in full, so a new field has to be placed here on purpose
        let TvDevice {
            id,
            user_id,
            kind,
            credential_hash,
            session_id,
            name,
            created_at,
            last_seen,
        } = self;

        f.debug_struct("TvDevice")
            .field("id", id)
            .field("user_id", user_id)
            .field("kind", kind)
            .field("credential_hash", &redacted(credential_hash))
            .field("session_id", session_id)
            .field("name", name)
            .field("created_at", created_at)
            .field("last_seen", last_seen)
            .finish()
    }
}

/// The certificate of a server (collection `tv_certificates`); never
/// holds a private key
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq)]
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

impl std::fmt::Debug for TvCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured in full, so a new field has to be placed here on purpose
        let TvCertificate {
            id,
            host,
            state,
            csr: _,
            key_fingerprint,
            pending_csr,
            pending_key,
            pending_fingerprint,
            chain_pem,
            serial,
            not_after,
            renew_at,
            issued_at,
            counted_at,
            attempts,
            next_attempt_at,
            claimed_at,
        } = self;

        f.debug_struct("TvCertificate")
            .field("id", id)
            .field("host", host)
            .field("state", state)
            .field("csr", &REDACTED)
            .field("key_fingerprint", key_fingerprint)
            .field("pending_csr", &redacted(pending_csr))
            .field("pending_key", pending_key)
            .field("pending_fingerprint", pending_fingerprint)
            .field("chain_pem", chain_pem)
            .field("serial", serial)
            .field("not_after", not_after)
            .field("renew_at", renew_at)
            .field("issued_at", issued_at)
            .field("counted_at", counted_at)
            .field("attempts", attempts)
            .field("next_attempt_at", next_attempt_at)
            .field("claimed_at", claimed_at)
            .finish()
    }
}

/// The part of a certificate row that a new request for one writes
#[derive(Clone)]
pub struct TvCertificateRequest {
    pub state: TvCertState,
    /// Signing request, DER, base64
    pub csr: String,
    pub key_fingerprint: String,
    pub pending_csr: Option<String>,
    pub pending_key: Option<String>,
    pub pending_fingerprint: Option<String>,
    pub attempts: i32,
    pub next_attempt_at: i64,
}

impl std::fmt::Debug for TvCertificateRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured in full, so a new field has to be placed here on purpose
        let TvCertificateRequest {
            state,
            csr: _,
            key_fingerprint,
            pending_csr,
            pending_key,
            pending_fingerprint,
            attempts,
            next_attempt_at,
        } = self;

        f.debug_struct("TvCertificateRequest")
            .field("state", state)
            .field("csr", &REDACTED)
            .field("key_fingerprint", key_fingerprint)
            .field("pending_csr", &redacted(pending_csr))
            .field("pending_key", pending_key)
            .field("pending_fingerprint", pending_fingerprint)
            .field("attempts", attempts)
            .field("next_attempt_at", next_attempt_at)
            .finish()
    }
}

impl From<v0::TvHomeProblem> for TvHomeProblem {
    fn from(value: v0::TvHomeProblem) -> Self {
        match value {
            v0::TvHomeProblem::MediaServerDown => TvHomeProblem::MediaServerDown,
            v0::TvHomeProblem::ApplyFailed => TvHomeProblem::ApplyFailed,
        }
    }
}

impl From<TvHomeProblem> for v0::TvHomeProblem {
    fn from(value: TvHomeProblem) -> Self {
        match value {
            TvHomeProblem::MediaServerDown => v0::TvHomeProblem::MediaServerDown,
            TvHomeProblem::ApplyFailed => v0::TvHomeProblem::ApplyFailed,
        }
    }
}

impl From<v0::TvLibraryKind> for TvLibraryKind {
    fn from(value: v0::TvLibraryKind) -> Self {
        match value {
            v0::TvLibraryKind::Films => TvLibraryKind::Films,
            v0::TvLibraryKind::Shows => TvLibraryKind::Shows,
            v0::TvLibraryKind::Music => TvLibraryKind::Music,
            v0::TvLibraryKind::Other => TvLibraryKind::Other,
        }
    }
}

impl From<TvLibraryKind> for v0::TvLibraryKind {
    fn from(value: TvLibraryKind) -> Self {
        match value {
            TvLibraryKind::Films => v0::TvLibraryKind::Films,
            TvLibraryKind::Shows => v0::TvLibraryKind::Shows,
            TvLibraryKind::Music => v0::TvLibraryKind::Music,
            TvLibraryKind::Other => v0::TvLibraryKind::Other,
        }
    }
}

impl From<v0::TvLibrary> for TvLibrary {
    fn from(value: v0::TvLibrary) -> Self {
        TvLibrary {
            id: value.id,
            name: value.name,
            kind: value.kind.into(),
        }
    }
}

impl From<TvLibrary> for v0::TvLibrary {
    fn from(value: TvLibrary) -> Self {
        v0::TvLibrary {
            id: value.id,
            name: value.name,
            kind: value.kind.into(),
        }
    }
}
