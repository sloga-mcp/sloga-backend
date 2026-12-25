#[cfg(feature = "validator")]
use once_cell::sync::Lazy;
#[cfg(feature = "validator")]
use regex::Regex;
#[cfg(feature = "validator")]
use validator::{Validate, ValidationError};

/// Names of servers, devices and libraries: no control characters and no zero-width
/// space, and at least one character that is not a space
#[cfg(feature = "validator")]
static RE_TV_NAME: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^[^\p{Cc}\u200B]*[^\p{Cc}\u200B\s][^\p{Cc}\u200B]*$").unwrap());

/// Text a home server passes on: no control characters
#[cfg(feature = "validator")]
static RE_TV_TEXT: Lazy<Regex> = Lazy::new(|| Regex::new(r"^\P{Cc}*$").unwrap());

/// A pairing code as people type it: any case, spaces and dashes allowed
#[cfg(feature = "validator")]
static RE_TV_PAIRING_CODE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^[A-Za-z0-9 -]{1,32}$").unwrap());

/// The six digits a sign-in shows
#[cfg(feature = "validator")]
static RE_TV_SIGN_IN_CODE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[0-9]{6}$").unwrap());

/// SHA-256 as lowercase hex
#[cfg(feature = "validator")]
static RE_TV_HASH: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[0-9a-f]{64}$").unwrap());

/// Ids of libraries, devices, requests and grants
#[cfg(feature = "validator")]
static RE_TV_ID: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[A-Za-z0-9-]{1,64}$").unwrap());

/// Standard base64
#[cfg(feature = "validator")]
static RE_TV_BASE64: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[A-Za-z0-9+/]+={0,2}$").unwrap());

/// 1 to 100 library ids
#[cfg(feature = "validator")]
fn validate_tv_libraries(libraries: &[String]) -> Result<(), ValidationError> {
    if libraries.is_empty() || libraries.len() > 100 {
        return Err(ValidationError::new("library_count"));
    }
    if !libraries.iter().all(|id| RE_TV_ID.is_match(id)) {
        return Err(ValidationError::new("library_id"));
    }
    Ok(())
}

/// Up to 1000 device ids
#[cfg(feature = "validator")]
fn validate_tv_devices(devices: &[String]) -> Result<(), ValidationError> {
    if devices.len() > 1000 {
        return Err(ValidationError::new("too_many_devices"));
    }
    if !devices.iter().all(|id| RE_TV_ID.is_match(id)) {
        return Err(ValidationError::new("device_id"));
    }
    Ok(())
}

/// Up to 50 request results, each valid
///
/// The entries are checked here because the validator panics when a length
/// rule and a nested rule both fail on one field.
#[cfg(feature = "validator")]
fn validate_tv_results(results: &[TvRequestResult]) -> Result<(), ValidationError> {
    if results.len() > 50 {
        return Err(ValidationError::new("too_many_results"));
    }
    if results.iter().any(|result| result.validate().is_err()) {
        return Err(ValidationError::new("result"));
    }
    Ok(())
}

/// Up to 200 sessions, each valid
#[cfg(feature = "validator")]
fn validate_tv_sessions(sessions: &[TvHomeSession]) -> Result<(), ValidationError> {
    if sessions.len() > 200 {
        return Err(ValidationError::new("too_many_sessions"));
    }
    if sessions.iter().any(|session| session.validate().is_err()) {
        return Err(ValidationError::new("session"));
    }
    Ok(())
}

/// Up to 100 libraries, each valid
#[cfg(feature = "validator")]
fn validate_tv_home_libraries(libraries: &[TvLibrary]) -> Result<(), ValidationError> {
    if libraries.len() > 100 {
        return Err(ValidationError::new("too_many_libraries"));
    }
    if libraries.iter().any(|library| library.validate().is_err()) {
        return Err(ValidationError::new("library"));
    }
    Ok(())
}

auto_derived!(
    /// What an account may do; an absent number means unlimited
    #[derive(Default)]
    pub struct TvLimits {
        /// Home servers the account may link
        pub servers: Option<i64>,
        /// People each server may be shared with
        pub people: Option<i64>,
        /// Streams each server may play at once
        pub streams: Option<i64>,
    }

    /// The account a home server belongs to
    pub struct TvOwner {
        pub id: String,
        pub username: String,
    }

    /// State of a home server as shown in the app
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum TvServerViewState {
        Active,
        /// Linked, and not serving yet
        Pending,
        /// Switched off by staff
        Suspended,
        /// The owner's account is not in good standing
        Paused,
    }

    /// Something the owner should look at
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum TvNoticeKind {
        SignedOutEverywhere,
        PasswordChanged,
        NewKeyWaiting,
        NetworkChanged,
        /// Another computer has taken the server over
        ComputerReplaced,
    }

    /// Owner notice
    pub struct TvNotice {
        pub kind: TvNoticeKind,
        /// Unix time in milliseconds
        pub at: i64,
    }

    /// What a home server says is wrong with it
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum TvHomeProblem {
        /// The media server on that computer does not answer
        MediaServerDown,
        /// The last answer from Sloga could not be applied
        ApplyFailed,
    }

    /// Home server as its owner or a viewer sees it
    pub struct TvServerView {
        pub id: String,
        pub name: String,
        pub owner: TvOwner,
        /// Whether the caller owns this server
        pub mine: bool,
        pub state: TvServerViewState,
        pub online: bool,
        /// Unix time in milliseconds of the last check-in
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub last_seen: Option<i64>,
        /// Host name of the server; absent while the server or the caller's
        /// access is paused
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub host: Option<String>,
        /// Where to reach the server, once its address is published
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub url: Option<String>,
        /// Version of the software on the server
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub version: Option<String>,
        /// Whether that software is too old and must be updated; only the
        /// owner is told
        pub update_required: bool,
        /// Owner only: what the server says is wrong with it
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub problem: Option<TvHomeProblem>,
        /// Owner only: removed people the server has not signed out yet
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub removals_waiting: Option<i64>,
        /// Owner only
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub notices: Option<Vec<TvNotice>>,
        /// Owner only: fingerprint of a new key waiting for a decision
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub key_waiting_fingerprint: Option<String>,
        /// Viewer only: the libraries shared with the caller
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub libraries: Option<Vec<String>>,
    }

    /// Invite the caller has not answered. It says nothing about the
    /// server's address or state.
    pub struct TvInviteView {
        /// Server id
        pub id: String,
        pub name: String,
        pub owner: TvOwner,
    }

    /// State of a share
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum TvShareState {
        /// Invited, not answered yet
        Pending,
        Accepted,
        /// Removed, and not signed out by the server yet
        Removed,
    }

    /// One person a server is shared with, as its owner sees it
    pub struct TvShareView {
        pub user_id: String,
        pub state: TvShareState,
        pub libraries: Vec<String>,
        /// Unix time in milliseconds
        pub created_at: i64,
        /// Whether the person cannot watch right now although the share stands
        pub paused: bool,
        /// Whether the server still has to sign out an earlier share
        pub removal_waiting: bool,
    }

    /// Kind of a signed-in device
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum TvDeviceKind {
        Tv,
        App,
    }

    /// A TV or app the caller is signed in on
    pub struct TvDeviceView {
        pub id: String,
        pub kind: TvDeviceKind,
        pub name: String,
        /// Unix time in milliseconds
        pub created_at: i64,
        /// Unix time in milliseconds
        pub last_seen: i64,
        /// Whether this is the device asking
        pub current: bool,
    }

    /// # Sloga TV Overview
    pub struct TvOverview {
        /// Servers the caller owns
        pub servers: Vec<TvServerView>,
        /// Servers shared with the caller
        pub shared: Vec<TvServerView>,
        /// Invites the caller has not answered
        pub invites: Vec<TvInviteView>,
        /// The caller's TVs and apps
        pub devices: Vec<TvDeviceView>,
        pub limits: TvLimits,
    }

    /// What a pairing links
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum TvPairingKind {
        /// A home server
        Server,
        /// A TV
        Tv,
    }

    /// # Pairing Details
    ///
    /// Shown before the caller approves a code
    pub struct TvPairingInfo {
        pub kind: TvPairingKind,
        /// Name the device gave itself
        pub device_name: String,
        /// Country the code was asked for from, when known
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub country: Option<String>,
        /// Whether the device is on the caller's network
        pub same_network: bool,
        /// Unix time in milliseconds
        pub expires_at: i64,
    }

    /// # Rename Home Server
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct DataTvEditServer {
        /// New name
        #[cfg_attr(
            feature = "validator",
            validate(length(min = 1, max = 32), regex = "RE_TV_NAME")
        )]
        pub name: String,
    }

    /// # Decide New Server Key
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct DataTvDecideKey {
        /// Fingerprint of the key being decided, as shown to the owner
        #[cfg_attr(feature = "validator", validate(regex = "RE_TV_HASH"))]
        pub fingerprint: String,
        /// Whether to accept the key
        pub approve: bool,
    }

    /// # Share Home Server
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct DataTvShare {
        /// Ids of the libraries to share
        #[cfg_attr(feature = "validator", validate(custom = "validate_tv_libraries"))]
        pub libraries: Vec<String>,
    }

    /// # Suspend Home Server
    pub struct DataTvSuspend {
        pub suspended: bool,
    }

    /// Progress of something the home server was asked to do
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum TvRequestState {
        /// The server has not answered yet
        Waiting,
        /// The server is not reachable right now
        Offline,
        Failed,
        Ready,
    }

    /// # Sign-In Progress
    pub struct TvSignIn {
        pub request_id: String,
        pub state: TvRequestState,
    }

    /// Someone signed in on a home server
    pub struct TvSessionView {
        pub user_id: String,
        /// Absent when the session belongs to no known device
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub device_id: Option<String>,
        pub device_name: String,
        /// Unix time in milliseconds
        pub last_seen: i64,
    }

    /// # Signed-In Sessions
    pub struct TvSessions {
        pub request_id: String,
        pub state: TvRequestState,
        /// Set once `state` is `ready`
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub sessions: Option<Vec<TvSessionView>>,
    }

    /// Kind of a library on a home server
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum TvLibraryKind {
        Films,
        Shows,
        Music,
        Other,
    }

    /// # Libraries of a Home Server
    ///
    /// Only for the owner of the server
    pub struct TvLibraries {
        pub request_id: String,
        pub state: TvRequestState,
        /// Set once `state` is `ready`
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub libraries: Option<Vec<TvLibrary>>,
    }

    /// # Start Pairing
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct DataTvCreatePairing {
        pub kind: TvPairingKind,
        /// Name shown to the person approving
        #[cfg_attr(
            feature = "validator",
            validate(length(min = 1, max = 64), regex = "RE_TV_NAME")
        )]
        pub device_name: String,
        /// Public key of a home server (SPKI DER, base64); servers only
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        #[cfg_attr(
            feature = "validator",
            validate(length(min = 1, max = 256), regex = "RE_TV_BASE64")
        )]
        pub public_key: Option<String>,
    }

    /// State of a pairing
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum TvPairingState {
        Waiting,
        Denied,
        Approved,
    }

    /// # Home Servers for a TV
    pub struct TvDeviceServers {
        /// Servers the TV's account owns or was given
        pub servers: Vec<TvServerView>,
    }

    /// How a home server answered a request
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum TvRequestOutcome {
        Approved,
        /// The code or the secret did not match a sign-in the server knows
        Mismatch,
        Expired,
        Failed,
    }

    /// A session a home server reports
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct TvHomeSession {
        /// Grant of the viewer the session belongs to
        #[cfg_attr(feature = "validator", validate(regex = "RE_TV_ID"))]
        pub grant_id: String,
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        #[cfg_attr(feature = "validator", validate(regex = "RE_TV_ID"))]
        pub device_id: Option<String>,
        #[cfg_attr(
            feature = "validator",
            validate(length(min = 1, max = 64), regex = "RE_TV_TEXT")
        )]
        pub device_name: String,
        /// Unix time in milliseconds, at most 2^53
        #[cfg_attr(
            feature = "validator",
            validate(range(min = 0, max = 9007199254740992.0))
        )]
        pub last_seen: i64,
    }

    /// A home server's answer to one request
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct TvRequestResult {
        /// Request id
        #[cfg_attr(feature = "validator", validate(regex = "RE_TV_ID"))]
        pub id: String,
        pub outcome: TvRequestOutcome,
        /// Sent for `list_sessions` requests
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        #[cfg_attr(feature = "validator", validate(custom = "validate_tv_sessions"))]
        pub sessions: Option<Vec<TvHomeSession>>,
        /// Sent for `list_libraries` requests
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        #[cfg_attr(feature = "validator", validate(custom = "validate_tv_home_libraries"))]
        pub libraries: Option<Vec<TvLibrary>>,
    }

    /// # Home Server Check-In
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct DataTvCheckIn {
        /// Version of the desired state the server has applied; 0 = none yet
        ///
        /// The upper limit is 2^53 - 1000, so that the versions after it are
        /// still exact in JavaScript.
        #[cfg_attr(
            feature = "validator",
            validate(range(min = 0, max = 9007199254739992.0))
        )]
        pub applied_version: i64,
        /// Version of the software on the server
        #[cfg_attr(
            feature = "validator",
            validate(length(min = 1, max = 32), regex = "RE_TV_TEXT")
        )]
        pub helper_version: String,
        /// Port the server opened, if any
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        #[cfg_attr(feature = "validator", validate(range(min = 1, max = 65535)))]
        pub port: Option<i32>,
        /// Ids of the devices the server holds sign-ins for
        #[cfg_attr(feature = "validator", validate(custom = "validate_tv_devices"))]
        pub devices: Vec<String>,
        /// Answers to requests from earlier check-ins
        #[cfg_attr(feature = "validator", validate(custom = "validate_tv_results"))]
        pub results: Vec<TvRequestResult>,
        /// Sign-ins the server is waiting to have approved
        #[cfg_attr(feature = "validator", validate(range(min = 0)))]
        pub waiting: i64,
        /// Serial number of the certificate the server uses now
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        #[cfg_attr(feature = "validator", validate(length(min = 1, max = 64)))]
        pub certificate_serial: Option<String>,
        /// Whether to check the address from outside again soon
        #[cfg_attr(feature = "serde", serde(default))]
        pub check_now: bool,
        /// Whether something else on the computer uses the last of the ports
        /// the server may use
        #[cfg_attr(feature = "serde", serde(default))]
        pub high_port_busy: bool,
        /// What is wrong with the server, if anything
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub problem: Option<TvHomeProblem>,
    }

    /// What a home server should do
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum TvHomeState {
        Active,
        /// Serve nobody outside the home until told otherwise. The owner can
        /// still watch at home, nobody else can
        Paused,
        /// Unlinked: sign everyone out and forget them
        Deleting,
    }

    /// Role of a viewer on a home server
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum TvViewerRole {
        Owner,
        Viewer,
    }

    /// Someone who may watch on a home server
    pub struct TvHomeViewer {
        pub grant_id: String,
        pub user_id: String,
        pub name: String,
        pub role: TvViewerRole,
        /// Whether to keep the account but refuse to serve it
        ///
        /// With the role `owner` this means only from outside: the owner can
        /// still watch at home. With any other role it means everywhere.
        pub paused: bool,
        /// Whether the viewer sees every library, whatever `libraries` says
        pub all_libraries: bool,
        pub libraries: Vec<String>,
    }

    /// Kind of a request to a home server
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum TvRequestKind {
        ApproveCode,
        ListSessions,
        ListLibraries,
    }

    /// State of a home server's address
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum TvAddressState {
        /// No address is published
        None,
        /// The address is being checked from outside
        Checking,
        Published,
        /// The outside check did not reach the server
        Unreachable,
        /// The server has no public IPv4 address
        NeedsIpv4,
    }

    /// State of a certificate
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum TvCertificateState {
        /// The owner has to accept the server's new key first
        WaitingOwner,
        Queued,
        Issued,
        Failed,
    }

    /// Certificate of a home server
    pub struct TvHomeCertificate {
        pub state: TvCertificateState,
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub serial: Option<String>,
        /// Unix time in milliseconds
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub not_after: Option<i64>,
        /// Certificate chain (PEM); only sent when the server reported another
        /// serial number
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub chain: Option<String>,
    }

    /// # Home Server Desired State
    pub struct TvCheckInResponse {
        pub server_id: String,
        pub name: String,
        pub state: TvHomeState,
        /// Whether the server may serve anyone outside the home
        pub serve: bool,
        /// Version of this state, reported back once applied
        pub version: i64,
        /// SHA-256 of the public key Sloga checks this server with, hex. The
        /// server signs the outside check with that key.
        pub key_fingerprint: String,
        /// Everyone who may watch; anyone not listed is to be signed out
        pub viewers: Vec<TvHomeViewer>,
        /// Reported devices whose sign-in is no longer valid
        pub signed_out_devices: Vec<String>,
        pub requests: Vec<TvHomeRequest>,
        pub address: TvHomeAddress,
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub certificate: Option<TvHomeCertificate>,
        pub limits: TvLimits,
        /// Oldest software version accepted, if there is one
        #[cfg_attr(
            feature = "serde",
            serde(skip_serializing_if = "Option::is_none", default)
        )]
        pub min_version: Option<String>,
        pub update_required: bool,
        /// How long to wait before the next check-in
        pub next_check_in_ms: i64,
    }

    /// # Request Certificate
    #[cfg_attr(feature = "validator", derive(Validate))]
    pub struct DataTvCertificate {
        /// Certificate signing request (DER, base64)
        #[cfg_attr(
            feature = "validator",
            validate(length(min = 1, max = 6000), regex = "RE_TV_BASE64")
        )]
        pub csr: String,
    }

    /// # Home Server Linked
    pub struct TvHomeLinked {
        pub server_id: String,
    }

    /// What changed, so that a client knows what to fetch again
    #[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
    pub enum TvUpdateKind {
        Servers,
        Shares,
        Devices,
        Requests,
    }
);

// The types below carry codes, secrets, credentials, signatures, library
// names or addresses. They derive everything `auto_derived!` does except
// `Debug`, which is written by hand and keeps those values out.

const REDACTED: &str = "<redacted>";

/// A library on a home server
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "schemas", derive(JsonSchema))]
#[cfg_attr(feature = "utoipa", derive(ToSchema))]
#[cfg_attr(feature = "validator", derive(Validate))]
#[derive(Clone, Eq, PartialEq)]
pub struct TvLibrary {
    /// Id the home server gave the library; stays when it is renamed
    #[cfg_attr(feature = "validator", validate(regex = "RE_TV_ID"))]
    pub id: String,

    #[cfg_attr(
        feature = "validator",
        validate(length(min = 1, max = 64), regex = "RE_TV_NAME")
    )]
    pub name: String,

    pub kind: TvLibraryKind,
}

impl std::fmt::Debug for TvLibrary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field has to be dealt with here
        let TvLibrary { id, name: _, kind } = self;
        f.debug_struct("TvLibrary")
            .field("id", id)
            .field("name", &REDACTED)
            .field("kind", kind)
            .finish()
    }
}

/// Address of a home server
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "schemas", derive(JsonSchema))]
#[cfg_attr(feature = "utoipa", derive(ToSchema))]
#[derive(Clone, Eq, PartialEq)]
pub struct TvHomeAddress {
    /// Host name of the server
    pub host: String,

    pub state: TvAddressState,

    /// Public IPv4 address this check-in came from, if it came from one. The
    /// server answers the outside check only for this address
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    pub observed_ip: Option<String>,

    /// Ports the server may use, best first
    pub ports: [i32; 3],
}

impl std::fmt::Debug for TvHomeAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field has to be dealt with here
        let TvHomeAddress {
            host,
            state,
            observed_ip,
            ports,
        } = self;
        f.debug_struct("TvHomeAddress")
            .field("host", host)
            .field("state", state)
            .field("observed_ip", &observed_ip.as_ref().map(|_| REDACTED))
            .field("ports", ports)
            .finish()
    }
}

/// # Pairing Code
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "schemas", derive(JsonSchema))]
#[cfg_attr(feature = "utoipa", derive(ToSchema))]
#[cfg_attr(feature = "validator", derive(Validate))]
#[derive(Clone, Eq, PartialEq)]
pub struct DataTvPairingCode {
    /// Code shown on the TV or the home server
    #[cfg_attr(feature = "validator", validate(regex = "RE_TV_PAIRING_CODE"))]
    pub code: String,
}

impl std::fmt::Debug for DataTvPairingCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field has to be dealt with here
        let DataTvPairingCode { code: _ } = self;
        f.debug_struct("DataTvPairingCode")
            .field("code", &REDACTED)
            .finish()
    }
}

/// # Approve Pairing
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "schemas", derive(JsonSchema))]
#[cfg_attr(feature = "utoipa", derive(ToSchema))]
#[cfg_attr(feature = "validator", derive(Validate))]
#[derive(Clone, Eq, PartialEq)]
pub struct DataTvPairingApprove {
    /// Code shown on the TV or the home server
    #[cfg_attr(feature = "validator", validate(regex = "RE_TV_PAIRING_CODE"))]
    pub code: String,

    /// Name to give the TV or server instead of the one it gave itself
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    #[cfg_attr(
        feature = "validator",
        validate(length(min = 1, max = 32), regex = "RE_TV_NAME")
    )]
    pub name: Option<String>,

    /// The caller's own home server that this computer is to take over. It
    /// keeps its name, its address and its invites.
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    #[cfg_attr(feature = "validator", validate(regex = "RE_TV_ID"))]
    pub replace_server_id: Option<String>,
}

impl std::fmt::Debug for DataTvPairingApprove {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field has to be dealt with here
        let DataTvPairingApprove {
            code: _,
            name,
            replace_server_id,
        } = self;
        f.debug_struct("DataTvPairingApprove")
            .field("code", &REDACTED)
            .field("name", name)
            .field("replace_server_id", replace_server_id)
            .finish()
    }
}

/// # Sign In on a Home Server
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "schemas", derive(JsonSchema))]
#[cfg_attr(feature = "utoipa", derive(ToSchema))]
#[cfg_attr(feature = "validator", derive(Validate))]
#[derive(Clone, Eq, PartialEq)]
pub struct DataTvSignIn {
    /// Code the home server gave this device
    #[cfg_attr(feature = "validator", validate(regex = "RE_TV_SIGN_IN_CODE"))]
    pub code: String,

    /// SHA-256 (lowercase hex) of the secret that came with the code
    #[cfg_attr(feature = "validator", validate(regex = "RE_TV_HASH"))]
    pub secret_hash: String,
}

impl std::fmt::Debug for DataTvSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field has to be dealt with here
        let DataTvSignIn {
            code: _,
            secret_hash: _,
        } = self;
        f.debug_struct("DataTvSignIn")
            .field("code", &REDACTED)
            .field("secret_hash", &REDACTED)
            .finish()
    }
}

/// # Pairing Started
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "schemas", derive(JsonSchema))]
#[cfg_attr(feature = "utoipa", derive(ToSchema))]
#[derive(Clone, Eq, PartialEq)]
pub struct TvPairingCreated {
    pub id: String,

    /// Code to show, as people should read it
    pub code: String,

    /// Secret for polling; never shown
    pub secret: String,

    /// Seconds until the code expires
    pub expires_in: i64,
}

impl std::fmt::Debug for TvPairingCreated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field has to be dealt with here
        let TvPairingCreated {
            id,
            code: _,
            secret: _,
            expires_in,
        } = self;
        f.debug_struct("TvPairingCreated")
            .field("id", id)
            .field("code", &REDACTED)
            .field("secret", &REDACTED)
            .field("expires_in", expires_in)
            .finish()
    }
}

/// # Poll Pairing
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "schemas", derive(JsonSchema))]
#[cfg_attr(feature = "utoipa", derive(ToSchema))]
#[cfg_attr(feature = "validator", derive(Validate))]
#[derive(Clone, Eq, PartialEq)]
pub struct DataTvPairingPoll {
    /// Secret the pairing was created with
    #[cfg_attr(feature = "validator", validate(length(min = 1, max = 128)))]
    pub secret: String,
}

impl std::fmt::Debug for DataTvPairingPoll {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field has to be dealt with here
        let DataTvPairingPoll { secret: _ } = self;
        f.debug_struct("DataTvPairingPoll")
            .field("secret", &REDACTED)
            .finish()
    }
}

/// # Pairing Status
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "schemas", derive(JsonSchema))]
#[cfg_attr(feature = "utoipa", derive(ToSchema))]
#[derive(Clone, Eq, PartialEq)]
pub struct TvPairingStatus {
    pub state: TvPairingState,

    /// Name of the account that approved the pairing, once approved
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    pub username: Option<String>,

    /// TVs only: id of the new device, once approved
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    pub device_id: Option<String>,

    /// TVs only: the device credential, handed out a single time
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    pub credential: Option<String>,
}

impl std::fmt::Debug for TvPairingStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field has to be dealt with here
        let TvPairingStatus {
            state,
            username,
            device_id,
            credential,
        } = self;
        f.debug_struct("TvPairingStatus")
            .field("state", state)
            .field("username", username)
            .field("device_id", device_id)
            .field("credential", &credential.as_ref().map(|_| REDACTED))
            .finish()
    }
}

/// # Confirm Pairing
///
/// Sent by a home server when the person at the computer confirms the link
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "schemas", derive(JsonSchema))]
#[cfg_attr(feature = "utoipa", derive(ToSchema))]
#[cfg_attr(feature = "validator", derive(Validate))]
#[derive(Clone, Eq, PartialEq)]
pub struct DataTvPairingConfirm {
    /// Secret the pairing was created with
    #[cfg_attr(feature = "validator", validate(length(min = 1, max = 128)))]
    pub secret: String,

    /// Signature by the server's key (ECDSA, DER, base64)
    #[cfg_attr(
        feature = "validator",
        validate(length(min = 1, max = 256), regex = "RE_TV_BASE64")
    )]
    pub signature: String,

    /// SHA-256 (lowercase hex) of the credential the server made for itself.
    /// The signature covers it.
    #[cfg_attr(feature = "validator", validate(regex = "RE_TV_HASH"))]
    pub credential_hash: String,
}

impl std::fmt::Debug for DataTvPairingConfirm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field has to be dealt with here
        let DataTvPairingConfirm {
            secret: _,
            signature: _,
            credential_hash: _,
        } = self;
        f.debug_struct("DataTvPairingConfirm")
            .field("secret", &REDACTED)
            .field("signature", &REDACTED)
            .field("credential_hash", &REDACTED)
            .finish()
    }
}

/// Something a home server is asked to do
///
/// Every field after `grant_id` is an empty string for `list_sessions` and
/// `list_libraries`
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "schemas", derive(JsonSchema))]
#[cfg_attr(feature = "utoipa", derive(ToSchema))]
#[derive(Clone, Eq, PartialEq)]
pub struct TvHomeRequest {
    pub id: String,
    pub kind: TvRequestKind,

    /// Grant of the viewer who is asking
    pub grant_id: String,

    /// Device to sign in
    pub device_id: String,
    pub device_name: String,

    /// Code of the sign-in to approve
    pub code: String,

    /// SHA-256 (lowercase hex) of that sign-in's secret; both have to match
    pub secret_hash: String,
}

impl std::fmt::Debug for TvHomeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured, so a new field has to be dealt with here
        let TvHomeRequest {
            id,
            kind,
            grant_id,
            device_id,
            device_name,
            code: _,
            secret_hash: _,
        } = self;
        f.debug_struct("TvHomeRequest")
            .field("id", id)
            .field("kind", kind)
            .field("grant_id", grant_id)
            .field("device_id", device_id)
            .field("device_name", device_name)
            .field("code", &REDACTED)
            .field("secret_hash", &REDACTED)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const MARKER: &str = "SECRET-MARKER";

    fn marker() -> String {
        MARKER.to_string()
    }

    /// Fails if: one of these types prints a code, secret, credential,
    /// signature, library name or address through `Debug`
    #[test]
    fn debug_keeps_codes_and_secrets_out() {
        let printed = [
            format!("{:?}", DataTvPairingCode { code: marker() }),
            format!(
                "{:?}",
                DataTvPairingApprove {
                    code: marker(),
                    name: Some("Den".to_string()),
                    replace_server_id: Some("01G".to_string()),
                }
            ),
            format!(
                "{:?}",
                DataTvSignIn {
                    code: marker(),
                    secret_hash: marker(),
                }
            ),
            format!(
                "{:?}",
                TvPairingCreated {
                    id: "01A".to_string(),
                    code: marker(),
                    secret: marker(),
                    expires_in: 600,
                }
            ),
            format!("{:?}", DataTvPairingPoll { secret: marker() }),
            format!(
                "{:?}",
                TvPairingStatus {
                    state: TvPairingState::Approved,
                    username: Some("sam".to_string()),
                    device_id: Some("01B".to_string()),
                    credential: Some(marker()),
                }
            ),
            format!(
                "{:?}",
                DataTvPairingConfirm {
                    secret: marker(),
                    signature: marker(),
                    credential_hash: marker(),
                }
            ),
            format!(
                "{:?}",
                TvLibrary {
                    id: "01C".to_string(),
                    name: marker(),
                    kind: TvLibraryKind::Films,
                }
            ),
            format!(
                "{:?}",
                TvHomeAddress {
                    host: "abc.sloga.tv".to_string(),
                    state: TvAddressState::Published,
                    observed_ip: Some(marker()),
                    ports: [443, 8443, 23456],
                }
            ),
            format!(
                "{:?}",
                TvHomeRequest {
                    id: "01D".to_string(),
                    kind: TvRequestKind::ApproveCode,
                    grant_id: "01E".to_string(),
                    device_id: "01F".to_string(),
                    device_name: "Den".to_string(),
                    code: marker(),
                    secret_hash: marker(),
                }
            ),
        ];

        for text in printed {
            assert!(!text.contains(MARKER), "{text}");
            assert!(text.contains("<redacted>"), "{text}");
        }

        // An absent credential prints as absent, not as redacted
        let waiting = TvPairingStatus {
            state: TvPairingState::Waiting,
            username: None,
            device_id: None,
            credential: None,
        };
        assert!(format!("{waiting:?}").contains("credential: None"));
    }

    /// Fails if: a wire name of an enum changes
    #[test]
    fn enums_are_snake_case_on_the_wire() {
        assert_eq!(
            json!([
                TvServerViewState::Active,
                TvServerViewState::Pending,
                TvServerViewState::Suspended,
                TvServerViewState::Paused,
            ]),
            json!(["active", "pending", "suspended", "paused"])
        );
        assert_eq!(
            json!([
                TvNoticeKind::SignedOutEverywhere,
                TvNoticeKind::PasswordChanged,
                TvNoticeKind::NewKeyWaiting,
                TvNoticeKind::NetworkChanged,
                TvNoticeKind::ComputerReplaced,
            ]),
            json!([
                "signed_out_everywhere",
                "password_changed",
                "new_key_waiting",
                "network_changed",
                "computer_replaced"
            ])
        );
        assert_eq!(
            json!([
                TvShareState::Pending,
                TvShareState::Accepted,
                TvShareState::Removed
            ]),
            json!(["pending", "accepted", "removed"])
        );
        assert_eq!(
            json!([TvDeviceKind::Tv, TvDeviceKind::App]),
            json!(["tv", "app"])
        );
        assert_eq!(
            json!([TvPairingKind::Server, TvPairingKind::Tv]),
            json!(["server", "tv"])
        );
        assert_eq!(
            json!([
                TvPairingState::Waiting,
                TvPairingState::Denied,
                TvPairingState::Approved
            ]),
            json!(["waiting", "denied", "approved"])
        );
        assert_eq!(
            json!([
                TvRequestState::Waiting,
                TvRequestState::Offline,
                TvRequestState::Failed,
                TvRequestState::Ready,
            ]),
            json!(["waiting", "offline", "failed", "ready"])
        );
        assert_eq!(
            json!([
                TvRequestOutcome::Approved,
                TvRequestOutcome::Mismatch,
                TvRequestOutcome::Expired,
                TvRequestOutcome::Failed,
            ]),
            json!(["approved", "mismatch", "expired", "failed"])
        );
        assert_eq!(
            json!([
                TvRequestKind::ApproveCode,
                TvRequestKind::ListSessions,
                TvRequestKind::ListLibraries,
            ]),
            json!(["approve_code", "list_sessions", "list_libraries"])
        );
        assert_eq!(
            json!([
                TvLibraryKind::Films,
                TvLibraryKind::Shows,
                TvLibraryKind::Music,
                TvLibraryKind::Other,
            ]),
            json!(["films", "shows", "music", "other"])
        );
        assert_eq!(
            json!([TvHomeProblem::MediaServerDown, TvHomeProblem::ApplyFailed]),
            json!(["media_server_down", "apply_failed"])
        );
        assert_eq!(
            json!([
                TvHomeState::Active,
                TvHomeState::Paused,
                TvHomeState::Deleting
            ]),
            json!(["active", "paused", "deleting"])
        );
        assert_eq!(
            json!([TvViewerRole::Owner, TvViewerRole::Viewer]),
            json!(["owner", "viewer"])
        );
        assert_eq!(
            json!([
                TvAddressState::None,
                TvAddressState::Checking,
                TvAddressState::Published,
                TvAddressState::Unreachable,
                TvAddressState::NeedsIpv4,
            ]),
            json!(["none", "checking", "published", "unreachable", "needs_ipv4"])
        );
        assert_eq!(
            json!([
                TvCertificateState::WaitingOwner,
                TvCertificateState::Queued,
                TvCertificateState::Issued,
                TvCertificateState::Failed,
            ]),
            json!(["waiting_owner", "queued", "issued", "failed"])
        );
        assert_eq!(
            json!([
                TvUpdateKind::Servers,
                TvUpdateKind::Shares,
                TvUpdateKind::Devices,
                TvUpdateKind::Requests,
            ]),
            json!(["servers", "shares", "devices", "requests"])
        );
    }

    /// Fails if: an invite says more than which server and whose it is
    #[test]
    fn an_invite_names_only_the_server_and_its_owner() {
        let invite = TvInviteView {
            id: "01A".to_string(),
            name: "Den".to_string(),
            owner: TvOwner {
                id: "01B".to_string(),
                username: "sam".to_string(),
            },
        };
        assert_eq!(
            json!(invite),
            json!({ "id": "01A", "name": "Den", "owner": { "id": "01B", "username": "sam" } })
        );
    }

    /// Fails if: an owner-only field is sent, even as null, when it is unset
    #[test]
    fn a_viewer_is_not_sent_the_owner_fields() {
        let view = TvServerView {
            id: "01A".to_string(),
            name: "Den".to_string(),
            owner: TvOwner {
                id: "01B".to_string(),
                username: "sam".to_string(),
            },
            mine: false,
            state: TvServerViewState::Active,
            online: true,
            last_seen: None,
            host: None,
            url: None,
            version: None,
            update_required: false,
            problem: None,
            removals_waiting: None,
            notices: None,
            key_waiting_fingerprint: None,
            libraries: Some(vec!["lib1".to_string()]),
        };
        assert_eq!(
            json!(view),
            json!({
                "id": "01A",
                "name": "Den",
                "owner": { "id": "01B", "username": "sam" },
                "mine": false,
                "state": "active",
                "online": true,
                "update_required": false,
                "libraries": ["lib1"],
            })
        );
    }

    /// Fails if: the default limits are anything but unlimited, or a limit
    /// that is not there stops being sent as null
    #[test]
    fn default_limits_are_unlimited() {
        assert_eq!(
            json!(TvLimits::default()),
            json!({ "servers": null, "people": null, "streams": null })
        );
    }

    /// Fails if: a check-in without the optional fields is refused, or one
    /// of them is not absent then
    #[test]
    fn a_minimal_check_in_reads() {
        let data: DataTvCheckIn = serde_json::from_value(json!({
            "applied_version": 0,
            "helper_version": "1.0.0",
            "devices": [],
            "results": [{ "id": "01A", "outcome": "approved" }],
            "waiting": 0,
        }))
        .unwrap();
        assert_eq!(data.port, None);
        assert_eq!(data.certificate_serial, None);
        assert!(!data.check_now);
        assert!(!data.high_port_busy);
        assert_eq!(data.problem, None);
        assert_eq!(data.results[0].sessions, None);
        assert_eq!(data.results[0].libraries, None);
    }

    /// Fails if: a check-in from a newer home server is refused because of a
    /// field this version does not know, wherever in it that field is
    #[test]
    fn unknown_fields_in_a_check_in_are_ignored() {
        let data: DataTvCheckIn = serde_json::from_value(json!({
            "applied_version": 3,
            "helper_version": "9.0.0",
            "devices": [],
            "results": [{
                "id": "01A",
                "outcome": "approved",
                "added_later": 1,
                "sessions": [{
                    "grant_id": "01B",
                    "device_name": "Den",
                    "last_seen": 1,
                    "added_later": [],
                }],
                "libraries": [{
                    "id": "lib1",
                    "name": "Films",
                    "kind": "films",
                    "added_later": null,
                }],
            }],
            "waiting": 0,
            "check_now": true,
            "high_port_busy": true,
            "problem": "apply_failed",
            "added_later": { "a": true },
        }))
        .unwrap();
        assert_eq!(data.applied_version, 3);
        assert!(data.check_now && data.high_port_busy);
        assert_eq!(data.problem, Some(TvHomeProblem::ApplyFailed));
        assert_eq!(data.results[0].sessions.as_ref().unwrap().len(), 1);
        assert_eq!(
            data.results[0].libraries,
            Some(vec![TvLibrary {
                id: "lib1".to_string(),
                name: "Films".to_string(),
                kind: TvLibraryKind::Films,
            }])
        );
    }

    #[cfg(feature = "validator")]
    mod limits {
        use super::*;

        fn hash() -> String {
            "0123456789abcdef".repeat(4)
        }

        fn session(device_name: &str) -> TvHomeSession {
            TvHomeSession {
                grant_id: "01A".to_string(),
                device_id: Some("01B".to_string()),
                device_name: device_name.to_string(),
                last_seen: 1,
            }
        }

        fn result(sessions: Option<Vec<TvHomeSession>>) -> TvRequestResult {
            TvRequestResult {
                id: "01C".to_string(),
                outcome: TvRequestOutcome::Approved,
                sessions,
                libraries: None,
            }
        }

        fn library(id: &str, name: &str) -> TvLibrary {
            TvLibrary {
                id: id.to_string(),
                name: name.to_string(),
                kind: TvLibraryKind::Films,
            }
        }

        fn check_in() -> DataTvCheckIn {
            DataTvCheckIn {
                applied_version: 0,
                helper_version: "1.0.0".to_string(),
                port: Some(443),
                devices: vec!["01D".to_string()],
                results: vec![result(Some(vec![session("Den")]))],
                waiting: 0,
                certificate_serial: Some("0a1b".to_string()),
                check_now: false,
                high_port_busy: false,
                problem: None,
            }
        }

        /// Fails if: server names stop being 1 to 32 characters, or may be
        /// blank or hold control characters
        #[test]
        fn server_names() {
            let ok = |name: &str| {
                let edit = DataTvEditServer {
                    name: name.to_string(),
                }
                .validate()
                .is_ok();
                let approve = DataTvPairingApprove {
                    code: "123456".to_string(),
                    name: Some(name.to_string()),
                    replace_server_id: None,
                }
                .validate()
                .is_ok();
                assert_eq!(edit, approve, "{name:?}");
                edit
            };
            assert!(ok("D"));
            assert!(ok("Sam's den 📺"));
            assert!(ok(&"é".repeat(32)));
            assert!(!ok(&"é".repeat(33)));
            for bad in ["", " ", "a\nb", "a\u{0}b", "a\u{200B}b"] {
                assert!(!ok(bad), "{bad:?}");
            }

            let unnamed = DataTvPairingApprove {
                code: "123456".to_string(),
                name: None,
                replace_server_id: None,
            };
            assert!(unnamed.validate().is_ok());
        }

        /// Fails if: the server to take over may be named by anything that
        /// is not an id, or an approval without one stops reading
        #[test]
        fn servers_to_take_over() {
            let ok = |id: &str| {
                let body = json!({ "code": "123456", "replace_server_id": id });
                let approve: DataTvPairingApprove = serde_json::from_value(body).unwrap();
                assert_eq!(approve.replace_server_id.as_deref(), Some(id));
                approve.validate().is_ok()
            };
            assert!(ok("01JFXA1B2C3D4E5F6G7H8J9K0M"));
            for bad in ["", "a b", "a/b", "$ne", "é"] {
                assert!(!ok(bad), "{bad:?}");
            }
            assert!(!ok(&"a".repeat(65)));

            let body = json!({ "code": "123456" });
            let plain: DataTvPairingApprove = serde_json::from_value(body.clone()).unwrap();
            assert_eq!(plain.replace_server_id, None);
            assert_eq!(json!(plain), body);
        }

        /// Fails if: a code is refused in a form people type, or one of the
        /// code and hash formats is loosened
        #[test]
        fn codes_and_hashes() {
            let pairing = |code: &str| {
                DataTvPairingCode {
                    code: code.to_string(),
                }
                .validate()
                .is_ok()
            };
            assert!(pairing("123456"));
            assert!(pairing("bcdfg-hjklm"));
            assert!(pairing("BCDFG HJKLM"));
            assert!(!pairing(""));
            assert!(!pairing("123_456"));
            assert!(!pairing("１２３４５６"));
            assert!(!pairing(&"1".repeat(33)));

            let sign_in = |code: &str, secret_hash: &str| {
                DataTvSignIn {
                    code: code.to_string(),
                    secret_hash: secret_hash.to_string(),
                }
                .validate()
                .is_ok()
            };
            assert!(sign_in("012345", &hash()));
            assert!(!sign_in("12345", &hash()));
            assert!(!sign_in("1234567", &hash()));
            assert!(!sign_in("12345a", &hash()));
            assert!(!sign_in("012345", &hash()[1..]));
            assert!(!sign_in("012345", &format!("{}0", hash())));
            assert!(!sign_in("012345", &hash().to_uppercase()));

            let key = |fingerprint: String| {
                DataTvDecideKey {
                    fingerprint,
                    approve: true,
                }
                .validate()
                .is_ok()
            };
            assert!(key(hash()));
            assert!(!key(String::new()));
            assert!(!key("g".repeat(64)));
        }

        /// Fails if: the number of libraries or the form of their ids stops
        /// being checked
        #[test]
        fn libraries() {
            let ok = |libraries: Vec<String>| DataTvShare { libraries }.validate().is_ok();
            assert!(ok(vec!["a".repeat(64)]));
            assert!(ok(vec!["f137a2dd-21bbc1b99aa5c0f6bf02a805".to_string()]));
            assert!(ok(vec!["a".to_string(); 100]));
            assert!(!ok(vec!["a".to_string(); 101]));
            assert!(!ok(vec![]));
            assert!(!ok(vec!["a".repeat(65)]));
            for bad in ["", "a b", "a/b", "a_b", "é"] {
                assert!(!ok(vec!["a".to_string(), bad.to_string()]), "{bad:?}");
            }
        }

        /// Fails if: the pairing and certificate requests lose a limit
        #[test]
        fn pairing_and_certificate() {
            let create = |device_name: &str, public_key: Option<String>| {
                DataTvCreatePairing {
                    kind: TvPairingKind::Server,
                    device_name: device_name.to_string(),
                    public_key,
                }
                .validate()
                .is_ok()
            };
            assert!(create(&"d".repeat(64), None));
            assert!(create("Den", Some("MFkw+/8=".to_string())));
            assert!(!create("", None));
            assert!(!create("a\u{7}b", None));
            assert!(!create(&"d".repeat(65), None));
            assert!(!create("Den", Some(String::new())));
            assert!(!create("Den", Some("not base64".to_string())));
            assert!(!create("Den", Some("A".repeat(257))));

            let poll = |length: usize| {
                DataTvPairingPoll {
                    secret: "s".repeat(length),
                }
                .validate()
                .is_ok()
            };
            assert!(poll(50));
            assert!(!poll(0));
            assert!(!poll(129));

            let confirm = |secret: usize, signature: &str| {
                DataTvPairingConfirm {
                    secret: "s".repeat(secret),
                    signature: signature.to_string(),
                    credential_hash: hash(),
                }
                .validate()
                .is_ok()
            };
            let confirm_hash = |credential_hash: String| {
                DataTvPairingConfirm {
                    secret: "s".to_string(),
                    signature: "MEUC".to_string(),
                    credential_hash,
                }
                .validate()
                .is_ok()
            };
            assert!(confirm_hash(hash()));
            assert!(!confirm_hash(String::new()));
            assert!(!confirm_hash(hash()[1..].to_string()));
            assert!(!confirm_hash(hash().to_uppercase()));

            assert!(confirm(50, "MEUC"));
            assert!(!confirm(0, "MEUC"));
            assert!(!confirm(129, "MEUC"));
            assert!(!confirm(50, ""));
            assert!(!confirm(50, "ME-_"));
            assert!(!confirm(50, &"A".repeat(257)));

            let csr = |csr: String| DataTvCertificate { csr }.validate().is_ok();
            assert!(csr("A".repeat(6000)));
            assert!(!csr("A".repeat(6001)));
            assert!(!csr(String::new()));
            assert!(!csr("-----BEGIN".to_string()));
        }

        /// Fails if: one of the check-in limits is loosened
        #[test]
        fn check_in_limits() {
            fn ok(change: impl FnOnce(&mut DataTvCheckIn)) -> bool {
                let mut data = check_in();
                change(&mut data);
                data.validate().is_ok()
            }
            assert!(ok(|_| ()));
            assert!(ok(|d| d.port = None));
            assert!(ok(|d| d.port = Some(65535)));
            assert!(!ok(|d| d.port = Some(0)));
            assert!(!ok(|d| d.port = Some(65536)));
            assert!(!ok(|d| d.applied_version = -1));
            assert!(ok(|d| d.applied_version = (1 << 53) - 1000));
            assert!(!ok(|d| d.applied_version = (1 << 53) - 999));
            assert!(!ok(|d| d.applied_version = i64::MAX));
            assert!(!ok(|d| d.waiting = -1));
            assert!(ok(|d| d.helper_version = "v".repeat(32)));
            assert!(!ok(|d| d.helper_version = "v".repeat(33)));
            assert!(!ok(|d| d.helper_version = String::new()));
            assert!(!ok(|d| d.helper_version = "1.0\n2".to_string()));
            assert!(ok(|d| d.certificate_serial = Some("0".repeat(64))));
            assert!(!ok(|d| d.certificate_serial = Some("0".repeat(65))));

            assert!(ok(|d| d.devices = vec!["01D".to_string(); 1000]));
            assert!(!ok(|d| d.devices = vec!["01D".to_string(); 1001]));
            assert!(!ok(|d| d.devices = vec!["a b".to_string()]));

            assert!(ok(|d| d.results = vec![result(None); 50]));
            assert!(!ok(|d| d.results = vec![result(None); 51]));
            assert!(ok(
                |d| d.results = vec![result(Some(vec![session("D"); 200]))]
            ));
            assert!(!ok(
                |d| d.results = vec![result(Some(vec![session("D"); 201]))]
            ));
        }

        /// Fails if: a bad entry inside the results is not noticed, or an
        /// over-long list with a bad entry in it panics
        #[test]
        fn bad_results_are_refused() {
            fn refused(results: Vec<TvRequestResult>) -> bool {
                let mut data = check_in();
                data.results = results;
                data.validate().is_err()
            }
            let long_name = result(Some(vec![session(&"d".repeat(65))]));
            assert!(refused(vec![long_name.clone()]));
            assert!(refused(vec![result(None), long_name.clone()]));
            assert!(refused(vec![long_name; 51]));

            assert!(!refused(vec![result(Some(vec![session("Sam's TV 📺")]))]));
            for name in ["a\nb", "a\n", "\u{1b}[2J", "a\u{85}b"] {
                assert!(refused(vec![result(Some(vec![session(name)]))]), "{name:?}");
            }

            let mut bad_id = result(None);
            bad_id.id = "a b".to_string();
            assert!(refused(vec![bad_id]));

            let mut bad_grant = session("Den");
            bad_grant.grant_id = String::new();
            assert!(refused(vec![result(Some(vec![bad_grant]))]));

            let mut bad_device = session("Den");
            bad_device.device_id = Some("a/b".to_string());
            assert!(refused(vec![result(Some(vec![bad_device]))]));

            for (last_seen, bad) in [
                (0, false),
                (1 << 53, false),
                (-1, true),
                ((1 << 53) + 2, true),
                (i64::MIN, true),
                (i64::MAX, true),
            ] {
                let mut seen = session("Den");
                seen.last_seen = last_seen;
                assert_eq!(refused(vec![result(Some(vec![seen]))]), bad, "{last_seen}");
            }
        }

        /// Fails if: the number of libraries a server names, their ids or
        /// their names stop being checked
        #[test]
        fn reported_libraries() {
            let ok = |libraries: Vec<TvLibrary>| {
                let mut data = check_in();
                data.results[0].libraries = Some(libraries);
                data.validate().is_ok()
            };
            assert!(ok(vec![]));
            assert!(ok(vec![library("lib-1", "Kids' films"); 100]));
            assert!(!ok(vec![library("lib-1", "Films"); 101]));
            assert!(ok(vec![library("a", &"é".repeat(64))]));
            for (id, name) in [
                ("a", String::new()),
                ("a", " ".to_string()),
                ("a", "a\nb".to_string()),
                ("a", "é".repeat(65)),
                ("", "Films".to_string()),
                ("a_b", "Films".to_string()),
            ] {
                let libraries = vec![library("b", "Shows"), library(id, &name)];
                assert!(!ok(libraries), "{id:?} {name:?}");
            }
        }
    }
}
