//! A home server for tests
//!
//! Follows the rules of the real one and knows Sloga only through the wire
//! types: it builds a check-in, applies the answer, and lets TVs sign in and
//! watch. A test carries the messages between the two.
//!
//! Compiled only with the feature `simulator`.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{Ipv4Addr, SocketAddrV4},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use p256::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    pkcs8::{EncodePrivateKey, EncodePublicKey},
};
use rand::rngs::OsRng;
use rcgen::{CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256};
use revolt_models::v0::{
    DataTvCertificate, DataTvCheckIn, DataTvCreatePairing, DataTvPairingConfirm, TvCheckInResponse,
    TvHomeLinked, TvHomeProblem, TvHomeRequest, TvHomeSession, TvHomeState, TvHomeViewer,
    TvLibrary, TvPairingKind, TvRequestKind, TvRequestOutcome, TvRequestResult, TvViewerRole,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_rustls::{
    rustls::{
        crypto::ring,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
        ServerConfig,
    },
    TlsAcceptor,
};

use x509_parser::pem::Pem;

use crate::{address::new_high_port, codes, keys};

/// How long a sign-in code lives
const CODE_LIFE_MS: i64 = 10 * 60 * 1000;
/// Path of the outside check
const CHECK_PATH: &str = "/.well-known/sloga-tv/check";
/// Longest request head the check listener reads
const MAX_HEAD: usize = 8 * 1024;

/// The link to one Sloga account
#[derive(Clone)]
struct Link {
    server_id: String,
    credential: String,
}

/// A sign-in to this server
struct Token {
    grant_id: String,
    device_id: String,
    device_name: String,
    last_seen: i64,
}

/// A sign-in code someone is waiting on
struct QuickConnect {
    secret: String,
    device_name: String,
    started_at: i64,
    /// Grant and device it was approved for
    approved: Option<(String, String)>,
}

/// A home server
///
/// It starts switched on and not linked. Everything except the sign-in codes
/// survives being switched off.
pub struct SimHome {
    key: SigningKey,
    /// The key before [`Self::new_key`]
    previous_key: Option<SigningKey>,
    /// The credential it links with next, made by itself
    credential: String,
    link: Option<Link>,
    /// Another computer has taken its place at Sloga
    replaced: bool,
    online: bool,
    /// Whether an answer was applied since it was last switched on
    synced: bool,
    applied_version: i64,
    serve: bool,
    state: TvHomeState,
    host: Option<String>,
    /// Address the last applied answer named
    observed_ip: Option<Ipv4Addr>,
    /// Key the last applied answer named
    key_fingerprint: Option<String>,
    ports: Vec<i32>,
    /// By grant id
    viewers: BTreeMap<String, TvHomeViewer>,
    /// By token
    tokens: HashMap<String, Token>,
    /// By code
    codes: HashMap<String, QuickConnect>,
    /// Answers not delivered yet
    results: Vec<TvRequestResult>,
    /// Every answer given, by request id, so a repeated request gets the same
    answered: HashMap<String, TvRequestResult>,
    certificate: Option<(String, String)>,
    /// Version it reports
    pub helper_version: String,
    /// Ports something else on the computer uses already
    pub busy_ports: Vec<i32>,
    /// The router opens none of the ports
    pub router_refused: bool,
    /// What it answers when asked for its libraries
    pub libraries: Vec<TvLibrary>,
    /// What it says is wrong with it
    pub problem: Option<TvHomeProblem>,
    /// Ask for an outside check until an answer arrives
    pub check_now: bool,
}

impl Default for SimHome {
    fn default() -> Self {
        Self::new()
    }
}

impl SimHome {
    pub fn new() -> Self {
        Self {
            key: SigningKey::random(&mut OsRng),
            previous_key: None,
            credential: codes::new_secret(codes::HOME_SECRET_PREFIX),
            link: None,
            replaced: false,
            online: true,
            synced: false,
            applied_version: 0,
            serve: false,
            state: TvHomeState::Paused,
            host: None,
            observed_ip: None,
            key_fingerprint: None,
            ports: vec![],
            viewers: BTreeMap::new(),
            tokens: HashMap::new(),
            codes: HashMap::new(),
            results: vec![],
            answered: HashMap::new(),
            certificate: None,
            helper_version: "1.0.0".to_string(),
            busy_ports: vec![],
            router_refused: false,
            libraries: vec![],
            problem: None,
            check_now: false,
        }
    }

    // --- Key and linking ---

    /// Public key as it is sent to Sloga
    pub fn public_key(&self) -> String {
        public_key(&self.key)
    }

    /// Fingerprint of the key
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.key)
    }

    /// Replace the key, as after a new installation on the same computer. The
    /// one before it still signs the outside check if Sloga names it.
    pub fn new_key(&mut self) {
        let new = SigningKey::random(&mut OsRng);
        self.previous_key = Some(std::mem::replace(&mut self.key, new));
        self.certificate = None;
    }

    /// Body that starts linking this server, with a new credential
    pub fn pairing(&mut self, device_name: &str) -> DataTvCreatePairing {
        self.credential = codes::new_secret(codes::HOME_SECRET_PREFIX);
        DataTvCreatePairing {
            kind: TvPairingKind::Server,
            device_name: device_name.to_string(),
            public_key: Some(self.public_key()),
        }
    }

    /// Body that finishes linking: the click at the computer. Asked again it
    /// means the same, so it can be sent until an answer arrives.
    pub fn confirm(&self, pairing_id: &str, secret: &str) -> DataTvPairingConfirm {
        let credential_hash = codes::secret_hash(&self.credential);
        let message = keys::link_message(pairing_id, &self.fingerprint(), &credential_hash);
        DataTvPairingConfirm {
            secret: secret.to_string(),
            signature: sign(&self.key, &message),
            credential_hash,
        }
    }

    /// Take over the link Sloga answered with
    ///
    /// Everything of an earlier link goes first: viewers, sign-ins, settings.
    /// The server's id is the pairing's, or that of the server taken over.
    pub fn link(&mut self, linked: &TvHomeLinked) {
        self.uninstall();
        self.link = Some(Link {
            server_id: linked.server_id.clone(),
            credential: self.credential.clone(),
        });
    }

    /// Give up the link, and with it every viewer, sign-in and setting
    pub fn uninstall(&mut self) {
        self.link = None;
        self.replaced = false;
        self.synced = false;
        self.applied_version = 0;
        self.serve = false;
        self.state = TvHomeState::Paused;
        self.host = None;
        self.observed_ip = None;
        self.key_fingerprint = None;
        self.ports.clear();
        self.viewers.clear();
        self.tokens.clear();
        self.codes.clear();
        self.results.clear();
        self.answered.clear();
        self.certificate = None;
    }

    /// Id of the linked server
    pub fn server_id(&self) -> Option<&str> {
        self.link.as_ref().map(|link| link.server_id.as_str())
    }

    /// Credential for the check-in
    pub fn credential(&self) -> Option<&str> {
        self.link.as_ref().map(|link| link.credential.as_str())
    }

    // --- Power ---

    /// Switch off. Waiting sign-in codes are lost, everything else is kept.
    pub fn switch_off(&mut self) {
        self.online = false;
        self.synced = false;
        self.codes.clear();
    }

    /// Switch on. The port stays closed until a check-in was applied.
    pub fn switch_on(&mut self) {
        self.online = true;
        self.synced = false;
    }

    /// Whether anyone outside can reach the server
    pub fn port_open(&self) -> bool {
        self.port().is_some()
    }

    /// The open port: the first allowed one that is free. With a router that
    /// refuses it stays on the last one, for the owner to open by hand.
    pub fn port(&self) -> Option<i32> {
        if !(self.online && self.synced && self.serve && self.state == TvHomeState::Active) {
            return None;
        }

        let ports = match self.ports.last() {
            Some(last) if self.router_refused => std::slice::from_ref(last),
            _ => &self.ports[..],
        };
        ports
            .iter()
            .copied()
            .find(|port| !self.busy_ports.contains(port))
    }

    // --- Check-in ---

    /// The next check-in. Panics while the server is off.
    pub fn check_in(&self) -> DataTvCheckIn {
        assert!(self.online, "the home server is off");

        let now = now_ms();
        DataTvCheckIn {
            applied_version: self.applied_version,
            helper_version: self.helper_version.clone(),
            port: self.port(),
            devices: self.devices().into_iter().take(1000).collect(),
            results: self.results.iter().take(50).cloned().collect(),
            waiting: self
                .codes
                .values()
                .filter(|code| code.approved.is_none() && !code.expired(now))
                .count() as i64,
            certificate_serial: self.certificate.as_ref().map(|(serial, _)| serial.clone()),
            check_now: self.check_now,
            high_port_busy: (self.router_refused && self.port_open())
                || self
                    .ports
                    .last()
                    .is_some_and(|port| self.busy_ports.contains(port)),
            problem: self.problem.clone(),
        }
    }

    /// As [`Self::apply`], from the JSON text of the answer. Leaves out the
    /// requests of a kind this server does not know.
    pub fn apply_json(&mut self, answer: &str) -> bool {
        let mut answer: serde_json::Value = serde_json::from_str(answer).unwrap();
        if let Some(requests) = answer["requests"].as_array_mut() {
            requests.retain(|request| {
                serde_json::from_value::<TvRequestKind>(request["kind"].clone()).is_ok()
            });
        }
        self.apply(&serde_json::from_value(answer).unwrap())
    }

    /// Sloga refused the check-in with a 401, as for a server it does not know
    ///
    /// Closes the port until an answer is applied again and deletes nothing, so
    /// the owner can go on watching at home.
    pub fn unauthorized(&mut self) {
        self.synced = false;
        self.replaced = false;
    }

    /// Sloga refused the check-in with a 410 `TvReplaced`: another computer has
    /// taken the server over
    ///
    /// Nobody gets in any more, the owner at home included, also after a
    /// restart. Nothing is deleted, and it goes on checking in: Sloga's last
    /// word counts.
    pub fn replaced(&mut self) {
        self.synced = false;
        self.replaced = true;
    }

    /// Whether another computer has taken its place, as far as it knows
    pub fn is_replaced(&self) -> bool {
        self.replaced
    }

    /// Apply the answer to a check-in, `false` if it was ignored
    ///
    /// Ignored: anything while off, an answer for another server, and one
    /// older than what was applied before. Panics if the applied version comes
    /// back with other viewers or another state.
    pub fn apply(&mut self, response: &TvCheckInResponse) -> bool {
        if !self.online
            || self.server_id() != Some(response.server_id.as_str())
            || response.version < self.applied_version
        {
            return false;
        }

        let viewers: BTreeMap<String, TvHomeViewer> = response
            .viewers
            .iter()
            .map(|viewer| (viewer.grant_id.clone(), viewer.clone()))
            .collect();
        // What it acknowledges is a version, so a version may mean one thing only
        assert!(
            self.applied_version == 0
                || response.version > self.applied_version
                || (viewers == self.viewers
                    && response.state == self.state
                    && response.serve == self.serve),
            "version {} came with two different answers",
            response.version
        );

        // Everyone not on the list goes, with their sign-ins
        self.viewers = viewers;
        let viewers = &self.viewers;
        let out = &response.signed_out_devices;
        self.tokens.retain(|_, token| {
            viewers.contains_key(&token.grant_id) && !out.contains(&token.device_id)
        });
        self.codes.retain(|_, code| match &code.approved {
            Some((grant, device)) => viewers.contains_key(grant) && !out.contains(device),
            None => true,
        });

        self.state = response.state.clone();
        self.serve = response.serve;
        self.ports = response.address.ports.to_vec();
        self.observed_ip = response
            .address
            .observed_ip
            .as_ref()
            .map(|ip| ip.parse().unwrap());
        self.key_fingerprint = Some(response.key_fingerprint.clone());
        if !response.address.host.is_empty() {
            self.host = Some(response.address.host.clone());
        }
        if let Some(certificate) = &response.certificate {
            if let (Some(serial), Some(chain)) = (&certificate.serial, &certificate.chain) {
                if self.is_for_own_key(chain) {
                    self.certificate = Some((serial.clone(), chain.clone()));
                }
            }
        }
        self.applied_version = response.version;
        self.synced = true;
        self.replaced = false;
        self.check_now = false;

        // The answers sent with this check-in have arrived
        let sent = self.results.len().min(50);
        self.results.drain(..sent);
        for request in &response.requests {
            let result = match self.answered.get(&request.id) {
                Some(result) => result.clone(),
                None => {
                    let result = self.answer(request);
                    self.answered.insert(request.id.clone(), result.clone());
                    result
                }
            };
            self.results.push(result);
        }

        true
    }

    fn answer(&mut self, request: &TvHomeRequest) -> TvRequestResult {
        let mut result = TvRequestResult {
            id: request.id.clone(),
            outcome: TvRequestOutcome::Approved,
            sessions: None,
            libraries: None,
        };
        match request.kind {
            TvRequestKind::ApproveCode => result.outcome = self.approve(request),
            TvRequestKind::ListSessions => result.sessions = Some(self.sessions()),
            TvRequestKind::ListLibraries => {
                result.libraries = Some(self.libraries.iter().take(100).cloned().collect())
            }
        }
        result
    }

    /// Approve a waiting code, only if it is the very sign-in Sloga means:
    /// a code alone can be anyone's
    fn approve(&mut self, request: &TvHomeRequest) -> TvRequestOutcome {
        let may_watch = self
            .viewers
            .get(&request.grant_id)
            .is_some_and(|viewer| !viewer.paused);
        if !may_watch || !self.port_open() {
            return TvRequestOutcome::Failed;
        }

        let Some(code) = self.codes.get_mut(&request.code) else {
            return TvRequestOutcome::Mismatch;
        };
        if codes::secret_hash(&code.secret) != request.secret_hash || code.approved.is_some() {
            return TvRequestOutcome::Mismatch;
        }
        if code.expired(now_ms()) {
            return TvRequestOutcome::Expired;
        }

        code.approved = Some((request.grant_id.clone(), request.device_id.clone()));
        code.device_name = request.device_name.clone();
        TvRequestOutcome::Approved
    }

    // --- Signing in and watching ---

    /// A device asks to sign in: the code to show or send, and its secret.
    /// Panics while nobody can reach the server.
    pub fn start_quick_connect(&mut self, device_name: &str) -> (String, String) {
        let code = codes::new_tv_code();
        let secret = self.start_quick_connect_as(device_name, &code);
        (code, secret)
    }

    /// As [`Self::start_quick_connect`] with a chosen code. A waiting sign-in
    /// that already has this code is replaced, as the real server does.
    pub fn start_quick_connect_as(&mut self, device_name: &str, code: &str) -> String {
        assert!(self.port_open(), "the home server cannot be reached");

        // 64 upper-case hex characters, as the real server makes them
        let secret = codes::secret_hash(&codes::new_secret("")).to_uppercase();
        self.codes.insert(
            code.to_string(),
            QuickConnect {
                secret: secret.clone(),
                device_name: device_name.to_string(),
                started_at: now_ms(),
                approved: None,
            },
        );
        secret
    }

    /// Let every waiting sign-in code run out
    pub fn expire_codes(&mut self) {
        for code in self.codes.values_mut() {
            code.started_at -= CODE_LIFE_MS;
        }
    }

    /// The device trades its secret for a token, once and only after the
    /// approval
    pub fn exchange(&mut self, secret: &str) -> Option<String> {
        if !self.port_open() {
            return None;
        }

        let now = now_ms();
        let code = self
            .codes
            .iter()
            .find(|(_, waiting)| waiting.secret == secret && !waiting.expired(now))
            .filter(|(_, waiting)| waiting.approved.is_some())
            .map(|(code, _)| code.clone())?;
        let waiting = self.codes.remove(&code)?;
        let (grant_id, device_id) = waiting.approved?;

        // A device has one sign-in per viewer
        self.tokens
            .retain(|_, token| token.grant_id != grant_id || token.device_id != device_id);
        let token = codes::new_secret("");
        self.tokens.insert(
            token.clone(),
            Token {
                grant_id,
                device_id,
                device_name: waiting.device_name,
                last_seen: now,
            },
        );
        Some(token)
    }

    /// Whether this token plays something from this library right now, from
    /// outside the home
    pub fn can_watch(&self, token: &str, library: &str) -> bool {
        self.port_open()
            && self.viewer_of(token).is_some_and(|viewer| {
                !viewer.paused
                    && (viewer.all_libraries || viewer.libraries.iter().any(|id| id == library))
            })
    }

    /// As [`Self::can_watch`], on the home network. The owner needs neither
    /// an open port nor Sloga there, and a pause does not stop them. Only
    /// another computer in this one's place does.
    pub fn can_watch_at_home(&self, token: &str, library: &str) -> bool {
        let owner = self
            .viewer_of(token)
            .is_some_and(|viewer| viewer.role == TvViewerRole::Owner);
        self.online && !self.replaced && (owner || self.can_watch(token, library))
    }

    fn viewer_of(&self, token: &str) -> Option<&TvHomeViewer> {
        self.viewers.get(&self.tokens.get(token)?.grant_id)
    }

    // --- What a test can look at ---

    /// Viewer accounts on the server, in order of their grant ids
    pub fn viewers(&self) -> Vec<&TvHomeViewer> {
        self.viewers.values().collect()
    }

    /// Ids of the devices it holds sign-ins for
    pub fn devices(&self) -> BTreeSet<String> {
        let approved = self
            .codes
            .values()
            .filter_map(|code| code.approved.as_ref());
        self.tokens
            .values()
            .map(|token| token.device_id.clone())
            .chain(approved.map(|(_, device)| device.clone()))
            .collect()
    }

    /// Whether this token still exists, whether or not it may watch now
    pub fn holds_token(&self, token: &str) -> bool {
        self.tokens.contains_key(token)
    }

    /// Version of the last answer it applied
    pub fn applied_version(&self) -> i64 {
        self.applied_version
    }

    /// Everyone signed in, as the owner is told
    fn sessions(&self) -> Vec<TvHomeSession> {
        let mut sessions: Vec<TvHomeSession> = self
            .tokens
            .values()
            .map(|token| TvHomeSession {
                grant_id: token.grant_id.clone(),
                device_id: Some(token.device_id.clone()),
                device_name: token.device_name.clone(),
                last_seen: token.last_seen,
            })
            .collect();
        sessions.sort_by(|a, b| (&a.grant_id, &a.device_id).cmp(&(&b.grant_id, &b.device_id)));
        sessions.truncate(200);
        sessions
    }

    // --- Certificate ---

    /// Certificate request for the server's name. Panics before Sloga told
    /// the server its name.
    pub fn certificate_request(&self) -> DataTvCertificate {
        let host = self.host.as_deref().expect("the server has no name yet");
        self.certificate_request_for(&[host])
    }

    /// Certificate request for any names
    pub fn certificate_request_for(&self, names: &[&str]) -> DataTvCertificate {
        let csr = params(names).serialize_request(&self.rcgen_key()).unwrap();
        DataTvCertificate {
            csr: STANDARD.encode(csr.der()),
        }
    }

    /// Serial number and chain of the certificate it uses. It keeps the one it
    /// has while another computer is in its place, and does not use it.
    pub fn certificate(&self) -> Option<(&str, &str)> {
        self.certificate
            .as_ref()
            .filter(|_| !self.replaced)
            .map(|(serial, chain)| (serial.as_str(), chain.as_str()))
    }

    /// Whether the first certificate of a chain carries this server's key. Any
    /// other chain is refused, and the one in use stays.
    fn is_for_own_key(&self, chain: &str) -> bool {
        let Some(Ok(leaf)) = Pem::iter_from_buffer(chain.as_bytes()).next() else {
            return false;
        };
        let Ok(leaf) = leaf.parse_x509() else {
            return false;
        };
        STANDARD.encode(leaf.public_key().raw) == self.public_key()
    }

    // --- Outside check ---

    /// Answer the outside check: the signature, `None` where the real server
    /// would not reply. `host` is the name the request came for. It signs only
    /// for its own address, as Sloga last saw it, and its own port, and with
    /// the key Sloga named.
    pub fn answer_check(&self, host: &str, address: &str, nonce: &str) -> Option<String> {
        if !self.port_open() || self.host.as_deref() != Some(host) {
            return None;
        }

        let address: SocketAddrV4 = address.parse().ok()?;
        if self.observed_ip != Some(*address.ip()) || self.port() != Some(address.port().into()) {
            return None;
        }
        let message = keys::check_message(self.server_id()?, host, address, nonce);
        Some(sign(self.named_key()?, &message))
    }

    /// The key the last applied answer named: the one in use or the one before
    fn named_key(&self) -> Option<&SigningKey> {
        let named = self.key_fingerprint.as_ref()?;
        std::iter::once(&self.key)
            .chain(&self.previous_key)
            .find(|key| fingerprint(key) == *named)
    }

    fn private_key(&self) -> PrivatePkcs8KeyDer<'static> {
        let der = self.key.to_pkcs8_der().unwrap();
        PrivatePkcs8KeyDer::from(der.as_bytes().to_vec())
    }

    fn rcgen_key(&self) -> KeyPair {
        KeyPair::from_pkcs8_der_and_sign_algo(&self.private_key(), &PKCS_ECDSA_P256_SHA256).unwrap()
    }

    /// TLS settings with a certificate the server signed itself
    pub(crate) fn tls(&self) -> ServerConfig {
        let host = self.host.as_deref().unwrap_or("localhost");
        let certificate = params(&[host]).self_signed(&self.rcgen_key()).unwrap();
        ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::Pkcs8(self.private_key()),
            )
            .unwrap()
    }
}

impl QuickConnect {
    fn expired(&self, now: i64) -> bool {
        now - self.started_at >= CODE_LIFE_MS
    }
}

fn public_key(key: &SigningKey) -> String {
    let der = key.verifying_key().to_public_key_der().unwrap();
    STANDARD.encode(der.as_bytes())
}

fn fingerprint(key: &SigningKey) -> String {
    keys::fingerprint(&public_key(key)).unwrap()
}

fn sign(key: &SigningKey, message: &str) -> String {
    let signature: Signature = key.sign(message.as_bytes());
    STANDARD.encode(signature.to_der().as_bytes())
}

fn params(names: &[&str]) -> CertificateParams {
    let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
    let mut params = CertificateParams::new(names).unwrap();
    params.distinguished_name = DistinguishedName::new();
    params
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// A real HTTPS listener that answers the outside check for a [`SimHome`]
///
/// It drops every connection the home server would not accept. Stops when
/// dropped.
pub struct SimListener {
    port: u16,
    task: JoinHandle<()>,
}

/// Listen on a free port of `127.0.0.1`, one that Sloga could pick as a high
/// port
pub(crate) async fn listen_on_high_port() -> (TcpListener, u16) {
    for _ in 0..100 {
        let port = u16::try_from(new_high_port()).unwrap();
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
            return (listener, port);
        }
    }
    panic!("no high port is free");
}

impl SimListener {
    /// Listen on a free high port. The home server signs only for a port it
    /// opened itself, so the test has to send it this one.
    pub async fn start(home: Arc<Mutex<SimHome>>) -> Self {
        let (listener, port) = listen_on_high_port().await;
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let home = home.clone();
                tokio::spawn(async move {
                    let _ =
                        tokio::time::timeout(Duration::from_secs(10), answer(stream, home)).await;
                });
            }
        });
        Self { port, task }
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for SimListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Serve one connection
async fn answer(stream: TcpStream, home: Arc<Mutex<SimHome>>) -> std::io::Result<()> {
    let tls = {
        let home = home.lock().unwrap();
        if !home.port_open() {
            return Ok(());
        }
        Arc::new(home.tls())
    };
    let mut stream = TlsAcceptor::from(tls).accept(stream).await?;

    let mut head = Vec::new();
    while !head.windows(4).any(|end| end == b"\r\n\r\n") {
        let mut chunk = [0u8; 1024];
        let read = stream.read(&mut chunk).await?;
        if read == 0 || head.len() + read > MAX_HEAD {
            return Ok(());
        }
        head.extend_from_slice(&chunk[..read]);
    }

    let signature = check_query(&String::from_utf8_lossy(&head)).and_then(|check| {
        home.lock()
            .unwrap()
            .answer_check(&check.host, &check.address, &check.nonce)
    });
    if let Some(signature) = signature {
        let body = serde_json::json!({ "signature": signature }).to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
             connection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await?;
    }
    stream.shutdown().await
}

struct CheckQuery {
    host: String,
    address: String,
    nonce: String,
}

/// Read the outside check out of a request head, `None` for any other request
fn check_query(head: &str) -> Option<CheckQuery> {
    let mut lines = head.split("\r\n");
    let target = lines.next()?.strip_prefix("GET ")?.split(' ').next()?;
    let host = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.trim())?;
    // The name without the port
    let host = host.split(':').next()?.to_string();

    let url = reqwest::Url::parse(&format!("https://{host}{target}")).ok()?;
    if url.path() != CHECK_PATH {
        return None;
    }
    let query: HashMap<String, String> = url.query_pairs().into_owned().collect();

    Some(CheckQuery {
        host,
        address: query.get("address")?.clone(),
        nonce: query.get("nonce")?.clone(),
    })
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        panic::{catch_unwind, AssertUnwindSafe},
    };

    use revolt_models::v0::{
        TvAddressState, TvCertificateState, TvHomeAddress, TvHomeCertificate, TvLibraryKind,
        TvLimits,
    };

    use super::*;

    const HOST: &str = "abcdefgh.sloga.tv";

    fn linked() -> SimHome {
        let mut home = SimHome::new();
        home.link(&TvHomeLinked {
            server_id: "server".to_string(),
        });
        home
    }

    fn viewer(grant: &str, libraries: &[&str]) -> TvHomeViewer {
        TvHomeViewer {
            grant_id: grant.to_string(),
            user_id: format!("user-{grant}"),
            name: grant.to_string(),
            role: TvViewerRole::Viewer,
            paused: false,
            all_libraries: false,
            libraries: libraries.iter().map(|id| id.to_string()).collect(),
        }
    }

    fn response(version: i64, viewers: Vec<TvHomeViewer>) -> TvCheckInResponse {
        TvCheckInResponse {
            server_id: "server".to_string(),
            name: "Living room".to_string(),
            state: TvHomeState::Active,
            serve: true,
            version,
            key_fingerprint: "print".to_string(),
            viewers,
            signed_out_devices: vec![],
            requests: vec![],
            address: TvHomeAddress {
                host: HOST.to_string(),
                state: TvAddressState::None,
                observed_ip: Some("9.8.7.6".to_string()),
                ports: [443, 8443, 23456],
            },
            certificate: None,
            limits: TvLimits::default(),
            min_version: None,
            update_required: false,
            next_check_in_ms: 30_000,
        }
    }

    /// The answer, with the key this server has as the one Sloga checks with
    fn naming_key_of(home: &SimHome, answer: TvCheckInResponse) -> TvCheckInResponse {
        TvCheckInResponse {
            key_fingerprint: home.fingerprint(),
            ..answer
        }
    }

    fn approve(id: &str, grant: &str, device: &str, code: &str, secret: &str) -> TvHomeRequest {
        TvHomeRequest {
            id: id.to_string(),
            kind: TvRequestKind::ApproveCode,
            grant_id: grant.to_string(),
            device_id: device.to_string(),
            device_name: "TV".to_string(),
            code: code.to_string(),
            secret_hash: codes::secret_hash(secret),
        }
    }

    /// Sign a device in on this grant; the version has to be the applied one
    fn sign_in(home: &mut SimHome, viewers: &[TvHomeViewer], grant: &str, device: &str) -> String {
        let (code, secret) = home.start_quick_connect(device);
        let request = approve(&format!("sign-in-{device}"), grant, device, &code, &secret);
        assert!(home.apply(&TvCheckInResponse {
            requests: vec![request],
            ..response(home.applied_version(), viewers.to_vec())
        }));
        home.exchange(&secret).expect("the sign-in was approved")
    }

    /// Fails if: the port opens before an answer was applied since the server
    /// was switched on, or being off loses a viewer or a sign-in.
    #[test]
    fn the_port_opens_only_after_a_check_in_since_it_was_switched_on() {
        let viewers = [viewer("g1", &["films"])];
        let mut home = linked();
        assert!(!home.port_open());
        assert_eq!(home.check_in().port, None);

        assert!(home.apply(&response(1, viewers.to_vec())));
        assert!(home.port_open());
        assert_eq!(home.check_in().port, Some(443));
        assert_eq!(home.check_in().applied_version, 1);
        let token = sign_in(&mut home, &viewers, "g1", "tv");
        assert!(home.can_watch(&token, "films"));

        home.switch_off();
        assert!(!home.port_open());
        assert!(!home.can_watch(&token, "films"));
        assert!(!home.apply(&response(2, vec![])), "it is off");
        assert_eq!(home.viewers().len(), 1);

        home.switch_on();
        assert!(!home.port_open());
        assert!(!home.can_watch(&token, "films"));
        assert!(home.holds_token(&token));
        assert_eq!(home.applied_version(), 1);

        assert!(home.apply(&response(1, viewers.to_vec())));
        assert!(home.can_watch(&token, "films"));
    }

    /// Fails if: an answer older than the applied one, or one for another
    /// server, changes anything.
    #[test]
    fn older_and_foreign_answers_are_ignored() {
        let mut home = linked();
        assert!(home.apply(&response(5, vec![viewer("g1", &[])])));

        assert!(!home.apply(&response(4, vec![viewer("g1", &[]), viewer("g2", &[])])));
        assert!(!home.apply(&TvCheckInResponse {
            server_id: "other".to_string(),
            ..response(6, vec![])
        }));
        assert_eq!(home.viewers().len(), 1);
        assert_eq!(home.applied_version(), 5);

        assert!(home.apply(&response(5, vec![viewer("g1", &[])])), "again");
        assert!(home.apply(&response(6, vec![])));
        assert!(home.viewers().is_empty());
    }

    /// Fails if: two different answers under one version go unnoticed.
    #[test]
    fn a_version_has_one_answer() {
        let first = response(5, vec![viewer("g1", &["films"])]);
        for (what, second) in [
            ("list", response(5, vec![])),
            ("viewer", response(5, vec![viewer("g1", &["series"])])),
            (
                "state",
                TvCheckInResponse {
                    state: TvHomeState::Paused,
                    ..first.clone()
                },
            ),
            (
                "serve",
                TvCheckInResponse {
                    serve: false,
                    ..first.clone()
                },
            ),
        ] {
            let mut home = linked();
            assert!(home.apply(&first) && home.apply(&first), "{what}");
            let applied = catch_unwind(AssertUnwindSafe(|| home.apply(&second)));
            assert!(applied.is_err(), "{what}");
        }
    }

    /// Fails if: a computer cannot take a server over under an id that is not
    /// its pairing's, brings the credential of the first one, or signs for
    /// another server.
    #[test]
    fn another_computer_takes_the_server_over() {
        let first = linked();
        let mut second = SimHome::new();
        second.pairing("Attic");
        let hash = second.confirm("pairing", "secret").credential_hash;
        second.link(&TvHomeLinked {
            server_id: first.server_id().unwrap().to_string(),
        });
        assert_eq!(second.server_id(), first.server_id());
        assert_ne!(second.credential(), first.credential());
        assert_eq!(codes::secret_hash(second.credential().unwrap()), hash);

        let answer = naming_key_of(&second, response(9, vec![viewer("g1", &[])]));
        assert!(second.apply(&answer));
        assert_eq!(second.viewers().len(), 1);
        let signature = second.answer_check(HOST, "9.8.7.6:443", "nonce").unwrap();
        let address = SocketAddrV4::new(Ipv4Addr::new(9, 8, 7, 6), 443);
        assert!(keys::verify(
            &second.public_key(),
            &keys::check_message("server", HOST, address, "nonce"),
            &signature
        ));
    }

    /// Fails if: a computer that was replaced lets anyone in, deletes anything,
    /// or forgets over a restart or an outdated answer that it was replaced.
    #[test]
    fn a_replaced_computer_lets_nobody_in() {
        let owner = TvHomeViewer {
            role: TvViewerRole::Owner,
            all_libraries: true,
            ..viewer("server", &[])
        };
        let viewers = [owner, viewer("g1", &["films"])];
        let mut home = linked();
        let mut answer = naming_key_of(&home, response(2, viewers.to_vec()));
        answer.certificate = Some(TvHomeCertificate {
            state: TvCertificateState::Issued,
            serial: Some("01".to_string()),
            not_after: None,
            chain: Some(chain(&home)),
        });
        assert!(home.apply(&answer));
        let mine = sign_in(&mut home, &viewers, "server", "tv-1");
        let theirs = sign_in(&mut home, &viewers, "g1", "tv-2");
        assert!(home.apply(&answer));
        assert!(!home.is_replaced());
        assert!(home.can_watch_at_home(&mine, "films"));
        assert!(home.can_watch_at_home(&theirs, "films"));
        assert!(home.certificate().is_some());
        assert!(home.answer_check(HOST, "9.8.7.6:443", "n").is_some());

        home.replaced();
        let closed = |home: &SimHome| {
            assert!(home.is_replaced());
            assert!(!home.port_open());
            assert_eq!(home.answer_check(HOST, "9.8.7.6:443", "n"), None);
            assert!(home.certificate().is_none());
            for token in [&mine, &theirs] {
                assert!(!home.can_watch(token, "films"));
                assert!(!home.can_watch_at_home(token, "films"));
                assert!(home.holds_token(token));
            }
            assert_eq!(home.viewers().len(), 2);
            let check_in = home.check_in();
            assert_eq!((check_in.applied_version, check_in.port), (2, None));
            assert_eq!(check_in.certificate_serial.as_deref(), Some("01"));
        };
        closed(&home);
        home.switch_off();
        home.switch_on();
        closed(&home);
        assert!(!home.apply(&response(1, viewers.to_vec())));
        closed(&home);

        assert!(home.apply(&answer));
        assert!(!home.is_replaced());
        assert!(home.can_watch(&theirs, "films") && home.can_watch_at_home(&mine, "films"));
        assert!(home.certificate().is_some());
    }

    /// Fails if: a computer that was replaced stays closed for its owner at
    /// home after Sloga no longer knows it, or opens for anyone else.
    #[test]
    fn an_unknown_computer_is_not_a_replaced_one() {
        let owner = TvHomeViewer {
            role: TvViewerRole::Owner,
            all_libraries: true,
            ..viewer("server", &[])
        };
        let viewers = [owner, viewer("g1", &["films"])];
        let mut home = linked();
        assert!(home.apply(&response(1, viewers.to_vec())));
        let mine = sign_in(&mut home, &viewers, "server", "tv-1");
        let theirs = sign_in(&mut home, &viewers, "g1", "tv-2");

        home.replaced();
        assert!(!home.can_watch_at_home(&mine, "films"));
        home.unauthorized();
        assert!(!home.is_replaced() && !home.port_open());
        assert!(home.can_watch_at_home(&mine, "films"));
        assert!(!home.can_watch_at_home(&theirs, "films"));
    }

    /// Fails if: a computer that was replaced cannot be linked again.
    #[test]
    fn a_new_link_ends_being_replaced() {
        let mut home = linked();
        home.replaced();
        home.pairing("Attic");
        home.confirm("pairing", "secret");
        assert!(home.is_replaced(), "not linked yet");
        home.link(&TvHomeLinked {
            server_id: "server".to_string(),
        });
        assert!(!home.is_replaced() && !home.port_open());
        assert!(home.apply(&response(1, vec![])));
        assert!(home.port_open());
    }

    /// Fails if: the outside check is signed with another key than the one
    /// Sloga named, or answered when it named one the server does not have.
    #[test]
    fn the_check_is_signed_with_the_key_sloga_named() {
        let mut home = linked();
        let signer = |home: &SimHome, candidates: &[&str]| {
            let signature = home.answer_check(HOST, "9.8.7.6:443", "nonce")?;
            let address = SocketAddrV4::new(Ipv4Addr::new(9, 8, 7, 6), 443);
            let message = keys::check_message("server", HOST, address, "nonce");
            candidates
                .iter()
                .position(|key| keys::verify(key, &message, &signature))
        };
        let old = home.public_key();
        let with_old = naming_key_of(&home, response(1, vec![]));
        home.new_key();
        let new = home.public_key();
        let with_new = naming_key_of(&home, response(1, vec![]));

        assert!(home.apply(&with_old));
        assert_eq!(signer(&home, &[&old, &new]), Some(0));
        assert!(home.apply(&with_new));
        assert_eq!(signer(&home, &[&old, &new]), Some(1));
        let stranger = naming_key_of(&SimHome::new(), response(1, vec![]));
        assert!(home.apply(&stranger));
        assert_eq!(home.answer_check(HOST, "9.8.7.6:443", "nonce"), None);

        // Only the key right before the one in use is kept
        home.new_key();
        assert!(home.apply(&with_old));
        assert_eq!(home.answer_check(HOST, "9.8.7.6:443", "nonce"), None);
        assert!(home.apply(&with_new));
        assert_eq!(signer(&home, &[&old, &new]), Some(1));
    }

    /// Fails if: an old answer opens the port after a restart.
    #[test]
    fn an_older_answer_does_not_open_the_port() {
        let mut home = linked();
        assert!(home.apply(&response(5, vec![])));
        home.switch_off();
        home.switch_on();
        assert!(!home.apply(&response(4, vec![])));
        assert!(!home.port_open());
    }

    /// Fails if: a viewer whose grant is gone keeps an account or a sign-in,
    /// also when the same person is back under a new grant.
    #[test]
    fn a_viewer_without_a_grant_is_deleted_with_their_sign_ins() {
        let both = [viewer("g1", &["films"]), viewer("g2", &["films"])];
        let mut home = linked();
        assert!(home.apply(&response(1, both.to_vec())));
        let first = sign_in(&mut home, &both, "g1", "tv-1");
        let second = sign_in(&mut home, &both, "g2", "tv-2");
        assert_eq!(home.check_in().devices, ["tv-1", "tv-2"]);

        let again = TvHomeViewer {
            user_id: "user-g1".to_string(),
            ..viewer("g3", &["films"])
        };
        assert!(home.apply(&response(2, vec![viewer("g2", &["films"]), again])));
        assert!(!home.holds_token(&first));
        assert!(!home.can_watch(&first, "films"));
        assert!(home.can_watch(&second, "films"));
        assert_eq!(home.check_in().devices, ["tv-2"]);
    }

    /// Fails if: a pause lets someone watch, or deletes what it should keep.
    #[test]
    fn a_pause_keeps_everything_and_serves_nothing() {
        let viewers = [viewer("g1", &["films"]), viewer("g2", &["films"])];
        let mut home = linked();
        assert!(home.apply(&response(1, viewers.to_vec())));
        let first = sign_in(&mut home, &viewers, "g1", "tv-1");
        let second = sign_in(&mut home, &viewers, "g2", "tv-2");

        // One viewer
        let mut paused = viewers.clone();
        paused[0].paused = true;
        assert!(home.apply(&response(2, paused.to_vec())));
        assert!(!home.can_watch(&first, "films"));
        assert!(home.can_watch(&second, "films"));

        // The whole server
        paused[1].paused = true;
        assert!(home.apply(&TvCheckInResponse {
            state: TvHomeState::Paused,
            serve: false,
            ..response(3, paused.to_vec())
        }));
        assert!(!home.port_open());
        assert!(!home.can_watch(&second, "films"));
        assert!(!home.can_watch_at_home(&second, "films"));
        assert!(home.holds_token(&first) && home.holds_token(&second));

        // Back as before
        assert!(home.apply(&response(4, viewers.to_vec())));
        assert!(home.can_watch(&first, "films") && home.can_watch(&second, "films"));
    }

    /// Fails if: a pause or a restart takes their library from the owner at
    /// home, lets them watch from outside, or does not end with the link.
    #[test]
    fn the_owner_can_always_watch_at_home() {
        let owner = |paused| TvHomeViewer {
            role: TvViewerRole::Owner,
            all_libraries: true,
            paused,
            ..viewer("server", &[])
        };
        let friend = |paused| TvHomeViewer {
            paused,
            ..viewer("g1", &["films"])
        };
        let viewers = [owner(false), friend(false)];
        let mut home = linked();
        assert!(home.apply(&response(1, viewers.to_vec())));
        let mine = sign_in(&mut home, &viewers, "server", "tv-1");
        let theirs = sign_in(&mut home, &viewers, "g1", "tv-2");
        assert!(home.can_watch_at_home(&mine, "films"));
        assert!(home.can_watch_at_home(&theirs, "films"));
        assert!(!home.can_watch_at_home(&theirs, "series"));

        assert!(home.apply(&TvCheckInResponse {
            state: TvHomeState::Paused,
            serve: false,
            ..response(2, vec![owner(true), friend(true)])
        }));
        assert!(!home.can_watch(&mine, "films"));
        assert!(home.can_watch_at_home(&mine, "films"));
        assert!(!home.can_watch_at_home(&theirs, "films"));

        home.switch_off();
        assert!(!home.can_watch_at_home(&mine, "films"));
        home.switch_on();
        assert!(home.can_watch_at_home(&mine, "films"));
        assert!(!home.can_watch_at_home(&theirs, "films"));

        assert!(home.apply(&TvCheckInResponse {
            state: TvHomeState::Deleting,
            serve: false,
            ..response(3, vec![])
        }));
        assert!(!home.can_watch_at_home(&mine, "films"));
    }

    /// Fails if: a server Sloga refuses can still be reached from outside, its
    /// owner cannot watch at home, or it deletes anything.
    #[test]
    fn a_refused_check_in_closes_only_the_outside() {
        let owner = TvHomeViewer {
            role: TvViewerRole::Owner,
            all_libraries: true,
            ..viewer("server", &[])
        };
        let viewers = [owner, viewer("g1", &["films"])];
        let mut home = linked();
        assert!(home.apply(&response(1, viewers.to_vec())));
        let mine = sign_in(&mut home, &viewers, "server", "tv-1");
        let theirs = sign_in(&mut home, &viewers, "g1", "tv-2");
        assert!(home.can_watch(&mine, "films") && home.can_watch(&theirs, "films"));

        home.unauthorized();
        assert!(!home.port_open());
        assert!(!home.can_watch(&mine, "films"));
        assert!(home.can_watch_at_home(&mine, "films"));
        assert!(!home.can_watch_at_home(&theirs, "films"));
        assert_eq!(home.viewers().len(), 2);
        assert!(home.holds_token(&mine) && home.holds_token(&theirs));
        assert_eq!(home.server_id(), Some("server"));
        assert_eq!(home.applied_version(), 1);

        assert!(home.apply(&response(1, viewers.to_vec())));
        assert!(home.can_watch(&theirs, "films"));
    }

    /// Fails if: a signed-out device keeps its token, or a sign-in that was
    /// approved but not finished survives.
    #[test]
    fn signed_out_devices_lose_their_sign_ins() {
        let viewers = [viewer("g1", &["films"])];
        let mut home = linked();
        assert!(home.apply(&response(1, viewers.to_vec())));
        let out = sign_in(&mut home, &viewers, "g1", "tv-1");
        let stays = sign_in(&mut home, &viewers, "g1", "tv-2");

        let (code, secret) = home.start_quick_connect("half");
        assert!(home.apply(&TvCheckInResponse {
            requests: vec![approve("half", "g1", "tv-3", &code, &secret)],
            ..response(1, viewers.to_vec())
        }));
        assert_eq!(home.check_in().devices, ["tv-1", "tv-2", "tv-3"]);

        assert!(home.apply(&TvCheckInResponse {
            signed_out_devices: vec!["tv-1".to_string(), "tv-3".to_string()],
            ..response(1, viewers.to_vec())
        }));
        assert!(!home.holds_token(&out));
        assert!(home.can_watch(&stays, "films"));
        assert_eq!(home.exchange(&secret), None);
        assert_eq!(home.check_in().devices, ["tv-2"]);
    }

    /// Fails if: a viewer sees a library that was not shared, or the owner
    /// does not see all.
    #[test]
    fn libraries_are_respected() {
        let owner = TvHomeViewer {
            role: TvViewerRole::Owner,
            all_libraries: true,
            ..viewer("server", &[])
        };
        let viewers = [owner, viewer("g1", &["films"])];
        let mut home = linked();
        assert!(home.apply(&response(1, viewers.to_vec())));
        let owner = sign_in(&mut home, &viewers, "server", "tv-1");
        let friend = sign_in(&mut home, &viewers, "g1", "tv-2");

        assert!(home.can_watch(&owner, "films") && home.can_watch(&owner, "series"));
        assert!(home.can_watch(&friend, "films"));
        assert!(!home.can_watch(&friend, "series"));
        assert!(!home.can_watch("no such token", "films"));
    }

    /// Fails if: a sign-in is approved without the right code and the right
    /// secret, for someone who may not watch, or after its time.
    #[test]
    fn a_sign_in_needs_the_code_and_the_secret_it_saw() {
        let mut paused = viewer("g2", &[]);
        paused.paused = true;
        let viewers = vec![viewer("g1", &["films"]), paused];
        let mut home = linked();
        assert!(home.apply(&response(1, viewers.clone())));

        let ask = |home: &mut SimHome, request: TvHomeRequest| {
            assert!(home.apply(&TvCheckInResponse {
                requests: vec![request],
                ..response(1, viewers.clone())
            }));
            home.check_in().results.pop().unwrap().outcome
        };

        let secret = home.start_quick_connect_as("TV", "111111");
        assert_eq!(home.check_in().waiting, 1);
        assert_eq!(home.exchange(&secret), None, "not approved yet");

        for (id, request, outcome) in [
            (
                "other code",
                approve("1", "g1", "tv", "222222", &secret),
                TvRequestOutcome::Mismatch,
            ),
            (
                "other secret",
                approve("2", "g1", "tv", "111111", "guess"),
                TvRequestOutcome::Mismatch,
            ),
            (
                "no such grant",
                approve("3", "g9", "tv", "111111", &secret),
                TvRequestOutcome::Failed,
            ),
            (
                "paused viewer",
                approve("4", "g2", "tv", "111111", &secret),
                TvRequestOutcome::Failed,
            ),
        ] {
            assert_eq!(ask(&mut home, request), outcome, "{id}");
            assert_eq!(home.exchange(&secret), None, "{id}");
        }

        // A second device that draws the same code replaces the first
        let newer = home.start_quick_connect_as("Stranger", "111111");
        assert_eq!(
            ask(&mut home, approve("5", "g1", "tv", "111111", &secret)),
            TvRequestOutcome::Mismatch
        );
        assert_eq!(home.exchange(&secret), None);
        assert_eq!(home.exchange(&newer), None);

        // The right pair, once
        let secret = home.start_quick_connect_as("TV", "333333");
        assert_eq!(
            ask(&mut home, approve("6", "g1", "tv", "333333", &secret)),
            TvRequestOutcome::Approved
        );
        assert_eq!(
            ask(&mut home, approve("7", "g1", "tv-2", "333333", &secret)),
            TvRequestOutcome::Mismatch,
            "it is approved for the first device"
        );
        let token = home.exchange(&secret).unwrap();
        assert!(home.can_watch(&token, "films"));
        assert_eq!(home.exchange(&secret), None, "a secret works once");
        assert_eq!(home.check_in().devices, ["tv"]);

        let secret = home.start_quick_connect_as("TV", "444444");
        home.expire_codes();
        assert_eq!(home.check_in().waiting, 0);
        assert_eq!(
            ask(&mut home, approve("8", "g1", "tv", "444444", &secret)),
            TvRequestOutcome::Expired
        );
    }

    /// Fails if: an answer is lost when a check-in did not get through, is
    /// sent again after it did, or a repeated request is answered anew.
    #[test]
    fn answers_are_repeated_until_they_arrive() {
        let viewers = [viewer("g1", &["films"])];
        let mut home = linked();
        assert!(home.apply(&response(1, viewers.to_vec())));
        let (code, secret) = home.start_quick_connect("TV");
        let asked = TvCheckInResponse {
            requests: vec![approve("r1", "g1", "tv", &code, &secret)],
            ..response(1, viewers.to_vec())
        };
        assert!(home.apply(&asked));

        let sent = home.check_in().results;
        assert_eq!(sent.len(), 1);
        assert_eq!(home.check_in().results, sent, "nothing arrived yet");

        // Asked again, though the code was used meanwhile
        assert!(home.exchange(&secret).is_some());
        assert!(home.apply(&asked));
        assert_eq!(home.check_in().results, sent);

        assert!(home.apply(&response(1, viewers.to_vec())));
        assert!(home.check_in().results.is_empty());
    }

    /// Fails if: the owner is not told everyone who is signed in.
    #[test]
    fn sessions_are_listed() {
        let viewers = [viewer("g1", &[]), viewer("g2", &[])];
        let mut home = linked();
        assert!(home.apply(&response(1, viewers.to_vec())));
        sign_in(&mut home, &viewers, "g2", "tv-2");
        sign_in(&mut home, &viewers, "g1", "tv-1");

        assert!(home.apply(&TvCheckInResponse {
            requests: vec![TvHomeRequest {
                id: "list".to_string(),
                kind: TvRequestKind::ListSessions,
                grant_id: "server".to_string(),
                device_id: String::new(),
                device_name: String::new(),
                code: String::new(),
                secret_hash: String::new(),
            }],
            ..response(1, viewers.to_vec())
        }));
        let result = home.check_in().results.pop().unwrap();
        assert_eq!(result.outcome, TvRequestOutcome::Approved);
        let sessions: Vec<_> = result
            .sessions
            .unwrap()
            .into_iter()
            .map(|session| (session.grant_id, session.device_id.unwrap()))
            .collect();
        assert_eq!(
            sessions,
            [("g1", "tv-1"), ("g2", "tv-2")].map(|(a, b)| (a.to_string(), b.to_string()))
        );
    }

    fn list_libraries() -> TvHomeRequest {
        TvHomeRequest {
            id: "libraries".to_string(),
            kind: TvRequestKind::ListLibraries,
            grant_id: "server".to_string(),
            device_id: String::new(),
            device_name: String::new(),
            code: String::new(),
            secret_hash: String::new(),
        }
    }

    /// Fails if: the owner is not told the libraries, or they are sent with
    /// the answer to anything else.
    #[test]
    fn libraries_are_named_when_asked_for() {
        let mut home = linked();
        home.libraries = vec![TvLibrary {
            id: "lib-1".to_string(),
            name: "Films".to_string(),
            kind: TvLibraryKind::Films,
        }];
        let sessions = TvHomeRequest {
            id: "sessions".to_string(),
            kind: TvRequestKind::ListSessions,
            ..list_libraries()
        };
        assert!(home.apply(&TvCheckInResponse {
            requests: vec![list_libraries(), sessions],
            ..response(1, vec![])
        }));
        let results = home.check_in().results;
        assert!(results[0].libraries.as_ref() == Some(&home.libraries));
        assert_eq!(results[0].sessions, None);
        assert_eq!(results[1].libraries, None);
    }

    /// Fails if: a kind of request this server does not know stops it from
    /// applying the answer or from answering the others.
    #[test]
    fn unknown_kinds_of_requests_are_skipped() {
        let mut home = linked();
        let mut answer = serde_json::json!(TvCheckInResponse {
            requests: vec![list_libraries(), list_libraries()],
            ..response(1, vec![viewer("g1", &[])])
        });
        answer["requests"][0]["id"] = "later".into();
        answer["requests"][0]["kind"] = "added_later".into();
        assert!(home.apply_json(&answer.to_string()));
        assert_eq!(home.viewers().len(), 1);
        let results = home.check_in().results;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].id, "libraries");
    }

    /// Fails if: the check-in leaves out what the server has to say about
    /// itself, or goes on asking for a check after an answer.
    #[test]
    fn a_check_in_tells_what_is_wrong() {
        let mut home = linked();
        assert!(home.apply(&response(1, vec![])));
        let quiet = home.check_in();
        assert!(!quiet.check_now && !quiet.high_port_busy);
        assert_eq!(quiet.problem, None);

        home.check_now = true;
        home.problem = Some(TvHomeProblem::MediaServerDown);
        home.busy_ports = vec![443, 8443];
        assert!(!home.check_in().high_port_busy, "the other two are");
        home.busy_ports.push(23456);
        let check_in = home.check_in();
        assert!(check_in.check_now && check_in.high_port_busy);
        assert_eq!(check_in.problem, Some(TvHomeProblem::MediaServerDown));

        assert!(home.apply(&response(1, vec![])));
        assert!(!home.check_in().check_now);
        assert!(home.check_in().problem.is_some(), "until it is over");
    }

    /// Fails if: a link to another account leaves anything of the old one, or
    /// opens the port before that account's first answer.
    #[test]
    fn a_new_link_starts_from_nothing() {
        let viewers = [viewer("g1", &["films"])];
        let mut home = linked();
        assert!(home.apply(&response(7, viewers.to_vec())));
        let token = sign_in(&mut home, &viewers, "g1", "tv");
        let key = home.public_key();

        let first = home.credential().unwrap().to_string();
        home.pairing("Living room");
        assert_eq!(home.credential(), Some(first.as_str()), "still linked");
        let hash = home.confirm("second", "secret").credential_hash;
        home.link(&TvHomeLinked {
            server_id: "second".to_string(),
        });
        assert_eq!(home.server_id(), Some("second"));
        let second = home.credential().unwrap();
        assert_ne!(second, first);
        assert_eq!(codes::secret_hash(second), hash);
        assert!(home.viewers().is_empty());
        assert!(!home.holds_token(&token));
        assert!(!home.port_open());
        let check_in = home.check_in();
        assert_eq!(check_in.applied_version, 0);
        assert!(check_in.devices.is_empty());
        assert_eq!(home.public_key(), key, "the key stays");

        assert!(!home.apply(&response(8, viewers.to_vec())), "the old link");
        assert!(home.apply(&TvCheckInResponse {
            server_id: "second".to_string(),
            ..response(1, vec![])
        }));
        assert!(home.port_open());

        home.uninstall();
        assert!(home.server_id().is_none() && home.credential().is_none());
        assert!(!home.port_open());
        assert!(!home.apply(&TvCheckInResponse {
            server_id: "second".to_string(),
            ..response(2, vec![])
        }));
    }

    /// Fails if: the signatures or the certificate request do not pass the
    /// checks Sloga makes on them.
    #[test]
    fn signatures_and_requests_pass_the_checks() {
        let mut home = linked();
        let answer = naming_key_of(&home, response(1, vec![]));
        assert!(home.apply(&answer));

        let confirm = home.confirm("pairing", "secret");
        let hash = codes::secret_hash(home.credential().unwrap());
        assert!(codes::is_home_credential(home.credential().unwrap()));
        assert_eq!(confirm.credential_hash, hash);
        let message = keys::link_message("pairing", &home.fingerprint(), &hash);
        assert!(keys::verify(
            &home.public_key(),
            &message,
            &confirm.signature
        ));
        // Sent again it carries the same credential
        assert_eq!(home.confirm("pairing", "secret").credential_hash, hash);

        let info = crate::csr::check_csr(&home.certificate_request().csr, HOST).unwrap();
        assert_eq!(info.spki, home.public_key());
        assert_eq!(info.fingerprint, home.fingerprint());
        let two = home.certificate_request_for(&[HOST, "other.sloga.tv"]);
        assert!(crate::csr::check_csr(&two.csr, HOST).is_err());

        let signature = home.answer_check(HOST, "9.8.7.6:443", "nonce").unwrap();
        let address = SocketAddrV4::new(Ipv4Addr::new(9, 8, 7, 6), 443);
        assert!(keys::verify(
            &home.public_key(),
            &keys::check_message("server", HOST, address, "nonce"),
            &signature
        ));
        assert_eq!(
            home.answer_check("other.sloga.tv", "9.8.7.6:443", "n"),
            None
        );

        // Another address, another port, and an address Sloga did not see
        assert_eq!(home.answer_check(HOST, "9.8.7.7:443", "n"), None);
        assert_eq!(home.answer_check(HOST, "9.8.7.6:8443", "n"), None);
        let mut unseen = answer;
        unseen.address.observed_ip = None;
        assert!(home.apply(&unseen));
        assert_eq!(home.answer_check(HOST, "9.8.7.6:443", "n"), None);

        let old = home.fingerprint();
        home.new_key();
        assert_ne!(home.fingerprint(), old);
    }

    /// A certificate for this server's key, as PEM
    fn chain(home: &SimHome) -> String {
        let certificate = params(&[HOST]).self_signed(&home.rcgen_key()).unwrap();
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(certificate.der())
        )
    }

    /// Fails if: a new certificate is not kept, or the one in use is dropped
    /// for an answer without a chain or for one with the key of someone else.
    #[test]
    fn a_certificate_is_kept_until_the_next_one() {
        let mut home = linked();
        let with = |serial: &str, chain: Option<&str>| TvCheckInResponse {
            certificate: Some(TvHomeCertificate {
                state: TvCertificateState::Issued,
                serial: Some(serial.to_string()),
                not_after: None,
                chain: chain.map(str::to_string),
            }),
            ..response(1, vec![])
        };
        let foreign = chain(&SimHome::new());
        let own = format!("{}{foreign}", chain(&home));
        assert!(home.apply(&with("01", Some(&own))));
        assert_eq!(home.check_in().certificate_serial.as_deref(), Some("01"));
        assert!(home.apply(&with("01", None)));
        assert!(home.apply(&response(1, vec![])));
        assert_eq!(home.certificate(), Some(("01", own.as_str())));

        for refused in ["chain", &foreign, &format!("{foreign}{own}")] {
            assert!(home.apply(&with("02", Some(refused))));
            assert_eq!(home.certificate(), Some(("01", own.as_str())));
        }
        let next = chain(&home);
        assert!(home.apply(&with("02", Some(&next))));
        assert_eq!(home.certificate(), Some(("02", next.as_str())));
    }

    /// Fails if: a port in use is opened, or a port outside the list is.
    #[test]
    fn a_busy_port_is_skipped() {
        let mut home = linked();
        home.busy_ports = vec![443, 8443];
        assert!(home.apply(&response(1, vec![])));
        assert_eq!(home.port(), Some(23456));
        home.busy_ports.push(23456);
        assert!(!home.port_open());
    }

    /// Fails if: with a router that refuses, the server leaves its last port,
    /// says nothing about it, does not follow to the next one Sloga picks, or
    /// reports a port that is not open.
    #[test]
    fn a_refusing_router_keeps_the_server_on_its_last_port() {
        let reported = |home: &SimHome| {
            let check_in = home.check_in();
            (check_in.port, check_in.high_port_busy)
        };
        let mut home = linked();
        assert!(home.apply(&response(1, vec![])));
        assert_eq!(reported(&home), (Some(443), false));

        home.router_refused = true;
        assert_eq!(reported(&home), (Some(23456), true));
        let mut moved = response(1, vec![]);
        moved.address.ports[2] = 34567;
        assert!(home.apply(&moved));
        assert_eq!(reported(&home), (Some(34567), true));

        home.busy_ports = vec![34567];
        assert_eq!(reported(&home), (None, true));
        home.busy_ports.clear();
        home.unauthorized();
        assert_eq!(reported(&home), (None, false), "it is closed");
        assert!(home.apply(&moved));
        home.router_refused = false;
        assert_eq!(reported(&home), (Some(443), false));
    }

    /// Ask the listener as the outside check would
    async fn ask(port: u16, host: &str, path: &str) -> Option<String> {
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let client = reqwest::Client::builder()
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .resolve(host, address)
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let response = client
            .get(format!("https://{host}:{port}{path}"))
            .send()
            .await
            .ok()?;
        assert!(response.status().is_success());
        let body: serde_json::Value = response.json().await.unwrap();
        Some(body["signature"].as_str().unwrap().to_string())
    }

    /// Fails if: the HTTPS listener does not answer the check with a valid
    /// signature, or answers when the server would not.
    #[tokio::test]
    async fn the_listener_answers_the_check() {
        let home = Arc::new(Mutex::new(linked()));
        let listener = SimListener::start(home.clone()).await;
        let port = listener.port();
        // Its own port is the one the listener has
        let mut answer = naming_key_of(&home.lock().unwrap(), response(1, vec![]));
        answer.address.observed_ip = Some("127.0.0.1".to_string());
        answer.address.ports[2] = port.into();
        home.lock().unwrap().busy_ports = vec![443, 8443];
        assert!(home.lock().unwrap().apply(&answer));

        let path = format!("{CHECK_PATH}?nonce=abc&address=127.0.0.1:{port}");
        let signature = ask(port, HOST, &path).await.unwrap();
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        assert!(keys::verify(
            &home.lock().unwrap().public_key(),
            &keys::check_message("server", HOST, address, "abc"),
            &signature
        ));

        assert_eq!(ask(port, "other.sloga.tv", &path).await, None);
        assert_eq!(ask(port, HOST, "/web/index.html").await, None);

        home.lock().unwrap().switch_off();
        assert_eq!(ask(port, HOST, &path).await, None);
        home.lock().unwrap().switch_on();
        assert_eq!(ask(port, HOST, &path).await, None, "no check-in yet");
        assert!(home.lock().unwrap().apply(&answer));
        assert!(ask(port, HOST, &path).await.is_some());
    }
}
