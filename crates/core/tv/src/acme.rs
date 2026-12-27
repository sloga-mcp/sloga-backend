//! Certificates for the host names of home servers
//!
//! A server makes its own key and sends only a signing request. Sloga proves
//! the name in DNS and passes the request on, so the private key never leaves
//! the home. What comes back is used only if it is for exactly that name and
//! that key.
//!
//! The account key and the proofs never appear in an error, a log line or
//! `Debug` output.

use std::{
    fmt,
    future::Future,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use async_trait::async_trait;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use bytes::Bytes;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse,
    CertificateIdentifier, ChallengeType, HttpClient, Identifier, NewOrder, Order, OrderStatus,
    Problem, RetryPolicy,
};
use rand::{rngs::OsRng, Rng};
use reqwest::{redirect, Client, ClientBuilder};
use revolt_config::FeaturesTv;
use serde_json::Value;
use tokio::time::{sleep, timeout};
use x509_parser::{
    certificate::X509Certificate,
    extensions::{GeneralName, ParsedExtension},
    pem::Pem,
};

use crate::{
    csr::check_csr,
    dns::{DnsError, DnsProvider, ServerHost},
};

/// Longest one request to the authority takes
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest an order may take, without the wait for DNS
const ORDER_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Longest wait for DNS, whatever the settings say
const MAX_SETTLE: Duration = Duration::from_secs(2 * 60);
/// How often removing a proof is tried
const CLEAR_TRIES: usize = 3;
/// Largest answer of the authority read, and largest chain accepted
const MAX_ANSWER: usize = 128 * 1024;
/// Most certificates in a chain
const MAX_CHAIN: usize = 10;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// A signing request that is right for its server
pub struct CertRequest {
    host: ServerHost,
    /// DER
    csr: Vec<u8>,
    /// Public key, base64 of its DER form
    spki: String,
    /// The certificate this one takes the place of
    replaces: Option<CertificateIdentifier<'static>>,
}

impl CertRequest {
    /// Check a stored request (base64) once more: for exactly `host`, with the
    /// key that has this fingerprint, signed by that key. `previous` is the
    /// chain in use, if there is one.
    pub fn new(
        host: ServerHost,
        csr: &str,
        fingerprint: &str,
        previous: Option<&str>,
    ) -> Option<Self> {
        let info = check_csr(csr, host.as_str()).ok()?;
        if info.fingerprint != fingerprint {
            return None;
        }

        Some(Self {
            host,
            csr: STANDARD.decode(csr).ok()?,
            spki: info.spki,
            replaces: previous.and_then(certificate_id),
        })
    }

    pub fn host(&self) -> &ServerHost {
        &self.host
    }

    /// Whether it takes the place of a certificate the authority can recognize
    pub fn is_renewal(&self) -> bool {
        self.replaces.is_some()
    }
}

/// Why there is no certificate
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueError {
    /// The account or the address of the authority cannot be used
    Settings,
    /// The authority said no, with the name of the problem if it gave one
    Refused(Option<String>),
    /// The authority's limit is reached
    RateLimited,
    /// No answer, or none that could be read
    Unreachable,
    /// It took too long
    Timeout,
    /// The proof could not be put in DNS
    Dns(DnsError),
    /// The gate was closed when it was time to order the certificate
    Withheld,
}

impl fmt::Display for IssueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Settings => f.write_str("the certificate settings cannot be used"),
            Self::Refused(None) => f.write_str("the authority refused"),
            Self::Refused(Some(problem)) => write!(f, "the authority refused: {problem}"),
            Self::RateLimited => f.write_str("the authority's limit is reached"),
            Self::Unreachable => f.write_str("the authority did not answer"),
            Self::Timeout => f.write_str("the order took too long"),
            Self::Dns(error) => write!(f, "no proof: {error}"),
            Self::Withheld => f.write_str("the order was called off"),
        }
    }
}

impl std::error::Error for IssueError {}

impl From<DnsError> for IssueError {
    fn from(error: DnsError) -> Self {
        Self::Dns(error)
    }
}

impl From<instant_acme::Error> for IssueError {
    /// Keeps the kind only: the texts can hold parts of a request
    fn from(error: instant_acme::Error) -> Self {
        match error {
            instant_acme::Error::Api(problem) => refusal(&problem),
            instant_acme::Error::Crypto | instant_acme::Error::KeyRejected => Self::Settings,
            instant_acme::Error::Timeout(_) => Self::Timeout,
            _ => Self::Unreachable,
        }
    }
}

fn refusal(problem: &Problem) -> IssueError {
    let name = problem
        .r#type
        .as_deref()
        .and_then(|kind| kind.strip_prefix("urn:ietf:params:acme:error:"))
        .filter(|name| name.len() <= 40 && name.bytes().all(|b| b.is_ascii_alphanumeric()));

    match name {
        Some("rateLimited") => IssueError::RateLimited,
        name => IssueError::Refused(name.map(str::to_string)),
    }
}

/// What came of an order
pub struct IssueOutcome {
    /// The chain as PEM, not checked yet: see [`read_chain`]
    pub result: Result<String, IssueError>,
    /// The certificate was ordered, so there may be one even after an error
    pub finalized: bool,
    /// The proof is still in DNS
    pub proof_left: bool,
}

/// Asked once, right before the step that makes the authority issue
#[async_trait]
pub trait IssueGate: Send + Sync {
    /// `renewal`: the authority took the order as the renewal of a certificate.
    /// Any other one is a new certificate to it, also when it was meant as a
    /// renewal.
    async fn may_finalize(&self, renewal: bool) -> bool;
}

/// A certificate authority
#[async_trait]
pub trait CertIssuer: Send + Sync {
    /// Prove the name and order the certificate. The proof is taken out of DNS
    /// again in every case.
    async fn issue(
        &self,
        request: &CertRequest,
        dns: &dyn DnsProvider,
        gate: &dyn IssueGate,
    ) -> IssueOutcome;

    /// When the authority wants this certificate renewed: first and last
    /// moment, unix ms
    async fn renewal_window(&self, chain: &str) -> Result<(i64, i64), IssueError>;
}

/// An authority that speaks ACME, with proofs in DNS
pub struct AcmeIssuer {
    client: Http,
    /// Holds the account's private key
    credentials: Value,
    settle: Duration,
    /// How often the state of an order is asked for
    pace: RetryPolicy,
    order_timeout: Duration,
    /// Wait between two tries to remove a proof
    clear_pause: Duration,
}

impl fmt::Debug for AcmeIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcmeIssuer").finish_non_exhaustive()
    }
}

impl AcmeIssuer {
    /// Use the authority and the account in these settings, over HTTPS only
    pub fn new(cfg: &FeaturesTv) -> Result<Self, IssueError> {
        Self::with_client(cfg, Http::https_only())
    }

    pub(crate) fn with_client(cfg: &FeaturesTv, client: ClientBuilder) -> Result<Self, IssueError> {
        if !cfg.acme_configured() {
            return Err(IssueError::Settings);
        }

        // The account may name the authority it was made at. It has to be the
        // one in the settings.
        let mut credentials: Value =
            serde_json::from_str(&cfg.acme_credentials).map_err(|_| IssueError::Settings)?;
        let fields = credentials.as_object_mut().ok_or(IssueError::Settings)?;
        fields.remove("urls");
        let directory = fields
            .insert("directory".to_string(), cfg.acme_directory.clone().into())
            .filter(|named| !named.is_null());
        if directory.is_some_and(|named| named != cfg.acme_directory.as_str()) {
            return Err(IssueError::Settings);
        }
        let _ = read_credentials(&credentials)?;

        Ok(Self {
            client: Http::new(client)?,
            credentials,
            settle: Duration::from_secs(cfg.dns_settle_secs).min(MAX_SETTLE),
            pace: RetryPolicy::new()
                .initial_delay(Duration::from_secs(2))
                .backoff(1.5)
                .timeout(Duration::from_secs(2 * 60)),
            order_timeout: ORDER_TIMEOUT,
            clear_pause: Duration::from_secs(2),
        })
    }

    pub(crate) async fn account(&self) -> Result<Account, IssueError> {
        Ok(Account::builder_with_http(Box::new(self.client.clone()))
            .from_credentials(read_credentials(&self.credentials)?)
            .await?)
    }

    /// Everything from the order to the chain
    async fn order(
        &self,
        request: &CertRequest,
        dns: &dyn DnsProvider,
        gate: &dyn IssueGate,
        progress: &Progress,
    ) -> Result<String, IssueError> {
        let account = self.account().await?;
        let names = [Identifier::Dns(request.host.as_str().to_string())];
        let (mut order, renewal) = new_order(&account, &names, request.replaces.as_ref()).await?;

        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization?;
            let named = authorization.identifier();
            if *named.identifier != names[0] || named.wildcard {
                return Err(IssueError::Refused(None));
            }
            match authorization.status {
                // Still good from an earlier order
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                _ => return Err(IssueError::Refused(None)),
            }

            let mut challenge = authorization
                .challenge(ChallengeType::Dns01)
                .ok_or(IssueError::Refused(None))?;
            progress.proof.store(true, Ordering::SeqCst);
            // One may be left from an order that was cut off
            dns.clear_txt(&request.host).await?;
            dns.add_txt(&request.host, &challenge.key_authorization().dns_value())
                .await?;
            sleep(self.settle).await;
            challenge.set_ready().await?;
        }

        if order.poll_ready(&self.pace).await? != OrderStatus::Ready {
            return Err(IssueError::Refused(None));
        }
        if !gate.may_finalize(renewal).await {
            return Err(IssueError::Withheld);
        }

        progress.finalized.store(true, Ordering::SeqCst);
        order.finalize_csr(&request.csr).await?;
        Ok(order.poll_certificate(&self.pace).await?)
    }

    /// Whether the proof is gone
    async fn clear_proof(&self, dns: &dyn DnsProvider, host: &ServerHost) -> bool {
        for attempt in 0..CLEAR_TRIES {
            if attempt > 0 {
                sleep(self.clear_pause).await;
            }
            if dns.clear_txt(host).await.is_ok() {
                return true;
            }
        }
        false
    }
}

/// How far an order got, also when it was cut off
#[derive(Default)]
struct Progress {
    proof: AtomicBool,
    finalized: AtomicBool,
}

#[async_trait]
impl CertIssuer for AcmeIssuer {
    async fn issue(
        &self,
        request: &CertRequest,
        dns: &dyn DnsProvider,
        gate: &dyn IssueGate,
    ) -> IssueOutcome {
        let progress = Progress::default();
        let result = timeout(
            self.order_timeout + self.settle,
            self.order(request, dns, gate, &progress),
        )
        .await
        .unwrap_or(Err(IssueError::Timeout));

        IssueOutcome {
            result,
            finalized: progress.finalized.load(Ordering::SeqCst),
            proof_left: progress.proof.load(Ordering::SeqCst)
                && !self.clear_proof(dns, &request.host).await,
        }
    }

    async fn renewal_window(&self, chain: &str) -> Result<(i64, i64), IssueError> {
        let id = certificate_id(chain).ok_or(IssueError::Refused(None))?;
        let account = self.account().await?;
        let (info, _) = timeout(self.order_timeout, account.renewal_info(&id))
            .await
            .map_err(|_| IssueError::Timeout)??;

        let window = info.suggested_window;
        Ok((
            window.start.unix_timestamp().saturating_mul(1000),
            window.end.unix_timestamp().saturating_mul(1000),
        ))
    }
}

/// The error is not passed on: it can quote the text it was made from
fn read_credentials(credentials: &Value) -> Result<AccountCredentials, IssueError> {
    serde_json::from_value(credentials.clone()).map_err(|_| IssueError::Settings)
}

/// Place an order, and say whether it is a renewal to the authority. If that is
/// not accepted, a plain one is placed.
async fn new_order(
    account: &Account,
    names: &[Identifier],
    replaces: Option<&CertificateIdentifier<'static>>,
) -> Result<(Order, bool), IssueError> {
    if let Some(replaces) = replaces {
        let order = NewOrder::new(names).replaces(replaces.clone());
        match account.new_order(&order).await.map_err(IssueError::from) {
            Ok(order) => return Ok((order, true)),
            Err(IssueError::RateLimited) => return Err(IssueError::RateLimited),
            Err(_) => {}
        }
    }

    let order = account.new_order(&NewOrder::new(names)).await?;
    Ok((order, false))
}

/// The requests of the ACME client, sent with the web client used everywhere
/// else. It brings its own TLS provider, so none has to be set for the process.
#[derive(Clone)]
pub(crate) struct Http(Client);

impl Http {
    /// A client that refuses open connections
    pub(crate) fn https_only() -> ClientBuilder {
        Client::builder().https_only(true)
    }

    pub(crate) fn new(client: ClientBuilder) -> Result<Self, IssueError> {
        client
            .timeout(REQUEST_TIMEOUT)
            .redirect(redirect::Policy::none())
            .build()
            .map(Self)
            .map_err(|_| IssueError::Settings)
    }
}

impl HttpClient for Http {
    fn request(
        &self,
        request: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        fn failed(error: reqwest::Error) -> instant_acme::Error {
            instant_acme::Error::Other(Box::new(error))
        }

        let client = self.0.clone();
        Box::pin(async move {
            let request = reqwest::Request::try_from(request.map(reqwest::Body::wrap));
            let mut response = client
                .execute(request.map_err(failed)?)
                .await
                .map_err(failed)?;

            let mut body = vec![];
            while let Some(chunk) = response.chunk().await.map_err(failed)? {
                if body.len() + chunk.len() > MAX_ANSWER {
                    return Err(instant_acme::Error::Str("a shorter answer"));
                }
                body.extend_from_slice(&chunk);
            }

            let (parts, _) = http::Response::<reqwest::Body>::from(response).into_parts();
            Ok(BytesResponse {
                parts,
                body: Box::new(Bytes::from(body)),
            })
        })
    }
}

/// What a certificate says about itself
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainInfo {
    /// Lowercase hex
    pub serial: String,
    /// Unix ms
    pub not_before: i64,
    /// Unix ms
    pub not_after: i64,
}

/// Read a chain (PEM), `None` unless its first certificate can be used by the
/// server that sent `request`: exactly its name, its key, and valid at `now`
pub fn read_chain(chain: &str, request: &CertRequest, now: i64) -> Option<ChainInfo> {
    if chain.len() > MAX_ANSWER {
        return None;
    }

    let blocks: Vec<Pem> = Pem::iter_from_buffer(chain.as_bytes())
        .collect::<Result<_, _>>()
        .ok()?;
    // Certificates only, and all of them readable
    if blocks.len() > MAX_CHAIN
        || !blocks
            .iter()
            .all(|block| block.label == "CERTIFICATE" && block.parse_x509().is_ok())
    {
        return None;
    }

    let leaf = blocks.first()?.parse_x509().ok()?;
    let host = request.host.as_str();
    let names = leaf.subject_alternative_name().ok()??;
    let only_name = matches!(names.value.general_names.as_slice(),
        [GeneralName::DNSName(name)] if *name == host);
    let same_subject = leaf
        .subject()
        .iter_common_name()
        .all(|name| name.as_str().is_ok_and(|name| name == host));
    let own_key = STANDARD.encode(leaf.public_key().raw) == request.spki;
    if !only_name || !same_subject || !own_key || leaf.is_ca() {
        return None;
    }

    let info = info(&leaf);
    (info.not_before <= now.saturating_add(DAY_MS) && now < info.not_after).then_some(info)
}

fn info(leaf: &X509Certificate<'_>) -> ChainInfo {
    let ms = |seconds: i64| seconds.saturating_mul(1000);
    ChainInfo {
        serial: leaf
            .raw_serial()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        not_before: ms(leaf.validity().not_before.timestamp()),
        not_after: ms(leaf.validity().not_after.timestamp()),
    }
}

/// From when to when the first certificate of a stored chain is valid, unix ms
pub fn validity(chain: &str) -> Option<(i64, i64)> {
    let block = Pem::iter_from_buffer(chain.as_bytes()).next()?.ok()?;
    let info = info(&block.parse_x509().ok()?);
    Some((info.not_before, info.not_after))
}

/// How the authority knows the first certificate of a chain
fn certificate_id(chain: &str) -> Option<CertificateIdentifier<'static>> {
    let block = Pem::iter_from_buffer(chain.as_bytes()).next()?.ok()?;
    let leaf = block.parse_x509().ok()?;
    let issuer =
        leaf.iter_extensions()
            .find_map(|extension| match extension.parsed_extension() {
                ParsedExtension::AuthorityKeyIdentifier(id) => id.key_identifier.as_ref(),
                _ => None,
            })?;

    Some(CertificateIdentifier {
        authority_key_identifier: URL_SAFE_NO_PAD.encode(issuer.0).into(),
        serial: URL_SAFE_NO_PAD.encode(leaf.raw_serial()).into(),
    })
}

/// When to renew a certificate that is valid from `not_before` to `not_after`
///
/// Somewhere in the window the authority asks for, so that not everybody comes
/// at once; a time that was picked before is kept while it is in there.
/// Without a window after two thirds of its life. Never in its last sixth. All
/// times are unix ms.
pub fn renewal_time(
    (not_before, not_after): (i64, i64),
    window: Option<(i64, i64)>,
    picked: Option<i64>,
) -> i64 {
    let life = not_after.saturating_sub(not_before).max(0);
    let time = match window {
        Some((start, end)) if start <= end => picked
            .filter(|time| (start..=end).contains(time))
            .unwrap_or_else(|| OsRng.gen_range(start..=end)),
        _ => picked.unwrap_or(not_after - life / 3),
    };

    time.min(not_after - life / 6)
}

/// An authority in memory that signs real certificates, for tests
#[cfg(feature = "simulator")]
pub struct FakeAuthority {
    key: rcgen::KeyPair,
    params: rcgen::CertificateParams,
}

#[cfg(feature = "simulator")]
impl Default for FakeAuthority {
    fn default() -> Self {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        Self {
            key: rcgen::KeyPair::generate().unwrap(),
            params,
        }
    }
}

#[cfg(feature = "simulator")]
impl FakeAuthority {
    /// A chain for these names and this P-256 key (base64 of its DER form),
    /// valid from `from` to `to` (unix ms)
    pub fn chain(&self, names: &[&str], spki: &str, from: i64, to: i64) -> String {
        /// The point of a P-256 key
        struct Point(Vec<u8>);

        impl rcgen::PublicKeyData for Point {
            fn der_bytes(&self) -> &[u8] {
                &self.0
            }

            fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
                &rcgen::PKCS_ECDSA_P256_SHA256
            }
        }

        let time = |ms: i64| {
            rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(ms.max(0) as u64 / 1000)
        };
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let mut params = rcgen::CertificateParams::new(names).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.not_before = time(from);
        params.not_after = time(to);
        params.serial_number = Some(OsRng.gen::<u64>().into());
        params.use_authority_key_identifier_extension = true;

        let spki = STANDARD.decode(spki).unwrap();
        let point = Point(spki[spki.len() - 65..].to_vec());
        let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
        let leaf = params.signed_by(&point, &issuer).unwrap();
        let root = self.params.self_signed(&self.key).unwrap();
        [leaf, root]
            .iter()
            .map(|certificate| {
                format!(
                    "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                    STANDARD.encode(certificate.der())
                )
            })
            .collect()
    }
}

/// What a [`FakeIssuer`] does with an order
#[cfg(feature = "simulator")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeOrder {
    Issues,
    Refuses,
    /// Fails after the certificate was ordered
    FailsLate,
    ReachedItsLimit,
    /// Issues for somebody else's key
    WrongKey,
    /// Issues for one more name
    WrongName,
    /// Issues, and the proof cannot be removed
    LeavesProof,
    /// Issues, but takes no order as a renewal
    KnowsNoRenewals,
}

/// An authority for tests that needs no network
#[cfg(feature = "simulator")]
pub struct FakeIssuer {
    pub authority: FakeAuthority,
    orders: std::sync::Mutex<Vec<(String, bool)>>,
    behavior: std::sync::Mutex<FakeOrder>,
    window: std::sync::Mutex<Option<(i64, i64)>>,
    windows_asked: std::sync::atomic::AtomicUsize,
    /// How long its certificates are valid
    pub life_ms: i64,
}

#[cfg(feature = "simulator")]
impl Default for FakeIssuer {
    fn default() -> Self {
        Self {
            authority: FakeAuthority::default(),
            orders: Default::default(),
            behavior: std::sync::Mutex::new(FakeOrder::Issues),
            window: Default::default(),
            windows_asked: Default::default(),
            life_ms: 90 * DAY_MS,
        }
    }
}

#[cfg(feature = "simulator")]
impl FakeIssuer {
    /// Do this with every order from now on
    pub fn set(&self, behavior: FakeOrder) {
        *self.behavior.lock().unwrap() = behavior;
    }

    /// The renewal window to answer with, `None` for no answer
    pub fn set_window(&self, window: Option<(i64, i64)>) {
        *self.window.lock().unwrap() = window;
    }

    /// The orders since this was last asked: host, and whether it said which
    /// certificate it replaces
    pub fn take_orders(&self) -> Vec<(String, bool)> {
        std::mem::take(&mut self.orders.lock().unwrap())
    }

    /// How often a renewal window was asked for since this was last asked
    pub fn take_windows_asked(&self) -> usize {
        self.windows_asked.swap(0, Ordering::SeqCst)
    }
}

#[cfg(feature = "simulator")]
#[async_trait]
impl CertIssuer for FakeIssuer {
    async fn issue(
        &self,
        request: &CertRequest,
        dns: &dyn DnsProvider,
        gate: &dyn IssueGate,
    ) -> IssueOutcome {
        let host = request.host.as_str();
        let behavior = *self.behavior.lock().unwrap();
        self.orders
            .lock()
            .unwrap()
            .push((host.to_string(), request.is_renewal()));

        let failed = |error: IssueError| IssueOutcome {
            result: Err(error),
            finalized: false,
            proof_left: false,
        };
        match behavior {
            FakeOrder::Refuses => return failed(IssueError::Refused(None)),
            FakeOrder::ReachedItsLimit => return failed(IssueError::RateLimited),
            _ => {}
        }

        if let Err(error) = dns.add_txt(&request.host, "proof").await {
            return failed(error.into());
        }
        let renewal = request.is_renewal() && behavior != FakeOrder::KnowsNoRenewals;
        let open = gate.may_finalize(renewal).await;
        let proof_left =
            behavior == FakeOrder::LeavesProof || dns.clear_txt(&request.host).await.is_err();
        if !open {
            return IssueOutcome {
                proof_left,
                ..failed(IssueError::Withheld)
            };
        }

        let from = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let to = from + self.life_ms;
        let other_key = || {
            use rcgen::PublicKeyData;
            STANDARD.encode(
                rcgen::KeyPair::generate()
                    .unwrap()
                    .subject_public_key_info(),
            )
        };
        let chain = match behavior {
            FakeOrder::WrongKey => self.authority.chain(&[host], &other_key(), from, to),
            FakeOrder::WrongName => {
                self.authority
                    .chain(&[host, "sloga.tv"], &request.spki, from, to)
            }
            _ => self.authority.chain(&[host], &request.spki, from, to),
        };
        IssueOutcome {
            result: match behavior {
                FakeOrder::FailsLate => Err(IssueError::Unreachable),
                _ => Ok(chain),
            },
            finalized: true,
            proof_left,
        }
    }

    async fn renewal_window(&self, _: &str) -> Result<(i64, i64), IssueError> {
        self.windows_asked.fetch_add(1, Ordering::SeqCst);
        self.window.lock().unwrap().ok_or(IssueError::Unreachable)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::Ipv4Addr,
        sync::{Arc, Mutex},
    };

    use instant_acme::NewAccount;
    use revolt_database::TvServer;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{
        dns::{FakeDns, SetError},
        sim::SimHome,
        testing::{config, server, FakeAnswer, FakeHttp, FakeRequest, OWNER, SERVER},
    };

    const HOST: &str = "abcdefgh.sloga.tv";

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
    }

    fn host() -> ServerHost {
        ServerHost::of(&server(SERVER, OWNER), "sloga.tv").unwrap()
    }

    /// The request of this server, with a certificate to replace or not
    fn request(home: &SimHome, previous: Option<&str>) -> CertRequest {
        let csr = home.certificate_request_for(&[HOST]).csr;
        CertRequest::new(host(), &csr, &home.fingerprint(), previous).unwrap()
    }

    /// A gate that says yes or no and keeps what it was told
    struct Gate {
        open: bool,
        /// For every time it was asked, whether that was for a renewal
        asked: Mutex<Vec<bool>>,
    }

    impl Gate {
        fn new(open: bool) -> Self {
            Self {
                open,
                asked: Mutex::default(),
            }
        }
    }

    #[async_trait]
    impl IssueGate for Gate {
        async fn may_finalize(&self, renewal: bool) -> bool {
            self.asked.lock().unwrap().push(renewal);
            self.open
        }
    }

    /// Fails if: a request for another name or key, or with a broken signature,
    /// can be ordered with.
    #[test]
    fn a_request_is_checked_before_it_is_used() {
        let home = SimHome::new();
        let made = |names: &[&str], fingerprint: &str| {
            let csr = home.certificate_request_for(names).csr;
            CertRequest::new(host(), &csr, fingerprint, None).is_some()
        };
        assert!(made(&[HOST], &home.fingerprint()), "the control");
        assert!(!made(&["other.sloga.tv"], &home.fingerprint()));
        assert!(!made(&[HOST, "sloga.tv"], &home.fingerprint()));
        assert!(!made(&["*.sloga.tv"], &home.fingerprint()));
        assert!(!made(&[HOST], &SimHome::new().fingerprint()));
        assert!(CertRequest::new(host(), "", &home.fingerprint(), None).is_none());
    }

    /// Fails if: a chain is accepted that this server cannot use, or that is
    /// for more than its name.
    #[test]
    fn a_chain_is_read_only_for_its_server() {
        let home = SimHome::new();
        let request = request(&home, None);
        let authority = FakeAuthority::default();
        let now = now();
        let (from, to) = (now - 1000, now + 90 * DAY_MS);
        let key = home.public_key();

        let good = authority.chain(&[HOST], &key, from, to);
        let info = read_chain(&good, &request, now).expect("the control");
        assert_eq!(info.serial.len() % 2, 0);
        assert_eq!(info.not_after, to / 1000 * 1000);
        assert_eq!(validity(&good), Some((info.not_before, info.not_after)));

        let other = SimHome::new().public_key();
        for (what, chain) in [
            ("another key", authority.chain(&[HOST], &other, from, to)),
            (
                "another name",
                authority.chain(&["other.sloga.tv"], &key, from, to),
            ),
            (
                "one more name",
                authority.chain(&[HOST, "sloga.tv"], &key, from, to),
            ),
            (
                "a wildcard",
                authority.chain(&["*.sloga.tv"], &key, from, to),
            ),
            ("no name", authority.chain(&[], &key, from, to)),
            (
                "over",
                authority.chain(&[HOST], &key, from - 90 * DAY_MS, now - 1000),
            ),
            (
                "not yet",
                authority.chain(&[HOST], &key, now + 2 * DAY_MS, to),
            ),
            ("nothing", String::new()),
            ("cut off", good[..good.len() - 40].to_string()),
            (
                "a key in it",
                format!("{good}-----BEGIN {0}-----\nAAAA\n-----END {0}-----\n", "PRIVATE KEY"),
            ),
            ("too many", good.repeat(6)),
            ("too long", format!("{good}{}", " ".repeat(MAX_ANSWER))),
        ] {
            assert_eq!(read_chain(&chain, &request, now), None, "{what}");
        }

        // The order counts: the first one is the server's
        let root_first: Vec<&str> = good
            .split_inclusive("-----END CERTIFICATE-----\n")
            .collect();
        let turned = format!("{}{}", root_first[1], root_first[0]);
        assert_eq!(read_chain(&turned, &request, now), None);
    }

    /// Fails if: a certificate is renewed outside the window it should be, all
    /// at the same moment, or so late that a failure costs it.
    #[test]
    fn the_renewal_comes_in_time() {
        let valid = (0, 90 * DAY_MS);
        assert_eq!(renewal_time(valid, None, None), 60 * DAY_MS);
        assert_eq!(renewal_time(valid, None, Some(7)), 7);

        let window = Some((50 * DAY_MS, 52 * DAY_MS));
        let times: std::collections::HashSet<i64> =
            (0..20).map(|_| renewal_time(valid, window, None)).collect();
        assert!(times.len() > 1);
        assert!(times
            .iter()
            .all(|time| (50 * DAY_MS..=52 * DAY_MS).contains(time)));

        // Kept while it fits, picked again when it no longer does
        assert_eq!(renewal_time(valid, window, Some(51 * DAY_MS)), 51 * DAY_MS);
        assert_ne!(renewal_time(valid, window, Some(60 * DAY_MS)), 60 * DAY_MS);
        // At once, when the authority withdraws a certificate
        assert!(renewal_time(valid, Some((1, 2)), Some(60 * DAY_MS)) <= 2);

        // Too late, or turned around
        let late = Some((100 * DAY_MS, 200 * DAY_MS));
        assert_eq!(renewal_time(valid, late, None), 75 * DAY_MS);
        assert_eq!(renewal_time(valid, Some((9, 3)), None), 60 * DAY_MS);
    }

    // --- An authority on this computer ---

    /// What the fake authority does
    #[derive(Default)]
    struct Mode {
        proof_fails: bool,
        never_ready: bool,
        finalize_fails: bool,
        rate_limited: bool,
        refuses_replacing: bool,
        other_name: bool,
    }

    #[derive(Default)]
    struct Authority {
        mode: Mode,
        /// Method and path of every request
        requests: Vec<String>,
        /// Payload of every order
        orders: Vec<Value>,
        /// The requests it issued for, base64url
        issued: Vec<String>,
        /// Thumbprint of the account's key
        thumbprint: String,
        ready: bool,
        chain: Option<String>,
        issuer: FakeAuthority,
    }

    impl Authority {
        fn problem(status: u16, name: &str) -> FakeAnswer {
            FakeAnswer::json(
                status,
                json!({
                    "type": format!("urn:ietf:params:acme:error:{name}"),
                    "detail": "secret detail 9.8.7.6",
                }),
            )
        }

        fn state(&self, base: &str) -> Value {
            let status = match (&self.chain, self.ready) {
                (Some(_), _) => "valid",
                (None, true) => "ready",
                (None, false) => "pending",
            };
            let mut state = json!({
                "status": status,
                "identifiers": [{ "type": "dns", "value": HOST }],
                "authorizations": [format!("{base}/authorization")],
                "finalize": format!("{base}/finalize"),
            });
            if self.chain.is_some() {
                state["certificate"] = format!("{base}/certificate").into();
            }
            if let Some(replaces) = self.orders.last().and_then(|order| order.get("replaces")) {
                state["replaces"] = replaces.clone();
            }
            state
        }

        fn serve(&mut self, request: FakeRequest, dns: &FakeDns) -> FakeAnswer {
            let base = request.base.clone();
            self.requests
                .push(format!("{} {}", request.method, request.path));
            let payload = || -> Value {
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                let payload = URL_SAFE_NO_PAD
                    .decode(body["payload"].as_str().unwrap())
                    .unwrap();
                serde_json::from_slice(&payload).unwrap_or_default()
            };

            let answer = match request.path.as_str() {
                "/directory" => FakeAnswer::json(
                    200,
                    json!({
                        "newNonce": format!("{base}/nonce"),
                        "newAccount": format!("{base}/account"),
                        "newOrder": format!("{base}/order"),
                        "renewalInfo": format!("{base}/renewal"),
                    }),
                ),
                "/nonce" => FakeAnswer::text(200, ""),
                "/account" => {
                    FakeAnswer::json(201, json!({})).with("location", format!("{base}/account/1"))
                }
                "/order" => {
                    if self.mode.rate_limited {
                        return Self::problem(429, "rateLimited");
                    }
                    let order = payload();
                    if self.mode.refuses_replacing && order.get("replaces").is_some() {
                        return Self::problem(409, "alreadyReplaced");
                    }
                    self.orders.push(order);
                    self.ready = false;
                    self.chain = None;
                    FakeAnswer::json(201, self.state(&base))
                        .with("location", format!("{base}/order/1"))
                }
                "/order/1" => FakeAnswer::json(200, self.state(&base)),
                "/authorization" => {
                    let name = match self.mode.other_name {
                        true => "sloga.tv",
                        false => HOST,
                    };
                    FakeAnswer::json(
                        200,
                        json!({
                            "identifier": { "type": "dns", "value": name },
                            "status": "pending",
                            "challenges": [
                                { "type": "http-01", "url": format!("{base}/no"), "token": "no",
                                  "status": "pending" },
                                { "type": "dns-01", "url": format!("{base}/challenge"),
                                  "token": "token-1", "status": "pending" },
                            ],
                        }),
                    )
                }
                "/challenge" => {
                    let proof = URL_SAFE_NO_PAD
                        .encode(Sha256::digest(format!("token-1.{}", self.thumbprint)));
                    assert_eq!(dns.proofs(HOST), [proof]);
                    if self.mode.proof_fails {
                        return Self::problem(403, "unauthorized");
                    }
                    self.ready = !self.mode.never_ready;
                    FakeAnswer::json(
                        200,
                        json!({ "type": "dns-01", "url": format!("{base}/challenge"),
                                "token": "token-1", "status": "processing" }),
                    )
                }
                "/finalize" => {
                    assert!(self.ready);
                    self.issued
                        .push(payload()["csr"].as_str().unwrap().to_string());
                    if self.mode.finalize_fails {
                        return Self::problem(500, "serverInternal");
                    }
                    let csr = URL_SAFE_NO_PAD.decode(self.issued.last().unwrap()).unwrap();
                    let key = check_csr(&STANDARD.encode(csr), HOST).unwrap().spki;
                    let now = now();
                    self.chain =
                        Some(
                            self.issuer
                                .chain(&[HOST], &key, now - 1000, now + 90 * DAY_MS),
                        );
                    FakeAnswer::json(200, self.state(&base))
                }
                "/certificate" => FakeAnswer::text(200, self.chain.as_ref().unwrap()),
                path if path.starts_with("/renewal/") => FakeAnswer::json(
                    200,
                    json!({ "suggestedWindow": {
                        "start": "2030-01-01T00:00:00Z",
                        "end": "2030-01-02T00:00:00Z",
                    } }),
                )
                .with("retry-after", "21600".to_string()),
                other => panic!("{other} was not expected"),
            };
            answer.with("replay-nonce", format!("nonce{}", self.requests.len()))
        }
    }

    struct Setup {
        authority: Arc<Mutex<Authority>>,
        dns: Arc<FakeDns>,
        issuer: AcmeIssuer,
        cfg: FeaturesTv,
        _http: FakeHttp,
    }

    /// An authority in this mode, an account there, and an empty zone
    async fn setup(mode: Mode) -> Setup {
        let authority = Arc::new(Mutex::new(Authority {
            mode,
            ..Default::default()
        }));
        let dns = Arc::new(FakeDns::default());
        let (served, zone) = (authority.clone(), dns.clone());
        let http =
            FakeHttp::start(move |request| served.lock().unwrap().serve(request, &zone)).await;

        let client = Http(Client::builder().no_proxy().build().unwrap());
        let (account, credentials) = Account::builder_with_http(Box::new(client))
            .create(
                &NewAccount {
                    contact: &[],
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                format!("{}/directory", http.url),
                None,
            )
            .await
            .unwrap();
        {
            let mut authority = authority.lock().unwrap();
            authority.thumbprint = account.key_thumbprint().to_string();
            authority.requests.clear();
        }

        let cfg = FeaturesTv {
            acme_directory: format!("{}/directory", http.url),
            acme_credentials: serde_json::to_string(&credentials).unwrap(),
            dns_settle_secs: 0,
            ..config()
        };
        let mut issuer = AcmeIssuer::with_client(&cfg, Client::builder().no_proxy()).unwrap();
        issuer.pace = RetryPolicy::new()
            .initial_delay(Duration::from_millis(5))
            .timeout(Duration::from_millis(300));
        issuer.clear_pause = Duration::from_millis(5);
        Setup {
            authority,
            dns,
            issuer,
            cfg,
            _http: http,
        }
    }

    /// Fails if: the certificate is not for the request that was sent, the gate
    /// is not asked, or a proof stays behind.
    #[tokio::test]
    async fn a_certificate_is_ordered_with_the_servers_own_request() {
        let setup = setup(Mode::default()).await;
        let home = SimHome::new();
        let request = request(&home, None);
        let gate = Gate::new(true);

        let outcome = setup.issuer.issue(&request, &*setup.dns, &gate).await;
        let chain = outcome.result.unwrap();
        assert!(read_chain(&chain, &request, now()).is_some());
        assert!(outcome.finalized && !outcome.proof_left);
        assert_eq!(*gate.asked.lock().unwrap(), [false]);

        assert!(setup.dns.proofs(HOST).is_empty());
        assert_eq!(
            setup.dns.take_calls(),
            ["clear_txt", "add_txt", "clear_txt"].map(|what| format!("{what} {HOST}"))
        );
        let authority = setup.authority.lock().unwrap();
        assert_eq!(authority.issued, [URL_SAFE_NO_PAD.encode(&request.csr)]);
        assert_eq!(
            authority.orders,
            [json!({ "identifiers": [{ "type": "dns", "value": HOST }] })]
        );
    }

    /// Fails if: a certificate is ordered although the gate is closed.
    #[tokio::test]
    async fn a_closed_gate_stops_the_order() {
        let setup = setup(Mode::default()).await;
        let gate = Gate::new(false);
        let outcome = setup
            .issuer
            .issue(&request(&SimHome::new(), None), &*setup.dns, &gate)
            .await;
        assert_eq!(outcome.result, Err(IssueError::Withheld));
        assert!(!outcome.finalized && !outcome.proof_left);
        assert!(setup.authority.lock().unwrap().issued.is_empty());
        assert!(setup.dns.proofs(HOST).is_empty());
    }

    /// Fails if: an order that fails at any step leaves its proof behind, does
    /// not say whether a certificate may exist, or tells more than the kind.
    #[tokio::test]
    async fn a_failed_order_is_cleaned_up() {
        let named = |name: &str| IssueError::Refused(Some(name.to_string()));
        for (mode, error, finalized) in [
            (
                Mode {
                    proof_fails: true,
                    ..Default::default()
                },
                named("unauthorized"),
                false,
            ),
            (
                Mode {
                    never_ready: true,
                    ..Default::default()
                },
                IssueError::Timeout,
                false,
            ),
            (
                Mode {
                    finalize_fails: true,
                    ..Default::default()
                },
                named("serverInternal"),
                true,
            ),
            (
                Mode {
                    rate_limited: true,
                    ..Default::default()
                },
                IssueError::RateLimited,
                false,
            ),
            (
                Mode {
                    other_name: true,
                    ..Default::default()
                },
                IssueError::Refused(None),
                false,
            ),
        ] {
            let setup = setup(mode).await;
            let outcome = setup
                .issuer
                .issue(
                    &request(&SimHome::new(), None),
                    &*setup.dns,
                    &Gate::new(true),
                )
                .await;
            let text = outcome.result.as_ref().unwrap_err().to_string();
            assert!(!text.contains("9.8.7.6"), "{text}");
            assert_eq!(outcome.result, Err(error.clone()));
            assert_eq!(outcome.finalized, finalized, "{error}");
            assert!(!outcome.proof_left);
            assert!(setup.dns.proofs(HOST).is_empty(), "{error}");
        }
    }

    /// Fails if: an order that hangs is not given up, or is given up without
    /// removing the proof.
    #[tokio::test]
    async fn an_order_that_hangs_is_given_up() {
        let mut setup = setup(Mode {
            never_ready: true,
            ..Default::default()
        })
        .await;
        setup.issuer.pace = RetryPolicy::new()
            .initial_delay(Duration::from_secs(60))
            .timeout(Duration::from_secs(600));
        setup.issuer.order_timeout = Duration::from_millis(500);
        let outcome = setup
            .issuer
            .issue(
                &request(&SimHome::new(), None),
                &*setup.dns,
                &Gate::new(true),
            )
            .await;
        assert_eq!(outcome.result, Err(IssueError::Timeout));
        assert!(!outcome.proof_left);
        assert!(setup.dns.proofs(HOST).is_empty());
        assert_eq!(setup.dns.take_calls().len(), 3);
    }

    /// Writes proofs and then stops working
    struct Stubborn(FakeDns);

    #[async_trait]
    impl DnsProvider for Stubborn {
        async fn set_a(&self, host: &ServerHost, ip: Ipv4Addr) -> Result<(), SetError> {
            self.0.set_a(host, ip).await
        }
        async fn clear_a(&self, host: &ServerHost) -> Result<(), DnsError> {
            self.0.clear_a(host).await
        }
        async fn add_txt(&self, host: &ServerHost, value: &str) -> Result<(), DnsError> {
            let result = self.0.add_txt(host, value).await;
            self.0.fail(host.as_str(), true);
            result
        }
        async fn clear_txt(&self, host: &ServerHost) -> Result<(), DnsError> {
            self.0.clear_txt(host).await
        }
    }

    /// Fails if: a proof that could not be removed goes unmentioned, or the
    /// order goes on without one.
    #[tokio::test]
    async fn a_proof_that_stays_is_reported() {
        let setup = setup(Mode::default()).await;
        let dns = Stubborn(FakeDns::default());
        let request = request(&SimHome::new(), None);
        // The authority reads the other zone, which gets the same proof
        let outcome = setup
            .issuer
            .issue(&request, &Both(&dns, &setup.dns), &Gate::new(true))
            .await;
        assert!(outcome.result.is_ok());
        assert!(outcome.proof_left);
        assert_eq!(dns.0.take_calls().len(), 2 + CLEAR_TRIES);

        // Without a proof the authority is not even told to look
        setup.dns.fail(HOST, true);
        setup.authority.lock().unwrap().requests.clear();
        let outcome = setup
            .issuer
            .issue(&request, &*setup.dns, &Gate::new(true))
            .await;
        assert_eq!(outcome.result, Err(IssueError::Dns(DnsError::Unreachable)));
        assert!(!setup
            .authority
            .lock()
            .unwrap()
            .requests
            .contains(&"POST /challenge".to_string()));
    }

    /// Writes to two zones; the first one decides
    struct Both<'a>(&'a Stubborn, &'a FakeDns);

    #[async_trait]
    impl DnsProvider for Both<'_> {
        async fn set_a(&self, _: &ServerHost, _: Ipv4Addr) -> Result<(), SetError> {
            unreachable!()
        }
        async fn clear_a(&self, _: &ServerHost) -> Result<(), DnsError> {
            unreachable!()
        }
        async fn add_txt(&self, host: &ServerHost, value: &str) -> Result<(), DnsError> {
            self.1.add_txt(host, value).await?;
            self.0.add_txt(host, value).await
        }
        async fn clear_txt(&self, host: &ServerHost) -> Result<(), DnsError> {
            self.1.clear_txt(host).await?;
            self.0.clear_txt(host).await
        }
    }

    /// Fails if: a renewal does not say which certificate it replaces, fails
    /// because the authority does not take it as one, or passes for one then.
    #[tokio::test]
    async fn a_renewal_says_what_it_replaces() {
        let setup = setup(Mode::default()).await;
        let home = SimHome::new();
        let first = setup
            .issuer
            .issue(&request(&home, None), &*setup.dns, &Gate::new(true))
            .await
            .result
            .unwrap();

        let renewal = request(&home, Some(&first));
        assert!(renewal.is_renewal());
        let id = renewal.replaces.as_ref().unwrap().to_string();
        for refuses in [false, true] {
            {
                let mut authority = setup.authority.lock().unwrap();
                authority.orders.clear();
                authority.mode.refuses_replacing = refuses;
            }
            let gate = Gate::new(true);
            let outcome = setup.issuer.issue(&renewal, &*setup.dns, &gate).await;
            assert!(outcome.result.is_ok());
            assert_eq!(*gate.asked.lock().unwrap(), [!refuses]);
            let authority = setup.authority.lock().unwrap();
            assert_eq!(authority.orders.len(), 1);
            let sent = authority.orders[0].get("replaces").cloned();
            assert_eq!(sent, (!refuses).then(|| Value::from(id.clone())));
        }

        let window = setup.issuer.renewal_window(&first).await.unwrap();
        assert_eq!(window, (1_893_456_000_000, 1_893_542_400_000));
        let authority = setup.authority.lock().unwrap();
        assert_eq!(
            authority.requests.last(),
            Some(&format!("GET /renewal/{id}"))
        );
    }

    /// Fails if: a reached limit is answered with another order.
    #[tokio::test]
    async fn a_reached_limit_ends_it() {
        let setup = setup(Mode::default()).await;
        let home = SimHome::new();
        let first = setup
            .issuer
            .issue(&request(&home, None), &*setup.dns, &Gate::new(true))
            .await
            .result
            .unwrap();
        {
            let mut authority = setup.authority.lock().unwrap();
            authority.mode.rate_limited = true;
            authority.requests.clear();
        }
        let outcome = setup
            .issuer
            .issue(&request(&home, Some(&first)), &*setup.dns, &Gate::new(true))
            .await;
        assert_eq!(outcome.result, Err(IssueError::RateLimited));
        let authority = setup.authority.lock().unwrap();
        let orders = authority
            .requests
            .iter()
            .filter(|request| *request == "POST /order");
        assert_eq!(orders.count(), 1);
    }

    /// Fails if: an account is used at another authority than its own, unusable
    /// settings are accepted, or a request goes over an open connection.
    #[tokio::test]
    async fn settings_are_checked_first() {
        let setup = setup(Mode::default()).await;
        let made = |directory: &str, credentials: &str| {
            AcmeIssuer::new(&FeaturesTv {
                acme_directory: directory.to_string(),
                acme_credentials: credentials.to_string(),
                ..config()
            })
        };
        let good = setup.cfg.acme_credentials.as_str();
        let directory = setup.cfg.acme_directory.as_str();
        assert!(made(directory, good).is_ok(), "the control");

        for (directory, credentials) in [
            ("", good),
            (directory, ""),
            (directory, "{}"),
            (directory, "[]"),
            (directory, "\"text\""),
            ("https://another.example/directory", good),
        ] {
            assert_eq!(
                made(directory, credentials).err(),
                Some(IssueError::Settings)
            );
        }

        // Credentials that name no authority are for the one in the settings
        let mut older: Value = serde_json::from_str(good).unwrap();
        older.as_object_mut().unwrap().remove("directory");
        assert!(made(directory, &older.to_string()).is_ok());

        let outcome = made(directory, good)
            .unwrap()
            .issue(
                &request(&SimHome::new(), None),
                &*setup.dns,
                &Gate::new(true),
            )
            .await;
        assert_eq!(outcome.result, Err(IssueError::Unreachable));
        assert!(setup.authority.lock().unwrap().requests.is_empty());
        assert!(setup.dns.take_calls().is_empty());
    }

    /// Fails if: the account's key shows up in `Debug` output or in an error.
    #[tokio::test]
    async fn the_account_key_is_never_shown() {
        let setup = setup(Mode::default()).await;
        let credentials: Value = serde_json::from_str(&setup.cfg.acme_credentials).unwrap();
        let key = credentials["key_pkcs8"].as_str().unwrap();
        assert!(key.len() > 100);

        let mut shown = vec![format!("{:?}", setup.issuer), format!("{:?}", setup.cfg)];
        // A key that is almost right, so that reading it fails half way
        for broken in [
            setup.cfg.acme_credentials.replace(key, &format!("{key}!")),
            setup.cfg.acme_credentials.replace("\"id\"", "\"it\""),
            setup.cfg.acme_credentials.replace('}', ""),
        ] {
            let error = AcmeIssuer::new(&FeaturesTv {
                acme_credentials: broken,
                ..setup.cfg.clone()
            })
            .unwrap_err();
            shown.extend([error.to_string(), format!("{error:?}")]);
        }
        for text in shown {
            assert!(!text.contains(&key[..16]), "{text}");
        }
    }

    // --- A real authority on this computer: Pebble ---

    /// The DNS server Pebble asks
    struct TestDns {
        client: Client,
        url: String,
        /// Write proofs that are wrong
        wrong: bool,
        proofs: Mutex<usize>,
    }

    impl TestDns {
        async fn post(&self, path: &str, body: Value) -> Result<(), DnsError> {
            let answer = self
                .client
                .post(format!("{}{path}", self.url))
                .json(&body)
                .send()
                .await
                .map_err(|_| DnsError::Unreachable)?;
            match answer.status().is_success() {
                true => Ok(()),
                false => Err(DnsError::Refused(answer.status().as_u16())),
            }
        }
    }

    #[async_trait]
    impl DnsProvider for TestDns {
        async fn set_a(&self, _: &ServerHost, _: Ipv4Addr) -> Result<(), SetError> {
            unreachable!()
        }
        async fn clear_a(&self, _: &ServerHost) -> Result<(), DnsError> {
            unreachable!()
        }
        async fn add_txt(&self, host: &ServerHost, value: &str) -> Result<(), DnsError> {
            *self.proofs.lock().unwrap() += 1;
            let value = if self.wrong { "wrong" } else { value };
            let host = format!("{}.", host.challenge());
            self.post("/set-txt", json!({ "host": host, "value": value }))
                .await
        }
        async fn clear_txt(&self, host: &ServerHost) -> Result<(), DnsError> {
            *self.proofs.lock().unwrap() = 0;
            let host = format!("{}.", host.challenge());
            self.post("/clear-txt", json!({ "host": host })).await
        }
    }

    /// Against Pebble and its DNS server, both on this computer. Needs
    /// `TV_PEBBLE_DIRECTORY`, `TV_PEBBLE_DNS` (the DNS server's management
    /// address) and `TV_PEBBLE_CA` (the certificate Pebble is signed with).
    ///
    /// Fails if: an authority other than the fake one does not accept the
    /// orders, their proofs or their renewals.
    #[tokio::test]
    #[ignore = "needs Pebble running, see the text above"]
    async fn pebble_issues_and_renews() {
        let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
        let (directory, dns_url) = (var("TV_PEBBLE_DIRECTORY"), var("TV_PEBBLE_DNS"));
        let root = std::fs::read(var("TV_PEBBLE_CA")).unwrap();
        for url in [&directory, &dns_url] {
            assert!(url.contains("//127.0.0.1:"), "{url} is not this computer");
        }

        let client = || {
            Client::builder()
                .no_proxy()
                .https_only(true)
                .tls_certs_only([reqwest::Certificate::from_pem(&root).unwrap()])
        };
        let (_, credentials) =
            Account::builder_with_http(Box::new(Http(client().build().unwrap())))
                .create(
                    &NewAccount {
                        contact: &[],
                        terms_of_service_agreed: true,
                        only_return_existing: false,
                    },
                    directory.clone(),
                    None,
                )
                .await
                .unwrap();
        let cfg = FeaturesTv {
            acme_directory: directory,
            acme_credentials: serde_json::to_string(&credentials).unwrap(),
            dns_settle_secs: 0,
            ..config()
        };
        let issuer = AcmeIssuer::with_client(&cfg, client()).unwrap();
        let mut dns = TestDns {
            client: Client::builder().no_proxy().build().unwrap(),
            url: dns_url,
            wrong: true,
            proofs: Mutex::new(0),
        };

        let home = SimHome::new();
        let row = TvServer {
            label: crate::codes::new_label(),
            ..server(SERVER, OWNER)
        };
        let host = ServerHost::of(&row, "sloga.tv").unwrap();
        let csr = home.certificate_request_for(&[host.as_str()]).csr;
        let request = |previous: Option<&str>| {
            CertRequest::new(host.clone(), &csr, &home.fingerprint(), previous).unwrap()
        };

        // A wrong proof first: refused, and cleaned up
        let gate = Gate::new(true);
        let outcome = issuer.issue(&request(None), &dns, &gate).await;
        assert!(matches!(outcome.result, Err(IssueError::Refused(_))));
        assert!(!outcome.finalized && !outcome.proof_left);
        assert!(gate.asked.lock().unwrap().is_empty());
        assert_eq!(*dns.proofs.lock().unwrap(), 0);

        dns.wrong = false;
        let outcome = issuer.issue(&request(None), &dns, &gate).await;
        let first = outcome.result.unwrap();
        let info = read_chain(&first, &request(None), now()).expect("a usable chain");
        assert!(outcome.finalized && !outcome.proof_left);
        assert_eq!(*dns.proofs.lock().unwrap(), 0);

        let window = issuer.renewal_window(&first).await.unwrap();
        assert!(
            window.0 <= window.1 && window.1 < info.not_after,
            "{window:?}"
        );
        let picked = renewal_time((info.not_before, info.not_after), Some(window), None);
        assert!(now() < picked && picked < info.not_after);

        let renewal = request(Some(&first));
        assert!(renewal.is_renewal());
        let outcome = issuer.issue(&renewal, &dns, &gate).await;
        let second = read_chain(&outcome.result.unwrap(), &renewal, now()).unwrap();
        assert_ne!(second.serial, info.serial);
        assert_eq!(*gate.asked.lock().unwrap(), [false, true]);
    }
}
