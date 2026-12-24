//! Address records of home servers
//!
//! Every record made here carries the id of its server in its comment. Only a
//! record with that mark is ever changed or removed; anything else under the
//! same name stays as it is.
//!
//! A record holds the address of someone's home, so no error, log line or
//! `Debug` output of this module names one.

use std::{fmt, net::Ipv4Addr, time::Duration};

use async_trait::async_trait;
use reqwest::{redirect, Client, ClientBuilder, RequestBuilder};
use revolt_config::FeaturesTv;
use revolt_database::{TvCertificate, TvServer};
use serde::Deserialize;
use serde_json::json;

use crate::address::{public_ipv4, server_host};

/// Longest a request to the provider takes
const TIMEOUT: Duration = Duration::from_secs(10);
/// Largest answer read
const MAX_ANSWER: usize = 256 * 1024;
/// Records asked for at once. One name never has this many
const MAX_RECORDS: usize = 100;
/// Seconds a record may be kept by others, the shortest the provider allows
const TTL_SECS: u32 = 60;

/// The host name of one server, the only name anything is written under
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHost {
    server_id: String,
    host: String,
}

impl ServerHost {
    /// The name of `server` under `domain`, `None` if the two do not make a
    /// plain host name directly under it
    pub fn of(server: &TvServer, domain: &str) -> Option<Self> {
        Self::new(&server.id, &server.label, domain)
    }

    /// As [`Self::of`], from the certificate row, which outlives the server
    pub fn of_certificate(certificate: &TvCertificate, domain: &str) -> Option<Self> {
        let label = certificate.host.strip_suffix(domain)?.strip_suffix('.')?;
        Self::new(&certificate.id, label, domain)
    }

    fn new(server_id: &str, label: &str, domain: &str) -> Option<Self> {
        let plain = |label: &str| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        };
        let is_domain = domain.contains('.')
            && domain.split('.').all(|part| {
                !part.starts_with('-') && !part.ends_with('-') && plain(&part.replace('-', "x"))
            })
            // A letter in its last part, so the whole never reads as an address
            && domain
                .rsplit('.')
                .next()
                .is_some_and(|last| last.bytes().any(|b| b.is_ascii_lowercase()));

        (is_domain && plain(label) && !server_id.is_empty()).then(|| Self {
            server_id: server_id.to_string(),
            host: server_host(label, domain),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.host
    }

    /// Where the proof for a certificate goes
    pub fn challenge(&self) -> String {
        format!("_acme-challenge.{}", self.host)
    }

    /// The comment that marks a record as this server's
    fn mark(&self) -> String {
        format!("sloga-tv:{}", self.server_id)
    }
}

/// Why a record could not be read or written
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsError {
    /// The settings cannot be used
    Settings,
    /// Not an address that may be published. Nothing was written
    NotPublic,
    /// Someone else's record has the name. Nothing was written
    Foreign,
    /// No answer, or only part of one. What was asked for may have happened
    Unreachable,
    /// The provider answered with this status
    Refused(u16),
    /// The answer could not be read
    Malformed,
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Settings => f.write_str("the DNS settings cannot be used"),
            Self::NotPublic => f.write_str("not a public address"),
            Self::Foreign => f.write_str("the name has a record that is not ours"),
            Self::Unreachable => f.write_str("the DNS provider did not answer"),
            Self::Refused(status) => write!(f, "the DNS provider answered {status}"),
            Self::Malformed => f.write_str("the answer of the DNS provider could not be read"),
        }
    }
}

impl std::error::Error for DnsError {}

/// Why an address was not published
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetError {
    pub error: DnsError,
    /// Nothing was written. Otherwise part of the change may have been made
    pub untouched: bool,
}

impl SetError {
    /// Before the first write
    fn untouched(error: DnsError) -> Self {
        Self {
            error,
            untouched: true,
        }
    }
}

impl From<DnsError> for SetError {
    fn from(error: DnsError) -> Self {
        Self {
            error,
            untouched: false,
        }
    }
}

impl fmt::Display for SetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for SetError {}

/// Where host names are published
///
/// Every call can be repeated. After an error, part of the change may have
/// been made.
#[async_trait]
pub trait DnsProvider: Send + Sync {
    /// Make `ip` the one address of this server's name. The error says whether
    /// that got as far as writing.
    async fn set_a(&self, host: &ServerHost, ip: Ipv4Addr) -> Result<(), SetError>;

    /// Remove this server's address records
    async fn clear_a(&self, host: &ServerHost) -> Result<(), DnsError>;

    /// Add a proof for a certificate
    async fn add_txt(&self, host: &ServerHost, value: &str) -> Result<(), DnsError>;

    /// Remove every proof made for this server
    async fn clear_txt(&self, host: &ServerHost) -> Result<(), DnsError>;
}

/// Records in a Cloudflare zone
pub struct CloudflareDns {
    client: Client,
    /// Address of the zone's records
    records: String,
    token: String,
}

impl CloudflareDns {
    /// Use the provider in these settings, over HTTPS only
    pub fn new(cfg: &FeaturesTv) -> Result<Self, DnsError> {
        Self::with_client(cfg, Client::builder().https_only(true))
    }

    fn with_client(cfg: &FeaturesTv, client: ClientBuilder) -> Result<Self, DnsError> {
        if !cfg.dns_configured() || !is_plain_id(&cfg.dns_zone_id) {
            return Err(DnsError::Settings);
        }

        Ok(Self {
            client: client
                .timeout(TIMEOUT)
                // The token goes to the configured address only
                .redirect(redirect::Policy::none())
                .build()
                .map_err(|_| DnsError::Settings)?,
            records: format!(
                "{}/zones/{}/dns_records",
                cfg.dns_api_url.trim_end_matches('/'),
                cfg.dns_zone_id
            ),
            token: cfg.dns_api_token.clone(),
        })
    }

    /// Send a request and read its answer
    async fn send(&self, request: RequestBuilder) -> Result<Vec<u8>, DnsError> {
        // The client's own error is not passed on: it can name the request
        let mut response = request
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|_| DnsError::Unreachable)?;
        if !response.status().is_success() {
            return Err(DnsError::Refused(response.status().as_u16()));
        }

        let mut body = vec![];
        while let Some(chunk) = response.chunk().await.map_err(|_| DnsError::Unreachable)? {
            if body.len() + chunk.len() > MAX_ANSWER {
                return Err(DnsError::Malformed);
            }
            body.extend_from_slice(&chunk);
        }

        Ok(body)
    }

    /// Every record with exactly this name, of any kind and whoever made it
    async fn list(&self, name: &str) -> Result<Vec<Record>, DnsError> {
        let per_page = MAX_RECORDS.to_string();
        let query = [("name", name), ("per_page", per_page.as_str())];
        let body = self
            .send(self.client.get(&self.records).query(&query))
            .await?;

        let answer: Records = serde_json::from_slice(&body).map_err(|_| DnsError::Malformed)?;
        let records = answer.result.ok_or(DnsError::Malformed)?;
        // A full page may not be all of them
        if !answer.success || records.len() >= MAX_RECORDS {
            return Err(DnsError::Malformed);
        }

        Ok(records
            .into_iter()
            .filter(|record| record.name.eq_ignore_ascii_case(name))
            .collect())
    }

    /// Write a record: a new one, or in place of `id`
    async fn write(&self, id: Option<&str>, record: &serde_json::Value) -> Result<(), DnsError> {
        let request = match id {
            Some(id) => self.client.patch(self.address(id)?),
            None => self.client.post(&self.records),
        };
        self.send(request.json(record)).await.map(|_| ())
    }

    async fn delete(&self, record: &Record) -> Result<(), DnsError> {
        let request = self.client.delete(self.address(&record.id)?);
        match self.send(request).await {
            // Somebody else removed it first
            Err(DnsError::Refused(404)) => Ok(()),
            result => result.map(|_| ()),
        }
    }

    fn address(&self, id: &str) -> Result<String, DnsError> {
        if !is_plain_id(id) {
            return Err(DnsError::Malformed);
        }
        Ok(format!("{}/{id}", self.records))
    }

    async fn clear(&self, host: &ServerHost, name: &str, kind: &str) -> Result<(), DnsError> {
        for record in self.list(name).await? {
            if record.kind == kind && record.is_of(host) {
                self.delete(&record).await?;
            }
        }
        Ok(())
    }
}

/// Whether an id can be part of an address without changing where it leads
fn is_plain_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

#[derive(Deserialize)]
struct Records {
    success: bool,
    result: Option<Vec<Record>>,
}

/// A record as the provider lists it. No `Debug`: it holds an address
#[derive(Deserialize)]
struct Record {
    id: String,
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    proxied: Option<bool>,
    #[serde(default)]
    comment: Option<String>,
}

impl Record {
    /// Whether it was made here for this server
    fn is_of(&self, host: &ServerHost) -> bool {
        self.comment.as_ref() == Some(&host.mark())
    }

    /// Whether it says where the name leads
    fn is_address(&self) -> bool {
        matches!(self.kind.as_str(), "A" | "AAAA" | "CNAME")
    }
}

#[async_trait]
impl DnsProvider for CloudflareDns {
    async fn set_a(&self, host: &ServerHost, ip: Ipv4Addr) -> Result<(), SetError> {
        let ip = ip.to_string();
        if public_ipv4(&ip).is_none() {
            return Err(SetError::untouched(DnsError::NotPublic));
        }

        let (mut own, others): (Vec<Record>, Vec<Record>) = self
            .list(host.as_str())
            .await
            .map_err(SetError::untouched)?
            .into_iter()
            .partition(|record| record.kind == "A" && record.is_of(host));
        if others.iter().any(Record::is_address) {
            return Err(SetError::untouched(DnsError::Foreign));
        }

        let record = json!({
            "type": "A",
            "name": host.as_str(),
            "content": ip,
            "ttl": TTL_SECS,
            "proxied": false,
            "comment": host.mark(),
        });
        // One that is right already comes first
        own.sort_by_key(|record| record.content != ip);
        match own.split_first() {
            None => self.write(None, &record).await?,
            Some((first, rest)) => {
                if first.content != ip || first.proxied == Some(true) {
                    self.write(Some(&first.id), &record).await?;
                }
                for record in rest {
                    self.delete(record).await?;
                }
            }
        }

        Ok(())
    }

    async fn clear_a(&self, host: &ServerHost) -> Result<(), DnsError> {
        self.clear(host, host.as_str(), "A").await
    }

    async fn add_txt(&self, host: &ServerHost, value: &str) -> Result<(), DnsError> {
        let record = json!({
            "type": "TXT",
            "name": host.challenge(),
            "content": format!("\"{value}\""),
            "ttl": TTL_SECS,
            "comment": host.mark(),
        });
        self.write(None, &record).await
    }

    async fn clear_txt(&self, host: &ServerHost) -> Result<(), DnsError> {
        self.clear(host, &host.challenge(), "TXT").await
    }
}

/// A zone in memory, for tests. It treats the records of others as the real
/// one does.
#[cfg(feature = "simulator")]
#[derive(Default)]
pub struct FakeDns {
    zone: std::sync::Mutex<FakeZone>,
}

#[cfg(feature = "simulator")]
#[derive(Default)]
struct FakeZone {
    records: Vec<FakeRecord>,
    /// Every call, as "what host"
    calls: Vec<String>,
    /// Hosts whose calls fail
    failing: std::collections::HashSet<String>,
    /// Hosts whose address is written and then reported as failed
    unanswered: std::collections::HashSet<String>,
}

#[cfg(feature = "simulator")]
struct FakeRecord {
    name: String,
    kind: &'static str,
    value: String,
    /// The mark, `None` for a record of someone else
    mark: Option<String>,
}

#[cfg(feature = "simulator")]
impl FakeDns {
    /// The addresses a name has
    pub fn addresses(&self, host: &str) -> Vec<String> {
        self.values(host, "A")
    }

    /// The proofs under a server's name
    pub fn proofs(&self, host: &str) -> Vec<String> {
        self.values(&format!("_acme-challenge.{host}"), "TXT")
    }

    fn values(&self, name: &str, kind: &str) -> Vec<String> {
        let zone = self.zone.lock().unwrap();
        zone.records
            .iter()
            .filter(|record| record.name == name && record.kind == kind)
            .map(|record| record.value.clone())
            .collect()
    }

    /// The calls since this was last asked, as "what host"
    pub fn take_calls(&self) -> Vec<String> {
        std::mem::take(&mut self.zone.lock().unwrap().calls)
    }

    /// Let every call for this host fail, or work again
    pub fn fail(&self, host: &str, failing: bool) {
        let mut zone = self.zone.lock().unwrap();
        if failing {
            zone.failing.insert(host.to_string());
        } else {
            zone.failing.remove(host);
        }
    }

    /// Write this host's address and then fail, as when the answer got lost, or
    /// work again
    pub fn lose_answers(&self, host: &str, lost: bool) {
        let mut zone = self.zone.lock().unwrap();
        if lost {
            zone.unanswered.insert(host.to_string());
        } else {
            zone.unanswered.remove(host);
        }
    }

    /// Add a record nobody here made
    pub fn add_foreign(&self, name: &str, kind: &'static str, value: &str) {
        self.zone.lock().unwrap().records.push(FakeRecord {
            name: name.to_string(),
            kind,
            value: value.to_string(),
            mark: None,
        });
    }

    fn called(&self, what: &str, host: &ServerHost) -> Result<(), DnsError> {
        let mut zone = self.zone.lock().unwrap();
        zone.calls.push(format!("{what} {}", host.as_str()));
        if zone.failing.contains(host.as_str()) {
            return Err(DnsError::Unreachable);
        }
        Ok(())
    }

    fn clear(&self, host: &ServerHost, kind: &str) {
        let mark = Some(host.mark());
        self.zone
            .lock()
            .unwrap()
            .records
            .retain(|record| record.kind != kind || record.mark != mark);
    }

    fn add(&self, host: &ServerHost, name: String, kind: &'static str, value: String) {
        self.zone.lock().unwrap().records.push(FakeRecord {
            name,
            kind,
            value,
            mark: Some(host.mark()),
        });
    }
}

#[cfg(feature = "simulator")]
#[async_trait]
impl DnsProvider for FakeDns {
    async fn set_a(&self, host: &ServerHost, ip: Ipv4Addr) -> Result<(), SetError> {
        self.called("set_a", host).map_err(SetError::untouched)?;
        let ip = ip.to_string();
        if public_ipv4(&ip).is_none() {
            return Err(SetError::untouched(DnsError::NotPublic));
        }
        let foreign = self.zone.lock().unwrap().records.iter().any(|record| {
            record.name == host.as_str() && record.kind != "TXT" && record.mark.is_none()
        });
        if foreign {
            return Err(SetError::untouched(DnsError::Foreign));
        }
        self.clear(host, "A");
        self.add(host, host.as_str().to_string(), "A", ip);
        if self.zone.lock().unwrap().unanswered.contains(host.as_str()) {
            return Err(DnsError::Unreachable.into());
        }
        Ok(())
    }

    async fn clear_a(&self, host: &ServerHost) -> Result<(), DnsError> {
        self.called("clear_a", host)?;
        self.clear(host, "A");
        Ok(())
    }

    async fn add_txt(&self, host: &ServerHost, value: &str) -> Result<(), DnsError> {
        self.called("add_txt", host)?;
        self.add(host, host.challenge(), "TXT", value.to_string());
        Ok(())
    }

    async fn clear_txt(&self, host: &ServerHost) -> Result<(), DnsError> {
        self.called("clear_txt", host)?;
        self.clear(host, "TXT");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::Value;

    use super::*;
    use crate::testing::{
        certificate, config, server, FakeAnswer, FakeHttp, FakeRequest, OWNER, SERVER,
    };

    const TOKEN: &str = "dns-token-that-stays-secret";
    const HOST: &str = "abcdefgh.sloga.tv";
    const IP: Ipv4Addr = Ipv4Addr::new(9, 8, 7, 6);

    /// What the fake provider holds and was asked
    #[derive(Default)]
    struct Zone {
        records: Vec<Value>,
        next_id: u32,
        /// Method and path of every request
        requests: Vec<String>,
        /// Answer everything with this instead
        answer: Option<(u16, String)>,
        /// Refuse everything but looking
        read_only: bool,
        /// List every record whatever name was asked for
        ignores_the_filter: bool,
    }

    impl Zone {
        fn add(&mut self, kind: &str, name: &str, content: &str, comment: Option<&str>) {
            self.next_id += 1;
            self.records.push(json!({
                "id": format!("record{}", self.next_id), "type": kind, "name": name,
                "content": content, "proxied": false, "ttl": 60, "comment": comment,
            }));
        }

        /// Kind, name and content of every record
        fn list(&self) -> Vec<(String, String, String)> {
            let text = |record: &Value, field: &str| record[field].as_str().unwrap().to_string();
            self.records
                .iter()
                .map(|record| {
                    (
                        text(record, "type"),
                        text(record, "name"),
                        text(record, "content"),
                    )
                })
                .collect()
        }

        fn serve(&mut self, request: FakeRequest) -> FakeAnswer {
            self.requests
                .push(format!("{} {}", request.method, request.path));
            if request.header("authorization") != Some(format!("Bearer {TOKEN}").as_str()) {
                return FakeAnswer::json(403, json!({ "success": false }));
            }
            if let Some((status, body)) = &self.answer {
                return FakeAnswer::text(*status, body);
            }
            if self.read_only && request.method != "GET" {
                return FakeAnswer::json(500, json!({ "success": false }));
            }

            let id = request
                .path
                .strip_prefix("/zones/zone1/dns_records")
                .expect("the zone's own records")
                .trim_start_matches('/')
                .to_string();
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_default();
            match request.method.as_str() {
                "GET" => {
                    let name = request.query("name").unwrap();
                    let found: Vec<&Value> = self
                        .records
                        .iter()
                        .filter(|record| self.ignores_the_filter || record["name"] == name)
                        .collect();
                    FakeAnswer::json(200, json!({ "success": true, "result": found }))
                }
                "POST" => {
                    self.next_id += 1;
                    let mut record = body;
                    record["id"] = format!("record{}", self.next_id).into();
                    self.records.push(record);
                    FakeAnswer::json(200, json!({ "success": true, "result": {} }))
                }
                "PATCH" => {
                    let record = self.records.iter_mut().find(|r| r["id"] == id).unwrap();
                    for (field, value) in body.as_object().unwrap() {
                        record[field] = value.clone();
                    }
                    FakeAnswer::json(200, json!({ "success": true, "result": {} }))
                }
                "DELETE" => {
                    let before = self.records.len();
                    self.records.retain(|record| record["id"] != id);
                    let status = if self.records.len() < before {
                        200
                    } else {
                        404
                    };
                    FakeAnswer::json(status, json!({ "success": status == 200 }))
                }
                other => panic!("{other} was not expected"),
            }
        }
    }

    struct Fake {
        zone: Arc<Mutex<Zone>>,
        dns: CloudflareDns,
        http: FakeHttp,
    }

    async fn fake() -> Fake {
        let zone = Arc::new(Mutex::new(Zone::default()));
        let served = zone.clone();
        let http = FakeHttp::start(move |request| served.lock().unwrap().serve(request)).await;
        let cfg = FeaturesTv {
            // A final slash is a likely slip in the settings
            dns_api_url: format!("{}/", http.url),
            ..settings()
        };
        Fake {
            dns: CloudflareDns::with_client(&cfg, Client::builder().no_proxy()).unwrap(),
            zone,
            http,
        }
    }

    fn settings() -> FeaturesTv {
        FeaturesTv {
            dns_api_token: TOKEN.to_string(),
            dns_zone_id: "zone1".to_string(),
            ..config()
        }
    }

    fn host() -> ServerHost {
        ServerHost::of(&server(SERVER, OWNER), "sloga.tv").unwrap()
    }

    fn a(content: &str) -> (String, String, String) {
        ("A".to_string(), HOST.to_string(), content.to_string())
    }

    /// Fails if: a name outside the base domain, deeper than one label, or one
    /// that reads as an address can be written to.
    #[test]
    fn only_a_label_right_under_the_domain_is_a_name() {
        let made = |label: &str, domain: &str| {
            let server = TvServer {
                label: label.to_string(),
                ..server(SERVER, OWNER)
            };
            ServerHost::of(&server, domain).map(|host| host.as_str().to_string())
        };
        assert_eq!(made("abcdefgh", "sloga.tv").as_deref(), Some(HOST));
        assert_eq!(
            made("abc", "my-homes.example.org").as_deref(),
            Some("abc.my-homes.example.org")
        );

        for label in [
            "",
            "a.b",
            "*",
            "@",
            "_acme-challenge",
            "a-b",
            "ABC",
            "a b",
            "a/b",
            "\u{e9}",
            &"a".repeat(64),
        ] {
            assert_eq!(made(label, "sloga.tv"), None, "{label:?}");
        }
        for domain in [
            "",
            "tv",
            ".tv",
            "sloga.tv.",
            "sloga..tv",
            "-a.tv",
            "a_b.tv",
            "0.0.1",
        ] {
            assert_eq!(made("127", domain), None, "{domain:?}");
        }
        assert_eq!(host().challenge(), format!("_acme-challenge.{HOST}"));
    }

    /// Fails if: the name in a certificate row is taken without looking.
    #[test]
    fn a_certificate_row_names_its_host() {
        let of = |name: &str| {
            let certificate = TvCertificate {
                host: name.to_string(),
                ..certificate(SERVER)
            };
            ServerHost::of_certificate(&certificate, "sloga.tv")
        };
        assert_eq!(of(HOST), Some(host()));
        for name in [
            "sloga.tv",
            "abcsloga.tv",
            "a.b.sloga.tv",
            "abc.sloga.gg",
            "",
        ] {
            assert_eq!(of(name), None, "{name:?}");
        }
    }

    /// Fails if: an address is not published once, not replaced by a new one,
    /// or not removed again.
    #[tokio::test]
    async fn an_address_is_published_replaced_and_removed() {
        let Fake {
            zone,
            dns,
            http: _http,
        } = fake().await;

        dns.set_a(&host(), IP).await.unwrap();
        {
            let zone = zone.lock().unwrap();
            assert_eq!(zone.list(), [a("9.8.7.6")]);
            assert_eq!(zone.records[0]["comment"], format!("sloga-tv:{SERVER}"));
            assert_eq!(zone.records[0]["ttl"], 60);
            assert_eq!(zone.records[0]["proxied"], false);
        }

        // Again: only a look
        zone.lock().unwrap().requests.clear();
        dns.set_a(&host(), IP).await.unwrap();
        assert_eq!(
            zone.lock().unwrap().requests,
            ["GET /zones/zone1/dns_records"]
        );

        dns.set_a(&host(), Ipv4Addr::new(9, 8, 7, 7)).await.unwrap();
        assert_eq!(zone.lock().unwrap().list(), [a("9.8.7.7")]);

        // Two of ours, from two that wrote at once: one is left
        let mark = format!("sloga-tv:{SERVER}");
        zone.lock().unwrap().add("A", HOST, "9.8.7.8", Some(&mark));
        dns.set_a(&host(), Ipv4Addr::new(9, 8, 7, 8)).await.unwrap();
        assert_eq!(zone.lock().unwrap().list(), [a("9.8.7.8")]);

        dns.clear_a(&host()).await.unwrap();
        dns.clear_a(&host()).await.unwrap();
        assert!(zone.lock().unwrap().records.is_empty());
    }

    /// Fails if: a proof goes elsewhere than under the server's name, or stays.
    #[tokio::test]
    async fn proofs_are_added_and_removed() {
        let Fake {
            zone,
            dns,
            http: _http,
        } = fake().await;
        dns.set_a(&host(), IP).await.unwrap();
        dns.add_txt(&host(), "one").await.unwrap();
        dns.add_txt(&host(), "two").await.unwrap();

        let proof = |value: &str| {
            (
                "TXT".to_string(),
                format!("_acme-challenge.{HOST}"),
                format!("\"{value}\""),
            )
        };
        assert_eq!(
            zone.lock().unwrap().list(),
            [a("9.8.7.6"), proof("one"), proof("two")]
        );

        dns.clear_txt(&host()).await.unwrap();
        assert_eq!(zone.lock().unwrap().list(), [a("9.8.7.6")]);
    }

    /// Fails if: a record without this server's own mark is changed, removed
    /// or joined by one of ours.
    #[tokio::test]
    async fn records_of_others_are_left_alone() {
        let Fake {
            zone,
            dns,
            http: _http,
        } = fake().await;
        let mark = format!("sloga-tv:{SERVER}");
        for (kind, comment) in [
            ("A", None),
            ("A", Some("")),
            ("A", Some("made by hand")),
            ("A", Some("sloga-tv:")),
            ("A", Some("sloga-tv:01ANOTHERSERVER")),
            ("AAAA", Some(mark.as_str())),
            ("CNAME", None),
        ] {
            let before = {
                let mut zone = zone.lock().unwrap();
                zone.records.clear();
                zone.requests.clear();
                zone.add(kind, HOST, "8.8.8.8", comment);
                zone.records.clone()
            };

            assert_eq!(
                dns.set_a(&host(), IP).await,
                Err(SetError::untouched(DnsError::Foreign)),
                "{kind} {comment:?}"
            );
            dns.clear_a(&host()).await.unwrap();
            dns.clear_txt(&host()).await.unwrap();

            let zone = zone.lock().unwrap();
            assert_eq!(zone.records, before, "{kind} {comment:?}");
            assert!(zone.requests.iter().all(|sent| sent.starts_with("GET")));
        }

        // Someone's proof for the same name does not stop ours
        let name = format!("_acme-challenge.{HOST}");
        {
            let mut zone = zone.lock().unwrap();
            zone.records.clear();
            zone.add("TXT", &name, "\"theirs\"", None);
        }
        dns.add_txt(&host(), "ours").await.unwrap();
        assert_eq!(zone.lock().unwrap().list().len(), 2);
        dns.clear_txt(&host()).await.unwrap();
        assert_eq!(
            zone.lock().unwrap().list(),
            [("TXT".to_string(), name, "\"theirs\"".to_string())]
        );
    }

    /// Fails if: records of another name are touched when the provider lists
    /// more than what was asked for.
    #[tokio::test]
    async fn the_name_is_compared_here_too() {
        let Fake {
            zone,
            dns,
            http: _http,
        } = fake().await;
        let mark = format!("sloga-tv:{SERVER}");
        {
            let mut zone = zone.lock().unwrap();
            zone.ignores_the_filter = true;
            zone.add("A", "sloga.tv", "8.8.8.8", Some(&mark));
            zone.add("A", "www.sloga.tv", "8.8.4.4", Some(&mark));
        }
        dns.clear_a(&host()).await.unwrap();
        dns.set_a(&host(), IP).await.unwrap();
        dns.clear_a(&host()).await.unwrap();
        assert_eq!(zone.lock().unwrap().list().len(), 2);
    }

    /// Fails if: an address that is not public is sent to the provider.
    #[tokio::test]
    async fn a_home_network_address_is_never_published() {
        let Fake {
            zone,
            dns,
            http: _http,
        } = fake().await;
        for ip in [
            [192, 168, 1, 5],
            [10, 0, 0, 1],
            [127, 0, 0, 1],
            [100, 64, 0, 1],
        ] {
            assert_eq!(
                dns.set_a(&host(), ip.into()).await,
                Err(SetError::untouched(DnsError::NotPublic))
            );
        }
        assert!(zone.lock().unwrap().requests.is_empty());
    }

    /// Fails if: an answer that is not a success, cut off, too long or not
    /// what was asked for counts as one.
    #[tokio::test]
    async fn only_a_clear_success_counts() {
        let Fake { zone, dns, http } = fake().await;
        let full = json!({
            "success": true,
            "result": (0..100).map(|n| json!({
                "id": format!("r{n}"), "name": HOST, "type": "A",
            })).collect::<Vec<_>>(),
        });
        // An id that would lead somewhere else
        let elsewhere = json!({ "success": true, "result": [{
            "id": "../../../accounts", "name": HOST, "type": "A",
            "comment": format!("sloga-tv:{SERVER}"),
        }] });
        for (status, body, error) in [
            (500, "{}".to_string(), DnsError::Refused(500)),
            (429, "{}".to_string(), DnsError::Refused(429)),
            (302, "{}".to_string(), DnsError::Refused(302)),
            (200, "not json".to_string(), DnsError::Malformed),
            (
                200,
                r#"{"success":false,"result":[]}"#.to_string(),
                DnsError::Malformed,
            ),
            (200, r#"{"success":true}"#.to_string(), DnsError::Malformed),
            (200, full.to_string(), DnsError::Malformed),
            (200, " ".repeat(MAX_ANSWER + 1), DnsError::Malformed),
            (200, elsewhere.to_string(), DnsError::Malformed),
        ] {
            zone.lock().unwrap().answer = Some((status, body.clone()));
            let start = &body[..body.len().min(60)];
            assert_eq!(dns.clear_a(&host()).await, Err(error), "{status} {start}");
            let result = dns.set_a(&host(), IP).await.map_err(|failed| failed.error);
            assert_eq!(result, Err(error), "{status} {start}");
        }
        assert!(zone
            .lock()
            .unwrap()
            .requests
            .iter()
            .all(|request| request == "GET /zones/zone1/dns_records"));

        // Nobody listening
        drop(http);
        tokio::task::yield_now().await;
        assert_eq!(dns.clear_a(&host()).await, Err(DnsError::Unreachable));
    }

    /// Fails if: a failure before the first write is not told apart from one
    /// after which the address may be out there.
    #[tokio::test]
    async fn an_error_says_whether_anything_was_written() {
        let Fake { zone, dns, http } = fake().await;
        zone.lock().unwrap().answer = Some((500, "{}".to_string()));
        let refused = DnsError::Refused(500);
        let looking = dns.set_a(&host(), IP).await;
        let error = looking.unwrap_err();
        assert_eq!((error.error, error.untouched), (refused, true));

        // Making, changing and removing a record
        zone.lock().unwrap().answer = None;
        let mark = format!("sloga-tv:{SERVER}");
        for contents in [vec![], vec!["9.8.7.7"], vec!["9.8.7.6", "9.8.7.7"]] {
            {
                let mut zone = zone.lock().unwrap();
                zone.read_only = true;
                zone.records.clear();
                for content in contents {
                    zone.add("A", HOST, content, Some(&mark));
                }
            }
            let writing = dns.set_a(&host(), IP).await;
            let error = writing.unwrap_err();
            assert_eq!((error.error, error.untouched), (refused, false));
        }

        drop(http);
        tokio::task::yield_now().await;
        let looking = dns.set_a(&host(), IP).await;
        assert_eq!(looking, Err(SetError::untouched(DnsError::Unreachable)));
    }

    /// Fails if: the provider is used without a token or a zone, with a zone id
    /// that leads elsewhere, or over an open connection.
    #[tokio::test]
    async fn incomplete_settings_are_refused() {
        assert!(CloudflareDns::new(&settings()).is_ok(), "the control");
        for (token, zone) in [("", "zone1"), (TOKEN, ""), (TOKEN, "a/b"), (TOKEN, "..")] {
            let cfg = FeaturesTv {
                dns_api_token: token.to_string(),
                dns_zone_id: zone.to_string(),
                ..config()
            };
            assert_eq!(CloudflareDns::new(&cfg).err(), Some(DnsError::Settings));
        }

        let asked = Arc::new(Mutex::new(0));
        let count = asked.clone();
        let http = FakeHttp::start(move |_| {
            *count.lock().unwrap() += 1;
            FakeAnswer::json(200, json!({ "success": true, "result": [] }))
        })
        .await;
        let cfg = FeaturesTv {
            dns_api_url: http.url.clone(),
            ..settings()
        };
        let dns = CloudflareDns::new(&cfg).unwrap();
        assert_eq!(dns.clear_a(&host()).await, Err(DnsError::Unreachable));
        assert_eq!(*asked.lock().unwrap(), 0);
    }

    /// Fails if: an error says which address or token it was about.
    #[tokio::test]
    async fn errors_name_no_address_and_no_token() {
        let Fake {
            zone,
            dns,
            http: _http,
        } = fake().await;
        zone.lock().unwrap().answer = Some((400, format!("bad 9.8.7.6 {TOKEN}")));
        let error = dns.set_a(&host(), IP).await.unwrap_err();
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(text.contains("400"), "{text}");
            assert!(!text.contains("9.8.7.6") && !text.contains(TOKEN), "{text}");
        }
    }
}
