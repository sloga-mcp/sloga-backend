//! The outside check: can a home server be reached at its address, and is it
//! really that server which answers there
//!
//! It connects to one place only, the address the server's own check-in came
//! from, on one of the ports chosen for it. That is decided again at the moment
//! of connecting, without looking the name up. The answer counts only if it is
//! signed with the server's key over a random text made for this one check.

use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};

use async_trait::async_trait;
use reqwest::{
    dns::{Addrs, Name, Resolve, Resolving},
    redirect, retry, Client, StatusCode, Url,
};
use revolt_database::TvServer;
use serde::Deserialize;

use crate::{
    address::{allowed_ports, public_ipv4},
    codes::new_secret,
    keys::{check_message, verify},
};

/// Longest a check takes, from connecting to the end of the answer
const TIMEOUT: Duration = Duration::from_secs(5);
/// Largest answer read
const MAX_ANSWER: usize = 4 * 1024;
/// Path a home server answers the check on
const CHECK_PATH: &str = "/.well-known/sloga-tv/check";

/// Checks from outside whether a home server can be reached
#[async_trait]
pub trait Prober: Send + Sync {
    /// Whether `server`, known as `host`, answers at this address
    async fn check(&self, server: &TvServer, host: &str, ip: Ipv4Addr, port: u16) -> bool;
}

/// The check over HTTPS
///
/// Any certificate will do: a new server has none yet, and the signature in
/// the answer says who it is.
#[derive(Default)]
pub struct HttpProber {
    /// Where connections to public addresses end up in a test
    #[cfg(feature = "simulator")]
    network: Option<Ipv4Addr>,
    /// A proxy that would be used if the check allowed any
    #[cfg(test)]
    proxy: Option<reqwest::Proxy>,
}

impl HttpProber {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every address that may be checked leads to `network`, on the same port.
    /// What may be checked stays the same.
    #[cfg(feature = "simulator")]
    pub fn in_network(network: Ipv4Addr) -> Self {
        Self {
            network: Some(network),
            #[cfg(test)]
            proxy: None,
        }
    }

    /// Get the signature from the answer
    async fn ask(&self, host: &str, address: SocketAddrV4, nonce: &str) -> Option<String> {
        let mut url = Url::parse(&format!("https://{host}:{}{CHECK_PATH}", address.port())).ok()?;
        // Anything else would not go through `Pinned`
        if url.domain() != Some(host) {
            return None;
        }
        url.query_pairs_mut()
            .append_pair("nonce", nonce)
            .append_pair("address", &address.to_string());

        let pinned = Pinned {
            host: host.to_string(),
            address,
            #[cfg(feature = "simulator")]
            network: self.network,
        };
        let client = Client::builder();
        #[cfg(test)]
        let client = match &self.proxy {
            Some(proxy) => client.proxy(proxy.clone()),
            None => client,
        };
        let client = client
            .dns_resolver(pinned)
            .no_proxy()
            .redirect(redirect::Policy::none())
            .retry(retry::never())
            .https_only(true)
            .http1_only()
            .danger_accept_invalid_certs(true)
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .timeout(TIMEOUT)
            .build()
            .ok()?;

        let mut response = client.get(url).send().await.ok()?;
        if response.status() != StatusCode::OK {
            return None;
        }

        let mut body = vec![];
        while let Some(chunk) = response.chunk().await.ok()? {
            if body.len() + chunk.len() > MAX_ANSWER {
                return None;
            }
            body.extend_from_slice(&chunk);
        }

        #[derive(Deserialize)]
        struct Answer {
            signature: String,
        }
        let answer: Answer = serde_json::from_slice(&body).ok()?;
        Some(answer.signature)
    }
}

#[async_trait]
impl Prober for HttpProber {
    async fn check(&self, server: &TvServer, host: &str, ip: Ipv4Addr, port: u16) -> bool {
        let own = server.desired_ip.as_deref().and_then(public_ipv4) == Some(ip);
        if !own || !allowed_ports(server).contains(&port) {
            return false;
        }

        let address = SocketAddrV4::new(ip, port);
        let nonce = new_secret("");
        let Some(signature) = self.ask(host, address, &nonce).await else {
            return false;
        };
        verify(
            &server.public_key,
            &check_message(&server.id, host, address, &nonce),
            &signature,
        )
    }
}

/// Answers for one name with one address, and asks nobody
struct Pinned {
    host: String,
    address: SocketAddrV4,
    #[cfg(feature = "simulator")]
    network: Option<Ipv4Addr>,
}

impl Pinned {
    /// The address to connect to for `name`
    fn target(&self, name: &str) -> Option<SocketAddr> {
        if name != self.host {
            return None;
        }

        let ip = public_ipv4(&self.address.ip().to_string())?;
        #[cfg(feature = "simulator")]
        let ip = self.network.unwrap_or(ip);
        Some(SocketAddrV4::new(ip, self.address.port()).into())
    }
}

impl Resolve for Pinned {
    fn resolve(&self, name: Name) -> Resolving {
        let target = self.target(name.as_str());
        Box::pin(async move {
            match target {
                Some(target) => Ok(Box::new(std::iter::once(target)) as Addrs),
                None => Err("not an address to check".into()),
            }
        })
    }
}

/// Answers checks from memory, for tests
#[cfg(feature = "simulator")]
#[derive(Default)]
pub struct FakeProber {
    reachable: std::sync::Mutex<std::collections::HashSet<SocketAddrV4>>,
    checks: std::sync::Mutex<Vec<(String, SocketAddrV4)>>,
}

#[cfg(feature = "simulator")]
impl FakeProber {
    /// Whether a server answers at this address from now on
    pub fn set_reachable(&self, ip: Ipv4Addr, port: u16, reachable: bool) {
        let address = SocketAddrV4::new(ip, port);
        let mut addresses = self.reachable.lock().unwrap();
        if reachable {
            addresses.insert(address);
        } else {
            addresses.remove(&address);
        }
    }

    /// The checks since this was last asked: host and address
    pub fn take_checks(&self) -> Vec<(String, SocketAddrV4)> {
        std::mem::take(&mut self.checks.lock().unwrap())
    }
}

#[cfg(feature = "simulator")]
#[async_trait]
impl Prober for FakeProber {
    async fn check(&self, _: &TvServer, host: &str, ip: Ipv4Addr, port: u16) -> bool {
        let address = SocketAddrV4::new(ip, port);
        self.checks
            .lock()
            .unwrap()
            .push((host.to_string(), address));
        // Others get a turn, as with a real connection
        tokio::task::yield_now().await;
        self.reachable.lock().unwrap().contains(&address)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };

    use revolt_models::v0::{
        TvAddressState, TvCheckInResponse, TvHomeAddress, TvHomeLinked, TvHomeState, TvLimits,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::Instant,
    };

    use super::*;
    use crate::{
        sim::{listen_on_high_port, SimHome, SimListener},
        testing::{server, OWNER, SERVER},
    };

    const HOST: &str = "abcdefgh.sloga.tv";
    const IP: Ipv4Addr = Ipv4Addr::new(9, 8, 7, 6);

    /// A home server that answers on this port, and its row
    fn home(port: u16) -> (SimHome, TvServer) {
        let mut home = SimHome::new();
        home.link(&TvHomeLinked {
            server_id: SERVER.to_string(),
        });
        home.busy_ports = vec![443, 8443];
        assert!(home.apply(&TvCheckInResponse {
            server_id: SERVER.to_string(),
            name: "Living room".to_string(),
            state: TvHomeState::Active,
            serve: true,
            version: 1,
            key_fingerprint: home.fingerprint(),
            viewers: vec![],
            signed_out_devices: vec![],
            requests: vec![],
            address: TvHomeAddress {
                host: HOST.to_string(),
                state: TvAddressState::Checking,
                observed_ip: Some(IP.to_string()),
                ports: [443, 8443, port.into()],
            },
            certificate: None,
            limits: TvLimits::default(),
            min_version: None,
            update_required: false,
            next_check_in_ms: 30_000,
        }));

        let row = TvServer {
            public_key: home.public_key(),
            key_fingerprint: home.fingerprint(),
            high_port: port.into(),
            desired_ip: Some(IP.to_string()),
            ..server(SERVER, OWNER)
        };
        (home, row)
    }

    /// A running home server
    async fn running() -> (Arc<Mutex<SimHome>>, SimListener, TvServer) {
        let shared = Arc::new(Mutex::new(SimHome::new()));
        let listener = SimListener::start(shared.clone()).await;
        let (home, row) = home(listener.port());
        *shared.lock().unwrap() = home;
        (shared, listener, row)
    }

    fn prober() -> HttpProber {
        HttpProber::in_network(Ipv4Addr::LOCALHOST)
    }

    /// Fails if: the server is not recognized where it answers, or is although
    /// another key, id, name, address or port was meant.
    #[tokio::test]
    async fn only_the_server_itself_passes() {
        let (home, listener, row) = running().await;
        let port = listener.port();
        assert!(prober().check(&row, HOST, IP, port).await, "the control");

        let other_key = TvServer {
            public_key: SimHome::new().public_key(),
            ..row.clone()
        };
        assert!(!prober().check(&other_key, HOST, IP, port).await);
        let other_id = TvServer {
            id: "01TVANOTHERSERVER".to_string(),
            ..row.clone()
        };
        assert!(!prober().check(&other_id, HOST, IP, port).await);
        assert!(!prober().check(&row, "other.sloga.tv", IP, port).await);

        home.lock().unwrap().switch_off();
        assert!(!prober().check(&row, HOST, IP, port).await);
    }

    /// A high port that counts the connections it gets
    async fn counting() -> (u16, Arc<AtomicUsize>) {
        let (listener, port) = listen_on_high_port().await;
        (port, count(listener))
    }

    /// How many connections a listener got
    fn count(listener: TcpListener) -> Arc<AtomicUsize> {
        let count = Arc::new(AtomicUsize::new(0));
        let counted = count.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
        count
    }

    /// Fails if: a connection is made to an address that is not public,
    /// whatever the row or the caller says.
    #[tokio::test]
    async fn only_public_addresses_are_connected_to() {
        let (port, connections) = counting().await;
        let (_, row) = home(port);
        prober().check(&row, HOST, IP, port).await;
        assert_eq!(connections.load(Ordering::SeqCst), 1, "the control");

        for ip in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.250",
            "255.255.255.255",
        ] {
            let ip: Ipv4Addr = ip.parse().unwrap();
            let row = TvServer {
                desired_ip: Some(ip.to_string()),
                ..row.clone()
            };
            assert!(!prober().check(&row, HOST, ip, port).await, "{ip}");

            // The same rule again where the connection is made
            let address = SocketAddrV4::new(ip, port);
            assert_eq!(prober().ask(HOST, address, "nonce").await, None, "{ip}");
        }
        assert_eq!(connections.load(Ordering::SeqCst), 1);
    }

    /// Fails if: a check goes to a public address other than the one the
    /// server was seen at, or an address stored in another form is used.
    #[tokio::test]
    async fn only_the_observed_address_is_connected_to() {
        let (port, connections) = counting().await;
        let (_, row) = home(port);
        for stored in [
            None,
            Some("8.8.8.8"),
            Some("::ffff:9.8.7.6"),
            Some("::ffff:127.0.0.1"),
            Some("2001:4860:4860::8888"),
            Some("9.8.7.6:443"),
            Some("localhost"),
            Some("sloga.gg"),
            Some(""),
        ] {
            let row = TvServer {
                desired_ip: stored.map(str::to_string),
                ..row.clone()
            };
            assert!(!prober().check(&row, HOST, IP, port).await, "{stored:?}");
        }
        assert_eq!(connections.load(Ordering::SeqCst), 0);

        prober().check(&row, HOST, IP, port).await;
        assert_eq!(connections.load(Ordering::SeqCst), 1, "the control");
    }

    /// Fails if: a check goes to a port that was not chosen for this server.
    #[tokio::test]
    async fn only_the_servers_own_ports_are_connected_to() {
        let (port, connections) = counting().await;
        let (_, row) = home(port);
        for high_port in [port as i32 + 1, 0, -1, 22, i32::MAX] {
            let row = TvServer {
                high_port,
                // What the server says about itself makes no difference
                port: Some(port.into()),
                ..row.clone()
            };
            assert!(!prober().check(&row, HOST, IP, port).await, "{high_port}");
        }
        for other in [22, 25, 80, 3306, 14702] {
            assert!(!prober().check(&row, HOST, IP, other).await, "{other}");
        }
        assert_eq!(connections.load(Ordering::SeqCst), 0);

        prober().check(&row, HOST, IP, port).await;
        assert_eq!(connections.load(Ordering::SeqCst), 1, "the control");
    }

    /// Fails if: a check goes to a stored high port above the range Sloga picks
    /// from.
    #[tokio::test]
    async fn a_port_above_the_range_is_not_connected_to() {
        let mut free = None;
        for port in 49152..=59999u16 {
            if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
                free = Some((listener, port));
                break;
            }
        }
        let (listener, port) = free.expect("a free port");
        let connections = count(listener);
        let (_, row) = home(port);
        assert_eq!(row.high_port, i32::from(port));
        assert!(!prober().check(&row, HOST, IP, port).await);
        assert_eq!(connections.load(Ordering::SeqCst), 0);

        let address = SocketAddrV4::new(IP, port);
        assert_eq!(prober().ask(HOST, address, "nonce").await, None);
        assert_eq!(connections.load(Ordering::SeqCst), 1, "the control");
    }

    /// Fails if: a host name that is an address itself, or holds more than a
    /// name, leads the connection past the fixed address.
    #[tokio::test]
    async fn a_name_cannot_lead_elsewhere() {
        let (port, connections) = counting().await;
        let (_, row) = home(port);
        for host in [
            "127.0.0.1",
            "[::1]",
            "0x7f000001",
            "2130706433",
            "user@127.0.0.1",
            "127.0.0.1/",
            "127.0.0.1#",
            "",
        ] {
            assert!(!prober().check(&row, host, IP, port).await, "{host:?}");
        }
        assert_eq!(connections.load(Ordering::SeqCst), 0);
    }

    /// Fails if: the name is looked up anywhere, or the fixed address is given
    /// for another name.
    #[tokio::test]
    async fn the_name_is_not_looked_up() {
        let pinned = |ip: Ipv4Addr| Pinned {
            host: HOST.to_string(),
            address: SocketAddrV4::new(ip, 443),
            network: None,
        };
        let expected: SocketAddr = "9.8.7.6:443".parse().unwrap();
        let resolved = pinned(IP).resolve(HOST.parse().unwrap()).await.unwrap();
        assert_eq!(resolved.collect::<Vec<_>>(), [expected]);

        assert!(pinned(IP)
            .resolve("localhost".parse().unwrap())
            .await
            .is_err());
        assert!(pinned(Ipv4Addr::LOCALHOST)
            .resolve(HOST.parse().unwrap())
            .await
            .is_err());
    }

    /// An HTTPS listener with the key of a simulated server. It answers with
    /// the bytes `answer` makes of the right signature and the request's head.
    async fn answering(
        answer: impl Fn(&str, &str) -> Vec<u8> + Send + Sync + 'static,
    ) -> (u16, TvServer) {
        let (listener, port) = listen_on_high_port().await;
        let (home, row) = home(port);
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(home.tls()));
        let home = Arc::new(home);
        let answer = Arc::new(answer);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (tls, home, answer) = (tls.clone(), home.clone(), answer.clone());
                tokio::spawn(async move {
                    let mut stream = tls.accept(stream).await.unwrap();
                    let mut head = vec![0; 4096];
                    let read = stream.read(&mut head).await.unwrap();
                    let head = String::from_utf8_lossy(&head[..read]).into_owned();
                    let nonce = head
                        .split_once("nonce=")
                        .and_then(|(_, rest)| rest.split_once('&'))
                        .map(|(nonce, _)| nonce)
                        .unwrap();
                    let address = format!("{IP}:{port}");
                    let signature = home.answer_check(HOST, &address, nonce).unwrap();
                    let _ = stream.write_all(&answer(&signature, &head)).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (port, row)
    }

    fn body(status: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn json(signature: &str, padding: usize) -> String {
        format!(
            r#"{{"signature":"{signature}","more":"{}"}}"#,
            "x".repeat(padding)
        )
    }

    /// Fails if: an answer other than a short 200 with the signature passes, or
    /// an unknown field makes a good one fail.
    #[tokio::test]
    async fn only_a_short_plain_answer_counts() {
        let (port, row) = answering(|signature, _| body("200 OK", &json(signature, 100))).await;
        assert!(prober().check(&row, HOST, IP, port).await, "the control");

        for status in ["201 Created", "404 Not Found", "500 Oops"] {
            let (port, row) =
                answering(move |signature, _| body(status, &json(signature, 0))).await;
            assert!(!prober().check(&row, HOST, IP, port).await, "{status}");
        }

        let (port, row) = answering(|signature, _| body("200 OK", &json(signature, 4096))).await;
        assert!(!prober().check(&row, HOST, IP, port).await, "too long");

        // The same without saying how long it is
        let (port, row) = answering(|signature, _| {
            let mut answer = b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n".to_vec();
            answer.extend(json(signature, 100_000).into_bytes());
            answer
        })
        .await;
        assert!(!prober().check(&row, HOST, IP, port).await, "endless");

        let (port, row) = answering(|signature, _| body("200 OK", signature)).await;
        assert!(!prober().check(&row, HOST, IP, port).await, "not JSON");
    }

    /// Fails if: a redirect is followed, even to the same server and with a
    /// good answer there.
    #[tokio::test]
    async fn a_redirect_is_not_followed() {
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let (port, row) = answering(move |signature, head| {
            if count.fetch_add(1, Ordering::SeqCst) > 0 {
                return body("200 OK", &json(signature, 0));
            }
            let target = head.split(' ').nth(1).unwrap();
            format!(
                "HTTP/1.1 302 Found\r\nlocation: {target}\r\ncontent-length: 0\r\n\
                 connection: close\r\n\r\n"
            )
            .into_bytes()
        })
        .await;
        assert!(!prober().check(&row, HOST, IP, port).await);
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        assert!(prober().check(&row, HOST, IP, port).await, "the control");
    }

    /// Fails if: a proxy carries the check.
    #[tokio::test]
    async fn no_proxy_is_used() {
        let (proxy, connections) = counting().await;
        let (_home, listener, row) = running().await;
        let prober = HttpProber {
            proxy: Some(reqwest::Proxy::all(format!("http://127.0.0.1:{proxy}")).unwrap()),
            ..prober()
        };
        assert!(prober.check(&row, HOST, IP, listener.port()).await);
        assert_eq!(connections.load(Ordering::SeqCst), 0);
    }

    /// Fails if: a server that accepts the connection and then says nothing
    /// holds the check up.
    #[tokio::test]
    async fn a_silent_server_is_given_up() {
        let (listener, port) = listen_on_high_port().await;
        tokio::spawn(async move {
            let mut open = vec![];
            while let Ok(stream) = listener.accept().await {
                open.push(stream);
            }
        });
        let (_, row) = home(port);
        let started = Instant::now();
        let prober = prober();
        let check = prober.check(&row, HOST, IP, port);
        let passed = tokio::time::timeout(Duration::from_secs(20), check).await;
        assert_eq!(passed, Ok(false));
        assert!(started.elapsed() < Duration::from_secs(8));
    }
}
