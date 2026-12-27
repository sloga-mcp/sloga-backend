//! Addresses and certificates of home servers
//!
//! Keeps DNS in step with what each server should have: an address goes out
//! once the server was reached there from outside, and is withdrawn as soon as
//! it should not be public anymore. Certificates are ordered for the key the
//! server has and renewed in time.
//!
//! Several processes can run this at once. Every piece of work is claimed in
//! the database first; a claim that was never let go of says that a process
//! was cut off, and whoever takes it over puts DNS right before anything else.
//!
//! With the feature switched off nothing outside is contacted, except to take
//! back what is still out there. The log names servers by id and never an
//! address.

use std::{
    collections::{HashMap, HashSet},
    fmt::Display,
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicBool, AtomicI64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use async_trait::async_trait;
use futures::{
    future::join,
    stream::{self, StreamExt},
};
use revolt_config::{config, FeaturesTv};
use revolt_database::{
    now_ms, tv_unlink_server, Database, TvCertState, TvCertificate, TvProbe, TvServer,
    TvServerState, AMQP, TV_ORDER_SPACING_MS,
};
use revolt_models::v0::UserFlags;
use revolt_result::{Error, ErrorType, Result};
use revolt_tv::{
    acme::{
        read_chain, renewal_time, validity, AcmeIssuer, CertIssuer, CertRequest, IssueError,
        IssueGate,
    },
    address::{allowed_ports, public_ipv4},
    dns::{CloudflareDns, DnsError, DnsProvider, ServerHost, SetError},
    probe::{HttpProber, Prober},
    standing::{standing_of, TvStanding},
    wanted::{address_wanted, certificate_wanted, hold_stale_sweep},
};
use tokio::time::{sleep, timeout};

const MINUTE_MS: i64 = 60 * 1000;
const HOUR_MS: i64 = 60 * MINUTE_MS;
const DAY_MS: i64 = 24 * HOUR_MS;

/// Pause between two passes
const PASS_EVERY: Duration = Duration::from_secs(10);
/// How long after a failure a row is left alone, doubled up to the longest
const FIRST_DELAY_MS: i64 = 10 * 1000;
const LONGEST_DELAY_MS: i64 = 5 * MINUTE_MS;

/// Age from which the claim on a server's address counts as abandoned. Longer
/// than any work under it takes
const CLAIM_LIFE_MS: i64 = 5 * MINUTE_MS;
/// Longest the work on one server's address takes
const WORK_TIMEOUT: Duration = Duration::from_secs(90);
/// Most servers changed, and most checked from outside, in one pass
const MAX_CHANGES: usize = 100;
const MAX_CHECKS: usize = 40;
/// Servers worked on at once
const CONCURRENCY: usize = 8;
/// A server that checked in longer ago is offline
const ONLINE_MS: i64 = 90 * 1000;
/// Least time between two checks of a server, doubled up to the longest while
/// they fail
const CHECK_SPACING_MS: i64 = 30 * 1000;
const LONGEST_CHECK_DELAY_MS: i64 = HOUR_MS;
/// No check is due by itself; the server can still ask for one
const NEVER_MS: i64 = 1 << 53;
/// An unlinked server that never confirms its clean-up is dropped after this
const ABANDONED_MS: i64 = 180 * DAY_MS;

/// As `CLAIM_LIFE_MS`, for certificates
const ORDER_CLAIM_LIFE_MS: i64 = 20 * MINUTE_MS;
/// As `WORK_TIMEOUT`, for certificates
const ORDER_TIMEOUT: Duration = Duration::from_secs(12 * 60);
/// Most certificate rows worked on in one pass, and at once
const MAX_ORDERS: usize = 10;
const ORDER_CONCURRENCY: usize = 4;
/// Minutes until the next try after the first, second, ... failure, but never
/// less than `TV_ORDER_SPACING_MS`
const ORDER_DELAYS_MIN: [i64; 5] = [1, 5, 30, 120, 720];
/// Wait after a certificate may have been issued without arriving here, and
/// after the authority's limit was reached
const LONG_ORDER_DELAY_MS: i64 = 12 * HOUR_MS;
/// How often the authority is asked when it wants a certificate renewed
const LOOK_EVERY_MS: i64 = 12 * HOUR_MS;
/// How often the rows that are not due are gone through, for servers that no
/// longer exist
const SWEEP_EVERY_MS: i64 = HOUR_MS;
/// Span the weekly allowance is counted over
const WEEK_MS: i64 = 7 * DAY_MS;
/// Tries to store a certificate that was issued
const STORE_TRIES: usize = 5;

pub async fn task(db: Database, _: AMQP) -> Result<()> {
    let cfg = (*config().await.features.tv).clone();
    let services = Services::new(&cfg);
    let worker = Worker::new(db, cfg, services, Arc::new(now_ms));

    join(
        repeat("addresses", || worker.address_pass()),
        repeat("certificates", || worker.certificate_pass()),
    )
    .await;
    Ok(())
}

/// Run a pass over and over. Only one that never returns stops it.
async fn repeat<F: std::future::Future<Output = Result<()>>>(what: &str, pass: impl Fn() -> F) {
    loop {
        if let Err(error) = pass().await {
            log::error!("tv: {what}: {:?}", error.error_type);
        }
        sleep(PASS_EVERY).await;
    }
}

/// Everything outside the worker talks to
struct Services {
    dns: Option<Arc<dyn DnsProvider>>,
    prober: Arc<dyn Prober>,
    issuer: Option<Arc<dyn CertIssuer>>,
}

impl Services {
    /// The real ones, as far as the settings are complete
    fn new(cfg: &FeaturesTv) -> Self {
        fn usable<T>(service: std::result::Result<T, impl Display>) -> Option<T> {
            service.map_err(|error| log::error!("tv: {error}")).ok()
        }

        Self {
            dns: cfg
                .dns_configured()
                .then(|| usable(CloudflareDns::new(cfg)))
                .flatten()
                .map(|dns| Arc::new(dns) as Arc<dyn DnsProvider>),
            prober: Arc::new(HttpProber::new()),
            issuer: cfg
                .acme_configured()
                .then(|| usable(AcmeIssuer::new(cfg)))
                .flatten()
                .map(|issuer| Arc::new(issuer) as Arc<dyn CertIssuer>),
        }
    }
}

type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

struct Worker {
    db: Database,
    cfg: FeaturesTv,
    /// `None`: nothing is published or withdrawn
    dns: Option<Arc<dyn DnsProvider>>,
    prober: Arc<dyn Prober>,
    /// `None`: no certificates are ordered
    issuer: Option<Arc<dyn CertIssuer>>,
    /// Unix ms
    clock: Clock,
    address_delays: Delays,
    certificate_delays: Delays,
    /// Whether withdrawals for missing check-ins were on hold in the last pass
    holding: AtomicBool,
    /// Servers whose DNS was written without a claim and is not put right yet
    leftovers: Mutex<HashMap<String, ServerHost>>,
    /// When the certificates that are not due were last gone through
    swept_at: AtomicI64,
}

/// Whoever a server belongs to
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Owner {
    standing: TvStanding,
    /// Deleted for good, not merely leaving
    gone: bool,
}

/// What the work on a server came to nothing for
#[derive(Debug)]
enum Trouble {
    /// Trying again is enough
    Again(String),
    /// DNS may differ from the row. The claim is kept, so that it is put right
    /// once the claim is old
    Unsure(String),
    /// DNS was changed, but by then the claim or the row was gone
    ClaimLost(ServerHost),
}

/// Text of a database error for the log: its kind, without any value
fn failed(error: Error) -> Trouble {
    Trouble::Again(kind_of(&error))
}

fn kind_of(error: &Error) -> String {
    format!("{:?}", error.error_type)
}

fn is_missing(error: &Error) -> bool {
    matches!(error.error_type, ErrorType::NotFound)
}

/// Rows to leave alone for a while, after a failure in this process
#[derive(Default)]
struct Delays(Mutex<HashMap<String, (i64, u32)>>);

impl Delays {
    fn waiting(&self, id: &str, now: i64) -> bool {
        let delays = self.0.lock().unwrap();
        delays.get(id).is_some_and(|(until, _)| now < *until)
    }

    fn failed(&self, id: &str, now: i64) {
        let mut delays = self.0.lock().unwrap();
        let (until, failures) = delays.entry(id.to_string()).or_default();
        *until = now + doubled(FIRST_DELAY_MS, *failures, LONGEST_DELAY_MS);
        *failures += 1;
    }

    fn worked(&self, id: &str) {
        self.0.lock().unwrap().remove(id);
    }

    /// Forget the rows that no longer exist
    fn keep(&self, ids: &HashSet<&str>) {
        let mut delays = self.0.lock().unwrap();
        delays.retain(|id, _| ids.contains(id.as_str()));
    }
}

/// `first`, doubled this many times, at most `longest`
fn doubled(first: i64, times: u32, longest: i64) -> i64 {
    first.saturating_mul(1 << times.min(20)).min(longest)
}

/// What to do about a server's address
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Nothing,
    /// Its owner is gone
    Unlink,
    /// Whoever worked on it last was cut off: make DNS match the row, and
    /// `keep` the address or not
    Repair {
        keep: bool,
    },
    Withdraw,
    /// It is unlinked and has nothing left to clean up
    Delete,
    /// Check it from outside, then publish or withdraw
    Check {
        ip: Ipv4Addr,
        port: u16,
    },
}

/// What besides the row decides on a [`Step`]
#[derive(Debug, Clone, Copy)]
struct Sight {
    now: i64,
    has_dns: bool,
    /// Addresses are not withdrawn for missing check-ins at the moment
    hold: bool,
    /// The claim was taken over from someone who never let go of it
    cut_off: bool,
}

fn next_step(cfg: &FeaturesTv, server: &TvServer, owner: Owner, sight: Sight) -> Step {
    let Sight { now, has_dns, .. } = sight;
    let wanted = address_wanted(cfg, server, owner.standing, now);
    let keep = wanted || (sight.hold && only_stale(cfg, server, owner, now));

    if sight.cut_off && has_dns {
        return Step::Repair { keep };
    }
    if owner.gone && server.state != TvServerState::Deleting {
        return Step::Unlink;
    }

    let published = server.applied_ip.as_deref();
    if published.is_some() && !keep {
        return if has_dns {
            Step::Withdraw
        } else {
            Step::Nothing
        };
    }
    if server.state == TvServerState::Deleting {
        let last_sign = server.last_seen.unwrap_or(server.created_at);
        return if server.clean_up_confirmed() || now.saturating_sub(last_sign) > ABANDONED_MS {
            Step::Delete
        } else {
            Step::Nothing
        };
    }
    if !wanted || !has_dns {
        return Step::Nothing;
    }

    match check_target(server, now) {
        Some((ip, port)) => {
            let address = ip.to_string();
            let is_published = published == Some(address.as_str());
            let last = server.probe.as_ref();
            // The last check of this very address and port
            let same = last.filter(|probe| probe.ip == address && probe.port == i32::from(port));

            let due = match (last, same) {
                (None, _) => i64::MIN,
                (Some(last), Some(same)) if is_published || !same.ok => {
                    same.next_at.max(last.checked_at + CHECK_SPACING_MS)
                }
                (Some(last), _) => last.checked_at + CHECK_SPACING_MS,
            };
            if now >= due {
                Step::Check { ip, port }
            } else if published.is_some() && same.is_some_and(|probe| !probe.ok) {
                Step::Withdraw
            } else {
                Step::Nothing
            }
        }
        // It cannot be checked. An address it no longer has may be someone
        // else's by now, and one without a check is from the computer it had
        // before
        None if published.is_some()
            && (published != server.desired_ip.as_deref() || server.probe.is_none()) =>
        {
            Step::Withdraw
        }
        None => Step::Nothing,
    }
}

/// Whether the address would be withdrawn only for missing check-ins. Never so
/// for a server without any: an address it has is from the computer it had
/// before.
fn only_stale(cfg: &FeaturesTv, server: &TvServer, owner: Owner, now: i64) -> bool {
    let seen = TvServer {
        last_seen: Some(now),
        ..server.clone()
    };
    server.last_seen.is_some()
        && !address_wanted(cfg, server, owner.standing, now)
        && address_wanted(cfg, &seen, owner.standing, now)
}

/// Whether an outside check of `checked` still says something about the server
/// as it is now: the same computer with the same key, at the same address
fn still_as_checked(checked: &TvServer, current: &TvServer) -> bool {
    current.credential_hash == checked.credential_hash
        && current.key_fingerprint == checked.key_fingerprint
        && current.desired_ip == checked.desired_ip
}

/// Where a server can be checked: its public address and the port it opened,
/// while it is online
fn check_target(server: &TvServer, now: i64) -> Option<(Ipv4Addr, u16)> {
    let seen = server.last_seen?;
    if now.saturating_sub(seen) > ONLINE_MS {
        return None;
    }

    let ip = public_ipv4(server.desired_ip.as_deref()?)?;
    let port = u16::try_from(server.port?).ok()?;
    allowed_ports(server).contains(&port).then_some((ip, port))
}

/// What to do about a certificate
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CertStep {
    Nothing,
    /// Whoever worked on it last was cut off: a proof may be left in DNS
    CleanUp,
    /// The server is gone and the row no longer counts
    Remove,
    /// Order the first certificate for this key
    Order,
    Renew,
    /// Ask the authority when to renew
    Look,
}

fn next_certificate_step(
    cfg: &FeaturesTv,
    row: &TvCertificate,
    server: Option<(&TvServer, Owner)>,
    can_order: bool,
    now: i64,
) -> CertStep {
    if let Some(at) = row.claimed_at {
        return if at < now - ORDER_CLAIM_LIFE_MS {
            CertStep::CleanUp
        } else {
            CertStep::Nothing
        };
    }

    let Some((server, owner)) = server else {
        return if counts(row, now) {
            CertStep::Nothing
        } else {
            CertStep::Remove
        };
    };

    let host = ServerHost::of(server, &cfg.domain);
    if !can_order
        || !certificate_wanted(cfg, server, owner.standing, now)
        || row.key_fingerprint != server.key_fingerprint
        || host.map_or(true, |host| host.as_str() != row.host)
        || now < row.next_attempt_at
    {
        return CertStep::Nothing;
    }

    match (&row.chain_pem, row.renew_at) {
        (None, _) => CertStep::Order,
        (Some(_), Some(at)) if at <= now => CertStep::Renew,
        (Some(_), _) => CertStep::Look,
    }
}

/// Whether a row counts against the weekly allowance
fn counts(row: &TvCertificate, now: i64) -> bool {
    row.counted_at.is_some_and(|at| at >= now - WEEK_MS)
}

/// Whether there can be something to do about a row, before its server is
/// read. `sweep`: also look whether the server still exists.
fn needs_a_look(row: &TvCertificate, now: i64, sweep: bool) -> bool {
    match row.claimed_at {
        Some(at) => at < now - ORDER_CLAIM_LIFE_MS,
        None => row.next_attempt_at <= now || (sweep && !counts(row, now)),
    }
}

/// The state of a row whose certificate is not being worked on. `WaitingOwner`
/// is up to the routes.
fn resting_state(row: &TvCertificate) -> TvCertState {
    match row.chain_pem {
        Some(_) => TvCertState::Issued,
        None => TvCertState::Queued,
    }
}

impl Worker {
    fn new(db: Database, cfg: FeaturesTv, services: Services, clock: Clock) -> Self {
        let dns = services.dns.filter(|_| cfg.dns_configured());
        let issuer = services
            .issuer
            .filter(|_| cfg.active() && cfg.acme_configured() && dns.is_some());

        Self {
            db,
            cfg,
            dns,
            prober: services.prober,
            issuer,
            clock,
            address_delays: Delays::default(),
            certificate_delays: Delays::default(),
            holding: AtomicBool::new(false),
            leftovers: Mutex::default(),
            swept_at: AtomicI64::new(0),
        }
    }

    fn now(&self) -> i64 {
        (self.clock)()
    }

    async fn owner(&self, user_id: &str) -> Result<Owner> {
        let user = match self.db.fetch_user(user_id).await {
            Ok(user) => user,
            Err(error) if is_missing(&error) => {
                return Ok(Owner {
                    standing: TvStanding::Leaving,
                    gone: true,
                })
            }
            Err(error) => return Err(error),
        };

        Ok(Owner {
            standing: standing_of(&self.db, &user).await?,
            gone: user.flags.unwrap_or_default() & UserFlags::Deleted as i32 != 0,
        })
    }

    /// The owners of these servers. One that cannot be read is left out, and
    /// nothing is decided about their servers.
    async fn owners(&self, servers: &[TvServer]) -> HashMap<String, Owner> {
        let ids: HashSet<&str> = servers
            .iter()
            .map(|server| server.owner_id.as_str())
            .collect();
        stream::iter(ids)
            .map(|id| async move {
                match self.owner(id).await {
                    Ok(owner) => Some((id.to_string(), owner)),
                    Err(error) => {
                        log::error!("tv: owner {id}: {}", kind_of(&error));
                        None
                    }
                }
            })
            .buffer_unordered(CONCURRENCY)
            .filter_map(|owner| async move { owner })
            .collect()
            .await
    }

    // --- Addresses ---

    async fn address_pass(&self) -> Result<()> {
        let servers = self.db.fetch_all_tv_servers().await?;
        let leftovers = self.leftovers.lock().unwrap().clone();
        let ids = servers.iter().map(|server| &server.id);
        self.address_delays
            .keep(&ids.chain(leftovers.keys()).map(String::as_str).collect());
        let owners = self.owners(&servers).await;
        let now = self.now();
        let hold = self.hold(&servers, &owners, now);

        let mut changes = vec![];
        let mut checks = vec![];
        for server in &servers {
            let Some(owner) = owners.get(&server.owner_id) else {
                continue;
            };
            let claim = server.dns_claimed_at;
            let cut_off = claim.is_some_and(|at| at < now - CLAIM_LIFE_MS);
            if (claim.is_some() && !cut_off)
                || self.address_delays.waiting(&server.id, now)
                || leftovers.contains_key(&server.id)
            {
                continue;
            }

            let sight = Sight {
                now,
                has_dns: self.dns.is_some(),
                hold,
                cut_off,
            };
            match next_step(&self.cfg, server, *owner, sight) {
                Step::Nothing => {}
                Step::Check { .. } => {
                    let last = server.probe.as_ref().map(|probe| probe.checked_at);
                    checks.push((last, server.id.as_str()));
                }
                _ => changes.push(server.id.as_str()),
            }
        }

        // What has to go goes first; of the checks the longest waiting ones
        checks.sort_unstable();
        let work = changes
            .into_iter()
            .take(MAX_CHANGES)
            .chain(checks.into_iter().take(MAX_CHECKS).map(|(_, id)| id));
        let work = stream::iter(work)
            .for_each_concurrent(CONCURRENCY, |id| self.work_on_address(id, hold));
        let left = leftovers
            .iter()
            .filter(|(id, _)| !self.address_delays.waiting(id, now));
        let left = stream::iter(left)
            .for_each_concurrent(CONCURRENCY, |(id, host)| self.work_on_leftover(id, host));
        join(work, left).await;
        Ok(())
    }

    async fn work_on_leftover(&self, id: &str, host: &ServerHost) {
        if self.put_right(id, host).await {
            self.leftovers.lock().unwrap().remove(id);
            self.address_delays.worked(id);
        } else {
            log::error!("tv: server {id}: its address may still be in DNS");
            self.address_delays.failed(id, self.now());
        }
    }

    /// Whether so many servers went quiet at once that the fault is more
    /// likely here
    fn hold(&self, servers: &[TvServer], owners: &HashMap<String, Owner>, now: i64) -> bool {
        let published: Vec<&TvServer> = servers
            .iter()
            .filter(|server| server.applied_ip.is_some())
            .collect();
        let stale = published
            .iter()
            .filter(|server| {
                owners
                    .get(&server.owner_id)
                    .is_some_and(|owner| only_stale(&self.cfg, server, *owner, now))
            })
            .count();

        let hold = hold_stale_sweep(&self.cfg, published.len(), stale);
        if hold != self.holding.swap(hold, Ordering::SeqCst) {
            if hold {
                log::error!(
                    "tv: {stale} of {} published servers went quiet; their addresses are kept",
                    published.len()
                );
            } else {
                log::info!("tv: quiet servers lose their addresses again");
            }
        }
        hold
    }

    /// Claim a server, decide again with the claim held, and do it
    async fn work_on_address(&self, id: &str, hold: bool) {
        let (claimed_at, cut_off) = match self.claim_address(id).await {
            Ok(Some(claim)) => claim,
            Ok(None) => return,
            Err(error) => {
                log::error!("tv: server {id}: {}", kind_of(&error));
                return self.address_delays.failed(id, self.now());
            }
        };

        let work = self.address_step(id, claimed_at, cut_off, hold);
        let result = timeout(WORK_TIMEOUT, work)
            .await
            .unwrap_or_else(|_| Err(Trouble::Unsure("it took too long".to_string())));
        let trouble = match result {
            Ok(()) => {
                self.address_delays.worked(id);
                return self.release_address(id, claimed_at).await;
            }
            Err(trouble) => trouble,
        };

        self.address_delays.failed(id, self.now());
        match trouble {
            // The next one has to know that someone was cut off here
            Trouble::Again(why) if cut_off => log::error!("tv: server {id}: {why}"),
            Trouble::Again(why) => {
                log::error!("tv: server {id}: {why}");
                self.release_address(id, claimed_at).await;
            }
            Trouble::Unsure(why) => {
                log::error!("tv: server {id}: {why}; its address is put right later")
            }
            Trouble::ClaimLost(host) => {
                if !self.put_right(id, &host).await {
                    // The next passes go on with it
                    self.leftovers.lock().unwrap().insert(id.to_string(), host);
                }
            }
        }
    }

    /// The claim made, and whether it was taken over. `None` if there is none
    /// to be had
    async fn claim_address(&self, id: &str) -> Result<Option<(i64, bool)>> {
        let server = match self.db.fetch_tv_server(id).await {
            Ok(server) => server,
            Err(error) if is_missing(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        let now = self.now();
        let stale_before = now - CLAIM_LIFE_MS;
        if server.dns_claimed_at.is_some_and(|at| at >= stale_before) {
            return Ok(None);
        }

        let claimed = self.db.claim_tv_dns(id, now, stale_before).await?;
        Ok(claimed.then_some((now, server.dns_claimed_at.is_some())))
    }

    async fn release_address(&self, id: &str, claimed_at: i64) {
        if let Err(error) = self.db.release_tv_dns(id, claimed_at).await {
            log::error!("tv: server {id}: {}", kind_of(&error));
        }
    }

    async fn address_step(
        &self,
        id: &str,
        claimed_at: i64,
        cut_off: bool,
        hold: bool,
    ) -> std::result::Result<(), Trouble> {
        let server = match self.db.fetch_tv_server(id).await {
            Ok(server) => server,
            Err(error) if is_missing(&error) => return Ok(()),
            Err(error) => return Err(failed(error)),
        };
        let owner = self.owner(&server.owner_id).await.map_err(failed)?;
        let sight = Sight {
            now: self.now(),
            has_dns: self.dns.is_some(),
            hold,
            cut_off,
        };

        match next_step(&self.cfg, &server, owner, sight) {
            Step::Nothing => Ok(()),
            Step::Unlink => {
                if tv_unlink_server(&self.db, id).await.map_err(failed)? {
                    log::info!("tv: server {id}: unlinked, its owner is gone");
                }
                Ok(())
            }
            Step::Repair { keep } => self.repair(&server, claimed_at, keep).await,
            Step::Withdraw => self.withdraw(&server, claimed_at).await,
            Step::Delete => {
                // Nothing is known to be out there. Look once more: after this
                // nobody would
                if let Some(dns) = &self.dns {
                    dns.clear_a(&self.host(&server)?)
                        .await
                        .map_err(dns_failed)?;
                }
                self.db.delete_tv_server(id).await.map_err(failed)?;
                log::info!("tv: server {id}: deleted");
                Ok(())
            }
            Step::Check { ip, port } => self.check(&server, claimed_at, ip, port).await,
        }
    }

    fn host(&self, server: &TvServer) -> std::result::Result<ServerHost, Trouble> {
        ServerHost::of(server, &self.cfg.domain)
            .ok_or_else(|| Trouble::Again("it has no usable host name".to_string()))
    }

    fn dns(&self) -> std::result::Result<&dyn DnsProvider, Trouble> {
        self.dns
            .as_deref()
            .ok_or_else(|| Trouble::Again("no DNS is configured".to_string()))
    }

    /// Take the address out of DNS, then out of the row
    async fn withdraw(
        &self,
        server: &TvServer,
        claimed_at: i64,
    ) -> std::result::Result<(), Trouble> {
        let host = self.host(server)?;
        self.dns()?.clear_a(&host).await.map_err(dns_failed)?;
        self.store_address(server, host, claimed_at, None).await?;
        log::info!("tv: server {}: address withdrawn", server.id);
        Ok(())
    }

    /// Note in the row what DNS says now
    async fn store_address(
        &self,
        server: &TvServer,
        host: ServerHost,
        claimed_at: i64,
        ip: Option<&str>,
    ) -> std::result::Result<(), Trouble> {
        match self.db.set_tv_applied_ip(&server.id, claimed_at, ip).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(Trouble::ClaimLost(host)),
            Err(error) => Err(Trouble::Unsure(kind_of(&error))),
        }
    }

    async fn check(
        &self,
        server: &TvServer,
        claimed_at: i64,
        ip: Ipv4Addr,
        port: u16,
    ) -> std::result::Result<(), Trouble> {
        match self.look_from_outside(server, claimed_at, ip, port).await? {
            Some(ok) => self.follow_check(server, claimed_at, ip, ok).await,
            None => Ok(()),
        }
    }

    /// Check a server and store the result. Returns whether it was reached,
    /// `None` if the result does not count.
    async fn look_from_outside(
        &self,
        server: &TvServer,
        claimed_at: i64,
        ip: Ipv4Addr,
        port: u16,
    ) -> std::result::Result<Option<bool>, Trouble> {
        let host = self.host(server)?;
        let ok = self.prober.check(server, host.as_str(), ip, port).await;

        let now = self.now();
        let address = ip.to_string();
        let failures = match &server.probe {
            _ if ok => 0,
            Some(last) if last.ip == address && last.port == i32::from(port) => {
                last.failures.saturating_add(1)
            }
            _ => 1,
        };
        let probe = TvProbe {
            ip: address,
            port: port.into(),
            ok,
            checked_at: now,
            failures,
            next_at: match failures {
                0 => NEVER_MS,
                _ => {
                    let times = u32::try_from(failures - 1).unwrap_or_default();
                    now + doubled(CHECK_SPACING_MS, times, LONGEST_CHECK_DELAY_MS)
                }
            },
        };
        // Stored whatever comes next: it keeps the checks apart
        if !self
            .db
            .set_tv_probe(server, claimed_at, &probe)
            .await
            .map_err(failed)?
        {
            // Nothing was written: someone else is at work, it was unlinked, or
            // it has another key or computer by now
            return Ok(None);
        }
        Ok(Some(ok))
    }

    /// Publish or withdraw the address `ip`, at which `server` was reached
    /// (`ok`) or not
    async fn follow_check(
        &self,
        server: &TvServer,
        claimed_at: i64,
        ip: Ipv4Addr,
        ok: bool,
    ) -> std::result::Result<(), Trouble> {
        let host = self.host(server)?;
        let id = &server.id;
        let address = ip.to_string();

        // That took a moment. Is it still the computer and the address to
        // publish?
        let current = match self.db.fetch_tv_server(id).await {
            Ok(current) => current,
            Err(error) if is_missing(&error) => return Ok(()),
            Err(error) => return Err(failed(error)),
        };
        let owner = self.owner(&current.owner_id).await.map_err(failed)?;
        if !address_wanted(&self.cfg, &current, owner.standing, self.now())
            || !still_as_checked(server, &current)
        {
            return Ok(());
        }

        let published = current.applied_ip.as_deref();
        if !ok {
            log::info!("tv: server {id}: not reached from outside");
            return match published {
                Some(_) => self.withdraw(&current, claimed_at).await,
                None => Ok(()),
            };
        }

        if let Err(error) = self.dns()?.set_a(&host, ip).await {
            if !error.untouched {
                return Err(Trouble::Unsure(error.to_string()));
            }
            // So whatever is out there is the old address
            if published.is_some_and(|old| old != address) {
                self.withdraw(&current, claimed_at).await?;
            }
            return Err(Trouble::Again(error.to_string()));
        }
        self.store_address(server, host, claimed_at, Some(&address))
            .await?;
        if published != Some(address.as_str()) {
            log::info!("tv: server {id}: address published");
        }
        Ok(())
    }

    /// Make DNS say what the row says, or nothing
    async fn repair(
        &self,
        server: &TvServer,
        claimed_at: i64,
        keep: bool,
    ) -> std::result::Result<(), Trouble> {
        let host = self.host(server)?;
        let dns = self.dns()?;
        let id = &server.id;

        // Not put back when the row knows better: the server is somewhere else
        // by now, or was not reached there, or is another computer that was not
        // checked yet
        let published = server.applied_ip.as_deref();
        let unreached = match &server.probe {
            Some(last) => !last.ok && Some(last.ip.as_str()) == published,
            None => true,
        };
        let keep = keep && !unreached && server.applied_ip == server.desired_ip;

        if let Some(ip) = published.filter(|_| keep).and_then(public_ipv4) {
            match dns.set_a(&host, ip).await {
                Ok(()) => {
                    log::info!("tv: server {id}: address put right");
                    return Ok(());
                }
                // Nothing was written, and nothing will be while that record is
                // there. Ours goes, so that this is settled
                Err(SetError {
                    error: DnsError::Foreign,
                    ..
                }) => {}
                Err(error) => return Err(Trouble::Unsure(error.to_string())),
            }
        }

        dns.clear_a(&host)
            .await
            .map_err(|error| Trouble::Unsure(error.to_string()))?;
        if published.is_some() {
            self.store_address(server, host, claimed_at, None).await?;
        }
        log::info!("tv: server {id}: address put right");
        Ok(())
    }

    /// DNS was written without the right to. Undo it if the row is gone,
    /// otherwise make DNS match the row. One try; false if it is still to be
    /// done, which nothing in the database says.
    async fn put_right(&self, id: &str, host: &ServerHost) -> bool {
        timeout(WORK_TIMEOUT, self.try_to_put_right(id, host))
            .await
            .unwrap_or(false)
    }

    async fn try_to_put_right(&self, id: &str, host: &ServerHost) -> bool {
        let Some(dns) = &self.dns else {
            return false;
        };

        let now = self.now();
        match self.db.claim_tv_dns(id, now, now - CLAIM_LIFE_MS).await {
            Ok(true) => {}
            // Someone else is at work, or there is no row
            Ok(false) => {
                return match self.db.fetch_tv_server(id).await {
                    Err(error) if is_missing(&error) => dns.clear_a(host).await.is_ok(),
                    _ => false,
                }
            }
            Err(_) => return false,
        }

        // Not deciding anything: that is for the next pass
        let result = match self.db.fetch_tv_server(id).await {
            Ok(server) => self.repair(&server, now, true).await,
            Err(error) => Err(failed(error)),
        };
        match result {
            Ok(()) => {
                self.release_address(id, now).await;
                true
            }
            Err(Trouble::ClaimLost(_)) => false,
            // The claim stays, and is found when it is old
            Err(_) => true,
        }
    }

    // --- Certificates ---

    async fn certificate_pass(&self) -> Result<()> {
        let rows = self.db.fetch_all_tv_certificates().await?;
        self.certificate_delays
            .keep(&rows.iter().map(|row| row.id.as_str()).collect());

        // A row rests for months. Its server is read only when the row is due,
        // and now and then to see whether it still exists
        let now = self.now();
        let sweep = now - self.swept_at.load(Ordering::SeqCst) >= SWEEP_EVERY_MS;
        if sweep {
            self.swept_at.store(now, Ordering::SeqCst);
        }
        let rows: Vec<TvCertificate> = rows
            .into_iter()
            .filter(|row| needs_a_look(row, now, sweep))
            .filter(|row| !self.certificate_delays.waiting(&row.id, now))
            .collect();
        // Nothing is decided about one that cannot be read
        let rows: Vec<_> = stream::iter(&rows)
            .map(|row| async move {
                let server = self.server_of(&row.id).await;
                if let Err(error) = &server {
                    log::error!("tv: certificate {}: {}", row.id, kind_of(error));
                }
                (row, server)
            })
            .buffered(CONCURRENCY)
            .filter_map(|(row, server)| async move { Some((row, server.ok()?)) })
            .collect()
            .await;

        let mut orders = vec![];
        let mut others = vec![];
        for (row, server) in &rows {
            let server = server.as_ref().map(|(server, owner)| (server, *owner));
            let can_order = self.issuer.is_some();
            match next_certificate_step(&self.cfg, row, server, can_order, now) {
                CertStep::Nothing => {}
                CertStep::Order => orders.push(*row),
                _ => others.push(*row),
            }
        }

        if !orders.is_empty() {
            orders.sort_by_key(|row| row.next_attempt_at);
            orders.truncate(self.orders_left(now).await?);
        }
        let work = others.into_iter().chain(orders).take(MAX_ORDERS);
        stream::iter(work)
            .for_each_concurrent(ORDER_CONCURRENCY, |row| self.work_on_certificate(&row.id))
            .await;
        Ok(())
    }

    /// How many first certificates may still be ordered this week
    async fn orders_left(&self, now: i64) -> Result<usize> {
        let counted = self.db.count_tv_certificates_since(now - WEEK_MS).await?;
        let left = self.cfg.certs_per_week.saturating_sub(counted);
        Ok(usize::try_from(left).unwrap_or(usize::MAX))
    }

    async fn work_on_certificate(&self, id: &str) {
        // Cut off, it leaves its claim, which is found when it is old
        let result = timeout(ORDER_TIMEOUT, self.certificate_step(id))
            .await
            .unwrap_or_else(|_| Err("it took too long".to_string()));
        match result {
            Ok(()) => self.certificate_delays.worked(id),
            Err(why) => {
                log::error!("tv: certificate {id}: {why}");
                self.certificate_delays.failed(id, self.now());
            }
        }
    }

    /// The server a certificate is for, `None` if it is gone
    async fn server_of(&self, id: &str) -> Result<Option<(TvServer, Owner)>> {
        match self.db.fetch_tv_server(id).await {
            Ok(server) => {
                let owner = self.owner(&server.owner_id).await?;
                Ok(Some((server, owner)))
            }
            Err(error) if is_missing(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Decide what a row needs, claim it, decide again, and do it
    async fn certificate_step(&self, id: &str) -> std::result::Result<(), String> {
        let kind = |error: Error| kind_of(&error);
        let decide = || async {
            let Some(row) = self.db.fetch_tv_certificate(id).await.map_err(kind)? else {
                return Ok::<_, String>(None);
            };
            let server = self.server_of(id).await.map_err(kind)?;
            Ok(Some((row, server)))
        };
        let step_for = |row: &TvCertificate, server: &Option<(TvServer, Owner)>| {
            let server = server.as_ref().map(|(server, owner)| (server, *owner));
            next_certificate_step(&self.cfg, row, server, self.issuer.is_some(), self.now())
        };

        let Some((row, server)) = decide().await? else {
            return Ok(());
        };
        let step = step_for(&row, &server);
        let now = self.now();
        // Only a clean-up takes over a claim
        let stale_before = match step {
            CertStep::Nothing => return Ok(()),
            CertStep::CleanUp => now - ORDER_CLAIM_LIFE_MS,
            _ => i64::MIN,
        };
        if !self
            .db
            .claim_tv_certificate(id, now, stale_before)
            .await
            .map_err(kind)?
        {
            return Ok(());
        }

        let Some((claimed, server)) = decide().await? else {
            return Ok(());
        };
        if step == CertStep::CleanUp {
            return self.clean_up_proof(&claimed, now).await;
        }
        let free = TvCertificate {
            claimed_at: None,
            ..claimed
        };
        let step = step_for(&free, &server);
        let host = server
            .as_ref()
            .and_then(|(server, _)| ServerHost::of(server, &self.cfg.domain));
        match (step, server, host) {
            (CertStep::Remove, _, _) => {
                // Nobody would find a proof after this
                self.clear_proof(&free).await?;
                self.db.delete_tv_certificate(id).await.map_err(kind)?;
                Ok(())
            }
            (CertStep::Look, ..) => self.look(&free, now).await,
            (CertStep::Order | CertStep::Renew, Some((server, _)), Some(host)) => {
                self.order(&free, &server, host, now).await
            }
            // Something changed since
            _ => self.let_go(&free, now).await,
        }
    }

    /// End a claim and leave the row as it is
    async fn let_go(
        &self,
        row: &TvCertificate,
        claimed_at: i64,
    ) -> std::result::Result<(), String> {
        let row = TvCertificate {
            state: match row.state {
                TvCertState::WaitingOwner => resting_state(row),
                state => state,
            },
            ..row.clone()
        };
        self.db
            .finish_tv_certificate(claimed_at, &row.key_fingerprint, &row)
            .await
            .map(|_| ())
            .map_err(|error| kind_of(&error))
    }

    /// Remove what a cut-off order may have left in DNS
    async fn clean_up_proof(
        &self,
        row: &TvCertificate,
        claimed_at: i64,
    ) -> std::result::Result<(), String> {
        self.clear_proof(row).await?;
        self.let_go(row, claimed_at).await
    }

    /// Take the proofs for this row out of DNS. After an error the claim is to
    /// stay, so that it is tried again once the claim is old.
    async fn clear_proof(&self, row: &TvCertificate) -> std::result::Result<(), String> {
        let host = ServerHost::of_certificate(row, &self.cfg.domain);
        let (Some(dns), Some(host)) = (&self.dns, host) else {
            return Ok(());
        };
        dns.clear_txt(&host)
            .await
            .map_err(|error| error.to_string())
    }

    /// Ask when the certificate should be renewed
    async fn look(&self, row: &TvCertificate, claimed_at: i64) -> std::result::Result<(), String> {
        let (Some(chain), Some(issuer)) = (&row.chain_pem, &self.issuer) else {
            return self.let_go(row, claimed_at).await;
        };

        let window = match issuer.renewal_window(chain).await {
            Ok(window) => Some(window),
            Err(error) => {
                log::warn!("tv: certificate {}: no renewal window: {error}", row.id);
                None
            }
        };
        let now = self.now();
        let renew_at = match validity(chain) {
            Some(valid) => renewal_time(valid, window, row.renew_at),
            // Nobody can use it
            None => now,
        };
        let row = TvCertificate {
            renew_at: Some(renew_at),
            attempts: 0,
            next_attempt_at: renew_at.min(now + LOOK_EVERY_MS),
            ..row.clone()
        };
        self.let_go(&row, claimed_at).await
    }

    /// Order a certificate and store it
    async fn order(
        &self,
        row: &TvCertificate,
        server: &TvServer,
        host: ServerHost,
        claimed_at: i64,
    ) -> std::result::Result<(), String> {
        let id = &row.id;
        let kind = |error: Error| kind_of(&error);
        let (Some(dns), Some(issuer)) = (&self.dns, &self.issuer) else {
            return self.let_go(row, claimed_at).await;
        };

        // Counted before it starts, so that being cut off counts as a failure
        let attempts = row.attempts.saturating_add(1);
        let failed_for = |delay: i64| TvCertificate {
            state: match row.chain_pem {
                Some(_) => TvCertState::Issued,
                None => TvCertState::Failed,
            },
            attempts,
            next_attempt_at: self.now() + delay,
            ..row.clone()
        };
        let request = CertRequest::new(
            host,
            &row.csr,
            &server.key_fingerprint,
            row.chain_pem.as_deref(),
        );
        let Some(request) = request else {
            log::error!("tv: certificate {id}: the stored request cannot be used");
            return self
                .let_go(&failed_for(LONG_ORDER_DELAY_MS), claimed_at)
                .await;
        };

        let begun = TvCertificate {
            state: resting_state(row),
            ..failed_for(order_delay(attempts))
        };
        let Some(claimed_at) = self
            .store_and_claim(&begun, claimed_at)
            .await
            .map_err(kind)?
        else {
            return Ok(());
        };

        let gate = Gate {
            worker: self,
            row: &begun,
            claimed_at: AtomicI64::new(claimed_at),
        };
        let outcome = issuer.issue(&request, dns.as_ref(), &gate).await;
        let claimed_at = gate.claimed_at.load(Ordering::SeqCst);

        let now = self.now();
        let chain = outcome.result.and_then(|chain| {
            match read_chain(&chain, &request, now) {
                Some(info) => Ok((chain, info)),
                // For another name or key, or not valid
                None => Err(IssueError::Refused(None)),
            }
        });
        let done = match chain {
            Ok((chain, info)) => TvCertificate {
                state: TvCertState::Issued,
                chain_pem: Some(chain),
                serial: Some(info.serial),
                not_after: Some(info.not_after),
                renew_at: Some(renewal_time((info.not_before, info.not_after), None, None)),
                issued_at: Some(now),
                attempts: 0,
                next_attempt_at: now + LOOK_EVERY_MS,
                ..row.clone()
            },
            // Not wanted anymore, or the allowance is used up. The order was
            // placed, so the next one has to wait like after a failure
            Err(IssueError::Withheld) => TvCertificate {
                state: resting_state(row),
                ..failed_for(order_delay(attempts))
            },
            Err(error) => {
                log::error!("tv: certificate {id}: {error}");
                let late = outcome.finalized || error == IssueError::RateLimited;
                failed_for(if late {
                    LONG_ORDER_DELAY_MS
                } else {
                    order_delay(attempts)
                })
            }
        };

        let stored = self.store(&done, claimed_at).await;
        if outcome.proof_left {
            // A claim nobody lets go of has the proof removed later
            log::error!("tv: certificate {id}: a proof is left in DNS");
            let now = self.now().max(claimed_at + 1);
            self.db
                .claim_tv_certificate(id, now, i64::MIN)
                .await
                .map_err(kind)?;
        }
        if stored.map_err(kind)? && done.issued_at != row.issued_at {
            log::info!("tv: certificate {id}: issued");
        }
        Ok(())
    }

    /// End a claim with this row, and try harder: it may hold a certificate
    /// that cannot be ordered again soon
    async fn store(&self, row: &TvCertificate, claimed_at: i64) -> Result<bool> {
        let mut tries = 1;
        loop {
            let stored = self
                .db
                .finish_tv_certificate(claimed_at, &row.key_fingerprint, row)
                .await;
            if stored.is_ok() || tries == STORE_TRIES {
                return stored;
            }
            tries += 1;
            sleep(Duration::from_secs(1)).await;
        }
    }

    /// Store a row in the middle of work on it. Returns the new claim, `None`
    /// if the old one was lost or the key is another one by now.
    async fn store_and_claim(&self, row: &TvCertificate, claimed_at: i64) -> Result<Option<i64>> {
        if !self
            .db
            .finish_tv_certificate(claimed_at, &row.key_fingerprint, row)
            .await?
        {
            return Ok(None);
        }

        // Later than the last one, so the two cannot be confused
        let now = self.now().max(claimed_at + 1);
        let claimed = self.db.claim_tv_certificate(&row.id, now, i64::MIN).await?;
        Ok(claimed.then_some(now))
    }
}

fn order_delay(attempts: i32) -> i64 {
    let last = ORDER_DELAYS_MIN.len() - 1;
    let nth = usize::try_from(attempts.saturating_sub(1)).unwrap_or_default();
    (ORDER_DELAYS_MIN[nth.min(last)] * MINUTE_MS).max(TV_ORDER_SPACING_MS)
}

/// Nothing was changed, or doing it again changes it
fn dns_failed(error: DnsError) -> Trouble {
    Trouble::Again(error.to_string())
}

/// The last look before a certificate is ordered for good
struct Gate<'a> {
    worker: &'a Worker,
    row: &'a TvCertificate,
    /// The claim held now
    claimed_at: AtomicI64,
}

impl Gate<'_> {
    async fn is_open(&self, renewal: bool) -> Result<bool> {
        let Gate { worker, row, .. } = self;
        let Some((server, owner)) = worker.server_of(&row.id).await? else {
            return Ok(false);
        };
        let now = worker.now();
        if !certificate_wanted(&worker.cfg, &server, owner.standing, now)
            || server.key_fingerprint != row.key_fingerprint
        {
            return Ok(false);
        }

        // From here on there may be a certificate, whatever happens to this
        // process: count it now, and do not order another one soon
        let counted = TvCertificate {
            counted_at: (!renewal).then_some(now),
            next_attempt_at: now + LONG_ORDER_DELAY_MS,
            ..(*row).clone()
        };
        let held = self.claimed_at.load(Ordering::SeqCst);
        let Some(claimed_at) = worker.store_and_claim(&counted, held).await? else {
            return Ok(false);
        };
        self.claimed_at.store(claimed_at, Ordering::SeqCst);

        if renewal {
            return Ok(true);
        }
        // Others may have counted theirs meanwhile
        let total = worker.db.count_tv_certificates_since(now - WEEK_MS).await?;
        Ok(total <= worker.cfg.certs_per_week)
    }
}

#[async_trait]
impl IssueGate for Gate<'_> {
    async fn may_finalize(&self, renewal: bool) -> bool {
        self.is_open(renewal).await.unwrap_or_else(|error| {
            log::error!("tv: certificate {}: {}", self.row.id, kind_of(&error));
            false
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddrV4,
        sync::atomic::{AtomicU32, AtomicU64},
    };

    use futures::future::{join_all, BoxFuture};
    use revolt_database::{
        test_teardown::TestDatabaseGuard, Account, DatabaseInfo, DeletionInfo, EmailVerification,
        PartialUser, TvCertificateRequest, TvCheckInRecord, TvComputerChange, User,
    };
    use revolt_tv::{
        acme::{FakeIssuer, FakeOrder, IssueOutcome},
        dns::FakeDns,
        probe::FakeProber,
        sim::SimHome,
    };

    use super::*;

    static NEXT_DB: AtomicU32 = AtomicU32::new(0);

    const PORT: u16 = 443;

    fn id(n: u8) -> String {
        format!("server-{n}")
    }

    /// Hash of the credential a server signs in with
    fn credential(n: u8) -> String {
        format!("credential-{n}")
    }

    fn owner(n: u8) -> String {
        format!("owner-{n}")
    }

    fn host(n: u8) -> String {
        format!("home{n}.sloga.tv")
    }

    fn ip(n: u8) -> Ipv4Addr {
        Ipv4Addr::new(9, 8, 7, n)
    }

    /// The record names of this server's calls
    fn call(what: &str, n: u8) -> String {
        format!("{what} {}", host(n))
    }

    fn settings() -> FeaturesTv {
        FeaturesTv {
            enabled: true,
            allowed_users: vec!["*".to_string()],
            code_key: "ab".repeat(32),
            dns_api_token: "token".to_string(),
            dns_zone_id: "zone".to_string(),
            acme_directory: "https://127.0.0.1:1/directory".to_string(),
            acme_credentials: "{}".to_string(),
            ..Default::default()
        }
    }

    /// A worker with nothing real around it but the database
    struct Setup {
        db: Database,
        dns: Arc<FakeDns>,
        prober: Arc<FakeProber>,
        issuer: Arc<FakeIssuer>,
        clock: Arc<AtomicI64>,
        cfg: FeaturesTv,
        worker: Worker,
        homes: Mutex<HashMap<u8, SimHome>>,
        _guard: TestDatabaseGuard,
    }

    async fn setup(cfg: FeaturesTv) -> Setup {
        assert!(
            std::env::var("TEST_DB").is_ok(),
            "TEST_DB has to be REFERENCE or MONGODB"
        );
        let name = format!(
            "revolt_test_tvdns{}x{}x{}",
            std::process::id(),
            now_ms(),
            NEXT_DB.fetch_add(1, Ordering::SeqCst)
        );
        let db = DatabaseInfo::Test(name).connect().await.unwrap();
        let guard = TestDatabaseGuard::arm(&db).await;

        let dns = Arc::new(FakeDns::default());
        let prober = Arc::new(FakeProber::default());
        let issuer = Arc::new(FakeIssuer::default());
        let clock = Arc::new(AtomicI64::new(now_ms()));
        let worker = worker(
            &db,
            &cfg,
            dns.clone(),
            prober.clone(),
            issuer.clone(),
            &clock,
        );
        Setup {
            db,
            dns,
            prober,
            issuer,
            clock,
            cfg,
            worker,
            homes: Mutex::default(),
            _guard: guard,
        }
    }

    fn worker(
        db: &Database,
        cfg: &FeaturesTv,
        dns: Arc<dyn DnsProvider>,
        prober: Arc<dyn Prober>,
        issuer: Arc<dyn CertIssuer>,
        clock: &Arc<AtomicI64>,
    ) -> Worker {
        let services = Services {
            dns: Some(dns),
            prober,
            issuer: Some(issuer),
        };
        let clock = clock.clone();
        let clock = Arc::new(move || clock.load(Ordering::SeqCst));
        Worker::new(db.clone(), cfg.clone(), services, clock)
    }

    impl Setup {
        fn now(&self) -> i64 {
            self.clock.load(Ordering::SeqCst)
        }

        fn advance(&self, ms: i64) {
            self.clock.fetch_add(ms, Ordering::SeqCst);
        }

        /// Another process on the same database and the same world
        fn another(&self, cfg: &FeaturesTv) -> Worker {
            worker(
                &self.db,
                cfg,
                self.dns.clone(),
                self.prober.clone(),
                self.issuer.clone(),
                &self.clock,
            )
        }

        fn with_dns(&self, dns: Arc<dyn DnsProvider>) -> Worker {
            worker(
                &self.db,
                &self.cfg,
                dns,
                self.prober.clone(),
                self.issuer.clone(),
                &self.clock,
            )
        }

        fn with_prober(&self, prober: Arc<dyn Prober>) -> Worker {
            worker(
                &self.db,
                &self.cfg,
                self.dns.clone(),
                prober,
                self.issuer.clone(),
                &self.clock,
            )
        }

        fn with_issuer(&self, issuer: Arc<dyn CertIssuer>) -> Worker {
            worker(
                &self.db,
                &self.cfg,
                self.dns.clone(),
                self.prober.clone(),
                issuer,
                &self.clock,
            )
        }

        async fn person(&self, n: u8) {
            self.db
                .insert_user(&User {
                    id: owner(n),
                    username: format!("name{n}"),
                    discriminator: "0001".to_string(),
                    ..Default::default()
                })
                .await
                .unwrap();
            self.account(n, false, None).await;
        }

        async fn account(&self, n: u8, disabled: bool, deletion: Option<DeletionInfo>) {
            let email = format!("owner{n}@example.test");
            self.db
                .save_account(&Account {
                    id: owner(n),
                    email: email.clone(),
                    email_normalised: email,
                    password: "hash".to_string(),
                    disabled,
                    verification: EmailVerification::Verified,
                    password_reset: None,
                    deletion: None,
                    lockout: None,
                    mfa: Default::default(),
                    google_id: None,
                    apple_id: None,
                    password_absent: false,
                    email_absent: false,
                })
                .await
                .unwrap();
            self.db
                .set_account_deletion(&owner(n), deletion)
                .await
                .unwrap();
        }

        /// A server that checked in just now and has its first port open
        fn row(&self, n: u8) -> TvServer {
            let mut homes = self.homes.lock().unwrap();
            let home = homes.entry(n).or_default();
            TvServer {
                id: id(n),
                owner_id: owner(n),
                name: "Living room".to_string(),
                label: format!("home{n}"),
                credential_hash: credential(n),
                public_key: home.public_key(),
                key_fingerprint: home.fingerprint(),
                state: TvServerState::Active,
                desired_version: 1,
                desired_digest: "digest".to_string(),
                acked_version: 1,
                high_port: 23456,
                port: Some(PORT.into()),
                version: "1.0.0".to_string(),
                created_at: self.now(),
                last_seen: Some(self.now()),
                desired_ip: Some(ip(n).to_string()),
                applied_ip: None,
                probe: None,
                dns_claimed_at: None,
                notices: vec![],
                problem: None,
                high_port_changed_at: None,
                replaced_at: None,
                replaced_credentials: vec![],
            }
        }

        /// Store a server and its owner
        async fn add(&self, n: u8, edit: impl FnOnce(&mut TvServer)) {
            self.person(n).await;
            let mut row = self.row(n);
            edit(&mut row);
            assert!(self.db.insert_tv_server(&row).await.unwrap());
        }

        /// As [`Self::add`], with its address in DNS already
        async fn add_published(&self, n: u8, edit: impl FnOnce(&mut TvServer)) {
            self.add(n, |row| {
                row.applied_ip = Some(ip(n).to_string());
                row.probe = Some(TvProbe {
                    ip: ip(n).to_string(),
                    port: PORT.into(),
                    ok: true,
                    checked_at: row.created_at,
                    failures: 0,
                    next_at: NEVER_MS,
                });
                edit(row);
            })
            .await;
            self.write(n, ip(n)).await;
        }

        /// Put an address of this server into DNS, whatever its row says
        async fn write(&self, n: u8, ip: Ipv4Addr) {
            let host = ServerHost::of(&self.row(n), "sloga.tv").unwrap();
            self.dns.set_a(&host, ip).await.unwrap();
            self.dns.take_calls();
        }

        fn reachable(&self, ip: Ipv4Addr, reachable: bool) {
            self.prober.set_reachable(ip, PORT, reachable);
        }

        /// A check-in from this address
        async fn check_in(&self, n: u8, ip: Ipv4Addr, port: Option<u16>, check_now: bool) {
            let record = TvCheckInRecord {
                now: self.now(),
                version: "1.0.0".to_string(),
                observed_ip: Some(ip.to_string()),
                port: port.map(Into::into),
                applied_version: 1,
                check_now,
                problem: None,
            };
            let row = self
                .db
                .record_tv_checkin(&id(n), &credential(n), &record)
                .await;
            assert!(row.unwrap().is_some());
        }

        async fn server(&self, n: u8) -> TvServer {
            self.db.fetch_tv_server(&id(n)).await.unwrap()
        }

        async fn exists(&self, n: u8) -> bool {
            self.db.fetch_tv_server(&id(n)).await.is_ok()
        }

        /// The address of a server, checked to be the same in DNS and in the
        /// row, with nobody at work on it
        async fn address(&self, n: u8) -> Option<Ipv4Addr> {
            let row = self.server(n).await;
            assert_eq!(row.dns_claimed_at, None, "{n}");
            let published = self.dns.addresses(&host(n));
            assert_eq!(published, Vec::from_iter(row.applied_ip), "{n}");
            published.first().map(|ip| ip.parse().unwrap())
        }

        async fn pass(&self) {
            self.worker.address_pass().await.unwrap();
        }

        fn checks(&self) -> Vec<(String, SocketAddrV4)> {
            self.prober.take_checks()
        }

        /// Store a request for a certificate for the server's own key
        async fn ask(&self, n: u8, edit: impl FnOnce(&mut TvCertificate)) {
            let mut row = {
                let homes = self.homes.lock().unwrap();
                TvCertificate {
                    id: id(n),
                    host: host(n),
                    state: TvCertState::Queued,
                    csr: homes[&n].certificate_request_for(&[&host(n)]).csr,
                    key_fingerprint: homes[&n].fingerprint(),
                    pending_csr: None,
                    pending_key: None,
                    pending_fingerprint: None,
                    chain_pem: None,
                    serial: None,
                    not_after: None,
                    renew_at: None,
                    issued_at: None,
                    counted_at: None,
                    attempts: 0,
                    next_attempt_at: self.now(),
                    claimed_at: None,
                }
            };
            edit(&mut row);
            assert!(self.db.insert_tv_certificate(&row).await.unwrap());
        }

        async fn certificate(&self, n: u8) -> TvCertificate {
            let row = self.db.fetch_tv_certificate(&id(n)).await.unwrap();
            row.expect("a certificate row")
        }

        async fn certificate_pass(&self) {
            self.worker.certificate_pass().await.unwrap();
        }

        /// The hosts of the orders since the last look
        fn orders(&self) -> Vec<String> {
            let orders = self.issuer.take_orders();
            orders.into_iter().map(|(host, _)| host).collect()
        }

        /// Nothing outside was contacted since the last look
        fn assert_quiet(&self, what: &str) {
            assert!(self.dns.take_calls().is_empty(), "{what}");
            assert!(self.checks().is_empty(), "{what}");
            assert!(self.issuer.take_orders().is_empty(), "{what}");
            assert_eq!(self.issuer.take_windows_asked(), 0, "{what}");
        }
    }

    type Hook = Box<dyn FnOnce() -> BoxFuture<'static, ()> + Send>;

    /// Lets something happen right after a record was written
    struct Meddling {
        dns: Arc<FakeDns>,
        hook: Mutex<Option<Hook>>,
    }

    impl Meddling {
        fn new(dns: &Arc<FakeDns>, hook: Hook) -> Arc<Self> {
            Arc::new(Self {
                dns: dns.clone(),
                hook: Mutex::new(Some(hook)),
            })
        }

        async fn meddle(&self) {
            let hook = self.hook.lock().unwrap().take();
            if let Some(hook) = hook {
                hook().await;
            }
        }
    }

    #[async_trait]
    impl DnsProvider for Meddling {
        async fn set_a(
            &self,
            host: &ServerHost,
            ip: Ipv4Addr,
        ) -> std::result::Result<(), SetError> {
            self.dns.set_a(host, ip).await?;
            self.meddle().await;
            Ok(())
        }
        async fn clear_a(&self, host: &ServerHost) -> std::result::Result<(), DnsError> {
            self.dns.clear_a(host).await
        }
        async fn add_txt(
            &self,
            host: &ServerHost,
            value: &str,
        ) -> std::result::Result<(), DnsError> {
            self.dns.add_txt(host, value).await?;
            self.meddle().await;
            Ok(())
        }
        async fn clear_txt(&self, host: &ServerHost) -> std::result::Result<(), DnsError> {
            self.dns.clear_txt(host).await
        }
    }

    /// Lets something happen while a server is checked
    struct MeddlingProber {
        prober: Arc<FakeProber>,
        hook: Mutex<Option<Hook>>,
    }

    #[async_trait]
    impl Prober for MeddlingProber {
        async fn check(&self, server: &TvServer, host: &str, ip: Ipv4Addr, port: u16) -> bool {
            let ok = self.prober.check(server, host, ip, port).await;
            let hook = self.hook.lock().unwrap().take();
            if let Some(hook) = hook {
                hook().await;
            }
            ok
        }
    }

    /// Lets something happen after a certificate was issued, before it arrives
    struct MeddlingIssuer {
        issuer: Arc<FakeIssuer>,
        hook: Mutex<Option<Hook>>,
    }

    #[async_trait]
    impl CertIssuer for MeddlingIssuer {
        async fn issue(
            &self,
            request: &CertRequest,
            dns: &dyn DnsProvider,
            gate: &dyn IssueGate,
        ) -> IssueOutcome {
            let outcome = self.issuer.issue(request, dns, gate).await;
            let hook = self.hook.lock().unwrap().take();
            if let Some(hook) = hook {
                hook().await;
            }
            outcome
        }

        async fn renewal_window(&self, chain: &str) -> std::result::Result<(i64, i64), IssueError> {
            self.issuer.renewal_window(chain).await
        }
    }

    // --- Another computer ---

    /// The computer that takes a server over, with the key of `home`
    fn computer(n: u8, now: i64, home: &SimHome) -> TvComputerChange {
        TvComputerChange {
            now,
            credential_hash: format!("new-credential-{n}"),
            public_key: home.public_key(),
            key_fingerprint: home.fingerprint(),
        }
    }

    async fn take_over(db: &Database, n: u8, computer: &TvComputerChange) {
        let done = db
            .replace_tv_computer(&id(n), &owner(n), &credential(n), computer)
            .await;
        assert!(done.unwrap(), "{n}");
    }

    /// A check-in of the computer that took over
    async fn check_in_new(db: &Database, n: u8, now: i64, ip: Ipv4Addr, port: Option<u16>) {
        let record = TvCheckInRecord {
            now,
            version: "1.0.0".to_string(),
            observed_ip: Some(ip.to_string()),
            port: port.map(Into::into),
            applied_version: 0,
            check_now: false,
            problem: None,
        };
        let credential = format!("new-credential-{n}");
        let row = db.record_tv_checkin(&id(n), &credential, &record).await;
        assert!(row.unwrap().is_some(), "{n}");
    }

    /// The request of the computer that took over, for its own key
    fn request_of(n: u8, now: i64, home: &SimHome) -> TvCertificateRequest {
        TvCertificateRequest {
            state: TvCertState::Queued,
            csr: home.certificate_request_for(&[&host(n)]).csr,
            key_fingerprint: home.fingerprint(),
            pending_csr: None,
            pending_key: None,
            pending_fingerprint: None,
            attempts: 0,
            next_attempt_at: now,
        }
    }

    /// Fails if: the address of the old computer stays because many servers are
    /// quiet at the moment, or the quiet ones lose theirs along with it.
    #[tokio::test]
    async fn the_old_address_goes_after_a_takeover_though_many_are_quiet() {
        let quiet = |row: &mut TvServer| row.last_seen = Some(row.created_at - 8 * DAY_MS);
        let s = setup(settings()).await;
        for n in 1..=5 {
            s.add_published(n, quiet).await;
        }
        for n in [6, 7] {
            s.add_published(n, |_| {}).await;
        }
        // Someone was cut off at work on the last one
        assert!(s.db.claim_tv_dns(&id(7), s.now(), 0).await.unwrap());
        s.advance(CLAIM_LIFE_MS + 1);
        // One was quiet itself, the others were not
        for n in [5, 6, 7] {
            let new = computer(n, s.now(), &SimHome::new());
            take_over(&s.db, n, &new).await;
        }
        s.pass().await;

        let mut calls = s.dns.take_calls();
        calls.sort();
        assert_eq!(calls, [5, 6, 7].map(|n| call("clear_a", n)));
        for n in 1..=4 {
            assert_eq!(s.address(n).await, Some(ip(n)), "{n}");
        }
        for n in [5, 6, 7] {
            assert_eq!(s.address(n).await, None, "{n}");
        }
        assert!(s.checks().is_empty());
    }

    /// Fails if: servers that were taken over count as quiet, so that the
    /// addresses of all of them are kept.
    #[tokio::test]
    async fn takeovers_do_not_put_withdrawals_on_hold() {
        let quiet = |row: &mut TvServer| row.last_seen = Some(row.created_at - 8 * DAY_MS);
        let s = setup(settings()).await;
        // Three quiet ones are not many
        for n in 1..=3 {
            s.add_published(n, quiet).await;
        }
        for n in 4..=8 {
            s.add_published(n, |_| {}).await;
        }
        for n in 4..=7 {
            let new = computer(n, s.now(), &SimHome::new());
            take_over(&s.db, n, &new).await;
        }
        s.pass().await;
        assert!(!s.worker.holding.load(Ordering::SeqCst));
        for n in 1..=8 {
            assert_eq!(s.address(n).await, (n == 8).then(|| ip(n)), "{n}");
        }
    }

    /// Fails if: a check of the old computer is stored, publishes or withdraws
    /// although another one with the same address has taken over meanwhile, or
    /// that one is not checked itself.
    #[tokio::test]
    async fn a_check_of_the_old_computer_does_not_count_for_the_new_one() {
        // Whether the old one was reached, whether its address was in DNS, and
        // whether the new one has the same key, as after copying a disk
        for (reached, published, copied) in [
            (true, true, false),
            (true, false, true),
            (false, true, true),
            (false, true, false),
            (false, false, false),
        ] {
            let what = format!("{reached} {published} {copied}");
            let s = setup(settings()).await;
            if published {
                s.add_published(1, |_| {}).await;
            } else {
                s.add(1, |_| {}).await;
            }
            s.reachable(ip(1), reached);
            s.advance(MINUTE_MS);
            s.check_in(1, ip(1), Some(PORT), true).await;

            let mut new = computer(1, s.now(), &SimHome::new());
            if copied {
                let old = s.server(1).await;
                (new.public_key, new.key_fingerprint) = (old.public_key, old.key_fingerprint);
            }
            let (db, now) = (s.db.clone(), s.now());
            let hook = move || -> BoxFuture<'static, ()> {
                Box::pin(async move {
                    take_over(&db, 1, &new).await;
                    check_in_new(&db, 1, now, ip(1), Some(PORT)).await;
                })
            };
            let prober = Arc::new(MeddlingProber {
                prober: s.prober.clone(),
                hook: Mutex::new(Some(Box::new(hook))),
            });
            s.with_prober(prober).address_pass().await.unwrap();
            assert_eq!(s.checks().len(), 1, "{what}");
            assert!(s.dns.take_calls().is_empty(), "{what}");
            assert_eq!(s.server(1).await.probe, None, "{what}");
            assert_eq!(s.address(1).await, published.then(|| ip(1)), "{what}");

            // The new one, with the opposite result
            s.reachable(ip(1), !reached);
            s.pass().await;
            assert_eq!(s.checks().len(), 1, "{what}");
            assert_eq!(s.address(1).await, (!reached).then(|| ip(1)), "{what}");
            let probe = s.server(1).await.probe.expect("the check is stored");
            assert_eq!((probe.ok, probe.checked_at), (!reached, now), "{what}");
        }
    }

    /// Fails if: a check made with the key a server had before is stored for
    /// the one it has now.
    #[tokio::test]
    async fn a_check_with_an_earlier_key_does_not_count() {
        let s = setup(settings()).await;
        s.add(1, |_| {}).await;
        s.reachable(ip(1), true);
        let old = s.server(1).await.key_fingerprint;
        let new = SimHome::new();
        let (key, print) = (new.public_key(), new.fingerprint());
        let db = s.db.clone();
        let hook = move || -> BoxFuture<'static, ()> {
            Box::pin(async move {
                let changed = db.set_tv_server_key(&id(1), &old, &key, &print).await;
                assert!(changed.unwrap());
            })
        };
        let prober = Arc::new(MeddlingProber {
            prober: s.prober.clone(),
            hook: Mutex::new(Some(Box::new(hook))),
        });
        s.with_prober(prober).address_pass().await.unwrap();
        assert_eq!(s.checks().len(), 1);
        assert_eq!(s.server(1).await.probe, None);
        assert_eq!(s.address(1).await, None);

        s.pass().await;
        assert_eq!(s.checks().len(), 1);
        assert_eq!(s.address(1).await, Some(ip(1)));
    }

    /// Fails if: a check goes on to publish or withdraw for another computer,
    /// key or address than the one it was made with.
    #[tokio::test]
    async fn a_check_holds_for_one_computer_key_and_address() {
        let s = setup(settings()).await;
        let checked = s.row(1);
        let after = |edit: fn(&mut TvServer)| {
            let mut current = checked.clone();
            edit(&mut current);
            still_as_checked(&checked, &current)
        };
        // What check-ins and claims change all the time
        assert!(after(|_| {}));
        assert!(after(|row| row.last_seen = Some(0)));
        assert!(after(|row| row.dns_claimed_at = Some(0)));

        assert!(!after(|row| row.credential_hash.push('x')));
        assert!(!after(|row| row.key_fingerprint.push('x')));
        assert!(!after(|row| row.desired_ip = Some(ip(2).to_string())));
        assert!(!after(|row| row.desired_ip = None));
    }

    /// Fails if: a check that was stored in time still publishes or withdraws
    /// when the computer or the key changes right after that.
    #[tokio::test]
    async fn a_stored_check_does_nothing_for_another_computer_or_key() {
        for (reached, published) in [(true, false), (true, true), (false, true)] {
            for change in ["nothing", "computer", "key"] {
                let what = format!("{reached} {published} {change}");
                let s = setup(settings()).await;
                if published {
                    s.add_published(1, |_| {}).await;
                } else {
                    s.add(1, |_| {}).await;
                }
                s.reachable(ip(1), reached);
                let (old, now) = (s.server(1).await, s.now());
                assert!(s.db.claim_tv_dns(&id(1), now, 0).await.unwrap());
                let result = s.worker.look_from_outside(&old, now, ip(1), PORT).await;
                assert_eq!(result.unwrap(), Some(reached), "{what}");

                let other = SimHome::new();
                match change {
                    // Same key and same address: only the credential differs
                    "computer" => {
                        let new = TvComputerChange {
                            public_key: old.public_key.clone(),
                            key_fingerprint: old.key_fingerprint.clone(),
                            ..computer(1, now, &other)
                        };
                        take_over(&s.db, 1, &new).await;
                        check_in_new(&s.db, 1, now, ip(1), Some(PORT)).await;
                    }
                    "key" => {
                        let (key, print) = (other.public_key(), other.fingerprint());
                        let changed =
                            s.db.set_tv_server_key(&id(1), &old.key_fingerprint, &key, &print)
                                .await;
                        assert!(changed.unwrap(), "{what}");
                    }
                    _ => {}
                }
                let done = s.worker.follow_check(&old, now, ip(1), reached).await;
                done.unwrap();
                s.db.release_tv_dns(&id(1), now).await.unwrap();

                let calls = s.dns.take_calls();
                if change == "nothing" {
                    let expected = if reached { "set_a" } else { "clear_a" };
                    assert_eq!(calls, [call(expected, 1)], "{what}");
                    assert_eq!(s.address(1).await, reached.then(|| ip(1)), "{what}");
                } else {
                    assert!(calls.is_empty(), "{what}");
                    assert_eq!(s.address(1).await, published.then(|| ip(1)), "{what}");
                }
            }
        }
    }

    /// Fails if: a computer that takes over behind the same address keeps it
    /// without a check of its own, or after one that failed.
    #[tokio::test]
    async fn the_same_address_is_checked_again_after_a_takeover() {
        let s = setup(settings()).await;
        s.reachable(ip(1), true);
        s.reachable(ip(3), true);
        // They are there before the next pass, the last one with its port still
        // closed
        for (n, port) in [(1, Some(PORT)), (2, Some(PORT)), (3, None)] {
            s.add_published(n, |_| {}).await;
            let new = computer(n, s.now(), &SimHome::new());
            take_over(&s.db, n, &new).await;
            assert_eq!(s.server(n).await.probe, None, "{n}");
            check_in_new(&s.db, n, s.now(), ip(n), port).await;
        }
        s.pass().await;
        assert_eq!(s.checks().len(), 2);
        assert_eq!(s.address(1).await, Some(ip(1)));
        assert_eq!(s.address(2).await, None);
        assert_eq!(s.address(3).await, None);
        for (n, ok) in [(1, Some(true)), (2, Some(false)), (3, None)] {
            assert_eq!(s.server(n).await.probe.map(|last| last.ok), ok, "{n}");
        }

        check_in_new(&s.db, 3, s.now(), ip(3), Some(PORT)).await;
        s.pass().await;
        assert_eq!(s.address(3).await, Some(ip(3)));
    }

    /// Fails if: the address of the old computer is put back after a takeover
    /// because a worker was cut off.
    #[tokio::test]
    async fn an_unchecked_address_is_not_put_back() {
        let s = setup(settings()).await;
        s.add_published(1, |_| {}).await;
        take_over(&s.db, 1, &computer(1, s.now(), &SimHome::new())).await;
        assert!(s.db.claim_tv_dns(&id(1), s.now(), 0).await.unwrap());

        s.advance(CLAIM_LIFE_MS + 1);
        check_in_new(&s.db, 1, s.now(), ip(1), None).await;
        s.pass().await;
        assert_eq!(s.address(1).await, None);
        assert_eq!(s.server(1).await.applied_ip, None);
    }

    /// Fails if: an address that was being written for the old computer stays
    /// for the new one without a check, or for good.
    #[tokio::test]
    async fn an_address_written_during_a_takeover_does_not_stay_unchecked() {
        // The second time the new one is there already, at the same address
        for there in [false, true] {
            let s = setup(settings()).await;
            s.add(1, |_| {}).await;
            s.reachable(ip(1), true);
            let new = computer(1, s.now(), &SimHome::new());
            let (db, now) = (s.db.clone(), s.now());
            let hook = move || -> BoxFuture<'static, ()> {
                Box::pin(async move {
                    take_over(&db, 1, &new).await;
                    if there {
                        check_in_new(&db, 1, now, ip(1), Some(PORT)).await;
                    }
                })
            };
            let dns = Meddling::new(&s.dns, Box::new(hook));
            s.with_dns(dns).address_pass().await.unwrap();
            assert_eq!(s.checks().len(), 1);
            assert_eq!(s.server(1).await.probe, None);

            s.reachable(ip(1), false);
            s.pass().await;
            assert_eq!(s.checks().len(), usize::from(there));
            assert_eq!(s.address(1).await, None, "{there}");
        }
    }

    /// Fails if: anything is ordered, renewed or asked for the key of the old
    /// computer once another one has taken over.
    #[tokio::test]
    async fn nothing_is_ordered_for_the_key_of_the_old_computer() {
        // A first order, a renewal, and a look at when to renew
        let edits: [fn(&mut TvCertificate); 3] = [
            |_| {},
            |row| {
                row.state = TvCertState::Issued;
                row.chain_pem = Some("chain".to_string());
                row.renew_at = Some(row.next_attempt_at);
            },
            |row| {
                row.state = TvCertState::Issued;
                row.chain_pem = Some("chain".to_string());
                row.renew_at = Some(row.next_attempt_at + DAY_MS);
            },
        ];
        let s = setup(settings()).await;
        let mut before = vec![];
        for (n, edit) in (1..).zip(edits) {
            s.add(n, |_| {}).await;
            s.ask(n, edit).await;
            before.push(s.certificate(n).await);
            let new = computer(n, s.now(), &SimHome::new());
            take_over(&s.db, n, &new).await;
            check_in_new(&s.db, n, s.now(), ip(n), None).await;
        }
        s.certificate_pass().await;
        s.assert_quiet("another key by now");
        for (n, before) in (1..).zip(before) {
            assert!(s.certificate(n).await == before, "{n}");
        }

        // The control: the same without a takeover
        for (n, edit) in (4..).zip(edits) {
            s.add(n, |_| {}).await;
            s.ask(n, edit).await;
        }
        s.certificate_pass().await;
        let mut orders = s.orders();
        orders.sort();
        assert_eq!(orders, [host(4), host(5)]);
        assert_eq!(s.issuer.take_windows_asked(), 1);
    }

    /// Fails if: an order goes through although another computer took over
    /// while the proof was made, or the new one does not get its own in time.
    #[tokio::test]
    async fn a_takeover_during_an_order_stops_it() {
        let s = setup(settings()).await;
        s.add(1, |_| {}).await;
        s.ask(1, |_| {}).await;
        let old = s.certificate(1).await.key_fingerprint;
        let new = SimHome::new();
        let change = computer(1, s.now(), &new);
        let (db, now) = (s.db.clone(), s.now());
        // It checked in, and has not asked for a certificate yet
        let hook = move || -> BoxFuture<'static, ()> {
            Box::pin(async move {
                take_over(&db, 1, &change).await;
                check_in_new(&db, 1, now, ip(1), None).await;
            })
        };
        let dns = Meddling::new(&s.dns, Box::new(hook));
        s.with_dns(dns).certificate_pass().await.unwrap();
        assert_eq!(s.orders().len(), 1);
        assert!(s.dns.proofs(&host(1)).is_empty());
        let row = s.certificate(1).await;
        assert_eq!((row.chain_pem, row.counted_at), (None, None));
        assert_eq!(row.claimed_at, None);
        assert_eq!(row.key_fingerprint, old);

        let request = request_of(1, s.now(), &new);
        let asked = s.db.request_tv_certificate(&id(1), &old, &request).await;
        assert!(asked.unwrap());
        s.certificate_pass().await;
        assert!(s.orders().is_empty(), "right after the last order");
        s.advance(TV_ORDER_SPACING_MS);
        s.certificate_pass().await;
        assert_eq!(s.orders().len(), 1);
        let row = s.certificate(1).await;
        assert_eq!(row.state, TvCertState::Issued);
        assert_eq!(row.key_fingerprint, new.fingerprint());
    }

    /// Fails if: a certificate for the old computer that arrives after the
    /// takeover ends up with the key of the new one, is not counted, or is
    /// counted on top of the one the new computer gets.
    #[tokio::test]
    async fn a_certificate_that_arrives_after_a_takeover_is_only_counted() {
        // The second time the new computer asks only after it has arrived
        for early in [true, false] {
            let s = setup(settings()).await;
            s.add(1, |_| {}).await;
            s.ask(1, |_| {}).await;
            let left = s.worker.orders_left(s.now()).await.unwrap();
            let old = s.certificate(1).await.key_fingerprint;
            let new = SimHome::new();
            let change = computer(1, s.now(), &new);
            let request = request_of(1, s.now(), &new);
            let (db, now) = (s.db.clone(), s.now());
            let (key, wanted) = (old.clone(), request.clone());
            let hook = move || -> BoxFuture<'static, ()> {
                Box::pin(async move {
                    take_over(&db, 1, &change).await;
                    check_in_new(&db, 1, now, ip(1), None).await;
                    if early {
                        let asked = db.request_tv_certificate(&id(1), &key, &wanted).await;
                        assert!(asked.unwrap());
                    }
                })
            };
            let issuer = Arc::new(MeddlingIssuer {
                issuer: s.issuer.clone(),
                hook: Mutex::new(Some(Box::new(hook))),
            });
            s.with_issuer(issuer).certificate_pass().await.unwrap();
            assert_eq!(s.orders().len(), 1);
            if !early {
                // It is still the row of the old key, and is cleared with it
                let row = s.certificate(1).await;
                assert!(row.key_fingerprint == old && row.chain_pem.is_some());
                let asked = s.db.request_tv_certificate(&id(1), &old, &request).await;
                assert!(asked.unwrap());
            }
            let row = s.certificate(1).await;
            assert_eq!(row.key_fingerprint, new.fingerprint());
            assert!(row.chain_pem.is_none() && row.serial.is_none());
            assert_eq!((row.not_after, row.issued_at), (None, None));
            assert_eq!((row.state, row.attempts), (TvCertState::Queued, 0));
            assert_eq!((row.counted_at, row.claimed_at), (Some(now), None));
            assert_eq!(s.worker.orders_left(now).await.unwrap(), left - 1);

            s.certificate_pass().await;
            assert!(s.orders().is_empty(), "right after the last order");
            s.advance(TV_ORDER_SPACING_MS);
            s.certificate_pass().await;
            assert_eq!(s.orders().len(), 1);
            let row = s.certificate(1).await;
            assert_eq!(row.state, TvCertState::Issued);
            assert!(row.chain_pem.is_some());
            assert_eq!(s.worker.orders_left(s.now()).await.unwrap(), left - 1);
        }
    }

    // --- Switched off ---

    /// Fails if: anything outside is contacted while the feature is off or
    /// nobody may use it, other than to take back what is published.
    #[tokio::test]
    async fn switched_off_it_only_takes_back() {
        for (what, cfg) in [
            (
                "off",
                FeaturesTv {
                    enabled: false,
                    ..settings()
                },
            ),
            (
                "no key",
                FeaturesTv {
                    code_key: String::new(),
                    ..settings()
                },
            ),
            (
                "nobody",
                FeaturesTv {
                    allowed_users: vec![],
                    ..settings()
                },
            ),
        ] {
            let s = setup(cfg).await;
            s.add(1, |_| {}).await;
            s.ask(1, |_| {}).await;
            s.reachable(ip(1), true);
            s.reachable(ip(2), true);
            for _ in 0..3 {
                s.pass().await;
                s.certificate_pass().await;
                s.advance(HOUR_MS);
                s.check_in(1, ip(1), Some(PORT), true).await;
            }
            s.assert_quiet(what);

            s.add_published(2, |_| {}).await;
            s.pass().await;
            assert_eq!(s.dns.take_calls(), [call("clear_a", 2)], "{what}");
            assert_eq!(s.address(2).await, None);
            s.pass().await;
            s.assert_quiet(what);
        }
    }

    /// Fails if: a part runs without its settings.
    #[tokio::test]
    async fn incomplete_settings_switch_parts_off() {
        let without = |edit: fn(&mut FeaturesTv)| {
            let mut cfg = settings();
            edit(&mut cfg);
            cfg
        };
        for (cfg, has_dns) in [
            (without(|cfg| cfg.dns_api_token.clear()), false),
            (without(|cfg| cfg.dns_zone_id.clear()), false),
            (without(|cfg| cfg.acme_directory.clear()), true),
            (without(|cfg| cfg.acme_credentials.clear()), true),
        ] {
            let s = setup(cfg).await;
            s.add(1, |_| {}).await;
            s.reachable(ip(1), true);
            s.ask(1, |_| {}).await;
            // Published, and should not be
            s.add_published(2, |row| row.state = TvServerState::Suspended)
                .await;
            s.pass().await;
            s.certificate_pass().await;

            assert!(s.issuer.take_orders().is_empty());
            assert_eq!(s.checks().len(), usize::from(has_dns));
            assert_eq!(s.dns.take_calls().len(), if has_dns { 2 } else { 0 });
            assert_eq!(s.address(2).await, (!has_dns).then(|| ip(2)));
        }

        // The real services
        let none = Services::new(&FeaturesTv::default());
        assert!(none.dns.is_none() && none.issuer.is_none());
        let some = Services::new(&settings());
        assert!(some.dns.is_some());
        assert!(some.issuer.is_none(), "{{}} is no account");
    }

    // --- Publishing ---

    /// Fails if: an address goes out before the server was reached there, or
    /// a server is looked at again without a reason.
    #[tokio::test]
    async fn an_address_is_published_once_it_was_reached() {
        let s = setup(settings()).await;
        s.add(1, |_| {}).await;
        s.add(2, |_| {}).await;
        s.reachable(ip(1), true);
        s.pass().await;

        let mut checks = s.checks();
        checks.sort();
        assert_eq!(
            checks,
            [1, 2].map(|n| (host(n), SocketAddrV4::new(ip(n), PORT)))
        );
        assert_eq!(s.dns.take_calls(), [call("set_a", 1)]);
        assert_eq!(s.address(1).await, Some(ip(1)));
        assert_eq!(s.address(2).await, None);
        let probe = s.server(1).await.probe.unwrap();
        assert!(probe.ok && probe.checked_at == s.now() && probe.failures == 0);
        let probe = s.server(2).await.probe.unwrap();
        assert!(!probe.ok && probe.failures == 1);

        // Reached once is enough until something changes
        for _ in 0..5 {
            s.advance(DAY_MS);
            s.check_in(1, ip(1), Some(PORT), false).await;
            s.check_in(2, ip(2), None, false).await;
            s.pass().await;
        }
        s.assert_quiet("published");
    }

    /// Fails if: an address that is not public, a port that was not chosen for
    /// the server, or a server that is offline or not wanted is checked.
    #[tokio::test]
    async fn only_what_may_be_published_is_checked() {
        let s = setup(settings()).await;
        let edits: [fn(&mut TvServer); 17] = [
            |row| row.port = None,
            |row| row.port = Some(22),
            |row| row.port = Some(23457),
            |row| row.port = Some(-443),
            |row| row.port = Some(65536 + 443),
            |row| row.desired_ip = None,
            |row| row.desired_ip = Some("192.168.1.5".to_string()),
            |row| row.desired_ip = Some("127.0.0.1".to_string()),
            |row| row.desired_ip = Some("169.254.169.254".to_string()),
            |row| row.desired_ip = Some("100.64.1.1".to_string()),
            |row| row.desired_ip = Some("::ffff:9.8.7.6".to_string()),
            |row| row.desired_ip = Some("9.8.7.6:80".to_string()),
            |row| row.desired_ip = Some("sloga.gg".to_string()),
            |row| *row.last_seen.as_mut().unwrap() -= ONLINE_MS + 1,
            |row| row.state = TvServerState::Suspended,
            |row| row.state = TvServerState::Deleting,
            |row| row.label = "a.b".to_string(),
        ];
        let count = edits.len() as u8;
        for (n, edit) in edits.into_iter().enumerate() {
            s.add(n as u8, |row| {
                // Not confirmed, so it stays
                row.acked_version = 0;
                edit(row);
            })
            .await;
        }
        s.pass().await;
        s.assert_quiet("not to be checked");

        // The controls: the port chosen for it, and the last moment online
        s.add(count, |row| row.port = Some(23456)).await;
        s.add(count + 1, |row| {
            *row.last_seen.as_mut().unwrap() -= ONLINE_MS
        })
        .await;
        s.pass().await;
        assert_eq!(s.checks().len(), 2);
    }

    /// Fails if: a new address is published unchecked, does not replace the
    /// old one, or leaves the old one there when it cannot be reached.
    #[tokio::test]
    async fn a_new_address_replaces_or_ends_the_old_one() {
        let s = setup(settings()).await;
        for n in 1..=5 {
            s.add_published(n, |_| {}).await;
        }
        let new = |n: u8| ip(100 + n);
        s.reachable(new(1), true);
        s.advance(MINUTE_MS);
        // Reached at the new address, not reached, and three that cannot be
        // checked: port closed at another address, offline after another
        // address, port closed at the same one
        s.check_in(1, new(1), Some(PORT), false).await;
        s.check_in(2, new(2), Some(PORT), false).await;
        s.check_in(3, new(3), None, false).await;
        s.check_in(4, new(4), Some(PORT), false).await;
        s.check_in(5, ip(5), None, false).await;
        s.db.record_tv_checkin(
            &id(4),
            &credential(4),
            &TvCheckInRecord {
                now: s.now() - 2 * MINUTE_MS,
                version: "1.0.0".to_string(),
                observed_ip: None,
                port: Some(PORT.into()),
                applied_version: 1,
                check_now: false,
                problem: None,
            },
        )
        .await
        .unwrap();
        s.pass().await;

        assert_eq!(s.address(1).await, Some(new(1)));
        for n in [2, 3, 4] {
            assert_eq!(s.address(n).await, None, "{n}");
        }
        assert_eq!(s.address(5).await, Some(ip(5)));
        let mut calls = s.dns.take_calls();
        calls.sort();
        assert_eq!(
            calls,
            [
                call("clear_a", 2),
                call("clear_a", 3),
                call("clear_a", 4),
                call("set_a", 1)
            ]
        );
    }

    /// Fails if: checks come closer together than allowed, do not get rarer
    /// while they fail, or a server cannot ask for one.
    #[tokio::test]
    async fn failed_checks_get_rarer() {
        let s = setup(settings()).await;
        s.add(1, |_| {}).await;
        s.pass().await;
        assert_eq!(s.checks().len(), 1);

        for seconds in [30, 60, 120, 240, 480, 960, 1920, 3600, 3600] {
            s.advance(seconds * 1000 - 1);
            s.check_in(1, ip(1), Some(PORT), false).await;
            s.pass().await;
            assert_eq!(s.checks().len(), 0, "{seconds}");
            s.advance(1);
            s.pass().await;
            assert_eq!(s.checks().len(), 1, "{seconds}");
        }

        // Asked for: 30 seconds after the last one
        s.check_in(1, ip(1), Some(PORT), true).await;
        s.pass().await;
        assert_eq!(s.checks().len(), 0);
        s.advance(CHECK_SPACING_MS);
        s.reachable(ip(1), true);
        s.pass().await;
        assert_eq!(s.checks().len(), 1);
        assert_eq!(s.address(1).await, Some(ip(1)));

        // Another address or port starts over, with the same spacing
        s.check_in(1, ip(2), Some(PORT), false).await;
        s.pass().await;
        assert_eq!(s.checks().len(), 0);
        s.advance(CHECK_SPACING_MS);
        s.pass().await;
        assert_eq!(s.checks().len(), 1);
        assert_eq!(s.server(1).await.probe.unwrap().failures, 1);
    }

    /// Fails if: a published server that asks for a check and fails it keeps
    /// its address.
    #[tokio::test]
    async fn a_failed_check_withdraws_the_address() {
        let s = setup(settings()).await;
        s.add_published(1, |_| {}).await;
        s.advance(MINUTE_MS);
        s.check_in(1, ip(1), Some(PORT), true).await;
        s.pass().await;
        assert_eq!(s.checks().len(), 1);
        assert_eq!(s.address(1).await, None);
    }

    /// Fails if: a check is forgotten because the address changed meanwhile, so
    /// that a server with two addresses is checked all the time, or publishes
    /// the one it no longer has.
    #[tokio::test]
    async fn a_check_counts_though_the_address_changed_meanwhile() {
        let s = setup(settings()).await;
        s.add(1, |_| {}).await;
        s.reachable(ip(1), true);
        s.reachable(ip(2), true);
        let (db, now) = (s.db.clone(), s.now());
        let hook = move || -> BoxFuture<'static, ()> {
            Box::pin(async move {
                let moved = TvCheckInRecord {
                    now,
                    version: "1.0.0".to_string(),
                    observed_ip: Some(ip(2).to_string()),
                    port: Some(PORT.into()),
                    applied_version: 1,
                    check_now: false,
                    problem: None,
                };
                db.record_tv_checkin(&id(1), &credential(1), &moved)
                    .await
                    .unwrap();
            })
        };
        let prober = Arc::new(MeddlingProber {
            prober: s.prober.clone(),
            hook: Mutex::new(Some(Box::new(hook))),
        });
        s.with_prober(prober).address_pass().await.unwrap();
        assert_eq!(s.checks().len(), 1);
        assert_eq!(s.address(1).await, None);
        let probe = s.server(1).await.probe.expect("the check is stored");
        assert_eq!((probe.ip, probe.checked_at), (ip(1).to_string(), now));

        s.advance(CHECK_SPACING_MS - 1);
        s.pass().await;
        s.assert_quiet("too early");
        s.advance(1);
        s.pass().await;
        assert_eq!(s.address(1).await, Some(ip(2)));
    }

    // --- Withdrawing ---

    /// Fails if: quiet servers keep their address, or all lose it at once when
    /// something is wrong here.
    #[tokio::test]
    async fn quiet_servers_are_withdrawn_unless_there_are_many() {
        let quiet = |row: &mut TvServer| row.last_seen = Some(row.created_at - 8 * DAY_MS);
        let s = setup(settings()).await;
        for n in 1..=4 {
            s.add_published(n, quiet).await;
        }
        for n in 5..=9 {
            s.add_published(n, |_| {}).await;
        }
        // One of the quiet ones has to go for another reason as well
        s.db.set_tv_server_state(&id(4), &[TvServerState::Active], TvServerState::Suspended)
            .await
            .unwrap();
        // A fourth that is only quiet
        s.add_published(10, quiet).await;
        s.pass().await;
        assert_eq!(s.dns.take_calls(), [call("clear_a", 4)]);
        for n in [1, 2, 3, 10] {
            assert_eq!(s.address(n).await, Some(ip(n)), "{n}");
        }

        // One is back: three are not many
        s.check_in(10, ip(10), Some(PORT), false).await;
        s.pass().await;
        for n in 1..=3 {
            assert_eq!(s.address(n).await, None, "{n}");
        }
        for n in 5..=10 {
            assert_eq!(s.address(n).await, Some(ip(n)), "{n}");
        }
    }

    /// Fails if: an unlinked server is dropped before its address is gone and
    /// it has cleaned up, or never.
    #[tokio::test]
    async fn an_unlinked_server_is_dropped_when_it_is_clean() {
        let s = setup(settings()).await;
        s.add_published(1, |_| {}).await;
        assert!(s.db.unlink_tv_server(&id(1)).await.unwrap());
        s.dns.fail(&host(1), true);
        s.pass().await;
        assert!(s.exists(1).await);
        s.dns.fail(&host(1), false);
        s.advance(MINUTE_MS);
        s.pass().await;
        assert_eq!(s.address(1).await, None);
        s.pass().await;
        assert!(s.exists(1).await, "it was not told yet");

        let row = s.server(1).await;
        s.db.advance_tv_desired(&id(1), row.desired_version, "deleting")
            .await
            .unwrap();
        s.pass().await;
        assert!(s.exists(1).await, "it did not confirm yet");
        let confirmed = TvCheckInRecord {
            now: s.now(),
            version: "1.0.0".to_string(),
            observed_ip: None,
            port: None,
            applied_version: row.desired_version + 1,
            check_now: false,
            problem: None,
        };
        s.db.record_tv_checkin(&id(1), &credential(1), &confirmed)
            .await
            .unwrap();
        s.pass().await;
        assert!(!s.exists(1).await);
    }

    /// Fails if: a server that never confirms stays for good or goes too
    /// early, or deletions need DNS to be configured.
    #[tokio::test]
    async fn an_abandoned_server_is_dropped() {
        for has_dns in [true, false] {
            let mut cfg = settings();
            if !has_dns {
                cfg.dns_api_token.clear();
            }
            let s = setup(cfg).await;
            s.add(1, |row| {
                row.state = TvServerState::Deleting;
                row.acked_version = 0;
            })
            .await;
            // An address that cannot be withdrawn keeps the row
            s.add_published(2, |row| row.state = TvServerState::Deleting)
                .await;
            s.advance(ABANDONED_MS);
            s.pass().await;
            assert!(s.exists(1).await);
            assert!(s.exists(2).await);
            s.advance(1);
            s.pass().await;
            assert!(!s.exists(1).await);
            assert_eq!(s.exists(2).await, !has_dns);
        }
    }

    /// Fails if: a server outlives its owner's account, or is unlinked for a
    /// suspension or a deletion that can still be taken back.
    #[tokio::test]
    async fn a_server_goes_with_its_owner() {
        let s = setup(settings()).await;
        for n in 1..=5 {
            s.add_published(n, |_| {}).await;
        }
        s.db.delete_user(&owner(1)).await.unwrap();
        let gone = PartialUser {
            flags: Some(UserFlags::Deleted as i32),
            ..Default::default()
        };
        s.db.update_user(&owner(2), &gone, vec![]).await.unwrap();
        s.account(3, true, None).await;
        s.account(
            4,
            true,
            Some(DeletionInfo::Scheduled {
                after: iso8601_timestamp::Timestamp::now_utc(),
            }),
        )
        .await;
        s.pass().await;
        for (n, state) in [
            (1, TvServerState::Deleting),
            (2, TvServerState::Deleting),
            (3, TvServerState::Active),
            (4, TvServerState::Active),
        ] {
            assert_eq!(s.server(n).await.state, state, "{n}");
        }
        s.pass().await;
        for n in 1..=4 {
            assert_eq!(s.address(n).await, None, "{n}");
        }
        assert_eq!(s.address(5).await, Some(ip(5)));

        // The suspension ends
        s.account(3, false, None).await;
        s.reachable(ip(3), true);
        s.advance(MINUTE_MS);
        s.check_in(3, ip(3), Some(PORT), false).await;
        s.pass().await;
        assert_eq!(s.address(3).await, Some(ip(3)));
    }

    // --- Failures and several workers ---

    /// Fails if: a failure for one server stops the others, or is tried again
    /// without a pause.
    #[tokio::test]
    async fn one_failure_does_not_stop_the_others() {
        let s = setup(settings()).await;
        for n in 1..=12 {
            s.add_published(n, |row| row.state = TvServerState::Suspended)
                .await;
        }
        s.dns.fail(&host(3), true);
        s.pass().await;
        for n in (1..=12).filter(|n| *n != 3) {
            assert_eq!(s.address(n).await, None, "{n}");
        }
        assert_eq!(s.address(3).await, Some(ip(3)));

        s.dns.take_calls();
        s.pass().await;
        assert!(s.dns.take_calls().is_empty(), "too early");
        s.advance(FIRST_DELAY_MS);
        s.pass().await;
        assert_eq!(s.dns.take_calls(), [call("clear_a", 3)]);
        s.advance(FIRST_DELAY_MS);
        s.pass().await;
        assert!(s.dns.take_calls().is_empty(), "twice as long now");

        s.dns.fail(&host(3), false);
        s.advance(FIRST_DELAY_MS);
        s.pass().await;
        assert_eq!(s.address(3).await, None);
    }

    /// Fails if: the delay after failures does not grow, has no limit, or
    /// outlasts a success or the row.
    #[test]
    fn delays_grow_up_to_a_limit() {
        let delays = Delays::default();
        for seconds in [10, 20, 40, 80, 160, 300, 300] {
            delays.failed("a", 0);
            assert!(delays.waiting("a", seconds * 1000 - 1), "{seconds}");
            assert!(!delays.waiting("a", seconds * 1000), "{seconds}");
        }
        for _ in 0..100 {
            delays.failed("a", 0);
        }
        assert!(!delays.waiting("a", LONGEST_DELAY_MS));
        assert!(delays.waiting("a", 0) && !delays.waiting("b", 0));

        delays.keep(&HashSet::from(["a"]));
        assert!(delays.waiting("a", 0));
        delays.worked("a");
        assert!(!delays.waiting("a", 0));
        delays.failed("a", 0);
        delays.keep(&HashSet::from(["b"]));
        assert!(!delays.waiting("a", 0));
    }

    /// Fails if: several processes do the same work twice, or undo each
    /// other's.
    #[tokio::test]
    async fn several_workers_share_the_work() {
        let s = setup(settings()).await;
        for n in 1..=10 {
            s.add(n, |_| {}).await;
            s.reachable(ip(n), true);
        }
        for n in 11..=20 {
            s.add_published(n, |row| row.state = TvServerState::Suspended)
                .await;
        }
        for n in 1..=5 {
            s.ask(n, |_| {}).await;
        }
        let others: Vec<Worker> = (0..3).map(|_| s.another(&s.cfg)).collect();
        for _ in 0..3 {
            let workers = others.iter().chain([&s.worker]);
            join_all(workers.map(|worker| async move {
                let (addresses, certificates) =
                    join(worker.address_pass(), worker.certificate_pass()).await;
                addresses.unwrap();
                certificates.unwrap();
            }))
            .await;
        }

        for n in 1..=20 {
            assert_eq!(s.address(n).await, (n <= 10).then(|| ip(n)), "{n}");
        }
        assert_eq!(s.checks().len(), 10);
        let calls = s.dns.take_calls();
        for (what, count) in [("set_a", 10), ("clear_a", 10), ("add_txt", 5)] {
            let same = calls.iter().filter(|call| call.starts_with(what));
            assert_eq!(same.count(), count, "{what}");
        }
        let mut orders = s.orders();
        orders.sort();
        assert_eq!(orders, [1, 2, 3, 4, 5].map(host));
    }

    /// Fails if: an address stays in DNS for a row that was deleted while it
    /// was being published, or a worker that lost its claim leaves DNS and
    /// the row apart.
    #[tokio::test]
    async fn what_was_written_without_a_claim_is_undone() {
        let s = setup(settings()).await;
        s.add(1, |_| {}).await;
        s.reachable(ip(1), true);
        let db = s.db.clone();
        let hook = move || -> BoxFuture<'static, ()> {
            Box::pin(async move { db.delete_tv_server(&id(1)).await.unwrap() })
        };
        let dns = Meddling::new(&s.dns, Box::new(hook));
        s.with_dns(dns).address_pass().await.unwrap();
        assert!(!s.exists(1).await);
        assert!(s.dns.addresses(&host(1)).is_empty());

        // The same while the provider stops answering: later passes go on
        s.add(4, |_| {}).await;
        s.reachable(ip(4), true);
        let (db, zone) = (s.db.clone(), s.dns.clone());
        let hook = move || -> BoxFuture<'static, ()> {
            Box::pin(async move {
                db.delete_tv_server(&id(4)).await.unwrap();
                zone.fail(&host(4), true);
            })
        };
        let worker = s.with_dns(Meddling::new(&s.dns, Box::new(hook)));
        worker.address_pass().await.unwrap();
        assert_eq!(s.dns.addresses(&host(4)).len(), 1);
        s.dns.take_calls();
        worker.address_pass().await.unwrap();
        assert!(s.dns.take_calls().is_empty(), "too early");
        s.dns.fail(&host(4), false);
        s.advance(FIRST_DELAY_MS);
        worker.address_pass().await.unwrap();
        assert!(s.dns.addresses(&host(4)).is_empty());
        s.dns.take_calls();
        s.advance(HOUR_MS);
        worker.address_pass().await.unwrap();
        assert!(s.dns.take_calls().is_empty(), "done");

        // Someone took over the claim, and is still at work after this pass:
        // once without and once with an address of their own
        for (n, theirs) in [(2, None), (3, Some(ip(30)))] {
            s.add(n, |_| {}).await;
            s.reachable(ip(n), true);
            let later = s.now() + 1;
            let db = s.db.clone();
            let hook = move || -> BoxFuture<'static, ()> {
                Box::pin(async move {
                    assert!(db.claim_tv_dns(&id(n), later, later).await.unwrap());
                    let theirs = theirs.map(|ip| ip.to_string());
                    if theirs.is_some() {
                        let moved = TvCheckInRecord {
                            now: later,
                            version: "1.0.0".to_string(),
                            observed_ip: theirs.clone(),
                            port: Some(PORT.into()),
                            applied_version: 1,
                            check_now: false,
                            problem: None,
                        };
                        db.record_tv_checkin(&id(n), &credential(n), &moved)
                            .await
                            .unwrap();
                    }
                    let written = db.set_tv_applied_ip(&id(n), later, theirs.as_deref()).await;
                    assert!(written.unwrap());
                })
            };
            let worker = s.with_dns(Meddling::new(&s.dns, Box::new(hook)));
            // It does not wait for them
            let pass = timeout(Duration::from_secs(5), worker.address_pass()).await;
            pass.expect("a quick pass").unwrap();
            assert_eq!(s.dns.addresses(&host(n)), [ip(n).to_string()]);
            s.db.release_tv_dns(&id(n), later).await.unwrap();

            s.advance(FIRST_DELAY_MS);
            worker.address_pass().await.unwrap();
            assert_eq!(s.address(n).await, theirs, "{n}");
        }
    }

    /// Fails if: the claim of a worker that was cut off is ignored, taken over
    /// too early, or taken over without putting DNS right.
    #[tokio::test]
    async fn cut_off_work_is_put_right() {
        let s = setup(settings()).await;
        // Published, and not noted
        s.add(1, |row| row.port = None).await;
        s.write(1, ip(1)).await;
        // Noted, and something else is published
        s.add_published(2, |_| {}).await;
        s.write(2, ip(20)).await;
        // To be withdrawn
        s.add_published(3, |row| row.state = TvServerState::Suspended)
            .await;
        for n in 1..=3 {
            assert!(s.db.claim_tv_dns(&id(n), s.now(), 0).await.unwrap());
        }

        s.advance(CLAIM_LIFE_MS);
        s.pass().await;
        s.assert_quiet("the claims are not old enough");
        s.advance(1);
        s.pass().await;
        assert_eq!(s.address(1).await, None);
        assert_eq!(s.address(2).await, Some(ip(2)));
        assert_eq!(s.address(3).await, None);

        // The same after the feature was switched off
        s.write(1, ip(1)).await;
        assert!(s.db.claim_tv_dns(&id(1), s.now(), 0).await.unwrap());
        assert!(s.db.claim_tv_dns(&id(2), s.now(), 0).await.unwrap());
        s.advance(CLAIM_LIFE_MS + 1);
        let off = FeaturesTv {
            enabled: false,
            ..settings()
        };
        s.another(&off).address_pass().await.unwrap();
        assert_eq!(s.address(1).await, None);
        assert_eq!(s.address(2).await, None);
        assert!(s.checks().is_empty());
    }

    /// Fails if: an address goes out again that the server no longer has, or at
    /// which it was not reached.
    #[tokio::test]
    async fn an_old_address_is_not_put_back() {
        let s = setup(settings()).await;
        // Somewhere else by now, not reached there, and as it should be
        s.add_published(1, |row| {
            row.desired_ip = Some(ip(30).to_string());
            row.port = None;
        })
        .await;
        s.add_published(2, |row| {
            let last = row.probe.as_mut().unwrap();
            (last.ok, last.failures) = (false, 1);
        })
        .await;
        s.add_published(3, |_| {}).await;
        for n in 1..=3 {
            assert!(s.db.claim_tv_dns(&id(n), s.now(), 0).await.unwrap());
        }
        s.advance(CLAIM_LIFE_MS + 1);
        s.pass().await;
        assert_eq!(s.address(1).await, None);
        assert_eq!(s.address(2).await, None);
        assert_eq!(s.address(3).await, Some(ip(3)));
        let mut calls = s.dns.take_calls();
        calls.sort();
        assert_eq!(
            calls,
            [call("clear_a", 1), call("clear_a", 2), call("set_a", 3)]
        );
    }

    /// Fails if: a server is left alone for long after a failure that came
    /// before anything was written.
    #[tokio::test]
    async fn a_failure_before_writing_is_tried_again_soon() {
        let s = setup(settings()).await;
        s.add(1, |_| {}).await;
        s.reachable(ip(1), true);
        s.dns.fail(&host(1), true);
        s.pass().await;
        assert_eq!(s.dns.take_calls(), [call("set_a", 1)]);
        assert_eq!(s.address(1).await, None);

        s.dns.fail(&host(1), false);
        s.advance(CHECK_SPACING_MS);
        s.pass().await;
        assert_eq!(s.address(1).await, Some(ip(1)));
    }

    /// Fails if: a record of someone else keeps cut-off work from being
    /// settled, and with it everything that is to happen to the server later.
    #[tokio::test]
    async fn a_name_of_someone_else_does_not_hold_up_the_rest() {
        let s = setup(settings()).await;
        s.add_published(1, |_| {}).await;
        s.dns.add_foreign(&host(1), "CNAME", "example.test");
        assert!(s.db.claim_tv_dns(&id(1), s.now(), 0).await.unwrap());
        s.advance(CLAIM_LIFE_MS + 1);
        s.pass().await;
        assert_eq!(s.address(1).await, None, "and no claim is left");

        assert!(s.db.unlink_tv_server(&id(1)).await.unwrap());
        let row = s.server(1).await;
        let confirmed =
            s.db.advance_tv_desired(&id(1), row.desired_version, "deleting")
                .await
                .unwrap()
                .unwrap();
        let record = TvCheckInRecord {
            now: s.now(),
            version: "1.0.0".to_string(),
            observed_ip: None,
            port: None,
            applied_version: confirmed.desired_version,
            check_now: false,
            problem: None,
        };
        s.db.record_tv_checkin(&id(1), &credential(1), &record)
            .await
            .unwrap();
        s.pass().await;
        assert!(!s.exists(1).await);
    }

    /// Fails if: a failure while publishing, after which the address may be
    /// out there, is forgotten.
    #[tokio::test]
    async fn an_uncertain_write_is_put_right_later() {
        let s = setup(settings()).await;
        s.add(1, |_| {}).await;
        s.reachable(ip(1), true);
        // It arrives, though the answer does not
        s.dns.lose_answers(&host(1), true);
        s.pass().await;
        assert!(s.server(1).await.dns_claimed_at.is_some());
        assert_eq!(s.server(1).await.applied_ip, None);
        assert_eq!(s.dns.addresses(&host(1)).len(), 1);

        s.dns.lose_answers(&host(1), false);
        s.dns.take_calls();
        s.reachable(ip(1), false);
        s.advance(CLAIM_LIFE_MS + 1);
        s.pass().await;
        assert_eq!(s.dns.take_calls(), [call("clear_a", 1)]);
        assert_eq!(s.address(1).await, None);

        // Still failing: the claim stays, to be found again
        s.write(1, ip(1)).await;
        assert!(s.db.claim_tv_dns(&id(1), s.now(), 0).await.unwrap());
        s.dns.fail(&host(1), true);
        s.advance(CLAIM_LIFE_MS + 1);
        s.pass().await;
        assert!(s.server(1).await.dns_claimed_at.is_some());
        s.dns.fail(&host(1), false);
        s.advance(CLAIM_LIFE_MS + 1);
        s.pass().await;
        assert_eq!(s.address(1).await, None);
    }

    /// Fails if: a record of someone else is replaced or joined, the claim is
    /// kept although nothing was written, or the old address stays out there.
    #[tokio::test]
    async fn a_name_of_someone_else_is_not_published() {
        let s = setup(settings()).await;
        s.add(1, |_| {}).await;
        s.reachable(ip(1), true);
        s.add_published(2, |_| {}).await;
        s.reachable(ip(20), true);
        for n in [1, 2] {
            s.dns.add_foreign(&host(n), "CNAME", "example.test");
        }
        s.advance(MINUTE_MS);
        s.check_in(1, ip(1), Some(PORT), false).await;
        s.check_in(2, ip(20), Some(PORT), false).await;
        s.pass().await;
        assert_eq!(s.address(1).await, None);
        assert_eq!(s.address(2).await, None);
    }

    /// Fails if: more is started in one pass than allowed, or a server that
    /// waits longer is not checked first.
    #[tokio::test]
    async fn a_pass_has_a_limit() {
        let s = setup(settings()).await;
        let count = MAX_CHECKS as u8 + 5;
        for n in 1..=count {
            s.add(n, |_| {}).await;
        }
        s.pass().await;
        assert_eq!(s.checks().len(), MAX_CHECKS);
        s.advance(MINUTE_MS);
        for n in 1..=count {
            s.check_in(n, ip(n), Some(PORT), false).await;
        }
        s.pass().await;
        assert_eq!(s.checks().len(), MAX_CHECKS);
        for n in 1..=count {
            assert!(s.server(n).await.probe.is_some(), "{n}");
        }
    }

    // --- Certificates ---

    /// Fails if: a certificate is not ordered, stored for the server to use,
    /// or counted, or its proof stays in DNS.
    #[tokio::test]
    async fn a_certificate_is_issued_and_counted() {
        let s = setup(settings()).await;
        // At home only: it cannot be reached from outside
        s.add(1, |row| {
            row.port = None;
            row.desired_ip = None;
        })
        .await;
        s.ask(1, |_| {}).await;
        s.certificate_pass().await;

        assert_eq!(s.issuer.take_orders(), [(host(1), false)]);
        assert!(s.dns.proofs(&host(1)).is_empty());
        let row = s.certificate(1).await;
        assert_eq!(row.state, TvCertState::Issued);
        assert_eq!(row.issued_at, Some(s.now()));
        assert_eq!(row.counted_at, Some(s.now()));
        assert_eq!((row.attempts, row.claimed_at), (0, None));
        let (from, to) = validity(row.chain_pem.as_ref().unwrap()).unwrap();
        assert_eq!(row.not_after, Some(to));
        assert!(row.renew_at.unwrap() > from + 50 * DAY_MS && row.renew_at.unwrap() < to);
        assert!(!row.serial.unwrap().is_empty());

        s.certificate_pass().await;
        assert!(s.orders().is_empty());
    }

    /// Fails if: a certificate is ordered for a server that should not have
    /// one, for another key or name, or before it is time.
    #[tokio::test]
    async fn only_a_wanted_certificate_is_ordered() {
        let s = setup(settings()).await;
        let servers: [fn(&mut TvServer); 6] = [
            |row| row.state = TvServerState::Suspended,
            |row| row.state = TvServerState::Deleting,
            |row| row.last_seen = None,
            |row| row.key_fingerprint = "another".to_string(),
            |row| row.label = "another".to_string(),
            |row| row.label = "a.b".to_string(),
        ];
        for (n, edit) in servers.into_iter().enumerate() {
            s.add(n as u8, edit).await;
            s.ask(n as u8, |_| {}).await;
        }
        let rows: [fn(&mut TvCertificate); 3] = [
            |row| row.next_attempt_at += 1,
            |row| row.claimed_at = Some(row.next_attempt_at),
            |row| row.host = "sloga.tv".to_string(),
        ];
        for (n, edit) in rows.into_iter().enumerate() {
            let n = 10 + n as u8;
            s.add(n, |_| {}).await;
            s.ask(n, edit).await;
        }
        s.add(20, |_| {}).await;
        s.account(20, true, None).await;
        s.ask(20, |_| {}).await;
        s.certificate_pass().await;
        assert!(s.orders().is_empty());

        // The stored request is read again, whoever wrote it
        s.add(21, |_| {}).await;
        s.ask(21, |row| row.csr = "AAAA".to_string()).await;
        let other = SimHome::new().certificate_request_for(&[&host(22)]).csr;
        s.add(22, |_| {}).await;
        s.ask(22, |row| row.csr = other).await;
        s.certificate_pass().await;
        assert!(s.orders().is_empty());
        for n in [21, 22] {
            let row = s.certificate(n).await;
            assert_eq!(row.state, TvCertState::Failed);
            assert_eq!(row.next_attempt_at, s.now() + LONG_ORDER_DELAY_MS);
            assert_eq!((row.counted_at, row.claimed_at), (None, None));
        }
    }

    /// Fails if: more first certificates are ordered in a week than allowed.
    #[tokio::test]
    async fn the_weekly_allowance_holds() {
        let s = setup(FeaturesTv {
            certs_per_week: 3,
            ..settings()
        })
        .await;
        // One of six days ago, one that no longer counts
        for (n, days) in [(1, 6), (2, 8)] {
            s.add(n, |_| {}).await;
            s.ask(n, |row| {
                row.counted_at = Some(row.next_attempt_at - days * DAY_MS);
                row.next_attempt_at += 100 * DAY_MS;
            })
            .await;
        }
        for n in 3..=6 {
            s.add(n, |_| {}).await;
            s.ask(n, |row| row.next_attempt_at -= i64::from(10 - n))
                .await;
        }
        s.certificate_pass().await;
        s.certificate_pass().await;
        let mut orders = s.orders();
        orders.sort();
        assert_eq!(orders, [host(3), host(4)], "the longest waiting ones");

        // Room for one more once the first one is a week old
        s.advance(DAY_MS + 1);
        for n in 3..=6 {
            s.check_in(n, ip(n), None, false).await;
        }
        s.certificate_pass().await;
        assert_eq!(s.orders(), [host(5)]);
    }

    /// Fails if: a certificate is ordered although others used up the
    /// allowance in the meantime, or what may have been issued is not counted.
    #[tokio::test]
    async fn the_allowance_is_counted_before_the_order() {
        let s = setup(FeaturesTv {
            certs_per_week: 1,
            ..settings()
        })
        .await;
        s.add(1, |_| {}).await;
        s.ask(1, |_| {}).await;
        s.add(2, |_| {}).await;
        s.ask(2, |row| row.next_attempt_at += DAY_MS).await;

        // Someone else counts theirs while the proof is made
        let mut other = s.certificate(2).await;
        other.counted_at = Some(s.now());
        let db = s.db.clone();
        let hook = move || -> BoxFuture<'static, ()> {
            Box::pin(async move {
                let key = other.key_fingerprint.clone();
                db.finish_tv_certificate(0, &key, &other).await.unwrap();
            })
        };
        let dns = Meddling::new(&s.dns, Box::new(hook));
        s.with_dns(dns).certificate_pass().await.unwrap();
        assert_eq!(s.orders(), [host(1)]);
        let row = s.certificate(1).await;
        assert_eq!(row.chain_pem, None);
        assert_eq!((row.state, row.attempts), (TvCertState::Queued, 1));
        assert_eq!(row.claimed_at, None);
        s.advance(HOUR_MS);
        s.certificate_pass().await;
        assert!(s.orders().is_empty(), "nothing is left this week");
    }

    /// Fails if: a failure is tried again too soon or not at all, or one after
    /// which there may be a certificate is treated like any other.
    #[tokio::test]
    async fn failed_orders_get_rarer() {
        let s = setup(settings()).await;
        s.add(1, |_| {}).await;
        s.ask(1, |_| {}).await;
        s.issuer.set(FakeOrder::Refuses);
        s.certificate_pass().await;
        assert_eq!(s.orders().len(), 1);
        for (nth, minutes) in [10, 10, 30, 120, 720, 720].into_iter().enumerate() {
            let row = s.certificate(1).await;
            assert_eq!(row.state, TvCertState::Failed);
            assert_eq!(row.attempts, nth as i32 + 1);
            assert_eq!((row.counted_at, row.claimed_at), (None, None));

            s.advance(minutes * MINUTE_MS - 1);
            s.check_in(1, ip(1), None, false).await;
            s.certificate_pass().await;
            assert!(s.orders().is_empty(), "{minutes}");
            s.advance(1);
            s.certificate_pass().await;
            assert_eq!(s.orders().len(), 1, "{minutes}");
        }

        for (n, behavior, counted) in [
            (2, FakeOrder::FailsLate, true),
            (3, FakeOrder::WrongKey, true),
            (4, FakeOrder::WrongName, true),
            (5, FakeOrder::ReachedItsLimit, false),
        ] {
            s.issuer.set(behavior);
            s.add(n, |_| {}).await;
            s.ask(n, |_| {}).await;
            s.certificate_pass().await;
            let row = s.certificate(n).await;
            assert_eq!(row.state, TvCertState::Failed, "{behavior:?}");
            assert_eq!((row.chain_pem, row.serial), (None, None), "{behavior:?}");
            assert_eq!(row.next_attempt_at, s.now() + 12 * HOUR_MS);
            assert_eq!(row.counted_at.is_some(), counted, "{behavior:?}");
            assert!(s.dns.proofs(&host(n)).is_empty());
        }
    }

    /// An authority during whose work the process ends
    struct Unfinished {
        waits: AtomicU64,
    }

    #[async_trait]
    impl CertIssuer for Unfinished {
        async fn issue(
            &self,
            request: &CertRequest,
            dns: &dyn DnsProvider,
            gate: &dyn IssueGate,
        ) -> IssueOutcome {
            dns.add_txt(request.host(), "proof").await.unwrap();
            assert!(gate.may_finalize(false).await);
            self.waits.fetch_add(1, Ordering::SeqCst);
            std::future::pending().await
        }

        async fn renewal_window(&self, _: &str) -> std::result::Result<(i64, i64), IssueError> {
            unreachable!()
        }
    }

    /// Fails if: a process that ends right after the order forgets to count
    /// it, lets the next one order again at once, or leaves the proof there.
    #[tokio::test]
    async fn an_order_that_was_cut_off_is_counted_and_cleaned_up() {
        let s = setup(settings()).await;
        s.add(1, |_| {}).await;
        s.ask(1, |_| {}).await;
        let issuer = Arc::new(Unfinished {
            waits: AtomicU64::new(0),
        });
        let ended = s.with_issuer(issuer.clone());
        let started = s.now();
        assert!(timeout(Duration::from_secs(3), ended.certificate_pass())
            .await
            .is_err());
        assert_eq!(issuer.waits.load(Ordering::SeqCst), 1);
        drop(ended);
        let row = s.certificate(1).await;
        assert_eq!(row.counted_at, Some(started));
        assert_eq!(row.next_attempt_at, started + LONG_ORDER_DELAY_MS);
        assert!(row.claimed_at.is_some());
        assert_eq!(s.dns.proofs(&host(1)).len(), 1);

        s.advance(ORDER_CLAIM_LIFE_MS);
        s.certificate_pass().await;
        assert_eq!(s.dns.proofs(&host(1)).len(), 1, "it may still be at work");
        s.advance(MINUTE_MS);
        s.certificate_pass().await;
        assert!(s.dns.proofs(&host(1)).is_empty());
        assert_eq!(s.certificate(1).await.claimed_at, None);
        s.certificate_pass().await;
        assert!(s.orders().is_empty(), "too early");

        s.clock
            .store(started + LONG_ORDER_DELAY_MS, Ordering::SeqCst);
        s.certificate_pass().await;
        assert_eq!(s.orders().len(), 1);
        assert_eq!(s.certificate(1).await.state, TvCertState::Issued);
    }

    /// Fails if: a proof that could not be removed is forgotten, also when the
    /// server is gone or the feature is switched off by then.
    #[tokio::test]
    async fn a_proof_that_was_left_is_removed_later() {
        let s = setup(settings()).await;
        s.issuer.set(FakeOrder::LeavesProof);
        for n in [1, 2] {
            s.add(n, |_| {}).await;
            s.ask(n, |_| {}).await;
        }
        s.certificate_pass().await;
        for n in [1, 2] {
            assert_eq!(s.dns.proofs(&host(n)).len(), 1);
            assert!(s.certificate(n).await.chain_pem.is_some());
        }

        s.db.delete_tv_server(&id(2)).await.unwrap();
        s.orders();
        s.dns.take_calls();
        s.advance(ORDER_CLAIM_LIFE_MS + MINUTE_MS);
        let off = FeaturesTv {
            enabled: false,
            ..settings()
        };
        s.another(&off).certificate_pass().await.unwrap();
        let mut calls = s.dns.take_calls();
        calls.sort();
        assert_eq!(calls, [call("clear_txt", 1), call("clear_txt", 2)]);
        for n in [1, 2] {
            assert!(s.dns.proofs(&host(n)).is_empty());
            let row = s.certificate(n).await;
            assert_eq!(row.claimed_at, None);
            assert!(row.chain_pem.is_some(), "the certificate stays");
        }
        assert!(s.orders().is_empty());
    }

    /// Fails if: a certificate is not renewed when the authority says so,
    /// counts as a new one, or is lost when the renewal fails.
    #[tokio::test]
    async fn a_certificate_is_renewed() {
        let s = setup(settings()).await;
        s.add(1, |_| {}).await;
        s.ask(1, |_| {}).await;
        s.certificate_pass().await;
        s.issuer.take_orders();
        let first = s.certificate(1).await;

        // Asked now and then, and moved into the window
        let window = (s.now() + 20 * DAY_MS, s.now() + 21 * DAY_MS);
        s.issuer.set_window(Some(window));
        s.certificate_pass().await;
        assert_eq!(s.issuer.take_windows_asked(), 0);
        s.advance(LOOK_EVERY_MS);
        s.check_in(1, ip(1), None, false).await;
        s.certificate_pass().await;
        assert_eq!(s.issuer.take_windows_asked(), 1);
        let renew_at = s.certificate(1).await.renew_at.unwrap();
        assert!((window.0..=window.1).contains(&renew_at));
        // No answer changes nothing
        s.issuer.set_window(None);
        s.advance(LOOK_EVERY_MS);
        s.certificate_pass().await;
        let row = s.certificate(1).await;
        assert_eq!(row.renew_at, Some(renew_at));
        assert_eq!(row.chain_pem, first.chain_pem);
        assert!(s.orders().is_empty());

        // It fails first
        s.clock.store(renew_at, Ordering::SeqCst);
        s.check_in(1, ip(1), None, false).await;
        s.issuer.set(FakeOrder::Refuses);
        s.certificate_pass().await;
        assert_eq!(s.issuer.take_orders(), [(host(1), true)]);
        let row = s.certificate(1).await;
        assert_eq!(row.state, TvCertState::Issued);
        assert_eq!(
            (&row.chain_pem, &row.serial),
            (&first.chain_pem, &first.serial)
        );
        assert_eq!(row.attempts, 1);

        s.issuer.set(FakeOrder::Issues);
        s.advance(TV_ORDER_SPACING_MS);
        s.certificate_pass().await;
        assert_eq!(s.issuer.take_orders(), [(host(1), true)]);
        let row = s.certificate(1).await;
        assert_ne!(row.serial, first.serial);
        assert_eq!(row.counted_at, first.counted_at, "not counted again");
        assert_eq!(row.attempts, 0);
    }

    /// Fails if: a renewal that is a new certificate to the authority is not
    /// counted as one, or is ordered with the allowance used up.
    #[tokio::test]
    async fn a_renewal_that_is_not_taken_as_one_counts() {
        let s = setup(settings()).await;
        s.issuer.set(FakeOrder::KnowsNoRenewals);
        for n in [1, 2] {
            s.add(n, |_| {}).await;
            s.ask(n, |_| {}).await;
        }
        s.certificate_pass().await;
        s.issuer.take_orders();
        let first = s.certificate(1).await;
        // Their times differ when a second went by between them
        let due = first.renew_at.max(s.certificate(2).await.renew_at);
        s.clock.store(due.unwrap(), Ordering::SeqCst);
        for n in [1, 2] {
            s.check_in(n, ip(n), None, false).await;
        }
        assert_eq!(s.worker.orders_left(s.now()).await.unwrap(), 45);

        let full = FeaturesTv {
            certs_per_week: 0,
            ..settings()
        };
        s.another(&full).certificate_pass().await.unwrap();
        let mut orders = s.issuer.take_orders();
        orders.sort();
        assert_eq!(orders, [(host(1), true), (host(2), true)]);
        let row = s.certificate(1).await;
        assert_eq!((row.serial, row.state), (first.serial.clone(), first.state));
        assert_eq!(row.counted_at, Some(s.now()));
        assert_eq!(row.next_attempt_at, s.now() + TV_ORDER_SPACING_MS);

        s.advance(TV_ORDER_SPACING_MS);
        s.certificate_pass().await;
        let row = s.certificate(1).await;
        assert_ne!(row.serial, first.serial);
        assert_eq!(row.counted_at, Some(s.now()));
        assert_eq!(s.worker.orders_left(s.now()).await.unwrap(), 43);
    }

    /// Fails if: changing the key over and over places an order every time.
    #[tokio::test]
    async fn key_changes_do_not_bring_orders_closer_together() {
        let s = setup(settings()).await;
        s.add(1, |_| {}).await;
        s.ask(1, |_| {}).await;
        s.certificate_pass().await;
        assert_eq!(s.orders().len(), 1);
        let mut old = s.certificate(1).await.key_fingerprint;
        for minutes in 0..20 {
            let new = SimHome::new();
            let print = new.fingerprint();
            let changed =
                s.db.set_tv_server_key(&id(1), &old, &new.public_key(), &print)
                    .await;
            assert!(changed.unwrap());
            let request = TvCertificateRequest {
                state: TvCertState::Queued,
                csr: new.certificate_request_for(&[&host(1)]).csr,
                key_fingerprint: print.clone(),
                pending_csr: None,
                pending_key: None,
                pending_fingerprint: None,
                attempts: 0,
                next_attempt_at: s.now(),
            };
            let asked = s.db.request_tv_certificate(&id(1), &old, &request).await;
            assert!(asked.unwrap());
            old = print;
            s.certificate_pass().await;
            assert_eq!(s.orders().len(), usize::from(minutes == 10), "{minutes}");
            s.advance(MINUTE_MS);
        }
    }

    /// Fails if: a renewal needs room in the weekly allowance, or lets a new
    /// key through that the owner has not decided on.
    #[tokio::test]
    async fn a_waiting_key_does_not_stop_the_renewal() {
        let s = setup(settings()).await;
        s.add(1, |_| {}).await;
        s.ask(1, |_| {}).await;
        s.certificate_pass().await;
        s.issuer.take_orders();
        let first = s.certificate(1).await;
        let other = SimHome::new();
        let waiting = TvCertificateRequest {
            state: TvCertState::WaitingOwner,
            csr: first.csr.clone(),
            key_fingerprint: first.key_fingerprint.clone(),
            pending_csr: Some(other.certificate_request_for(&[&host(1)]).csr),
            pending_key: Some(other.public_key()),
            pending_fingerprint: Some(other.fingerprint()),
            attempts: 0,
            next_attempt_at: s.now(),
        };
        assert!(s
            .db
            .request_tv_certificate(&id(1), &first.key_fingerprint, &waiting)
            .await
            .unwrap());

        s.clock.store(first.renew_at.unwrap(), Ordering::SeqCst);
        s.check_in(1, ip(1), None, false).await;
        // More is used up than is allowed
        s.add(2, |_| {}).await;
        s.ask(2, |row| row.counted_at = Some(row.next_attempt_at))
            .await;
        let full = FeaturesTv {
            certs_per_week: 0,
            ..settings()
        };
        s.another(&full).certificate_pass().await.unwrap();
        assert_eq!(s.issuer.take_orders(), [(host(1), true)]);
        let row = s.certificate(1).await;
        assert_ne!(row.serial, first.serial);
        assert_eq!(row.state, TvCertState::WaitingOwner);
        assert_eq!(row.key_fingerprint, first.key_fingerprint);
        assert_eq!(row.pending_fingerprint, Some(other.fingerprint()));
    }

    /// Fails if: a certificate is ordered for a key, or for a server, that was
    /// replaced or switched off while the proof was made.
    #[tokio::test]
    async fn a_change_during_the_order_stops_it() {
        let s = setup(settings()).await;
        for n in [1, 2] {
            s.add(n, |_| {}).await;
        }
        s.ask(1, |_| {}).await;
        let new = SimHome::new();
        let old = s.certificate(1).await.key_fingerprint;
        let request = TvCertificateRequest {
            state: TvCertState::Queued,
            csr: new.certificate_request_for(&[&host(1)]).csr,
            key_fingerprint: new.fingerprint(),
            pending_csr: None,
            pending_key: None,
            pending_fingerprint: None,
            attempts: 0,
            next_attempt_at: s.now(),
        };
        let db = s.db.clone();
        let hook = move || -> BoxFuture<'static, ()> {
            Box::pin(async move {
                let (key, print) = (new.public_key(), new.fingerprint());
                assert!(db
                    .set_tv_server_key(&id(1), &old, &key, &print)
                    .await
                    .unwrap());
                assert!(db
                    .request_tv_certificate(&id(1), &old, &request)
                    .await
                    .unwrap());
            })
        };
        let dns = Meddling::new(&s.dns, Box::new(hook));
        s.with_dns(dns).certificate_pass().await.unwrap();
        assert_eq!(s.orders().len(), 1);
        let row = s.certificate(1).await;
        assert_eq!((row.chain_pem, row.counted_at), (None, None));
        assert_eq!((row.claimed_at, row.attempts), (None, 0));

        // The new key gets its own, in time
        s.certificate_pass().await;
        assert!(s.orders().is_empty(), "right after the last order");
        s.advance(TV_ORDER_SPACING_MS);
        s.certificate_pass().await;
        assert_eq!(s.orders().len(), 1);
        assert_eq!(s.certificate(1).await.state, TvCertState::Issued);

        s.ask(2, |_| {}).await;
        let db = s.db.clone();
        let hook = move || -> BoxFuture<'static, ()> {
            Box::pin(async move {
                assert!(db.unlink_tv_server(&id(2)).await.unwrap());
            })
        };
        let dns = Meddling::new(&s.dns, Box::new(hook));
        s.with_dns(dns).certificate_pass().await.unwrap();
        let row = s.certificate(2).await;
        assert_eq!((row.chain_pem, row.counted_at), (None, None));
    }

    /// Fails if: servers are read for rows with nothing to do, or a row with
    /// something to do is passed over.
    #[test]
    fn only_rows_with_something_to_do_are_looked_at() {
        let row = |next: i64, claimed_at: Option<i64>, counted_at: Option<i64>| TvCertificate {
            id: id(1),
            host: host(1),
            state: TvCertState::Issued,
            csr: String::new(),
            key_fingerprint: String::new(),
            pending_csr: None,
            pending_key: None,
            pending_fingerprint: None,
            chain_pem: None,
            serial: None,
            not_after: None,
            renew_at: None,
            issued_at: None,
            counted_at,
            attempts: 0,
            next_attempt_at: next,
            claimed_at,
        };
        let now = 100 * DAY_MS;
        let old = Some(now - WEEK_MS - 1);
        // What a row says, and whether it is looked at in most passes and in
        // the one that goes through all of them
        for (row, usual, sweep) in [
            (row(now, None, old), true, true),
            (row(now + 1, None, old), false, true),
            (row(now + 1, None, None), false, true),
            (row(now + 1, None, Some(now - WEEK_MS)), false, false),
            (row(0, Some(now - ORDER_CLAIM_LIFE_MS), old), false, false),
            (row(0, Some(now - ORDER_CLAIM_LIFE_MS - 1), old), true, true),
            (row(now + 1, Some(0), Some(now)), true, true),
        ] {
            assert_eq!(needs_a_look(&row, now, false), usual, "{row:?}");
            assert_eq!(needs_a_look(&row, now, true), sweep, "{row:?}");
        }
    }

    /// Fails if: the row of a server that is gone is removed while it still
    /// counts for the week or before its proof is, or stays for good.
    #[tokio::test]
    async fn rows_of_deleted_servers_go_after_a_week() {
        let s = setup(FeaturesTv {
            enabled: false,
            ..settings()
        })
        .await;
        s.add(3, |_| {}).await;
        for (n, days) in [(1, Some(6)), (2, None), (3, None)] {
            if n != 3 {
                s.row(n);
            }
            s.ask(n, |row| {
                row.counted_at = days.map(|days| row.next_attempt_at - days * DAY_MS);
                // Not due: it is found all the same
                row.next_attempt_at += 100 * DAY_MS;
            })
            .await;
        }
        let left = || async {
            let rows = s.db.fetch_all_tv_certificates().await.unwrap();
            rows.into_iter().map(|row| row.id).collect::<Vec<_>>()
        };

        // The proofs go first
        s.dns.fail(&host(2), true);
        s.certificate_pass().await;
        assert_eq!(left().await, [id(1), id(2), id(3)]);
        assert_eq!(s.dns.take_calls(), [call("clear_txt", 2)]);
        s.dns.fail(&host(2), false);
        s.advance(HOUR_MS);
        s.certificate_pass().await;
        assert_eq!(s.certificate(2).await.claimed_at, None);
        s.advance(HOUR_MS);
        s.certificate_pass().await;
        assert_eq!(left().await, [id(1), id(3)]);
        s.dns.take_calls();

        s.advance(DAY_MS + 1);
        s.certificate_pass().await;
        assert_eq!(left().await, [id(3)]);
        assert_eq!(s.dns.take_calls(), [call("clear_txt", 1)]);
        s.assert_quiet("nothing else");
    }

    /// Fails if: a server whose row cannot be read counts as gone.
    #[tokio::test]
    async fn an_unreadable_server_is_not_a_missing_one() {
        let s = setup(settings()).await;
        let Database::MongoDb(mongo) = &s.db else {
            return;
        };
        s.add_published(1, |_| {}).await;
        s.ask(1, |_| {}).await;
        mongo
            .db()
            .run_command(revolt_database::mongodb::bson::doc! {
                "update": "tv_servers",
                "updates": [{ "q": { "_id": id(1) }, "u": { "$set": { "high_port": "?" } } }],
            })
            .await
            .unwrap();
        assert!(s.db.fetch_tv_server(&id(1)).await.is_err());
        s.pass().await;
        s.certificate_pass().await;
        s.assert_quiet("unknown is not gone");
        assert!(s.certificate(1).await.claimed_at.is_none());
        assert_eq!(s.dns.addresses(&host(1)).len(), 1);
    }
}
