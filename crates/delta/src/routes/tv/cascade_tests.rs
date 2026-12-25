//! Sloga TV from end to end: accounts, a home server and TVs, linked with real
//! codes through the routes, and what happens to them when something happens to
//! an account.
//!
//! The home server is the simulated one (`revolt_tv::sim`). It knows Sloga only
//! through its check-ins, so what it does here is what a real one would do.
//! Every case runs twice: with the server on, and with it switched off while
//! the action happens. Further down the server moves to another computer, and
//! the one before is still there.
//!
//! The settings can be changed once per process, so each test needs its own
//! (nextest).

use std::collections::BTreeSet;
use std::future::Future;

use futures::future::join_all;
use iso8601_timestamp::{Duration, Timestamp};
use revolt_config::{config, config_prime_cache, overwrite_config, FeaturesTv, CONFIG};
use revolt_database::{
    events::client::EventV1, now_ms, Database, DeletionInfo, MFATicket, PartialUser, PasswordReset,
    Session, TvPairing, TvPairingKind, TvPairingState, TvProbe, TvShareState,
};
use revolt_models::v0::{
    self, TvAddressState, TvCheckInResponse, TvHomeState, TvServerViewState, TvUpdateKind,
};
use revolt_tv::{codes, sim::SimHome, standing::standing, wanted::address_wanted};
use rocket::http::{ContentType, Header, Method, Status};
use serde_json::Value;

use super::fixtures::{call, new_server, new_share, update_of, Person};
use super::pairing::testing::{new_ip, post, post_as, send, tv_on_with, Answer};
use crate::routes::session::revoke_all::tv_tests::{make_read_only, make_writable};
use crate::util::passkey::{finish_registration, start_registration};
use crate::util::passkey_signup::issue_recover_token;
use crate::util::passkey_soft::SoftPasskey;
use crate::util::test::{guests_on_with, rt, TestHarness};

/// Whether the home server is on while something happens to an account
#[derive(Debug, Clone, Copy, PartialEq)]
enum Power {
    On,
    Off,
}

const POWERS: [Power; 2] = [Power::On, Power::Off];

fn run(case: impl Future<Output = ()>) {
    rt().block_on(Box::pin(case))
}

/// With these set an address counts as published once one is stored. Nothing
/// here talks to a DNS service.
fn with_addresses(tv: &mut FeaturesTv) {
    tv.dns_api_token = "test".to_string();
    tv.dns_zone_id = "test".to_string();
}

async fn harness() -> TestHarness {
    tv_on_with(with_addresses).await;
    TestHarness::new().await
}

/// As `harness`, for a test that changes other settings too
fn switch_on(tv: &mut FeaturesTv) {
    tv.enabled = true;
    tv.allowed_users = vec!["*".to_string()];
    tv.code_key = codes::secret_hash(&codes::new_secret(""));
    with_addresses(tv);
}

// --- A home server and TVs ---

/// Link a home server through the routes. Returns its id.
async fn link_home(h: &TestHarness, sim: &mut SimHome, owner: &Session, name: &str) -> String {
    link_computer(h, sim, owner, name, None).await
}

/// Link a computer through the routes, as a new server or in place of the
/// computer the server `replaces` has. Returns the id of its server.
async fn link_computer(
    h: &TestHarness,
    sim: &mut SimHome,
    owner: &Session,
    name: &str,
    replaces: Option<&str>,
) -> String {
    let ip = new_ip();
    let body = sim.pairing(name);
    let created: v0::TvPairingCreated = post(&h.client, "/tv/pair", &body, &ip).await.ok();
    let mut body = json!({ "code": created.code });
    if let Some(id) = replaces {
        body["replace_server_id"] = json!(id);
    }
    post_as(&h.client, owner, "/tv/pair/approve", &body, &ip)
        .await
        .done();
    let body = sim.confirm(&created.id, &created.secret);
    let path = format!("/tv/pair/{}/confirm", created.id);
    let linked: v0::TvHomeLinked = post(&h.client, &path, &body, &ip).await.ok();
    let expected = replaces.unwrap_or(&created.id);
    assert_eq!(linked.server_id, expected, "linked under another id");
    sim.link(&linked);
    linked.server_id
}

async fn check_in(h: &TestHarness, sim: &SimHome, ip: &str) -> Answer {
    let credential = sim.credential().expect("a linked server").to_string();
    let request = h
        .client
        .post("/tv/home/checkin")
        .header(ContentType::JSON)
        .header(Header::new(HOME_HEADER, credential))
        .body(serde_json::to_string(&sim.check_in()).expect("json"));
    send(request, ip).await
}

/// Check in, and let the server do what the answer says
async fn sync(h: &TestHarness, sim: &mut SimHome, ip: &str) -> TvCheckInResponse {
    let answer = check_in(h, sim, ip).await;
    let response = answer.ok();
    assert!(sim.apply_json(&answer.text), "{}", answer.text);
    response
}

/// Do what the address worker does: check an address and publish it, or
/// withdraw it
async fn set_address(db: &Database, id: &str, ip: Option<&str>) {
    let at = now_ms();
    assert!(db.claim_tv_dns(id, at, 0).await.unwrap());
    if let Some(ip) = ip {
        let server = db.fetch_tv_server(id).await.unwrap();
        let probe = TvProbe {
            ip: ip.to_string(),
            port: server.port.expect("an open port"),
            ok: true,
            checked_at: at,
            failures: 0,
            next_at: i64::MAX,
        };
        assert!(db.set_tv_probe(&server, at, &probe).await.unwrap());
    }
    assert!(db.set_tv_applied_ip(id, at, ip).await.unwrap());
    db.release_tv_dns(id, at).await.unwrap();
}

struct Tv {
    device: String,
    credential: String,
}

/// Start pairing a TV: what it shows and polls with
async fn new_tv(h: &TestHarness) -> v0::TvPairingCreated {
    let body = json!({ "kind": "tv", "device_name": "Shield" });
    post(&h.client, "/tv/pair", &body, &new_ip()).await.ok()
}

async fn pair_tv(h: &TestHarness, session: &Session) -> Tv {
    let created = new_tv(h).await;
    use_code(h, session, "approve", &created.code, &new_ip())
        .await
        .done();
    let path = format!("/tv/pair/{}/poll", created.id);
    let body = json!({ "secret": created.secret });
    let paired: v0::TvPairingStatus = post(&h.client, &path, &body, &new_ip()).await.ok();
    Tv {
        device: paired.device_id.expect("a device"),
        credential: paired.credential.expect("a credential"),
    }
}

/// `lookup`, `approve` or `deny` a code
async fn use_code(h: &TestHarness, who: &Session, step: &str, code: &str, ip: &str) -> Answer {
    let body = json!({ "code": code });
    post_as(&h.client, who, &format!("/tv/pair/{step}"), &body, ip).await
}

async fn ask_as_tv(h: &TestHarness, tv: &Tv, method: Method, path: &str) -> Answer {
    let request = h
        .client
        .req(method, path.to_string())
        .header(Header::new(DEVICE_HEADER, tv.credential.clone()));
    send(request, &new_ip()).await
}

/// What a TV shows
async fn servers_on(h: &TestHarness, tv: &Tv) -> Vec<v0::TvServerView> {
    ask_as_tv(h, tv, Method::Get, "/tv/device/servers")
        .await
        .ok::<v0::TvDeviceServers>()
        .servers
}

/// A TV whose credential is good and may not be used now. It keeps it.
async fn refused_for_now(h: &TestHarness, tv: &Tv) {
    let answer = ask_as_tv(h, tv, Method::Get, "/tv/device/servers").await;
    assert_eq!(answer.status, Status::Forbidden, "{}", answer.text);
}

/// A TV whose credential is gone
async fn refused_for_good(h: &TestHarness, tv: &Tv) {
    ask_as_tv(h, tv, Method::Get, "/tv/device/servers")
        .await
        .unauthorized();
}

fn sign_in(code: &str, secret: &str) -> Value {
    json!({ "code": code, "secret_hash": codes::secret_hash(secret) })
}

/// Both TVs and the friend's app sign in on the home server. Returns their
/// sign-ins: of the owner's TV, the friend's TV and the app.
async fn everyone_signs_in(
    h: &TestHarness,
    sim: &mut SimHome,
    ip: &str,
    tvs: [&Tv; 2],
    friend: &Person,
) -> [String; 3] {
    let id = sim.server_id().expect("a linked server").to_string();
    let mut secrets = vec![];
    for tv in tvs {
        let (code, secret) = sim.start_quick_connect("Shield");
        let request = h
            .client
            .post(format!("/tv/device/servers/{id}/sign_in"))
            .header(ContentType::JSON)
            .header(Header::new(DEVICE_HEADER, tv.credential.clone()))
            .body(sign_in(&code, &secret).to_string());
        send(request, &new_ip()).await.ok::<v0::TvSignIn>();
        secrets.push(secret);
    }
    let (code, secret) = sim.start_quick_connect("Sloga");
    let path = format!("/tv/servers/{id}/sign_in");
    let body = Some(sign_in(&code, &secret));
    call(h, &friend.session, Method::Post, &path, body)
        .await
        .ok();
    secrets.push(secret);

    assert_eq!(sync(h, sim, ip).await.requests.len(), 3);
    let mut token = |n: usize| sim.exchange(&secrets[n]).expect("the sign-in was approved");
    [token(0), token(1), token(2)]
}

fn set(ids: &[&str]) -> BTreeSet<String> {
    ids.iter().map(|id| id.to_string()).collect()
}

/// Everyone a check-in lists
fn listed(answer: &TvCheckInResponse) -> BTreeSet<String> {
    answer
        .viewers
        .iter()
        .map(|viewer| viewer.user_id.clone())
        .collect()
}

/// Those of them who may not watch for now
fn paused(answer: &TvCheckInResponse) -> BTreeSet<String> {
    answer
        .viewers
        .iter()
        .filter(|viewer| viewer.paused)
        .map(|viewer| viewer.user_id.clone())
        .collect()
}

fn signed_out(answer: &TvCheckInResponse) -> BTreeSet<String> {
    answer.signed_out_devices.iter().cloned().collect()
}

/// A person with a home server, and a friend they share it with. Each has a
/// TV that is signed in there, and so is the friend's app.
struct World {
    owner: Person,
    friend: Person,
    sim: SimHome,
    /// Where the home server checks in from
    ip: String,
    id: String,
    owner_tv: Tv,
    friend_tv: Tv,
    /// The friend's app among their devices
    friend_app: String,
    /// The sign-ins on the home server
    owner_token: String,
    friend_token: String,
    /// `None` once the app is signed out
    app_token: Option<String>,
}

impl World {
    async fn new(h: &TestHarness) -> World {
        let owner = Person::new(h).await;
        let friend = Person::new(h).await;
        owner.befriends(h, &friend).await;

        let mut sim = SimHome::new();
        let id = link_home(h, &mut sim, &owner.session, "Den").await;
        assert!(!sim.port_open(), "closed until it knows who may watch");
        let ip = new_ip();
        let answer = sync(h, &mut sim, &ip).await;
        assert_eq!(listed(&answer), set(&[owner.id()]));
        assert!(sim.port_open());

        // Invited, which gives nothing yet, and accepted
        let path = format!("/tv/servers/{id}/shares/{}", friend.id());
        let body = json!({ "libraries": ["films"] });
        call(h, &owner.session, Method::Put, &path, Some(body))
            .await
            .done();
        let answer = sync(h, &mut sim, &ip).await;
        assert_eq!(listed(&answer), set(&[owner.id()]));
        // It has reported its open port now
        set_address(&h.db, &id, Some(&ip)).await;
        let path = format!("/tv/servers/{id}/accept");
        call(h, &friend.session, Method::Post, &path, None)
            .await
            .done();
        let answer = sync(h, &mut sim, &ip).await;
        assert_eq!(listed(&answer), set(&[owner.id(), friend.id()]));

        // Two TVs and an app sign in
        let owner_tv = pair_tv(h, &owner.session).await;
        let friend_tv = pair_tv(h, &friend.session).await;
        let tvs = [&owner_tv, &friend_tv];
        let [owner_token, friend_token, app_token] =
            everyone_signs_in(h, &mut sim, &ip, tvs, &friend).await;

        let overview = call(h, &friend.session, Method::Get, "/tv", None).await;
        let overview: v0::TvOverview = serde_json::from_value(overview.ok()).expect("`TvOverview`");
        let friend_app = overview
            .devices
            .into_iter()
            .find(|device| device.current)
            .expect("the app is a device")
            .id;

        let mut world = World {
            owner,
            friend,
            sim,
            ip,
            id,
            owner_tv,
            friend_tv,
            friend_app,
            owner_token,
            friend_token,
            app_token: Some(app_token),
        };
        world.everyone_watches(h).await;
        world
    }

    fn person(&self, is_owner: bool) -> &Person {
        if is_owner {
            &self.owner
        } else {
            &self.friend
        }
    }

    fn both(&self) -> BTreeSet<String> {
        set(&[self.owner.id(), self.friend.id()])
    }

    async fn sync(&mut self, h: &TestHarness) -> TvCheckInResponse {
        sync(h, &mut self.sim, &self.ip).await
    }

    /// Whatever comes next happens with the home server on, or off
    fn power(&mut self, power: Power) {
        println!("the home server is {:?}", power);
        if power == Power::Off {
            self.sim.switch_off();
        }
    }

    /// The first check-in after it happened. A server that was off knows
    /// nothing of it before this, and lets nobody in either.
    async fn comes_back(&mut self, h: &TestHarness, power: Power) -> TvCheckInResponse {
        if power == Power::Off {
            self.sim.switch_on();
            assert!(!self.sim.port_open());
        }
        let mut tokens = vec![&self.owner_token, &self.friend_token];
        tokens.extend(&self.app_token);
        for token in tokens {
            assert!(self.sim.holds_token(token), "nothing has told it yet");
            assert!(power == Power::On || !self.sim.can_watch(token, "films"));
        }
        self.sync(h).await
    }

    /// The server as one of its viewers sees it on a TV
    async fn on_tv(&self, h: &TestHarness, tv: &Tv) -> v0::TvServerView {
        let mut servers = servers_on(h, tv).await;
        assert_eq!(servers.len(), 1);
        let server = servers.remove(0);
        assert_eq!(server.id, self.id);
        server
    }

    async fn address_wanted(&self, h: &TestHarness) -> bool {
        let server = h.db.fetch_tv_server(&self.id).await.unwrap();
        let owner = standing(&h.db, &server.owner_id).await.unwrap();
        address_wanted(&config().await.features.tv, &server, owner, now_ms())
    }

    /// Everyone who is signed in can watch, at home and from outside
    async fn everyone_watches(&mut self, h: &TestHarness) {
        // A server that just opened its port says so with this check-in
        let answer = self.sync(h).await;
        assert_eq!(listed(&answer), self.both());
        assert_eq!(paused(&answer), set(&[]));
        assert_eq!(signed_out(&answer), set(&[]));
        assert_eq!((&answer.state, answer.serve), (&TvHomeState::Active, true));
        assert_eq!(answer.address.state, TvAddressState::Published);
        assert!(self.address_wanted(h).await);

        assert!(self.sim.can_watch(&self.owner_token, "films"));
        assert!(self.sim.can_watch(&self.owner_token, "series"));
        for token in std::iter::once(&self.friend_token).chain(&self.app_token) {
            assert!(self.sim.can_watch(token, "films"));
            assert!(!self.sim.can_watch(token, "series"), "not shared");
        }

        for tv in [&self.owner_tv, &self.friend_tv] {
            let server = self.on_tv(h, tv).await;
            assert_eq!(server.state, TvServerViewState::Active);
            assert!(server.host.is_some() && server.url.is_some());
        }
    }

    /// The home server is told nothing new, and nobody notices anything
    async fn nothing_changed(&mut self, h: &TestHarness, power: Power) {
        let version = self.sim.applied_version();
        let answer = self.comes_back(h, power).await;
        assert_eq!(answer.version, version);
        self.everyone_watches(h).await;
        assert_eq!(self.sim.applied_version(), version);
    }

    /// The friend is no viewer any more, on every one of their devices, and
    /// the owner notices nothing. The removal is kept until the server has
    /// confirmed it.
    async fn friend_is_out(&mut self, h: &TestHarness, power: Power) {
        assert_eq!(self.removals_waiting(h).await, 1);
        let answer = self.comes_back(h, power).await;
        assert_eq!(listed(&answer), set(&[self.owner.id()]));
        assert_eq!(paused(&answer), set(&[]));
        assert_eq!(
            signed_out(&answer),
            set(&[&self.friend_tv.device, &self.friend_app])
        );
        assert!(!self.sim.holds_token(&self.friend_token));
        let app_token = self.app_token.take().expect("the app was signed in");
        assert!(!self.sim.holds_token(&app_token));
        assert!(self.sim.can_watch(&self.owner_token, "series"));
        assert_eq!(self.removals_waiting(h).await, 1, "not confirmed yet");

        let answer = self.sync(h).await;
        assert_eq!(signed_out(&answer), set(&[]));
        assert_eq!(self.removals_waiting(h).await, 0);
        let share = h.db.fetch_tv_share(&self.id, self.friend.id()).await;
        assert!(share.unwrap().is_none());

        let server = self.on_tv(h, &self.owner_tv).await;
        assert_eq!(server.state, TvServerViewState::Active);
        assert!(server.url.is_some());
    }

    /// Every device of one of the two is signed out. They stay a viewer, and
    /// the other one notices nothing.
    async fn is_signed_out(&mut self, h: &TestHarness, is_owner: bool, power: Power) {
        let answer = self.comes_back(h, power).await;
        assert_eq!(listed(&answer), self.both());
        assert_eq!(paused(&answer), set(&[]));
        assert_eq!((&answer.state, answer.serve), (&TvHomeState::Active, true));

        let (gone, stays) = if is_owner {
            (&self.owner_tv, &self.friend_tv)
        } else {
            (&self.friend_tv, &self.owner_tv)
        };
        let mut devices = set(&[&gone.device]);
        if !is_owner {
            devices.insert(self.friend_app.clone());
        }
        assert_eq!(signed_out(&answer), devices);

        let app_token = self.app_token.as_ref().expect("the app was signed in");
        for (token, keeps) in [
            (&self.owner_token, !is_owner),
            (&self.friend_token, is_owner),
            (app_token, is_owner),
        ] {
            assert_eq!(self.sim.holds_token(token), keeps);
            assert_eq!(self.sim.can_watch(token, "films"), keeps);
        }

        refused_for_good(h, gone).await;
        let server = self.on_tv(h, stays).await;
        assert_eq!(server.state, TvServerViewState::Active);
        let notices = if is_owner {
            set(&["signed_out_everywhere"])
        } else {
            set(&[])
        };
        assert_eq!(self.notices(h).await, notices);
    }

    /// The friend's account is not in use for now: the TV stays signed in and
    /// gets nothing. The app is gone with its session.
    async fn friend_is_paused(&mut self, h: &TestHarness, power: Power) {
        let answer = self.comes_back(h, power).await;
        assert_eq!(listed(&answer), self.both());
        assert_eq!(paused(&answer), set(&[self.friend.id()]));
        assert_eq!(signed_out(&answer), set(&[&self.friend_app]));
        assert_eq!((&answer.state, answer.serve), (&TvHomeState::Active, true));

        let app_token = self.app_token.take().expect("the app was signed in");
        assert!(!self.sim.holds_token(&app_token));
        assert!(self.sim.holds_token(&self.friend_token));
        assert!(!self.sim.can_watch(&self.friend_token, "films"));
        assert!(self.sim.can_watch(&self.owner_token, "films"));

        refused_for_now(h, &self.friend_tv).await;
        let server = self.on_tv(h, &self.owner_tv).await;
        assert_eq!(server.state, TvServerViewState::Active);
    }

    /// The server serves nobody and is to lose its address, but everyone stays
    /// signed in on it
    async fn everyone_is_paused(&mut self, h: &TestHarness, power: Power) {
        let answer = self.comes_back(h, power).await;
        assert_eq!(listed(&answer), self.both());
        assert_eq!(paused(&answer), self.both());
        assert_eq!(signed_out(&answer), set(&[]));
        assert_eq!((&answer.state, answer.serve), (&TvHomeState::Paused, false));
        assert_eq!(answer.address.state, TvAddressState::None);
        assert!(!self.address_wanted(h).await);

        assert!(!self.sim.port_open());
        let app_token = self.app_token.as_ref().expect("the app was signed in");
        for token in [&self.owner_token, &self.friend_token, app_token] {
            assert!(self.sim.holds_token(token));
            assert!(!self.sim.can_watch(token, "films"));
        }
        assert!(!self.sim.can_watch_at_home(&self.friend_token, "films"));
    }

    /// A TV shows the server, switched off and without an address
    async fn is_shown_off(&self, h: &TestHarness, tv: &Tv, state: TvServerViewState) {
        let server = self.on_tv(h, tv).await;
        assert_eq!(server.state, state);
        assert_eq!((server.host, server.url), (None, None));
    }

    /// The server is not linked any more. It ends every access, says so, and
    /// is forgotten once its address is withdrawn too.
    async fn is_unlinked(&mut self, h: &TestHarness, power: Power) {
        assert!(!self.address_wanted(h).await);
        let answer = self.comes_back(h, power).await;
        let state = (&answer.state, answer.serve);
        assert_eq!(state, (&TvHomeState::Deleting, false));
        assert_eq!(listed(&answer), set(&[]));
        assert_eq!(
            signed_out(&answer),
            set(&[
                &self.owner_tv.device,
                &self.friend_tv.device,
                &self.friend_app
            ])
        );
        assert_eq!(answer.address.state, TvAddressState::None);
        self.has_nobody();

        // It has confirmed, and its address is still published
        assert_eq!(self.sync(h).await.state, TvHomeState::Deleting);
        assert!(h.db.fetch_tv_server(&self.id).await.is_ok());
        set_address(&h.db, &self.id, None).await;
        assert_eq!(self.sync(h).await.state, TvHomeState::Deleting);
        assert!(h.db.fetch_tv_server(&self.id).await.is_err());

        check_in(h, &self.sim, &self.ip).await.unauthorized();
        self.sim.unauthorized();
        self.has_nobody();
    }

    fn has_nobody(&self) {
        assert!(self.sim.viewers().is_empty());
        assert!(self.sim.devices().is_empty());
        assert!(!self.sim.holds_token(&self.owner_token));
        assert!(!self.sim.holds_token(&self.friend_token));
        assert!(!self.sim.port_open());
    }

    /// The server as its owner sees it, in a new sign-in of theirs
    async fn owner_view(&self, h: &TestHarness) -> v0::TvServerView {
        let session = self.owner.signs_in(h, "Another app").await;
        let path = format!("/tv/servers/{}", self.id);
        let answer = call(h, &session, Method::Get, &path, None).await;
        serde_json::from_value(answer.ok()).expect("`TvServerView`")
    }

    async fn removals_waiting(&self, h: &TestHarness) -> i64 {
        let view = self.owner_view(h).await;
        view.removals_waiting.expect("the owner's to see")
    }

    async fn notices(&self, h: &TestHarness) -> BTreeSet<String> {
        let view = self.owner_view(h).await;
        view.notices
            .expect("the owner's to see")
            .iter()
            .map(|notice| {
                let kind = serde_json::to_value(&notice.kind).expect("json");
                kind.as_str().expect("a name").to_string()
            })
            .collect()
    }

    /// The owner puts another computer in the place of the one their server
    /// has. Nobody is signed in on it, and it has not checked in yet. Returns
    /// the one before.
    async fn is_taken_over(
        &mut self,
        h: &TestHarness,
        mut sim: SimHome,
        ip: String,
    ) -> ComputerBefore {
        let owner = &self.owner.session;
        let id = link_computer(h, &mut sim, owner, "Attic", Some(&self.id)).await;
        assert_eq!(id, self.id);
        assert!(!sim.port_open(), "closed until it knows who may watch");

        ComputerBefore {
            sim: std::mem::replace(&mut self.sim, sim),
            ip: std::mem::replace(&mut self.ip, ip),
            owner_token: self.owner_token.clone(),
            friend_tokens: std::iter::once(&self.friend_token)
                .chain(&self.app_token)
                .cloned()
                .collect(),
        }
    }

    /// The computer the server has now checks in, its address is published and
    /// everyone signs in on it, with nothing but what they had already
    async fn settles_in(&mut self, h: &TestHarness) {
        let answer = self.sync(h).await;
        assert_eq!(listed(&answer), self.both());
        // This one reports its open port
        self.sync(h).await;
        set_address(&h.db, &self.id, Some(&self.ip)).await;

        let tvs = [&self.owner_tv, &self.friend_tv];
        let [owner_token, friend_token, app_token] =
            everyone_signs_in(h, &mut self.sim, &self.ip, tvs, &self.friend).await;
        self.owner_token = owner_token;
        self.friend_token = friend_token;
        self.app_token = Some(app_token);
        self.everyone_watches(h).await;
    }

    /// Both of the above, for a new computer in another house
    async fn moves(&mut self, h: &TestHarness) -> ComputerBefore {
        let before = self.is_taken_over(h, SimHome::new(), new_ip()).await;
        self.settles_in(h).await;
        before
    }

    /// The owner ends the friend's share
    async fn ends_the_share(&self, h: &TestHarness) {
        let path = format!("/tv/servers/{}/shares/{}", self.id, self.friend.id());
        call(h, &self.owner.session, Method::Delete, &path, None)
            .await
            .done();
    }
}

/// The computer a server had before another one took it over, with everyone who
/// was signed in on it
struct ComputerBefore {
    sim: SimHome,
    ip: String,
    owner_token: String,
    friend_tokens: Vec<String>,
}

impl ComputerBefore {
    fn tokens(&self) -> impl Iterator<Item = &String> {
        std::iter::once(&self.owner_token).chain(&self.friend_tokens)
    }

    /// Check in, and do what a home server does with an answer like that.
    /// Returns the status.
    async fn checks_in(&mut self, h: &TestHarness) -> u16 {
        let answer = check_in(h, &self.sim, &self.ip).await;
        let kind = answer.json()["type"].as_str().unwrap_or("").to_string();
        match (answer.status.code, kind.as_str()) {
            (200, _) => assert!(self.sim.apply_json(&answer.text), "{}", answer.text),
            (410, "TvReplaced") => self.sim.replaced(),
            (401, _) => self.sim.unauthorized(),
            // Any other failure changes nothing at home
            _ => println!("{}: {}", answer.status, answer.text),
        }
        answer.status.code
    }

    /// It is told that another computer has the server now. Nobody gets in any
    /// more, not even the owner at home.
    async fn is_closed(&mut self, h: &TestHarness) {
        assert_eq!(self.checks_in(h).await, 410);
        assert!(self.sim.is_replaced());
        assert!(!self.sim.port_open());
        for token in self.tokens() {
            assert!(self.sim.holds_token(token), "it deletes nothing");
            assert!(!self.sim.can_watch(token, "films"));
            assert!(!self.sim.can_watch_at_home(token, "films"));
        }
    }

    /// It is told that Sloga does not know it. That leaves the owner at home.
    async fn is_unknown(&mut self, h: &TestHarness) {
        assert_eq!(self.checks_in(h).await, 401);
        assert!(!self.sim.port_open());
        assert!(self.sim.can_watch_at_home(&self.owner_token, "films"));
        for token in &self.friend_tokens {
            assert!(!self.sim.can_watch_at_home(token, "films"));
        }
    }
}

// --- What people do ---

async fn staff(h: &TestHarness) -> Person {
    let mut person = Person::new(h).await;
    let privileged = PartialUser {
        privileged: Some(true),
        ..Default::default()
    };
    person
        .user
        .update(&h.db, privileged, vec![])
        .await
        .expect("a member of staff");
    person
}

async fn signs_out_everywhere(h: &TestHarness, who: &Person, revoke_self: bool) -> Answer {
    let ticket = MFATicket::new(who.account.id.to_string(), true);
    ticket.save(&h.db).await.unwrap();
    let request = h
        .client
        .delete(format!("/auth/session/all?revoke_self={revoke_self}"))
        .header(Header::new("X-Session-Token", who.session.token.clone()))
        .header(Header::new("X-MFA-Ticket", ticket.token));
    send(request, &new_ip()).await
}

async fn resets_password(h: &TestHarness, who: &Person, remove_sessions: bool) {
    let token = TestHarness::rand_string();
    let mut account = h.db.fetch_account(who.id()).await.unwrap();
    account.password_reset = Some(PasswordReset {
        token: token.clone(),
        expiry: Timestamp::now_utc() + Duration::seconds(100),
    });
    account.save(&h.db).await.unwrap();

    let body = json!({
        "token": token,
        "password": "valid-password",
        "remove_sessions": remove_sessions
    });
    let request = h
        .client
        .patch("/auth/account/reset_password")
        .header(ContentType::JSON)
        .body(body.to_string());
    send(request, &new_ip()).await.done();
}

async fn changes_password(h: &TestHarness, who: &Person) {
    let body = json!({
        "password": "valid-password",
        "current_password": "password_insecure"
    });
    let request = h
        .client
        .patch("/auth/account/change/password")
        .header(ContentType::JSON)
        .header(Header::new("X-Session-Token", who.session.token.clone()))
        .body(body.to_string());
    send(request, &new_ip()).await.done();
}

/// Lose the passkey, and make a new one with a recovery link
async fn recovers_with_a_passkey(h: &TestHarness, who: &Person) {
    const ORIGIN: &str = "https://app.sloga.gg";
    let session = "01TESTSESSION";

    let options = start_registration(&h.db, &who.account, session)
        .await
        .expect("registration options");
    let credential = SoftPasskey::new().create(&options.options, ORIGIN);
    finish_registration(
        &h.db,
        &who.account,
        session,
        &options.challenge_id,
        credential,
        Some("Phone".to_string()),
    )
    .await
    .expect("the first passkey");

    let token = issue_recover_token(&who.account.id)
        .await
        .expect("redis")
        .expect("the first link of an account");
    let body = json!({ "token": token });
    let started: Value = post(&h.client, "/auth/passkey/recover/start", &body, &new_ip())
        .await
        .ok();
    let credential = SoftPasskey::new().create(&started["options"], ORIGIN);
    let body = json!({
        "token": token,
        "challenge_id": started["challenge_id"],
        "credential": credential
    });
    post(&h.client, "/auth/passkey/recover/finish", &body, &new_ip())
        .await
        .ok::<Value>();
    crate::routes::passkey::notices_settled().await;
}

/// Ask for the account to be deleted, which mails a link with this token
async fn asks_for_deletion(h: &TestHarness, who: &Person) -> String {
    let token = TestHarness::rand_string();
    let waiting = DeletionInfo::WaitingForVerification {
        token: token.clone(),
        expiry: Timestamp::now_utc() + Duration::seconds(100),
    };
    h.db.request_account_deletion(who.id(), waiting)
        .await
        .unwrap();
    token
}

async fn confirms_deletion(h: &TestHarness, token: &str) {
    let request = h
        .client
        .put("/auth/account/delete")
        .header(ContentType::JSON)
        .body(json!({ "token": token, "confirm": true }).to_string());
    send(request, &new_ip()).await.done();
}

/// The steps an account is deleted with, in their order
async fn is_deleted(h: &TestHarness, who: &Person) {
    let mut account = h.db.fetch_account(who.id()).await.unwrap();
    account.delete_all_sessions(&h.db, None).await.unwrap();
    let mut user = h.db.fetch_user(who.id()).await.unwrap();
    user.delete(&h.db).await.unwrap();
    account.mark_deleted(&h.db).await.unwrap();
}

async fn set_block(h: &TestHarness, who: &Person, other: &Person, blocked: bool) {
    let method = if blocked { Method::Put } else { Method::Delete };
    let path = format!("/users/{}/block", other.id());
    call(h, &who.session, method, &path, None).await.ok();
}

async fn set_suspended(h: &TestHarness, staff: &Person, who: &Person, suspended: bool) {
    let path = format!("/safety/users/{}/suspend", who.id());
    let answer = if suspended {
        call(h, &staff.session, Method::Post, &path, Some(json!({}))).await
    } else {
        call(h, &staff.session, Method::Delete, &path, None).await
    };
    answer.done();
}

// --- What becomes of the access ---

/// Fails if: someone whose share the owner ended, or who left, stays on the
/// list, keeps a sign-in, or still sees the server; or the removal is
/// forgotten before the server has confirmed it.
#[test]
fn a_removed_friend_loses_access() {
    run(async {
        let h = harness().await;
        for power in POWERS {
            for by_owner in [true, false] {
                let mut w = World::new(&h).await;
                w.power(power);
                let path = format!("/tv/servers/{}/shares/{}", w.id, w.friend.id());
                let by = &w.person(by_owner).session;
                call(&h, by, Method::Delete, &path, None).await.done();
                assert!(servers_on(&h, &w.friend_tv).await.is_empty());
                w.friend_is_out(&h, power).await;
                assert!(servers_on(&h, &w.friend_tv).await.is_empty());
            }
        }
    })
}

/// Fails if: ending a friendship ends a share.
#[test]
fn an_unfriended_viewer_keeps_the_share() {
    run(async {
        let h = harness().await;
        for power in POWERS {
            let mut w = World::new(&h).await;
            w.power(power);
            let path = format!("/users/{}/friend", w.friend.id());
            call(&h, &w.owner.session, Method::Delete, &path, None)
                .await
                .ok();
            w.nothing_changed(&h, power).await;
        }
    })
}

/// Fails if: a block, whoever of the two it comes from, leaves the share or a
/// sign-in; or lifting it brings the share back, also when the home server
/// was off all the while.
#[test]
fn a_block_ends_the_share_for_good() {
    run(async {
        let h = harness().await;
        for power in POWERS {
            for by_owner in [true, false] {
                let mut w = World::new(&h).await;
                w.power(power);
                let (by, other) = (w.person(by_owner), w.person(!by_owner));
                set_block(&h, by, other, true).await;
                assert!(servers_on(&h, &w.friend_tv).await.is_empty());
                if power == Power::Off {
                    set_block(&h, by, other, false).await;
                }
                w.friend_is_out(&h, power).await;
                if power == Power::On {
                    let (by, other) = (w.person(by_owner), w.person(!by_owner));
                    set_block(&h, by, other, false).await;
                }
                assert_eq!(listed(&w.sync(&h).await), set(&[w.owner.id()]));
                assert!(servers_on(&h, &w.friend_tv).await.is_empty());
            }
        }
    })
}

/// Fails if: a TV that was removed in the app, or that signed itself out,
/// keeps its credential or its sign-in, or takes another device with it; or
/// somebody else can remove it.
#[test]
fn one_tv_is_signed_out_and_nothing_else() {
    run(async {
        let h = harness().await;
        for power in POWERS {
            for in_the_app in [true, false] {
                let mut w = World::new(&h).await;
                w.power(power);
                let path = format!("/tv/devices/{}", w.friend_tv.device);
                call(&h, &w.owner.session, Method::Delete, &path, None)
                    .await
                    .not_found();
                if in_the_app {
                    call(&h, &w.friend.session, Method::Delete, &path, None)
                        .await
                        .done();
                } else {
                    ask_as_tv(&h, &w.friend_tv, Method::Delete, "/tv/device")
                        .await
                        .done();
                }
                refused_for_good(&h, &w.friend_tv).await;

                let answer = w.comes_back(&h, power).await;
                assert_eq!(listed(&answer), w.both());
                assert_eq!(paused(&answer), set(&[]));
                assert_eq!(signed_out(&answer), set(&[&w.friend_tv.device]));
                assert!(!w.sim.holds_token(&w.friend_token));
                assert!(w.sim.can_watch(w.app_token.as_ref().unwrap(), "films"));
                assert!(w.sim.can_watch(&w.owner_token, "films"));
                assert_eq!(signed_out(&w.sync(&h).await), set(&[]));
                w.on_tv(&h, &w.owner_tv).await;
            }
        }
    })
}

/// Fails if: signing out everywhere leaves a TV or an app signed in, unlinks
/// the home server, ends a share, signs somebody else out, or leaves the owner
/// of a server without a notice.
#[test]
fn signing_out_everywhere_signs_out_every_device() {
    run(async {
        let h = harness().await;
        for power in POWERS {
            for is_owner in [true, false] {
                let mut w = World::new(&h).await;
                w.power(power);
                // The app that asks may stay signed in to Sloga. It is signed
                // out of the home server either way.
                let revoke_self = power == Power::Off;
                signs_out_everywhere(&h, w.person(is_owner), revoke_self)
                    .await
                    .done();
                w.is_signed_out(&h, is_owner, power).await;
            }
        }
    })
}

/// Fails if: a password reset that signs out everywhere does not do so for TVs
/// and home servers.
#[test]
fn a_reset_with_sign_out_signs_out_every_device() {
    run(async {
        let h = harness().await;
        for power in POWERS {
            for is_owner in [true, false] {
                let mut w = World::new(&h).await;
                w.power(power);
                resets_password(&h, w.person(is_owner), true).await;
                w.is_signed_out(&h, is_owner, power).await;
            }
        }
    })
}

/// Fails if: a password reset without the sign-out, or a password change,
/// signs anything out, or leaves the owner of a server without a notice.
#[test]
fn a_new_password_keeps_every_device() {
    run(async {
        let h = harness().await;
        for power in POWERS {
            for is_owner in [true, false] {
                for is_reset in [true, false] {
                    let mut w = World::new(&h).await;
                    w.power(power);
                    if is_reset {
                        resets_password(&h, w.person(is_owner), false).await;
                    } else {
                        changes_password(&h, w.person(is_owner)).await;
                    }
                    w.nothing_changed(&h, power).await;
                    let notices = if is_owner {
                        set(&["password_changed"])
                    } else {
                        set(&[])
                    };
                    assert_eq!(w.notices(&h).await, notices);
                }
            }
        }
    })
}

/// Fails if: recovering an account with a new passkey, which ends every
/// session, leaves a TV or an app signed in on a home server.
#[test]
fn a_passkey_recovery_signs_out_every_device() {
    run(async {
        overwrite_config(|settings| {
            settings.features.passkeys.available = true;
            settings.features.passkeys.signup = true;
            switch_on(&mut settings.features.tv);
        })
        .await;
        let h = TestHarness::new().await;
        for power in POWERS {
            for is_owner in [true, false] {
                let mut w = World::new(&h).await;
                w.power(power);
                recovers_with_a_passkey(&h, w.person(is_owner)).await;
                w.is_signed_out(&h, is_owner, power).await;
            }
        }
    })
}

/// Fails if: a suspended friend can watch, is removed or signed out on the
/// home server, or has to sign in again once the suspension is lifted; or
/// anyone else notices.
#[test]
fn a_suspended_friend_is_paused_until_it_is_lifted() {
    run(async {
        let h = harness().await;
        let staff = staff(&h).await;
        for power in POWERS {
            let mut w = World::new(&h).await;
            w.power(power);
            set_suspended(&h, &staff, &w.friend, true).await;
            w.friend_is_paused(&h, power).await;

            w.power(power);
            set_suspended(&h, &staff, &w.friend, false).await;
            w.comes_back(&h, power).await;
            w.everyone_watches(&h).await;
        }
    })
}

/// Fails if: the server of a suspended owner still serves anyone or is to keep
/// its address, anyone is signed out of it, or something is missing once the
/// suspension is lifted.
#[test]
fn a_suspended_owner_pauses_the_server_until_it_is_lifted() {
    run(async {
        let h = harness().await;
        let staff = staff(&h).await;
        for power in POWERS {
            let mut w = World::new(&h).await;
            w.power(power);
            set_suspended(&h, &staff, &w.owner, true).await;
            w.everyone_is_paused(&h, power).await;
            refused_for_now(&h, &w.owner_tv).await;
            w.is_shown_off(&h, &w.friend_tv, TvServerViewState::Paused)
                .await;

            w.power(power);
            set_suspended(&h, &staff, &w.owner, false).await;
            w.comes_back(&h, power).await;
            w.everyone_watches(&h).await;
        }
    })
}

/// Fails if: an account that is about to be deleted can still watch or serve;
/// or asking for the deletion has any effect before it is confirmed.
#[test]
fn a_confirmed_deletion_request_pauses_the_access() {
    run(async {
        let h = harness().await;
        for power in POWERS {
            for is_owner in [true, false] {
                let mut w = World::new(&h).await;
                let token = asks_for_deletion(&h, w.person(is_owner)).await;
                w.nothing_changed(&h, Power::On).await;

                w.power(power);
                confirms_deletion(&h, &token).await;
                if is_owner {
                    w.everyone_is_paused(&h, power).await;
                    refused_for_now(&h, &w.owner_tv).await;
                    w.is_shown_off(&h, &w.friend_tv, TvServerViewState::Paused)
                        .await;
                } else {
                    w.friend_is_paused(&h, power).await;
                }
            }
        }
    })
}

/// Fails if: the access of a deleted friend stays, their TV keeps its
/// credential, or the removal is forgotten before the server has confirmed it.
#[test]
fn a_deleted_friend_loses_access() {
    run(async {
        let h = harness().await;
        for power in POWERS {
            let mut w = World::new(&h).await;
            w.power(power);
            is_deleted(&h, &w.friend).await;
            refused_for_good(&h, &w.friend_tv).await;
            w.friend_is_out(&h, power).await;
        }
    })
}

/// Fails if: the server of a deleted owner lets anyone in, or its row goes
/// before it has signed everyone out and its address is withdrawn.
#[test]
fn a_deleted_owners_server_is_unlinked() {
    run(async {
        let h = harness().await;
        for power in POWERS {
            let mut w = World::new(&h).await;
            w.power(power);
            is_deleted(&h, &w.owner).await;
            assert!(servers_on(&h, &w.friend_tv).await.is_empty());
            refused_for_good(&h, &w.owner_tv).await;
            w.is_unlinked(&h, power).await;
        }
    })
}

/// Fails if: an unlinked server lets anyone in; or, linked again by somebody
/// else, it still has an old viewer or sign-in, opens before its first answer,
/// or shows up for the people it was shared with before.
#[test]
fn a_server_linked_again_starts_empty() {
    run(async {
        let h = harness().await;
        for power in POWERS {
            let mut w = World::new(&h).await;
            w.power(power);
            let path = format!("/tv/servers/{}", w.id);
            call(&h, &w.owner.session, Method::Delete, &path, None)
                .await
                .done();
            for tv in [&w.owner_tv, &w.friend_tv] {
                assert!(servers_on(&h, tv).await.is_empty());
            }
            w.is_unlinked(&h, power).await;

            let next = Person::new(&h).await;
            let id = link_home(&h, &mut w.sim, &next.session, "Den").await;
            assert_ne!(id, w.id);
            w.has_nobody();
            let answer = w.sync(&h).await;
            assert_eq!(listed(&answer), set(&[next.id()]));
            assert!(w.sim.port_open());
            assert_eq!(w.sim.viewers().len(), 1);
            for token in [&w.owner_token, &w.friend_token] {
                assert!(!w.sim.holds_token(token));
            }

            for tv in [&w.owner_tv, &w.friend_tv] {
                assert!(servers_on(&h, tv).await.is_empty());
            }
            let servers = servers_on(&h, &pair_tv(&h, &next.session).await).await;
            assert_eq!(servers.len(), 1);
            assert_eq!(servers[0].id, id);
        }
    })
}

/// Fails if: a server that staff switched off serves anyone or is to keep its
/// address, anyone but staff can switch it, anyone is signed out of it, or
/// something is missing once it is switched on again.
#[test]
fn a_server_switched_off_by_staff_is_paused_until_it_is_on() {
    run(async {
        let h = harness().await;
        let staff = staff(&h).await;
        for power in POWERS {
            let mut w = World::new(&h).await;
            let path = format!("/tv/servers/{}/suspended", w.id);
            let set_to = |suspended: bool| Some(json!({ "suspended": suspended }));

            w.power(power);
            call(&h, &staff.session, Method::Put, &path, set_to(true))
                .await
                .done();
            w.everyone_is_paused(&h, power).await;
            for tv in [&w.owner_tv, &w.friend_tv] {
                w.is_shown_off(&h, tv, TvServerViewState::Suspended).await;
            }
            call(&h, &w.owner.session, Method::Put, &path, set_to(false))
                .await
                .refused(Status::Forbidden, "NotPrivileged");

            w.power(power);
            call(&h, &staff.session, Method::Put, &path, set_to(false))
                .await
                .done();
            w.comes_back(&h, power).await;
            w.everyone_watches(&h).await;
        }
    })
}

async fn is_on() -> bool {
    config().await.features.tv.active()
}

/// Have Sloga TV on from the start, for a test that switches it off. Call it
/// before anything reads the settings.
///
/// `overwrite_config` works once, and such a test needs it for the off part. So
/// the settings for the on part come from the environment.
fn on_from_the_environment() {
    let key = codes::secret_hash(&codes::new_secret(""));
    for (name, value) in [
        ("ENABLED", "true"),
        ("ALLOWED_USERS", "*"),
        ("CODE_KEY", key.as_str()),
        ("DNS_API_TOKEN", "test"),
        ("DNS_ZONE_ID", "test"),
    ] {
        std::env::set_var(format!("REVOLT__FEATURES__TV__{name}"), value);
    }
}

/// Run `part` while Sloga TV is switched off, then switch it on again. It has
/// to be short: `config()` keeps what it read for 30 seconds. Works once.
async fn while_it_is_off(part: impl Future<Output = ()>) {
    // The settings of the on part, to put them back afterwards
    config_prime_cache().await;
    let mut on = CONFIG.lock().await.clone();
    on.set_refresh(true);
    overwrite_config(|settings| settings.features.tv.enabled = false).await;
    config_prime_cache().await;
    assert!(!is_on().await, "the control: it is off");

    part.await;

    *CONFIG.lock().await = on;
    assert!(
        is_on().await,
        "the off part took longer than the settings are kept"
    );
}

/// Fails if: switching Sloga TV off leaves a server serving, signs anyone out,
/// or stops a removal from arriving; or something is missing once it is on
/// again.
#[test]
fn switching_the_feature_off_pauses_everything_until_it_is_on() {
    on_from_the_environment();
    run(async {
        let h = TestHarness::new().await;
        assert!(is_on().await, "the control: it is on");
        let mut online = World::new(&h).await;
        let mut offline = World::new(&h).await;
        let mut blocked = World::new(&h).await;
        offline.power(Power::Off);
        blocked.power(Power::Off);

        while_it_is_off(Box::pin(async {
            for (w, power) in [(&mut online, Power::On), (&mut offline, Power::Off)] {
                w.everyone_is_paused(&h, power).await;
                for tv in [&w.owner_tv, &w.friend_tv] {
                    refused_for_now(&h, tv).await;
                }
                call(&h, &w.owner.session, Method::Get, "/tv", None)
                    .await
                    .refused(Status::BadRequest, "FeatureDisabled");
            }

            // A removal arrives all the same
            set_block(&h, &blocked.friend, &blocked.owner, true).await;
            let answer = blocked.comes_back(&h, Power::Off).await;
            assert_eq!(listed(&answer), set(&[blocked.owner.id()]));
            assert_eq!(answer.state, TvHomeState::Paused);
            assert!(!blocked.sim.holds_token(&blocked.friend_token));
            assert!(blocked.sim.holds_token(&blocked.owner_token));

            offline.power(Power::Off);
        }))
        .await;

        for (w, power) in [(&mut online, Power::On), (&mut offline, Power::Off)] {
            w.comes_back(&h, power).await;
            w.everyone_watches(&h).await;
        }
        let answer = blocked.sync(&h).await;
        assert_eq!(listed(&answer), set(&[blocked.owner.id()]));
        assert!(blocked.sim.can_watch(&blocked.owner_token, "films"));
    })
}

// --- Another computer ---

/// Fails if: a server that moves to another computer gets another id, name or
/// host name, or its people get other grants; the friend needs a new invite or
/// cannot watch there; a TV is sent to an address nobody has checked for the
/// new computer; or the one before lets anyone in once it has checked in, at
/// home or outside.
#[test]
fn a_server_moves_to_another_computer() {
    run(async {
        let h = harness().await;
        let mut w = World::new(&h).await;
        let told_before = w.sync(&h).await;
        let mut before = w.is_taken_over(&h, SimHome::new(), new_ip()).await;
        for token in before.tokens() {
            assert!(before.sim.can_watch(token, "films"), "not told yet");
        }
        before.is_closed(&h).await;

        let told = w.sync(&h).await;
        assert_eq!(told.viewers, told_before.viewers);
        assert_eq!(told.server_id, told_before.server_id);
        assert_eq!(told.name, told_before.name);
        assert_eq!(told.address.host, told_before.address.host);

        // It has reported its open port now, and the address in DNS is still
        // the one of the house it has left
        w.sync(&h).await;
        let server = h.db.fetch_tv_server(&w.id).await.unwrap();
        assert_eq!(server.applied_ip.as_ref(), Some(&before.ip));
        assert!(server.port.is_some(), "the control");
        for tv in [&w.owner_tv, &w.friend_tv] {
            let server = w.on_tv(&h, tv).await;
            assert_eq!(server.state, TvServerViewState::Active);
            assert_eq!(server.url, None);
        }

        let overview = call(&h, &w.friend.session, Method::Get, "/tv", None).await;
        let overview = overview.ok();
        assert_eq!(ids(&overview["shared"]), set(&[&w.id]));
        assert_eq!(ids(&overview["invites"]), set(&[]));
        w.settles_in(&h).await;
        for token in before.tokens() {
            assert!(!w.sim.holds_token(token), "a sign-in is for one computer");
        }

        before.is_closed(&h).await;
        w.everyone_watches(&h).await;
    })
}

/// Fails if: someone who was removed while the computer was off comes back with
/// the move; the removal is forgotten before the new computer has confirmed it;
/// or the one before lets anyone in when it is on again and has checked in.
#[test]
fn a_friend_removed_during_a_move_stays_out() {
    run(async {
        let h = harness().await;
        for removed_first in [true, false] {
            println!("removed before the takeover: {}", removed_first);
            let mut w = World::new(&h).await;
            w.power(Power::Off);
            if removed_first {
                w.ends_the_share(&h).await;
            }
            let mut before = w.is_taken_over(&h, SimHome::new(), new_ip()).await;
            if !removed_first {
                w.ends_the_share(&h).await;
            }

            before.sim.switch_on();
            assert!(!before.sim.port_open());
            before.is_closed(&h).await;
            assert_eq!(w.removals_waiting(&h).await, 1);

            let answer = w.sync(&h).await;
            assert_eq!(listed(&answer), set(&[w.owner.id()]));
            before.is_closed(&h).await;
            assert_eq!(w.removals_waiting(&h).await, 1, "not confirmed yet");

            let answer = w.sync(&h).await;
            assert_eq!(listed(&answer), set(&[w.owner.id()]));
            assert_eq!(w.removals_waiting(&h).await, 0);
            let share = h.db.fetch_tv_share(&w.id, w.friend.id()).await;
            assert!(share.unwrap().is_none());

            assert!(servers_on(&h, &w.friend_tv).await.is_empty());
            w.on_tv(&h, &w.owner_tv).await;
        }
    })
}

/// Fails if: a computer that was replaced cannot take its server back with a
/// new link, stays closed after that, or the friend cannot watch there again;
/// or the other computer lets anyone in then.
#[test]
fn the_computer_before_takes_its_server_back() {
    run(async {
        let h = harness().await;
        let mut w = World::new(&h).await;
        let mut first = w.moves(&h).await;
        first.is_closed(&h).await;

        let mut second = w.is_taken_over(&h, first.sim, first.ip).await;
        second.is_closed(&h).await;
        w.settles_in(&h).await;
        assert!(!w.sim.is_replaced());

        second.is_closed(&h).await;
        w.everyone_watches(&h).await;
    })
}

/// Fails if: a computer cannot be linked anew to the server it has; the end of
/// its earlier link costs the server or its invites; or it is not open again,
/// for the friend too, without a new invite.
#[test]
fn a_computer_is_linked_anew_to_its_own_server() {
    run(async {
        let h = harness().await;
        let mut w = World::new(&h).await;
        let told_before = w.sync(&h).await;
        let earlier = w.sim.credential().expect("a linked server").to_string();

        let owner = &w.owner.session;
        let id = link_computer(&h, &mut w.sim, owner, "Den", Some(&w.id)).await;
        assert_eq!(id, w.id);
        // It gives up the link it had until now
        let request = h
            .client
            .delete("/tv/home")
            .header(Header::new(HOME_HEADER, earlier));
        send(request, &new_ip())
            .await
            .refused(Status::Gone, "TvReplaced");

        assert_eq!(w.sync(&h).await.viewers, told_before.viewers);
        w.settles_in(&h).await;
    })
}

/// What can happen to the people of a server, or to the server
#[derive(Debug, Clone, Copy, PartialEq)]
enum Event {
    FriendBlocks,
    ShareEnds,
    FriendSignsOutEverywhere,
    OwnerResetsPassword,
    ServerSuspended,
    OwnerSuspended,
    OwnerDeleted,
}

/// For each of these, a server moves and then it happens. The computer the
/// server has now does what the only computer of a server would do. The one
/// before stays closed, until the server is unlinked: then nobody serves there
/// any more, and Sloga does not know it.
async fn after_a_move(events: &[Event]) {
    let h = harness().await;
    let staff = staff(&h).await;
    for event in events {
        println!("{:?}", event);
        let mut w = World::new(&h).await;
        let mut before = w.moves(&h).await;
        before.is_closed(&h).await;
        // The one about the move, to see what comes after it
        let path = format!("/tv/servers/{}/notices", w.id);
        call(&h, &w.owner.session, Method::Delete, &path, None)
            .await
            .done();

        match event {
            Event::FriendBlocks => set_block(&h, &w.friend, &w.owner, true).await,
            Event::ShareEnds => w.ends_the_share(&h).await,
            Event::FriendSignsOutEverywhere => {
                let answer = signs_out_everywhere(&h, &w.friend, false).await;
                answer.done()
            }
            Event::OwnerResetsPassword => resets_password(&h, &w.owner, true).await,
            Event::ServerSuspended => {
                let path = format!("/tv/servers/{}/suspended", w.id);
                let body = Some(json!({ "suspended": true }));
                let answer = call(&h, &staff.session, Method::Put, &path, body).await;
                answer.done()
            }
            Event::OwnerSuspended => set_suspended(&h, &staff, &w.owner, true).await,
            Event::OwnerDeleted => is_deleted(&h, &w.owner).await,
        }

        // It asks before the other computer has heard of it, and after
        for heard in [false, true] {
            if heard {
                let on = Power::On;
                match event {
                    Event::FriendBlocks | Event::ShareEnds => w.friend_is_out(&h, on).await,
                    Event::FriendSignsOutEverywhere => w.is_signed_out(&h, false, on).await,
                    Event::OwnerResetsPassword => w.is_signed_out(&h, true, on).await,
                    Event::ServerSuspended | Event::OwnerSuspended => {
                        w.everyone_is_paused(&h, on).await
                    }
                    Event::OwnerDeleted => w.is_unlinked(&h, on).await,
                }
            }
            if *event == Event::OwnerDeleted {
                before.is_unknown(&h).await;
            } else {
                before.is_closed(&h).await;
            }
        }
    }
}

/// Fails if: the end of a share or of a sign-in does not reach the computer the
/// server has now, or opens the one before.
#[test]
fn what_ends_an_access_reaches_the_new_computer() {
    run(after_a_move(&[
        Event::FriendBlocks,
        Event::ShareEnds,
        Event::FriendSignsOutEverywhere,
        Event::OwnerResetsPassword,
    ]))
}

/// Fails if: a suspension or the end of the owner's account does not reach the
/// computer the server has now; a suspension opens the one before; or that one
/// is still told of a replacement when the server is being unlinked.
#[test]
fn what_stops_a_server_reaches_the_new_computer() {
    run(after_a_move(&[
        Event::ServerSuspended,
        Event::OwnerSuspended,
        Event::OwnerDeleted,
    ]))
}

/// Fails if: the computer before stays closed for its owner while Sloga TV is
/// off, when it could not be linked again, or lets anyone else in then; or it
/// is not closed again once Sloga TV is on.
#[test]
fn a_replaced_computer_is_unknown_while_the_feature_is_off() {
    on_from_the_environment();
    run(async {
        let h = TestHarness::new().await;
        assert!(is_on().await, "the control: it is on");
        let mut w = World::new(&h).await;
        let mut before = w.moves(&h).await;
        before.is_closed(&h).await;

        while_it_is_off(Box::pin(async {
            before.is_unknown(&h).await;
            w.everyone_is_paused(&h, Power::On).await;
        }))
        .await;

        before.is_closed(&h).await;
        w.comes_back(&h, Power::On).await;
        w.everyone_watches(&h).await;
    })
}

// --- Who sees which server ---

/// The servers someone finds in all the answers they can get
#[derive(Debug, PartialEq)]
struct Sees {
    own: BTreeSet<String>,
    shared: BTreeSet<String>,
    invites: BTreeSet<String>,
    on_tv: BTreeSet<String>,
    opens: BTreeSet<String>,
}

/// The ids in a list of rows
fn ids(list: &Value) -> BTreeSet<String> {
    list.as_array()
        .expect("a list")
        .iter()
        .map(|row| row["id"].as_str().expect("an id").to_string())
        .collect()
}

/// What `who` sees of `servers`, and all of those answers as text
async fn sees(h: &TestHarness, who: &Person, tv: &Tv, servers: &[&str]) -> (Sees, String) {
    let app = who.signs_in(h, "Another app").await;
    let overview = call(h, &app, Method::Get, "/tv", None).await.ok();
    let on_tv = ask_as_tv(h, tv, Method::Get, "/tv/device/servers").await;
    let mut text = format!("{overview}{}", on_tv.text);

    let mut opens = BTreeSet::new();
    for id in servers {
        let path = format!("/tv/servers/{id}");
        let answer = call(h, &app, Method::Get, &path, None).await;
        text.push_str(&answer.body.to_string());
        if answer.status == Status::Ok {
            opens.insert(id.to_string());
        } else {
            answer.not_found();
        }
    }

    let on_tv: Value = on_tv.ok();
    let sees = Sees {
        own: ids(&overview["servers"]),
        shared: ids(&overview["shared"]),
        invites: ids(&overview["invites"]),
        on_tv: ids(&on_tv["servers"]),
        opens,
    };
    (sees, text)
}

/// Fails if: someone finds a trace of a server that is not theirs in any
/// answer, before it is shared with them or after the share has ended; or a
/// share brings along more than its one server.
#[test]
fn people_see_their_own_servers_and_what_is_shared() {
    run(async {
        let h = harness().await;
        let anna = Person::new(&h).await;
        let ben = Person::new(&h).await;
        anna.befriends(&h, &ben).await;
        let annas_tv = pair_tv(&h, &anna.session).await;
        let bens_tv = pair_tv(&h, &ben.session).await;

        let mut servers = vec![];
        let mut traces = vec![];
        for (owner, name) in [(&anna, "Attic"), (&anna, "Barn"), (&ben, "Cellar")] {
            let mut sim = SimHome::new();
            let id = link_home(&h, &mut sim, &owner.session, name).await;
            sync(&h, &mut sim, &new_ip()).await;
            let label = h.db.fetch_tv_server(&id).await.unwrap().label;
            traces.push([id.clone(), label, name.to_string()]);
            servers.push(id);
        }
        let all: Vec<&str> = servers.iter().map(String::as_str).collect();
        let (attic, barn, cellar) = (all[0], all[1], all[2]);
        let finds = |text: &str, server: usize| {
            traces[server]
                .iter()
                .any(|trace| text.contains(trace.as_str()))
        };

        let share = format!("/tv/servers/{attic}/shares/{}", ben.id());
        for step in ["nothing", "invited", "accepted", "ended"] {
            match step {
                "invited" => {
                    let body = Some(json!({ "libraries": ["films"] }));
                    call(&h, &anna.session, Method::Put, &share, body)
                        .await
                        .done();
                }
                "accepted" => {
                    let path = format!("/tv/servers/{attic}/accept");
                    call(&h, &ben.session, Method::Post, &path, None)
                        .await
                        .done();
                }
                "ended" => {
                    call(&h, &anna.session, Method::Delete, &share, None)
                        .await
                        .done();
                }
                _ => {}
            }

            let accepted = step == "accepted";
            let invited = step == "invited";
            let his = if accepted {
                set(&[attic, cellar])
            } else {
                set(&[cellar])
            };
            let expected = Sees {
                own: set(&[cellar]),
                shared: if accepted { set(&[attic]) } else { set(&[]) },
                invites: if invited { set(&[attic]) } else { set(&[]) },
                on_tv: his.clone(),
                opens: his,
            };
            let (seen, text) = sees(&h, &ben, &bens_tv, &all).await;
            assert_eq!(seen, expected, "{step}");
            assert_eq!(finds(&text, 0), accepted || invited, "{step}");
            assert!(!finds(&text, 1), "{}: the server next to it", step);
            assert!(finds(&text, 2), "{}: the control, his own", step);
            assert_eq!(text.contains(anna.id()), accepted || invited, "{step}");

            // Sharing is one way
            let hers = set(&[attic, barn]);
            let expected = Sees {
                own: hers.clone(),
                shared: set(&[]),
                invites: set(&[]),
                on_tv: hers.clone(),
                opens: hers,
            };
            let (seen, text) = sees(&h, &anna, &annas_tv, &all).await;
            assert_eq!(seen, expected, "{step}");
            assert!(!finds(&text, 2), "{}: his server", step);
        }
    })
}

// --- What the two credentials open ---

const HOME_HEADER: &str = "x-tv-home-token";
const DEVICE_HEADER: &str = "x-tv-device-token";

/// Everything a home server's credential is for, and what each route answers
/// to one: `{}` is no check-in and no certificate request. A route that is to
/// accept it has to be added here.
const HOME_ROUTES: [(&str, &str, u16); 3] = [
    ("DELETE", "/tv/home", 204),
    ("POST", "/tv/home/certificate", 422),
    ("POST", "/tv/home/checkin", 422),
];

/// The same for a TV's credential. The stand-in id is of no server.
const DEVICE_ROUTES: [(&str, &str, u16); 4] = [
    ("DELETE", "/tv/device", 204),
    ("GET", "/tv/device/servers", 200),
    ("GET", "/tv/device/servers/<>/sign_in/<>", 404),
    ("POST", "/tv/device/servers/<>/sign_in", 422),
];

/// Takes the place of every dynamic part of a path
const STAND_IN: &str = "01TVWALKSTANDIN00000000000";

/// More than a walk that lost its way would find
const ROUTES_FLOOR: usize = 300;

/// Status and error type
type Reply = (u16, String);

/// Refused for want of a session. The routes that check for one themselves
/// tell a missing one from an unknown one, and neither lets anybody in.
fn is_no_session(reply: &Reply) -> bool {
    reply.0 == 401 && ["", "InvalidSession", "MissingHeaders"].contains(&reply.1.as_str())
}

/// `path` with every dynamic segment replaced
fn filled(path: &str, with: &str) -> String {
    path.split('/')
        .map(|segment| {
            if segment.starts_with('<') && segment.ends_with('>') {
                with
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Ask one route, with this body if the method takes one and this header if
/// there is one. Every request comes from an address of its own, so none meets
/// a rate limit.
async fn ask(
    h: &TestHarness,
    method: Method,
    path: &str,
    media: &str,
    body: &str,
    credential: Option<(&'static str, &str)>,
) -> Reply {
    let mut request = h
        .client
        .req(method, path.to_string())
        .header(Header::new("Accept", media.to_string()));
    if method.supports_payload() {
        request = request
            .header(Header::new("Content-Type", media.to_string()))
            .body(body);
    }
    if let Some((header, credential)) = credential {
        request = request.header(Header::new(header, credential.to_string()));
    }
    let answer = send(request, &new_ip()).await;
    let kind = answer.json()["type"].as_str().unwrap_or("").to_string();
    (answer.status.code, kind)
}

/// Every mounted route: its method, path and media type
fn mounted(h: &TestHarness) -> Vec<(Method, String, String)> {
    h.client
        .rocket()
        .routes()
        .map(|route| {
            let media = match &route.format {
                Some(format) => format.to_string(),
                None => "application/json".to_string(),
            };
            (route.method, route.uri.path().to_string(), media)
        })
        .collect()
}

/// Ask every mounted route with `credential`, in the header it belongs in and
/// in every other one, and compare with what it answers to nobody. Only
/// `allowed` may tell the two apart, and only in the right header.
///
/// `spare` is another credential of the same kind, for the routes that end it.
async fn walk(
    h: &TestHarness,
    own_header: &'static str,
    credential: &str,
    spare: &str,
    allowed: &[(&str, &str, u16)],
) {
    let routes = mounted(h);
    assert!(routes.len() >= ROUTES_FLOOR, "{} routes", routes.len());

    let mut opened: Vec<(String, String)> = vec![];
    let mut wrong: Vec<String> = vec![];
    let mut asked = 0;
    for (method, route, media) in &routes {
        for prefix in ["", "/0.8"] {
            let path = format!("{prefix}{}", filled(route, STAND_IN));
            let shape = format!("{prefix}{}", filled(route, "<>"));
            let expected = allowed
                .iter()
                .find(|entry| entry.0 == method.as_str() && entry.1 == shape)
                .map(|entry| entry.2);

            let nobody = ask(h, *method, &path, media, "{}", None).await;
            if nobody.0 == 429 {
                wrong.push(format!("{method} {shape}: held off"));
            }
            for header in [HOME_HEADER, DEVICE_HEADER, "X-Session-Token", "X-Bot-Token"] {
                let expected = expected.filter(|_| header == own_header);
                let sent = if expected == Some(204) {
                    spare
                } else {
                    credential
                };
                let credential = Some((header, sent));
                let reply = ask(h, *method, &path, media, "{}", credential).await;
                asked += 1;

                let good = match expected {
                    Some(status) => {
                        opened.push((method.to_string(), shape.clone()));
                        reply.0 == status && is_no_session(&nobody)
                    }
                    None => reply == nobody || (is_no_session(&reply) && is_no_session(&nobody)),
                };
                if !good {
                    wrong.push(format!(
                        "{method} {shape} with {header}: {reply:?}, to nobody {nobody:?}"
                    ));
                }
            }
        }
    }

    println!("{} routes, {} requests with it", routes.len(), asked);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    opened.sort();
    let mut expected: Vec<(String, String)> = allowed
        .iter()
        .map(|entry| (entry.0.to_string(), entry.1.to_string()))
        .collect();
    expected.sort();
    assert_eq!(opened, expected, "each of them is mounted, once");
}

/// A harness with every switch on that could open a route further
async fn harness_for_the_walk() -> TestHarness {
    guests_on_with(|settings| {
        settings.features.passkeys.available = true;
        settings.features.passkeys.signup = true;
        switch_on(&mut settings.features.tv);
    })
    .await;
    TestHarness::new().await
}

/// Fails if: a home server's credential gets any further than no credential
/// on a route that is not in `HOME_ROUTES`, or in another header; or it does
/// not work on one that is.
#[test]
fn a_home_credential_opens_its_own_routes_only() {
    run(async {
        let h = harness_for_the_walk().await;
        let mut w = World::new(&h).await;
        let mut other = SimHome::new();
        link_home(&h, &mut other, &w.friend.session, "Barn").await;

        let credential = w.sim.credential().unwrap().to_string();
        let spare = other.credential().unwrap().to_string();
        walk(&h, HOME_HEADER, &credential, &spare, &HOME_ROUTES).await;

        // The controls: one still works, and the other was good until its end
        assert_eq!(w.sync(&h).await.server_id, w.id);
        check_in(&h, &other, &new_ip()).await.unauthorized();
    })
}

/// Fails if: the credential of a computer that was replaced opens anything on
/// any route, or a route for home servers answers it with anything but a 410.
#[test]
fn the_credential_of_a_replaced_computer_opens_nothing() {
    run(async {
        let h = harness_for_the_walk().await;
        let mut w = World::new(&h).await;
        let before = w.is_taken_over(&h, SimHome::new(), new_ip()).await;

        let gone: Vec<(&str, &str, u16)> = HOME_ROUTES
            .iter()
            .map(|(method, path, _)| (*method, *path, 410))
            .collect();
        let credential = before.sim.credential().unwrap();
        walk(&h, HOME_HEADER, credential, credential, &gone).await;

        // It ended nothing either
        assert_eq!(listed(&w.sync(&h).await), w.both());
    })
}

/// The routes of Sloga TV, as many as there were when this was written
const TV_ROUTES_FLOOR: usize = 31;

/// Fails if: anybody but the owner can have a computer take the server over, on
/// any route of Sloga TV: a viewer, a stranger, staff, the TVs of the owner and
/// of a viewer, another home server, the computer the server had before, or
/// nobody. Each request carries all that a takeover needs.
#[test]
fn nobody_but_the_owner_gives_a_server_away() {
    run(async {
        let h = harness_for_the_walk().await;
        let mut w = World::new(&h).await;
        let before = w.is_taken_over(&h, SimHome::new(), new_ip()).await;
        w.sync(&h).await;
        let stranger = Person::new(&h).await;
        let staff = staff(&h).await;
        let mut elsewhere = SimHome::new();
        link_home(&h, &mut elsewhere, &stranger.session, "Barn").await;

        let server = h.db.fetch_tv_server(&w.id).await.unwrap();
        let shares = h.db.fetch_tv_shares_by_server(&w.id).await.unwrap();

        let mut routes: Vec<(Method, String, String)> = mounted(&h)
            .into_iter()
            .filter(|(_, path, _)| path == "/tv" || path.starts_with("/tv/"))
            .collect();
        assert!(routes.len() >= TV_ROUTES_FLOOR, "{} routes", routes.len());
        // Some of them end the credential they are asked with
        routes.sort_by_key(|(method, _, _)| *method == Method::Delete);

        let mut computer = SimHome::new();
        for (method, route, media) in &routes {
            let mut callers: Vec<Option<(&'static str, String)>> = vec![None];
            for person in [&w.friend, &stranger, &staff] {
                let app = person.signs_in(&h, "Another app").await;
                callers.push(Some(("X-Session-Token", app.token)));
            }
            for tv in [&w.owner_tv, &w.friend_tv] {
                callers.push(Some((DEVICE_HEADER, tv.credential.clone())));
            }
            for sim in [&elsewhere, &before.sim] {
                let credential = sim.credential().unwrap().to_string();
                callers.push(Some((HOME_HEADER, credential)));
            }

            for (n, caller) in callers.iter().enumerate() {
                let what = format!("{method} {route}, caller {n}");
                let body = computer.pairing("Attic");
                let created: v0::TvPairingCreated =
                    post(&h.client, "/tv/pair", &body, &new_ip()).await.ok();
                let confirm = computer.confirm(&created.id, &created.secret);
                let body = json!({
                    "kind": "server",
                    "device_name": "Attic",
                    "public_key": computer.public_key(),
                    "code": created.code,
                    "replace_server_id": w.id,
                    "secret": confirm.secret,
                    "signature": confirm.signature,
                    "credential_hash": confirm.credential_hash,
                    "fingerprint": computer.fingerprint(),
                    "approve": true,
                    "libraries": ["films"]
                });
                let id = if route.starts_with("/tv/pair") {
                    &created.id
                } else {
                    &w.id
                };
                let caller = caller
                    .as_ref()
                    .map(|(header, credential)| (*header, credential.as_str()));
                let path = filled(route, id);
                let reply = ask(&h, *method, &path, media, &body.to_string(), caller).await;
                assert_ne!(reply.0, 429, "{what}");

                // Nobody has approved it, so the computer is linked to nothing
                let pairing = h.db.fetch_tv_pairing(&created.id, now_ms()).await;
                let state = pairing.unwrap().expect("the pairing").state;
                assert_ne!(state, TvPairingState::Approved, "{what}: {reply:?}");
                let path = format!("/tv/pair/{}/confirm", created.id);
                post(&h.client, &path, &confirm, &new_ip())
                    .await
                    .refused(Status::NotFound, "NotFound");
                let stored = h.db.fetch_tv_server(&w.id).await.unwrap();
                assert_eq!(stored, server, "{what}: {reply:?}");
            }
        }
        let stored = h.db.fetch_tv_shares_by_server(&w.id).await.unwrap();
        assert_eq!(stored, shares);

        // The controls: the credentials were good until these routes ended
        // them, and the owner can do it with the same steps
        check_in(&h, &elsewhere, &new_ip()).await.unauthorized();
        for tv in [&w.owner_tv, &w.friend_tv] {
            refused_for_good(&h, tv).await;
        }
        w.is_taken_over(&h, computer, new_ip()).await;
        let stored = h.db.fetch_tv_server(&w.id).await.unwrap();
        assert_eq!(stored.key_fingerprint, w.sim.fingerprint());
    })
}

/// The same for the credential of a TV, whose account owns a server, and
/// `DEVICE_ROUTES`, as in `a_home_credential_opens_its_own_routes_only`.
#[test]
fn a_tv_credential_opens_its_own_routes_only() {
    run(async {
        let h = harness_for_the_walk().await;
        let w = World::new(&h).await;
        let spare = pair_tv(&h, &w.owner.session).await;

        walk(
            &h,
            DEVICE_HEADER,
            &w.owner_tv.credential,
            &spare.credential,
            &DEVICE_ROUTES,
        )
        .await;

        w.on_tv(&h, &w.owner_tv).await;
        refused_for_good(&h, &spare).await;
    })
}

// --- Events ---

/// Fails if: one of the two people is not told of a share that ended with a
/// block, or anybody else is.
#[test]
fn a_block_tells_the_two_people_and_nobody_else() {
    run(async {
        let mut h = harness().await;
        for by_owner in [true, false] {
            let owner = Person::new(&h).await;
            let viewer = Person::new(&h).await;
            let bystander = Person::new(&h).await;
            let stranger = Person::new(&h).await;
            let server = new_server(&h.db, owner.id()).await;
            let elsewhere = new_server(&h.db, stranger.id()).await;
            for person in [&viewer, &bystander] {
                new_share(&h.db, &server, person.id(), TvShareState::Accepted).await;
            }
            let topic = |person: &Person| format!("{}!", person.id());

            let (by, other) = if by_owner {
                (&owner, &viewer)
            } else {
                (&viewer, &owner)
            };
            set_block(&h, by, other, true).await;
            for person in [&owner, &viewer] {
                let ended = update_of(TvUpdateKind::Shares, &server.id);
                h.wait_for_event(&topic(person), ended).await;
            }

            // Something else about the server, for those who still have it.
            // Then one that is the last of all.
            let path = format!("/tv/servers/{}", server.id);
            let body = Some(json!({ "name": "Barn" }));
            call(&h, &owner.session, Method::Patch, &path, body)
                .await
                .ok();
            let renamed = update_of(TvUpdateKind::Servers, &server.id);
            h.wait_for_event(&topic(&bystander), renamed).await;
            let path = format!("/tv/servers/{}/notices", elsewhere.id);
            call(&h, &stranger.session, Method::Delete, &path, None)
                .await
                .done();
            let last = update_of(TvUpdateKind::Servers, &elsewhere.id);
            h.wait_for_event(&topic(&stranger), last).await;

            let ended = update_of(TvUpdateKind::Shares, &server.id);
            h.assert_no_buffered_event(&topic(&bystander), ended);
            let id = server.id.clone();
            h.assert_no_buffered_event(
                &topic(&stranger),
                move |event| matches!(event, EventV1::TvUpdate { server_id: Some(of), .. } if *of == id),
            );
            let renamed = update_of(TvUpdateKind::Servers, &server.id);
            h.assert_no_buffered_event(&topic(&viewer), renamed);
        }
    })
}

// --- A sign-out that fails ---

/// Fails if: signing out everywhere claims to have worked while a TV is still
/// signed in, or cannot be repeated. MongoDB only: nothing can be made to fail
/// in the other database.
#[test]
fn a_failed_sign_out_is_an_error_and_can_be_repeated() {
    run(async {
        let h = harness().await;
        let Database::MongoDb(mongo) = &h.db else {
            return;
        };
        for power in POWERS {
            let mut w = World::new(&h).await;
            w.power(power);

            make_read_only(mongo, "tv_devices").await;
            let answer = signs_out_everywhere(&h, &w.friend, false).await;
            make_writable(mongo, "tv_devices").await;
            let failed = Status::InternalServerError;
            assert_eq!(answer.status, failed, "{}", answer.text);
            w.on_tv(&h, &w.friend_tv).await;

            signs_out_everywhere(&h, &w.friend, false).await.done();
            w.is_signed_out(&h, false, power).await;
        }
    })
}

// --- Codes ---

const STEPS: [&str; 3] = ["lookup", "approve", "deny"];

/// Store a TV that shows `code` until `expires_at`
async fn store_tv(h: &TestHarness, code: &str, expires_at: i64) {
    let key = config().await.features.tv.code_key.clone();
    let (kind, code) = codes::normalise_code(code).expect("a code");
    assert_eq!(kind, TvPairingKind::Tv);
    let pairing = TvPairing {
        id: TestHarness::rand_string(),
        kind,
        state: TvPairingState::Waiting,
        code_hash: codes::code_hash(&key, &kind, &code),
        poll_secret_hash: codes::secret_hash("poll"),
        device_name: "Shield".to_string(),
        country: None,
        ip_hash: "ip".to_string(),
        public_key: None,
        name: None,
        approved_by: None,
        approved_session: None,
        replaces: None,
        created_at: now_ms() - 600_000,
        expires_at,
    };
    assert!(h.db.insert_tv_pairing(&pairing).await.unwrap());
}

/// Refused without a look at the code, for at most ten minutes
#[track_caller]
fn is_held_off(answer: &Answer) {
    answer.refused(Status::TooManyRequests, "TvTooManyAttempts");
    let wait = answer.json()["retry_after"].as_u64().expect("a time");
    assert!((1..=600).contains(&wait), "{}", wait);
}

/// How many of these attempts got as far as a wrong code. The others were
/// held off.
fn let_through(answers: &[Answer]) -> usize {
    let mut through = 0;
    for answer in answers {
        if answer.status == Status::NotFound {
            answer.refused(Status::NotFound, "TvCodeInvalid");
            through += 1;
        } else {
            is_held_off(answer);
        }
    }
    println!("{} of {} let through", through, answers.len());
    through
}

/// Fails if: a code that was guessed, used, turned down or let run out is
/// taken, is not counted, or can be told from the others; or the sixth attempt
/// is let through, even with a good code.
#[test]
fn a_bad_code_is_refused_and_counted_on_every_route() {
    run(async {
        let h = harness().await;
        for step in STEPS {
            let someone = Person::new(&h).await;
            let used = new_tv(&h).await.code;
            use_code(&h, &someone.session, "approve", &used, &new_ip())
                .await
                .done();
            let denied = new_tv(&h).await.code;
            use_code(&h, &someone.session, "deny", &denied, &new_ip())
                .await
                .done();
            let expired = codes::new_tv_code();
            store_tv(&h, &expired, now_ms() - 1).await;
            // The control: a code stored this way is good while it lasts
            let live = codes::new_tv_code();
            store_tv(&h, &live, now_ms() + 60_000).await;
            use_code(&h, &someone.session, "lookup", &live, &new_ip())
                .await
                .ok::<v0::TvPairingInfo>();

            let guesser = Person::new(&h).await;
            let guessed = codes::new_server_code();
            for (what, code) in [
                ("guessed", guessed.as_str()),
                ("malformed", "no code"),
                ("used", used.as_str()),
                ("denied", denied.as_str()),
                ("expired", expired.as_str()),
            ] {
                println!("{} a code that is {}", step, what);
                use_code(&h, &guesser.session, step, code, &new_ip())
                    .await
                    .refused(Status::NotFound, "TvCodeInvalid");
            }

            let good = new_tv(&h).await.code;
            is_held_off(&use_code(&h, &guesser.session, step, &good, &new_ip()).await);
            let other = Person::new(&h).await;
            let answer = use_code(&h, &other.session, step, &good, &new_ip()).await;
            assert!(answer.status.code < 300, "{}: {}", step, answer.text);
        }
    })
}

/// Fails if: many attempts at once get past the limit of an account.
#[test]
fn an_account_has_five_wrong_codes_however_fast() {
    run(async {
        let h = &harness().await;
        let guesser = Person::new(h).await;
        // Many apps in many places, so that no other limit is in the way
        let mut apps = vec![];
        for _ in 0..24 {
            apps.push(guesser.signs_in(h, "Another app").await);
        }
        let attempts = apps.iter().enumerate().map(|(n, app)| async move {
            let code = codes::new_server_code();
            use_code(h, app, STEPS[n % 3], &code, &new_ip()).await
        });
        let through = let_through(&join_all(attempts).await);
        assert!((1..=5).contains(&through), "{}", through);

        // What was left of the five, and no more
        for app in &apps[through..5] {
            let code = codes::new_server_code();
            use_code(h, app, "lookup", &code, &new_ip())
                .await
                .refused(Status::NotFound, "TvCodeInvalid");
        }
        let good = new_tv(h).await.code;
        is_held_off(&use_code(h, &guesser.session, "lookup", &good, &new_ip()).await);
    })
}

/// Fails if: attempts at the same time are not held against one another, so
/// that many codes can be tried at once on the last attempt that is left.
#[test]
fn the_last_attempt_is_one_attempt() {
    run(async {
        let h = &harness().await;
        let good = &new_tv(h).await.code;

        // The fifth of an account, from many places
        let guesser = Person::new(h).await;
        let mut apps = vec![];
        for _ in 0..12 {
            apps.push(guesser.signs_in(h, "Another app").await);
        }
        for app in &apps[..4] {
            let code = codes::new_server_code();
            use_code(h, app, "lookup", &code, &new_ip())
                .await
                .refused(Status::NotFound, "TvCodeInvalid");
        }
        let attempts = apps
            .iter()
            .map(|app| async move { use_code(h, app, "lookup", good, &new_ip()).await });
        some_are_held_off(&join_all(attempts).await);
        // A good code does not use the attempt up
        use_code(h, &guesser.session, "lookup", good, &new_ip())
            .await
            .ok::<v0::TvPairingInfo>();

        // The tenth of a network, from many accounts
        let network = &new_ip();
        let mut people = vec![];
        for _ in 0..12 {
            people.push(Person::new(h).await);
        }
        for person in &people[..9] {
            let code = codes::new_server_code();
            use_code(h, &person.session, "lookup", &code, network)
                .await
                .refused(Status::NotFound, "TvCodeInvalid");
        }
        let attempts = people.iter().map(|person| async move {
            use_code(h, &person.session, "lookup", good, network).await
        });
        some_are_held_off(&join_all(attempts).await);
        use_code(h, &people[0].session, "lookup", good, network)
            .await
            .ok::<v0::TvPairingInfo>();
    })
}

/// Of attempts with a good code at the same time, some find it and the others
/// are told to wait
fn some_are_held_off(answers: &[Answer]) {
    let held: Vec<&Answer> = answers
        .iter()
        .filter(|answer| answer.status != Status::Ok)
        .collect();
    println!("{} of {} held off", held.len(), answers.len());
    assert!(!held.is_empty(), "all of them were let through");
    assert!(held.len() < answers.len(), "none of them was let through");
    for answer in held {
        is_held_off(answer);
    }
}

/// Fails if: many accounts at once get past the limit of a network.
#[test]
fn a_network_has_ten_wrong_codes_however_fast() {
    run(async {
        let h = &harness().await;
        let network = &new_ip();
        let mut people = vec![];
        for _ in 0..24 {
            people.push(Person::new(h).await);
        }
        let attempts = people.iter().enumerate().map(|(n, person)| async move {
            let code = codes::new_server_code();
            use_code(h, &person.session, STEPS[n % 3], &code, network).await
        });
        let through = let_through(&join_all(attempts).await);
        assert!((1..=10).contains(&through), "{}", through);

        for person in &people[through..10] {
            let code = codes::new_server_code();
            use_code(h, &person.session, "lookup", &code, network)
                .await
                .refused(Status::NotFound, "TvCodeInvalid");
        }
        let good = new_tv(h).await.code;
        let person = &people[23].session;
        is_held_off(&use_code(h, person, "lookup", &good, network).await);
        use_code(h, person, "lookup", &good, &new_ip())
            .await
            .ok::<v0::TvPairingInfo>();
    })
}
