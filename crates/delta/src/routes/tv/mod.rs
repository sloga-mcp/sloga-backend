//! Sloga TV: home media servers and TVs linked to Sloga accounts.
//!
//! Four kinds of caller, each with its own credential: the app (a session),
//! a device that is being paired (no login), a TV (`x-tv-device-token`) and a
//! home server (`x-tv-home-token`). No route accepts another's credential.
use revolt_rocket_okapi::revolt_okapi::openapi3::OpenApi;
use rocket::Route;

mod app;
#[cfg(test)]
mod cascade_tests;
mod device;
mod home;
mod pairing;
mod shares;

pub fn routes() -> (Vec<Route>, OpenApi) {
    openapi_get_routes_spec![
        // The app
        app::overview,
        app::fetch_server,
        app::edit_server,
        app::unlink_server,
        app::clear_notices,
        app::decide_key,
        app::sign_in,
        app::sign_in_status,
        app::list_sessions,
        app::sessions_status,
        app::list_libraries,
        app::libraries_status,
        app::remove_device,
        // Staff
        app::suspend_server,
        // Sharing
        shares::fetch_shares,
        shares::put_share,
        shares::delete_share,
        shares::accept_share,
        // Pairing a TV or a home server
        pairing::create_pairing,
        pairing::poll_pairing,
        pairing::confirm_pairing,
        pairing::lookup_pairing,
        pairing::approve_pairing,
        pairing::deny_pairing,
        // A TV
        device::device_servers,
        device::device_sign_in,
        device::device_sign_in_status,
        device::device_sign_out,
        // A home server
        home::check_in,
        home::submit_certificate,
        home::unlink_from_home,
    ]
}

/// Fixtures for the tests of the app routes. Sloga TV is switched on with
/// `overwrite_config`, which works once per process, so each test needs its
/// own (nextest).
#[cfg(test)]
mod fixtures {
    use revolt_database::{
        now_ms, Account, Database, RelationshipStatus, Session, TvCertState, TvCertificate,
        TvRequest, TvRequestKind, TvServer, TvServerState, TvShare, TvShareKey, TvShareState, User,
    };
    use revolt_models::v0;
    use revolt_tv::address::{new_high_port, server_host};
    use revolt_tv::codes::{new_label, new_secret, secret_hash};
    use revolt_tv::sim::SimHome;
    use rocket::http::{ContentType, Header, Method, Status};
    use serde_json::{json, Value};
    use ulid::Ulid;

    use crate::util::test::TestHarness;

    /// A SHA-256 no key or secret in these tests has
    pub(super) const WRONG_HASH: &str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    /// What `[features.tv]` needs to be on for these users
    pub(super) fn switch_on(settings: &mut revolt_config::Settings, allowed: &[&str]) {
        settings.features.tv.enabled = true;
        settings.features.tv.code_key = "ab".repeat(32);
        settings.features.tv.allowed_users = allowed.iter().map(|id| id.to_string()).collect();
    }

    /// A harness with Sloga TV on for everyone
    pub(super) async fn harness() -> TestHarness {
        revolt_config::overwrite_config(|settings| switch_on(settings, &["*"])).await;
        TestHarness::new().await
    }

    pub(super) struct Person {
        pub account: Account,
        pub user: User,
        pub session: Session,
    }

    impl Person {
        pub(super) async fn new(harness: &TestHarness) -> Person {
            let (account, session, user) = harness.new_user().await;
            Person {
                account,
                user,
                session,
            }
        }

        pub(super) async fn with_id(harness: &TestHarness, id: &str) -> Person {
            let user = User::create(
                &harness.db,
                TestHarness::rand_string(),
                Some(id.to_string()),
                None,
            )
            .await
            .expect("`User`");
            let (account, session) = harness.account_from_user(id.to_string()).await;
            Person {
                account,
                user,
                session,
            }
        }

        pub(super) fn id(&self) -> &str {
            &self.user.id
        }

        /// Another sign-in of this person: another app, with a rate limit
        /// counter of its own
        pub(super) async fn signs_in(&self, harness: &TestHarness, name: &str) -> Session {
            // Read again: the password may have changed since
            let account = harness.db.fetch_account(self.id()).await;
            account
                .expect("`Account`")
                .create_session(&harness.db, name.to_string())
                .await
                .expect("`Session`")
        }

        /// Make two people friends
        pub(super) async fn befriends(&self, harness: &TestHarness, other: &Person) {
            let friend = RelationshipStatus::Friend;
            relate(harness, self, other, friend.clone(), friend).await;
        }
    }

    /// Store what each of two people's rows says about the other
    pub(super) async fn relate(
        harness: &TestHarness,
        a: &Person,
        b: &Person,
        on_a: RelationshipStatus,
        on_b: RelationshipStatus,
    ) {
        for (one, other, status) in [(a, b, on_a), (b, a, on_b)] {
            harness
                .db
                .set_relationship(one.id(), other.id(), &status, None)
                .await
                .expect("a relationship");
        }
    }

    /// A server that checked in a moment ago
    pub(super) async fn new_server(db: &Database, owner: &str) -> TvServer {
        let home = SimHome::new();
        let now = now_ms();
        let server = TvServer {
            id: Ulid::new().to_string(),
            owner_id: owner.to_string(),
            name: "Naples".to_string(),
            label: new_label(),
            credential_hash: secret_hash(&new_secret("test_")),
            public_key: home.public_key(),
            key_fingerprint: home.fingerprint(),
            state: TvServerState::Active,
            desired_version: 0,
            desired_digest: String::new(),
            acked_version: 0,
            high_port: new_high_port(),
            port: Some(443),
            version: "1.0.0".to_string(),
            created_at: now,
            last_seen: Some(now),
            desired_ip: None,
            applied_ip: None,
            probe: None,
            dns_claimed_at: None,
            notices: vec![],
            problem: None,
            high_port_changed_at: None,
            replaced_at: None,
            replaced_credentials: vec![],
        };
        assert!(db.insert_tv_server(&server).await.expect("`TvServer`"));
        server
    }

    /// Give `server` a certificate for its key, and have the key of `other`
    /// wait for the owner
    pub(super) async fn new_key_waits(
        db: &Database,
        server: &TvServer,
        home: &SimHome,
        other: &SimHome,
    ) -> TvCertificate {
        let host = server_host(&server.label, "sloga.tv");
        let certificate = TvCertificate {
            id: server.id.clone(),
            csr: home.certificate_request_for(&[&host]).csr,
            key_fingerprint: home.fingerprint(),
            pending_csr: Some(other.certificate_request_for(&[&host]).csr),
            pending_key: Some(other.public_key()),
            pending_fingerprint: Some(other.fingerprint()),
            host,
            state: TvCertState::WaitingOwner,
            chain_pem: Some("the chain".to_string()),
            serial: Some("01".to_string()),
            not_after: Some(now_ms() + 86_400_000),
            renew_at: None,
            issued_at: Some(now_ms()),
            counted_at: Some(now_ms()),
            attempts: 0,
            next_attempt_at: 0,
            claimed_at: None,
        };
        assert!(db
            .insert_tv_certificate(&certificate)
            .await
            .expect("`TvCertificate`"));
        certificate
    }

    /// Write a share in any state, without the rules of the routes
    pub(super) async fn new_share(
        db: &Database,
        server: &TvServer,
        user: &str,
        state: TvShareState,
    ) -> TvShare {
        let invite = TvShare {
            id: TvShareKey {
                server: server.id.clone(),
                user: user.to_string(),
            },
            grant_id: Ulid::new().to_string(),
            state: TvShareState::Pending,
            libraries: vec!["films".to_string()],
            created_at: now_ms(),
            owes_removal: false,
            removed_in: None,
        };
        assert!(db.invite_tv_share(&invite).await.expect("an invite"));
        if state != TvShareState::Pending {
            db.accept_tv_share(&server.id, user)
                .await
                .expect("an answer")
                .expect("a pending share");
        }
        if state == TvShareState::Removed {
            assert!(db.end_tv_share(&server.id, user).await.expect("an end"));
        }

        let share = db
            .fetch_tv_share(&server.id, user)
            .await
            .expect("a read")
            .expect("`TvShare`");
        assert_eq!(share.state, state, "the fixture");
        share
    }

    /// A question of the owner that waits for an answer
    pub(super) async fn new_request(
        db: &Database,
        server: &TvServer,
        kind: TvRequestKind,
        expires_at: i64,
    ) -> TvRequest {
        db.insert_tv_request(&TvRequest {
            id: Ulid::new().to_string(),
            server_id: server.id.clone(),
            kind,
            user_id: server.owner_id.clone(),
            grant_id: server.id.clone(),
            device_id: String::new(),
            device_name: String::new(),
            code: String::new(),
            secret_hash: String::new(),
            outcome: None,
            sessions: None,
            libraries: None,
            created_at: now_ms(),
            expires_at,
        })
        .await
        .expect("`TvRequest`")
    }

    /// What a route answered: the status and the body ("" reads as null)
    #[derive(Debug, PartialEq)]
    pub(super) struct Answer {
        pub status: Status,
        pub body: Value,
    }

    impl Answer {
        #[track_caller]
        pub(super) fn ok(self) -> Value {
            assert_eq!(self.status, Status::Ok, "{}", self.body);
            self.body
        }

        #[track_caller]
        pub(super) fn done(self) {
            assert_eq!(self.status, Status::NoContent, "{}", self.body);
        }

        #[track_caller]
        pub(super) fn refused(&self, status: Status, kind: &str) {
            assert_eq!(self.body["type"], kind, "{} {}", self.status, self.body);
            assert_eq!(self.status, status, "{}", self.body);
        }

        #[track_caller]
        pub(super) fn not_found(&self) {
            self.refused(Status::NotFound, "NotFound");
        }
    }

    pub(super) async fn send(
        harness: &TestHarness,
        credential: Header<'static>,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Answer {
        let mut request = harness
            .client
            .req(method, path.to_string())
            .header(credential);
        if let Some(body) = body {
            request = request.header(ContentType::JSON).body(body.to_string());
        }
        let response = request.dispatch().await;
        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();
        Answer {
            status,
            body: serde_json::from_str(&body).unwrap_or(Value::Null),
        }
    }

    /// `method path` from this app
    pub(super) async fn call(
        harness: &TestHarness,
        session: &Session,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Answer {
        let token = Header::new("x-session-token", session.token.clone());
        send(harness, token, method, path, body).await
    }

    pub(super) fn sign_in_body(code: &str) -> Value {
        json!({ "code": code, "secret_hash": secret_hash(code) })
    }

    /// The ids every route below is asked about
    pub(super) struct Target<'a> {
        pub server: &'a str,
        pub sessions_request: &'a str,
        pub libraries_request: &'a str,
        pub fingerprint: &'a str,
        pub person: &'a str,
        pub device: &'a str,
    }

    /// The routes only the owner of a server may use, each with a body it
    /// takes. Unlinking comes last: nothing after it would find the server.
    pub(super) fn owner_routes(of: &Target<'_>) -> Vec<(Method, String, Option<Value>)> {
        let server = format!("/tv/servers/{}", of.server);
        vec![
            (
                Method::Patch,
                server.clone(),
                Some(json!({ "name": "Taken" })),
            ),
            (Method::Delete, format!("{server}/notices"), None),
            (
                Method::Post,
                format!("{server}/key"),
                Some(json!({ "fingerprint": of.fingerprint, "approve": true })),
            ),
            (
                Method::Post,
                format!("{server}/key"),
                Some(json!({ "fingerprint": of.fingerprint, "approve": false })),
            ),
            (Method::Get, format!("{server}/shares"), None),
            (
                Method::Put,
                format!("{server}/shares/{}", of.person),
                Some(json!({ "libraries": ["films"] })),
            ),
            (
                Method::Delete,
                format!("{server}/shares/{}", of.person),
                None,
            ),
            (Method::Post, format!("{server}/sessions"), None),
            (
                Method::Get,
                format!("{server}/sessions/{}", of.sessions_request),
                None,
            ),
            (Method::Post, format!("{server}/libraries"), None),
            (
                Method::Get,
                format!("{server}/libraries/{}", of.libraries_request),
                None,
            ),
            (Method::Delete, server, None),
        ]
    }

    /// The routes a viewer uses, and the invited person's
    pub(super) fn viewer_routes(of: &Target<'_>) -> Vec<(Method, String, Option<Value>)> {
        let server = format!("/tv/servers/{}", of.server);
        vec![
            (Method::Get, server.clone(), None),
            (
                Method::Post,
                format!("{server}/sign_in"),
                Some(sign_in_body("123456")),
            ),
            (
                Method::Get,
                format!("{server}/sign_in/{}", of.sessions_request),
                None,
            ),
            (Method::Post, format!("{server}/accept"), None),
        ]
    }

    /// Every route the app uses, but not the one for staff
    pub(super) fn every_route(of: &Target<'_>) -> Vec<(Method, String, Option<Value>)> {
        let mut routes = vec![
            (Method::Get, "/tv".to_string(), None),
            (Method::Delete, format!("/tv/devices/{}", of.device), None),
        ];
        routes.extend(["lookup", "approve", "deny"].iter().map(|step| {
            let body = json!({ "code": "BCDFGHJK" });
            (Method::Post, format!("/tv/pair/{step}"), Some(body))
        }));
        routes.extend(viewer_routes(of));
        routes.extend(owner_routes(of));
        routes
    }

    /// The TV updates of `kind` about `server`, for `wait_for_event`
    pub(super) fn update_of(
        kind: v0::TvUpdateKind,
        server: &str,
    ) -> impl Fn(&revolt_database::events::client::EventV1) -> bool {
        let server = server.to_string();
        move |event| {
            matches!(
                event,
                revolt_database::events::client::EventV1::TvUpdate {
                    kind: of,
                    server_id: Some(id),
                } if *of == kind && *id == server
            )
        }
    }
}

/// Who gets in at all, over every route the app uses
#[cfg(test)]
mod tests {
    use revolt_database::{
        now_ms, Bot, PartialUser, TvDevice, TvDeviceKind, TvRequestKind, TvServerState,
        TvShareState,
    };
    use revolt_tv::sim::SimHome;
    use rocket::http::{Header, Method, Status};
    use serde_json::json;
    use ulid::Ulid;

    use super::fixtures::*;
    use crate::util::test::{guests_on_with, new_guest, rt, TestHarness};

    #[test]
    fn a_server_is_nobody_elses_business() {
        rt().block_on(a_server_is_nobody_elses_business_case())
    }

    /// Someone who does not own a server is told the same about it as about
    /// one that does not exist, on every route, whether they are a stranger,
    /// were invited, watch on it or used to. What the invited person and the
    /// viewer may do is left out here.
    ///
    /// Fails if: a route answers one of them anything else, does something
    /// for them, or shows the server in their list.
    async fn a_server_is_nobody_elses_business_case() {
        let h = harness().await;
        let owner = Person::new(&h).await;
        let stranger = Person::new(&h).await;
        let invited = Person::new(&h).await;
        let viewer = Person::new(&h).await;
        let former = Person::new(&h).await;
        // Someone each of them could share a server of their own with
        let friend = Person::new(&h).await;
        stranger.befriends(&h, &friend).await;

        let server = new_server(&h.db, owner.id()).await;
        let home = SimHome::new();
        let other = SimHome::new();
        // The server runs with the key of `home`, the other one waits
        let (key, print) = (home.public_key(), home.fingerprint());
        let named =
            h.db.set_tv_server_key(&server.id, &server.key_fingerprint, &key, &print);
        assert!(named.await.unwrap());
        let server = h.db.fetch_tv_server(&server.id).await.unwrap();
        let certificate = new_key_waits(&h.db, &server, &home, &other).await;
        let later = now_ms() + 60_000;
        let sessions = new_request(&h.db, &server, TvRequestKind::ListSessions, later).await;
        let libraries = new_request(&h.db, &server, TvRequestKind::ListLibraries, later).await;
        for (person, state) in [
            (&invited, TvShareState::Pending),
            (&viewer, TvShareState::Accepted),
            (&former, TvShareState::Removed),
        ] {
            new_share(&h.db, &server, person.id(), state).await;
        }
        let shares = h.db.fetch_tv_shares_by_server(&server.id).await.unwrap();

        let device = TvDevice {
            id: Ulid::new().to_string(),
            user_id: owner.id().to_string(),
            kind: TvDeviceKind::Tv,
            credential_hash: Some(Ulid::new().to_string()),
            session_id: None,
            name: "Den".to_string(),
            created_at: now_ms(),
            last_seen: now_ms(),
        };
        assert!(h.db.insert_tv_device(&device).await.unwrap());

        let missing = Ulid::new().to_string();
        let real = Target {
            server: &server.id,
            sessions_request: &sessions.id,
            libraries_request: &libraries.id,
            fingerprint: &other.fingerprint(),
            person: friend.id(),
            device: &device.id,
        };
        let unreal = Target {
            server: &missing,
            device: &missing,
            ..real
        };

        for (who, person, sees_it) in [
            ("stranger", &stranger, false),
            ("invited", &invited, false),
            ("viewer", &viewer, true),
            ("former viewer", &former, false),
        ] {
            let pairs = owner_routes(&real).into_iter().zip(owner_routes(&unreal));
            let app = person.signs_in(&h, "one").await;
            let other_app = person.signs_in(&h, "two").await;
            for ((method, path, body), (_, missing_path, _)) in pairs {
                let answer = call(&h, &app, method, &path, body.clone()).await;
                assert_eq!(answer.status, Status::NotFound, "{who}: {method} {path}");
                answer.not_found();
                let nothing = call(&h, &other_app, method, &missing_path, body).await;
                assert_eq!(answer, nothing, "{who}: {method} {path}");
            }

            // Two routes that name the caller or the owner
            for target in [owner.id(), former.id()] {
                let path = format!("/tv/servers/{}/shares/{target}", server.id);
                call(&h, &app, Method::Delete, &path, None)
                    .await
                    .not_found();
            }

            let app = person.signs_in(&h, "three").await;
            if !sees_it {
                for (method, path, body) in viewer_routes(&real) {
                    if who == "invited" && path.ends_with("/accept") {
                        continue;
                    }
                    let answer = call(&h, &app, method, &path, body).await;
                    assert_eq!(answer.status, Status::NotFound, "{who}: {method} {path}");
                    answer.not_found();
                }
                let overview = call(&h, &app, Method::Get, "/tv", None).await.ok();
                assert_eq!(overview["servers"], json!([]), "{who}");
                assert_eq!(overview["shared"], json!([]), "{who}");
                assert_eq!(overview["devices"], json!([]), "{who}");
                if who != "invited" {
                    assert_eq!(overview["invites"], json!([]), "{who}");
                }
            }

            let path = format!("/tv/devices/{}", device.id);
            call(&h, &app, Method::Delete, &path, None)
                .await
                .not_found();
        }

        // And none of it did anything
        assert_eq!(h.db.fetch_tv_server(&server.id).await.unwrap(), server);
        assert_eq!(
            h.db.fetch_tv_certificate(&server.id).await.unwrap(),
            Some(certificate)
        );
        assert_eq!(
            h.db.fetch_tv_shares_by_server(&server.id).await.unwrap(),
            shares
        );
        assert_eq!(
            h.db.fetch_tv_device(&device.id).await.unwrap(),
            Some(device.clone())
        );
        let open =
            h.db.fetch_open_tv_requests(&server.id, now_ms())
                .await
                .unwrap();
        assert_eq!(open.len(), 2, "{open:?}");

        // The control: these are routes that answer the owner
        let app = owner.signs_in(&h, "owner").await;
        for (method, path, body) in owner_routes(&real) {
            // Not a friend, not shared with, and decided by the line before
            if path.contains("/shares/")
                || body == Some(json!({ "fingerprint": real.fingerprint, "approve": false }))
            {
                continue;
            }
            let answer = call(&h, &app, method, &path, body).await;
            assert!(
                answer.status.class().is_success(),
                "{} {}: {:?}",
                method,
                path,
                answer
            );
        }
    }

    #[test]
    fn an_unlinked_server_is_gone_everywhere() {
        rt().block_on(an_unlinked_server_is_gone_everywhere_case())
    }

    /// Fails if: any route still finds a server that is being unlinked, or an
    /// invite to it, for the owner, a viewer or the invited person.
    async fn an_unlinked_server_is_gone_everywhere_case() {
        let mut h = harness().await;
        let owner = Person::new(&h).await;
        let viewer = Person::new(&h).await;
        let invited = Person::new(&h).await;
        let server = new_server(&h.db, owner.id()).await;
        let (home, other) = (SimHome::new(), SimHome::new());
        new_key_waits(&h.db, &server, &home, &other).await;
        new_share(&h.db, &server, viewer.id(), TvShareState::Accepted).await;
        new_share(&h.db, &server, invited.id(), TvShareState::Pending).await;
        let later = now_ms() + 60_000;
        let sessions = new_request(&h.db, &server, TvRequestKind::ListSessions, later).await;
        let libraries = new_request(&h.db, &server, TvRequestKind::ListLibraries, later).await;

        let path = format!("/tv/servers/{}", server.id);
        call(&h, &owner.session, Method::Delete, &path, None)
            .await
            .done();
        let stored = h.db.fetch_tv_server(&server.id).await.unwrap();
        assert_eq!(stored.state, TvServerState::Deleting);

        // Everyone who had it in a list is told
        use revolt_models::v0::TvUpdateKind::{Servers, Shares};
        for (person, kind) in [(&owner, Servers), (&viewer, Servers), (&invited, Shares)] {
            let topic = format!("{}!", person.id());
            h.wait_for_event(&topic, update_of(kind, &server.id)).await;
        }

        let target = Target {
            server: &server.id,
            sessions_request: &sessions.id,
            libraries_request: &libraries.id,
            fingerprint: &other.fingerprint(),
            person: viewer.id(),
            device: "none",
        };
        for (who, person) in [
            ("owner", &owner),
            ("viewer", &viewer),
            ("invited", &invited),
        ] {
            let app = person.signs_in(&h, "after").await;
            let overview = call(&h, &app, Method::Get, "/tv", None).await.ok();
            for list in ["servers", "shared", "invites"] {
                assert_eq!(overview[list], json!([]), "{who}: {list}");
            }
            for (method, path, body) in viewer_routes(&target)
                .into_iter()
                .chain(owner_routes(&target))
            {
                let answer = call(&h, &app, method, &path, body).await;
                assert_eq!(answer.status, Status::NotFound, "{who}: {method} {path}");
                answer.not_found();
            }
            // Leaving or declining, for the two who could
            let path = format!("{path}/shares/{}", person.id());
            let app = person.signs_in(&h, "leaving").await;
            call(&h, &app, Method::Delete, &path, None)
                .await
                .not_found();
        }
    }

    /// Ask `credential` for every route, staff's included, and expect one
    /// refusal
    async fn refused_everywhere(
        h: &TestHarness,
        credential: Header<'static>,
        server: &str,
        status: Status,
        kind: &str,
    ) {
        let target = Target {
            server,
            sessions_request: "none",
            libraries_request: "none",
            fingerprint: WRONG_HASH,
            person: "none",
            device: "none",
        };
        for (method, path, body) in every_route(&target) {
            let answer = send(h, credential.clone(), method, &path, body).await;
            assert_eq!(answer.body["type"], kind, "{method} {path}: {answer:?}");
            answer.refused(status, kind);
        }
    }

    #[test]
    fn everything_is_refused_while_it_is_off() {
        rt().block_on(everything_is_refused_while_it_is_off_case())
    }

    /// The configuration as it ships. The server is the caller's own, so
    /// nothing but the switch is in the way.
    ///
    /// Fails if: an app route answers while Sloga TV is off.
    async fn everything_is_refused_while_it_is_off_case() {
        assert!(!revolt_config::config().await.features.tv.enabled);
        let h = TestHarness::new().await;
        let mut owner = Person::new(&h).await;
        let server = new_server(&h.db, owner.id()).await;

        let token = Header::new("x-session-token", owner.session.token.clone());
        refused_everywhere(&h, token, &server.id, Status::BadRequest, "FeatureDisabled").await;

        make_staff(&h, &mut owner).await;
        let path = format!("/tv/servers/{}/suspended", server.id);
        let body = Some(json!({ "suspended": true }));
        call(&h, &owner.session, Method::Put, &path, body)
            .await
            .refused(Status::BadRequest, "FeatureDisabled");
        assert_eq!(h.db.fetch_tv_server(&server.id).await.unwrap(), server);
    }

    #[test]
    fn only_people_on_the_list_get_in() {
        rt().block_on(only_people_on_the_list_get_in_case())
    }

    /// Fails if: someone who is not on the allow-list gets anything but a
    /// refusal, someone who is on it gets one, or staff need to be on it to
    /// switch a server off.
    async fn only_people_on_the_list_get_in_case() {
        let listed = Ulid::new().to_string();
        revolt_config::overwrite_config(|settings| switch_on(settings, &[&listed])).await;
        let h = TestHarness::new().await;

        let mut other = Person::new(&h).await;
        let server = new_server(&h.db, other.id()).await;
        let token = Header::new("x-session-token", other.session.token.clone());
        refused_everywhere(&h, token, &server.id, Status::BadRequest, "FeatureDisabled").await;

        let person = Person::with_id(&h, &listed).await;
        let server = new_server(&h.db, person.id()).await;
        let overview = call(&h, &person.session, Method::Get, "/tv", None)
            .await
            .ok();
        assert_eq!(overview["servers"][0]["id"], json!(server.id));

        make_staff(&h, &mut other).await;
        let path = format!("/tv/servers/{}/suspended", server.id);
        let body = Some(json!({ "suspended": true }));
        let app = other.signs_in(&h, "staff").await;
        call(&h, &app, Method::Put, &path, body).await.done();
    }

    #[test]
    fn bots_are_refused_everywhere() {
        rt().block_on(bots_are_refused_everywhere_case())
    }

    /// Fails if: a route takes a bot token, the server being the bot's own.
    async fn bots_are_refused_everywhere_case() {
        let h = harness().await;
        let person = Person::new(&h).await;
        let (bot, _) = Bot::create(&h.db, TestHarness::rand_string(), &person.user, None)
            .await
            .expect("`Bot`");
        let server = new_server(&h.db, &bot.id).await;

        let token = Header::new("x-bot-token", bot.token.clone());
        refused_everywhere(&h, token.clone(), &server.id, Status::BadRequest, "IsBot").await;
        let path = format!("/tv/servers/{}/suspended", server.id);
        let body = Some(json!({ "suspended": true }));
        send(&h, token, Method::Put, &path, body)
            .await
            .refused(Status::BadRequest, "IsBot");
        assert_eq!(h.db.fetch_tv_server(&server.id).await.unwrap(), server);
    }

    #[test]
    fn guests_are_refused_everywhere() {
        rt().block_on(guests_are_refused_everywhere_case())
    }

    /// Fails if: a route lets a guest past its guards, guest access and Sloga
    /// TV both being on.
    async fn guests_are_refused_everywhere_case() {
        guests_on_with(|settings| switch_on(settings, &["*"])).await;
        let h = TestHarness::new().await;
        let person = Person::new(&h).await;
        let (community, _) = h.new_server(&person.user).await;
        let (guest, session) = new_guest(&h.db, &community).await;
        let server = new_server(&h.db, &guest.id).await;

        let token = Header::new("x-session-token", session.token.clone());
        refused_everywhere(
            &h,
            token.clone(),
            &server.id,
            Status::Forbidden,
            "GuestNotAllowed",
        )
        .await;
        let path = format!("/tv/servers/{}/suspended", server.id);
        let body = Some(json!({ "suspended": true }));
        send(&h, token, Method::Put, &path, body)
            .await
            .refused(Status::Forbidden, "GuestNotAllowed");
        assert_eq!(h.db.fetch_tv_server(&server.id).await.unwrap(), server);
    }

    async fn make_staff(h: &TestHarness, person: &mut Person) {
        person
            .user
            .update(
                &h.db,
                PartialUser {
                    privileged: Some(true),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .expect("promote staff");
    }
}
