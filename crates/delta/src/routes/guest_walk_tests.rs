//! Guest access: a guest's token gets no further than no token, on every
//! mounted route.
//!
//! `guest_scan_tests` reads the source and catches a route file that takes
//! the guest guard. This walks the routes the service really mounts and
//! checks what each one answers, so it also catches what a scan cannot: a
//! route mounted from somewhere unexpected, a guard that stopped refusing, a
//! route that reads the session some other way.
//!
//! Every route is sent the same request three times: with no credentials,
//! with a guest's session token and (GET routes only) with an ordinary
//! user's. The rule for the guest's answer is one of:
//!
//! - it is refused as a guest: a 403 from a request guard, or a 403 that
//!   says `GuestNotAllowed` or `GuestsDisabled`;
//! - it is the answer the request without credentials got (same status,
//!   same error type): the route takes no session, so the token is ignored.
//!
//! Anything else means the token got the guest somewhere, and fails.
//!
//! A request guard's refusal is answered by Rocket, not by the route: the
//! client gets the status and Rocket's own error page, and the error the
//! guard named is only logged. So a guard's guest refusal is seen here as a
//! 403 whose body carries no error `type`, the same way the 401 of a missing
//! session carries none. A route's own 403 (missing permission, not
//! privileged) always carries one, which is what tells the two apart: a
//! guest answered `NotPrivileged` got past the guard and fails this test.
//!
//! No route is open to guests yet, so nothing here expects a guest to be let
//! in. When the first route takes `GuestOrUser`, with guest access switched
//! off it still answers a guest 403 and this test keeps passing unchanged.
//!
//! Rate limits: every request here is the first of its bucket. The limiter
//! counts per session, or per address without one, so each request carries a
//! session saved for it alone and each route its own address. A 429 from
//! anywhere fails the walk; it is never taken for a refusal.
//!
//! The ordinary user is only there to show the walk is not vacuous (its
//! token does get past the guards the guest's is stopped by). It is sent to
//! GET routes only: a write route with no id in its path would act on the
//! caller (log out every session, schedule the account's deletion), and
//! nothing here needs that. The guest and the request without credentials
//! go to every method, with an empty JSON object where a body is allowed.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use iso8601_timestamp::{Duration, Timestamp};
use revolt_database::{GuestInfo, PartialUser, Session, User};
use rocket::http::{Header, Method};
use serde_json::Value;
use ulid::Ulid;

use crate::util::test::{rt, TestHarness};

/// Stands in for every dynamic path segment. No such user, server, channel
/// or anything else exists.
const STAND_IN: &str = "01GUESTWALKSTANDIN00000000";

/// The error types a route that lets guests in may refuse one with. The
/// empty one is a request guard's refusal, which Rocket answers itself.
const GUEST_REFUSALS: [&str; 3] = ["", "GuestNotAllowed", "GuestsDisabled"];

/// The service mounts about 370 routes (359 declared under `routes/`, plus
/// the rate limit, CORS preflight, metrics, API description and Swagger
/// ones). Well under that, and still far more than a walk that lost its way
/// would visit.
const ROUTES_FLOOR: usize = 300;

/// About 310 of the routes take `User`, `Session` or `Account`. Each of
/// them answers 401 without credentials and must answer a guest 403.
const REFUSED_FLOOR: usize = 250;

/// About 90 of those are GET routes, the ones the ordinary user is sent to.
const ORDINARY_FLOOR: usize = 60;

/// One mounted route, as a request that reaches it
#[derive(Debug, Clone)]
struct Probe {
    method: Method,
    /// The route's path as Rocket holds it, for the failure message
    template: String,
    /// The path to request: `template` with every dynamic segment filled
    path: String,
    /// The media type the route insists on, if it names one
    format: Option<String>,
}

impl Probe {
    fn named(method: Method, path: &str) -> Probe {
        Probe {
            method,
            template: path.to_string(),
            path: request_path(path),
            format: None,
        }
    }

    fn label(&self) -> String {
        format!("{} {}", self.method, self.template)
    }
}

/// What a route answered: the status and the `type` of the error body (""
/// when there is none)
#[derive(Debug, Clone, PartialEq, Eq)]
struct Answer {
    status: u16,
    kind: String,
}

impl Answer {
    /// A request guard's refusal for want of a session
    fn is_no_session(&self) -> bool {
        self.status == 401 && self.kind.is_empty()
    }

    fn is_guest_refusal(&self) -> bool {
        self.status == 403 && GUEST_REFUSALS.contains(&self.kind.as_str())
    }

    fn is_rate_limited(&self) -> bool {
        self.status == 429
    }
}

/// One route's three answers
#[derive(Debug, Clone)]
struct Row {
    label: String,
    anonymous: Answer,
    guest: Answer,
    /// GET routes only
    ordinary: Option<Answer>,
}

impl Row {
    /// The route takes a session, and the guest's was refused as a guest's
    fn refused_the_guest(&self) -> bool {
        self.anonymous.is_no_session() && self.guest.is_guest_refusal()
    }

    /// The route takes a session, and the ordinary user's got past the
    /// guards: the answer came from the route (or from routing after them)
    fn let_the_ordinary_user_in(&self) -> bool {
        self.anonymous.is_no_session()
            && self.ordinary.as_ref().map_or(false, |answer| {
                answer.status != 401
                    && !answer.is_rate_limited()
                    && !(answer.status == 403 && answer.kind.is_empty())
            })
    }
}

/// `template` with a stand-in for every dynamic segment (`<id>`, `<path..>`,
/// `<_>`). Everything else, slashes included, is kept as it is.
fn request_path(template: &str) -> String {
    template
        .split('/')
        .map(|segment| {
            if segment.starts_with('<') && segment.ends_with('>') {
                STAND_IN
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Every route of the running service
fn probes(harness: &TestHarness) -> Vec<Probe> {
    harness
        .client
        .rocket()
        .routes()
        .map(|route| Probe {
            method: route.method,
            template: route.uri.path().to_string(),
            path: request_path(route.uri.path()),
            format: route.format.as_ref().map(|format| format.to_string()),
        })
        .collect()
}

/// Send `probe` from `address`, with `token` as the session token if one is
/// given. The three requests a route gets differ in the token and nothing
/// else.
///
/// Request guards run before the body is read, so a session guard answers
/// before an empty body can be turned down. The body and its content type
/// are there for the routes that take no session: without them Rocket would
/// not match a route that insists on a format, and both requests would get
/// its 404.
async fn send(
    harness: &TestHarness,
    probe: &Probe,
    address: Ipv4Addr,
    token: Option<&str>,
) -> Answer {
    let media = probe.format.as_deref().unwrap_or("application/json");

    let mut request = harness
        .client
        .req(probe.method, probe.path.clone())
        // The limiter reads the client address from here, or from the
        // header below when the config trusts it
        .remote(SocketAddr::new(IpAddr::V4(address), 40_000))
        .header(Header::new("CF-Connecting-IP", address.to_string()))
        .header(Header::new("Accept", media.to_string()));
    if probe.method.supports_payload() {
        request = request
            .header(Header::new("Content-Type", media.to_string()))
            .body("{}");
    }
    if let Some(token) = token {
        request = request.header(Header::new("x-session-token", token.to_string()));
    }

    let response = request.dispatch().await;
    let status = response.status().code;
    let body = response.into_string().await.unwrap_or_default();
    let kind = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|body| body["type"].as_str().map(|kind| kind.to_string()))
        .unwrap_or_default();

    Answer { status, kind }
}

/// A new session of the same user with the same guest mark as `like`, under
/// its own id and token: a rate limit bucket nothing has spent from
async fn fresh_session(harness: &TestHarness, like: &Session) -> Session {
    let session = Session {
        id: Ulid::new().to_string(),
        token: format!(
            "{}{}{}",
            TestHarness::rand_string(),
            TestHarness::rand_string(),
            TestHarness::rand_string()
        ),
        ..like.clone()
    };
    harness.db.save_session(&session).await.expect("`Session`");
    session
}

/// 2100-01-01
fn far_future() -> Timestamp {
    Timestamp::UNIX_EPOCH
        .checked_add(Duration::milliseconds(4_102_444_800_000))
        .expect("a timestamp")
}

/// Mark `user`'s row as a guest's, straight in the database, and read it back
async fn mark_user_guest(harness: &TestHarness, user: &User) -> User {
    harness
        .db
        .update_user(
            &user.id,
            &PartialUser {
                guest: Some(GuestInfo {
                    expires_at: far_future(),
                    server: Ulid::new().to_string(),
                }),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("the guest mark");

    let user = harness.db.fetch_user(&user.id).await.expect("`User`");
    assert!(user.is_guest(), "the fixture: the user row is a guest's");
    assert!(!user.guest_expired(), "the fixture: the guest has time left");
    user
}

/// Mark `session` as a guest's, straight in the database, and read it back
/// the way the guards do
async fn mark_session_guest(harness: &TestHarness, mut session: Session) -> Session {
    session.guest = true;
    harness.db.save_session(&session).await.expect("`Session`");

    let session = harness
        .db
        .fetch_session_by_token(&session.token)
        .await
        .expect("`Session`");
    assert!(session.guest, "the fixture: the session is a guest's");
    session
}

/// Send every mounted route its three requests, in order
async fn walk(harness: &TestHarness, guest: &Session, ordinary: &Session) -> Vec<Row> {
    let mut rows = Vec::new();

    for (index, probe) in probes(harness).iter().enumerate() {
        // 10.0.0.1 onwards, one address per route
        let address = Ipv4Addr::from(0x0A00_0001 + index as u32);

        let anonymous = send(harness, probe, address, None).await;

        let session = fresh_session(harness, guest).await;
        let guest_answer = send(harness, probe, address, Some(&session.token)).await;

        let ordinary_answer = if probe.method == Method::Get {
            let session = fresh_session(harness, ordinary).await;
            Some(send(harness, probe, address, Some(&session.token)).await)
        } else {
            None
        };

        rows.push(Row {
            label: probe.label(),
            anonymous,
            guest: guest_answer,
            ordinary: ordinary_answer,
        });
    }

    rows
}

/// Every route whose answers break the rule, one line each
fn offenders(rows: &[Row]) -> Vec<String> {
    let mut found = Vec::new();

    for row in rows {
        let limited = row.anonymous.is_rate_limited()
            || row.guest.is_rate_limited()
            || row
                .ordinary
                .as_ref()
                .map_or(false, |answer| answer.is_rate_limited());

        if limited {
            found.push(format!(
                "{}: rate limited (no credentials {:?}, guest {:?}, ordinary {:?}), so nothing \
                 was learned about this route",
                row.label, row.anonymous, row.guest, row.ordinary
            ));
        } else if !(row.guest.is_guest_refusal() || row.guest == row.anonymous) {
            found.push(format!(
                "{}: a guest token got {:?}, no credentials got {:?}",
                row.label, row.guest, row.anonymous
            ));
        }
    }

    found
}

/// The rule for every route, and that the walk was not vacuous
fn assert_walk(rows: &[Row], case: &str) {
    let refused = rows.iter().filter(|row| row.refused_the_guest()).count();
    let ignored = rows
        .iter()
        .filter(|row| !row.refused_the_guest() && row.guest == row.anonymous)
        .count();
    let ordinary_in = rows
        .iter()
        .filter(|row| row.let_the_ordinary_user_in())
        .count();
    println!(
        "{}: {} routes; the guest token was refused on {} that take a session and made no \
         difference on {}; the ordinary token got past the guards on {} GET routes",
        case,
        rows.len(),
        refused,
        ignored,
        ordinary_in
    );

    let found = offenders(rows);
    assert!(
        found.is_empty(),
        "{}: a guest token got further than no token on {} of {} routes:\n{}",
        case,
        found.len(),
        rows.len(),
        found.join("\n")
    );

    assert!(
        rows.len() >= ROUTES_FLOOR,
        "{}: only {} routes walked",
        case,
        rows.len()
    );
    assert!(
        refused >= REFUSED_FLOOR,
        "{}: only {} routes answered 401 without credentials and 403 to the guest",
        case,
        refused
    );
    assert!(
        ordinary_in >= ORDINARY_FLOOR,
        "{}: the ordinary user's token got past the guards on only {} GET routes, so the \
         sessions this walk makes may not authenticate at all",
        case,
        ordinary_in
    );
}

#[test]
fn a_guest_token_gets_no_further_than_no_token_on_any_route() {
    rt().block_on(a_guest_token_gets_no_further_than_no_token_on_any_route_case())
}

/// A guest as guest creation will make one: the mark on the user row and on
/// the session.
///
/// Fails if: a route answers a guest's token with anything but a guest
/// refusal or what it answers no token at all.
async fn a_guest_token_gets_no_further_than_no_token_on_any_route_case() {
    let harness = TestHarness::new().await;

    let (_, session, user) = harness.new_user().await;
    mark_user_guest(&harness, &user).await;
    let guest = mark_session_guest(&harness, session).await;
    let (_, ordinary, _) = harness.new_user().await;

    let rows = walk(&harness, &guest, &ordinary).await;
    assert_walk(&rows, "guest user, guest session");
}

#[test]
fn the_session_mark_alone_closes_every_route() {
    rt().block_on(the_session_mark_alone_closes_every_route_case())
}

/// The mark on the session only; the user row is an ordinary user's. The
/// `Session` guard is what every other guard goes through, so it must hold
/// by itself.
///
/// Fails if: a route lets a session marked as a guest's through because the
/// user behind it is not marked.
async fn the_session_mark_alone_closes_every_route_case() {
    let harness = TestHarness::new().await;

    let (_, session, user) = harness.new_user().await;
    let guest = mark_session_guest(&harness, session).await;
    let user = harness.db.fetch_user(&user.id).await.expect("`User`");
    assert!(!user.is_guest(), "the fixture: the user row is not marked");
    let (_, ordinary, _) = harness.new_user().await;

    let rows = walk(&harness, &guest, &ordinary).await;
    assert_walk(&rows, "ordinary user, guest session");
}

/// Routes that take `User` and nothing a request without a body could fail
/// first
const USER_GUARDED: &[&str] = &["/users/@me", "/users/dms", "/bots/@me", "/sync/unreads"];

#[test]
fn the_user_mark_alone_closes_the_routes_that_load_the_user() {
    rt().block_on(the_user_mark_alone_closes_the_routes_that_load_the_user_case())
}

/// The mark on the user row only: a session of a guest account that was
/// saved without the mark. The `User` guard loads the row and must refuse.
///
/// A route that takes only `Session` or `Account` never loads the user row,
/// so for those the mark on the session is the whole defense. They rely on
/// the rule that no session is ever made for a guest account without the
/// mark: guest creation is the only place a guest gets a session, and it
/// sets the mark. The last block pins that such a route does answer here,
/// so the dependency is written down where a change to it will be noticed.
///
/// Fails if: the `User` guard stops refusing a guest row behind an unmarked
/// session.
async fn the_user_mark_alone_closes_the_routes_that_load_the_user_case() {
    let harness = TestHarness::new().await;

    let (_, session, user) = harness.new_user().await;
    mark_user_guest(&harness, &user).await;
    let session = harness
        .db
        .fetch_session_by_token(&session.token)
        .await
        .expect("`Session`");
    assert!(!session.guest, "the fixture: the session is not marked");
    let (_, ordinary, _) = harness.new_user().await;

    for (index, path) in USER_GUARDED.iter().enumerate() {
        let probe = Probe::named(Method::Get, path);
        let address = Ipv4Addr::from(0x0A00_0001 + index as u32);

        let anonymous = send(&harness, &probe, address, None).await;
        assert!(
            anonymous.is_no_session(),
            "{}: no credentials got {:?}",
            probe.label(),
            anonymous
        );

        // The control: the same request gets in as an ordinary user
        let control = fresh_session(&harness, &ordinary).await;
        let answer = send(&harness, &probe, address, Some(&control.token)).await;
        assert_eq!(
            answer.status,
            200,
            "{}: the ordinary user got {:?}",
            probe.label(),
            answer
        );

        let unmarked = fresh_session(&harness, &session).await;
        let answer = send(&harness, &probe, address, Some(&unmarked.token)).await;
        assert!(
            answer.status == 403 && answer.kind.is_empty(),
            "{}: a guest account behind an unmarked session got {:?}",
            probe.label(),
            answer
        );
    }

    // `Session` only: the user row is never read, so this route answers. If
    // the `Session` guard ever starts reading the user row, this block is
    // what to change.
    let probe = Probe::named(Method::Get, "/auth/session/all");
    let unmarked = fresh_session(&harness, &session).await;
    let answer = send(
        &harness,
        &probe,
        Ipv4Addr::new(10, 1, 0, 1),
        Some(&unmarked.token),
    )
    .await;
    assert_eq!(
        answer.status,
        200,
        "{}: a guest account behind an unmarked session got {:?}",
        probe.label(),
        answer
    );
}

#[test]
fn dynamic_segments_are_filled_and_nothing_else_is_touched() {
    assert_eq!(request_path("/"), "/");
    assert_eq!(request_path("/users/@me"), "/users/@me");
    assert_eq!(
        request_path("/channels/<target>/messages/<msg>"),
        format!("/channels/{}/messages/{}", STAND_IN, STAND_IN)
    );
    assert_eq!(
        request_path("/import/<_>/challenge"),
        format!("/import/{}/challenge", STAND_IN)
    );
    assert_eq!(
        request_path("/<catch_all_options_route..>"),
        format!("/{}", STAND_IN)
    );
    assert_eq!(request_path("/auth/account/"), "/auth/account/");
}

#[test]
fn the_rule_tells_a_refusal_from_getting_in() {
    fn answer(status: u16, kind: &str) -> Answer {
        Answer {
            status,
            kind: kind.to_string(),
        }
    }
    fn row(anonymous: Answer, guest: Answer, ordinary: Option<Answer>) -> Row {
        Row {
            label: "GET /somewhere".to_string(),
            anonymous,
            guest,
            ordinary,
        }
    }

    // Refused by a guard, refused by a route that lets guests in, and a
    // route that takes no session at all
    let passing = [
        row(answer(401, ""), answer(403, ""), Some(answer(200, ""))),
        row(answer(401, ""), answer(403, "GuestNotAllowed"), None),
        row(answer(401, ""), answer(403, "GuestsDisabled"), None),
        row(answer(200, ""), answer(200, ""), Some(answer(200, ""))),
        row(answer(404, "NotFound"), answer(404, "NotFound"), None),
        row(answer(422, ""), answer(422, ""), None),
        // Still shut, though with the wrong status: no further than no token
        row(answer(401, ""), answer(401, ""), None),
    ];
    assert!(offenders(&passing).is_empty(), "{:#?}", offenders(&passing));

    let failing = [
        // Let in
        row(answer(401, ""), answer(200, ""), None),
        // Past the guard, to a route that then found nothing
        row(answer(401, ""), answer(404, "NotFound"), None),
        // Past the guard, and refused by the route's own permission check
        row(answer(401, ""), answer(403, "NotPrivileged"), None),
        row(answer(401, ""), answer(403, "MissingPermission"), None),
        // Past the guard, into the body check
        row(answer(401, ""), answer(422, ""), None),
        // A different answer on a route without a session guard
        row(answer(200, ""), answer(404, "NotFound"), None),
        // Rate limited, whoever it was and whatever else was answered
        row(answer(429, ""), answer(429, ""), None),
        row(answer(401, ""), answer(429, ""), None),
        row(answer(401, ""), answer(403, ""), Some(answer(429, ""))),
    ];
    for row in &failing {
        assert_eq!(
            offenders(std::slice::from_ref(row)).len(),
            1,
            "not caught: {:?}",
            row
        );
    }
    assert_eq!(offenders(&failing).len(), failing.len());

    // What the counts count
    assert!(passing[0].refused_the_guest());
    assert!(passing[0].let_the_ordinary_user_in());
    assert!(!passing[3].refused_the_guest(), "no session guard");
    assert!(!passing[3].let_the_ordinary_user_in(), "no session guard");
    assert!(!passing[6].refused_the_guest(), "a 401 is not a guest refusal");
    assert!(
        !row(answer(401, ""), answer(403, ""), Some(answer(401, ""))).let_the_ordinary_user_in(),
        "the ordinary user was not let in"
    );
    assert!(
        !row(answer(401, ""), answer(403, ""), Some(answer(403, ""))).let_the_ordinary_user_in(),
        "the ordinary user was stopped by a guard"
    );
    assert!(
        row(answer(401, ""), answer(403, ""), Some(answer(404, "NotFound")))
            .let_the_ordinary_user_in(),
        "the ordinary user reached the route"
    );
}
