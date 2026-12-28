//! Guest access: what a guest's token gets on every mounted route.
//!
//! `guest_scan_tests` reads the source and catches a route file that takes
//! the guest guard. This walks the routes the service really mounts and
//! checks what each one answers, so it also catches what a scan cannot: a
//! route mounted from somewhere unexpected, a guard that stopped refusing, a
//! route that reads the session some other way.
//!
//! There are two kinds of walk.
//!
//! With guest access switched off (the default, and how it ships), a guest's
//! token gets no further than no token, on every route. Every route is sent
//! the same request three times: with no credentials, with a guest's session
//! token and (GET routes only) with an ordinary user's. The rule for the
//! guest's answer is one of:
//!
//! - it is refused as a guest: a 403 that says `GuestNotAllowed` or
//!   `GuestsDisabled`;
//! - it is the answer the request without credentials got (same status,
//!   same error type): the route takes no session, so the token is ignored.
//!
//! Anything else means the token got the guest somewhere, and fails.
//!
//! With guest access switched on, a live guest, made from the pieces guest
//! creation uses, is sent to every route as well. The routes listed in
//! `OPEN_TO_GUESTS` must let it past their guards; every other route must
//! answer it by the rule above. That table is the allowlist by route, where
//! the scan's `GUEST_ROUTES` is the allowlist by file, and the two are
//! checked against each other.
//!
//! A request guard's refusal is answered by Rocket, not by the route. The
//! guards note a guest refusal on the request, and the 403 catcher the
//! service registers (`revolt_result::guard_refusal_catcher`) puts it in the
//! body. So a guest refused by a guard is told `GuestNotAllowed` (by the
//! `User`, `Session` and `Account` guards) or `GuestsDisabled` (by
//! `GuestOrUser` and `GuestOrUserSession`, the two guards that take a
//! guest, while guest access is off). A 403 with no error
//! `type` is not a guest refusal: here it would mean a guard stopped noting
//! its refusal, or the catcher is no longer registered. The 401 of a missing
//! session still comes from Rocket and carries no `type`, except on the two
//! routes that take their guards as results and answer for themselves
//! (logout and the onboarding check), which say `InvalidSession`. A route's
//! own 403 (missing permission, not privileged) carries its own type, which
//! is what tells it from a guest refusal: a guest answered `NotPrivileged`
//! got past the guard and fails this test.
//!
//! Rate limits: every request here is the first of its bucket. The limiter
//! counts per session, or per address without one, so each request carries a
//! session saved for it alone and each route its own address. A 429 from
//! anywhere fails the walk; it is never taken for a refusal.
//!
//! The ordinary user is only there to show the walks with guest access off
//! are not vacuous (its token does get past the guards the guest's is
//! stopped by). It is sent to GET routes only: a write route with no id in
//! its path would act on the caller (log out every session, schedule the
//! account's deletion), and nothing here needs that. The guest and the
//! request without credentials go to every method, with an empty JSON object
//! where a body is allowed.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use iso8601_timestamp::{Duration, Timestamp};
use revolt_database::{Channel, GuestInfo, PartialUser, Server, Session, User};
use revolt_models::v0;
use rocket::http::{Header, Method};
use serde_json::Value;
use ulid::Ulid;

use super::guest_scan_tests::GUEST_ROUTES;
use crate::util::guest_chat::test_support::stored_message;
use crate::util::test::{guests_on_with, new_guest, rt, TestHarness};

/// Stands in for every dynamic path segment. No such user, server, channel
/// or anything else exists.
const STAND_IN: &str = "01GUESTWALKSTANDIN00000000";

/// The error types a guest is refused with, by a guard (through the 403
/// catcher) or by a route that takes guests. A 403 without a type is not
/// one of them.
const GUEST_REFUSALS: [&str; 2] = ["GuestNotAllowed", "GuestsDisabled"];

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
    /// Refused for want of a session: by a request guard, which Rocket
    /// answers without a type, or by a route that takes its guards as
    /// results and says `InvalidSession` itself
    fn is_no_session(&self) -> bool {
        self.status == 401 && (self.kind.is_empty() || self.kind == "InvalidSession")
    }

    fn is_guest_refusal(&self) -> bool {
        self.status == 403 && GUEST_REFUSALS.contains(&self.kind.as_str())
    }

    fn is_rate_limited(&self) -> bool {
        self.status == 429
    }

    /// The route itself answered: not a guest refusal, not the 401 of a
    /// session that is not accepted, not a rate limit and not a server fault
    fn is_past_the_guards(&self) -> bool {
        !self.is_guest_refusal()
            && self.status != 401
            && !self.is_rate_limited()
            && self.status < 500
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
    send_body(harness, probe, address, token, "{}").await
}

/// `send`, with `body` where a body is allowed
async fn send_body(
    harness: &TestHarness,
    probe: &Probe,
    address: Ipv4Addr,
    token: Option<&str>,
    body: &str,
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
            .body(body.to_string());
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
                    upgrading: None,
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

/// Routes that load the user row, with nothing a request without a body
/// could fail first, each with what a guest row behind an unmarked session
/// is told while guest access is off. Two take `User`, which refuses any
/// guest row. Two are open to guests and take `GuestOrUser`, which refuses
/// every marked request while the switch is off.
const USER_GUARDED: &[(&str, &str)] = &[
    ("/users/@me", "GuestsDisabled"),
    ("/users/dms", "GuestNotAllowed"),
    ("/bots/@me", "GuestNotAllowed"),
    ("/sync/unreads", "GuestsDisabled"),
];

#[test]
fn the_user_mark_alone_closes_the_routes_that_load_the_user() {
    rt().block_on(the_user_mark_alone_closes_the_routes_that_load_the_user_case())
}

/// The mark on the user row only: a session of a guest account that was
/// saved without the mark. The `User` guard loads the row and must refuse,
/// and so must `GuestOrUser` while guest access is off. Both refusals reach
/// the client by name, through the 403 catcher.
///
/// A route that takes only `Session` or `Account` never loads the user row,
/// so for those the mark on the session is the whole defense. They rely on
/// the rule that no session is ever made for a guest account without the
/// mark: guest creation is the only place a guest gets a session, and it
/// sets the mark. The last block pins that such a route does answer here,
/// so the dependency is written down where a change to it will be noticed.
///
/// Fails if: the `User` guard stops refusing a guest row behind an unmarked
/// session, `GuestOrUser` lets one through with guest access off, or the
/// refusal no longer reaches the client by name.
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

    for (index, (path, refusal)) in USER_GUARDED.iter().enumerate() {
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
            answer.status == 403 && answer.kind == *refusal,
            "{}: a guest account behind an unmarked session got {:?}, not a 403 `{}`",
            probe.label(),
            answer,
            refusal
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
        row(
            answer(401, ""),
            answer(403, "GuestNotAllowed"),
            Some(answer(200, "")),
        ),
        row(answer(401, ""), answer(403, "GuestNotAllowed"), None),
        row(answer(401, ""), answer(403, "GuestsDisabled"), None),
        row(answer(200, ""), answer(200, ""), Some(answer(200, ""))),
        row(answer(404, "NotFound"), answer(404, "NotFound"), None),
        row(answer(422, ""), answer(422, ""), None),
        // Still shut, though with the wrong status: no further than no token
        row(answer(401, ""), answer(401, ""), None),
        // A route that answers a missing session itself
        row(
            answer(401, "InvalidSession"),
            answer(403, "GuestsDisabled"),
            None,
        ),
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
        // A 403 that names no guest refusal: a guard that stopped noting
        // its refusal, or the catcher gone
        row(answer(401, ""), answer(403, ""), None),
        // A different answer on a route without a session guard
        row(answer(200, ""), answer(404, "NotFound"), None),
        // Rate limited, whoever it was and whatever else was answered
        row(answer(429, ""), answer(429, ""), None),
        row(answer(401, ""), answer(429, ""), None),
        row(
            answer(401, ""),
            answer(403, "GuestNotAllowed"),
            Some(answer(429, "")),
        ),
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
        passing[7].refused_the_guest(),
        "a missing session the route answered itself is still a missing session"
    );
    let refused = || answer(403, "GuestNotAllowed");
    assert!(
        !row(answer(401, ""), refused(), Some(answer(401, ""))).let_the_ordinary_user_in(),
        "the ordinary user was not let in"
    );
    assert!(
        !row(answer(401, ""), refused(), Some(answer(403, ""))).let_the_ordinary_user_in(),
        "the ordinary user was stopped by a guard"
    );
    assert!(
        row(answer(401, ""), refused(), Some(answer(404, "NotFound"))).let_the_ordinary_user_in(),
        "the ordinary user reached the route"
    );
}

// ---------------------------------------------------------------------------
// Guest access switched on
// ---------------------------------------------------------------------------

/// Every route a live guest may reach: the method, the mounted path (dynamic
/// segments as the route file names them) and the route file, relative to
/// the routes directory, as `GUEST_ROUTES` lists it.
///
/// This is the allowlist by route. Adding a row is the same security
/// decision as adding one to `GUEST_ROUTES`: the route has to be one the
/// guest access plan lists.
const OPEN_TO_GUESTS: &[(Method, &str, &str)] = &[
    (Method::Get, "/users/@me", "users/fetch_self.rs"),
    (Method::Get, "/users/<target>", "users/fetch_user.rs"),
    (Method::Get, "/servers/<target>", "servers/server_fetch.rs"),
    (
        Method::Delete,
        "/servers/<target>",
        "servers/server_delete.rs",
    ),
    (
        Method::Get,
        "/servers/<target>/members",
        "servers/member_fetch_all.rs",
    ),
    (
        Method::Get,
        "/servers/<server_id>/members/<member_id>",
        "servers/member_fetch.rs",
    ),
    (
        Method::Get,
        "/servers/<target>/roles/<role_id>",
        "servers/roles_fetch.rs",
    ),
    (
        Method::Get,
        "/servers/<target>/emojis",
        "servers/emoji_list.rs",
    ),
    (Method::Put, "/servers/<target>/ack", "servers/server_ack.rs"),
    (
        Method::Get,
        "/channels/<target>",
        "channels/channel_fetch.rs",
    ),
    (
        Method::Put,
        "/channels/<target>/ack/<message>",
        "channels/channel_ack.rs",
    ),
    (
        Method::Get,
        "/channels/<target>/messages",
        "channels/message_query.rs",
    ),
    (
        Method::Post,
        "/channels/<target>/messages",
        "channels/message_send.rs",
    ),
    (
        Method::Get,
        "/channels/<target>/messages/<msg>",
        "channels/message_fetch.rs",
    ),
    (
        Method::Patch,
        "/channels/<target>/messages/<msg>",
        "channels/message_edit.rs",
    ),
    (
        Method::Delete,
        "/channels/<target>/messages/<msg>",
        "channels/message_delete.rs",
    ),
    (
        Method::Put,
        "/channels/<target>/messages/<msg>/reactions/<emoji>",
        "channels/message_react.rs",
    ),
    (
        Method::Delete,
        "/channels/<target>/messages/<msg>/reactions/<emoji>",
        "channels/message_unreact.rs",
    ),
    (
        Method::Get,
        "/channels/<target>/polls/<poll_id>",
        "channels/poll_fetch.rs",
    ),
    (
        Method::Post,
        "/channels/<target>/join_call",
        "channels/voice_join.rs",
    ),
    (Method::Get, "/sync/unreads", "sync/get_unreads.rs"),
    (
        Method::Post,
        "/policy/acknowledge",
        "policy/acknowledge_policy_changes.rs",
    ),
    (Method::Get, "/onboard/hello", "onboard/hello.rs"),
    (Method::Post, "/auth/session/logout", "session/logout.rs"),
    (Method::Post, "/safety/report", "safety/report_content.rs"),
    (
        Method::Post,
        "/auth/guest/upgrade/start",
        "guest/upgrade.rs",
    ),
    (
        Method::Post,
        "/auth/guest/upgrade/finish",
        "guest/upgrade.rs",
    ),
];

/// The open routes that remove the guest that calls them (logging out, and
/// leaving its server). Each probe of one gets a guest of its own.
const REMOVES_CALLER: &[(Method, &str)] = &[
    (Method::Post, "/auth/session/logout"),
    (Method::Delete, "/servers/<target>"),
];

/// Why the remote control routes are closed
const NO_REMOTE_CONTROL: &str = "a guest neither offers, takes nor asks for remote control";

/// Why the watch-together routes are closed
const NO_WATCH_TOGETHER: &str = "watch-together is not for guests";

/// Why the screen share annotation routes are closed
const NO_ANNOTATIONS: &str = "a guest draws on nobody's screen share";

/// Why the AFK idle routes are closed
const NO_AFK: &str = "a guest is never moved to the AFK channel, which takes no guests";

/// Why the routes of a ringing call are closed
const NO_RINGING: &str = "calls ring in direct messages and groups, and a guest is in neither";

/// Why the MLS routes and the device ledger routes are closed
const NO_DEVICE: &str = "a guest has no encryption device, so no part in an encrypted call or chat";

/// Routes named here so that opening one cannot go unnoticed, each with why
/// it is closed. Every route missing from `OPEN_TO_GUESTS` must refuse a
/// guest anyway; these must also still be mounted, take a session, and
/// answer a live guest 403 `GuestNotAllowed`.
///
/// The call join is open to guests, in one kind of channel. So the rest of
/// what a call offers is named here: a guest gets a microphone in an Open
/// voice channel and nothing more. A request guard answers before a path
/// segment or a query is read, so the routes that want a number or a query
/// the walk does not send are named like the others.
const CLOSED_TO_GUESTS: &[(Method, &str, &str)] = &[
    (
        Method::Post,
        "/channels/<target>/polls/fetch",
        "the bulk poll fetch, in the same file as the single fetch that is open",
    ),
    (
        Method::Get,
        "/channels/<target>/threads",
        "a guest holds nothing in a thread",
    ),
    (
        Method::Post,
        "/onboard/complete",
        "onboarding would rename the guest and join it to the Welcome server",
    ),
    // Calls: everything but the join
    (
        Method::Post,
        "/channels/<target>/screen_leg",
        "a guest shares no screen, so it gets no second seat for one",
    ),
    (
        Method::Post,
        "/channels/<target>/control/offer",
        NO_REMOTE_CONTROL,
    ),
    (
        Method::Put,
        "/channels/<target>/control/offers/<offer_id>/respond",
        NO_REMOTE_CONTROL,
    ),
    (
        Method::Delete,
        "/channels/<target>/control/<grant_id>",
        NO_REMOTE_CONTROL,
    ),
    (
        Method::Post,
        "/channels/<target>/control/heartbeat",
        NO_REMOTE_CONTROL,
    ),
    (
        Method::Post,
        "/channels/<target>/control/request",
        NO_REMOTE_CONTROL,
    ),
    (
        Method::Put,
        "/channels/<target>/rc_capable",
        NO_REMOTE_CONTROL,
    ),
    (Method::Post, "/channels/<target>/watch", NO_WATCH_TOGETHER),
    (Method::Patch, "/channels/<target>/watch", NO_WATCH_TOGETHER),
    (Method::Delete, "/channels/<target>/watch", NO_WATCH_TOGETHER),
    (Method::Get, "/channels/<target>/watch", NO_WATCH_TOGETHER),
    (
        Method::Put,
        "/channels/<target>/watch/host",
        NO_WATCH_TOGETHER,
    ),
    (Method::Put, "/channels/<target>/watching", NO_WATCH_TOGETHER),
    (
        Method::Post,
        "/channels/<target>/soundboard/<sound_id>",
        "a guest plays no sounds into a call",
    ),
    (
        Method::Put,
        "/channels/<target>/recording",
        "a guest records no call",
    ),
    (
        Method::Delete,
        "/channels/<target>/recording",
        "a guest records no call",
    ),
    (
        Method::Post,
        "/channels/<target>/annotations",
        NO_ANNOTATIONS,
    ),
    (
        Method::Put,
        "/channels/<target>/annotations/allow",
        NO_ANNOTATIONS,
    ),
    (
        Method::Delete,
        "/channels/<target>/annotations/allow",
        NO_ANNOTATIONS,
    ),
    (
        Method::Get,
        "/channels/<target>/annotations/allow",
        NO_ANNOTATIONS,
    ),
    (
        Method::Post,
        "/channels/<target>/captions",
        "a guest sends no captions",
    ),
    (Method::Put, "/channels/<target>/afk_idle", NO_AFK),
    (Method::Delete, "/channels/<target>/afk_idle", NO_AFK),
    (Method::Put, "/channels/<target>/decline_call", NO_RINGING),
    (
        Method::Put,
        "/channels/<target>/end_ring/<target_user>",
        NO_RINGING,
    ),
    (
        Method::Patch,
        "/servers/<server_id>/members/<member_id>",
        "a guest moves, mutes and renames nobody, itself included",
    ),
    // Encrypted calls and chats
    (Method::Put, "/mls/key_packages", NO_DEVICE),
    (Method::Post, "/mls/key_packages/claim", NO_DEVICE),
    (Method::Post, "/mls/groups", NO_DEVICE),
    (Method::Post, "/mls/groups/<group_id>/join_intent", NO_DEVICE),
    (Method::Post, "/mls/groups/<group_id>/commits", NO_DEVICE),
    (Method::Get, "/mls/groups/<group_id>/commits", NO_DEVICE),
    (Method::Post, "/mls/groups/<group_id>/messages", NO_DEVICE),
    (Method::Get, "/mls/groups/<group_id>/welcome", NO_DEVICE),
    (
        Method::Put,
        "/mls/groups/<group_id>/history_links/<epoch>",
        NO_DEVICE,
    ),
    (
        Method::Get,
        "/mls/groups/<group_id>/history_links",
        NO_DEVICE,
    ),
    (
        Method::Get,
        "/mls/channels/<channel_id>/open_group",
        NO_DEVICE,
    ),
    (
        Method::Get,
        "/mls/channels/<channel_id>/text_group",
        NO_DEVICE,
    ),
    // The device ledger: a guest publishes no device, so it has none to list
    (Method::Put, "/e2ee/device_ledger", NO_DEVICE),
    (Method::Get, "/e2ee/device_ledger/<target>", NO_DEVICE),
    (Method::Post, "/e2ee/device_ledgers/fetch", NO_DEVICE),
];

/// A method and a path as one key, with the names of the dynamic segments
/// dropped and no doubled or trailing slash, so a table row and a mounted
/// route compare whatever the segments are called
fn shape(method: Method, path: &str) -> String {
    let path: String = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| {
            if segment.starts_with('<') && segment.ends_with('>') {
                "/<>".to_string()
            } else {
                format!("/{}", segment)
            }
        })
        .collect();

    format!("{} {}", method, path)
}

/// The keys of the routes `OPEN_TO_GUESTS` lists
fn open_shapes() -> BTreeSet<String> {
    OPEN_TO_GUESTS
        .iter()
        .map(|(method, path, _)| shape(*method, path))
        .collect()
}

/// What is wrong with one route's answers while guest access is on, if
/// anything. `open` says whether `OPEN_TO_GUESTS` lists the route.
///
/// An open route takes a session and lets a live guest past its guards:
/// the answer is the route's own, whatever it is (a stand-in id gets a 404,
/// an empty body a 400 or a 422). Any other route answers the guest by the
/// rule of the walks with guest access off.
fn live_guest_problem(row: &Row, open: bool) -> Option<String> {
    if row.anonymous.is_rate_limited() || row.guest.is_rate_limited() {
        return Some(format!(
            "{}: rate limited (no credentials {:?}, guest {:?}), so nothing was learned about \
             this route",
            row.label, row.anonymous, row.guest
        ));
    }

    if open {
        if !row.anonymous.is_no_session() {
            return Some(format!(
                "{}: listed in OPEN_TO_GUESTS, but it answered {:?} without credentials: a \
                 route that takes no session needs no row",
                row.label, row.anonymous
            ));
        }
        if !row.guest.is_past_the_guards() {
            return Some(format!(
                "{}: listed in OPEN_TO_GUESTS, but a live guest got {:?}",
                row.label, row.guest
            ));
        }
        return None;
    }

    if row.guest.is_guest_refusal() || row.guest == row.anonymous {
        return None;
    }

    Some(format!(
        "{}: not listed in OPEN_TO_GUESTS, but a live guest got {:?} where no credentials got \
         {:?}",
        row.label, row.guest, row.anonymous
    ))
}

/// Everything wrong with a walk made with guest access on: each route by
/// `live_guest_problem`, each row of `OPEN_TO_GUESTS` mounted exactly once,
/// and each row of `CLOSED_TO_GUESTS` mounted once and shut by a guard
fn live_guest_offenders(rows: &[(String, Row)]) -> Vec<String> {
    let open = open_shapes();
    let mut found = Vec::new();

    for (key, row) in rows {
        found.extend(live_guest_problem(row, open.contains(key)));
    }

    for (method, path, _) in OPEN_TO_GUESTS {
        let key = shape(*method, path);
        let mounted = rows.iter().filter(|(walked, _)| *walked == key).count();
        if mounted != 1 {
            found.push(format!(
                "{} {}: OPEN_TO_GUESTS row, but {} mounted routes have that method and path",
                method, path, mounted
            ));
        }
    }

    for (method, path, why) in CLOSED_TO_GUESTS {
        let key = shape(*method, path);
        let walked: Vec<&Row> = rows
            .iter()
            .filter(|(walked, _)| *walked == key)
            .map(|(_, row)| row)
            .collect();
        if walked.len() != 1 {
            found.push(format!(
                "{} {}: CLOSED_TO_GUESTS row, but {} mounted routes have that method and path",
                method,
                path,
                walked.len()
            ));
        }
        for row in walked {
            let shut = row.anonymous.is_no_session()
                && row.guest.status == 403
                && row.guest.kind == "GuestNotAllowed";
            if !shut {
                found.push(format!(
                    "{}: must stay closed to guests ({}), but no credentials got {:?} and a \
                     live guest got {:?}",
                    row.label, why, row.anonymous, row.guest
                ));
            }
        }
    }

    found
}

/// A new live guest of `server`, noted in `made`; its session
async fn another_guest(
    harness: &TestHarness,
    server: &Server,
    made: &mut Vec<String>,
) -> Session {
    let (guest, session) = new_guest(&harness.db, server).await;
    made.push(guest.id.clone());
    session
}

/// Send every mounted route two requests: one with no credentials, one as a
/// live guest. The guest is `walker`, on a session of its own per request,
/// except on the routes that remove their caller, which get a new guest of
/// `server` each. Every row comes with its route's key.
async fn walk_as_live_guest(
    harness: &TestHarness,
    walker: &Session,
    server: &Server,
    made: &mut Vec<String>,
) -> Vec<(String, Row)> {
    let removes: BTreeSet<String> = REMOVES_CALLER
        .iter()
        .map(|(method, path)| shape(*method, path))
        .collect();
    let mut rows = Vec::new();

    for (index, probe) in probes(harness).iter().enumerate() {
        // 10.64.0.1 onwards, one address per route
        let address = Ipv4Addr::from(0x0A40_0001 + index as u32);
        let key = shape(probe.method, &probe.template);

        let anonymous = send(harness, probe, address, None).await;

        let session = if removes.contains(&key) {
            another_guest(harness, server, made).await
        } else {
            fresh_session(harness, walker).await
        };
        let guest = send(harness, probe, address, Some(&session.token)).await;

        rows.push((
            key,
            Row {
                label: probe.label(),
                anonymous,
                guest,
                ordinary: None,
            },
        ));
    }

    rows
}

/// One open route asked for something the guest really has
struct Own {
    method: Method,
    /// The row of `OPEN_TO_GUESTS` this is a request to
    template: &'static str,
    path: String,
    body: &'static str,
}

impl Own {
    fn new(method: Method, template: &'static str, path: String) -> Own {
        Own {
            method,
            template,
            path,
            body: "{}",
        }
    }

    fn probe(&self) -> Probe {
        Probe {
            method: self.method,
            template: self.template.to_string(),
            path: self.path.clone(),
            format: None,
        }
    }
}

/// The open routes that can be asked for something of the guest's own with
/// nothing more than a server, a channel, a message and a role: each must
/// answer a live guest with a success.
///
/// Left to the tests in their own files, because a success there takes more
/// setting up than a walk should carry: a poll, the guest's own message
/// (edit, delete), a reaction, a report and the two upgrade steps. The walk
/// with stand-in ids still shows each of those lets a guest past its guards.
/// The call join has no success without a voice server; the walk asks it
/// about channels of its own instead, after these.
fn own_requests(
    server: &str,
    channel: &str,
    message: &str,
    role: &str,
    guest: &str,
) -> Vec<Own> {
    let mut requests = vec![
        Own::new(Method::Get, "/users/@me", "/users/@me".to_string()),
        Own::new(Method::Get, "/users/<target>", format!("/users/{}", guest)),
        Own::new(
            Method::Get,
            "/servers/<target>",
            format!("/servers/{}", server),
        ),
        Own::new(
            Method::Get,
            "/servers/<target>/members",
            format!("/servers/{}/members", server),
        ),
        Own::new(
            Method::Get,
            "/servers/<server_id>/members/<member_id>",
            format!("/servers/{}/members/{}", server, guest),
        ),
        Own::new(
            Method::Get,
            "/servers/<target>/roles/<role_id>",
            format!("/servers/{}/roles/{}", server, role),
        ),
        Own::new(
            Method::Get,
            "/servers/<target>/emojis",
            format!("/servers/{}/emojis", server),
        ),
        Own::new(
            Method::Put,
            "/servers/<target>/ack",
            format!("/servers/{}/ack", server),
        ),
        Own::new(
            Method::Get,
            "/channels/<target>",
            format!("/channels/{}", channel),
        ),
        Own::new(
            Method::Put,
            "/channels/<target>/ack/<message>",
            format!("/channels/{}/ack/{}", channel, message),
        ),
        Own::new(
            Method::Get,
            "/channels/<target>/messages",
            format!("/channels/{}/messages", channel),
        ),
        Own::new(
            Method::Get,
            "/channels/<target>/messages/<msg>",
            format!("/channels/{}/messages/{}", channel, message),
        ),
        Own::new(Method::Get, "/sync/unreads", "/sync/unreads".to_string()),
        Own::new(
            Method::Post,
            "/policy/acknowledge",
            "/policy/acknowledge".to_string(),
        ),
        Own::new(Method::Get, "/onboard/hello", "/onboard/hello".to_string()),
    ];

    let mut message_send = Own::new(
        Method::Post,
        "/channels/<target>/messages",
        format!("/channels/{}/messages", channel),
    );
    message_send.body = r#"{"content":"hello from a guest"}"#;
    requests.push(message_send);

    requests
}

#[test]
fn a_live_guest_reaches_the_listed_routes_and_no_others() {
    rt().block_on(a_live_guest_reaches_the_listed_routes_and_no_others_case())
}

/// Guest access on, a Welcome server configured, and guests made from the
/// pieces guest creation uses (nextest only: the config is set once per
/// process).
///
/// Fails if: a route outside `OPEN_TO_GUESTS` answers a live guest with
/// anything but a guest refusal or what it answers no token at all; a
/// listed route refuses the guest, or fails; a listed route no longer
/// answers the guest's own server, channel or message with a success; the
/// call join takes the guest in any channel but an Open voice channel with
/// guests turned on, or refuses it there; logging out or leaving does not
/// end the guest; or any guest made here ends up a member of the Welcome
/// server.
async fn a_live_guest_reaches_the_listed_routes_and_no_others_case() {
    let welcome_id = Ulid::new().to_string();
    let configured = welcome_id.clone();
    guests_on_with(move |settings| {
        settings.features.welcome_server = Some(configured);
    })
    .await;
    let harness = TestHarness::new().await;
    let db = &harness.db;

    let (_, _, owner) = harness.new_user().await;
    let (server, channels) = harness.new_server(&owner).await;
    let role = harness.new_role(&server, 1, None).await;
    let channel = channels
        .into_iter()
        .find(|channel| matches!(channel, Channel::TextChannel { .. }))
        .expect("the server's default text channel");
    let message = stored_message(
        &harness,
        channel.id(),
        &owner.id,
        "a message for the guest to read",
    )
    .await;

    // `Server::create` picks its own id, so the row is copied under the
    // configured one. It takes guests, so the Welcome rule alone keeps
    // them out.
    let welcome = Server {
        id: welcome_id.clone(),
        channels: vec![],
        allow_guests: true,
        ..server.clone()
    };
    db.insert_server(&welcome)
        .await
        .expect("the Welcome server");
    assert_eq!(
        revolt_config::config()
            .await
            .features
            .welcome_server
            .as_deref(),
        Some(welcome_id.as_str()),
        "the fixture: the Welcome server is configured"
    );

    let mut made = Vec::new();
    let (walker_user, walker) = new_guest(db, &server).await;
    made.push(walker_user.id.clone());
    assert!(walker.guest, "the fixture: the session is a guest's");
    assert!(
        walker_user.is_guest() && !walker_user.guest_expired(),
        "the fixture: a live guest"
    );
    db.fetch_member(&server.id, &walker_user.id)
        .await
        .expect("the fixture: the guest is a member of its server");

    // Every mounted route, with stand-in ids
    let rows = walk_as_live_guest(&harness, &walker, &server, &mut made).await;
    let open = open_shapes();
    let reached = rows
        .iter()
        .filter(|(key, row)| open.contains(key) && row.guest.is_past_the_guards())
        .count();
    let refused = rows
        .iter()
        .filter(|(_, row)| row.refused_the_guest())
        .count();
    let ignored = rows
        .iter()
        .filter(|(key, row)| {
            !open.contains(key) && !row.refused_the_guest() && row.guest == row.anonymous
        })
        .count();
    println!(
        "live guest: {} routes; the guest got past the guards of {} listed routes, was refused \
         as a guest on {} that take a session, and its token made no difference on {}",
        rows.len(),
        reached,
        refused,
        ignored
    );

    let found = live_guest_offenders(&rows);
    assert!(
        found.is_empty(),
        "live guest: {} of {} routes answered against the allowlist:\n{}",
        found.len(),
        rows.len(),
        found.join("\n")
    );
    assert!(
        rows.len() >= ROUTES_FLOOR,
        "live guest: only {} routes walked",
        rows.len()
    );
    assert_eq!(
        reached,
        OPEN_TO_GUESTS.len(),
        "live guest: the guest got past the guards of {} routes, and {} are listed",
        reached,
        OPEN_TO_GUESTS.len()
    );
    assert!(
        refused >= REFUSED_FLOOR - OPEN_TO_GUESTS.len(),
        "live guest: only {} routes answered 401 without credentials and a guest refusal to \
         the guest",
        refused
    );

    // The listed routes, asked for what the guest really has
    let requests = own_requests(
        &server.id,
        channel.id(),
        &message,
        &role.id,
        &walker_user.id,
    );
    for (index, own) in requests.iter().enumerate() {
        assert!(
            open.contains(&shape(own.method, own.template)),
            "{} {}: not a row of OPEN_TO_GUESTS",
            own.method,
            own.template
        );

        // 10.66.0.1 onwards
        let address = Ipv4Addr::from(0x0A42_0001 + index as u32);
        let session = fresh_session(&harness, &walker).await;
        let answer = send_body(
            &harness,
            &own.probe(),
            address,
            Some(&session.token),
            own.body,
        )
        .await;
        assert!(
            (200..300).contains(&answer.status),
            "{} {}: the guest asked for {} and got {:?}",
            own.method,
            own.template,
            own.path,
            answer
        );
    }

    // The call join, asked about real channels of the guest's server. A
    // guest may join one kind only: an Open voice channel with guests
    // turned on. There the join gets as far as picking a voice server, and
    // the test setup has none (400 `UnknownNode`); every refusal comes
    // before that. The settings are stored straight on the channels: a
    // stored mode is obeyed whatever the switch for setting one says.
    let automatic = harness.new_voice_channel(&server).await;
    let encrypted_only = harness
        .new_voice_channel_with(&server, Some(v0::VoiceE2eeMode::EncryptedOnly), None)
        .await;
    let open_without_guests = harness
        .new_voice_channel_with(&server, Some(v0::VoiceE2eeMode::Open), None)
        .await;
    let open_to_guests = harness.new_guest_voice_channel(&server).await;
    let joins: [(&str, &str, Option<(u16, &str)>); 5] = [
        // Not a voice channel: refused, with whatever the route says first
        ("the text channel", channel.id(), None),
        (
            "an Automatic voice channel",
            automatic.id(),
            Some((403, "GuestCallEncrypted")),
        ),
        (
            "an Encrypted only voice channel",
            encrypted_only.id(),
            Some((403, "GuestCallEncrypted")),
        ),
        (
            "an Open voice channel with guests off",
            open_without_guests.id(),
            Some((403, "GuestNotAllowed")),
        ),
        (
            "an Open voice channel with guests on",
            open_to_guests.id(),
            Some((400, "UnknownNode")),
        ),
    ];
    for (index, (what, id, expected)) in joins.iter().enumerate() {
        let own = Own::new(
            Method::Post,
            "/channels/<target>/join_call",
            format!("/channels/{}/join_call", id),
        );
        assert!(
            open.contains(&shape(own.method, own.template)),
            "{} {}: not a row of OPEN_TO_GUESTS",
            own.method,
            own.template
        );

        // 10.68.0.1 onwards
        let address = Ipv4Addr::from(0x0A44_0001 + index as u32);
        let session = fresh_session(&harness, &walker).await;
        let answer = send(&harness, &own.probe(), address, Some(&session.token)).await;
        let as_expected = match expected {
            Some((status, kind)) => answer.status == *status && answer.kind == *kind,
            None => {
                (400..500).contains(&answer.status)
                    && answer.status != 401
                    && !answer.is_rate_limited()
                    && answer.kind != "UnknownNode"
            }
        };
        assert!(
            as_expected,
            "{} {}: the guest asked to join {} and got {:?}",
            own.method,
            own.template,
            what,
            answer
        );
    }

    // The walker was never sent to a route that removes its caller with
    // ids of its own, and nothing else may have removed it
    let still = db.fetch_user(&walker_user.id).await.expect("the walker");
    assert!(
        still.is_guest() && !still.guest_expired(),
        "the walker is no longer a live guest after the walk"
    );
    db.fetch_member(&server.id, &walker_user.id)
        .await
        .expect("the walker is still a member of its server");

    // The two routes that remove their caller, each as a guest of its own:
    // the route answers a success, and the token is dead afterwards
    let removing = [
        Own::new(
            Method::Post,
            "/auth/session/logout",
            "/auth/session/logout".to_string(),
        ),
        Own::new(
            Method::Delete,
            "/servers/<target>",
            format!("/servers/{}", server.id),
        ),
    ];
    assert_eq!(removing.len(), REMOVES_CALLER.len());
    for (index, own) in removing.iter().enumerate() {
        assert!(
            REMOVES_CALLER
                .iter()
                .any(|(method, path)| *method == own.method && *path == own.template),
            "{} {}: not a row of REMOVES_CALLER",
            own.method,
            own.template
        );

        // 10.67.0.1 onwards, two addresses per route
        let address = 0x0A43_0001 + 2 * index as u32;
        let session = another_guest(&harness, &server, &mut made).await;
        let answer = send(
            &harness,
            &own.probe(),
            Ipv4Addr::from(address),
            Some(&session.token),
        )
        .await;
        assert!(
            (200..300).contains(&answer.status),
            "{} {}: a guest of its own got {:?}",
            own.method,
            own.template,
            answer
        );

        let after = send(
            &harness,
            &Probe::named(Method::Get, "/users/@me"),
            Ipv4Addr::from(address + 1),
            Some(&session.token),
        )
        .await;
        assert_eq!(
            after.status, 401,
            "{} {}: the guest's token still got {:?} afterwards",
            own.method, own.template, after
        );
    }
    db.fetch_server(&server.id)
        .await
        .expect("a guest that leaves does not delete the server");

    // No guest made here is in the Welcome server, whatever it was sent to
    assert!(
        made.len() >= 1 + 2 * REMOVES_CALLER.len(),
        "only {} guests were made",
        made.len()
    );
    db.fetch_server(&welcome_id)
        .await
        .expect("the Welcome server is still there");
    for guest in &made {
        assert!(
            db.fetch_member(&welcome_id, guest).await.is_err(),
            "guest {} is a member of the Welcome server",
            guest
        );
    }
}

#[test]
fn the_open_routes_are_the_files_the_scan_lists() {
    // By route here, by file there: the same allowlist
    let walked: BTreeSet<&str> = OPEN_TO_GUESTS.iter().map(|(_, _, file)| *file).collect();
    let scanned: BTreeSet<&str> = GUEST_ROUTES.iter().map(|(file, _)| *file).collect();
    assert_eq!(
        walked, scanned,
        "OPEN_TO_GUESTS (left) and GUEST_ROUTES (right) list different route files"
    );

    // No route listed twice, under whatever names its segments have
    let open = open_shapes();
    assert_eq!(
        open.len(),
        OPEN_TO_GUESTS.len(),
        "OPEN_TO_GUESTS lists a route twice"
    );

    // Only an open route can remove the guest that calls it, and a route
    // is not both open and named as closed
    for (method, path) in REMOVES_CALLER {
        assert!(
            open.contains(&shape(*method, path)),
            "{} {}: in REMOVES_CALLER and not in OPEN_TO_GUESTS",
            method,
            path
        );
    }
    for (method, path, why) in CLOSED_TO_GUESTS {
        assert!(
            !open.contains(&shape(*method, path)),
            "{} {}: in both OPEN_TO_GUESTS and CLOSED_TO_GUESTS",
            method,
            path
        );
        assert!(!why.trim().is_empty(), "{} {}: no reason", method, path);
    }

    // The two routes of `channels/poll_fetch.rs`: one open, one named closed
    let bulk = shape(Method::Post, "/channels/<target>/polls/fetch");
    assert!(open.contains(&shape(Method::Get, "/channels/<a>/polls/<b>")));
    assert!(CLOSED_TO_GUESTS
        .iter()
        .any(|(method, path, _)| shape(*method, path) == bulk));

    // The call join is open, and the rest of a call is named closed: the
    // screen leg in the file beside it, call group creation, and the
    // member edit that moves a seat
    assert!(
        open.contains(&shape(Method::Post, "/channels/<target>/join_call")),
        "the call join is not in OPEN_TO_GUESTS"
    );
    for (method, path) in [
        (Method::Post, "/channels/<target>/screen_leg"),
        (Method::Post, "/mls/groups"),
        (Method::Patch, "/servers/<server>/members/<member>"),
    ] {
        let key = shape(method, path);
        assert!(
            CLOSED_TO_GUESTS
                .iter()
                .any(|(method, path, _)| shape(*method, path) == key),
            "{}: not named in CLOSED_TO_GUESTS",
            key
        );
    }
}

#[test]
fn a_route_key_ignores_segment_names_and_stray_slashes() {
    assert_eq!(
        shape(Method::Get, "/servers/<server_id>/members/<member_id>"),
        "GET /servers/<>/members/<>"
    );
    assert_eq!(
        shape(Method::Get, "/servers/<target>/members/<member>"),
        shape(Method::Get, "/servers/<server_id>/members/<member_id>")
    );
    assert_eq!(shape(Method::Post, "/auth/guest/"), "POST /auth/guest");
    assert_eq!(shape(Method::Post, "//auth//guest"), "POST /auth/guest");
    assert_eq!(shape(Method::Get, "/"), "GET ");

    // The method and the fixed segments still tell routes apart
    assert_ne!(
        shape(Method::Get, "/channels/<target>/polls/<poll_id>"),
        shape(Method::Post, "/channels/<target>/polls/<poll_id>")
    );
    assert_ne!(
        shape(Method::Post, "/channels/<target>/polls/fetch"),
        shape(Method::Post, "/channels/<target>/polls/<poll_id>")
    );
}

#[test]
fn the_live_guest_rule_tells_an_open_route_from_a_closed_one() {
    fn answer(status: u16, kind: &str) -> Answer {
        Answer {
            status,
            kind: kind.to_string(),
        }
    }
    fn row(anonymous: Answer, guest: Answer) -> Row {
        Row {
            label: "GET /somewhere".to_string(),
            anonymous,
            guest,
            ordinary: None,
        }
    }

    // An open route: whatever the route itself answers, a refusal of its
    // own included
    for guest in [
        answer(200, ""),
        answer(204, ""),
        answer(404, "NotFound"),
        answer(422, ""),
        answer(400, "FailedValidation"),
        answer(403, "MissingPermission"),
    ] {
        let probed = row(answer(401, ""), guest);
        assert_eq!(live_guest_problem(&probed, true), None, "{:?}", probed);
    }
    let answers_for_itself = row(answer(401, "InvalidSession"), answer(200, ""));
    assert_eq!(live_guest_problem(&answers_for_itself, true), None);

    // An open route that did not let the guest in, or failed
    for guest in [
        answer(403, "GuestNotAllowed"),
        answer(403, "GuestsDisabled"),
        answer(401, ""),
        answer(401, "InvalidSession"),
        answer(500, "InternalError"),
        answer(429, ""),
    ] {
        let probed = row(answer(401, ""), guest);
        assert!(live_guest_problem(&probed, true).is_some(), "{:?}", probed);
    }
    // A row for a route that takes no session
    assert!(live_guest_problem(&row(answer(200, ""), answer(200, "")), true).is_some());

    // Any other route: refused as a guest, or the token made no difference
    for passing in [
        row(answer(401, ""), answer(403, "GuestNotAllowed")),
        row(answer(200, ""), answer(200, "")),
        row(answer(404, "NotFound"), answer(404, "NotFound")),
        row(answer(422, ""), answer(422, "")),
        row(answer(401, ""), answer(401, "")),
    ] {
        assert_eq!(live_guest_problem(&passing, false), None, "{:?}", passing);
    }
    for failing in [
        // Let in
        row(answer(401, ""), answer(200, "")),
        row(answer(401, ""), answer(204, "")),
        // Past the guard, to a route that then found nothing or refused
        row(answer(401, ""), answer(404, "NotFound")),
        row(answer(401, ""), answer(403, "MissingPermission")),
        row(answer(401, ""), answer(422, "")),
        // A 403 that names no guest refusal
        row(answer(401, ""), answer(403, "")),
        // A failure only the guest got
        row(answer(401, ""), answer(500, "InternalError")),
        // A different answer on a route without a session guard
        row(answer(200, ""), answer(404, "NotFound")),
        // Rate limited, whoever it was
        row(answer(429, ""), answer(429, "")),
        row(answer(401, ""), answer(429, "")),
    ] {
        assert!(
            live_guest_problem(&failing, false).is_some(),
            "{:?}",
            failing
        );
    }

    // The tables are checked against what was walked
    let walked = |skip: Option<&str>| -> Vec<(String, Row)> {
        let mut rows: Vec<(String, Row)> = OPEN_TO_GUESTS
            .iter()
            .map(|(method, path, _)| {
                (
                    shape(*method, path),
                    row(answer(401, ""), answer(404, "NotFound")),
                )
            })
            .collect();
        rows.extend(CLOSED_TO_GUESTS.iter().map(|(method, path, _)| {
            (
                shape(*method, path),
                row(answer(401, ""), answer(403, "GuestNotAllowed")),
            )
        }));
        rows.retain(|(key, _)| Some(key.as_str()) != skip);
        rows
    };
    let clean = live_guest_offenders(&walked(None));
    assert!(clean.is_empty(), "{:#?}", clean);

    // A listed route that is not mounted, and one mounted twice
    let unmounted = live_guest_offenders(&walked(Some("GET /users/@me")));
    assert_eq!(unmounted.len(), 1, "{:#?}", unmounted);
    assert!(
        unmounted[0].contains("0 mounted routes"),
        "{:#?}",
        unmounted
    );
    let mut twice = walked(None);
    twice.push((
        "GET /users/@me".to_string(),
        row(answer(401, ""), answer(200, "")),
    ));
    let found = live_guest_offenders(&twice);
    assert_eq!(found.len(), 1, "{:#?}", found);
    assert!(found[0].contains("2 mounted routes"), "{:#?}", found);

    // The call join is a listed route like any other, so gone it is missed
    // as an open route. It was named as closed until guests could join
    // calls, and this was the example of a closed row that is gone.
    let gone = live_guest_offenders(&walked(Some("POST /channels/<>/join_call")));
    assert_eq!(gone.len(), 1, "{:#?}", gone);
    assert!(gone[0].contains("OPEN_TO_GUESTS row"), "{:#?}", gone);
    assert!(gone[0].contains("0 mounted routes"), "{:#?}", gone);

    // A route named as closed that is gone, and one that let the guest in
    let gone = live_guest_offenders(&walked(Some("GET /channels/<>/threads")));
    assert_eq!(gone.len(), 1, "{:#?}", gone);
    assert!(gone[0].contains("CLOSED_TO_GUESTS row"), "{:#?}", gone);
    let mut opened = walked(Some("POST /channels/<>/polls/fetch"));
    opened.push((
        "POST /channels/<>/polls/fetch".to_string(),
        row(answer(401, ""), answer(404, "NotFound")),
    ));
    let found = live_guest_offenders(&opened);
    // Once by the rule for a route that is not listed, once by name
    assert_eq!(found.len(), 2, "{:#?}", found);
    assert!(
        found
            .iter()
            .any(|problem| problem.contains("must stay closed to guests")),
        "{:#?}",
        found
    );
}
