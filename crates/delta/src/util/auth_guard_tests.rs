//! The rocket `Session` and `User` guards on a bare Rocket, with no route
//! logic behind them.
//!
//! These pin the 401/200 contract around the credential-lookup change: a
//! missing or unknown credential is 401, a valid one is 200, and a session
//! whose user doc does not exist yet passes `Session` but not `User`. Every
//! case here behaves the same before and after the guard rewrite, so this is
//! a regression pin, not proof of the fix. The DB-error (500) half is covered
//! by `revolt-database`'s `auth_error` unit tests, since the test drivers
//! cannot fail on demand.
//!
//! The second half pins the guest rules end to end: `Session`, `User` and
//! `Account` refuse a guest with a 403 (never a 401, which signs the client
//! out, and never a 500), `RawSession` resolves a guest session like any
//! other, and `GuestOrUser` lets a guest through only while guest access is
//! switched on. There is no route that creates a guest, so the fixtures mark
//! a session row and a user row directly.
//!
//! A refused guard puts only its status on the wire: Rocket drops the guard's
//! error value and delta registers no catcher. Each guard therefore has two
//! probes. `/<guard>` takes the guard itself and shows the status a client
//! gets. `/why/<guard>` takes `Result<Guard, Error>`, which never fails, and
//! echoes the error type the guard refused with.

use iso8601_timestamp::{Duration, Timestamp};
use revolt_database::{
    Account, Bot, GuestInfo, GuestOrUser, PartialUser, RawSession, Session, User,
};
use revolt_result::Error;
use rocket::http::{Header, Status};
use rocket::local::asynchronous::Client;

use crate::util::test::TestHarness;

#[rocket::get("/session")]
fn probe_session(_s: Session) -> &'static str {
    "ok"
}

#[rocket::get("/user")]
fn probe_user(_u: User) -> &'static str {
    "ok"
}

#[rocket::get("/account")]
fn probe_account(_a: Account) -> &'static str {
    "ok"
}

#[rocket::get("/raw")]
fn probe_raw(_s: RawSession) -> &'static str {
    "ok"
}

#[rocket::get("/guest_or_user")]
fn probe_guest_or_user(_u: GuestOrUser) -> &'static str {
    "ok"
}

/// "ok" for a guard that let the request through, else the name of the error
/// type it refused with.
fn why<T>(guard: Result<T, Error>) -> String {
    match guard {
        Ok(_) => "ok".to_string(),
        Err(error) => format!("{:?}", error.error_type),
    }
}

#[rocket::get("/why/session")]
fn why_session(guard: Result<Session, Error>) -> String {
    why(guard)
}

#[rocket::get("/why/user")]
fn why_user(guard: Result<User, Error>) -> String {
    why(guard)
}

#[rocket::get("/why/account")]
fn why_account(guard: Result<Account, Error>) -> String {
    why(guard)
}

#[rocket::get("/why/raw")]
fn why_raw(guard: Result<RawSession, Error>) -> String {
    why(guard)
}

#[rocket::get("/why/guest_or_user")]
fn why_guest_or_user(guard: Result<GuestOrUser, Error>) -> String {
    why(guard)
}

async fn probe_client(harness: &TestHarness) -> Client {
    let rocket = rocket::build().manage(harness.db.clone()).mount(
        "/",
        rocket::routes![
            probe_session,
            probe_user,
            probe_account,
            probe_raw,
            probe_guest_or_user,
            why_session,
            why_user,
            why_account,
            why_raw,
            why_guest_or_user
        ],
    );
    Client::tracked(rocket).await.expect("probe rocket")
}

/// GET `path` with the given `(name, value)` headers.
async fn probe(client: &Client, path: &str, headers: &[(&str, &str)]) -> (Status, String) {
    let mut request = client.get(path.to_string());
    for (name, value) in headers {
        request = request.header(Header::new(name.to_string(), value.to_string()));
    }

    let response = request.dispatch().await;
    let status = response.status();
    (status, response.into_string().await.unwrap_or_default())
}

/// A token in the same shape as a real one that matches nothing.
fn unknown_token() -> String {
    format!(
        "{}{}",
        TestHarness::rand_string(),
        TestHarness::rand_string()
    )
}

#[test]
fn auth_guard_unknown_session_token_is_401() {
    crate::util::test::rt().block_on(auth_guard_unknown_session_token_is_401_case())
}

async fn auth_guard_unknown_session_token_is_401_case() {
    let harness = TestHarness::new().await;
    let client = probe_client(&harness).await;
    let token = unknown_token();

    let (status, _) = probe(&client, "/session", &[("x-session-token", token.as_str())]).await;
    assert_eq!(
        status,
        Status::Unauthorized,
        "unknown session token, Session"
    );

    let (status, _) = probe(&client, "/user", &[("x-session-token", token.as_str())]).await;
    assert_eq!(status, Status::Unauthorized, "unknown session token, User");
}

#[test]
fn auth_guard_unknown_bot_token_is_401() {
    crate::util::test::rt().block_on(auth_guard_unknown_bot_token_is_401_case())
}

async fn auth_guard_unknown_bot_token_is_401_case() {
    let harness = TestHarness::new().await;
    let client = probe_client(&harness).await;
    let token = unknown_token();

    let (status, _) = probe(&client, "/user", &[("x-bot-token", token.as_str())]).await;
    assert_eq!(status, Status::Unauthorized, "unknown bot token, User");
}

#[test]
fn auth_guard_no_header_is_401() {
    crate::util::test::rt().block_on(auth_guard_no_header_is_401_case())
}

async fn auth_guard_no_header_is_401_case() {
    let harness = TestHarness::new().await;
    let client = probe_client(&harness).await;

    // `MissingHeaders`, carried with a 401 status
    let (status, _) = probe(&client, "/session", &[]).await;
    assert_eq!(status, Status::Unauthorized, "no header, Session");

    let (status, _) = probe(&client, "/user", &[]).await;
    assert_eq!(status, Status::Unauthorized, "no header, User");
}

#[test]
fn auth_guard_valid_session_is_200() {
    crate::util::test::rt().block_on(auth_guard_valid_session_is_200_case())
}

async fn auth_guard_valid_session_is_200_case() {
    let harness = TestHarness::new().await;
    let (_, session, _) = harness.new_user().await;
    let client = probe_client(&harness).await;
    let headers = [("x-session-token", session.token.as_str())];

    let (status, body) = probe(&client, "/session", &headers).await;
    assert_eq!((status, body.as_str()), (Status::Ok, "ok"), "Session");

    let (status, body) = probe(&client, "/user", &headers).await;
    assert_eq!((status, body.as_str()), (Status::Ok, "ok"), "User");
}

#[test]
fn auth_guard_session_without_user_passes_session_only() {
    crate::util::test::rt().block_on(auth_guard_session_without_user_passes_session_only_case())
}

/// An account and session with no user doc yet, as right after signup.
async fn auth_guard_session_without_user_passes_session_only_case() {
    let harness = TestHarness::new().await;
    let id = ulid::Ulid::new().to_string();
    let (_, session) = harness.account_from_user(id).await;
    let client = probe_client(&harness).await;
    let headers = [("x-session-token", session.token.as_str())];

    let (status, body) = probe(&client, "/session", &headers).await;
    assert_eq!(
        (status, body.as_str()),
        (Status::Ok, "ok"),
        "a session with no user is still a session"
    );

    let (status, _) = probe(&client, "/user", &headers).await;
    assert_eq!(
        status,
        Status::Unauthorized,
        "a session with no user doc, User"
    );
}

#[test]
fn auth_guard_valid_bot_token_is_200() {
    crate::util::test::rt().block_on(auth_guard_valid_bot_token_is_200_case())
}

async fn auth_guard_valid_bot_token_is_200_case() {
    let harness = TestHarness::new().await;
    let (_, _, owner) = harness.new_user().await;
    let (bot, _) = Bot::create(&harness.db, TestHarness::rand_string(), &owner, None)
        .await
        .expect("`Bot`");
    let client = probe_client(&harness).await;

    let (status, body) = probe(&client, "/user", &[("x-bot-token", bot.token.as_str())]).await;
    assert_eq!(
        (status, body.as_str()),
        (Status::Ok, "ok"),
        "bot token, User"
    );
}

/// Assert what the guard named `guard` ("session", "user", "account", "raw"
/// or "guest_or_user") answers: the status a client gets, and the error type
/// the guard refused with ("ok" when it let the request through).
async fn assert_answer(
    client: &Client,
    guard: &str,
    headers: &[(&str, &str)],
    status: Status,
    error_type: &str,
    case: &str,
) {
    let (seen_status, _) = probe(client, &format!("/{}", guard), headers).await;
    let (why_status, seen_type) = probe(client, &format!("/why/{}", guard), headers).await;

    // The `Result` probe never refuses; anything else here is a broken probe
    assert_eq!(why_status, Status::Ok, "{}: the /why/{} probe", case, guard);
    assert_eq!(
        (seen_status, seen_type.as_str()),
        (status, error_type),
        "{}: {}",
        case,
        guard
    );
}

fn in_an_hour() -> Timestamp {
    Timestamp::now_utc()
        .checked_add(Duration::hours(1))
        .unwrap()
}

fn an_hour_ago() -> Timestamp {
    Timestamp::now_utc()
        .checked_sub(Duration::hours(1))
        .unwrap()
}

/// A user and its session, with the guest mark put on the session row
/// (`session_guest`), on the user row (`user_guest`, the guest's expiry), on
/// both or on neither. Returns the session as stored.
///
/// The session is created while the user is still ordinary: signing in is
/// refused for a guest user, and nothing creates a guest yet.
async fn marked_session(
    harness: &TestHarness,
    session_guest: bool,
    user_guest: Option<Timestamp>,
) -> Session {
    let (_, mut session, mut user) = harness.new_user().await;

    if let Some(expires_at) = user_guest {
        user.update(
            &harness.db,
            PartialUser {
                guest: Some(GuestInfo {
                    expires_at,
                    server: ulid::Ulid::new().to_string(),
                    upgrading: None,
                }),
                ..Default::default()
            },
            vec![],
        )
        .await
        .expect("the guest mark on the user");
    }

    if session_guest {
        session.guest = true;
        harness
            .db
            .save_session(&session)
            .await
            .expect("the guest mark on the session");
    }

    // Read both rows back, so a mark the driver dropped fails here and not
    // as a confusing guard answer
    let stored = harness
        .db
        .fetch_session_by_token(&session.token)
        .await
        .expect("`Session`");
    assert_eq!(stored.guest, session_guest, "the stored session mark");
    assert_eq!(
        harness
            .db
            .fetch_user(&user.id)
            .await
            .expect("`User`")
            .is_guest(),
        user_guest.is_some(),
        "the stored user mark"
    );

    stored
}

/// Whether guest access is switched on in this process
async fn guests_enabled() -> bool {
    revolt_config::config().await.features.guests.enabled
}

/// The cases that expect `GuestsDisabled` rely on guest access being off, as
/// it is by default. Say so plainly if this process has it on (a local config
/// override, or a test's `overwrite_config` under a plain `cargo test`, where
/// every test shares one process).
async fn assert_guests_are_off() {
    assert!(
        !guests_enabled().await,
        "these cases need `[features.guests] enabled = false`, the default"
    );
}

#[test]
fn auth_guard_ordinary_user_passes_every_guard() {
    crate::util::test::rt().block_on(auth_guard_ordinary_user_passes_every_guard_case())
}

/// The control: nothing changed for an existing account.
async fn auth_guard_ordinary_user_passes_every_guard_case() {
    let harness = TestHarness::new().await;
    let session = marked_session(&harness, false, None).await;
    let client = probe_client(&harness).await;
    let headers = [("x-session-token", session.token.as_str())];
    let case = "an ordinary user";

    for guard in ["session", "user", "account", "raw", "guest_or_user"] {
        assert_answer(&client, guard, &headers, Status::Ok, "ok", case).await;
    }
}

#[test]
fn auth_guard_guest_is_refused_with_403() {
    crate::util::test::rt().block_on(auth_guard_guest_is_refused_with_403_case())
}

/// A well-formed guest (both marks, not expired) while guest access is off.
async fn auth_guard_guest_is_refused_with_403_case() {
    let harness = TestHarness::new().await;
    assert_guests_are_off().await;
    let session = marked_session(&harness, true, Some(in_an_hour())).await;
    let client = probe_client(&harness).await;
    let headers = [("x-session-token", session.token.as_str())];
    let case = "a guest, guest access off";
    let refused = Status::Forbidden;

    // A 403, not a 401 (which signs the client out) and not a 500
    for guard in ["session", "user", "account"] {
        assert_answer(&client, guard, &headers, refused, "GuestNotAllowed", case).await;
    }

    // The lookup under the guards does not judge the session
    assert_answer(&client, "raw", &headers, Status::Ok, "ok", case).await;

    // The one guard that takes guests refuses them all while the switch is off
    let guard = "guest_or_user";
    assert_answer(&client, guard, &headers, refused, "GuestsDisabled", case).await;
}

#[test]
fn auth_guard_half_marked_guest_is_refused_with_403() {
    crate::util::test::rt().block_on(auth_guard_half_marked_guest_is_refused_with_403_case())
}

/// One mark without the other, in both directions, while guest access is off.
async fn auth_guard_half_marked_guest_is_refused_with_403_case() {
    let harness = TestHarness::new().await;
    assert_guests_are_off().await;
    let client = probe_client(&harness).await;
    let refused = Status::Forbidden;

    // A guest session that belongs to an ordinary user
    let session = marked_session(&harness, true, None).await;
    let headers = [("x-session-token", session.token.as_str())];
    let case = "a guest session of an ordinary user, guest access off";

    for guard in ["session", "user", "account"] {
        assert_answer(&client, guard, &headers, refused, "GuestNotAllowed", case).await;
    }
    assert_answer(&client, "raw", &headers, Status::Ok, "ok", case).await;
    let guard = "guest_or_user";
    assert_answer(&client, guard, &headers, refused, "GuestsDisabled", case).await;

    // An ordinary session that belongs to a guest user. `Session` and
    // `Account` never load the user row, so only the guards that do are
    // pinned here.
    let session = marked_session(&harness, false, Some(in_an_hour())).await;
    let headers = [("x-session-token", session.token.as_str())];
    let case = "an ordinary session of a guest user, guest access off";

    assert_answer(&client, "user", &headers, refused, "GuestNotAllowed", case).await;
    assert_answer(&client, "raw", &headers, Status::Ok, "ok", case).await;
    let guard = "guest_or_user";
    assert_answer(&client, guard, &headers, refused, "GuestsDisabled", case).await;
}

#[test]
fn auth_guard_guest_access_on() {
    crate::util::test::rt().block_on(async {
        // Once per process and before the harness reads the config, so this
        // needs nextest (one process per test). Every case that needs the
        // switch on is in this one test for that reason.
        revolt_config::overwrite_config(|settings| {
            settings.features.guests.enabled = true;
        })
        .await;
        auth_guard_guest_access_on_case().await
    })
}

/// With guest access switched on (nextest only: the override is per process).
async fn auth_guard_guest_access_on_case() {
    let harness = TestHarness::new().await;
    assert!(guests_enabled().await, "the override did not take");
    let client = probe_client(&harness).await;
    let refused = Status::Forbidden;
    let guard = "guest_or_user";

    // A live guest passes the guard that takes guests, and only that one
    let session = marked_session(&harness, true, Some(in_an_hour())).await;
    let headers = [("x-session-token", session.token.as_str())];
    let case = "a live guest, guest access on";

    assert_answer(&client, guard, &headers, Status::Ok, "ok", case).await;
    assert_answer(&client, "raw", &headers, Status::Ok, "ok", case).await;
    for other in ["session", "user", "account"] {
        assert_answer(&client, other, &headers, refused, "GuestNotAllowed", case).await;
    }

    // A guest that has run out of time: the one 401, so the client signs out
    let session = marked_session(&harness, true, Some(an_hour_ago())).await;
    let headers = [("x-session-token", session.token.as_str())];
    let case = "an expired guest, guest access on";
    let expired = Status::Unauthorized;

    assert_answer(&client, guard, &headers, expired, "InvalidSession", case).await;
    assert_answer(&client, "user", &headers, refused, "GuestNotAllowed", case).await;

    // One mark without the other is not a guest, in either direction
    let session = marked_session(&harness, true, None).await;
    let headers = [("x-session-token", session.token.as_str())];
    let case = "a guest session of an ordinary user, guest access on";

    assert_answer(&client, guard, &headers, refused, "GuestNotAllowed", case).await;
    assert_answer(&client, "user", &headers, refused, "GuestNotAllowed", case).await;

    let session = marked_session(&harness, false, Some(in_an_hour())).await;
    let headers = [("x-session-token", session.token.as_str())];
    let case = "an ordinary session of a guest user, guest access on";

    assert_answer(&client, guard, &headers, refused, "GuestNotAllowed", case).await;
    assert_answer(&client, "user", &headers, refused, "GuestNotAllowed", case).await;

    // And an ordinary user is unaffected by the switch
    let session = marked_session(&harness, false, None).await;
    let headers = [("x-session-token", session.token.as_str())];
    let case = "an ordinary user, guest access on";

    for each in ["session", "user", "account", "raw", "guest_or_user"] {
        assert_answer(&client, each, &headers, Status::Ok, "ok", case).await;
    }
}

#[test]
fn auth_guard_bot_token_is_unchanged() {
    crate::util::test::rt().block_on(auth_guard_bot_token_is_unchanged_case())
}

/// A bot token works where it always did, and on the guard that takes
/// guests; the session guards still do not read it.
async fn auth_guard_bot_token_is_unchanged_case() {
    let harness = TestHarness::new().await;
    let (_, _, owner) = harness.new_user().await;
    let (bot, _) = Bot::create(&harness.db, TestHarness::rand_string(), &owner, None)
        .await
        .expect("`Bot`");
    let client = probe_client(&harness).await;
    let headers = [("x-bot-token", bot.token.as_str())];
    let case = "a bot token";
    let missing = Status::Unauthorized;

    for guard in ["user", "guest_or_user"] {
        assert_answer(&client, guard, &headers, Status::Ok, "ok", case).await;
    }

    for guard in ["session", "account", "raw"] {
        assert_answer(&client, guard, &headers, missing, "MissingHeaders", case).await;
    }
}
