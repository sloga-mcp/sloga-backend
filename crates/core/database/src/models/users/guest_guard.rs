//! The one request guard that lets a guest account through.
//!
//! Every other guard (`User`, `Session`, `Account`) refuses a guest, so a
//! guest token is useless on a route unless that route opts in by taking
//! [`GuestOrUser`] instead of `User`.
use std::ops::Deref;

use revolt_okapi::openapi3::{SecurityScheme, SecuritySchemeData};
use revolt_result::{note_guard_refusal, Error, ErrorType};
use revolt_rocket_okapi::{
    gen::OpenApiGenerator,
    request::{OpenApiFromRequest, RequestHeaderInput},
};
use rocket::{
    http::Status,
    request::{FromRequest, Outcome, Request},
};

use crate::{credential_error_status, credential_lookup_error, Database, RawSession, User};

/// An authenticated user who may be a guest
///
/// This is the ONLY guard that lets a guest through. A route opts in by
/// taking `GuestOrUser` where it would otherwise take `User`, and every route
/// file that does so must be listed, with the reason, in the table of the scan
/// test in delta (`crates/delta/src/routes/guest_scan_tests.rs`). That test
/// fails for a route file that uses this guard without being listed.
///
/// What it accepts:
/// - a bot, exactly as the `User` guard does;
/// - an ordinary user on an ordinary session, exactly as the `User` guard does;
/// - a guest, only while guest access is switched on, only when both the
///   session and the user row carry the guest mark, and only until the guest
///   expires.
///
/// Passing this guard says who is calling and nothing more. A route that
/// takes it still has to check what a guest may do there.
///
/// Rocket answers a failed guard with a page of its own, so a refusal is
/// noted on the request first: the 403 catcher then tells the client which
/// guest refusal it was. Nothing else is kept by the note, so a guest whose
/// time has run out still gets a plain 401.
#[derive(Debug, Clone)]
pub struct GuestOrUser(pub User);

impl Deref for GuestOrUser {
    type Target = User;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Why a request was turned away: the HTTP status and the error body
type Refusal = (Status, Error);

/// What the guard resolved to, kept once per request
///
/// A type of its own, so it can never be confused with the
/// `Result<User, Error>` the `User` guard keeps in the same request cache.
struct GuestOrUserOutcome(Result<User, Refusal>);

/// Decide whether an authenticated session may pass, from the guest marks
///
/// `session_guest` is the mark on the session and `user_guest` the mark on
/// the user row. The order of the checks is deliberate:
/// 1. neither mark: an ordinary user, nothing here applies;
/// 2. guest access switched off: every marked request is refused, even a
///    well-formed guest;
/// 3. only one of the two marks: refused, because a guest is only ever
///    created with both, so a half-marked pair is not a state to trust;
/// 4. the guest has run out of time: the session is dead (the one case
///    answered with a 401, so the client signs out).
fn guest_verdict(
    session_guest: bool,
    user_guest: bool,
    guest_expired: bool,
    guests_enabled: bool,
) -> Result<(), Refusal> {
    if !session_guest && !user_guest {
        return Ok(());
    }

    if !guests_enabled {
        return Err((Status::Forbidden, create_error!(GuestsDisabled)));
    }

    if !(session_guest && user_guest) {
        return Err((Status::Forbidden, create_error!(GuestNotAllowed)));
    }

    if guest_expired {
        return Err((Status::Unauthorized, create_error!(InvalidSession)));
    }

    Ok(())
}

/// A failed credential lookup: 401 when nothing was found, 500 when the
/// database failed (a 401 would sign the client out)
fn lookup_refusal(error: Error) -> Refusal {
    let error = credential_lookup_error(error);
    (credential_error_status(&error), error)
}

/// Work out who is calling, or why they are refused
async fn resolve(request: &Request<'_>) -> Result<User, Refusal> {
    let db = request.rocket().state::<Database>().expect("`Database`");

    let header_bot_token = request
        .headers()
        .get("x-bot-token")
        .next()
        .map(|x| x.to_string());

    if let Some(bot_token) = header_bot_token {
        let bot = db
            .fetch_bot_by_token(&bot_token)
            .await
            .map_err(lookup_refusal)?;

        let user = db.fetch_user(&bot.id).await.map_err(lookup_refusal)?;

        // A bot is never a guest. Should the two ever meet on one row, the
        // guest rule wins, whether or not guest access is switched on.
        if user.is_guest() {
            return Err((Status::Forbidden, create_error!(GuestNotAllowed)));
        }

        return Ok(user);
    }

    let session = match request.guard::<RawSession>().await {
        Outcome::Success(RawSession(session)) => session,
        // No credential at all: 401 InvalidSession, the `User` guard's answer
        Outcome::Error((_, error)) if matches!(error.error_type, ErrorType::MissingHeaders) => {
            return Err((Status::Unauthorized, create_error!(InvalidSession)));
        }
        // The session lookup has already classified this error
        Outcome::Error(refusal) => return Err(refusal),
        // Unreachable today: the session lookup never forwards
        Outcome::Forward(_) => {
            return Err((Status::Unauthorized, create_error!(InvalidSession)));
        }
    };

    let user = db
        .fetch_user(&session.user_id)
        .await
        .map_err(lookup_refusal)?;

    // The switch is only read for a request that carries a guest mark, so an
    // ordinary user takes the same path whatever it is set to.
    let marked = session.guest || user.is_guest();
    let guests_enabled = marked && revolt_config::config().await.features.guests.enabled;

    guest_verdict(
        session.guest,
        user.is_guest(),
        user.guest_expired(),
        guests_enabled,
    )?;

    Ok(user)
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for GuestOrUser {
    type Error = Error;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let outcome: &GuestOrUserOutcome = request
            .local_cache_async(async { GuestOrUserOutcome(resolve(request).await) })
            .await;

        match &outcome.0 {
            Ok(user) => Outcome::Success(GuestOrUser(user.clone())),
            Err((status, error)) => {
                note_guard_refusal(request, error);
                Outcome::Error((*status, error.clone()))
            }
        }
    }
}

impl OpenApiFromRequest<'_> for GuestOrUser {
    fn from_request_input(
        _gen: &mut OpenApiGenerator,
        _name: String,
        _required: bool,
    ) -> revolt_rocket_okapi::Result<RequestHeaderInput> {
        let mut requirements = schemars::Map::new();
        requirements.insert("Session Token".to_owned(), vec![]);

        Ok(RequestHeaderInput::Security(
            "Session Token".to_owned(),
            SecurityScheme {
                data: SecuritySchemeData::ApiKey {
                    name: "x-session-token".to_owned(),
                    location: "header".to_owned(),
                },
                description: Some("Used to authenticate as a user.".to_owned()),
                extensions: schemars::Map::new(),
            },
            requirements,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Expected {
        /// Let through
        Allowed,
        /// 403 `GuestsDisabled`
        GuestsDisabled,
        /// 403 `GuestNotAllowed`
        GuestNotAllowed,
        /// 401 `InvalidSession`
        Expired,
    }

    use Expected::*;

    /// (mark on the session, mark on the user, expired, feature on) -> answer
    ///
    /// All sixteen combinations, written out by hand rather than computed, so
    /// the table does not repeat the logic it is checking. A user row without
    /// the mark cannot really be expired; those rows are here to pin that the
    /// expiry flag never changes the answer for them.
    const TRUTH_TABLE: [(bool, bool, bool, bool, Expected); 16] = [
        // Neither mark: an ordinary user, whatever the switch says
        (false, false, false, false, Allowed),
        (false, false, false, true, Allowed),
        (false, false, true, false, Allowed),
        (false, false, true, true, Allowed),
        // Session marked, user not
        (true, false, false, false, GuestsDisabled),
        (true, false, false, true, GuestNotAllowed),
        (true, false, true, false, GuestsDisabled),
        (true, false, true, true, GuestNotAllowed),
        // User marked, session not
        (false, true, false, false, GuestsDisabled),
        (false, true, false, true, GuestNotAllowed),
        (false, true, true, false, GuestsDisabled),
        (false, true, true, true, GuestNotAllowed),
        // Both marks: a real guest
        (true, true, false, false, GuestsDisabled),
        (true, true, false, true, Allowed),
        (true, true, true, false, GuestsDisabled),
        (true, true, true, true, Expired),
    ];

    /// Turn a verdict into the table's vocabulary, checking that the status
    /// and the error type agree with each other
    fn observed(result: &Result<(), Refusal>) -> Expected {
        match result {
            Ok(()) => Allowed,
            Err((status, error)) => match error.error_type {
                ErrorType::GuestsDisabled => {
                    assert_eq!(*status, Status::Forbidden, "GuestsDisabled must be a 403");
                    GuestsDisabled
                }
                ErrorType::GuestNotAllowed => {
                    assert_eq!(*status, Status::Forbidden, "GuestNotAllowed must be a 403");
                    GuestNotAllowed
                }
                ErrorType::InvalidSession => {
                    assert_eq!(*status, Status::Unauthorized, "InvalidSession must be a 401");
                    Expired
                }
                _ => panic!("unexpected refusal: {status:?} {error:?}"),
            },
        }
    }

    #[test]
    fn truth_table_lists_every_combination_once() {
        let mut seen = std::collections::HashSet::new();
        for (session_guest, user_guest, guest_expired, guests_enabled, _) in TRUTH_TABLE {
            assert!(
                seen.insert((session_guest, user_guest, guest_expired, guests_enabled)),
                "listed twice: session={session_guest} user={user_guest} \
                 expired={guest_expired} enabled={guests_enabled}"
            );
        }
        assert_eq!(seen.len(), 16);
    }

    #[test]
    fn verdict_matches_the_truth_table() {
        for (session_guest, user_guest, guest_expired, guests_enabled, expected) in TRUTH_TABLE {
            let result = guest_verdict(session_guest, user_guest, guest_expired, guests_enabled);
            assert_eq!(
                observed(&result),
                expected,
                "session={session_guest} user={user_guest} expired={guest_expired} \
                 enabled={guests_enabled}: got {result:?}"
            );
        }
    }

    /// With the feature off, nothing carrying either mark gets through, and
    /// the answer is always 403 `GuestsDisabled`.
    #[test]
    fn feature_off_refuses_every_marked_request() {
        for session_guest in [false, true] {
            for user_guest in [false, true] {
                for guest_expired in [false, true] {
                    let result = guest_verdict(session_guest, user_guest, guest_expired, false);
                    if session_guest || user_guest {
                        match result {
                            Err((status, error)) => {
                                assert_eq!(status, Status::Forbidden);
                                assert!(
                                    matches!(error.error_type, ErrorType::GuestsDisabled),
                                    "expected GuestsDisabled, got {error:?}"
                                );
                            }
                            Ok(()) => panic!(
                                "let through with the feature off: session={session_guest} \
                                 user={user_guest} expired={guest_expired}"
                            ),
                        }
                    } else {
                        assert!(result.is_ok(), "an ordinary user was refused: {result:?}");
                    }
                }
            }
        }
    }

    /// One mark without the other is never enough, in either direction.
    #[test]
    fn a_single_mark_never_passes() {
        for guest_expired in [false, true] {
            for guests_enabled in [false, true] {
                assert!(guest_verdict(true, false, guest_expired, guests_enabled).is_err());
                assert!(guest_verdict(false, true, guest_expired, guests_enabled).is_err());
            }
        }
    }

    /// The only 401 is an expired guest with the feature on; every other
    /// refusal is a 403, which does not sign the client out.
    #[test]
    fn only_an_expired_guest_is_a_401() {
        for (session_guest, user_guest, guest_expired, guests_enabled, _) in TRUTH_TABLE {
            let result = guest_verdict(session_guest, user_guest, guest_expired, guests_enabled);
            let is_401 = matches!(&result, Err((status, _)) if *status == Status::Unauthorized);
            assert_eq!(
                is_401,
                session_guest && user_guest && guest_expired && guests_enabled,
                "session={session_guest} user={user_guest} expired={guest_expired} \
                 enabled={guests_enabled}: got {result:?}"
            );
        }
    }

    /// The events server decides with `guest_token_verdict`, which has no
    /// HTTP status. Fails if: the two ever disagree on who gets through, or
    /// on the reason given to one who does not.
    #[test]
    fn the_events_verdict_agrees_on_every_combination() {
        for (session_guest, user_guest, guest_expired, guests_enabled, expected) in TRUTH_TABLE {
            let here = guest_verdict(session_guest, user_guest, guest_expired, guests_enabled);
            let there = match crate::guest_token_verdict(
                session_guest,
                user_guest,
                guest_expired,
                guests_enabled,
            ) {
                Ok(()) => Allowed,
                Err(error) => match error.error_type {
                    ErrorType::GuestsDisabled => GuestsDisabled,
                    ErrorType::GuestNotAllowed => GuestNotAllowed,
                    ErrorType::InvalidSession => Expired,
                    _ => panic!("unexpected refusal from the events verdict: {error:?}"),
                },
            };

            assert_eq!(
                there, expected,
                "the events verdict: session={session_guest} user={user_guest} \
                 expired={guest_expired} enabled={guests_enabled}"
            );
            assert_eq!(
                observed(&here),
                there,
                "session={session_guest} user={user_guest} expired={guest_expired} \
                 enabled={guests_enabled}"
            );
        }
    }

    // What a refused guest is sent. The verdicts are covered above and in the
    // other guards' files; below, the three guards run on a small Rocket of
    // their own, with the 403 catcher the API server registers, and the
    // answer is read as a client would read it.
    use rocket::{
        http::{Accept, Header},
        local::asynchronous::Client,
    };

    use crate::Session;

    #[rocket::get("/session")]
    fn takes_session(_session: Session) -> &'static str {
        "in"
    }

    #[rocket::get("/user")]
    fn takes_user(_user: User) -> &'static str {
        "in"
    }

    #[rocket::get("/guest-or-user")]
    fn takes_guest_or_user(_user: GuestOrUser) -> &'static str {
        "in"
    }

    /// 2100-01-01
    fn far_future() -> iso8601_timestamp::Timestamp {
        iso8601_timestamp::Timestamp::UNIX_EPOCH
            .checked_add(iso8601_timestamp::Duration::milliseconds(4_102_444_800_000))
            .unwrap()
    }

    fn stored_user(id: &str, guest_until: Option<iso8601_timestamp::Timestamp>) -> User {
        User {
            id: id.to_string(),
            username: id.to_string(),
            discriminator: "0001".to_string(),
            guest: guest_until.map(|expires_at| crate::GuestInfo {
                expires_at,
                server: "01GUARDHTTPSERVER000000000".to_string(),
                upgrading: None,
            }),
            ..Default::default()
        }
    }

    fn stored_session(id: &str, user_id: &str, guest: bool) -> Session {
        Session {
            id: id.to_string(),
            user_id: user_id.to_string(),
            token: format!("token-{id}"),
            name: "test".to_string(),
            last_seen: iso8601_timestamp::Timestamp::now_utc(),
            origin: None,
            subscription: None,
            guest,
        }
    }

    async fn client(db: &Database, with_catcher: bool) -> Client {
        let mut app = rocket::build().manage(db.clone()).mount(
            "/",
            rocket::routes![takes_session, takes_user, takes_guest_or_user],
        );
        if with_catcher {
            app = app.register("/", vec![revolt_result::guard_refusal_catcher()]);
        }

        Client::untracked(app).await.expect("a local rocket")
    }

    /// Status and JSON body of a GET that carries `token` as its session
    /// token (`Null` when the body is not JSON)
    async fn get(client: &Client, path: &'static str, token: &str) -> (Status, serde_json::Value) {
        let response = client
            .get(path)
            .header(Header::new("x-session-token", token.to_string()))
            .header(Accept::JSON)
            .dispatch()
            .await;

        let status = response.status();
        let body = response.into_string().await.unwrap_or_default();
        (
            status,
            serde_json::from_str(&body).unwrap_or(serde_json::Value::Null),
        )
    }

    /// Fails if: a guard refuses a guest without noting it, so the client
    /// gets Rocket's own 403 page and cannot tell why; a refusal changes
    /// status; or the note reaches a request that is not a guest refusal.
    #[rocket::async_test]
    async fn a_refused_guest_is_told_why() {
        database_test!(|db| async move {
            let guest = stored_user("01GUARDHTTPGUEST0000000000", Some(far_future()));
            let lapsed = stored_user(
                "01GUARDHTTPLAPSED000000000",
                Some(iso8601_timestamp::Timestamp::UNIX_EPOCH),
            );
            let ordinary = stored_user("01GUARDHTTPORDINARY0000000", None);
            for user in [&guest, &lapsed, &ordinary] {
                db.insert_user(user).await.unwrap();
            }

            // Both marks, the mark on the session only, the mark on the user
            // only, both marks on a guest out of time, and no mark at all
            let real = stored_session("01GUARDHTTPSESSIONREAL0000", &guest.id, true);
            let session_only = stored_session("01GUARDHTTPSESSIONONLY0000", &ordinary.id, true);
            let user_only = stored_session("01GUARDHTTPSESSIONUSERONLY", &guest.id, false);
            let expired = stored_session("01GUARDHTTPSESSIONLAPSED00", &lapsed.id, true);
            let plain = stored_session("01GUARDHTTPSESSIONPLAIN000", &ordinary.id, false);
            for session in [&real, &session_only, &user_only, &expired, &plain] {
                db.save_session(session).await.unwrap();
            }

            // The guard that lets guests in answers by the switch, which is
            // off unless this run's configuration turned it on
            let guests_enabled = revolt_config::config().await.features.guests.enabled;
            let half_marked = if guests_enabled {
                "GuestNotAllowed"
            } else {
                "GuestsDisabled"
            };

            let mut refused = vec![
                ("/session", &real, "GuestNotAllowed"),
                ("/session", &session_only, "GuestNotAllowed"),
                ("/user", &real, "GuestNotAllowed"),
                ("/user", &session_only, "GuestNotAllowed"),
                ("/user", &user_only, "GuestNotAllowed"),
                ("/user", &expired, "GuestNotAllowed"),
                ("/guest-or-user", &session_only, half_marked),
                ("/guest-or-user", &user_only, half_marked),
            ];
            if !guests_enabled {
                refused.push(("/guest-or-user", &real, "GuestsDisabled"));
                refused.push(("/guest-or-user", &expired, "GuestsDisabled"));
            }

            let with_catcher = client(&db, true).await;
            let without_catcher = client(&db, false).await;

            for (path, session, kind) in refused {
                let case = format!("{path} with session {}", session.id);

                let (status, body) = get(&with_catcher, path, &session.token).await;
                assert_eq!(status, Status::Forbidden, "{case}");
                assert_eq!(body, serde_json::json!({ "type": kind }), "{case}");

                // The control: without the catcher the same refusal is
                // Rocket's own page, which does not say why
                let (status, body) = get(&without_catcher, path, &session.token).await;
                assert_eq!(status, Status::Forbidden, "{case}");
                assert_eq!(body.get("type"), None, "{case}: {body}");
            }

            // Nothing else changes: an ordinary session gets in, and an
            // unknown token is a 401 that names no guest refusal
            for path in ["/session", "/user", "/guest-or-user"] {
                let (status, _) = get(&with_catcher, path, &plain.token).await;
                assert_eq!(status, Status::Ok, "{path}: an ordinary session");

                let (status, body) = get(&with_catcher, path, "token-nobody-holds").await;
                assert_eq!(status, Status::Unauthorized, "{path}: an unknown token");
                assert_eq!(body.get("type"), None, "{path}: {body}");
            }

            // With guests switched on, a live guest gets in and one out of
            // time is signed out with a plain 401
            if guests_enabled {
                let (status, _) = get(&with_catcher, "/guest-or-user", &real.token).await;
                assert_eq!(status, Status::Ok, "a live guest");

                let (status, body) = get(&with_catcher, "/guest-or-user", &expired.token).await;
                assert_eq!(status, Status::Unauthorized, "an expired guest");
                assert_eq!(body.get("type"), None, "an expired guest: {body}");
            }
        });
    }
}
