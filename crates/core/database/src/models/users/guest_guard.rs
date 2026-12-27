//! The request guards that let a guest account through.
//!
//! Every other guard (`User`, `Session`, `Account`) refuses a guest, so a
//! guest token is useless on a route unless that route opts in by taking
//! [`GuestOrUser`] instead of `User`. The call join, which needs the
//! session too, takes [`GuestOrUserSession`]: the same rules, with the
//! session handed out beside the user.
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

use crate::{credential_error_status, credential_lookup_error, Database, RawSession, Session, User};

/// An authenticated user who may be a guest
///
/// This is the guard that lets a guest through; the only other one is its
/// variant for the call join, [`GuestOrUserSession`]. A route opts in by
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

/// An authenticated user who may be a guest, with the session of the request
///
/// For the call join only, which is the one route that takes it. It exists
/// because that route needs the session as well as the user: the device
/// binding is checked against it, and it is recorded as the session that
/// owns the seat. Every other route that lets a guest in takes
/// [`GuestOrUser`]; every route that needs a session and is closed to guests
/// takes `User` and `Session`.
///
/// Passing this guard says who is calling and on which session, and nothing
/// more. A route that takes it must apply its own guest rules.
///
/// It answers what `user: User, session: Session` (in that order) answers for
/// a request that carries no guest mark, credential for credential:
/// - a session token: that session and its user;
/// - a bot token and a session token: the bot, beside whatever session the
///   token names. The two are not tied to each other. That is how the two
///   guards have always behaved together and it is unchanged here;
/// - a bot token alone: refused for the missing session token (401);
/// - a bot token and a guest's session token: refused (403). A bot never
///   rides a guest session;
/// - a bot whose user row carries the guest mark: refused (403).
///
/// The one thing it adds is the guest: a guest session, on a request with no
/// bot token, is judged as [`GuestOrUser`] judges it. A live guest on its own
/// session is let through; with guest access switched off, with only one of
/// the two marks, or out of time, it is refused.
///
/// The marks are checked on the pair that is handed out, so the user and the
/// session it holds always agree on being a guest's or not.
///
/// The file that takes it must be listed in the scan test in delta, as for
/// `GuestOrUser` (the scan matches this name too).
#[derive(Debug, Clone)]
pub struct GuestOrUserSession {
    /// Who is calling
    pub user: User,
    /// The session the request came in on
    pub session: Session,
}

/// What the credentials of a request lead to, before the guest rules
struct FoundPair {
    user: User,
    session: Session,
    /// The user was found by a bot token, not through the session
    via_bot: bool,
}

/// What the pair guard resolved to, kept once per request
///
/// A type of its own: no other guard can fill or read this slot.
struct GuestOrUserSessionOutcome(Result<(User, Session), Refusal>);

/// Decide whether a user and a session may be handed out together
///
/// Through a session token the answer is `guest_verdict`. Beside a bot token
/// no mark is ever accepted, on the session or on the user, whether or not
/// guest access is switched on: a guest's session is refused there by the
/// `Session` guard, and a marked bot by the `User` guard.
fn pair_verdict(
    via_bot: bool,
    session_guest: bool,
    user_guest: bool,
    guest_expired: bool,
    guests_enabled: bool,
) -> Result<(), Refusal> {
    if via_bot {
        if session_guest || user_guest {
            return Err((Status::Forbidden, create_error!(GuestNotAllowed)));
        }

        return Ok(());
    }

    guest_verdict(session_guest, user_guest, guest_expired, guests_enabled)
}

/// Apply the guest rules to what was found, and hand the pair out
fn admit_pair(found: FoundPair, guests_enabled: bool) -> Result<(User, Session), Refusal> {
    let FoundPair {
        user,
        session,
        via_bot,
    } = found;

    pair_verdict(
        via_bot,
        session.guest,
        user.is_guest(),
        user.guest_expired(),
        guests_enabled,
    )?;

    // Through a session token the user is loaded from the session, so the
    // two always belong together. Checked all the same: a guest must never
    // be handed out beside a session that is not its own. A bot has no such
    // tie, which is unchanged from the `User` and `Session` guards.
    if !via_bot && session.user_id != user.id {
        return Err((Status::Unauthorized, create_error!(InvalidSession)));
    }

    Ok((user, session))
}

/// Find the user and the session a request's credentials lead to
///
/// The order is the order `user: User, session: Session` answers in: the
/// user first, then the session.
async fn find_pair(request: &Request<'_>) -> Result<FoundPair, Refusal> {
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

        // A bot is never a guest. Refused before the session is read, as the
        // `User` guard answers before the `Session` guard is asked.
        if user.is_guest() {
            return Err((Status::Forbidden, create_error!(GuestNotAllowed)));
        }

        let session = match request.guard::<RawSession>().await {
            Outcome::Success(RawSession(session)) => session,
            // What the `Session` guard answers beside a bot: the lookup's
            // own error, a missing header included
            Outcome::Error(refusal) => return Err(refusal),
            // Unreachable today: the session lookup never forwards
            Outcome::Forward(_) => {
                return Err((Status::Unauthorized, create_error!(InvalidSession)));
            }
        };

        // A guest's session is refused by the verdict on the pair
        return Ok(FoundPair {
            user,
            session,
            via_bot: true,
        });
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

    Ok(FoundPair {
        user,
        session,
        via_bot: false,
    })
}

/// Work out who is calling and on which session, or why they are refused
async fn resolve_pair(request: &Request<'_>) -> Result<(User, Session), Refusal> {
    let found = find_pair(request).await?;

    // The switch is only read for a request that carries a guest mark, so an
    // ordinary user takes the same path whatever it is set to.
    let marked = found.session.guest || found.user.is_guest();
    let guests_enabled = marked && revolt_config::config().await.features.guests.enabled;

    admit_pair(found, guests_enabled)
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for GuestOrUserSession {
    type Error = Error;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let outcome: &GuestOrUserSessionOutcome = request
            .local_cache_async(async { GuestOrUserSessionOutcome(resolve_pair(request).await) })
            .await;

        match &outcome.0 {
            Ok((user, session)) => Outcome::Success(GuestOrUserSession {
                user: user.clone(),
                session: session.clone(),
            }),
            Err((status, error)) => {
                note_guard_refusal(request, error);
                Outcome::Error((*status, error.clone()))
            }
        }
    }
}

impl OpenApiFromRequest<'_> for GuestOrUserSession {
    fn from_request_input(
        generator: &mut OpenApiGenerator,
        name: String,
        required: bool,
    ) -> revolt_rocket_okapi::Result<RequestHeaderInput> {
        // The same session token as the other guards
        <GuestOrUser as OpenApiFromRequest<'_>>::from_request_input(generator, name, required)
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

    /// The account row behind a stored session. A session without one is
    /// refused before any guest rule is looked at, so every fixture that
    /// stores a session stores this for its user id too
    async fn stored_account(db: &Database, user_id: &str) {
        let address = format!("{}@example.com", user_id.to_lowercase());
        let account: crate::Account = serde_json::from_value(serde_json::json!({
            "_id": user_id,
            "email": address,
            "email_normalised": address,
            "password": "x",
            "disabled": false,
            "verification": { "status": "Verified" },
            "mfa": { "totp_token": { "status": "Disabled" } },
        }))
        .expect("test account");
        db.insert_account(&account).await.unwrap();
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
                stored_account(&db, &user.id).await;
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

    // The guard that hands out the user and the session together. Its rule
    // is checked by table first. Then it runs on a small Rocket beside the
    // two guards it stands in for, `user: User, session: Session`, and each
    // kind of credential is sent to both.
    //
    // Guest access is off in this crate's tests and cannot be switched on
    // here. So the requests of a guest that should get in, or be refused for
    // a reason other than the switch, go to `SwitchedOn` below: the same
    // lookup and the same rule, with the switch taken as on. The real guard
    // is sent every request too, and answers by the switch of this run.
    use crate::{Bot, PartialBot, PartialUser};

    /// Beside a bot token: (mark on the session, mark on the user, expired,
    /// feature on) -> answer. Written out by hand, like `TRUTH_TABLE`.
    const BOT_TABLE: [(bool, bool, bool, bool, Expected); 16] = [
        // Neither mark: the bot and an ordinary session, whatever the switch
        (false, false, false, false, Allowed),
        (false, false, false, true, Allowed),
        (false, false, true, false, Allowed),
        (false, false, true, true, Allowed),
        // A guest's session beside the bot
        (true, false, false, false, GuestNotAllowed),
        (true, false, false, true, GuestNotAllowed),
        (true, false, true, false, GuestNotAllowed),
        (true, false, true, true, GuestNotAllowed),
        // A bot whose user row is marked
        (false, true, false, false, GuestNotAllowed),
        (false, true, false, true, GuestNotAllowed),
        (false, true, true, false, GuestNotAllowed),
        (false, true, true, true, GuestNotAllowed),
        // Both
        (true, true, false, false, GuestNotAllowed),
        (true, true, false, true, GuestNotAllowed),
        (true, true, true, false, GuestNotAllowed),
        (true, true, true, true, GuestNotAllowed),
    ];

    /// Fails if: through a session token the pair is judged by anything but
    /// the table the `GuestOrUser` guard is held to.
    #[test]
    fn pair_verdict_through_a_session_matches_the_truth_table() {
        for (session_guest, user_guest, guest_expired, guests_enabled, expected) in TRUTH_TABLE {
            let result = pair_verdict(
                false,
                session_guest,
                user_guest,
                guest_expired,
                guests_enabled,
            );
            assert_eq!(
                observed(&result),
                expected,
                "session={session_guest} user={user_guest} expired={guest_expired} \
                 enabled={guests_enabled}: got {result:?}"
            );
        }
    }

    /// Fails if: a mark on either side is accepted beside a bot token, or
    /// the switch or the expiry changes the answer there.
    #[test]
    fn pair_verdict_beside_a_bot_token_matches_the_bot_table() {
        let mut seen = std::collections::HashSet::new();
        for (session_guest, user_guest, guest_expired, guests_enabled, expected) in BOT_TABLE {
            assert!(
                seen.insert((session_guest, user_guest, guest_expired, guests_enabled)),
                "listed twice: session={session_guest} user={user_guest} \
                 expired={guest_expired} enabled={guests_enabled}"
            );

            let result = pair_verdict(
                true,
                session_guest,
                user_guest,
                guest_expired,
                guests_enabled,
            );
            assert_eq!(
                observed(&result),
                expected,
                "session={session_guest} user={user_guest} expired={guest_expired} \
                 enabled={guests_enabled}: got {result:?}"
            );
        }
        assert_eq!(seen.len(), 16);
    }

    /// Of the thirty-two combinations, exactly one hands out anything that
    /// carries a guest mark: a live guest on a guest session, through the
    /// session token, with guest access on.
    #[test]
    fn the_only_marked_pair_let_through_is_a_live_guest_on_a_session_token() {
        let mut let_through = 0;
        for via_bot in [false, true] {
            for session_guest in [false, true] {
                for user_guest in [false, true] {
                    for guest_expired in [false, true] {
                        for guests_enabled in [false, true] {
                            if !session_guest && !user_guest {
                                continue;
                            }

                            let result = pair_verdict(
                                via_bot,
                                session_guest,
                                user_guest,
                                guest_expired,
                                guests_enabled,
                            );
                            if result.is_ok() {
                                let_through += 1;
                                assert!(
                                    !via_bot
                                        && session_guest
                                        && user_guest
                                        && !guest_expired
                                        && guests_enabled,
                                    "let through: bot={via_bot} session={session_guest} \
                                     user={user_guest} expired={guest_expired} \
                                     enabled={guests_enabled}"
                                );
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(let_through, 1);
    }

    /// Fails if: the pair handed out is not the pair that was judged; a
    /// guest and a session that do not belong together get through; or a bot
    /// stops passing beside a session that is not its own (unchanged from
    /// the two guards).
    #[test]
    fn admit_pair_hands_out_the_pair_it_judged() {
        let guest = stored_user("01PAIRPUREGUEST00000000000", Some(far_future()));
        let other_guest = stored_user("01PAIRPUREOTHERGUEST000000", Some(far_future()));
        let ordinary = stored_user("01PAIRPUREORDINARY00000000", None);
        let bot = stored_user("01PAIRPUREBOT0000000000000", None);

        let guest_session = stored_session("01PAIRPURESESSIONGUEST0000", &guest.id, true);
        let plain_session = stored_session("01PAIRPURESESSIONPLAIN0000", &ordinary.id, false);

        let found = |user: &User, session: &Session, via_bot: bool| FoundPair {
            user: user.clone(),
            session: session.clone(),
            via_bot,
        };

        // A live guest on its own session, with guest access on
        let (user, session) = admit_pair(found(&guest, &guest_session, false), true)
            .expect("a live guest on its own session");
        assert_eq!(user.id, guest.id);
        assert_eq!(session, guest_session);

        // The same pair with guest access off
        let refused = admit_pair(found(&guest, &guest_session, false), false).map(|_| ());
        assert_eq!(observed(&refused), GuestsDisabled);

        // A guest beside another guest's session: every mark agrees, and it
        // is still not its session
        match admit_pair(found(&other_guest, &guest_session, false), true) {
            Err((status, error)) => {
                assert_eq!(status, Status::Unauthorized);
                assert!(
                    matches!(error.error_type, ErrorType::InvalidSession),
                    "expected InvalidSession, got {error:?}"
                );
            }
            Ok((user, session)) => panic!(
                "guest {} was handed out beside session {} of {}",
                user.id, session.id, session.user_id
            ),
        }

        // An ordinary user on its own session, whatever the switch
        for guests_enabled in [false, true] {
            let (user, session) =
                admit_pair(found(&ordinary, &plain_session, false), guests_enabled)
                    .expect("an ordinary user on its own session");
            assert_eq!(user.id, ordinary.id);
            assert_eq!(session, plain_session);
        }

        // A bot beside a user's session: no tie between the two, as before
        let (user, session) = admit_pair(found(&bot, &plain_session, true), false)
            .expect("a bot beside a user's session");
        assert_eq!(user.id, bot.id);
        assert_eq!(session, plain_session);

        // A bot beside a guest's session, whatever the switch
        for guests_enabled in [false, true] {
            let refused =
                admit_pair(found(&bot, &guest_session, true), guests_enabled).map(|_| ());
            assert_eq!(observed(&refused), GuestNotAllowed);
        }
    }

    /// The pair guard with guest access taken as switched on, whatever this
    /// run's configuration says. Built from the two steps the real guard is
    /// built from; only the read of the switch is replaced.
    struct SwitchedOn(GuestOrUserSession);

    #[rocket::async_trait]
    impl<'r> FromRequest<'r> for SwitchedOn {
        type Error = Error;

        async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
            let admitted = match find_pair(request).await {
                Ok(found) => admit_pair(found, true),
                Err(refusal) => Err(refusal),
            };

            match admitted {
                Ok((user, session)) => {
                    Outcome::Success(SwitchedOn(GuestOrUserSession { user, session }))
                }
                Err((status, error)) => {
                    note_guard_refusal(request, &error);
                    Outcome::Error((status, error))
                }
            }
        }
    }

    #[rocket::get("/pair")]
    fn takes_pair(_pair: GuestOrUserSession) -> &'static str {
        "in"
    }

    /// What the call join takes today
    #[rocket::get("/today")]
    fn takes_today(_user: User, _session: Session) -> &'static str {
        "in"
    }

    #[rocket::get("/switched-on")]
    fn takes_switched_on(_pair: SwitchedOn) -> &'static str {
        "in"
    }

    /// Who was let through, as the `why` routes report it
    fn let_in(user: &User, session: &Session) -> String {
        format!("in as {} on {}", user.id, session.id)
    }

    // A guard taken as a `Result` never fails the request, so these routes
    // can say which error a guard refused with. Rocket itself only puts the
    // status on the wire.

    #[rocket::get("/why/pair")]
    fn why_pair(pair: Result<GuestOrUserSession, Error>) -> String {
        match pair {
            Ok(pair) => let_in(&pair.user, &pair.session),
            Err(error) => format!("{:?}", error.error_type),
        }
    }

    /// The first refusal in the order Rocket asks the two guards
    #[rocket::get("/why/today")]
    fn why_today(user: Result<User, Error>, session: Result<Session, Error>) -> String {
        match (user, session) {
            (Err(error), _) => format!("{:?}", error.error_type),
            (Ok(_), Err(error)) => format!("{:?}", error.error_type),
            (Ok(user), Ok(session)) => let_in(&user, &session),
        }
    }

    #[rocket::get("/why/switched-on")]
    fn why_switched_on(pair: Result<SwitchedOn, Error>) -> String {
        match pair {
            Ok(SwitchedOn(pair)) => let_in(&pair.user, &pair.session),
            Err(error) => format!("{:?}", error.error_type),
        }
    }

    /// A guard under test: the route that takes it, and the route that says
    /// why it refused
    type Probe = (&'static str, &'static str);

    /// The new guard, answering by this run's switch
    const PAIR: Probe = ("/pair", "/why/pair");
    /// `user: User, session: Session`
    const TODAY: Probe = ("/today", "/why/today");
    /// The new guard with guest access on
    const SWITCHED_ON: Probe = ("/switched-on", "/why/switched-on");

    /// Everything a request can be made of
    struct Stored {
        ordinary: User,
        guest: User,
        bot: Bot,
        /// The ordinary user's session
        plain: Session,
        /// A live guest's own session: both marks
        real: Session,
        /// The mark on the session only (its user is the ordinary one)
        session_only: Session,
        /// The mark on the user only (a session of the guest, unmarked)
        user_only: Session,
        /// Both marks, on a guest out of time
        expired: Session,
    }

    async fn stored(db: &Database) -> Stored {
        let guest = stored_user("01PAIRHTTPGUEST00000000000", Some(far_future()));
        let lapsed = stored_user(
            "01PAIRHTTPLAPSED0000000000",
            Some(iso8601_timestamp::Timestamp::UNIX_EPOCH),
        );
        let ordinary = stored_user("01PAIRHTTPORDINARY00000000", None);
        for user in [&guest, &lapsed, &ordinary] {
            db.insert_user(user).await.unwrap();
            stored_account(db, &user.id).await;
        }

        let plain = stored_session("01PAIRHTTPSESSIONPLAIN0000", &ordinary.id, false);
        let real = stored_session("01PAIRHTTPSESSIONREAL00000", &guest.id, true);
        let session_only = stored_session("01PAIRHTTPSESSIONONLY00000", &ordinary.id, true);
        let user_only = stored_session("01PAIRHTTPSESSIONUSERONLY0", &guest.id, false);
        let expired = stored_session("01PAIRHTTPSESSIONLAPSED000", &lapsed.id, true);
        for session in [&plain, &real, &session_only, &user_only, &expired] {
            db.save_session(session).await.unwrap();
        }

        let owner = User::create(db, "Owner".to_string(), None, None)
            .await
            .unwrap();
        let (bot, _) = Bot::create(db, "Bot".to_string(), &owner, None::<PartialBot>)
            .await
            .unwrap();

        Stored {
            ordinary,
            guest,
            bot,
            plain,
            real,
            session_only,
            user_only,
            expired,
        }
    }

    async fn pair_client(db: &Database) -> Client {
        let app = rocket::build()
            .manage(db.clone())
            .mount(
                "/",
                rocket::routes![
                    takes_pair,
                    takes_today,
                    takes_switched_on,
                    why_pair,
                    why_today,
                    why_switched_on,
                    takes_switched_on_then_user,
                    why_switched_on_then_user
                ],
            )
            .register("/", vec![revolt_result::guard_refusal_catcher()]);

        Client::untracked(app).await.expect("a local rocket")
    }

    /// Status and body of a GET that carries `headers`
    async fn send(
        client: &Client,
        path: &'static str,
        headers: &[(&'static str, &str)],
    ) -> (Status, String) {
        let mut request = client.get(path).header(Accept::JSON);
        for (name, value) in headers {
            request = request.header(Header::new(*name, value.to_string()));
        }

        let response = request.dispatch().await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    /// What `probe` makes of a request: the status a client gets, and either
    /// who was let in or the error type of the refusal
    async fn ask(
        client: &Client,
        probe: Probe,
        headers: &[(&'static str, &str)],
    ) -> (Status, String) {
        let (status, _) = send(client, probe.0, headers).await;
        let (asked, why) = send(client, probe.1, headers).await;
        assert_eq!(asked, Status::Ok, "{}: the route that says why", probe.1);
        (status, why)
    }

    /// Every probe listed answers the request with `status` and `why`
    async fn assert_answer(
        client: &Client,
        probes: &[Probe],
        headers: &[(&'static str, &str)],
        status: Status,
        why: &str,
        case: &str,
    ) {
        for probe in probes {
            assert_eq!(
                ask(client, *probe, headers).await,
                (status, why.to_string()),
                "{case}: {}",
                probe.0
            );
        }
    }

    /// The three of them: for a request the new guard must answer exactly as
    /// the two guards do today, whatever the switch
    const ALL: [Probe; 3] = [PAIR, TODAY, SWITCHED_ON];

    /// Whether guest access is on in this run (it is off unless the run's
    /// configuration turned it on)
    async fn guests_enabled() -> bool {
        revolt_config::config().await.features.guests.enabled
    }

    #[rocket::async_test]
    async fn ordinary_user_session_gets_its_user_and_that_session() {
        database_test!(|db| async move {
            let held = stored(&db).await;
            let client = pair_client(&db).await;

            assert_answer(
                &client,
                &ALL,
                &[("x-session-token", held.plain.token.as_str())],
                Status::Ok,
                &let_in(&held.ordinary, &held.plain),
                "an ordinary session",
            )
            .await;
        });
    }

    /// Today the `User` guard passes the bot and the `Session` guard then
    /// fails for the missing header.
    #[rocket::async_test]
    async fn bot_token_alone_is_refused_for_the_missing_session() {
        database_test!(|db| async move {
            let held = stored(&db).await;
            let client = pair_client(&db).await;

            assert_answer(
                &client,
                &ALL,
                &[("x-bot-token", held.bot.token.as_str())],
                Status::Unauthorized,
                "MissingHeaders",
                "a bot token alone",
            )
            .await;
        });
    }

    /// Today this passes with the bot as the user, beside a session that is
    /// not the bot's. Unchanged.
    #[rocket::async_test]
    async fn bot_token_with_a_user_session_gets_the_bot_and_that_session() {
        database_test!(|db| async move {
            let held = stored(&db).await;
            let client = pair_client(&db).await;

            let bot_user = db.fetch_user(&held.bot.id).await.unwrap();
            assert_answer(
                &client,
                &ALL,
                &[
                    ("x-bot-token", held.bot.token.as_str()),
                    ("x-session-token", held.plain.token.as_str()),
                ],
                Status::Ok,
                &let_in(&bot_user, &held.plain),
                "a bot token and a user's session",
            )
            .await;
        });
    }

    /// Fails if: a bot rides a guest's session, or a guest's session is
    /// handed out beside a user that is not a guest, with guest access on or
    /// off, the guest live or out of time.
    #[rocket::async_test]
    async fn bot_token_with_a_guest_session_is_refused_with_403() {
        database_test!(|db| async move {
            let held = stored(&db).await;
            let client = pair_client(&db).await;

            for (case, session) in [
                ("a live guest's session", &held.real),
                ("a marked session of an ordinary user", &held.session_only),
                ("an expired guest's session", &held.expired),
            ] {
                let headers = [
                    ("x-bot-token", held.bot.token.as_str()),
                    ("x-session-token", session.token.as_str()),
                ];
                assert_answer(
                    &client,
                    &ALL,
                    &headers,
                    Status::Forbidden,
                    "GuestNotAllowed",
                    case,
                )
                .await;

                // The client is told why, as it is today
                for path in ["/pair", "/today"] {
                    let (_, body) = send(&client, path, &headers).await;
                    assert_eq!(
                        serde_json::from_str::<serde_json::Value>(&body).ok(),
                        Some(serde_json::json!({ "type": "GuestNotAllowed" })),
                        "{case}: {path}"
                    );
                }
            }
        });
    }

    /// Today the two guards hand out a bot beside an unmarked session
    /// without loading that session's user, so a session whose user row is a
    /// guest's passes when the session itself is not marked. No guest is
    /// created in that state. Pinned as unchanged: the pair is a bot and an
    /// unmarked session, and no guest is handed out.
    #[rocket::async_test]
    async fn bot_token_with_an_unmarked_session_of_a_guest_user_is_unchanged() {
        database_test!(|db| async move {
            let held = stored(&db).await;
            let client = pair_client(&db).await;

            let bot_user = db.fetch_user(&held.bot.id).await.unwrap();
            assert_answer(
                &client,
                &ALL,
                &[
                    ("x-bot-token", held.bot.token.as_str()),
                    ("x-session-token", held.user_only.token.as_str()),
                ],
                Status::Ok,
                &let_in(&bot_user, &held.user_only),
                "a bot token and an unmarked session",
            )
            .await;
        });
    }

    #[rocket::async_test]
    async fn no_credentials_is_a_401() {
        database_test!(|db| async move {
            let _held = stored(&db).await;
            let client = pair_client(&db).await;

            assert_answer(
                &client,
                &ALL,
                &[],
                Status::Unauthorized,
                "InvalidSession",
                "no credentials",
            )
            .await;
        });
    }

    #[rocket::async_test]
    async fn unknown_session_token_is_a_401() {
        database_test!(|db| async move {
            let held = stored(&db).await;
            let client = pair_client(&db).await;

            assert_answer(
                &client,
                &ALL,
                &[("x-session-token", "token-nobody-holds")],
                Status::Unauthorized,
                "InvalidSession",
                "an unknown session token",
            )
            .await;

            // Beside a good bot token as well
            assert_answer(
                &client,
                &ALL,
                &[
                    ("x-bot-token", held.bot.token.as_str()),
                    ("x-session-token", "token-nobody-holds"),
                ],
                Status::Unauthorized,
                "InvalidSession",
                "a bot token and an unknown session token",
            )
            .await;
        });
    }

    /// A bot token that matches nothing is never made up for by the session
    /// sent with it, a guest's included.
    #[rocket::async_test]
    async fn unknown_bot_token_is_a_401_whatever_the_session() {
        database_test!(|db| async move {
            let held = stored(&db).await;
            let client = pair_client(&db).await;

            assert_answer(
                &client,
                &ALL,
                &[("x-bot-token", "bot-token-nobody-holds")],
                Status::Unauthorized,
                "InvalidSession",
                "an unknown bot token alone",
            )
            .await;

            for (case, session) in [
                ("with a user's session", &held.plain),
                ("with a live guest's session", &held.real),
            ] {
                assert_answer(
                    &client,
                    &ALL,
                    &[
                        ("x-bot-token", "bot-token-nobody-holds"),
                        ("x-session-token", session.token.as_str()),
                    ],
                    Status::Unauthorized,
                    "InvalidSession",
                    case,
                )
                .await;
            }
        });
    }

    /// Fails if: with guest access off the real guard lets anything through
    /// that carries a guest mark, or answers it with anything but 403
    /// `GuestsDisabled`.
    #[rocket::async_test]
    async fn guest_session_with_the_feature_off_is_refused_as_guests_disabled() {
        database_test!(|db| async move {
            let held = stored(&db).await;
            let client = pair_client(&db).await;
            let enabled = guests_enabled().await;

            for (case, session) in [
                ("a live guest", &held.real),
                ("an expired guest", &held.expired),
                ("the mark on the session only", &held.session_only),
                ("the mark on the user only", &held.user_only),
            ] {
                let headers = [("x-session-token", session.token.as_str())];

                // The control: the two guards refuse every one of these
                assert_answer(
                    &client,
                    &[TODAY],
                    &headers,
                    Status::Forbidden,
                    "GuestNotAllowed",
                    case,
                )
                .await;

                if enabled {
                    // This run switched guest access on: the real guard
                    // then answers as the one that takes it as on
                    assert_eq!(
                        ask(&client, PAIR, &headers).await,
                        ask(&client, SWITCHED_ON, &headers).await,
                        "{case}"
                    );
                } else {
                    assert_answer(
                        &client,
                        &[PAIR],
                        &headers,
                        Status::Forbidden,
                        "GuestsDisabled",
                        case,
                    )
                    .await;

                    let (_, body) = send(&client, "/pair", &headers).await;
                    assert_eq!(
                        serde_json::from_str::<serde_json::Value>(&body).ok(),
                        Some(serde_json::json!({ "type": "GuestsDisabled" })),
                        "{case}"
                    );
                }
            }
        });
    }

    /// The one request the new guard answers differently from the two
    /// guards: with guest access on, a live guest on its own session gets
    /// that user and that session.
    #[rocket::async_test]
    async fn live_guest_on_its_own_session_is_let_in_with_that_session() {
        database_test!(|db| async move {
            let held = stored(&db).await;
            let client = pair_client(&db).await;
            let headers = [("x-session-token", held.real.token.as_str())];

            assert_answer(
                &client,
                &[SWITCHED_ON],
                &headers,
                Status::Ok,
                &let_in(&held.guest, &held.real),
                "a live guest",
            )
            .await;

            // The control: closed today
            assert_answer(
                &client,
                &[TODAY],
                &headers,
                Status::Forbidden,
                "GuestNotAllowed",
                "a live guest",
            )
            .await;
        });
    }

    /// A guest out of time is signed out: a 401, not a 403.
    #[rocket::async_test]
    async fn expired_guest_is_a_401() {
        database_test!(|db| async move {
            let held = stored(&db).await;
            let client = pair_client(&db).await;

            assert_answer(
                &client,
                &[SWITCHED_ON],
                &[("x-session-token", held.expired.token.as_str())],
                Status::Unauthorized,
                "InvalidSession",
                "an expired guest",
            )
            .await;
        });
    }

    #[rocket::async_test]
    async fn session_mark_and_user_mark_disagreeing_is_refused_with_403() {
        database_test!(|db| async move {
            let held = stored(&db).await;
            let client = pair_client(&db).await;

            for (case, session) in [
                ("the mark on the session only", &held.session_only),
                ("the mark on the user only", &held.user_only),
            ] {
                assert_answer(
                    &client,
                    &[SWITCHED_ON],
                    &[("x-session-token", session.token.as_str())],
                    Status::Forbidden,
                    "GuestNotAllowed",
                    case,
                )
                .await;
            }
        });
    }

    /// Nothing writes a guest mark on a bot's user row; the row is forced
    /// into the state. Fails if: such a bot gets through with any session,
    /// or its refusal waits for the session (the `User` guard answers first,
    /// so it is a 403 even with no session token at all).
    #[rocket::async_test]
    async fn guest_user_behind_a_bot_token_is_refused_with_403() {
        database_test!(|db| async move {
            let held = stored(&db).await;
            let client = pair_client(&db).await;

            // The control: the bot token works before the mark
            let bot_user = db.fetch_user(&held.bot.id).await.unwrap();
            assert_answer(
                &client,
                &ALL,
                &[
                    ("x-bot-token", held.bot.token.as_str()),
                    ("x-session-token", held.plain.token.as_str()),
                ],
                Status::Ok,
                &let_in(&bot_user, &held.plain),
                "before the mark",
            )
            .await;

            db.update_user(
                &held.bot.id,
                &PartialUser {
                    guest: Some(crate::GuestInfo {
                        expires_at: far_future(),
                        server: "01GUARDHTTPSERVER000000000".to_string(),
                        upgrading: None,
                    }),
                    ..Default::default()
                },
                vec![],
            )
            .await
            .unwrap();
            assert!(
                db.fetch_user(&held.bot.id).await.unwrap().is_guest(),
                "the control: the bot's user row is marked"
            );

            // A fresh client: nothing is kept between requests, but the
            // cases below should not lean on that
            let client = pair_client(&db).await;

            assert_answer(
                &client,
                &ALL,
                &[("x-bot-token", held.bot.token.as_str())],
                Status::Forbidden,
                "GuestNotAllowed",
                "a marked bot alone",
            )
            .await;

            for (case, session) in [
                ("a marked bot with a user's session", &held.plain),
                ("a marked bot with a live guest's session", &held.real),
            ] {
                assert_answer(
                    &client,
                    &ALL,
                    &[
                        ("x-bot-token", held.bot.token.as_str()),
                        ("x-session-token", session.token.as_str()),
                    ],
                    Status::Forbidden,
                    "GuestNotAllowed",
                    case,
                )
                .await;
            }
        });
    }

    /// A session whose user row does not exist. Fails if: the pair guard
    /// answers it with anything but a 401, marked or not. The two guards
    /// refuse the marked one as a guest (403) before they look for its
    /// user; the pair guard looks for the user first, as `GuestOrUser` does,
    /// and so signs it out. The unmarked one is a 401 everywhere.
    #[rocket::async_test]
    async fn session_whose_user_row_is_missing_is_a_401() {
        database_test!(|db| async move {
            let _held = stored(&db).await;
            let client = pair_client(&db).await;

            let marked = stored_session(
                "01PAIRHTTPSESSIONORPHANED0",
                "01PAIRHTTPNOSUCHUSER000000",
                true,
            );
            let unmarked = stored_session(
                "01PAIRHTTPSESSIONORPHANED1",
                "01PAIRHTTPNOSUCHUSER000001",
                false,
            );
            for session in [&marked, &unmarked] {
                db.save_session(session).await.unwrap();
                // The account is there, so the answers below are about the
                // user row and nothing else
                stored_account(&db, &session.user_id).await;
                assert!(
                    db.fetch_user(&session.user_id).await.is_err(),
                    "the control: session {} has no user row",
                    session.id
                );
            }

            let headers = [("x-session-token", marked.token.as_str())];
            assert_answer(
                &client,
                &[PAIR, SWITCHED_ON],
                &headers,
                Status::Unauthorized,
                "InvalidSession",
                "a marked session with no user row",
            )
            .await;
            assert_answer(
                &client,
                &[TODAY],
                &headers,
                Status::Forbidden,
                "GuestNotAllowed",
                "a marked session with no user row",
            )
            .await;

            assert_answer(
                &client,
                &ALL,
                &[("x-session-token", unmarked.token.as_str())],
                Status::Unauthorized,
                "InvalidSession",
                "an unmarked session with no user row",
            )
            .await;
        });
    }

    /// The pair guard first, then the plain `User` guard, on one request
    #[rocket::get("/switched-on-then-user")]
    fn takes_switched_on_then_user(_pair: SwitchedOn, _user: User) -> &'static str {
        "in"
    }

    /// What each of the two made of the request
    #[rocket::get("/why/switched-on-then-user")]
    fn why_switched_on_then_user(
        pair: Result<SwitchedOn, Error>,
        user: Result<User, Error>,
    ) -> String {
        let pair = match pair {
            Ok(SwitchedOn(pair)) => let_in(&pair.user, &pair.session),
            Err(error) => format!("{:?}", error.error_type),
        };
        let user = match user {
            Ok(user) => format!("in as {}", user.id),
            Err(error) => format!("{:?}", error.error_type),
        };

        format!("pair: {pair}; user: {user}")
    }

    /// Fails if: letting a guest through the pair guard leaves anything on
    /// the request that the plain `User` guard then accepts. A route that
    /// takes both is still closed to a guest.
    #[rocket::async_test]
    async fn user_guard_still_refuses_a_guest_after_the_pair_guard_let_it_in() {
        database_test!(|db| async move {
            let held = stored(&db).await;
            let client = pair_client(&db).await;

            // A live guest: the pair guard lets it in, the `User` guard
            // after it does not
            let headers = [("x-session-token", held.real.token.as_str())];
            let (status, body) = send(&client, "/switched-on-then-user", &headers).await;
            assert_eq!(status, Status::Forbidden, "a live guest");
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&body).ok(),
                Some(serde_json::json!({ "type": "GuestNotAllowed" })),
                "a live guest"
            );

            let (_, why) = send(&client, "/why/switched-on-then-user", &headers).await;
            assert_eq!(
                why,
                format!(
                    "pair: {}; user: GuestNotAllowed",
                    let_in(&held.guest, &held.real)
                ),
                "a live guest"
            );

            // The control: an ordinary session passes both
            let headers = [("x-session-token", held.plain.token.as_str())];
            let (status, _) = send(&client, "/switched-on-then-user", &headers).await;
            assert_eq!(status, Status::Ok, "an ordinary session");

            let (_, why) = send(&client, "/why/switched-on-then-user", &headers).await;
            assert_eq!(
                why,
                format!(
                    "pair: {}; user: in as {}",
                    let_in(&held.ordinary, &held.plain),
                    held.ordinary.id
                ),
                "an ordinary session"
            );
        });
    }
}
