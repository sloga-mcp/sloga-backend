//! The one request guard that lets a guest account through.
//!
//! Every other guard (`User`, `Session`, `Account`) refuses a guest, so a
//! guest token is useless on a route unless that route opts in by taking
//! [`GuestOrUser`] instead of `User`.
use std::ops::Deref;

use revolt_okapi::openapi3::{SecurityScheme, SecuritySchemeData};
use revolt_result::{Error, ErrorType};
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
            Err((status, error)) => Outcome::Error((*status, error.clone())),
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
}
