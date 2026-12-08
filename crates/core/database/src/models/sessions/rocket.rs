use crate::{credential_error_status, credential_lookup_error, Database, Session};
use revolt_result::{note_guard_refusal, Error};
use rocket::{
    http::Status,
    request::{FromRequest, Outcome},
    Request,
};

/// The session a request's token belongs to, whether or not it is a guest's
///
/// Session checking has two layers. This is the lower one: it only answers
/// "which session is this token", and it is the single database lookup a
/// request makes for its session however many guards ask.
///
/// The ordinary guards (`Session`, and `User` and `Account` through it) sit
/// on top and refuse a guest session, so a guest token is useless on every
/// route that has not opted in to guests. Only these read this layer
/// directly: the rate limiter, so a guest keeps a bucket of its own instead
/// of sharing one with everyone on its network, and the two guards that
/// accept guests (`GuestOrUser` and `GuestOrUserSession`), which apply their
/// own rules to what they find.
///
/// Do not take this as a route guard to get at a session: it skips the guest
/// refusal. Use `Session`.
#[derive(Debug, Clone)]
pub struct RawSession(pub Session);

/// The token lookup for one request, held in Rocket's request-local cache
///
/// That cache is keyed by the type of the value stored, so two guards caching
/// the same type would read each other's entry. This type is private to the
/// module, which makes the lookup the only thing that can ever be stored
/// under it.
struct SessionLookup(Outcome<Session, Error>);

/// Find the session for the request's `x-session-token` header
async fn lookup_session(request: &Request<'_>) -> Outcome<Session, Error> {
    if let Some(token) = request.headers().get("x-session-token").next() {
        match request
            .rocket()
            .state::<Database>()
            .expect("`Database`")
            .fetch_session_by_token(token)
            .await
        {
            Ok(session) => Outcome::Success(session),
            Err(e) => {
                // A database error is a 500, not a dead session (a 401 signs the client out)
                let e = credential_lookup_error(e);
                Outcome::Error((credential_error_status(&e), e))
            }
        }
    } else {
        Outcome::Error((Status::Unauthorized, create_error!(MissingHeaders)))
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for RawSession {
    type Error = Error;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        // Cached per request: the `Session`, `User`, ratelimiter and MFA ticket
        // guards all resolve the session, and should share one lookup
        let lookup: &SessionLookup = request
            .local_cache_async(async { SessionLookup(lookup_session(request).await) })
            .await;

        match lookup.0.clone() {
            Outcome::Success(session) => Outcome::Success(RawSession(session)),
            Outcome::Error(error) => Outcome::Error(error),
            Outcome::Forward(forward) => Outcome::Forward(forward),
        }
    }
}

/// The upper layer: turn a looked-up session into what an ordinary guard sees
///
/// A guest session is refused with a 403. It is not a 401, which would tell
/// the client its session is dead and sign it out. Everything else passes
/// through untouched, so a request that is not a guest's gets exactly the
/// answer the lookup gave.
fn refuse_guest(outcome: Outcome<RawSession, Error>) -> Outcome<Session, Error> {
    match outcome {
        Outcome::Success(RawSession(session)) => {
            if session.guest {
                Outcome::Error((Status::Forbidden, create_error!(GuestNotAllowed)))
            } else {
                Outcome::Success(session)
            }
        }
        Outcome::Error(error) => Outcome::Error(error),
        Outcome::Forward(forward) => Outcome::Forward(forward),
    }
}

/// A session that is not a guest's
///
/// Resolves through `RawSession`, so it costs no lookup of its own.
///
/// Rocket answers a failed guard with a page of its own, so the refusal is
/// noted on the request first: the 403 catcher then tells the client it was
/// refused as a guest. Nothing but a guest refusal is kept by the note.
#[rocket::async_trait]
impl<'r> FromRequest<'r> for Session {
    type Error = Error;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let outcome = refuse_guest(request.guard::<RawSession>().await);

        if let Outcome::Error((_, error)) = &outcome {
            note_guard_refusal(request, error);
        }

        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::{refuse_guest, RawSession};
    use crate::Session;
    use iso8601_timestamp::Timestamp;
    use revolt_result::ErrorType;
    use rocket::{http::Status, request::Outcome};

    fn session(guest: bool) -> Session {
        Session {
            id: "01SESSION00000000000000000".to_string(),
            user_id: "01USER000000000000000000000".to_string(),
            token: "token".to_string(),
            name: "test".to_string(),
            last_seen: Timestamp::now_utc(),
            origin: None,
            subscription: None,
            guest,
        }
    }

    #[test]
    fn guest_session_is_refused_with_403() {
        match refuse_guest(Outcome::Success(RawSession(session(true)))) {
            Outcome::Error((status, error)) => {
                assert_eq!(status, Status::Forbidden);
                assert!(
                    matches!(error.error_type, ErrorType::GuestNotAllowed),
                    "expected GuestNotAllowed, got {:?}",
                    error.error_type
                );
            }
            other => panic!("a guest session must be refused, got {other:?}"),
        }
    }

    #[test]
    fn ordinary_session_passes_unchanged() {
        let ordinary = session(false);

        match refuse_guest(Outcome::Success(RawSession(ordinary.clone()))) {
            Outcome::Success(session) => assert_eq!(session, ordinary),
            other => panic!("an ordinary session must pass, got {other:?}"),
        }
    }

    #[test]
    fn missing_header_passes_unchanged() {
        match refuse_guest(Outcome::Error((
            Status::Unauthorized,
            create_error!(MissingHeaders),
        ))) {
            Outcome::Error((status, error)) => {
                assert_eq!(status, Status::Unauthorized);
                assert!(
                    matches!(error.error_type, ErrorType::MissingHeaders),
                    "expected MissingHeaders, got {:?}",
                    error.error_type
                );
            }
            other => panic!("a lookup error must pass through, got {other:?}"),
        }
    }

    #[test]
    fn unknown_token_passes_unchanged() {
        match refuse_guest(Outcome::Error((
            Status::Unauthorized,
            create_error!(InvalidSession),
        ))) {
            Outcome::Error((status, error)) => {
                assert_eq!(status, Status::Unauthorized);
                assert!(
                    matches!(error.error_type, ErrorType::InvalidSession),
                    "expected InvalidSession, got {:?}",
                    error.error_type
                );
            }
            other => panic!("a lookup error must pass through, got {other:?}"),
        }
    }

    #[test]
    fn database_error_passes_unchanged() {
        // A failed lookup stays a 500: it must not turn into a refusal or a 401
        match refuse_guest(Outcome::Error((
            Status::InternalServerError,
            create_error!(InternalError),
        ))) {
            Outcome::Error((status, error)) => {
                assert_eq!(status, Status::InternalServerError);
                assert!(
                    matches!(error.error_type, ErrorType::InternalError),
                    "expected InternalError, got {:?}",
                    error.error_type
                );
            }
            other => panic!("a lookup error must pass through, got {other:?}"),
        }
    }

    #[test]
    fn forward_passes_unchanged() {
        match refuse_guest(Outcome::Forward(Status::NotFound)) {
            Outcome::Forward(status) => assert_eq!(status, Status::NotFound),
            other => panic!("a forward must pass through, got {other:?}"),
        }
    }
}
